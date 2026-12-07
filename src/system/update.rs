//! Updates that can't brick anyone: a signed manifest (Ed25519), a staged rollout with a halt switch, the
//! new build checked by its SHA-256, and the install's own health check that puts the old version back
//! when the new one doesn't answer (see `setup::install`).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::signature::{self, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use base64::Engine;
use serde::{Deserialize, Serialize};

/// Where the release manifest lives. Its signature is at the same address plus ".sig".
pub const MANIFEST_URL: &str = "https://github.com/amrogad/paladin-pc/releases/latest/download/manifest.json";

/// The release signing key's public half (base64). Empty until the release key exists: then no update is
/// ever installed, because nothing can be checked.
pub const PUBLIC_KEY: &str = "";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Manifest {
    pub version: String,
    /// The Windows build (a zip-free single installer exe).
    pub url: String,
    pub sha256: String,
    /// Percent of PCs offered this version now (1, 10, 50, 100).
    pub rollout: u8,
    /// Set to stop a bad release from spreading.
    #[serde(default)]
    pub halt: bool,
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

/// "1.2.10" > "1.2.9". Missing or odd parts count as 0.
pub fn newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> { v.trim_start_matches('v').split('.').map(|p| p.parse().unwrap_or(0)).collect() };
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
        let (x, y) = (a.get(i).copied().unwrap_or(0), b.get(i).copied().unwrap_or(0));
        if x != y {
            return x > y;
        }
    }
    false
}

/// The same PC always lands in the same bucket, so a 10% rollout is a stable 10%.
pub fn bucket(device: &str) -> u8 {
    let mut h: u32 = 2166136261;
    for b in device.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    (h % 100) as u8
}

pub fn verify(manifest: &[u8], sig_b64: &str, public_b64: &str) -> Result<Manifest> {
    if public_b64.is_empty() {
        bail!("this build has no release key, so it doesn't update itself");
    }
    let key = b64().decode(public_b64.trim())?;
    let sig = b64().decode(sig_b64.trim()).context("the signature isn't base64")?;
    UnparsedPublicKey::new(&signature::ED25519, key)
        .verify(manifest, &sig)
        .map_err(|_| anyhow!("the update's signature doesn't match Paladin's release key"))?;
    Ok(serde_json::from_slice(manifest)?)
}

/// Whether this PC should take the release now.
pub fn offered(m: &Manifest, current: &str, device: &str) -> bool {
    !m.halt && newer(&m.version, current) && bucket(device) < m.rollout.min(100) && m.sha256.len() == 64 && m.url.starts_with("https://")
}

fn agent() -> ureq::Agent {
    ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(300))).build().into()
}

/// Checks for a release and, when one is offered to this PC, downloads and checks it. Returns the
/// installer's path, ready to run with `setup`.
pub fn fetch(device: &str) -> Result<Option<(Manifest, PathBuf)>> {
    if PUBLIC_KEY.is_empty() {
        return Ok(None);
    }
    let a = agent();
    let manifest = a.get(MANIFEST_URL).call()?.body_mut().read_to_vec()?;
    let sig = a.get(&format!("{MANIFEST_URL}.sig")).call()?.body_mut().read_to_string()?;
    let m = verify(&manifest, &sig, PUBLIC_KEY)?;
    if !offered(&m, env!("CARGO_PKG_VERSION"), device) {
        return Ok(None);
    }
    let bytes = a.get(&m.url).call()?.body_mut().with_config().limit(200 * 1024 * 1024).read_to_vec()?;
    let got: String = {
        use sha2::{Digest, Sha256};
        Sha256::digest(&bytes).iter().map(|b| format!("{b:02x}")).collect()
    };
    if got != m.sha256 {
        bail!("the downloaded update doesn't match its fingerprint, so it was thrown away");
    }
    let dir = crate::service::state::home().join("updates");
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("paladin-{}.exe", m.version));
    std::fs::write(&path, &bytes)?;
    Ok(Some((m, path)))
}

/// For making releases: a new signing key pair, private half first (keep it offline), public second.
pub fn keygen() -> Result<String> {
    let rng = aws_lc_rs::rand::SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| anyhow!("making a key failed"))?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| anyhow!("reading the new key failed"))?;
    Ok(format!("private (keep offline): {}\npublic (goes in update.rs): {}", b64().encode(pkcs8.as_ref()), b64().encode(pair.public_key().as_ref())))
}

/// For making releases: the signature of a manifest file, with the private key from `keygen`.
pub fn sign(manifest: &[u8], private_b64: &str) -> Result<String> {
    let pkcs8 = b64().decode(private_b64.trim())?;
    let pair = Ed25519KeyPair::from_pkcs8(&pkcs8).map_err(|_| anyhow!("that isn't a Paladin release key"))?;
    Ok(b64().encode(pair.sign(manifest).as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_by_number() {
        assert!(newer("0.2.0", "0.1.9") && newer("1.2.10", "1.2.9") && !newer("0.1.0", "0.1.0") && !newer("0.1", "0.1.1"));
    }

    #[test]
    fn signed_manifests_verify_and_tampered_ones_dont() {
        let keys = keygen().unwrap();
        let private = keys.lines().next().unwrap().rsplit(' ').next().unwrap().to_string();
        let public = keys.lines().nth(1).unwrap().rsplit(' ').next().unwrap().to_string();
        let m = serde_json::json!({ "version": "9.0.0", "url": "https://example.com/p.exe", "sha256": "a".repeat(64), "rollout": 100 }).to_string();
        let sig = sign(m.as_bytes(), &private).unwrap();
        let parsed = verify(m.as_bytes(), &sig, &public).unwrap();
        assert!(offered(&parsed, "0.1.0", "pc"));
        let tampered = m.replace("9.0.0", "9.0.1");
        assert!(verify(tampered.as_bytes(), &sig, &public).is_err());
        assert!(verify(m.as_bytes(), &sig, "").is_err());
    }

    #[test]
    fn rollout_and_halt() {
        let mut m = Manifest { version: "9.0.0".into(), url: "https://x/p.exe".into(), sha256: "a".repeat(64), rollout: 0, halt: false };
        assert!(!offered(&m, "0.1.0", "pc"));
        m.rollout = 100;
        assert!(offered(&m, "0.1.0", "pc"));
        m.halt = true;
        assert!(!offered(&m, "0.1.0", "pc"));
    }
}
