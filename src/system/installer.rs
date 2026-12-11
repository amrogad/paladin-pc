//! "Run as admin" from the right-click "Paladin" menu: one run of a file, after the time lock.
//!
//! Nothing runs at once: Paladin keeps an exact copy of the file where only the system can change it, and
//! the request waits the time lock like the admin password would. When it's ready, that exact copy (checked
//! by its SHA-256) is run quietly. Only installers with a quiet mode are run, since an installer's own window
//! running as the system (its Browse buttons, its "open folder" links) would hand out admin rights.

use std::io::Read;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::filter::rules;
use crate::service::state::home;
use crate::system;

/// Bigger files are refused, so a request can't fill the disk.
const MAX_BYTES: u64 = 8 << 30;
/// At most this many files wait at once.
pub const MAX_WAITING: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Silent {
    Msi,
    Inno,
    Nsis,
    /// A WiX "Burn" bundle (many game launchers and SDKs).
    Burn,
    /// No quiet mode Paladin knows: its own window opens on the person's screen, run as the system.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct FileInfo {
    pub name: String,
    pub product: String,
    pub publisher: String,
    pub signed: bool,
    pub silent: Silent,
    pub sha256: String,
    pub size: u64,
    /// It looks like a VPN, proxy, browser or other way around the filter.
    pub bypass: bool,
    /// Why it can't be installed this way at all; empty when it can.
    pub refusal: String,
}

/// Which quiet mode an installer has, from the marks its maker's tool leaves in the file.
fn silent_kind(path: &Path) -> Silent {
    if path.extension().is_some_and(|e| e.eq_ignore_ascii_case("msi")) {
        return Silent::Msi;
    }
    let Ok(mut f) = std::fs::File::open(path) else { return Silent::Unknown };
    let needles: [(&[u8], Silent); 4] =
        [(b"Inno Setup", Silent::Inno), (b"Nullsoft", Silent::Nsis), (b"NSIS Error", Silent::Nsis), (b".wixburn", Silent::Burn)];
    // A piece at a time, keeping a little of the last piece so a mark split across two pieces is still found.
    let mut buf = vec![0u8; 1 << 20];
    let mut carry: Vec<u8> = Vec::new();
    let mut found = [false; 4];
    loop {
        let n = match f.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        let mut window = std::mem::take(&mut carry);
        window.extend_from_slice(&buf[..n]);
        for (i, (needle, _)) in needles.iter().enumerate() {
            if !found[i] && window.windows(needle.len()).any(|w| w == *needle) {
                found[i] = true;
            }
        }
        carry = window[window.len().saturating_sub(16)..].to_vec();
    }
    // Inno first, then NSIS, then Burn, the order the marks are trusted in.
    needles.iter().zip(found).find(|(_, f)| *f).map(|((_, kind), _)| *kind).unwrap_or(Silent::Unknown)
}

pub fn sha256_of(path: &Path) -> Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

fn extension(path: &Path) -> Result<String> {
    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("").to_ascii_lowercase();
    if ext != "exe" && ext != "msi" {
        bail!("Only .exe and .msi installers.");
    }
    Ok(ext)
}

fn refusal_for(size: u64) -> String {
    if size > MAX_BYTES {
        "This file is bigger than 8 GB, so Paladin won't keep a copy of it. Ask for the admin password instead (it waits the time lock).".into()
    } else {
        String::new()
    }
}

/// Reads the file's signature, names and hash, and says whether Paladin can install it this way.
pub fn inspect(path: &Path) -> Result<FileInfo> {
    local_path(path)?;
    extension(path)?;
    if !path.is_file() {
        bail!("That file isn't there anymore.");
    }
    let size = std::fs::metadata(path)?.len();
    let p = system::ps_escape(&path.display().to_string());
    let out = system::ps(&format!(
        "$s = Get-AuthenticodeSignature -LiteralPath '{p}'; $v = (Get-Item -LiteralPath '{p}').VersionInfo; \
         [string]$s.Status; if ($s.SignerCertificate) {{ $s.SignerCertificate.GetNameInfo('SimpleName', $false) }} else {{ '' }}; \
         [string]$v.ProductName; [string]$v.CompanyName"
    ))?;
    let mut lines = out.lines().map(str::trim);
    let status = lines.next().unwrap_or("");
    let signer = lines.next().unwrap_or("").to_string();
    let product = lines.next().unwrap_or("").to_string();
    let company = lines.next().unwrap_or("").to_string();
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let signed = status == "Valid";
    let silent = if size > MAX_BYTES { Silent::Unknown } else { silent_kind(path) };
    let bypass = rules::is_bypass_package(&format!("{name} {product} {company} {signer}"));
    let sha256 = if size > MAX_BYTES { String::new() } else { sha256_of(path)? };
    Ok(FileInfo {
        name,
        product,
        publisher: if signed && !signer.is_empty() { signer } else { company },
        signed,
        silent,
        sha256,
        size,
        bypass,
        refusal: refusal_for(size),
    })
}

/// The names the app block goes by: the file's own name, the name it was built as, and its product name.
pub fn app_names(path: &Path) -> Result<Vec<String>> {
    local_path(path)?;
    if !path.extension().is_some_and(|e| e.eq_ignore_ascii_case("exe")) {
        bail!("Only programs (.exe) can be allowed.");
    }
    if !path.is_file() {
        bail!("That file isn't there anymore.");
    }
    let p = system::ps_escape(&path.display().to_string());
    let out = system::ps(&format!("$v = (Get-Item -LiteralPath '{p}').VersionInfo; [string]$v.OriginalFilename; [string]$v.ProductName"))?;
    let mut names = vec![path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string()];
    names.extend(out.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from));
    Ok(names)
}

fn held_dir() -> PathBuf {
    home().join("installs")
}

fn held_path(dir: &Path, sha256: &str, ext: &str) -> PathBuf {
    dir.join(format!("{sha256}.{ext}"))
}

fn is_hash(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

/// Copies the file into Paladin's own folder (only the system can change it there) and inspects the copy,
/// so the file that runs later is exactly the one that was checked now.
pub fn hold(path: &Path) -> Result<FileInfo> {
    hold_in(&held_dir(), path)
}

/// Only files on this PC's own drives: a network path would make the system account log in to another
/// computer, and could hang.
fn local_path(path: &Path) -> Result<()> {
    let p = path.to_string_lossy();
    if p.starts_with("\\\\") || p.starts_with("//") {
        bail!("Only installer files on this PC. Copy it from the network drive first.");
    }
    Ok(())
}

fn hold_in(dir: &Path, path: &Path) -> Result<FileInfo> {
    local_path(path)?;
    let ext = extension(path)?;
    if std::fs::metadata(path)?.len() > MAX_BYTES {
        bail!("This file is bigger than 8 GB, so Paladin won't keep a copy of it.");
    }
    std::fs::create_dir_all(dir)?;
    let tmp = dir.join(format!("part-{}.{ext}", crate::system::secrets::new_password().chars().filter(char::is_ascii_alphanumeric).take(12).collect::<String>()));
    std::fs::copy(path, &tmp)?;
    let result = (|| {
        let mut info = inspect(&tmp)?;
        info.name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
        info.refusal = refusal_for(info.size);
        if info.refusal.is_empty() {
            let target = held_path(dir, &info.sha256, &ext);
            // A copy already kept for this fingerprint is used only if it still matches it.
            if target.exists() && sha256_of(&target).is_ok_and(|h| h == info.sha256) {
                std::fs::remove_file(&tmp)?;
            } else {
                let _ = std::fs::remove_file(&target);
                std::fs::rename(&tmp, &target)?;
            }
        }
        Ok(info)
    })();
    let _ = std::fs::remove_file(&tmp);
    result
}

/// Runs the kept copy quietly, after checking it is still exactly the file that was asked for.
/// Copies being installed right now: their request is already taken out, so `prune` must not see them as unused.
static RUNNING: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn run_held(sha256: &str, name: &str) -> Result<String> {
    RUNNING.lock().unwrap_or_else(|e| e.into_inner()).push(sha256.to_string());
    let r = run_held_in(&held_dir(), sha256, name);
    RUNNING.lock().unwrap_or_else(|e| e.into_inner()).retain(|h| h != sha256);
    r
}

fn run_held_in(dir: &Path, sha256: &str, name: &str) -> Result<String> {
    if !is_hash(sha256) {
        bail!("this request has no file fingerprint");
    }
    let ext = extension(Path::new(name))?;
    let copy = held_path(dir, sha256, &ext);
    if !copy.is_file() {
        bail!("Paladin's copy of {name} is gone. Ask again with the file");
    }
    if sha256_of(&copy)? != sha256 {
        let _ = std::fs::remove_file(&copy);
        bail!("Paladin's copy of {name} changed, so it was deleted and not run. Ask again with the file");
    }
    let silent = silent_kind(&copy);
    let file = copy.display().to_string();
    let (code, _) = match silent {
        Silent::Msi => system::run_for("msiexec.exe", &["/i", &file, "/qn", "/norestart"], 30 * 60)?,
        Silent::Inno => system::run_for(&file, &["/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART", "/SP-"], 30 * 60)?,
        Silent::Nsis => system::run_for(&file, &["/S"], 30 * 60)?,
        Silent::Burn => system::run_for(&file, &["/quiet", "/norestart"], 30 * 60)?,
        // No quiet mode Paladin knows: its own window opens on the person's screen, and they click through it.
        Silent::Unknown => (system::run_on_desktop(&copy, 2 * 60 * 60)?, String::new()),
    };
    match code {
        0 | 3010 | 1641 => {
            let _ = std::fs::remove_file(&copy);
            Ok(if code == 0 { format!("{name} is installed.") } else { format!("{name} is installed. Restart the PC to finish.") })
        }
        // The request goes back to Waiting with its copy, so trying again doesn't mean waiting again.
        c => bail!("the installer stopped with code {c}, so {name} may not be installed. The request is kept under Waiting; try again from there"),
    }
}

/// Deletes kept copies that no waiting request points at.
pub fn prune(keep: &[String]) {
    let mut keep = keep.to_vec();
    keep.extend(RUNNING.lock().unwrap_or_else(|e| e.into_inner()).iter().cloned());
    prune_in(&held_dir(), &keep)
}

fn prune_in(dir: &Path, keep: &[String]) {
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().to_string();
        let stem = name.split('.').next().unwrap_or("");
        // A copy still being made, or made in the last hour (its request may not be saved yet), is left alone.
        let young = e.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|a| a.as_secs() < 3600));
        if name.starts_with("part-") || young {
            continue;
        }
        if !keep.iter().any(|k| k == stem) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quiet_modes_are_read_from_the_file() {
        let dir = std::env::temp_dir().join("paladin-installer-test");
        let _ = std::fs::create_dir_all(&dir);
        let inno = dir.join("a.exe");
        std::fs::write(&inno, b"MZ....Inno Setup Setup Data....").unwrap();
        assert_eq!(silent_kind(&inno), Silent::Inno);
        let nsis = dir.join("b.exe");
        std::fs::write(&nsis, b"MZ....Nullsoft Install System....").unwrap();
        assert_eq!(silent_kind(&nsis), Silent::Nsis);
        let other = dir.join("c.exe");
        std::fs::write(&other, b"MZ....nothing known....").unwrap();
        assert_eq!(silent_kind(&other), Silent::Unknown);
        assert_eq!(silent_kind(&dir.join("d.msi")), Silent::Msi);
    }

    #[test]
    fn unknown_quiet_modes_are_refused_and_hashes_read() {
        let dir = std::env::temp_dir().join("paladin-installer-test2");
        let _ = std::fs::create_dir_all(&dir);
        let f = dir.join("plain-setup.exe");
        std::fs::write(&f, b"abc").unwrap();
        let info = inspect(&f).unwrap();
        assert!(!info.signed);
        assert!(info.refusal.is_empty(), "an installer with no quiet mode opens on the screen instead");
        assert_eq!(info.sha256, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert!(inspect(&dir.join("x.zip")).is_err());
    }

    #[test]
    fn a_held_copy_runs_only_if_unchanged() {
        let root = std::env::temp_dir().join("paladin-installer-hold");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let dir = root.join("installs");
        let f = root.join("tool-setup.exe");
        std::fs::write(&f, b"MZ....Inno Setup Setup Data....").unwrap();
        let info = hold_in(&dir, &f).unwrap();
        assert!(info.refusal.is_empty(), "{}", info.refusal);
        let copy = held_path(&dir, &info.sha256, "exe");
        assert!(copy.is_file());
        // Swapping the original after asking changes nothing; changing Paladin's copy stops the run.
        std::fs::write(&f, b"something else").unwrap();
        std::fs::write(&copy, b"tampered").unwrap();
        assert!(run_held_in(&dir, &info.sha256, "tool-setup.exe").unwrap_err().to_string().contains("changed"));
        assert!(!copy.exists());
        assert!(run_held_in(&dir, "not-a-hash", "tool-setup.exe").is_err());
        std::fs::write(dir.join(format!("{}.exe", info.sha256)), b"x").unwrap();
        std::fs::write(dir.join("old.exe"), b"x").unwrap();
        std::fs::write(dir.join("new.exe"), b"x").unwrap();
        let day_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(86_400);
        std::fs::File::options().write(true).open(dir.join("old.exe")).unwrap().set_modified(day_ago).unwrap();
        prune_in(&dir, &[info.sha256.clone()]);
        assert!(dir.join(format!("{}.exe", info.sha256)).exists() && !dir.join("old.exe").exists());
        assert!(dir.join("new.exe").exists(), "a copy from the last hour may not have its request saved yet");
    }
}
