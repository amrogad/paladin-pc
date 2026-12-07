use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Context, Result};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPT_INTEGER_BLOB};

use crate::service::state::{backup_of, home, write_safely};

/// Encrypts with DPAPI for the account running Paladin. As a service that is SYSTEM, so no user can read it back.
pub fn protect(plain: &[u8]) -> Result<Vec<u8>> {
    dpapi(plain, true)
}

pub fn unprotect(blob: &[u8]) -> Result<Vec<u8>> {
    dpapi(blob, false)
}

fn dpapi(data: &[u8], encrypt: bool) -> Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
    let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
    let ok = unsafe {
        if encrypt {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), 0, &mut out)
        }
    };
    if ok == 0 {
        return Err(anyhow!("DPAPI {} failed: {}", if encrypt { "encrypt" } else { "decrypt" }, std::io::Error::last_os_error()));
    }
    let bytes = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec() };
    unsafe { LocalFree(out.pbData as HLOCAL) };
    Ok(bytes)
}

fn path() -> PathBuf {
    home().join("secrets.json")
}

fn load_from(path: &Path) -> Result<BTreeMap<String, String>> {
    match fs::read_to_string(path) {
        Ok(t) => match serde_json::from_str(t.trim_start_matches('\u{feff}')) {
            Ok(all) => Ok(all),
            // A damaged file must not lock every secret away: the backup copy is written right after it.
            Err(e) => match fs::read_to_string(backup_of(path)) {
                Ok(b) => Ok(serde_json::from_str(b.trim_start_matches('\u{feff}'))?),
                Err(_) => Err(e.into()),
            },
        },
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(e.into()),
    }
}

pub fn get(name: &str) -> Result<Option<String>> {
    get_from(&path(), name)
}

/// Reads one value from a secrets file in the antip/Paladin format: name -> base64 DPAPI blob.
pub fn get_from(file: &Path, name: &str) -> Result<Option<String>> {
    let all = load_from(file)?;
    let Some(b64) = all.get(name) else { return Ok(None) };
    let blob = STANDARD.decode(b64.trim()).context("secret is not base64")?;
    Ok(Some(String::from_utf8(unprotect(&blob)?)?))
}

/// One writer at a time, so two saves can't each drop the other's value.
static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn set(name: &str, value: &str) -> Result<()> {
    let _one = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    let file = path();
    let mut all = load_from(&file)?;
    all.insert(name.to_string(), STANDARD.encode(protect(value.as_bytes())?));
    write_safely(&file, &serde_json::to_vec_pretty(&all)?)
}

/// Makes the backup copy for a secrets file written before backups existed.
pub fn ensure_backup() -> Result<()> {
    let file = path();
    if file.exists() && !backup_of(&file).exists() {
        let all = load_from(&file)?;
        write_safely(&file, &serde_json::to_vec_pretty(&all)?)?;
    }
    Ok(())
}

pub fn new_password() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+=?@";
    let mut bytes = [0u8; 32];
    getrandom(&mut bytes);
    let tail: String = bytes.iter().map(|b| CHARS[*b as usize % CHARS.len()] as char).collect();
    format!("Aa1!{tail}")
}

fn getrandom(buf: &mut [u8]) {
    rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(buf).expect("random bytes");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let blob = protect(b"hello").unwrap();
        assert_ne!(blob, b"hello");
        assert_eq!(unprotect(&blob).unwrap(), b"hello");
    }

    #[test]
    fn passwords_are_strong() {
        let a = new_password();
        assert_eq!(a.len(), 36);
        assert_ne!(a, new_password());
    }
}
