//! Whether a folder is safe to run as the system account: nothing in it, and nothing on the way to it, can
//! be changed by anyone but the system and administrators. Paladin only ever runs or registers programs as
//! the system from a folder that passes, so a standard user can't swap in their own code (a replaced
//! program, a planted DLL, a junction that points somewhere else).

use std::os::windows::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use anyhow::{bail, Result};
use windows_sys::Win32::Foundation::{LocalFree, HLOCAL};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    GetAce, ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};

const SYSTEM: &str = "S-1-5-18";
const ADMINS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

const FILE_WRITE_DATA: u32 = 0x2; // a folder: add a file
const FILE_APPEND_DATA: u32 = 0x4; // a folder: add a subfolder
const FILE_DELETE_CHILD: u32 = 0x40;
const DELETE: u32 = 0x1_0000;
const WRITE_DAC: u32 = 0x4_0000;
const WRITE_OWNER: u32 = 0x8_0000;
const GENERIC_ALL: u32 = 0x1000_0000;
const GENERIC_WRITE: u32 = 0x4000_0000;

/// Inside the folder: any way to change, add, remove or re-permission something.
const INSIDE: u32 = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL | GENERIC_WRITE;
/// A folder on the way to it: adding new things there is harmless, but renaming or replacing what's on the
/// path is not (`C:\` lets every user make folders, and that's fine).
const ON_THE_WAY: u32 = FILE_DELETE_CHILD | DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

const ACCESS_ALLOWED: u8 = 0;
const ACCESS_DENIED: u8 = 1;
const INHERIT_ONLY: u8 = 0x8;
const REPARSE_POINT: u32 = 0x400;
/// A program folder holds a few hundred files; far more means this isn't one.
const MAX_ENTRIES: usize = 5000;

/// A drive's root can't be deleted or renamed, so only what it lets others do to its children counts there.
fn on_the_way_mask(p: &Path) -> u32 {
    if p.parent().is_none() { ON_THE_WAY & !DELETE } else { ON_THE_WAY }
}

fn trusted_sid(sid: &str) -> bool {
    matches!(sid, SYSTEM | ADMINS | TRUSTED_INSTALLER)
}

fn wide(p: &Path) -> Vec<u16> {
    use std::os::windows::ffi::OsStrExt;
    p.as_os_str().encode_wide().chain(Some(0)).collect()
}

fn sid_text(sid: PSID) -> Option<String> {
    let mut text = std::ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut text) } == 0 {
        return None;
    }
    let mut len = 0;
    while unsafe { *text.add(len) } != 0 {
        len += 1;
    }
    let s = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len) });
    unsafe { LocalFree(text as HLOCAL) };
    Some(s)
}

/// Who besides the system and administrators can do any of `risky` to this file or folder, by its owner
/// and its permissions. Empty when nobody can.
fn untrusted_writers(path: &Path, risky: u32) -> Result<Vec<String>> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    let err = unsafe {
        GetNamedSecurityInfoW(
            wide(path).as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut dacl,
            std::ptr::null_mut(),
            &mut sd,
        )
    };
    if err != 0 {
        bail!("couldn't read the permissions of {} (error {err})", path.display());
    }
    let result = (|| {
        let mut who = Vec::new();
        // The owner can always change the permissions.
        match sid_text(owner) {
            Some(o) if trusted_sid(&o) => {}
            Some(o) => who.push(format!("owner {o}")),
            None => bail!("couldn't read the owner of {}", path.display()),
        }
        if dacl.is_null() {
            who.push("everyone (no permissions set)".into());
            return Ok(who);
        }
        let count = unsafe { (*dacl).AceCount };
        for i in 0..count as u32 {
            let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
            if unsafe { GetAce(dacl, i, &mut ace) } == 0 {
                bail!("couldn't read the permissions of {}", path.display());
            }
            let header = unsafe { &*(ace as *const ACE_HEADER) };
            if header.AceFlags & INHERIT_ONLY != 0 || header.AceType == ACCESS_DENIED {
                continue;
            }
            if header.AceType != ACCESS_ALLOWED {
                // A kind of permission Paladin doesn't read: not trusted.
                who.push(format!("an unusual permission (type {})", header.AceType));
                continue;
            }
            let allowed = unsafe { &*(ace as *const ACCESS_ALLOWED_ACE) };
            if allowed.Mask & risky == 0 {
                continue;
            }
            let sid = std::ptr::addr_of!(allowed.SidStart) as PSID;
            match sid_text(sid) {
                Some(s) if trusted_sid(&s) => {}
                Some(s) => who.push(s),
                None => who.push("an unreadable account".into()),
            }
        }
        Ok(who)
    })();
    unsafe { LocalFree(sd as HLOCAL) };
    result
}

/// Reparse points that keep the file's own content here: Windows' compressed files (WOF, CompactOS) and
/// deduplicated ones. Every other kind (junctions, symlinks, mount points, cloud placeholders, app links,
/// kinds Paladin doesn't know) can lead somewhere else, so it counts as a link.
const LOCAL_TAGS: [u32; 2] = [0x8000_0017, 0x8000_0013];

fn reparse_tag(path: &Path) -> Result<u32> {
    use windows_sys::Win32::Storage::FileSystem::{FindClose, FindFirstFileW, WIN32_FIND_DATAW};
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let h = unsafe { FindFirstFileW(wide(path).as_ptr(), &mut data) };
    if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        bail!("couldn't read what kind of link {} is", path.display());
    }
    unsafe { FindClose(h) };
    Ok(data.dwReserved0)
}

/// Whether this file or folder can lead somewhere else instead of being itself.
fn is_reparse(path: &Path) -> Result<bool> {
    if std::fs::symlink_metadata(path)?.file_attributes() & REPARSE_POINT == 0 {
        return Ok(false);
    }
    // A drive's root has no name of its own to look up, and can't be a link anyway.
    if path.parent().is_none() {
        return Ok(true);
    }
    Ok(!LOCAL_TAGS.contains(&reparse_tag(path)?))
}

fn check(path: &Path, risky: u32) -> Result<()> {
    if is_reparse(path)? {
        bail!("{} is a link to somewhere else", path.display());
    }
    let who = untrusted_writers(path, risky)?;
    if !who.is_empty() {
        bail!("{} can be changed by {}", path.display(), who.join(", "));
    }
    Ok(())
}

/// Ok when `dir` and everything in it can only be changed by the system and administrators, and nothing on
/// the way to it can be renamed or replaced by anyone else. The reason otherwise.
pub fn admin_only_tree(dir: &Path) -> Result<()> {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        bail!("{} isn't a plain full path", dir.display());
    }
    let text = dir.to_string_lossy();
    if text.starts_with(r"\\") {
        bail!("{} isn't on this PC's own drive", dir.display());
    }
    let mut on_the_way: Vec<PathBuf> = dir.ancestors().skip(1).map(Path::to_path_buf).collect();
    on_the_way.reverse();
    for p in &on_the_way {
        check(p, on_the_way_mask(p))?;
    }
    let mut seen = 0usize;
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        check(&d, INSIDE)?;
        for entry in std::fs::read_dir(&d)? {
            seen += 1;
            if seen > MAX_ENTRIES {
                bail!("{} holds too many files to check", dir.display());
            }
            let path = entry?.path();
            let meta = std::fs::symlink_metadata(&path)?;
            if is_reparse(&path)? {
                bail!("{} is a link to somewhere else", path.display());
            }
            if meta.is_dir() {
                stack.push(path);
            } else {
                check(&path, INSIDE)?;
            }
        }
    }
    Ok(())
}

/// Ok when nobody but the system and administrators can change this file or folder (or, when it doesn't
/// exist yet, make it), and nothing on the way to it can be renamed or replaced. Links don't count.
pub fn admin_only_path(path: &Path) -> Result<()> {
    if !path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        bail!("{} isn't a plain full path", path.display());
    }
    if path.to_string_lossy().starts_with(r"\\") {
        bail!("{} isn't on this PC's own drive", path.display());
    }
    let Some(existing) = path.ancestors().find(|p| p.exists()).map(Path::to_path_buf) else {
        bail!("{} is on no drive here", path.display());
    };
    let mut above: Vec<&Path> = existing.ancestors().skip(1).collect();
    above.reverse();
    for p in above {
        check(p, on_the_way_mask(p))?;
    }
    check(&existing, INSIDE)
}

/// `%SystemRoot%\x` with the variables filled in from this process's environment.
fn expand(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j) => {
                let name = &after[..j];
                out.push_str(&std::env::var(name).unwrap_or_else(|_| format!("%{name}%")));
                rest = &after[j + 1..];
            }
            None => {
                out.push_str(&rest[i..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

/// A PATH folder (or, when it's missing, the first folder above it that exists, where it could be made) must
/// not take new files from anyone else, and nothing above it may be swapped. A link counts when only
/// administrators can change the link and the folder it leads to passes too (Java's `javapath` is one).
fn path_dir_ok(dir: &Path, depth: u8) -> Result<()> {
    if depth > 4 {
        bail!("{} links on too many times", dir.display());
    }
    let Some(existing) = dir.ancestors().find(|p| p.exists()).map(Path::to_path_buf) else {
        bail!("no such drive");
    };
    let mut above: Vec<&Path> = existing.ancestors().skip(1).collect();
    above.reverse();
    for p in above {
        check(p, on_the_way_mask(p))?;
    }
    if is_reparse(&existing)? {
        let who = untrusted_writers(&existing, INSIDE)?;
        if !who.is_empty() {
            bail!("{} is a link that {} can change", existing.display(), who.join(", "));
        }
        let target = std::fs::canonicalize(&existing)?;
        let text = target.to_string_lossy();
        let plain = PathBuf::from(text.strip_prefix(r"\\?\").unwrap_or(&text));
        return path_dir_ok(&plain, depth + 1);
    }
    check(&existing, INSIDE)
}

/// Folders in the system-wide PATH where a standard user could put a DLL. A program running as the system
/// looks there for any DLL it doesn't find in its own folder, so one of these would let them run code as
/// the system. A folder that doesn't exist counts when a standard user could create it.
pub fn writable_system_path_dirs() -> Vec<String> {
    use winreg::enums::HKEY_LOCAL_MACHINE;
    let path: String = match winreg::RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment")
        .and_then(|k| k.get_value("Path"))
    {
        Ok(p) => p,
        // Not knowing is not the same as safe.
        Err(e) => return vec![format!("the system PATH couldn't be read ({e})")],
    };
    let mut bad = Vec::new();
    for entry in path.split(';').map(|e| e.trim().trim_matches('"').trim()).filter(|e| !e.is_empty()) {
        let dir = PathBuf::from(expand(entry));
        if !dir.is_absolute() {
            bad.push(format!("{entry} (not a full path)"));
            continue;
        }
        if let Err(e) = path_dir_ok(&dir, 0) {
            bad.push(format!("{entry} ({e:#})"));
        }
    }
    bad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_own_folder_is_trusted_and_a_user_folder_is_not() {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        // A small Windows folder that only the system and TrustedInstaller can change.
        assert!(admin_only_tree(&Path::new(&windir).join("System32").join("drivers").join("etc")).is_ok());
        let mine = std::env::temp_dir().join(format!("paladin-trust-{}", std::process::id()));
        std::fs::create_dir_all(&mine).unwrap();
        let r = admin_only_tree(&mine);
        let file = admin_only_path(&mine.join("a.txt"));
        let _ = std::fs::remove_dir_all(&mine);
        assert!(r.is_err(), "a folder the user made must not pass");
        assert!(file.is_err(), "a file that could be made in the user's folder must not pass");
        let sys = Path::new(&windir).join("System32");
        assert!(admin_only_path(&sys.join("no-such-file-paladin.txt")).is_ok(), "nobody else can make a file in System32");
        assert!(admin_only_path(Path::new(r"C:\Windows\..\Users")).is_err());
    }

    /// `PALADIN_TRUST_PATH=<folder> cargo test check_a_folder -- --ignored --nocapture`
    #[test]
    #[ignore = "checks the folder named in PALADIN_TRUST_PATH"]
    fn check_a_folder() {
        let p = std::env::var("PALADIN_TRUST_PATH").unwrap();
        println!("{p}: {:?}", admin_only_tree(Path::new(&p)).map_err(|e| e.to_string()));
    }

    #[test]
    #[ignore = "reads this PC's system PATH"]
    fn system_path_here() {
        println!("writable PATH folders: {:?}", writable_system_path_dirs());
    }

    #[test]
    fn variables_are_filled_in() {
        // Only this test reads this variable.
        unsafe { std::env::set_var("PALADIN_TEST_DIR", r"C:\x") };
        assert_eq!(expand(r"%PALADIN_TEST_DIR%\bin"), r"C:\x\bin");
        assert_eq!(expand(r"%NO_SUCH_VAR_PALADIN%\a"), r"%NO_SUCH_VAR_PALADIN%\a");
        assert_eq!(expand("50%"), "50%");
    }

    #[test]
    fn relative_and_network_paths_are_refused() {
        assert!(admin_only_tree(Path::new(r"Windows\System32")).is_err());
        assert!(admin_only_tree(Path::new(r"\\server\share\app")).is_err());
        assert!(admin_only_tree(Path::new(r"C:\Windows\..\Users")).is_err());
    }
}
