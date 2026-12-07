//! FanControl needs admin to reach the fan chips. After the lock, its own background service does that part
//! as the system, and the window runs as the person and talks to it. Paladin registers that service the way
//! FanControl's own settings would, but only from a FanControl folder nobody but administrators can change.

use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};

use crate::system::{self, trust};

pub const SERVICE: &str = "FanControl.Service";

/// FanControl's folder under Program Files, when it's installed there.
pub fn dir() -> Option<PathBuf> {
    ["ProgramFiles(x86)", "ProgramFiles"]
        .iter()
        .filter_map(std::env::var_os)
        .map(|base| PathBuf::from(base).join("FanControl"))
        .find(|d| d.join("FanControl.Service.exe").is_file())
}

fn sc(args: &[&str]) -> Result<(i32, String)> {
    system::run_for("sc.exe", args, 60)
}

pub fn installed() -> bool {
    sc(&["query", SERVICE]).is_ok_and(|(code, _)| code == 0)
}

const SERVICE_SDDL: &str = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

fn binary(dir: &std::path::Path) -> String {
    format!("\"{}\"", dir.join("FanControl.Service.exe").display())
}

fn delete_service() -> Result<()> {
    let _ = sc(&["stop", SERVICE]);
    let (code, text) = sc(&["delete", SERVICE])?;
    // 1072: already marked for deletion.
    if code != 0 && code != 1072 {
        bail!("sc.exe couldn't remove FanControl's old service (code {code}): {}", text.trim());
    }
    // A service marked for deletion lingers until its last handle closes.
    for _ in 0..40 {
        if !installed() {
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
    bail!("FanControl's old service is still being removed. Try again in a minute.")
}

/// Switches FanControl's service off when what made it safe stopped holding: its folder or a system PATH
/// folder became changeable by a standard user, or the service no longer runs the checked program as the
/// system. Says what it did, or None when all is well (or there's no such service).
pub fn guard() -> Option<String> {
    if !installed() {
        return None;
    }
    let why = match dir() {
        None => Some("FanControl's folder is gone".to_string()),
        Some(d) => trust::admin_only_tree(&d)
            .err()
            .map(|e| format!("{e:#}"))
            .or_else(|| {
                let open = trust::writable_system_path_dirs();
                (!open.is_empty()).then(|| format!("these system PATH folders can take a planted DLL: {}", open.join("; ")))
            })
            .or_else(|| {
                let (_, qc) = sc(&["qc", SERVICE]).unwrap_or_default();
                let points_home = qc.lines().any(|l| l.contains("BINARY_PATH_NAME") && l.trim_end().ends_with(&binary(&d)));
                let as_system = qc.lines().any(|l| l.contains("SERVICE_START_NAME") && l.trim_end().ends_with("LocalSystem"));
                (!(points_home && as_system)).then(|| "it no longer runs FanControl's own program as the system".to_string())
            }),
    }?;
    let _ = sc(&["stop", SERVICE]);
    let _ = sc(&["config", SERVICE, "start=", "disabled"]);
    Some(format!("FanControl's service was switched off: {why}. Paladin sets it up again by itself once that's fixed."))
}

/// Paladin sets FanControl's service up by itself whenever FanControl is installed and its service isn't,
/// or was switched off and is safe again. Says what happened, or None when there was nothing to do.
pub fn auto() -> Option<String> {
    dir()?;
    if installed() && !sc(&["qc", SERVICE]).is_ok_and(|(_, t)| t.contains("DISABLED")) {
        return None;
    }
    Some(match install() {
        Ok(m) => m,
        Err(e) => format!("FanControl's service wasn't set up: {e:#}"),
    })
}

pub fn install() -> Result<String> {
    let dir = dir().ok_or_else(|| anyhow!("FanControl isn't installed under Program Files. Install it with its installer (winget: Rem0o.FanControl) first."))?;
    trust::admin_only_tree(&dir).map_err(|e| {
        anyhow!("FanControl's folder isn't safe to run as the system, so its service wasn't set up: {e:#}. Reinstall FanControl with its installer.")
    })?;
    let open = trust::writable_system_path_dirs();
    if !open.is_empty() {
        bail!(
            "FanControl's service would run as the system, and these folders in the system PATH let a standard user plant a DLL it could load: {}. Fix their permissions (or take them out of PATH) first.",
            open.join("; ")
        );
    }
    let bin = binary(&dir);
    if installed() {
        // One that's already there may carry settings or permissions someone else chose (a standard user
        // allowed to repoint it, say), so it's made again from nothing.
        delete_service()?;
    }
    let (code, text) = sc(&[
        "create", SERVICE, "binPath=", &bin, "DisplayName=", "FanControl Service", "type=", "own", "start=", "auto", "obj=", "LocalSystem", "error=", "normal",
    ])?;
    if code != 0 {
        bail!("sc.exe couldn't set up FanControl's service (code {code}): {}", text.trim());
    }
    // Windows' default for a new service, stated outright: only the system and administrators can change,
    // start or stop it; signed-in users can only look.
    let (code, text) = sc(&["sdset", SERVICE, SERVICE_SDDL])?;
    if code != 0 {
        let _ = delete_service();
        bail!("couldn't set who may change FanControl's service (code {code}): {}", text.trim());
    }
    let _ = sc(&["description", SERVICE, "FanControl background service"]);
    let _ = sc(&["failure", SERVICE, "reset=", "3600", "actions=", "restart/60000/restart/300000/restart/600000"]);
    let (code, text) = sc(&["start", SERVICE])?;
    // 1056: it was already running.
    if code != 0 && code != 1056 {
        bail!("FanControl's service is set up but didn't start (code {code}): {}", text.trim());
    }
    Ok("FanControl's service is set up and running. Open FanControl as usual: it reaches the fans through the service, without admin.".into())
}

/// Biggest configuration taken; FanControl's own are a few dozen KB.
pub const MAX_CONFIG: usize = 256 * 1024;
const CONFIG: &str = "userConfig.json";
/// What a FanControl configuration holds at the top. Anything else isn't one.
const TOP_KEYS: [&str; 4] = ["__VERSION__", "FanControl", "Sensors", "MainWindow"];

/// Why this text isn't a FanControl configuration, or None.
pub fn config_refusal(text: &str) -> Option<String> {
    if text.len() > MAX_CONFIG {
        return Some("That's far bigger than a FanControl configuration.".into());
    }
    let v: serde_json::Value = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(v) => v,
        Err(e) => return Some(format!("That isn't valid JSON: {e}.")),
    };
    let Some(o) = v.as_object() else { return Some("A FanControl configuration is one JSON object.".into()) };
    if !o.get("FanControl").is_some_and(|f| f.is_object()) {
        return Some("That isn't a FanControl configuration (it has no \"FanControl\" section).".into());
    }
    if let Some(k) = o.keys().find(|k| !TOP_KEYS.contains(&k.as_str())) {
        return Some(format!("That isn't a FanControl configuration (it has a \"{k}\" section)."));
    }
    deep_refusal(&v, 0)
}

const MAX_DEPTH: usize = 24;
/// Endings of files a program might open or run.
const FILE_ENDINGS: [&str; 12] = [".dll", ".exe", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".json", ".sensor", ".sys", ".msi", ".lnk"];

/// FanControl reads the configuration as the system, so nothing in it may name a type to build (`$type`
/// makes some JSON readers create any class) or a file or folder to open. FanControl's own configurations
/// hold neither: sensors are named like `/lpc/nct6687d/fan/0`.
fn deep_refusal(v: &serde_json::Value, depth: usize) -> Option<String> {
    if depth > MAX_DEPTH {
        return Some("That configuration is nested far deeper than FanControl's own.".into());
    }
    match v {
        serde_json::Value::Object(o) => o.iter().find_map(|(k, x)| {
            if k.starts_with('$') {
                Some(format!("A FanControl configuration can't hold \"{k}\": it could make FanControl build something other than settings."))
            } else {
                deep_refusal(x, depth + 1)
            }
        }),
        serde_json::Value::Array(a) => a.iter().find_map(|x| deep_refusal(x, depth + 1)),
        serde_json::Value::String(t) => {
            let lower = t.to_ascii_lowercase();
            let drive = lower.as_bytes().windows(3).any(|w| w[0].is_ascii_alphabetic() && w[1] == b':' && (w[2] == b'\\' || w[2] == b'/'));
            let file = FILE_ENDINGS.iter().any(|e| lower.ends_with(e));
            (t.contains('\\') || drive || file)
                .then(|| format!("A FanControl configuration can't name a file or folder (\"{}\").", t.chars().take(80).collect::<String>()))
        }
        _ => None,
    }
}

/// Puts a new configuration in place of FanControl's own, keeping the old one under Backups, and restarts
/// FanControl's service so it's read. FanControl's folder is checked first: Paladin writes there as the
/// system, so a folder someone else can change (or a link inside it) would let them aim that write anywhere.
pub fn set_config(text: &str) -> Result<String> {
    write_config(text, true)
}

/// Said when FanControl had to be closed: the `paladin` command starts it again as the person.
pub const REOPEN: &str = "FanControl was closed so it couldn't write over the new configuration.";

fn write_config(text: &str, keep_old: bool) -> Result<String> {
    if let Some(why) = config_refusal(text) {
        bail!("{why}");
    }
    let dir = dir().ok_or_else(|| anyhow!("FanControl isn't installed under Program Files."))?;
    trust::admin_only_tree(&dir).map_err(|e| anyhow!("FanControl's folder isn't safe to write as the system: {e:#}. Reinstall FanControl with its installer."))?;
    let configs = dir.join("Configurations");
    let backups = configs.join("Backups");
    std::fs::create_dir_all(&backups)?;
    let current = configs.join(CONFIG);
    let mut kept = String::new();
    if keep_old && current.is_file() {
        let b = backups.join(format!("userConfig-paladin-{}.json", crate::clock::now()));
        std::fs::copy(&current, &b)?;
        prune_backups(&backups);
        kept = format!(" The old one is kept as Backups\\{}.", b.file_name().and_then(|n| n.to_str()).unwrap_or_default());
    }
    let service = installed();
    if service {
        let _ = sc(&["stop", SERVICE]);
        for _ in 0..20 {
            if sc(&["query", SERVICE]).is_ok_and(|(_, t)| t.contains("STOPPED")) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
    }
    // FanControl running as the full app keeps its configuration in memory and saves it on the way out, over
    // the new one. Closed hard, it saves nothing.
    let closed = system::run_for("taskkill.exe", &["/IM", "FanControl.exe", "/F"], 30).is_ok_and(|(code, _)| code == 0);
    let part = configs.join("userConfig.paladin-part");
    std::fs::write(&part, text.trim_start_matches('\u{feff}'))?;
    std::fs::rename(&part, &current)?;
    if service {
        let _ = sc(&["start", SERVICE]);
    }
    let mut msg = format!("FanControl's configuration is replaced{}.{kept}", if service { " and its service restarted" } else { "" });
    if closed {
        msg = format!("{msg} {REOPEN}");
    }
    Ok(msg)
}

/// Paladin's backups kept; older ones go, so they can't pile up.
const KEEP_BACKUPS: usize = 10;

fn paladin_backups(backups: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut list: Vec<std::path::PathBuf> = std::fs::read_dir(backups).map(|r| r.filter_map(|e| e.ok()).map(|e| e.path()).collect()).unwrap_or_default();
    list.retain(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("userConfig-paladin-")));
    list.sort();
    list
}

fn prune_backups(backups: &std::path::Path) {
    let list = paladin_backups(backups);
    for old in list.iter().take(list.len().saturating_sub(KEEP_BACKUPS)) {
        let _ = std::fs::remove_file(old);
    }
}

/// Puts back the configuration Paladin last replaced.
pub fn undo_config() -> Result<String> {
    let dir = dir().ok_or_else(|| anyhow!("FanControl isn't installed under Program Files."))?;
    trust::admin_only_tree(&dir).map_err(|e| anyhow!("FanControl's folder isn't safe to write as the system: {e:#}."))?;
    let backups = dir.join("Configurations").join("Backups");
    let last = paladin_backups(&backups).pop().ok_or_else(|| anyhow!("There's no configuration Paladin replaced to go back to."))?;
    let text = std::fs::read_to_string(&last)?;
    let msg = write_config(&text, false)?;
    std::fs::remove_file(&last)?;
    Ok(format!("Went back to the configuration from before Paladin's last change. {msg}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_fancontrol_configurations_are_taken() {
        let ok = r#"{"__VERSION__":"285","FanControl":{"Controls":[],"FanCurves":[]},"Sensors":{},"MainWindow":{}}"#;
        assert_eq!(config_refusal(ok), None);
        assert_eq!(config_refusal(&format!("\u{feff}{ok}")), None);
        assert!(config_refusal("not json").is_some());
        assert!(config_refusal("[1,2]").is_some());
        assert!(config_refusal(r#"{"Sensors":{}}"#).is_some());
        assert!(config_refusal(r#"{"FanControl":{},"Extra":1}"#).is_some());
        assert!(config_refusal(&format!(r#"{{"FanControl":{{"x":"{}"}}}}"#, "a".repeat(MAX_CONFIG))).is_some());
        // Nested: types to build, files and folders.
        assert!(config_refusal(r#"{"FanControl":{"Controls":[{"$type":"System.Windows.Data.ObjectDataProvider"}]}}"#).is_some());
        assert!(config_refusal(r#"{"FanControl":{"CustomSensors":[{"FileFullName":"C:\\Users\\Public\\a.sensor"}]}}"#).is_some());
        assert!(config_refusal(r#"{"FanControl":{"x":"c:/programdata/paladin/state.json"}}"#).is_some());
        assert!(config_refusal(r#"{"FanControl":{"x":"\\\\server\\share"}}"#).is_some());
        assert!(config_refusal(r#"{"FanControl":{"x":"evil.dll"}}"#).is_some());
        // FanControl's own sensor names pass.
        assert_eq!(config_refusal(r#"{"FanControl":{"Controls":[{"Identifier":"/lpc/nct6687d/control/0","Name":"CPU fan","Value":50.5}]}}"#), None);
        let deep = format!(r#"{{"FanControl":{}1{}}}"#, "[".repeat(40), "]".repeat(40));
        assert!(config_refusal(&deep).is_some());
    }
}
