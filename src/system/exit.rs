//! The safe exit. On a locked PC the person is a standard user and only Paladin's service hands out admin,
//! so a broken service (a bad update, a damaged disk) would leave them stuck for good. A scheduled task
//! runs `assets/safe-exit.ps1` every hour as the system: when the service has been broken for the whole
//! time lock, and for many hours of the PC being on, it makes the locked account an administrator again.
//! It uses only Windows' own PowerShell and files in Paladin's admin-only folder, so it works when nothing
//! of Paladin's program does. Once the service works again it takes admin away and signs the person out.

use std::io::Write;
use std::path::PathBuf;

use anyhow::{bail, Result};

use crate::clock::DAY;
use crate::service::state::{home, Mode, State};
use crate::system;

pub const TASK: &str = "Paladin safe exit";
const SCRIPT: &str = include_str!("../../assets/safe-exit.ps1");
/// Hours of the PC being on, with the service broken all along, before the exit opens (at most).
const SEEN: i64 = DAY;

fn file(name: &str) -> PathBuf {
    home().join(name)
}

/// What the exit waits for, given the time lock: the whole lock by the clock (a day at least, like the
/// admin password), and as many hours of the PC on with the service broken, up to a day of them.
pub fn waits(delay: i64) -> (i64, i64) {
    let wait = delay.max(DAY);
    (wait, wait.min(SEEN))
}

/// Written after every round that finished: the script's sign that the service works is this file's write
/// time. It's written in place, so a full disk can't stop it (a new file would need room).
pub fn heartbeat(now: i64) {
    static FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    let r = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(file("alive"))
        .and_then(|mut f| f.write_all(format!("{now:020}").as_bytes()));
    // Said once, not every minute.
    match r {
        Err(e) if !FAILED.swap(true, std::sync::atomic::Ordering::Relaxed) => {
            crate::service::tick::log(&format!("the safe exit's sign that Paladin works couldn't be written: {e}"))
        }
        Ok(()) => FAILED.store(false, std::sync::atomic::Ordering::Relaxed),
        _ => {}
    }
}

fn write_if_changed(path: &std::path::Path, text: &str) -> Result<()> {
    if std::fs::read_to_string(path).ok().as_deref() != Some(text) {
        crate::service::state::write_safely(path, text.as_bytes())?;
    }
    Ok(())
}

/// Keeps the exit ready on a locked PC, and switched off otherwise. The first part says whether the exit
/// was used while the service was down (that note is cleared, so the caller must take admin back whatever
/// the second part says); the second is whether keeping it ready worked.
pub fn ensure(s: &State) -> (bool, Result<()>) {
    let used = file("exit-used").exists();
    if used {
        let _ = std::fs::remove_file(file("exit-used"));
    }
    (used, keep_ready(s))
}

fn keep_ready(s: &State) -> Result<()> {
    if s.mode != Mode::User || s.lock_sid.is_empty() || s.retired {
        let _ = std::fs::remove_file(file("exit.json"));
        return Ok(());
    }
    write_if_changed(&file("exit.ps1"), SCRIPT)?;
    let (wait, seen) = waits(s.delay());
    let cfg = serde_json::json!({ "sid": s.lock_sid, "wait": wait, "seen": seen }).to_string();
    write_if_changed(&file("exit.json"), &cfg)?;
    if !task_ok() {
        register()?;
    }
    Ok(())
}

/// A sign-out that has to happen even if the service restarts before it's due: (account, when).
pub fn sign_out_later(sid: &str, at: i64) {
    let _ = std::fs::write(file("signout-due"), format!("{at} {sid}"));
}

/// The account to sign out now, if one is due (the note is cleared).
pub fn sign_out_due(now: i64) -> Option<String> {
    let text = std::fs::read_to_string(file("signout-due")).ok()?;
    let (at, sid) = text.trim().split_once(' ')?;
    if at.parse::<i64>().ok()? > now {
        return None;
    }
    let _ = std::fs::remove_file(file("signout-due"));
    Some(sid.to_string())
}

fn action_args() -> String {
    format!("-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"", file("exit.ps1").display())
}

/// The task is there exactly as Paladin made it: its one action, as the system, switched on, both triggers.
/// A task with this name made by anyone else, or changed since, doesn't count.
fn task_ok() -> bool {
    let ps = format!(
        r#"$t = Get-ScheduledTask -TaskPath '\' -TaskName '{TASK}' -ErrorAction SilentlyContinue
if (-not $t) {{ 'missing'; return }}
$a = @($t.Actions)
$ok = ($a.Count -eq 1) -and ($a[0].Execute -eq "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe") -and ($a[0].Arguments -eq '{}') -and (@('SYSTEM', 'NT AUTHORITY\SYSTEM', 'S-1-5-18') -contains $t.Principal.UserId) -and ($t.State -ne 'Disabled') -and $t.Settings.Enabled -and (@($t.Triggers).Count -eq 2)
if ($ok) {{ 'ok' }} else {{ 'changed' }}"#,
        system::ps_escape(&action_args())
    );
    system::ps(&ps).is_ok_and(|out| out.trim() == "ok")
}

fn register() -> Result<()> {
    // Batteries allowed: a laptop must reach its exit too. Hourly, and at start, for as long as Windows runs.
    let ps = format!(
        r#"$a = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument '{}'
$hourly = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(5) -RepetitionInterval (New-TimeSpan -Hours 1)
$start = New-ScheduledTaskTrigger -AtStartup
$start.Delay = 'PT25M'
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Minutes 10) -MultipleInstances IgnoreNew
$p = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
Unregister-ScheduledTask -TaskName '{TASK}' -Confirm:$false -ErrorAction SilentlyContinue
Register-ScheduledTask -TaskPath '\' -TaskName '{TASK}' -Action $a -Trigger $hourly, $start -Settings $set -Principal $p -Force | Out-Null"#,
        system::ps_escape(&action_args())
    );
    system::ps(&ps)?;
    if !task_ok() {
        bail!("the safe exit's task didn't register as it should");
    }
    Ok(())
}

/// What the exit's last run found, for `paladin doctor`: (ok, words). The script writes the PC's own clock,
/// so that's the clock it's read against.
pub fn last_run() -> (bool, String) {
    let now = chrono::Utc::now().timestamp();
    let Ok(text) = std::fs::read_to_string(file("exit-last.txt")) else {
        return (false, "safe exit: hasn't run yet".into());
    };
    let (at, what) = text.trim().split_once(' ').unwrap_or(("0", text.trim()));
    let ago = at.parse::<i64>().map(|t| crate::clock::left((now - t).max(0))).unwrap_or_default();
    // It runs every hour; much longer means the task isn't running.
    let fresh = at.parse::<i64>().is_ok_and(|t| now - t < 3 * 3600);
    (fresh && !what.starts_with("error"), format!("safe exit: {what}, {ago} ago"))
}

/// Takes the exit away: for Remove, when nothing is locked any more.
pub fn remove() {
    let _ = system::run_for("schtasks.exe", &["/delete", "/tn", TASK, "/f"], 30);
    for name in ["exit.ps1", "exit.json", "exit-track.json", "exit-used", "exit-last.txt", "signout-due", "alive"] {
        let _ = std::fs::remove_file(file(name));
        let _ = std::fs::remove_file(file(&format!("{name}.bak")));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exit_waits_the_lock_and_hours_of_use() {
        assert_eq!(waits(2 * 3600), (DAY, DAY));
        assert_eq!(waits(7 * DAY), (7 * DAY, DAY));
    }

    #[test]
    fn the_script_names_what_the_service_writes() {
        for name in ["exit.json", "exit-track.json", "exit-used", "exit-last.txt", "alive", "'Paladin'", "S-1-5-32-544", "LastWriteTimeUtc"] {
            assert!(SCRIPT.contains(name), "{name}");
        }
    }
}
