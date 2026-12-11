//! Installing Paladin, taking over from the older PowerShell blocker, and retiring.

use std::path::{Path, PathBuf};

use anyhow::{bail, Context, Result};
use serde_json::Value;

use crate::system::secrets;
use crate::service::state::{home, Kind, Mode, Request, State};
use crate::system::{self, run};
use crate::service::tick::log;

pub const SERVICE: &str = "Paladin";
const STEPS: u32 = 6;

/// One line per stage, "[n/6] what", so the installer window can show how far along it is.
fn step(n: u32, what: &str) {
    use std::io::Write;
    println!("[{n}/{STEPS}] {what}");
    let _ = std::io::stdout().flush();
}
const OLD_HOME: &str = r"C:\ProgramData\antip";

pub fn install_dir() -> PathBuf {
    PathBuf::from(r"C:\Program Files\Paladin")
}

fn copy_retrying(from: &Path, to: &Path) -> Result<()> {
    let mut tries = 0;
    loop {
        match std::fs::copy(from, to) {
            Ok(_) => return Ok(()),
            Err(_) if tries < 15 => {
                tries += 1;
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
            Err(e) => return Err(e).with_context(|| format!("copying to {}", to.display())),
        }
    }
}

/// Puts `new` in place of `target`. A running program can be renamed but not overwritten, so the old file
/// moves aside first (`.old`); it stays there until the next update.
fn swap_in(new: &Path, target: &Path) -> Result<()> {
    let old = target.with_extension("old.exe");
    let _ = std::fs::remove_file(&old);
    if target.exists() {
        std::fs::rename(target, &old).with_context(|| format!("moving the old {} aside", target.display()))?;
    }
    if let Err(e) = std::fs::rename(new, target) {
        let _ = std::fs::rename(&old, target);
        return Err(e).context("putting the new version in place");
    }
    Ok(())
}

fn rename_retrying(from: &Path, to: &Path) -> bool {
    for _ in 0..15 {
        if std::fs::rename(from, to).is_ok() {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    false
}

fn stop_service() {
    let _ = run("sc.exe", &["stop", SERVICE]);
    for _ in 0..30 {
        if run("sc.exe", &["query", SERVICE]).is_ok_and(|(_, t)| t.contains("STOPPED") || t.contains("1060")) {
            return;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    // Stuck in a slow check: the process is ended so the update can go on.
    let _ = run("taskkill.exe", &["/F", "/FI", "SERVICES eq Paladin"]);
    std::thread::sleep(std::time::Duration::from_secs(2));
}

/// True once the service answers on its pipe.
fn answers(seconds: u64) -> bool {
    for _ in 0..seconds / 2 {
        if crate::service::ipc::ask("status", "").is_ok_and(|r| !r.is_empty()) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
    }
    false
}

/// Run elevated: copies the program, locks down its folder, registers and starts the service.
/// An update never leaves the PC without its filter: the new version is copied whole before anything stops,
/// and if it doesn't start and answer, the old one goes back.
pub fn install() -> Result<String> {
    let me = std::env::current_exe()?;
    let dir = install_dir();
    std::fs::create_dir_all(&dir)?;
    let target = dir.join("paladin.exe");
    let updating = target.exists() && me != target;
    if me != target {
        step(1, "Copying Paladin");
        let staged = dir.join("paladin.new.exe");
        copy_retrying(&me, &staged)?;
        let (code, out) = run(&staged.display().to_string(), &["version"])?;
        if code != 0 || !out.starts_with("paladin ") {
            let _ = std::fs::remove_file(&staged);
            bail!("the new copy didn't run, so nothing was changed");
        }
        step(2, "Stopping the running copy");
        stop_service();
        if let Err(e) = swap_in(&staged, &target) {
            let _ = run("sc.exe", &["start", SERVICE]);
            return Err(e);
        }
    }
    let result = finish_install(&dir, &target, &me);
    if updating && result.is_ok() {
        step(6, "Checking protection is running");
    }
    if updating && (result.is_err() || !answers(90)) {
        // Put the old version back and start it, so Edge and DNS keep working.
        stop_service();
        let old = target.with_extension("old.exe");
        let restored = old.exists() && {
            let failed = target.with_extension("failed.exe");
            let _ = std::fs::remove_file(&failed);
            // The bad exe can stay locked for a moment after its service stops.
            rename_retrying(&target, &failed) && rename_retrying(&old, &target)
        };
        let _ = run("sc.exe", &["start", SERVICE]);
        let why = match result {
            Err(e) => format!("{e:#}"),
            Ok(_) => "it didn't answer within 90 seconds".into(),
        };
        if restored && answers(60) {
            bail!("The new version didn't start ({why}), so the old one is back and running. Nothing else changed.");
        }
        bail!(
            "The new version didn't start ({why}), and the old one {}. Edge may have no internet until this is fixed: run setup again from an administrator window.",
            if restored { "is back but isn't answering" } else { "couldn't be put back" }
        );
    }
    result
}

fn finish_install(dir: &Path, target: &Path, me: &Path) -> Result<String> {
    step(3, "Adding Paladin to Start");
    let window = me.with_file_name("paladin-app.exe");
    if window.exists() && window != dir.join("paladin-app.exe") {
        // The window may be open; it can be moved aside but not overwritten.
        let staged = dir.join("paladin-app.new.exe");
        if copy_retrying(&window, &staged).is_ok() {
            let _ = swap_in(&staged, &dir.join("paladin-app.exe"));
        }
        let _ = system::ps(&format!(
            r#"$s = (New-Object -ComObject WScript.Shell).CreateShortcut("$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Paladin.lnk"); $s.TargetPath = '{}'; $s.Save()"#,
            dir.join("paladin-app.exe").display()
        ));
    }
    // Paladin starts by the clock at sign-in, so its status is one click away.
    let _ = run(
        "reg.exe",
        &["add", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Paladin", "/d", &format!("\"{}\" --background", dir.join("paladin-app.exe").display()), "/f"],
    );
    let app = dir.join("paladin-app.exe").display().to_string();
    // Apps & features lists Paladin; uninstalling there works while Paladin is paused, like Remove in the app.
    let uninstall = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Paladin";
    for (name, kind, value) in [
        ("DisplayName", "REG_SZ", "Paladin".to_string()),
        ("DisplayIcon", "REG_SZ", app.clone()),
        ("DisplayVersion", "REG_SZ", env!("CARGO_PKG_VERSION").to_string()),
        ("Publisher", "REG_SZ", "Paladin".to_string()),
        ("InstallLocation", "REG_SZ", dir.display().to_string()),
        ("UninstallString", "REG_SZ", format!("\"{app}\" --remove")),
        ("NoModify", "REG_DWORD", "1".to_string()),
        ("NoRepair", "REG_DWORD", "1".to_string()),
    ] {
        let _ = run("reg.exe", &["add", uninstall, "/v", name, "/t", kind, "/d", &value, "/f"]);
    }
    // Right-click a program: a "Paladin" menu with "Allow this app" and "Run as admin"; an .msi gets "Run as
    // admin" only. Both wait the time lock. Set for every user, so a standard account can't change it.
    for (ext, items) in [(".exe", &[("1allow", "Allow this app", "--allow"), ("2admin", "Run as admin", "--install")][..]), (".msi", &[("2admin", "Run as admin", "--install")][..])] {
        let base = format!(r"HKLM\Software\Classes\SystemFileAssociations\{ext}\shell");
        let _ = run("reg.exe", &["delete", &format!(r"{base}\PaladinInstall"), "/f"]);
        let key = format!(r"{base}\Paladin");
        let _ = run("reg.exe", &["delete", &key, "/f"]);
        let _ = run("reg.exe", &["add", &key, "/v", "MUIVerb", "/d", "Paladin", "/f"]);
        let _ = run("reg.exe", &["add", &key, "/v", "SubCommands", "/d", "", "/f"]);
        let _ = run("reg.exe", &["add", &key, "/v", "Icon", "/d", &app, "/f"]);
        for (id, label, flag) in items {
            let item = format!(r"{key}\shell\{id}");
            let _ = run("reg.exe", &["add", &item, "/v", "MUIVerb", "/d", label, "/f"]);
            let _ = run("reg.exe", &["add", &format!(r"{item}\command"), "/ve", "/d", &format!("\"{app}\" {flag} \"%1\""), "/f"]);
        }
    }
    step(4, "Locking Paladin's folder");
    let data = home();
    std::fs::create_dir_all(&data)?;
    // A link someone planted there would aim Paladin's own folder at a place they control.
    if std::fs::symlink_metadata(&data)?.file_type().is_symlink()
        || std::os::windows::fs::MetadataExt::file_attributes(&std::fs::symlink_metadata(&data)?) & 0x400 != 0
    {
        bail!("{} is a link to somewhere else. Remove it, then run setup again.", data.display());
    }
    // A folder (or file in it) someone made before the install would still be theirs, and an owner can always
    // change the permissions: administrators own all of it first, then only they and the system get in.
    let (code, text) = run("icacls.exe", &[&data.to_string_lossy(), "/setowner", "*S-1-5-32-544", "/T", "/C"])?;
    if code != 0 {
        bail!("could not make administrators the owner of Paladin's folder: {}", text.trim());
    }
    let (code, text) = run(
        "icacls.exe",
        &[&data.to_string_lossy(), "/inheritance:r", "/grant:r", "*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F"],
    )?;
    if code != 0 {
        bail!("could not lock Paladin's folder: {}", text.trim());
    }
    if std::fs::read_dir(&data).is_ok_and(|mut d| d.next().is_some()) {
        let _ = run("icacls.exe", &[&data.join("*").to_string_lossy(), "/reset", "/T", "/C"]);
    }
    system::ps(&format!(
        "$p = [Environment]::GetEnvironmentVariable('Path','Machine'); if (($p -split ';') -notcontains '{0}') {{ [Environment]::SetEnvironmentVariable('Path', \"$p;{0}\", 'Machine') }}",
        dir.display()
    ))?;
    step(5, "Turning protection on");
    let exists = run("sc.exe", &["query", SERVICE])?.0 == 0;
    let bin = format!("\"{}\" service", target.display());
    if !exists {
        let (code, text) = run("sc.exe", &["create", SERVICE, "binPath=", &bin, "start=", "auto", "DisplayName=", "Paladin"])?;
        if code != 0 {
            bail!("could not create the service: {}", text.trim());
        }
    } else {
        run("sc.exe", &["config", SERVICE, "binPath=", &bin, "start=", "auto"])?;
    }
    run("sc.exe", &["description", SERVICE, "Paladin keeps adult sites blocked, with a digital time lock."])?;
    run("sc.exe", &["failure", SERVICE, "reset=", "0", "actions=", "restart/2000/restart/2000/restart/2000"])?;
    // Without this flag Windows only restarts after a crash, not after the service stops itself with an error.
    run("sc.exe", &["failureflag", SERVICE, "1"])?;
    let (code, text) = run("sc.exe", &["start", SERVICE])?;
    if code != 0 && !text.contains("1056") {
        bail!("the service didn't start: {}", text.trim());
    }
    Ok(format!(
        "Paladin is installed in {} and running as a service. Open Paladin from Start to finish setup: it explains what changes and makes your account a standard user.",
        dir.display()
    ))
}

/// First start of the service: takes over the antip worker's state, secrets and saved pass settings.
pub fn take_over_old(s: &mut State) -> Result<bool> {
    take_over_from(&Path::new(OLD_HOME).join("secret"), s, true)
}

fn take_over_from(old: &Path, s: &mut State, stop: bool) -> Result<bool> {
    if s.imported_old || !old.join("state.json").exists() {
        return Ok(false);
    }
    // Stop the old worker first so it can't change anything while its state is copied.
    if stop {
        stop_old_worker();
    }
    let mut copy = s.clone();
    take_over_into(old, &mut copy)?;
    *s = copy;
    s.save()?;
    log("took over from the old worker");
    Ok(true)
}

fn take_over_into(old: &Path, s: &mut State) -> Result<()> {
    let text = std::fs::read_to_string(old.join("state.json"))?;
    let o: Value = serde_json::from_str(text.trim_start_matches('\u{feff}'))?;
    let int = |k: &str| o[k].as_i64().unwrap_or(0);
    let secrets_file = old.join("secrets.json");
    for name in ["admin", "agh"] {
        if secrets::get(name)?.is_none() {
            if let Some(v) = secrets::get_from(&secrets_file, name)? {
                secrets::set(name, &v)?;
            }
        }
    }
    s.pass_week = o["pass_week"].as_str().unwrap_or("").to_string();
    s.pass_used = int("pass_used") as u32;
    s.pass_until = int("pass_until");
    s.reveal_until = int("reveal_until");
    s.next_id = s.next_id.max(int("next") as u32);
    s.words = o["words"].as_array().map(|a| a.iter().filter_map(|w| w.as_str()).map(String::from).collect()).unwrap_or_default();
    if let Some(sid) = o["lock_sid"].as_str().filter(|x| !x.is_empty()) {
        s.mode = Mode::User;
        s.lock_sid = sid.to_string();
        s.lock_at = int("lock_at");
    }
    for r in o["requests"].as_array().into_iter().flatten() {
        let kind = match r["kind"].as_str().unwrap_or("") {
            "admin" => Kind::Admin,
            "unblock" => Kind::Unblock,
            "install" => Kind::Install,
            "upgrade" => Kind::Upgrade,
            _ => continue,
        };
        s.requests.push(Request {
            id: r["id"].as_i64().unwrap_or(0) as u32,
            kind,
            arg: r["arg"].as_str().unwrap_or("").to_string(),
            created: r["created"].as_i64().unwrap_or(0),
            wait: 24 * 3600,
            hash: String::new(),
        });
    }
    if o["pass_off"].as_bool() == Some(true) {
        let from = old.join("pass");
        let to = home().join("pass");
        std::fs::create_dir_all(&to)?;
        for e in std::fs::read_dir(&from).into_iter().flatten().flatten() {
            std::fs::copy(e.path(), to.join(e.file_name()))?;
        }
        s.off = true;
        s.off_ifeo = o["pass_ifeo"].as_array().map(|a| a.iter().filter_map(|w| w.as_str()).map(String::from).collect()).unwrap_or_default();
    }
    let cip = old.join("app-control.cip");
    if cip.exists() {
        std::fs::copy(cip, home().join("app-control.cip"))?;
    }
    s.imported_old = true;
    s.ublock_clear_since = crate::clock::now();
    Ok(())
}

/// Paladin was called antip before. Once the old worker's state is taken over, its folder and task go, and
/// the hidden admin (same account, same password) and the DNS rules take Paladin's names.
pub fn drop_old_names(s: &State) {
    if s.imported_old && secrets::get("admin").is_ok_and(|a| a.is_some()) && Path::new(OLD_HOME).exists() {
        stop_old_worker();
        let _ = run("schtasks.exe", &["/Delete", "/TN", "antip", "/F"]);
        match std::fs::remove_dir_all(OLD_HOME) {
            Ok(()) => log("removed the old worker's folder"),
            Err(e) => log(&format!("removing the old worker's folder failed, the next start tries again: {e:#}")),
        }
    }
    let r = system::ps(&format!(
        r#"
$old = Get-LocalUser -Name '{old}' -ErrorAction SilentlyContinue
if ($old -and -not (Get-LocalUser -Name '{new}' -ErrorAction SilentlyContinue)) {{
    Rename-LocalUser -Name '{old}' -NewName '{new}'
    Set-LocalUser -Name '{new}' -Description 'Paladin'
    $hide = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
    New-Item -Force $hide | Out-Null
    New-ItemProperty -Force -Path $hide -Name '{new}' -Value 0 -PropertyType DWord | Out-Null
    Remove-ItemProperty -Path $hide -Name '{old}' -ErrorAction SilentlyContinue
    'renamed'
}}
"#,
        old = system::OLD_ADMIN_NAME,
        new = system::ADMIN_NAME
    ));
    match r {
        Ok(t) if t.contains("renamed") => log("the hidden admin has Paladin's name now"),
        Ok(_) => {}
        Err(e) => log(&format!("renaming the hidden admin failed, the next start tries again: {e:#}")),
    }
}

fn stop_old_worker() {
    let _ = run("schtasks.exe", &["/End", "/TN", "antip"]);
    let _ = run("schtasks.exe", &["/Change", "/TN", "antip", "/DISABLE"]);
    let _ = system::ps(
        "Get-CimInstance Win32_Process -Filter \"Name='powershell.exe'\" | Where-Object { $_.CommandLine -like '*antip-worker.ps1*' } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }",
    );
}

/// The retire request has waited its time and the person still wants it: take everything out.
pub fn retire(s: &mut State) -> Result<String> {
    // From here on the tick loop leaves everything alone, so nothing gets put back.
    s.retired = true;
    s.save()?;
    let mut done = Vec::new();
    if s.mode == Mode::User && !s.lock_sid.is_empty() && !system::is_admin(&s.lock_sid).unwrap_or(false) {
        // Everything else waits on this: without it they'd be left with no administrator at all.
        if let Err(e) = system::add_admin(&s.lock_sid) {
            s.retired = false;
            s.save()?;
            anyhow::bail!("giving your admin rights back failed, so nothing was removed. Try again: {e:#}");
        }
        done.push("admin rights back: done".to_string());
        system::recovery(true);
    }
    crate::system::exit::remove();
    let mut try_step = |name: &str, r: Result<()>| match r {
        Ok(()) => done.push(format!("{name}: done")),
        Err(e) => done.push(format!("{name}: FAILED ({e:#})")),
    };
    try_step("browser policies", system::delete_policies());
    try_step("pass-only site blocks", system::pass_hosts(&[]).map(|_| ()));
    try_step(
        "app blocks",
        system::ifeo_blocked()
            .iter()
            .try_for_each(|n| system::ifeo_unblock(n))
            .and_then(|_| system::remove_app_control())
            .and_then(|_| if system::app_control_on() { Err(anyhow::anyhow!("App Control is still on")) } else { Ok(()) }),
    );
    try_step(
        "DNS firewall rules",
        system::ps(&format!(
            "Remove-NetFirewallRule -Name {} -ErrorAction SilentlyContinue; if (Get-Command Remove-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {{ Remove-NetFirewallHyperVRule -Name 'paladin-wsl-dns-TCP','paladin-wsl-dns-UDP' -ErrorAction SilentlyContinue }}",
            system::DNS_RULES.map(|r| format!("'{r}'")).join(",")
        ))
        .map(|_| ()),
    );
    try_step("Windows Sandbox and WSL limits", system::vm_lock(false, &[]).map(|_| ()));
    let restored = system::restore_dns();
    let all_restored = restored.as_ref().is_ok_and(|f| f.is_empty());
    try_step(
        "DNS settings from before Paladin",
        restored.and_then(|failed| if failed.is_empty() { Ok(()) } else { anyhow::bail!("these adapters kept Paladin's DNS: {}", failed.join(", ")) }),
    );
    // The DNS filter only goes once names resolve without it, so Remove never leaves the PC without DNS.
    // An adapter still pointing at the filter would make the check pass through the filter itself.
    let mut dns_ok = all_restored && system::system_dns_works();
    if !dns_ok {
        let _ = system::set_public_dns();
        dns_ok = system::system_dns_works();
        try_step("public DNS (automatic DNS didn't answer)", if dns_ok { Ok(()) } else { Err(anyhow::anyhow!("no DNS answered")) });
    }
    try_step(
        "certificate",
        system::remove_ca().and_then(|_| if system::ca_installed(&crate::filter::proxy::Ca::cert_path()) { Err(anyhow::anyhow!("still installed")) } else { Ok(()) }),
    );
    if dns_ok {
        try_step(
            "AdGuard Home",
            system::ps("$s = Get-CimInstance Win32_Service -Filter \"Name='AdGuardHome'\"; if ($s) { $exe = ($s.PathName -replace '^\"([^\"]+)\".*$','$1'); & $exe -s uninstall | Out-Null }").map(|_| ()),
        );
    } else {
        try_step("AdGuard Home", Err(anyhow::anyhow!("kept, because no other DNS answered. Check your network, then run Remove again")));
    }
    try_step(
        "hidden admin",
        system::ps(&format!("Remove-LocalUser -Name '{}' -ErrorAction SilentlyContinue", system::ADMIN_NAME)).map(|_| ()),
    );
    try_step("old antip task", run("schtasks.exe", &["/Delete", "/TN", "antip", "/F"]).map(|_| ()));
    try_step(
        "start at sign-in",
        run("reg.exe", &["delete", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run", "/v", "Paladin", "/f"]).map(|_| ()),
    );
    try_step(
        "Apps & features entry",
        run("reg.exe", &["delete", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Uninstall\Paladin", "/f"]).map(|_| ()),
    );
    try_step(
        "Paladin right-click menu",
        [".exe", ".msi"].iter().flat_map(|ext| ["PaladinInstall", "Paladin"].map(|k| (ext, k))).try_for_each(|(ext, k)| {
            let key = format!(r"HKLM\Software\Classes\SystemFileAssociations\{ext}\shell\{k}");
            // Already gone is fine: only a key that's there and won't go is a failure.
            if run("reg.exe", &["query", &key])?.0 != 0 {
                return Ok(());
            }
            run("reg.exe", &["delete", &key, "/f"]).map(|_| ())
        }),
    );
    try_step(
        "notifications",
        system::ps(r#"Get-ChildItem Registry::HKEY_USERS | ForEach-Object { Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "Registry::$($_.Name)\Software\Classes\paladin", "Registry::$($_.Name)\Software\Classes\AppUserModelId\amrogad.Paladin" }"#).map(|_| ()),
    );
    system::refresh_browser_policy();
    // Any failed step keeps Paladin's folder and service, so starting again (or Remove again) finishes it.
    if done.iter().any(|d| d.contains("FAILED")) {
        s.save()?;
        log("Remove left steps to finish; it carries on at the next start");
        return Ok(format!("Remove isn't finished. Paladin tries the rest again when it next starts, or restart the PC.\n{}", done.join("\n")));
    }
    s.requests.retain(|r| r.kind != Kind::Retire);
    s.save()?;
    let _ = run("sc.exe", &["delete", SERVICE]);
    log("retired");
    use std::os::windows::process::CommandExt;
    let _ = std::process::Command::new("cmd.exe")
        .creation_flags(0x0800_0000)
        .args(["/c", "timeout /t 5 >nul & sc stop Paladin & rmdir /s /q \"C:\\ProgramData\\Paladin\" & rmdir /s /q \"C:\\ProgramData\\antip\""])
        .spawn();
    Ok(format!("Paladin is retired. Sign out and back in.\n{}", done.join("\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn takes_over_the_old_state() {
        let root = std::env::temp_dir().join("paladin-takeover-test");
        let _ = std::fs::remove_dir_all(&root);
        let old = root.join("antip");
        std::fs::create_dir_all(old.join("pass")).unwrap();
        unsafe { std::env::set_var("PALADIN_HOME", root.join("paladin")) };
        let blob = |v: &str| base64::engine::general_purpose::STANDARD.encode(secrets::protect(v.as_bytes()).unwrap());
        let secrets_json = serde_json::json!({ "admin": blob("pw-admin"), "agh": blob("pw-agh") }).to_string();
        std::fs::write(old.join("secrets.json"), format!("\u{feff}{secrets_json}")).unwrap();
        std::fs::write(
            old.join("state.json"),
            r#"{"next":4,"requests":[{"id":3,"kind":"admin","arg":"","created":1795000000}],"reveal_until":0,
               "pass_week":"w2026-11-14","pass_used":2,"pass_until":0,"lock_sid":"","lock_at":0,"words":["foo"],
               "pass_off":false,"pass_ifeo":[]}"#,
        )
        .unwrap();
        let mut s = State::default();
        assert!(take_over_from(&old, &mut s, false).unwrap());
        assert_eq!(secrets::get("admin").unwrap().as_deref(), Some("pw-admin"));
        assert_eq!(secrets::get("agh").unwrap().as_deref(), Some("pw-agh"));
        assert_eq!(s.pass_used, 2);
        assert_eq!(s.pass_week, "w2026-11-14");
        assert_eq!(s.requests.len(), 1);
        assert_eq!(s.requests[0].kind, Kind::Admin);
        assert!(s.next_id >= 4);
        assert_eq!(s.words, vec!["foo".to_string()]);
        assert_eq!(s.mode, Mode::Admin);
        assert!(!take_over_from(&old, &mut s, false).unwrap());
    }
}
