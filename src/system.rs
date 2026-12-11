//! Everything Paladin changes in Windows. Runs as SYSTEM inside the service.

pub mod provision;
pub mod setup;
pub mod installer;
pub mod command;
pub mod exit;
pub mod fan;
pub mod trust;
pub mod secrets;
pub mod update;

use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{bail, Context, Result};
use serde_json::json;
use winreg::enums::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ALL_ACCESS};
use winreg::RegKey;

use crate::service::state::home;

const NO_WINDOW: u32 = 0x0800_0000;

pub const APP_CONTROL_ID: &str = "{A55957A8-B450-4951-9474-458FF3E79D58}";
/// The DNS firewall rules: plain DNS to anything but the local filter, and DNS over HTTPS by address.
pub const DNS_RULES: [&str; 4] = ["paladin-block-dns-TCP", "paladin-block-dns-UDP", "paladin-block-doh-TCP", "paladin-block-doh-UDP"];
pub const ADMIN_NAME: &str = "paladinadmin";
/// What the hidden admin and the DNS rules were called before Paladin had its name.
pub const OLD_ADMIN_NAME: &str = "antipadmin";
pub const OLD_DNS_RULES: [&str; 2] = ["antip-block-dns-TCP", "antip-block-dns-UDP"];
const ADMINS_SID: &str = "S-1-5-32-544";
const IFEO: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
const EDGE: &str = r"SOFTWARE\Policies\Microsoft\Edge";
const UBO: &str = "odfafepnkmbhccpbejgmiehpchacaeak";

pub const POLICY_KEYS: [&str; 6] = [
    r"HKLM\SOFTWARE\Policies\Microsoft\Edge",
    r"HKLM\SOFTWARE\Policies\Google\Chrome",
    r"HKLM\SOFTWARE\Policies\BraveSoftware\Brave",
    r"HKLM\SOFTWARE\Policies\Chromium",
    r"HKLM\SOFTWARE\Policies\Mozilla\Firefox",
    r"HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings",
];

pub const BROWSERS: [&str; 20] = [
    "firefox.exe", "brave.exe", "opera.exe", "vivaldi.exe", "librewolf.exe", "waterfox.exe", "floorp.exe", "zen.exe",
    "palemoon.exe", "basilisk.exe", "chromium.exe", "iridium.exe", "tor.exe", "mullvadbrowser.exe", "maxthon.exe",
    "seamonkey.exe", "ungoogled-chromium.exe", "cent.exe", "slimjet.exe", "supermium.exe",
];
// Thorium and Yandex browsers are stopped by product name only: Thorium Reader (an e-book app) is also
// Thorium.exe, and Yandex makes other apps.


pub fn run(exe: &str, args: &[&str]) -> Result<(i32, String)> {
    run_for(exe, args, 120)
}

/// Windows' own tools are started from System32 by their full path, never found through PATH.
fn full_path(exe: &str) -> PathBuf {
    if exe.contains(['\\', '/']) {
        return PathBuf::from(exe);
    }
    let windir = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let sys = windir.join("System32");
    for candidate in [sys.join(exe), sys.join("WindowsPowerShell").join("v1.0").join(exe), windir.join(exe)] {
        if candidate.is_file() {
            return candidate;
        }
    }
    PathBuf::from(exe)
}

/// Runs a program hidden and kills it if it takes longer than `seconds`.
pub fn run_for(exe: &str, args: &[&str], seconds: u64) -> Result<(i32, String)> {
    let mut c = Command::new(full_path(exe));
    c.args(args);
    run_command(c, exe, seconds)
}

/// Like `run_for`, handing each line of output to `on_line` as it's printed.
pub fn run_watching(exe: &str, args: &[&str], seconds: u64, on_line: impl FnMut(&str) + Send + 'static) -> Result<(i32, String)> {
    let mut c = Command::new(full_path(exe));
    c.args(args);
    run_command_with(c, exe, seconds, Some(Box::new(on_line)))
}

/// Like `run_for`, with the arguments passed exactly as written (cmd.exe reads its own quotes).
pub fn run_raw(exe: &str, raw: &str, seconds: u64) -> Result<(i32, String)> {
    use std::os::windows::process::CommandExt;
    let mut c = Command::new(full_path(exe));
    c.raw_arg(raw);
    run_command(c, exe, seconds)
}

/// Runs this exact program with these arguments, hidden, from `dir`, with its temporary files in `temp`: no
/// shell reads them on the way.
pub fn run_exact(exe: &Path, args: &[String], dir: &Path, temp: &Path, seconds: u64) -> Result<(i32, String)> {
    let mut c = Command::new(exe);
    c.args(args).current_dir(dir).env("TEMP", temp).env("TMP", temp);
    run_command(c, &exe.display().to_string(), seconds)
}

fn run_command(c: Command, exe: &str, seconds: u64) -> Result<(i32, String)> {
    run_command_with(c, exe, seconds, None)
}

fn run_command_with(mut c: Command, exe: &str, seconds: u64, on_line: Option<Box<dyn FnMut(&str) + Send>>) -> Result<(i32, String)> {
    use std::io::{BufRead, Read};
    let mut child = c
        .creation_flags(NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("starting {exe}"))?;
    let mut out = child.stdout.take().unwrap();
    let mut err = child.stderr.take().unwrap();
    let (out_tx, out_rx) = std::sync::mpsc::channel();
    let (err_tx, err_rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut v = Vec::new();
        match on_line {
            None => {
                let _ = out.read_to_end(&mut v);
            }
            Some(mut f) => {
                let mut r = std::io::BufReader::new(out);
                let mut line = Vec::new();
                while r.read_until(b'\n', &mut line).is_ok_and(|n| n > 0) {
                    f(String::from_utf8_lossy(&line).trim_end());
                    v.append(&mut line);
                }
            }
        }
        let _ = out_tx.send(v);
    });
    std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = err.read_to_end(&mut v);
        let _ = err_tx.send(v);
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if std::time::Instant::now() > deadline {
            let _ = Command::new("taskkill.exe").args(["/PID", &child.id().to_string(), "/T", "/F"]).creation_flags(NO_WINDOW).output();
            let _ = child.kill();
            let _ = child.wait();
            bail!("{exe} took longer than {seconds} seconds and was stopped");
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    };
    // An installer can leave a child running that still holds the output open; don't wait on it forever.
    let wait = std::time::Duration::from_secs(10);
    let mut text = String::from_utf8_lossy(&out_rx.recv_timeout(wait).unwrap_or_default()).into_owned();
    text.push_str(&String::from_utf8_lossy(&err_rx.recv_timeout(wait).unwrap_or_default()));
    Ok((status.code().unwrap_or(-1), text))
}

/// Opens a program as the system in the signed-in person's session, with its own window on their screen, and
/// waits up to `seconds` for it to close. For installers with no quiet mode, after the person's time lock.
pub fn run_on_desktop(exe: &Path, seconds: u64) -> Result<i32> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, TOKEN_ALL_ACCESS};
    use windows_sys::Win32::System::RemoteDesktop::WTSGetActiveConsoleSessionId;
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, PROCESS_INFORMATION, STARTUPINFOW,
    };
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        bail!("nobody is signed in at this PC, so the installer has no screen to open on. Sign in, then try again");
    }
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let mut line = wide(&format!("\"{}\"", exe.display()));
    let app = wide(&exe.display().to_string());
    let mut desktop = wide(r"winsta0\default");
    let dir = exe.parent().map(|d| wide(&d.display().to_string()));
    unsafe {
        let mut own: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut own) == 0 {
            bail!("couldn't read Paladin's own rights: {}", std::io::Error::last_os_error());
        }
        let mut token: HANDLE = std::ptr::null_mut();
        let ok = DuplicateTokenEx(own, TOKEN_ALL_ACCESS, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut token);
        CloseHandle(own);
        if ok == 0 {
            bail!("couldn't copy Paladin's rights: {}", std::io::Error::last_os_error());
        }
        let r = (|| {
            if SetTokenInformation(token, TokenSessionId, &session as *const u32 as _, 4) == 0 {
                bail!("couldn't move to the signed-in session: {}", std::io::Error::last_os_error());
            }
            let mut si: STARTUPINFOW = std::mem::zeroed();
            si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
            si.lpDesktop = desktop.as_mut_ptr();
            let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
            let started = CreateProcessAsUserW(
                token,
                app.as_ptr(),
                line.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                0,
                0,
                std::ptr::null(),
                dir.as_ref().map_or(std::ptr::null(), |d| d.as_ptr()),
                &si,
                &mut pi,
            );
            if started == 0 {
                bail!("couldn't open {}: {}", exe.display(), std::io::Error::last_os_error());
            }
            CloseHandle(pi.hThread);
            let ms = u32::try_from(seconds.saturating_mul(1000)).unwrap_or(u32::MAX - 1);
            let waited = WaitForSingleObject(pi.hProcess, ms);
            let mut code = 0u32;
            let got = GetExitCodeProcess(pi.hProcess, &mut code);
            CloseHandle(pi.hProcess);
            if waited != 0 {
                bail!("{} is still open after {} minutes; Paladin stopped waiting for it", exe.display(), seconds / 60);
            }
            Ok(if got == 0 { -1 } else { code as i32 })
        })();
        CloseHandle(token);
        r
    }
}

/// Runs a PowerShell script hidden. Errors stop the script and come back as an Err.
pub fn ps(script: &str) -> Result<String> {
    let full = format!("$ErrorActionPreference = 'Stop'\n$ProgressPreference = 'SilentlyContinue'\n{script}");
    let (code, text) = run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", &full],
    )?;
    if code != 0 {
        bail!("PowerShell failed ({code}): {}", text.trim());
    }
    Ok(text.trim().to_string())
}

/// Text made safe inside PowerShell single quotes. PowerShell also ends a quoted string at the curly
/// single quotes, so each of them is doubled too, not just the plain one.
pub fn ps_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out
}

fn quote(s: &str) -> String {
    format!("'{}'", ps_escape(s))
}

pub fn refresh_browser_policy() {
    let _ = Command::new("gpupdate.exe").args(["/target:computer"]).creation_flags(NO_WINDOW).spawn();
}

// ---------- DNS ----------

pub fn set_pass_dns() -> Result<bool> {
    let changed = ps(r#"
$changed = $false
foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
    $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
    $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6).ServerAddresses)
    if ($v4 -notcontains '8.8.8.8' -or $v6 -contains '::1') {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '8.8.8.8', '8.8.4.4'
        netsh interface ipv6 delete dnsservers $a.ifIndex all | Out-Null
        $changed = $true
    }
}
if ($changed) { Clear-DnsClientCache }
$changed
"#)?;
    Ok(changed.ends_with("True"))
}

const HOSTS_START: &str = "# Paladin: kept rules during a pass (start)";
const HOSTS_END: &str = "# Paladin: kept rules during a pass (end)";

fn hosts_path() -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into())).join(r"System32\drivers\etc\hosts")
}

/// The hosts file with Paladin's pass section holding exactly these sites (none: the section goes).
pub fn hosts_with(text: &str, sites: &[String]) -> String {
    let mut out = String::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == HOSTS_START {
            inside = true;
        } else if line.trim() == HOSTS_END {
            inside = false;
        } else if !inside {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    if !sites.is_empty() {
        out.push_str(HOSTS_START);
        out.push_str("\r\n");
        for site in sites {
            for name in [site.clone(), format!("www.{site}")] {
                out.push_str(&format!("0.0.0.0 {name}\r\n:: {name}\r\n"));
            }
        }
        out.push_str(HOSTS_END);
        out.push_str("\r\n");
    }
    out
}

/// Blocks these sites in the hosts file while a pass has the DNS filter off; an empty list takes them out.
/// Only touches the file when its section changes.
pub fn pass_hosts(sites: &[String]) -> Result<bool> {
    let path = hosts_path();
    let text = match std::fs::read(&path) {
        Ok(b) => String::from_utf8_lossy(&b).into_owned(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.into()),
    };
    let wanted = hosts_with(&text, sites);
    if wanted.lines().eq(text.lines()) {
        return Ok(false);
    }
    std::fs::write(&path, wanted)?;
    let _ = run("ipconfig.exe", &["/flushdns"]);
    Ok(true)
}

/// The local DNS filter is down: adapters use Cloudflare's family DNS, which blocks adult sites too.
pub fn set_family_dns() -> Result<bool> {
    let changed = ps(r#"
$changed = $false
foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
    $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
    if ($v4 -notcontains '1.1.1.3') {
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '1.1.1.3', '1.0.0.3', '2606:4700:4700::1113', '2606:4700:4700::1003'
        $changed = $true
    }
}
if ($changed) { Clear-DnsClientCache }
$changed
"#)?;
    Ok(changed.ends_with("True"))
}

/// Both DNS firewall rules exist and are on.
pub fn dns_rules_present() -> bool {
    ps(&format!(
        "@(Get-NetFirewallRule -Name {} -ErrorAction SilentlyContinue | Where-Object {{ $_.Enabled -eq 'True' }}).Count",
        DNS_RULES.map(quote).join(",")
    ))
    .is_ok_and(|n| n.trim() == DNS_RULES.len().to_string())
}

fn original_dns_path() -> PathBuf {
    home().join("original-dns.json")
}

/// Before Paladin first points the adapters at its filter: which ones had DNS servers typed in by hand,
/// so Remove can give them back. Adapters on automatic DNS are saved with no servers.
pub fn save_original_dns() -> Result<()> {
    if original_dns_path().exists() {
        return Ok(());
    }
    let json = ps(r#"
$out = @()
foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
    $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
    $ns = [string](Get-ItemProperty $key -Name NameServer -ErrorAction SilentlyContinue).NameServer
    $out += [pscustomobject]@{ alias = $a.Name; servers = $ns }
}
ConvertTo-Json -Compress -InputObject @($out)
"#)?;
    std::fs::write(original_dns_path(), json)?;
    Ok(())
}

/// Gives each adapter its DNS back, one at a time so one failing adapter doesn't stop the rest: the
/// servers saved before Paladin, or automatic. Returns the adapters that failed.
pub fn restore_dns() -> Result<Vec<String>> {
    let saved = std::fs::read_to_string(original_dns_path()).unwrap_or_else(|_| "[]".into());
    let saved: Vec<serde_json::Value> = serde_json::from_str(saved.trim_start_matches('\u{feff}')).unwrap_or_default();
    let mut by_alias = std::collections::BTreeMap::new();
    for s in &saved {
        let servers: Vec<String> = s["servers"]
            .as_str()
            .unwrap_or("")
            .split([',', ' '])
            .map(str::trim)
            .filter(|x| !x.is_empty() && *x != "127.0.0.1" && *x != "::1" && x.parse::<std::net::IpAddr>().is_ok())
            .map(String::from)
            .collect();
        by_alias.insert(s["alias"].as_str().unwrap_or("").to_string(), servers);
    }
    let table = ps_escape(&serde_json::to_string(&by_alias)?);
    let out = ps(&format!(
        r#"
$saved = '{table}' | ConvertFrom-Json
$failed = @()
foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {{
    try {{
        $servers = @($saved.($a.Name))
        if ($servers.Count -gt 0 -and $servers[0]) {{
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses $servers -ErrorAction Stop
        }} else {{
            Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ResetServerAddresses -ErrorAction Stop
        }}
    }} catch {{ $failed += $a.Name }}
}}
Clear-DnsClientCache
$failed -join "`n"
"#
    ))?;
    Ok(out.lines().map(str::trim).filter(|l| !l.is_empty()).map(String::from).collect())
}

/// Plain public DNS, for when automatic DNS doesn't work after Remove.
pub fn set_public_dns() -> Result<()> {
    ps("foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) { try { Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses '1.1.1.1','8.8.8.8' -ErrorAction Stop } catch {} }; Clear-DnsClientCache")?;
    Ok(())
}

/// True when names resolve through whatever DNS the PC now uses.
pub fn system_dns_works() -> bool {
    use std::net::ToSocketAddrs;
    ["example.com:443", "www.microsoft.com:443"].iter().any(|h| h.to_socket_addrs().is_ok_and(|mut a| a.next().is_some_and(|x| !x.ip().is_unspecified())))
}

/// True when the local DNS filter answers a query on 127.0.0.1:53.
pub fn local_dns_answers() -> bool {
    dns_answers("127.0.0.1:0", "127.0.0.1:53")
}

fn dns_answers(bind: &str, server: &str) -> bool {
    let Ok(sock) = std::net::UdpSocket::bind(bind) else { return false };
    let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let mut q = vec![0x50, 0x41, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    if sock.send_to(&q, server).is_err() {
        return false;
    }
    let mut buf = [0u8; 512];
    sock.recv(&mut buf).is_ok_and(|n| n >= 12 && buf[0] == 0x50 && buf[1] == 0x41)
}

/// Adapters back on the local filter and the DNS firewall rules on. One PowerShell call for both.
/// IPv6 points at ::1 only when the filter listens there; otherwise IPv6 DNS is left empty.
pub fn reset_dns() -> Result<bool> {
    let v6 = if dns_answers("[::1]:0", "[::1]:53") { "'::1'" } else { "" };
    let changed = ps(&format!(
        r#"
$changed = $false
foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {{
    $v4 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv4).ServerAddresses)
    $v6 = @((Get-DnsClientServerAddress -InterfaceIndex $a.ifIndex -AddressFamily IPv6).ServerAddresses)
    $want6 = @({v6})
    if (($v4 -join ',') -ne '127.0.0.1' -or ($v6 -join ',') -ne ($want6 -join ',')) {{
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses (@('127.0.0.1') + $want6)
        if ($want6.Count -eq 0) {{ netsh interface ipv6 delete dnsservers $a.ifIndex all | Out-Null }}
        $changed = $true
    }}
}}
if ($changed) {{ Clear-DnsClientCache }}
foreach ($r in @(Get-NetFirewallRule -Name {rules} -ErrorAction SilentlyContinue)) {{
    if ($r.Enabled -ne 'True') {{ Enable-NetFirewallRule -Name $r.Name; $changed = $true }}
}}
$changed
"#,
        rules = DNS_RULES.map(quote).join(","),
        v6 = v6
    ))?;
    Ok(changed.ends_with("True"))
}

/// Everything reset_dns looks at, read from the registry: each interface's DNS servers, the DNS firewall
/// rules, and whether the filter answers on IPv6. While it stays the same, reset_dns has nothing to do.
pub fn dns_fingerprint() -> String {
    let hk = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut out = String::new();
    for base in [
        r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces",
        r"SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces",
    ] {
        let Ok(k) = hk.open_subkey(base) else { continue };
        for name in k.enum_keys().flatten() {
            if let Ok(i) = k.open_subkey(&name) {
                let fixed: String = i.get_value("NameServer").unwrap_or_default();
                let dhcp: String = i.get_value("DhcpNameServer").unwrap_or_default();
                out.push_str(&format!("{name}={fixed}/{dhcp};"));
            }
        }
    }
    if let Ok(k) = hk.open_subkey(r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules") {
        for rule in DNS_RULES {
            let v: String = k.get_value(rule).unwrap_or_default();
            out.push_str(&v);
        }
    }
    out.push_str(if dns_answers("[::1]:0", "[::1]:53") { "v6" } else { "" });
    out
}

pub fn dns_firewall(on: bool) -> Result<()> {
    let verb = if on { "Enable-NetFirewallRule" } else { "Disable-NetFirewallRule" };
    ps(&format!("{verb} -Name {} -ErrorAction SilentlyContinue", DNS_RULES.map(quote).join(",")))?;
    Ok(())
}

// ---------- Browsers on this PC ----------

/// The browsers Windows knows on this PC (its list of internet clients), with their program, Edge left out.
pub fn browsers_on_pc() -> Vec<(String, PathBuf)> {
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let places = [
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\Clients\StartMenuInternet"),
        (HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Clients\StartMenuInternet"),
        (HKEY_CURRENT_USER, r"SOFTWARE\Clients\StartMenuInternet"),
    ];
    for (root, path) in places {
        let Ok(key) = RegKey::predef(root).open_subkey(path) else { continue };
        for name in key.enum_keys().flatten() {
            let Ok(client) = key.open_subkey(&name) else { continue };
            let label: String = client.get_value("").unwrap_or_else(|_| name.clone());
            let Ok(command) = client.open_subkey(r"shell\open\command").and_then(|c| c.get_value::<String, _>("")) else { continue };
            let exe = program_of(&command);
            let file = exe.file_name().and_then(|f| f.to_str()).unwrap_or("").to_ascii_lowercase();
            if matches!(file.as_str(), "msedge.exe" | "iexplore.exe") || !exe.is_file() || out.iter().any(|(_, e)| *e == exe) {
                continue;
            }
            out.push((label, exe));
        }
    }
    out
}

/// The program a command line starts: `"C:\x\app.exe" --flag` or `C:\x\app.exe --flag`.
fn program_of(command: &str) -> PathBuf {
    let c = command.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return PathBuf::from(rest.split('"').next().unwrap_or(""));
    }
    let end = c.to_ascii_lowercase().find(".exe").map_or(c.len(), |i| i + 4);
    PathBuf::from(&c[..end])
}

// ---------- Windows Sandbox and WSL ----------

/// Windows Sandbox and WSL each run their own system with their own network and browsers, out of reach of
/// Paladin's browser block. While Paladin is on, Sandbox opens without internet, and WSL (kept, since work
/// stacks run in it) can't reach DNS over HTTPS resolvers or VPN ports, or switch its firewall off.
const SANDBOX_KEY: &str = r"SOFTWARE\Policies\Microsoft\Windows\Sandbox";
const WSL_KEY: &str = r"SOFTWARE\Policies\WSL";
/// The .wslconfig settings that could switch the WSL firewall off or move WSL to a network it doesn't cover.
const WSL_LOCKED: [&str; 2] = ["AllowFirewallUserSetting", "AllowNetworkingModeUserSetting"];
pub const WSL_RULES: [&str; 4] = ["paladin-wsl-doh-TCP", "paladin-wsl-doh-UDP", "paladin-wsl-vpn-TCP", "paladin-wsl-vpn-UDP"];

/// Puts that in place (`on`) or takes it all away. Returns true when something changed.
pub fn vm_lock(on: bool, doh: &[&str]) -> Result<bool> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut changed = false;
    for (path, names) in [(SANDBOX_KEY, &["AllowNetworking"][..]), (WSL_KEY, &WSL_LOCKED[..])] {
        if on {
            let (key, _) = hklm.create_subkey(path)?;
            for name in names {
                if key.get_value::<u32, _>(name).ok() != Some(0) {
                    key.set_value(name, &0u32)?;
                    changed = true;
                }
            }
        } else if let Ok(key) = hklm.open_subkey_with_flags(path, KEY_ALL_ACCESS) {
            for name in names {
                if key.get_value::<u32, _>(name).is_ok() {
                    key.delete_value(name)?;
                    changed = true;
                }
            }
        }
    }
    let script = if on {
        let doh = doh.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
        format!(
            r#"
if (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {{
    $doh = @({doh})
    $want = @(
        @{{ n = 'paladin-wsl-doh-TCP'; p = 'TCP'; ports = @(443, 853); a = $doh; d = 'DNS over HTTPS' }},
        @{{ n = 'paladin-wsl-doh-UDP'; p = 'UDP'; ports = @(443, 853); a = $doh; d = 'DNS over HTTPS' }},
        @{{ n = 'paladin-wsl-vpn-TCP'; p = 'TCP'; ports = @(1194, 1723); a = $null; d = 'VPN ports' }},
        @{{ n = 'paladin-wsl-vpn-UDP'; p = 'UDP'; ports = @(500, 1194, 1701, 4500, 51820); a = $null; d = 'VPN ports' }}
    )
    foreach ($r in $want) {{
        if (Get-NetFirewallHyperVRule -Name $r.n -ErrorAction SilentlyContinue) {{ continue }}
        $rule = @{{ Name = $r.n; DisplayName = "Paladin: WSL can't reach $($r.d) ($($r.p))"; Direction = 'Outbound'; VMCreatorId = '{{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}}'; Protocol = $r.p; RemotePorts = $r.ports; Action = 'Block' }}
        if ($r.a) {{ $rule.RemoteAddresses = $r.a }}
        New-NetFirewallHyperVRule @rule | Out-Null
        'changed'
    }}
}}
"#
        )
    } else {
        format!(
            "if (Get-Command Get-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {{ $r = Get-NetFirewallHyperVRule -Name {} -ErrorAction SilentlyContinue; if ($r) {{ $r | Remove-NetFirewallHyperVRule; 'changed' }} }}",
            WSL_RULES.map(quote).join(",")
        )
    };
    // A rule or command not found still marks the script failed, which PowerShell turns into exit code 1.
    Ok(ps(&format!("{script}\nexit 0"))?.contains("changed") || changed)
}

// ---------- App Control (browser block by file and product name) ----------

pub fn app_control_active_path() -> PathBuf {
    PathBuf::from(std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
        .join(r"System32\CodeIntegrity\CiPolicies\Active")
        .join(format!("{APP_CONTROL_ID}.cip"))
}

fn app_control_copy() -> PathBuf {
    home().join("app-control.cip")
}

pub fn app_control_on() -> bool {
    app_control_active_path().exists()
}

pub fn save_app_control() -> Result<()> {
    if app_control_on() {
        std::fs::copy(app_control_active_path(), app_control_copy())?;
    }
    Ok(())
}

/// Puts the saved App Control policy back if it went missing. Returns true when it had to.
pub fn ensure_app_control() -> Result<bool> {
    if app_control_on() || !app_control_copy().exists() {
        return Ok(false);
    }
    run("CiTool.exe", &["--update-policy", &app_control_copy().to_string_lossy(), "-json"])?;
    Ok(true)
}

pub fn remove_app_control() -> Result<()> {
    if app_control_on() {
        run("CiTool.exe", &["--remove-policy", APP_CONTROL_ID, "-json"])?;
    }
    Ok(())
}

/// Builds an App Control policy that denies these file names and product names, and turns it on.
pub fn apply_app_control(names: &[String], products: &[String]) -> Result<()> {
    let cip = build_app_control(names, products)?;
    let (code, text) = run("CiTool.exe", &["--update-policy", &cip.to_string_lossy(), "-json"])?;
    if code != 0 {
        bail!("CiTool could not apply the app block: {}", text.trim());
    }
    save_app_control()
}

pub fn build_app_control(names: &[String], products: &[String]) -> Result<PathBuf> {
    let out = home().join("app-control");
    std::fs::create_dir_all(&out)?;
    let names = names.iter().map(|n| quote(n)).collect::<Vec<_>>().join(",");
    let products = products.iter().map(|n| quote(n)).collect::<Vec<_>>().join(",");
    let script = format!(
        r#"
$Id = '{APP_CONTROL_ID}'
$Out = {out}
[xml]$x = Get-Content "$env:SystemRoot\schemas\CodeIntegrity\ExamplePolicies\AllowAll.xml"
$ns = $x.SiPolicy.NamespaceURI
$x.SiPolicy.PolicyID = $Id
$x.SiPolicy.BasePolicyID = $Id
($x.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Name').Value.String = 'Paladin apps'
($x.SiPolicy.Settings.Setting | Where-Object ValueName -eq 'Id').Value.String = 'paladin'
$refs = ($x.SiPolicy.SigningScenarios.SigningScenario | Where-Object Value -eq '12').ProductSigners.FileRulesRef
$rules = @(@({names}) | ForEach-Object {{ @{{ FileName = $_ }} }}) + @(@({products}) | ForEach-Object {{ @{{ ProductName = $_ }} }})
$i = 0
foreach ($r in $rules) {{
    $i++
    $d = $x.CreateElement('Deny', $ns)
    $d.SetAttribute('ID', "ID_DENY_PALADIN_$i")
    $d.SetAttribute('FriendlyName', "paladin $($r.Values)")
    foreach ($k in $r.Keys) {{ $d.SetAttribute($k, $r[$k]) }}
    $x.SiPolicy.FileRules.AppendChild($d) | Out-Null
    $ref = $x.CreateElement('FileRuleRef', $ns)
    $ref.SetAttribute('RuleID', "ID_DENY_PALADIN_$i")
    $refs.AppendChild($ref) | Out-Null
}}
$xml = Join-Path $Out 'paladin-apps.xml'
$x.Save($xml)
$cip = Join-Path $Out "$Id.cip"
ConvertFrom-CIPolicy -XmlFilePath $xml -BinaryFilePath $cip | Out-Null
"#,
        out = quote(&out.to_string_lossy())
    );
    ps(&script)?;
    Ok(out.join(format!("{APP_CONTROL_ID}.cip")))
}

pub fn default_denied_products() -> Vec<String> {
    [
        "Google Chrome", "Google Chrome Beta", "Google Chrome Dev", "Google Chrome Canary", "Thorium", "Brave Browser", "Brave",
        "Vivaldi", "Opera", "Opera GX", "Opera Internet Browser", "Opera GX Internet Browser", "Firefox", "Firefox Developer Edition",
        "Firefox Nightly", "LibreWolf", "Waterfox", "Floorp", "Zen", "Zen Browser", "Mullvad Browser", "Tor Browser", "Pale Moon",
        "Basilisk", "SeaMonkey", "Yandex Browser", "Cent Browser", "Iridium", "Maxthon", "Supermium", "Slimjet",
        "Comodo Dragon", "Epic Privacy Browser", "Ghost Browser", "Ungoogled Chromium", "Catsxp", "SRWare Iron",
        "Arc", "Sidekick", "Wavebox", "Falkon", "Midori", "K-Meleon", "Avast Secure Browser", "AVG Secure Browser",
        "CCleaner Browser", "UC Browser", "360 Secure Browser", "QQBrowser", "Sogou Explorer",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

// ---------- "Run as administrator" compatibility setting ----------

const LAYERS: &str = r"Software\Microsoft\Windows NT\CurrentVersion\AppCompatFlags\Layers";

/// On a standard account, an app set to always run as administrator only brings up a password prompt nobody
/// can answer, so it never opens. Takes that setting off the person's apps and off the ones set for all users
/// (their other compatibility settings stay), and returns the apps it was taken off.
pub fn drop_run_as_admin(sid: &str) -> Vec<String> {
    let keys = [
        RegKey::predef(HKEY_USERS).open_subkey_with_flags(format!(r"{sid}\{LAYERS}"), KEY_ALL_ACCESS),
        RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(LAYERS, KEY_ALL_ACCESS),
    ];
    let mut dropped = vec![];
    for key in keys.into_iter().flatten() {
        for (app, value) in key.enum_values().filter_map(|v| v.ok()) {
            let Ok(text) = <String as winreg::types::FromRegValue>::from_reg_value(&value) else { continue };
            let Some(rest) = without_run_as_admin(&text) else { continue };
            let r = if rest.is_empty() { key.delete_value(&app) } else { key.set_value(&app, &rest) };
            if r.is_ok() {
                dropped.push(app);
            }
        }
    }
    dropped
}

/// The compatibility settings without "run as administrator", or None when it wasn't there. Empty when nothing
/// else was set ("~" alone only marks settings made in the Properties dialog).
fn without_run_as_admin(value: &str) -> Option<String> {
    let flags: Vec<&str> = value.split_whitespace().collect();
    if !flags.iter().any(|f| f.eq_ignore_ascii_case("RUNASADMIN")) {
        return None;
    }
    let rest: Vec<&str> = flags.into_iter().filter(|f| !f.eq_ignore_ascii_case("RUNASADMIN")).collect();
    Some(if rest.iter().all(|f| *f == "~") { String::new() } else { rest.join(" ") })
}

// ---------- Image File Execution Options: a cheap block by exe name ----------

fn systray() -> String {
    format!(r"{}\System32\systray.exe", std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into()))
}

pub fn ifeo_blocked() -> Vec<String> {
    let Ok(root) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(IFEO) else { return vec![] };
    root.enum_keys()
        .filter_map(|k| k.ok())
        .filter(|name| {
            root.open_subkey(name)
                .and_then(|k| k.get_value::<String, _>("Debugger"))
                .is_ok_and(|d| d.to_ascii_lowercase().ends_with("systray.exe"))
        })
        .collect()
}

pub fn ifeo_block(exe: &str) -> Result<()> {
    let (key, _) = RegKey::predef(HKEY_LOCAL_MACHINE).create_subkey(format!(r"{IFEO}\{exe}"))?;
    key.set_value("Debugger", &systray())?;
    Ok(())
}

pub fn ifeo_unblock(exe: &str) -> Result<()> {
    if let Ok(key) = RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey_with_flags(format!(r"{IFEO}\{exe}"), KEY_ALL_ACCESS) {
        let _ = key.delete_value("Debugger");
    }
    Ok(())
}

// ---------- Browser policies ----------

/// True when Edge was (re)started after `since`, so it has loaded the current policies.
pub fn edge_started_after(since: i64) -> bool {
    ps("$p = Get-Process msedge -ErrorAction SilentlyContinue | Sort-Object StartTime | Select-Object -First 1; if ($p) { [DateTimeOffset]::new($p.StartTime).ToUnixTimeSeconds() }")
        .ok()
        .and_then(|t| t.trim().parse::<i64>().ok())
        .is_some_and(|t| t > since)
}

/// True when Paladin's own proxy answers a real request on the port, not just when something listens there.
pub fn proxy_alive(port: u16) -> bool {
    (0..3).any(|i| {
        if i > 0 {
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        proxy_answers(port)
    })
}

fn proxy_answers(port: u16) -> bool {
    use std::io::{Read, Write};
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    let Ok(mut s) = std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_secs(2)) else { return false };
    let _ = s.set_read_timeout(Some(std::time::Duration::from_secs(3)));
    let host = crate::filter::proxy::HEALTH_HOST;
    if s.write_all(format!("GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes()).is_err() {
        return false;
    }
    let mut buf = [0u8; 64];
    let n = s.read(&mut buf).unwrap_or(0);
    String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 204")
}

/// Chrome, Chromium and Brave builds that App Control doesn't stop (a test browser, an unlisted build)
/// read these keys: the same filter, no private windows, no secure DNS of their own, no QUIC.
const CHROMIUM_KEYS: [&str; 3] = [r"SOFTWARE\Policies\Google\Chrome", r"SOFTWARE\Policies\Chromium", r"SOFTWARE\Policies\BraveSoftware\Brave"];

pub fn ensure_chromium_policies(proxy_port: u16, filter_ok: bool) -> Result<bool> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let mut changed = false;
    let proxy = json!({ "ProxyMode": "fixed_servers", "ProxyServer": format!("127.0.0.1:{proxy_port}"), "ProxyBypassList": "<local>" })
        .to_string();
    for path in CHROMIUM_KEYS {
        let (key, _) = hklm.create_subkey(path)?;
        if !filter_ok {
            if key.get_value::<String, _>("ProxySettings").is_ok() {
                key.delete_value("ProxySettings")?;
                changed = true;
            }
        } else if key.get_value::<String, _>("ProxySettings").ok().as_deref() != Some(proxy.as_str()) {
            key.set_value("ProxySettings", &proxy)?;
            changed = true;
        }
        if key.get_value::<String, _>("DnsOverHttpsMode").ok().as_deref() != Some("off") {
            key.set_value("DnsOverHttpsMode", &"off".to_string())?;
            changed = true;
        }
        for (name, value) in [("IncognitoModeAvailability", 1u32), ("BrowserGuestModeEnabled", 0), ("QuicAllowed", 0)] {
            if key.get_value::<u32, _>(name).ok() != Some(value) {
                key.set_value(name, &value)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

/// The Edge policies Paladin keeps in place. Returns true when something had to be changed.
/// Edge is only sent through the filter while it answers; otherwise Edge would lose the internet.
pub fn ensure_edge_policies(proxy_port: u16, ca_ok: bool, clear_ublock: bool) -> Result<bool> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    let (edge, _) = hklm.create_subkey(EDGE)?;
    let mut changed = false;
    let proxy = json!({ "ProxyMode": "fixed_servers", "ProxyServer": format!("127.0.0.1:{proxy_port}"), "ProxyBypassList": "<local>" })
        .to_string();
    if !ca_ok || !proxy_alive(proxy_port) {
        if edge.get_value::<String, _>("ProxySettings").is_ok() {
            edge.delete_value("ProxySettings")?;
            changed = true;
        }
    } else if edge.get_value::<String, _>("ProxySettings").ok().as_deref() != Some(proxy.as_str()) {
        edge.set_value("ProxySettings", &proxy)?;
        changed = true;
    }
    // Extensions are the person's own: the filter takes NSFW posts out of Reddit's pages before Edge gets them, so no
    // extension can bring them back. Older versions forced uBlock in and kept extensions off Reddit.
    if edge.get_value::<String, _>("ExtensionSettings").is_ok() {
        edge.delete_value("ExtensionSettings")?;
        changed = true;
    }
    if edge.get_value::<String, _>("DnsOverHttpsMode").ok().as_deref() != Some("off") {
        edge.set_value("DnsOverHttpsMode", &"off".to_string())?;
        changed = true;
    }
    for (name, value) in [
        ("QuicAllowed", 0u32),
        ("BrowserGuestModeEnabled", 0),
        ("StartupBoostEnabled", 0),
    ] {
        if edge.get_value::<u32, _>(name).ok() != Some(value) {
            edge.set_value(name, &value)?;
            changed = true;
        }
    }
    // InPrivate stays available: the proxy and DNS filter apply there too.
    if edge.get_value::<u32, _>("InPrivateModeAvailability").is_ok() {
        edge.delete_value("InPrivateModeAvailability")?;
        changed = true;
    }
    // Background mode stays the person's choice, so installed web apps (WhatsApp, Messenger) can notify (D15).
    if edge.get_value::<u32, _>("BackgroundModeEnabled").is_ok() {
        edge.delete_value("BackgroundModeEnabled")?;
        changed = true;
    }
    let (list, _) = edge.create_subkey("URLBlocklist")?;
    for (i, url) in ["reddit.com/settings", "reddit.com/prefs", "reddit.com/over18"].iter().enumerate() {
        let name = (i + 1).to_string();
        if list.get_value::<String, _>(&name).ok().as_deref() != Some(*url) {
            list.set_value(&name, &url.to_string())?;
            changed = true;
        }
    }
    // The old blocker wrote keyword rules into uBlock's own filters. Until Edge has restarted once,
    // uBlock is told to empty that list; after that Paladin leaves uBlock's settings to the person.
    let ubo_policy = format!(r"3rdparty\extensions\{UBO}\policy");
    let clear = json!({ "filters": [] }).to_string();
    if clear_ublock {
        let (p, _) = edge.create_subkey(&ubo_policy)?;
        if p.get_value::<String, _>("toOverwrite").ok().as_deref() != Some(clear.as_str()) || p.get_value::<u32, _>("disableDashboard").is_ok() {
            let _ = p.delete_value("disableDashboard");
            p.set_value("toOverwrite", &clear)?;
            changed = true;
        }
    } else if edge.open_subkey(format!(r"3rdparty\extensions\{UBO}")).is_ok() {
        edge.delete_subkey_all(format!(r"3rdparty\extensions\{UBO}"))?;
        changed = true;
    }
    if let Ok(force) = edge.open_subkey_with_flags("ExtensionInstallForcelist", KEY_ALL_ACCESS) {
        for (name, value) in force.enum_values().filter_map(|v| v.ok()) {
            if value.to_string().contains(UBO) {
                force.delete_value(&name)?;
                changed = true;
            }
        }
    }
    Ok(changed)
}

pub fn export_policies(dir: &Path) -> Result<()> {
    if dir.exists() {
        std::fs::remove_dir_all(dir)?;
    }
    std::fs::create_dir_all(dir)?;
    for (i, key) in POLICY_KEYS.iter().enumerate() {
        if RegKey::predef(HKEY_LOCAL_MACHINE).open_subkey(key.trim_start_matches(r"HKLM\")).is_ok() {
            let file = dir.join(format!("{}.reg", i + 1));
            let (code, text) = run("reg.exe", &["export", key, &file.to_string_lossy(), "/y"])?;
            if code != 0 {
                bail!("could not save {key}: {}", text.trim());
            }
        }
    }
    Ok(())
}

pub fn delete_policies() -> Result<()> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for key in POLICY_KEYS {
        let sub = key.trim_start_matches(r"HKLM\");
        if hklm.open_subkey(sub).is_ok() {
            hklm.delete_subkey_all(sub).with_context(|| format!("removing {key}"))?;
        }
    }
    Ok(())
}

pub fn import_policies(dir: &Path) -> Result<()> {
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(()) };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "reg") {
            let (code, text) = run("reg.exe", &["import", &path.to_string_lossy()])?;
            if code != 0 {
                bail!("could not restore {}: {}", path.display(), text.trim());
            }
        }
    }
    Ok(())
}

// ---------- Paladin's certificate ----------

pub fn install_ca(cert: &Path) -> Result<()> {
    let (code, text) = run("certutil.exe", &["-addstore", "-f", "Root", &cert.to_string_lossy()])?;
    if code != 0 {
        bail!("certutil could not add Paladin's certificate: {}", text.trim());
    }
    Ok(())
}

/// True when the exact certificate in `cert` (matched by its SHA-1 thumbprint) is in the machine's Root store.
/// Read from the registry, so the check every minute starts no program.
pub fn ca_installed(cert: &Path) -> bool {
    let Some(thumb) = thumbprint(cert) else { return false };
    RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey(format!(r"SOFTWARE\Microsoft\SystemCertificates\ROOT\Certificates\{thumb}"))
        .is_ok()
}

fn thumbprint(cert: &Path) -> Option<String> {
    use base64::Engine;
    use sha1::Digest;
    let pem = std::fs::read_to_string(cert).ok()?;
    let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
    let der = base64::engine::general_purpose::STANDARD.decode(body.trim()).ok()?;
    Some(sha1::Sha1::digest(&der).iter().map(|b| format!("{b:02X}")).collect())
}

pub fn remove_ca() -> Result<()> {
    run("certutil.exe", &["-delstore", "Root", crate::filter::proxy::CA_NAME])?;
    Ok(())
}

// ---------- accounts ----------

/// The SIDs in the Administrators group, read through ADSI: Get-LocalGroupMember fails outright when the
/// group holds a deleted account's leftover SID.
pub fn admin_members() -> Result<Vec<String>> {
    let out = ps(&format!(
        r#"
$name = (New-Object Security.Principal.SecurityIdentifier('{ADMINS_SID}')).Translate([Security.Principal.NTAccount]).Value.Split('\')[-1]
$g = [ADSI]"WinNT://$env:COMPUTERNAME/$name,group"
@($g.Invoke('Members')) | ForEach-Object {{
    $bytes = $_.GetType().InvokeMember('objectSid', 'GetProperty', $null, $_, $null)
    (New-Object Security.Principal.SecurityIdentifier($bytes, 0)).Value
}}
"#
    ))?;
    Ok(out.lines().map(str::trim).filter(|l| l.starts_with("S-1-")).map(String::from).collect())
}

pub fn is_admin(sid: &str) -> Result<bool> {
    Ok(admin_members()?.iter().any(|m| m == sid))
}

/// Whether this process's own sign-in carries the Administrators group, elevated or not. An account made admin
/// gets it only from its next sign-in.
pub fn signed_in_as_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{
        CreateWellKnownSid, EqualSid, GetTokenInformation, TokenGroups, WinBuiltinAdministratorsSid, SECURITY_MAX_SID_SIZE, TOKEN_GROUPS, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut admins = [0u8; SECURITY_MAX_SID_SIZE as usize];
        let mut size = SECURITY_MAX_SID_SIZE;
        let mut token: HANDLE = std::ptr::null_mut();
        if CreateWellKnownSid(WinBuiltinAdministratorsSid, std::ptr::null_mut(), admins.as_mut_ptr().cast(), &mut size) == 0
            || OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0
        {
            return false;
        }
        let mut len = 0u32;
        GetTokenInformation(token, TokenGroups, std::ptr::null_mut(), 0, &mut len);
        // u64s keep the buffer aligned for the pointers inside it.
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        let ok = GetTokenInformation(token, TokenGroups, buf.as_mut_ptr().cast(), len, &mut len) != 0;
        CloseHandle(token);
        if !ok {
            return false;
        }
        let groups = &*(buf.as_ptr() as *const TOKEN_GROUPS);
        std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize).iter().any(|g| EqualSid(g.Sid, admins.as_mut_ptr().cast()) != 0)
    }
}

/// True when Windows' recovery screens (WinRE) are switched on.
pub fn recovery_enabled() -> bool {
    run("reagentc.exe", &["/info"]).is_ok_and(|(_, t)| {
        let t = t.to_ascii_lowercase();
        t.contains("enabled") && !t.contains("disabled")
    })
}

pub fn add_admin(sid: &str) -> Result<()> {
    ps(&format!("Add-LocalGroupMember -SID '{ADMINS_SID}' -Member {}", quote(sid)))?;
    Ok(())
}

pub fn remove_admin(sid: &str) -> Result<()> {
    ps(&format!("Remove-LocalGroupMember -SID '{ADMINS_SID}' -Member {}", quote(sid)))?;
    Ok(())
}

pub fn hidden_admin_sid() -> Result<Option<String>> {
    let out = ps(&format!("$u = Get-LocalUser -Name '{ADMIN_NAME}' -ErrorAction SilentlyContinue; if ($u) {{ $u.SID.Value }}"))?;
    Ok(Some(out).filter(|s| s.starts_with("S-1-5-")))
}

/// Creates the hidden admin, or resets its password. The password only ever lives in Paladin's encrypted store.
pub fn set_hidden_admin(password: &str) -> Result<()> {
    ps(&format!(
        r#"
$pw = ConvertTo-SecureString {pw} -AsPlainText -Force
$u = Get-LocalUser -Name '{ADMIN_NAME}' -ErrorAction SilentlyContinue
if (-not $u) {{
    New-LocalUser -Name '{ADMIN_NAME}' -Password $pw -PasswordNeverExpires -AccountNeverExpires -UserMayNotChangePassword -Description 'Paladin' | Out-Null
    $u = Get-LocalUser -Name '{ADMIN_NAME}'
}} else {{
    Set-LocalUser -Name '{ADMIN_NAME}' -Password $pw
}}
if (-not @(Get-LocalGroupMember -SID '{ADMINS_SID}' | Where-Object {{ $_.SID.Value -eq $u.SID.Value }}).Count) {{
    Add-LocalGroupMember -SID '{ADMINS_SID}' -Member $u
}}
$hide = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\SpecialAccounts\UserList'
New-Item -Force $hide | Out-Null
New-ItemProperty -Force -Path $hide -Name '{ADMIN_NAME}' -Value 0 -PropertyType DWord | Out-Null
"#,
        pw = quote(password)
    ))?;
    Ok(())
}

/// Signs the account out of every Windows session it has, so admin rights from before a lock don't linger.
pub fn sign_out(sid: &str) -> Result<usize> {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSEnumerateSessionsW, WTSFreeMemory, WTSLogoffSession, WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE,
        WTS_SESSION_INFOW,
    };
    let account = ps(&format!(
        "(New-Object System.Security.Principal.SecurityIdentifier('{}')).Translate([System.Security.Principal.NTAccount]).Value",
        sid.replace('\'', "")
    ))?;
    let name = account.trim().rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
    if name.is_empty() {
        anyhow::bail!("couldn't find the account name");
    }
    let mut signed_out = 0;
    unsafe {
        let mut list: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
        let mut count = 0u32;
        if WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut list, &mut count) == 0 {
            anyhow::bail!("couldn't list the sessions");
        }
        for info in std::slice::from_raw_parts(list, count as usize) {
            let mut buf: windows_sys::core::PWSTR = std::ptr::null_mut();
            let mut bytes = 0u32;
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, info.SessionId, WTSUserName, &mut buf, &mut bytes) == 0 {
                continue;
            }
            let len = (0..).take_while(|&i| *buf.add(i) != 0).count();
            let user = String::from_utf16_lossy(std::slice::from_raw_parts(buf, len)).to_ascii_lowercase();
            WTSFreeMemory(buf as _);
            if user == name && WTSLogoffSession(WTS_CURRENT_SERVER_HANDLE, info.SessionId, 0) != 0 {
                signed_out += 1;
            }
        }
        WTSFreeMemory(list as _);
    }
    Ok(signed_out)
}

/// Checks the hidden admin's password with Windows itself. (The earlier .NET check went through file sharing
/// on this PC and failed with "network name is no longer available" when that path was down.)
pub fn admin_password_works(password: &str) -> Result<bool> {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{LogonUserW, LOGON32_LOGON_INTERACTIVE, LOGON32_LOGON_NETWORK, LOGON32_PROVIDER_DEFAULT};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let (user, domain, pass) = (wide(ADMIN_NAME), wide("."), wide(password));
    for kind in [LOGON32_LOGON_NETWORK, LOGON32_LOGON_INTERACTIVE] {
        let mut token: HANDLE = std::ptr::null_mut();
        let ok = unsafe { LogonUserW(user.as_ptr(), domain.as_ptr(), pass.as_ptr(), kind, LOGON32_PROVIDER_DEFAULT, &mut token) };
        if ok != 0 {
            unsafe { CloseHandle(token) };
            return Ok(true);
        }
    }
    Ok(false)
}

pub fn recovery(enable: bool) {
    let _ = run("reagentc.exe", &[if enable { "/enable" } else { "/disable" }]);
}

// ---------- winget, run as SYSTEM ----------

pub fn winget_path() -> Result<String> {
    let out = ps(r"Get-ChildItem 'C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_*_x64__8wekyb3d8bbwe\winget.exe' -ErrorAction SilentlyContinue |
        Sort-Object { [version](($_.Directory.Name -split '_')[1]) } -Descending | Select-Object -First 1 -ExpandProperty FullName")?;
    if out.is_empty() {
        bail!("winget was not found for SYSTEM.");
    }
    Ok(out)
}

pub fn winget(args: &[&str]) -> Result<(i32, String)> {
    run_for(&winget_path()?, args, 30 * 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_browser_program_is_read_from_its_command() {
        assert_eq!(program_of(r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --single-argument %1"#), PathBuf::from(r"C:\Program Files\Google\Chrome\Application\chrome.exe"));
        assert_eq!(program_of(r"C:\Opera\launcher.exe -noautoupdate"), PathBuf::from(r"C:\Opera\launcher.exe"));
    }

    #[test]
    fn every_kind_of_single_quote_is_escaped() {
        assert_eq!(ps_escape("a'b"), "a''b");
        assert_eq!(ps_escape("a\u{2019};calc;\u{2018}"), "a\u{2019}\u{2019};calc;\u{2018}\u{2018}");
    }

    #[test]
    fn only_run_as_admin_comes_off_an_apps_compatibility_settings() {
        assert_eq!(without_run_as_admin("~ RUNASADMIN"), Some(String::new()));
        assert_eq!(without_run_as_admin("RUNASADMIN"), Some(String::new()));
        assert_eq!(without_run_as_admin("~ RUNASADMIN WIN7RTM"), Some("~ WIN7RTM".into()));
        assert_eq!(without_run_as_admin("HIGHDPIAWARE runasadmin "), Some("HIGHDPIAWARE".into()));
        assert_eq!(without_run_as_admin("~ HIGHDPIAWARE"), None);
        assert_eq!(without_run_as_admin(""), None);
    }

    #[test]
    fn the_pass_section_of_the_hosts_file_comes_and_goes_alone() {
        let base = "# Copyright\r\n127.0.0.1 localhost\r\n";
        let with = hosts_with(base, &["example.com".into()]);
        assert!(with.starts_with(base));
        assert!(with.contains("0.0.0.0 example.com\r\n:: example.com\r\n0.0.0.0 www.example.com"));
        assert_eq!(hosts_with(&with, &["example.com".into()]), with);
        assert_eq!(hosts_with(&with, &[]), base);
        // His own lines after the section stay.
        let mine = format!("{with}1.2.3.4 mine.lan\r\n");
        assert_eq!(hosts_with(&mine, &[]), format!("{base}1.2.3.4 mine.lan\r\n"));
    }

    #[test]
    fn windows_tools_come_from_system32() {
        let p = full_path("powershell.exe");
        assert!(p.to_string_lossy().to_ascii_lowercase().contains(r"system32\windowspowershell\v1.0"), "{p:?}");
        assert!(full_path("sc.exe").to_string_lossy().to_ascii_lowercase().contains("system32"));
        assert_eq!(full_path(r"C:\x\y.exe"), PathBuf::from(r"C:\x\y.exe"));
    }

    #[test]
    fn a_wrong_admin_password_is_refused_not_an_error() {
        assert!(!admin_password_works("definitely-not-the-password").unwrap());
    }

    #[test]
    fn thumbprint_matches_certutil() {
        let key = hudsucker::rcgen::KeyPair::generate().unwrap();
        let cert = hudsucker::rcgen::CertificateParams::new(vec!["x.test".to_string()]).unwrap().self_signed(&key).unwrap();
        let path = std::env::temp_dir().join("paladin-thumb-test.crt");
        std::fs::write(&path, cert.pem()).unwrap();
        let (_, text) = run("certutil.exe", &["-dump", &path.to_string_lossy()]).unwrap();
        let want: String = text
            .lines()
            .find(|l| l.contains("Cert Hash(sha1)"))
            .and_then(|l| l.split(':').nth(1))
            .unwrap()
            .chars()
            .filter(|c| c.is_ascii_hexdigit())
            .collect();
        assert_eq!(thumbprint(&path).unwrap(), want.to_uppercase());
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn dns_fingerprint_reads_the_registry() {
        assert!(dns_fingerprint().contains("}="), "no interfaces read");
    }

    #[test]
    fn powershell_runs_hidden() {
        assert_eq!(ps("1 + 1").unwrap(), "2");
        assert!(ps("throw 'nope'").is_err());
    }

    #[test]
    #[ignore = "reads this PC's real settings"]
    fn reads_this_pc() {
        let me = ps("[Security.Principal.WindowsIdentity]::GetCurrent().User.Value").unwrap();
        assert!(is_admin(&me).unwrap());
        assert!(!is_admin("S-1-5-21-1-2-3-4").unwrap());
        assert!(!ca_installed(std::path::Path::new(r"C:\Windows\win.ini")));
        assert!(local_dns_answers());
        assert!(hidden_admin_sid().unwrap().is_some());
    }

    #[test]
    #[ignore = "builds a policy file with ConfigCI"]
    fn builds_app_control() {
        let dir = std::env::temp_dir().join("paladin-test-home");
        unsafe { std::env::set_var("PALADIN_HOME", &dir) };
        let names: Vec<String> = BROWSERS.iter().map(|b| b.to_string()).chain(["game.exe".to_string()]).collect();
        let cip = build_app_control(&names, &default_denied_products()).unwrap();
        assert!(std::fs::metadata(&cip).unwrap().len() > 1000);
        let xml = std::fs::read_to_string(dir.join(r"app-control\paladin-apps.xml")).unwrap();
        assert!(xml.contains("game.exe") && xml.contains("Google Chrome"));
    }
}

