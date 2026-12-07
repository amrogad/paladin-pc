//! Admin commands, run as the system for a person who isn't an administrator. One rule: every command waits
//! the time lock, then runs once through cmd.exe as typed (with no time lock set yet, that's at once). A
//! command that names Paladin, its DNS filter or its hidden admin never runs. Whatever runs is reported
//! afterwards with what it changed in the places that hand out power or outlast it (administrators,
//! services, scheduled tasks, startup entries, app redirects), and Paladin's own rounds put its protection
//! back as usual.

use std::collections::BTreeMap;

use anyhow::{bail, Result};

use crate::system;

/// Longest command Paladin keeps: one command line, not a script.
pub const MAX_LEN: usize = 2000;
/// Windows' repair tools (DISM's RestoreHealth) can take most of an hour.
const TIMEOUT_SECONDS: u64 = 60 * 60;
const MAX_OUTPUT: usize = 8000;
const MAX_LISTED: usize = 15;

/// Why Paladin won't keep this command, or None.
pub fn refusal(text: &str) -> Option<&'static str> {
    if text.trim().is_empty() {
        return Some("Give the exact command in quotes: paladin admin-run \"<command>\"");
    }
    if text.len() > MAX_LEN {
        return Some("That's longer than one command. Put it in a script file and ask to run the script.");
    }
    if text.contains(['\n', '\r', '\0']) {
        return Some("One line only.");
    }
    None
}

/// Names a command may never carry: Paladin itself, its DNS filter, its firewall rules and hidden admin
/// ("paladinadmin" is the hidden admin).
const NEVER_WORDS: [&str; 2] = ["paladin", "adguard"];

/// Why this command never runs, or None. Only what it says counts: a command can reach Paladin without
/// naming it, which is why every command waits the time lock.
pub fn never(text: &str) -> Option<String> {
    // cmd.exe drops ^ and quotes, so "pal^adin" and "pal""adin" both name Paladin, and %x:~0,0% is
    // nothing at all. Windows compares names in upper case, Unicode included ("Paladın" is "PALADIN").
    let plain: String = text.chars().filter(|c| !matches!(c, '^' | '"')).collect::<String>().to_uppercase();
    let unvaried = without_variables(&plain);
    let names = |t: &str| NEVER_WORDS.iter().any(|w| t.contains(&w.to_uppercase()));
    if names(&plain) || names(&unvaried) || wildcard_names(&unvaried) {
        return Some("No. That command names Paladin, its DNS filter or its hidden admin, so it never runs.".to_string());
    }
    // A short name (PROGRA~3\PALADI~1) is a folder under another name. Looking it up would mean touching
    // files (or a share someone names) while every other request waits, so it's simply not taken.
    let b = plain.as_bytes();
    (0..b.len().saturating_sub(1))
        .any(|i| b[i] == b'~' && b[i + 1].is_ascii_digit())
        .then(|| "No. Write folders by their full names, not short names like PROGRA~1.".to_string())
}

/// Names Windows could match a wildcard against to reach Paladin: its folders, programs and services.
const NAMES_REACHED: [&str; 6] = ["PALADIN", "PALADIN.EXE", "PALADIN-APP.EXE", "ADGUARDHOME", "ADGUARDHOME.EXE", "PALADINADMIN"];

/// True when a word with * or ? in it could match one of Paladin's names ("Palad?n", "Pal*", "*").
fn wildcard_names(t: &str) -> bool {
    t.split(|c: char| c.is_whitespace() || matches!(c, '\\' | '/' | ':' | '\'' | '=' | ','))
        .filter(|w| w.contains(['*', '?']))
        .any(|w| NAMES_REACHED.iter().any(|n| matches_wildcard(w.as_bytes(), n.as_bytes())))
}

fn matches_wildcard(p: &[u8], s: &[u8]) -> bool {
    match (p.first(), s.first()) {
        (None, None) => true,
        (Some(b'*'), _) => matches_wildcard(&p[1..], s) || (!s.is_empty() && matches_wildcard(p, &s[1..])),
        (Some(b'?'), Some(_)) => matches_wildcard(&p[1..], &s[1..]),
        // Windows' "?" also matches nothing at the end of a name.
        (Some(b'?'), None) => matches_wildcard(&p[1..], s),
        (Some(a), Some(b)) => a == b && matches_wildcard(&p[1..], &s[1..]),
        _ => false,
    }
}

/// The text with every %...% taken out.
fn without_variables(t: &str) -> String {
    let mut out = String::new();
    let mut inside = false;
    for c in t.chars() {
        if c == '%' {
            inside = !inside;
        } else if !inside {
            out.push(c);
        }
    }
    out
}

const SNAPSHOT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$o = [ordered]@{}
$o.admins = @(Get-LocalGroupMember -SID 'S-1-5-32-544' | ForEach-Object { $_.SID.Value + ' ' + $_.Name })
$o.services = @(Get-CimInstance Win32_Service | ForEach-Object { $_.Name + ' | ' + $_.StartName + ' | ' + $_.StartMode + ' | ' + $_.PathName })
$o.tasks = @(Get-ScheduledTask | ForEach-Object { $_.TaskPath + $_.TaskName + ' | ' + $_.Principal.UserId + ' | ' + $_.State + ' | ' + (($_.Actions | ForEach-Object { $_.Execute + ' ' + $_.Arguments }) -join '; ') })
$o.startup = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon') | ForEach-Object { $k = $_; $p = Get-ItemProperty $k; if ($p) { $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { $k + ' ' + $_.Name + ' = ' + $_.Value } } }
$o.redirects = @(Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options' | ForEach-Object { $d = (Get-ItemProperty $_.PSPath).Debugger; if ($d) { $_.PSChildName + ' -> ' + $d } })
$o | ConvertTo-Json -Compress -Depth 3
"#;

pub type Snapshot = BTreeMap<String, Vec<String>>;

pub fn snapshot() -> Result<Snapshot> {
    let (code, text) = system::run_for("powershell.exe", &["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", SNAPSHOT], 120)?;
    if code != 0 {
        bail!("couldn't list what's set up on this PC (code {code})");
    }
    let start = text.find('{').unwrap_or(0);
    let v: serde_json::Value = serde_json::from_str(text[start..].trim())?;
    let mut out = Snapshot::new();
    for (k, items) in v.as_object().into_iter().flatten() {
        let list = match items {
            serde_json::Value::Array(a) => a.iter().filter_map(|i| i.as_str().map(str::to_string)).collect(),
            serde_json::Value::String(s) => vec![s.clone()],
            _ => Vec::new(),
        };
        out.insert(k.clone(), list);
    }
    // Windows always has services, scheduled tasks and administrators; none means they couldn't be read
    // (a command can stop the services that list them).
    for key in ["admins", "services", "tasks"] {
        if out.get(key).is_none_or(|l| l.is_empty()) {
            bail!("the {key} list came back empty");
        }
    }
    Ok(out)
}

const NAMES: [(&str, &str); 5] = [
    ("admins", "Administrators"),
    ("services", "Services"),
    ("tasks", "Scheduled tasks"),
    ("startup", "Startup entries"),
    ("redirects", "App redirects"),
];

/// What changed between two snapshots, in words, up to `cap` lines a kind. Empty when nothing did.
pub fn changes(before: &Snapshot, after: &Snapshot, cap: usize) -> String {
    let mut out = String::new();
    for (key, name) in NAMES {
        let empty = Vec::new();
        let b = before.get(key).unwrap_or(&empty);
        let a = after.get(key).unwrap_or(&empty);
        let added: Vec<&String> = a.iter().filter(|x| !b.contains(x)).collect();
        let removed: Vec<&String> = b.iter().filter(|x| !a.contains(x)).collect();
        for (sign, list) in [("+", added), ("-", removed)] {
            for line in list.iter().take(cap) {
                out.push_str(&format!("{name} {sign} {line}\n"));
            }
            if list.len() > cap {
                out.push_str(&format!("{name} {sign} ...and {} more (all of them are in Paladin's log)\n", list.len() - cap));
            }
        }
    }
    out
}

/// Runs a command whose wait is over as the system, hidden, through cmd.exe as typed.
pub fn run(text: &str) -> Result<String> {
    if let Some(why) = refusal(text) {
        bail!("{why}");
    }
    if let Some(why) = never(text) {
        bail!("{why}");
    }
    watched(|| system::run_raw("cmd.exe", &format!("/d /s /c \"{text}\""), TIMEOUT_SECONDS))
}

/// Runs `go`, then says what it printed and what it changed.
fn watched(go: impl FnOnce() -> Result<(i32, String)>) -> Result<String> {
    let before = snapshot();
    let (code, output) = go()?;
    // Some Windows tools (sfc) write UTF-16, which reads as letters with nothing between them.
    let mut output = output.replace('\0', "").trim().to_string();
    if output.len() > MAX_OUTPUT {
        let mut end = MAX_OUTPUT;
        while !output.is_char_boundary(end) {
            end -= 1;
        }
        output.truncate(end);
        output.push_str("\n...(cut)");
    }
    let after = snapshot();
    let changed = match (&before, &after) {
        (Ok(b), Ok(a)) => {
            let c = changes(b, a, MAX_LISTED);
            if c.is_empty() {
                "It added or removed no administrators, services, scheduled tasks, startup entries or app redirects.".to_string()
            } else {
                // The log keeps every line; the answer shows the first few of each kind.
                crate::service::tick::log(&format!("an admin command changed:\n{}", changes(b, a, usize::MAX)));
                format!("What it changed:\n{c}")
            }
        }
        _ => {
            let why = [before.as_ref().err(), after.as_ref().err()].into_iter().flatten().map(|e| format!("{e:#}")).collect::<Vec<_>>().join("; ");
            crate::service::tick::log(&format!("an admin command ran, but what it changed couldn't be listed: {why}"));
            format!("Paladin couldn't list what it changed ({why}). Treat it as having changed anything.")
        }
    };
    Ok(format!(
        "Ran as admin (exit code {code}).\n{output}\n{changed}\nPaladin puts its own filter, DNS and browser rules back within a minute, as always. It doesn't undo anything else the command did."
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals() {
        assert!(refusal("").is_some());
        assert!(refusal("a\nb").is_some());
        assert!(refusal(&"x".repeat(MAX_LEN + 1)).is_some());
        assert!(refusal("sc query FanControl.Service").is_none());
    }

    #[test]
    fn never_means_never() {
        for t in [
            "sc stop Paladin",
            "net stop pal^adin",
            "sc stop \"Pal\"\"adin\"",
            "sc delete AdGuardHome",
            "net user paladinadmin x",
            "netsh advfirewall firewall delete rule name=paladin-block-dns-UDP",
            "sc stop pal%os:~0,0%adin",
            "del C:\\ProgramData\\Palad\u{131}n\\state.json",
            "sort x /o C:\\PROGRA~3\\PALADI~1\\state.json",
        ] {
            assert!(never(t).is_some(), "{t}");
        }
        for t in [r"del C:\ProgramData\Palad?n\state.json", r"del C:\ProgramData\P*\state.json", "taskkill /im pal*", r"rd /s /q C:\ProgramData\*", "sc stop ?????????"] {
            assert!(never(t).is_some(), "{t}");
        }
        assert!(never("sfc /scannow").is_none());
        assert!(never(r"del C:\Users\Public\*.tmp").is_none());
    }

    #[test]
    fn changes_are_listed_both_ways() {
        let mut b = Snapshot::new();
        b.insert("admins".into(), vec!["S-1-5-21-1 PC\\admin".into()]);
        b.insert("services".into(), vec!["A | LocalSystem | Auto | a.exe".into()]);
        let mut a = b.clone();
        a.get_mut("admins").unwrap().push("S-1-5-21-2 PC\\user".into());
        a.insert("services".into(), vec![]);
        let c = changes(&b, &a, MAX_LISTED);
        assert!(c.contains("Administrators + S-1-5-21-2 PC\\user"));
        assert!(c.contains("Services - A | LocalSystem"));
        assert_eq!(changes(&b, &b, MAX_LISTED), "");
        let mut many = b.clone();
        many.insert("services".into(), (0..20).map(|i| format!("S{i}")).collect());
        assert!(changes(&b, &many, 15).contains("...and 5 more"));
        assert!(!changes(&b, &many, usize::MAX).contains("more"));
    }
}
