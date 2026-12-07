//! Locked notes on the PC: the text is encrypted with the service's own DPAPI key (SYSTEM), so no signed-in
//! account can read the file, and the service shows a note only once its wait is over.

use anyhow::{anyhow, Result};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use paladin_core::notes::{self, Notes, State};
use serde_json::json;

use crate::clock::{left, local_text};
use crate::service::state::home;
use crate::system::secrets;

fn dir() -> std::path::PathBuf {
    home().join("box")
}

/// True when the box holds notes, so removing Paladin can say they go with it.
pub fn any() -> bool {
    Notes::open(&dir()).is_ok_and(|b| !b.is_empty())
}

/// The notes without their text, for the window. Empty when the box can't be read.
pub fn shown(now: i64) -> Vec<paladin_core::notes::Shown> {
    Notes::open(&dir()).map(|b| b.list(now)).unwrap_or_default()
}

fn id(arg: &str) -> Result<u32> {
    arg.trim().trim_start_matches('#').parse().map_err(|_| anyhow!("give the note's number, like 'paladin note open 1'"))
}

pub fn handle(arg: &str, now: i64) -> Result<String> {
    handle_in(&dir(), arg, now)
}

fn handle_in(dir: &std::path::Path, arg: &str, now: i64) -> Result<String> {
    let open = || Notes::open(dir);
    let (sub, rest) = arg.trim().split_once(' ').unwrap_or((arg.trim(), ""));
    let rest = rest.trim();
    Ok(match sub {
        "" | "list" => list(&open()?, now),
        "json" => serde_json::to_string(&open()?.list(now))?,
        "lock" | "seal" => {
            let v: serde_json::Value = serde_json::from_str(rest).map_err(|_| anyhow!("lock takes the note as JSON"))?;
            let text = v["text"].as_str().unwrap_or("");
            if text.trim().is_empty() {
                return Ok("A note needs some text.".into());
            }
            if text.len() > 4000 {
                return Ok("A note holds 4000 characters at most.".into());
            }
            let Some(hours) = v["hours"].as_i64().filter(|h| (notes::MIN_HOURS..=notes::MAX_HOURS).contains(h)) else {
                return Ok("A note waits 1 hour to 30 days.".into());
            };
            let sealed = STANDARD.encode(secrets::protect(text.as_bytes())?);
            let title = v["title"].as_str().unwrap_or("").trim().to_string();
            let n = open()?.seal(&title, &sealed, hours, now)?;
            format!("Locked note {n}, \"{title}\". Reading it waits {} from when you ask.", paladin_core::rules::wait_text(hours))
        }
        "open" | "ask" => {
            let n = id(rest)?;
            let mut b = open()?;
            match b.ask(n, now)? {
                State::Open => format!("Note {n} is open. Read it with 'paladin note show {n}'."),
                _ => {
                    let until = b.list(now).into_iter().find(|s| s.id == n).map(|s| s.until).unwrap_or(now);
                    format!("Note {n} opens in {} ({}). Cancel with 'paladin note close {n}'.", left(until - now), local_text(until))
                }
            }
        }
        "show" => {
            let n = id(rest)?;
            let b = open()?;
            match b.sealed_text(n, now)? {
                Some(sealed) => {
                    let blob = STANDARD.decode(sealed.trim())?;
                    String::from_utf8(secrets::unprotect(&blob)?)?
                }
                None => match b.list(now).into_iter().find(|s| s.id == n) {
                    Some(s) if s.state == State::Waiting => format!("Not yet. Note {n} opens in {}.", left(s.until - now)),
                    _ => format!("Note {n} is locked. Ask to read it with 'paladin note open {n}'."),
                },
            }
        }
        "close" | "cancel" => {
            let n = id(rest)?;
            open()?.close(n)?;
            format!("Note {n} is locked.")
        }
        "delete" => {
            let n = id(rest)?;
            let title = open()?.delete(n)?;
            format!("Deleted note {n}, \"{title}\".")
        }
        _ => "Use: paladin note list | lock <wait> <name> | open <n> | show <n> | close <n> | delete <n>".into(),
    })
}

fn list(b: &Notes, now: i64) -> String {
    let all = b.list(now);
    if all.is_empty() {
        return "No locked notes. Lock one with 'paladin note lock 7d <name>'.".into();
    }
    all
        .iter()
        .map(|n| {
            let wait = paladin_core::rules::wait_text(n.hours);
            match n.state {
                State::Sealed => format!("{}. {}: locked, reading waits {wait}", n.id, n.title),
                State::Waiting => format!("{}. {}: opens in {}", n.id, n.title, left(n.until - now)),
                State::Open => format!("{}. {}: open for {} more", n.id, n.title, left(n.until - now)),
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The JSON a lock request carries, for the CLI and the window.
pub fn seal_arg(title: &str, hours: i64, text: &str) -> String {
    format!("lock {}", json!({ "title": title, "hours": hours, "text": text }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_pc_note_stays_sealed_until_its_wait_is_over() {
        let dir = std::env::temp_dir().join(format!("paladin-pc-notes-{}", paladin_core::store::random_hex(4)));
        let handle = |a: &str, t: i64| handle_in(&dir, a, t);
        let t = 2_000_000_000;
        let said = handle(&seal_arg("Signing key", 168, "hunter2 \"quoted\""), t).unwrap();
        assert!(said.starts_with("Locked note 1"), "{said}");
        assert!(handle("show 1", t).unwrap().contains("is locked"));
        assert!(handle("open 1", t + 10).unwrap().starts_with("Note 1 opens in"));
        assert!(handle("show 1", t + 168 * 3600).unwrap().starts_with("Not yet"));
        assert_eq!(handle("show 1", t + 10 + 168 * 3600).unwrap(), "hunter2 \"quoted\"");
        // The file never holds the text as typed.
        let file = std::fs::read_to_string(dir.join("notes.json")).unwrap();
        assert!(!file.contains("hunter2"));
        assert!(handle("list", t + 10 + 168 * 3600).unwrap().contains("open for"));
        assert_eq!(handle("close 1", t + 11 + 168 * 3600).unwrap(), "Note 1 is locked.");
        assert!(handle("show 1", t + 12 + 168 * 3600).unwrap().contains("is locked"));
        assert!(handle(&seal_arg("x", 0, "y"), t).unwrap().contains("1 hour to 30 days"));
        assert!(handle(&seal_arg("x", 24, " "), t).unwrap().contains("needs some text"));
        assert!(handle("delete 1", t).unwrap().starts_with("Deleted note 1"));
        let _ = std::fs::remove_dir_all(dir);
    }
}
