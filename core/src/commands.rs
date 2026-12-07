//! The phone's commands against the shared rules and the locked notes, apart from the Wi-Fi ones.
//! The JNI door calls these, and so does the fixture writer the Kotlin port is checked against.

use std::sync::{Mutex, MutexGuard};

use serde_json::{json, Value};

use crate::notes::Notes;
use crate::rules::Kind;
use crate::store::Store;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs one command and returns its answer: plain text, or JSON for "view", "notes" and "note-ask".
/// `devices` is only asked for by "view", before the store is taken.
pub fn reply(
    store: &Mutex<Store>,
    notes: &Mutex<Result<Notes, String>>,
    cmd: &str,
    arg: &str,
    parent_ok: bool,
    now: i64,
    devices: &dyn Fn() -> Value,
) -> String {
    // A panic must never cross into Java: it would take the whole app (and the guard) down.
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(store, notes, cmd, arg, parent_ok, now, devices)))
        .unwrap_or_else(|_| Err(anyhow::anyhow!("the core hit an error")))
        .unwrap_or_else(|e| format!("That didn't work: {e:#}"))
}

fn run(
    store: &Mutex<Store>,
    notes_box: &Mutex<Result<Notes, String>>,
    cmd: &str,
    arg: &str,
    parent_ok: bool,
    now: i64,
    devices: &dyn Fn() -> Value,
) -> anyhow::Result<String> {
    let mut words = arg.split_whitespace();
    Ok(match cmd {
        "view" => {
            let devices = devices();
            let st = lock(store);
            let v = st.view(now);
            let me = st.meta.device.clone();
            let mut peers: Vec<&str> = st.events.iter().map(|e| e.device.as_str()).filter(|d| *d != me).collect();
            peers.sort();
            peers.dedup();
            json!({
                "settings": v.settings,
                "passesLeft": v.passes_left(now),
                "passUntil": v.pass_until,
                "paused": v.paused,
                "off": v.protection_off(now),
                "nextReset": v.next_week_start(now),
                "paired": st.meta.group_key.is_some(),
                "peers": peers.len(),
                "devices": devices,
                "requests": v.requests.iter().map(|r| json!({ "id": r.short, "what": r.what, "ready": r.ready, "auto": r.auto })).collect::<Vec<_>>(),
            })
            .to_string()
        }
        "pass" => lock(store).start_pass(now, parent_ok)?,
        "resume" => lock(store).resume(now)?,
        "set" => match (words.next(), words.next()) {
            (Some(k), Some(v)) => lock(store).change(k, v, now, parent_ok)?,
            _ => "Give a setting and a value.".into(),
        },
        "pause" => lock(store).ask_pause(now, parent_ok)?,
        "rule-loosens" => match (words.next(), words.next()) {
            (Some(k), Some(v)) => if lock(store).rule_loosens(k, v, now) { "yes" } else { "no" }.into(),
            _ => "yes".into(),
        },
        "go" => lock(store).go(arg, now)?.unwrap_or_else(|| "No such request.".into()),
        "cancel" => lock(store).cancel(arg, now)?.unwrap_or_else(|| "No such request.".into()),
        // Brings an older phone's pass that's still running into the shared rules, once.
        "import-pass" => {
            let until: i64 = arg.trim().parse().unwrap_or(0);
            if until > now {
                let mut st = lock(store);
                let week = st.view(now).week_id(now);
                st.append(Kind::Pass { week, until }, now)?;
            }
            "ok".into()
        }
        c if c.starts_with("note") => notes(notes_box, c, arg, now)?,
        _ => format!("Unknown command '{cmd}'."),
    })
}

/// Locked notes. The text arrives and leaves encrypted by the phone's keystore; this side only keeps the times.
fn notes(notes_box: &Mutex<Result<Notes, String>>, cmd: &str, arg: &str, now: i64) -> anyhow::Result<String> {
    let mut guard = lock(notes_box);
    let b = match guard.as_mut() {
        Ok(b) => b,
        Err(e) => anyhow::bail!("{e}"),
    };
    let id = || arg.trim().parse::<u32>().map_err(|_| anyhow::anyhow!("no such note"));
    Ok(match cmd {
        "notes" => serde_json::to_string(&b.list(now))?,
        "note-seal" => {
            let v: Value = serde_json::from_str(arg)?;
            let id = b.seal(v["title"].as_str().unwrap_or(""), v["sealed"].as_str().unwrap_or(""), v["hours"].as_i64().unwrap_or(0), now)?;
            id.to_string()
        }
        "note-ask" => serde_json::to_string(&b.ask(id()?, now)?)?,
        "note-close" => {
            b.close(id()?)?;
            "ok".into()
        }
        "note-text" => b.sealed_text(id()?, now)?.unwrap_or_default(),
        "note-delete" => b.delete(id()?)?,
        _ => format!("Unknown command '{cmd}'."),
    })
}
