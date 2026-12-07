//! The PC's side of the shared rules: the core store, the Wi-Fi sync engine, and the bridge to the PC's own state.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use anyhow::Result;
use paladin_core::sync::Engine;
use paladin_core::{Kind as Ev, Settings, Store, View};

use crate::service::state::{home, Kind, State};

pub struct Group {
    pub store: Arc<Mutex<Store>>,
    pub engine: Arc<Engine>,
    /// Set when another device sent new events, so the service applies them soon.
    pub changed: Arc<AtomicBool>,
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_else(|_| "PC".into())
}

impl Group {
    /// Opens the shared store. The first time, the PC's current rules, passes and waiting changes move into it.
    pub fn open(s: &mut State, now: i64) -> Result<Group> {
        let dir = home().join("shared");
        let fresh = !dir.join("meta.json").exists();
        // A new group's week starts Monday 00:00 in this PC's own time zone (D19). Groups that exist keep theirs.
        let defaults = Settings {
            passes_per_week: s.settings.passes_per_week as i64,
            pass_minutes: s.settings.pass_minutes,
            delay_minutes: s.settings.delay_minutes,
            site_filter: s.settings.dns_filter,
            time_zone: iana_time_zone::get_timezone().ok().filter(|z| z.parse::<chrono_tz::Tz>().is_ok()).unwrap_or_else(|| "UTC".into()),
            ..Settings::default()
        };
        let mut store = Store::open(&dir, &computer_name(), defaults)?;
        if fresh {
            import(s, &mut store, now)?;
            s.save()?;
        }
        let store = Arc::new(Mutex::new(store));
        let changed = Arc::new(AtomicBool::new(false));
        let flag = changed.clone();
        let on_change: paladin_core::sync::OnChange = Arc::new(move || flag.store(true, Ordering::Relaxed));
        // A test run (PALADIN_DRY) stays off the network, so it opens no ports and shows no firewall prompt.
        let engine = if std::env::var_os("PALADIN_DRY").is_some() { Engine::offline(store.clone(), on_change) } else { Engine::start(store.clone(), on_change) };
        Ok(Group { store, engine, changed })
    }

    pub fn view(&self, now: i64) -> View {
        self.store.lock().unwrap().view(now)
    }

    /// Copies the shared rules into the PC's state, which the rest of the service reads.
    pub fn mirror(&self, s: &mut State, now: i64) {
        let v = self.view(now);
        crate::clock::set_display_zone(v.tz());
        s.settings.passes_per_week = v.settings.passes_per_week as u32;
        s.settings.pass_minutes = v.settings.pass_minutes;
        s.settings.delay_minutes = v.settings.delay_minutes;
        s.settings.dns_filter = v.settings.site_filter;
        s.custom_rules = v.settings.rules.clone();
        s.kept_rules = v.settings.keep.clone();
        s.pass_until = if v.pass_until > now { v.pass_until } else { 0 };
        s.paused = v.paused;
    }

    /// After unpairing, devices that wrote events before stay in the history, but nothing syncs with them.
    fn in_group(&self) -> bool {
        self.store.lock().unwrap().meta.group_key.is_some()
    }

    pub fn devices(&self) -> Vec<paladin_core::sync::Peer> {
        if !self.in_group() {
            return Vec::new();
        }
        self.engine.peers()
    }

    pub fn peers(&self) -> usize {
        if !self.in_group() {
            return 0;
        }
        let st = self.store.lock().unwrap();
        let me = st.meta.device.clone();
        let mut others: Vec<&str> = st.events.iter().map(|e| e.device.as_str()).filter(|d| *d != me).collect();
        others.sort();
        others.dedup();
        others.len()
    }
}

/// Moves the older per-PC pass count, scheduled changes and waiting setting/pause requests into the shared events.
fn import(s: &mut State, store: &mut Store, now: i64) -> Result<()> {
    let tz = paladin_core::clock::zone("Africa/Cairo");
    if s.pass_week == paladin_core::clock::week_id(now, tz) {
        for i in 0..s.pass_used {
            let until = if i + 1 == s.pass_used && s.pass_until > now { s.pass_until } else { 0 };
            store.append(Ev::Pass { week: s.pass_week.clone(), until }, now)?;
        }
    } else if s.pass_until > now {
        store.append(Ev::Pass { week: paladin_core::clock::week_id(now, tz), until: s.pass_until }, now)?;
    }
    for x in std::mem::take(&mut s.scheduled) {
        if let Some(k) = paladin_core::Key::parse(&x.name) {
            store.append(Ev::Loosen { key: k.name().into(), value: x.value, ready: x.at }, now)?;
        }
    }
    let mut keep = Vec::new();
    for r in std::mem::take(&mut s.requests) {
        match r.kind {
            Kind::Setting => {
                if let Some((name, value)) = r.arg.split_once('=') {
                    if let (Some(k), Ok(v)) = (paladin_core::Key::parse(name), value.parse::<i64>()) {
                        store.append(Ev::Loosen { key: k.name().into(), value: v, ready: r.ready_at() }, now)?;
                        continue;
                    }
                }
                keep.push(r);
            }
            Kind::Pause => {
                store.append(Ev::PauseAsk { ready: r.ready_at() }, now)?;
            }
            _ => keep.push(r),
        }
    }
    s.requests = keep;
    if s.paused {
        let ask = store.append(Ev::PauseAsk { ready: now }, now)?;
        store.append(Ev::Pause { request: ask.id() }, now)?;
    }
    Ok(())
}

/// The person's own rules, one per line.
pub fn list_rules(v: &View) -> String {
    if v.settings.rules.is_empty() {
        return "No rules of your own yet. Add one with 'paladin rule app snapchat 7d'.".into();
    }
    let mut lines: Vec<String> = v
        .settings
        .rules
        .iter()
        .map(|(r, h)| {
            let (kind, name) = r.split_once(':').unwrap_or(("app", r));
            let kept = if v.settings.keep.contains(r) { ", blocked in passes too" } else { "" };
            match paladin_core::rules::wait_text(*h).as_str() {
                "never" => format!("{kind} {name}: never unblocks{kept}"),
                w => format!("{kind} {name}: unblocking waits {w}{kept}"),
            }
        })
        .collect();
    let about_rules = |w: &str| w.starts_with("remove the rule") || w.contains(" to unblock") || w.contains("rule for the");
    lines.extend(v.requests.iter().filter(|r| about_rules(&r.what)).map(|r| format!("Waiting ({}): {}", r.short, r.what)));
    lines.join("\n")
}

/// Commands that belong to the shared rules. Returns None for anything else.
/// `settling` is true until the person runs `paladin settled`: then settings and rules change at once, looser
/// ones too.
pub fn handle(g: &Group, cmd: &str, arg: &str, now: i64, settling: bool) -> Result<Option<String>> {
    let shared_key = |name: &str| paladin_core::Target::parse(name).is_some() || name.starts_with("rule:");
    Ok(match cmd {
        "pass" => Some(g.store.lock().unwrap().start_pass(now, false)?),
        "resume" => Some(g.store.lock().unwrap().resume(now)?),
        "pause" => Some(g.store.lock().unwrap().ask_pause(now, false)?.replace("'go ", "'paladin go ")),
        "set" => {
            let mut parts = arg.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(name), Some(value)) if shared_key(name) => Some(g.store.lock().unwrap().change(name, value, now, settling)?),
                _ => None,
            }
        }
        // "rule app snapchat 7d": the person's own rule, kept in the shared rules so every device follows it.
        "rule" => {
            let mut parts = arg.split_whitespace();
            Some(match (parts.next(), parts.next(), parts.next()) {
                (Some(kind), Some(name), Some(wait)) => g.store.lock().unwrap().change(&format!("rule:{kind}:{name}"), wait, now, settling)?,
                _ => "Give app or site, a name and a wait: 'paladin rule app snapchat 7d', 'paladin rule site example.com never', or '... off' to remove one.".into(),
            })
        }
        // "keep app snapchat on": the rule stays in force during passes. Off waits as long as removing it.
        "keep" => {
            let mut parts = arg.split_whitespace();
            Some(match (parts.next(), parts.next(), parts.next()) {
                (Some(kind), Some(name), Some(value)) => g.store.lock().unwrap().change(&format!("keep:{kind}:{name}"), value, now, settling)?,
                _ => "Give app or site, the rule's name and on or off: 'paladin keep app snapchat on'.".into(),
            })
        }
        "rules" => Some(list_rules(&g.view(now))),
        "go" if arg.parse::<u32>().is_err() => {
            Some(g.store.lock().unwrap().go(arg, now)?.unwrap_or_else(|| format!("No request {arg}.")))
        }
        "cancel" if arg.parse::<u32>().is_err() && !arg.starts_with("note:") => {
            Some(g.store.lock().unwrap().cancel(arg, now)?.unwrap_or_else(|| format!("No request {arg}.")))
        }
        "pair" => {
            let code = g.engine.offer_pairing()?;
            Some(format!(
                "Pairing code: {code}\nOn the other device, open Paladin, choose Pair, and type this code in the next 10 minutes. Both have to be on the same Wi-Fi."
            ))
        }
        "pair-with" => {
            let offers = g.engine.offers();
            match offers.as_slice() {
                [] => Some("No device nearby is showing a pairing code. Start pairing on the other device first.".into()),
                [o] => Some(g.engine.join(&o.ip, o.port, arg)?),
                _ => Some("More than one device is showing a code. Pair them one at a time.".into()),
            }
        }
        "unpair" => {
            g.engine.unpair()?;
            Some("This PC stopped syncing. Its rules stay as they are.".into())
        }
        _ => None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn group(name: &str) -> Group {
        let dir = std::env::temp_dir().join(format!("paladin-group-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let settings = Settings { delay_minutes: 24 * 60, ..Settings::default() };
        let store = Arc::new(Mutex::new(Store::open(&dir, "pc", settings).unwrap()));
        let engine = Engine::offline(store.clone(), Arc::new(|| {}));
        Group { store, engine, changed: Arc::new(AtomicBool::new(false)) }
    }

    #[test]
    fn settling_in_changes_settings_at_once_and_settled_waits() {
        let now = paladin_core::clock::now();
        let g = group("settling");
        handle(&g, "set", "delay-minutes 0", now, true).unwrap();
        assert_eq!(g.view(now).settings.delay_minutes, 0);
        handle(&g, "set", "delay-minutes 600", now, true).unwrap();
        let g = group("settled");
        handle(&g, "set", "pass-minutes 30", now, false).unwrap();
        assert!(handle(&g, "set", "pass-minutes 60", now, false).unwrap().unwrap().contains("by itself"));
        assert_eq!(g.view(now).settings.pass_minutes, 30);
    }
}
