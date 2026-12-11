//! One device's copy of the shared rules: its events on disk, and the actions that add to them.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::clock::{self, left, local_text};
use crate::rules::{fold, Event, Key, Kind, Settings, Target, View};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Meta {
    pub device: String,
    pub name: String,
    pub seq: u64,
    /// The group this device syncs with; set by pairing. Base64 of the 32-byte key.
    #[serde(default)]
    pub group_key: Option<String>,
    #[serde(default)]
    pub group_id: Option<String>,
    /// Names of the other devices in the group, as they last introduced themselves.
    #[serde(default)]
    pub peer_names: BTreeMap<String, String>,
}

pub struct Store {
    dir: PathBuf,
    pub meta: Meta,
    pub events: Vec<Event>,
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("random bytes");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Store {
    /// Opens the store in `dir`, or starts a new one-device group with `defaults`.
    /// Saves another device's name when it changes. Only names are kept, nothing about what anyone browses.
    pub fn remember_peer(&mut self, device: &str, name: &str) -> Result<()> {
        if name.is_empty() || self.meta.peer_names.get(device).is_some_and(|n| n == name) {
            return Ok(());
        }
        self.meta.peer_names.insert(device.to_string(), name.to_string());
        self.save_meta()
    }

    pub fn open(dir: &Path, name: &str, defaults: Settings) -> Result<Store> {
        Store::open_at(dir, name, defaults, clock::now())
    }

    /// Like `open`, with a brand-new group's first event dated `now`.
    pub fn open_at(dir: &Path, name: &str, defaults: Settings, now: i64) -> Result<Store> {
        fs::create_dir_all(dir)?;
        let meta_path = dir.join("meta.json");
        let read = |p: &Path| fs::read_to_string(p).ok().and_then(|t| serde_json::from_str::<Meta>(t.trim_start_matches('\u{feff}')).ok());
        // A damaged meta.json falls back on its copy, so the device keeps its id and its pairing.
        let meta = match read(&meta_path).or_else(|| read(&dir.join("meta.json.bak"))) {
            Some(m) => m,
            None if meta_path.exists() => {
                let _ = fs::rename(&meta_path, dir.join("meta.json.bad"));
                let m = Meta { device: random_hex(6), name: name.to_string(), seq: 0, group_key: None, group_id: None, peer_names: BTreeMap::new() };
                write_atomic(&meta_path, &serde_json::to_vec_pretty(&m)?)?;
                m
            }
            None => {
                let m = Meta { device: random_hex(6), name: name.to_string(), seq: 0, group_key: None, group_id: None, peer_names: BTreeMap::new() };
                write_atomic(&meta_path, &serde_json::to_vec_pretty(&m)?)?;
                m
            }
        };
        let mut events = Vec::new();
        let mut cut = false;
        if let Ok(text) = fs::read_to_string(dir.join("events.jsonl")) {
            // A half-written last line from a power cut is dropped and the file rewritten, so the next event
            // isn't glued onto it.
            cut = !text.is_empty() && !text.ends_with('\n');
            for line in text.lines().filter(|l| !l.trim().is_empty()) {
                match serde_json::from_str::<Event>(line.trim_start_matches('\u{feff}')) {
                    Ok(e) => events.push(e),
                    Err(_) => cut = true,
                }
            }
        }
        let mut store = Store { dir: dir.to_path_buf(), meta, events };
        // After a crash between saving an event and the counter, the counter catches up, so no two events share an id.
        let own_max = store.events.iter().filter(|e| e.device == store.meta.device).map(|e| e.seq).max().unwrap_or(0);
        if own_max > store.meta.seq {
            store.meta.seq = own_max;
            store.save_meta()?;
        }
        if cut {
            store.save_events()?;
        }
        if store.events.is_empty() {
            store.append(Kind::Genesis { settings: defaults }, now)?;
        }
        Ok(store)
    }

    fn save_meta(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.meta)?;
        write_atomic(&self.dir.join("meta.json"), &bytes)?;
        write_atomic(&self.dir.join("meta.json.bak"), &bytes)
    }

    fn save_events(&self) -> Result<()> {
        let mut out = Vec::new();
        for e in &self.events {
            out.extend(serde_json::to_vec(e)?);
            out.push(b'\n');
        }
        write_atomic(&self.dir.join("events.jsonl"), &out)
    }

    pub fn append(&mut self, kind: Kind, now: i64) -> Result<Event> {
        // Never dated before the latest event this device already knows about (from any device), so a
        // clock set back can't make a new request look old and ready. The device's own clock can't say
        // which events are "too far ahead", so all of them count: a device whose clock ran ahead can only
        // delay things, never loosen them early.
        let floor = self.events.iter().map(|e| e.at).max().unwrap_or(i64::MIN);
        let now = now.max(floor);
        self.meta.seq += 1;
        let e = Event { device: self.meta.device.clone(), seq: self.meta.seq, at: now, kind };
        self.save_meta()?;
        let mut f = fs::OpenOptions::new().create(true).append(true).open(self.dir.join("events.jsonl"))?;
        f.write_all(&serde_json::to_vec(&e)?)?;
        f.write_all(b"\n")?;
        f.sync_all()?;
        self.events.push(e.clone());
        Ok(e)
    }

    pub fn view(&self, now: i64) -> View {
        fold(&self.events, now)
    }

    /// Highest event number seen from each device.
    pub fn have(&self) -> BTreeMap<String, u64> {
        let mut have = BTreeMap::new();
        for e in &self.events {
            let s = have.entry(e.device.clone()).or_insert(0);
            *s = (*s).max(e.seq);
        }
        have
    }

    pub fn missing_for(&self, theirs: &BTreeMap<String, u64>) -> Vec<Event> {
        self.events.iter().filter(|e| theirs.get(&e.device).is_none_or(|s| e.seq > *s)).cloned().collect()
    }

    /// Adds events from another device. Returns how many were new.
    pub fn merge(&mut self, incoming: Vec<Event>) -> Result<usize> {
        let mut known: std::collections::HashSet<String> = self.events.iter().map(|e| e.id()).collect();
        let mut added = 0;
        for e in incoming {
            if e.device == self.meta.device && e.seq > self.meta.seq {
                // Our own events from an older copy of this store: keep counting after them.
                self.meta.seq = e.seq;
            }
            if known.insert(e.id()) {
                self.events.push(e);
                added += 1;
            }
        }
        if added > 0 {
            self.save_events()?;
            self.save_meta()?;
        }
        Ok(added)
    }

    /// Joins a group. Both sides' histories are kept: this device's passes, waiting requests and stricter
    /// settings carry into the group, so joining never loosens anything.
    pub fn join(&mut self, group_id: &str, key_b64: &str, events: Vec<Event>) -> Result<()> {
        let now = clock::now();
        let before = self.view(now).settings;
        let old: Vec<Event> = self.events.iter().filter(|e| !matches!(e.kind, Kind::Genesis { .. })).cloned().collect();
        self.events = events;
        let known: std::collections::HashSet<String> = self.events.iter().map(|e| e.id()).collect();
        self.events.extend(old.into_iter().filter(|e| !known.contains(&e.id())));
        if let Some(max) = self.events.iter().filter(|e| e.device == self.meta.device).map(|e| e.seq).max() {
            self.meta.seq = self.meta.seq.max(max);
        }
        self.meta.group_id = Some(group_id.to_string());
        self.meta.group_key = Some(key_b64.to_string());
        self.save_events()?;
        self.save_meta()?;
        let after = self.view(now).settings;
        for k in Key::ALL {
            if k.loosens(k.get(&before), k.get(&after)) {
                self.append(Kind::Set { key: k.name().into(), value: k.get(&before) }, now)?;
            }
        }
        // This device's own rules come along too: joining never drops a rule.
        for (rule, hours) in &before.rules {
            if after.rules.get(rule).copied().unwrap_or(0) < *hours {
                self.append(Kind::Set { key: format!("rule:{rule}"), value: *hours }, now)?;
            }
        }
        Ok(())
    }

    /// Stops syncing; the rules stay as they are.
    pub fn leave(&mut self) -> Result<()> {
        self.meta.group_key = None;
        self.meta.group_id = None;
        self.save_meta()
    }

    pub fn start_pass(&mut self, now: i64, parent_ok: bool) -> Result<String> {
        let v = self.view(now);
        if v.paused {
            return Ok("Paladin is paused, so everything is already off.".into());
        }
        if v.pass_until > now {
            return Ok(format!("A pass is already running, {} left.", left(v.pass_until - now)));
        }
        let tz = v.tz();
        if !parent_ok && v.settings.delay_minutes < crate::PASS_MIN_LOCK_HOURS * 60 {
            return Ok(format!(
                "Passes come with a time lock of {} hours or more. Raise the time lock first (that's instant), or ask to pause instead.",
                crate::PASS_MIN_LOCK_HOURS
            ));
        }
        if !parent_ok && v.passes_left(now) == 0 {
            return Ok(format!(
                "No passes left this week. They come back {}.",
                local_text(v.next_week_start(now), tz)
            ));
        }
        let until = now + v.settings.pass_minutes * 60;
        self.append(Kind::Pass { week: v.week_id(now), until }, now)?;
        Ok(format!(
            "Pass started: everything is off for {} minutes, until {}. {} left this week.",
            v.settings.pass_minutes,
            local_text(until, tz),
            (v.passes_left(now) - 1).max(0)
        ))
    }

    pub fn resume(&mut self, now: i64) -> Result<String> {
        if !self.view(now).protection_off(now) {
            return Ok("Nothing to resume: Paladin is on.".into());
        }
        self.append(Kind::Resume, now)?;
        Ok("Everything is back on.".into())
    }

    /// Stricter values apply now. Looser ones wait the time lock, or apply now when a parent approved.
    pub fn change(&mut self, name: &str, value: &str, now: i64, parent_ok: bool) -> Result<String> {
        match Target::parse(name) {
            Some(Target::Key(key)) => self.change_key(key, value, Key::unit_of(name), now, parent_ok),
            Some(Target::Rule(rule)) => self.change_rule(rule, value, now, parent_ok),
            Some(Target::Keep(rule)) => self.change_keep(rule, value, now, parent_ok),
            None if name.trim().starts_with("rule:") || name.trim().starts_with("keep:") => {
                Ok("A rule is for an app or a site, named with plain letters, digits, dots or dashes.".into())
            }
            None => Ok(format!("Unknown setting '{name}'.")),
        }
    }

    /// The person's own rule for an app or site. A new or longer wait applies now; a shorter one or removing it
    /// waits as long as the rule itself (up to 30 days) or the time lock, whichever is longer.
    fn change_rule(&mut self, rule: String, value: &str, now: i64, parent_ok: bool) -> Result<String> {
        let Some(value) = crate::rules::parse_wait(value) else {
            return Ok(format!("'{value}' isn't a wait. Use hours (36), days (7d, up to 30d), never, or off."));
        };
        let t = Target::Rule(rule);
        let v = self.view(now);
        let current = t.get(&v.settings);
        if value == current {
            return Ok(if value == 0 { "There's no rule for that.".into() } else { format!("That rule is already {}.", t.show(value)) });
        }
        let who = t.target_name();
        let said = |v: i64| match v {
            0 => format!("Your {who} rule is removed."),
            v if v >= crate::rules::RULE_NEVER => format!("{who} now never unblocks."),
            v => format!("{who} now waits {} to unblock.", crate::rules::wait_text(v)),
        };
        if !t.loosens(current, value) {
            self.append(Kind::Set { key: t.name(), value }, now)?;
            return Ok(said(value));
        }
        if parent_ok {
            self.append(Kind::Force { key: t.name(), value }, now)?;
            return Ok(said(value));
        }
        if let Some(r) = v.requests.iter().find(|r| r.what == t.describe(value)) {
            return Ok(format!("Already waiting, applies in {}.", left(r.ready - now)));
        }
        // Nothing waits longer than the time lock (Amro, 2026-12-11: "rules and all").
        let wait = v.settings.delay_minutes * 60;
        let ready = now + wait;
        self.append(Kind::Loosen { key: t.name(), value, ready }, now)?;
        let what = if value == 0 { format!("Removing your {who} rule") } else { format!("Shortening your {who} rule to {}", t.show(value)) };
        Ok(format!("{what} waits {}. Cancel it in Pending.", left(ready - now)))
    }

    /// Whether a rule stays in force during passes. Keeping it applies now; letting passes lift it again waits
    /// as long as removing the rule would.
    fn change_keep(&mut self, rule: String, value: &str, now: i64, parent_ok: bool) -> Result<String> {
        let value = match value.trim().to_ascii_lowercase().as_str() {
            "on" | "yes" | "true" | "1" => 1,
            "off" | "no" | "false" | "0" => 0,
            _ => return Ok(format!("'{value}' isn't on or off.")),
        };
        let t = Target::Keep(rule.clone());
        let v = self.view(now);
        let who = t.target_name();
        if !v.settings.rules.contains_key(&rule) {
            return Ok(format!("There's no rule for {who}."));
        }
        let current = t.get(&v.settings);
        if value == current {
            return Ok(if value == 1 { format!("{who} is already blocked in passes too.") } else { format!("Passes already lift your {who} rule.") });
        }
        let said = |v: i64| if v == 1 { format!("{who} is now blocked in passes too.") } else { format!("Passes lift your {who} rule again.") };
        if !t.loosens(current, value) {
            self.append(Kind::Set { key: t.name(), value }, now)?;
            return Ok(said(value));
        }
        if parent_ok {
            self.append(Kind::Force { key: t.name(), value }, now)?;
            return Ok(said(value));
        }
        if let Some(r) = v.requests.iter().find(|r| r.what == t.describe(value)) {
            return Ok(format!("Already waiting, applies in {}.", left(r.ready - now)));
        }
        let wait = v.settings.delay_minutes * 60;
        let ready = now + wait;
        self.append(Kind::Loosen { key: t.name(), value, ready }, now)?;
        Ok(format!("Letting passes lift your {who} rule waits {}. Cancel it in Pending.", left(ready - now)))
    }

    /// True when this change would loosen a rule, or can't be read (so a child's phone asks for the PIN either way).
    pub fn rule_loosens(&self, name: &str, value: &str, now: i64) -> bool {
        match (Target::parse(name), crate::rules::parse_wait(value)) {
            (Some(t @ Target::Rule(_)), Some(v)) => t.loosens(t.get(&self.view(now).settings), v),
            (Some(t @ Target::Keep(_)), _) => {
                let v = matches!(value.trim().to_ascii_lowercase().as_str(), "on" | "yes" | "true" | "1") as i64;
                t.loosens(t.get(&self.view(now).settings), v)
            }
            _ => true,
        }
    }

    fn change_key(&mut self, key: Key, value: &str, unit: i64, now: i64, parent_ok: bool) -> Result<String> {
        let value = match value.trim().to_ascii_lowercase().as_str() {
            _ if key == Key::WeekStart => match crate::rules::parse_week_start(value) {
                Some(v) => v,
                None => return Ok(format!("'{value}' isn't a time in the week. Use a day and an hour, like 'sat 8'.")),
            },
            "on" | "yes" | "true" => 1,
            "off" | "no" | "false" => 0,
            other => match other.parse::<i64>() {
                Ok(v) => v.saturating_mul(unit),
                Err(_) => return Ok(format!("'{value}' is not a number.")),
            },
        };
        let (lo, hi) = key.range();
        if value < lo || value > hi {
            return Ok(format!("{} must be between {} and {}.", key.label(), key.show_long(lo), key.show_long(hi)));
        }
        let v = self.view(now);
        let current = key.get(&v.settings);
        if value == current {
            return Ok(format!("{} is already {}.", key.label(), key.show_long(value)));
        }
        if matches!(key, Key::PassesPerWeek | Key::PassMinutes) {
            let mut next = v.settings.clone();
            // A waiting change to the other pass setting counts too, so two changes that are each fine alone
            // can't be refused silently when the second one comes due.
            for other in [Key::PassesPerWeek, Key::PassMinutes] {
                if other != key {
                    if let Some(p) = pending_value(&v, other) {
                        other.put(&mut next, p.max(other.get(&v.settings)));
                    }
                }
            }
            key.put(&mut next, value);
            if next.passes_per_week * next.pass_minutes > crate::rules::WEEKLY_PASS_MINUTES {
                return Ok(format!(
                    "Passes can add up to {} hours a week at most ({} passes of {} minutes would be more).",
                    crate::rules::WEEKLY_PASS_MINUTES / 60,
                    next.passes_per_week,
                    next.pass_minutes
                ));
            }
        }
        if !key.loosens(current, value) {
            self.append(Kind::Set { key: key.name().into(), value }, now)?;
            return Ok(format!("{} is now {}.", key.label(), key.show_long(value)));
        }
        if parent_ok {
            self.append(Kind::Force { key: key.name().into(), value }, now)?;
            return Ok(format!("{} is now {}.", key.label(), key.show_long(value)));
        }
        if let Some(r) = v.requests.iter().find(|r| r.what == key.describe(value)) {
            return Ok(format!("Already waiting, applies in {}.", left(r.ready - now)));
        }
        let ready = now + v.settings.delay_minutes * 60;
        self.append(Kind::Loosen { key: key.name().into(), value, ready }, now)?;
        Ok(format!(
            "{} goes from {} to {} in {}, by itself. Cancel it in Pending.",
            key.label(),
            key.show_long(current),
            key.show_long(value),
            left(ready - now)
        ))
    }

    pub fn ask_pause(&mut self, now: i64, parent_ok: bool) -> Result<String> {
        let v = self.view(now);
        if v.paused {
            return Ok("Already paused.".into());
        }
        if parent_ok {
            let ask = self.append(Kind::PauseAsk { ready: now }, now)?;
            self.append(Kind::Pause { request: ask.id() }, now)?;
            return Ok("Paused: everything is off until resumed.".into());
        }
        if let Some(r) = v.requests.iter().find(|r| r.what == "pause") {
            return Ok(format!("Already waiting, ready in {}.", left(r.ready - now)));
        }
        let ready = now + v.settings.delay_minutes * 60;
        self.append(Kind::PauseAsk { ready }, now)?;
        Ok(format!("Pause is waiting, ready in {}. It starts by itself.", left(ready - now)))
    }

    fn find(&self, short: &str, now: i64) -> Option<crate::rules::Request> {
        self.view(now).requests.into_iter().find(|r| r.short == short || r.id == short)
    }

    /// Runs a shared request whose wait is over. None when no shared request has that id.
    pub fn go(&mut self, short: &str, now: i64) -> Result<Option<String>> {
        let Some(r) = self.find(short, now) else { return Ok(None) };
        if r.ready > now {
            return Ok(Some(format!("Not yet. Ready in {}.", left(r.ready - now))));
        }
        if r.auto {
            return Ok(Some("That one applies by itself.".into()));
        }
        self.append(Kind::Pause { request: r.id }, now)?;
        Ok(Some("Paused: everything is off until resumed.".into()))
    }

    pub fn cancel(&mut self, short: &str, now: i64) -> Result<Option<String>> {
        let Some(r) = self.find(short, now) else { return Ok(None) };
        self.append(Kind::Cancel { target: r.id }, now)?;
        Ok(Some(format!("Cancelled: {}.", r.what)))
    }
}

/// The value a waiting automatic change to `key` will set, if one is waiting.
fn pending_value(v: &crate::rules::View, key: Key) -> Option<i64> {
    v.requests.iter().filter(|r| r.auto).find_map(|r| {
        let n: i64 = r.what.split(|c: char| !c.is_ascii_digit()).find(|t| !t.is_empty())?.parse().ok()?;
        (key.describe(n) == r.what).then_some(n)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("paladin-core-{name}-{}", random_hex(4)));
        let _ = fs::remove_dir_all(&d);
        d
    }

    /// A moment after the genesis event (written at the real time when a store opens).
    fn t(x: i64) -> i64 {
        2_000_000_000 + x
    }

    #[test]
    fn the_time_lock_counts_in_minutes_and_can_be_instant() {
        let mut s = Store::open(&temp("minutes"), "pc", Settings { delay_minutes: 30, ..Settings::default() }).unwrap();
        s.change("passes-per-week", "5", t(100), false).unwrap();
        assert_eq!(s.view(t(100 + 29 * 60)).settings.passes_per_week, 4);
        assert_eq!(s.view(t(100 + 30 * 60)).settings.passes_per_week, 5);
        // Lowering the lock to instant is itself a loosening, so it waits the 30 minutes first.
        assert!(s.change("time-lock", "0", t(4000), false).unwrap().contains("by itself"));
        assert_eq!(s.view(t(4000 + 30 * 60)).settings.delay_minutes, 0);
        s.change("passes-per-week", "6", t(9000), false).unwrap();
        assert_eq!(s.view(t(9000)).settings.passes_per_week, 6);
        // Older callers still give the lock in hours.
        s.change("delay-hours", "2", t(9100), false).unwrap();
        assert_eq!(s.view(t(9100)).settings.delay_minutes, 120);
    }

    #[test]
    fn a_second_pass_change_counts_the_waiting_one() {
        let mut s = Store::open(&temp("ceiling"), "pc", Settings::default()).unwrap();
        // 6 x 120 = 12 h is fine alone; 6 x 180 would break the ceiling once both apply.
        assert!(s.change("passes-per-week", "6", t(100), false).unwrap().contains("by itself"));
        assert!(s.change("pass-minutes", "180", t(110), false).unwrap().starts_with("Passes can add up"));
    }

    #[test]
    fn keeping_a_rule_through_passes_is_instant_and_letting_go_waits_the_lock() {
        let mut s = Store::open(&temp("keep"), "phone", Settings::default()).unwrap();
        assert_eq!(s.change("keep:app:snapchat", "on", t(100), false).unwrap(), "There's no rule for Snapchat.");
        s.change("rule:app:snapchat", "7d", t(100), false).unwrap();
        assert_eq!(s.change("keep:app:snapchat", "on", t(110), false).unwrap(), "Snapchat is now blocked in passes too.");
        assert!(s.view(t(111)).settings.keep.contains("app:snapchat"));
        assert!(!s.rule_loosens("keep:app:snapchat", "on", t(111)));
        assert!(s.rule_loosens("keep:app:snapchat", "off", t(111)));
        let said = s.change("keep:app:snapchat", "off", t(120), false).unwrap();
        assert!(said.starts_with("Letting passes lift your Snapchat rule waits 2 hours"), "{said}");
        assert!(s.change("keep:app:snapchat", "off", t(130), false).unwrap().starts_with("Already waiting"));
        let v = s.view(t(120 + 3600));
        assert!(v.settings.keep.contains("app:snapchat"));
        assert_eq!(v.requests[0].what, "passes lift the rule for the app Snapchat");
        assert!(!s.view(t(120 + 2 * 3600)).settings.keep.contains("app:snapchat"));
        // A parent's PIN lets go at once.
        s.change("keep:app:snapchat", "on", t(200 * 3600), false).unwrap();
        s.change("keep:app:snapchat", "off", t(200 * 3600 + 1), true).unwrap();
        assert!(!s.view(t(200 * 3600 + 2)).settings.keep.contains("app:snapchat"));
    }

    #[test]
    fn rules_tighten_now_and_loosen_after_the_time_lock() {
        let mut s = Store::open(&temp("rules"), "phone", Settings::default()).unwrap();
        let said = s.change("rule:app:snapchat", "7d", t(100), false).unwrap();
        assert_eq!(said, "Snapchat now waits 7 days to unblock.");
        assert_eq!(s.view(t(101)).settings.rules["app:snapchat"], 168);
        assert!(s.change("rule:app:snapchat", "never", t(110), false).unwrap().contains("never unblocks"));
        let said = s.change("rule:app:snapchat", "off", t(120), false).unwrap();
        // Nothing waits longer than the time lock, a never rule included.
        assert!(said.starts_with("Removing your Snapchat rule waits 2 hours."), "{said}");
        assert!(s.change("rule:app:snapchat", "off", t(130), false).unwrap().starts_with("Already waiting"));
        assert_eq!(s.view(t(120) + 2 * 3600).settings.rules.get("app:snapchat"), None);
    }

    #[test]
    fn a_parent_removes_a_rule_at_once_and_odd_rules_are_refused() {
        let mut s = Store::open(&temp("rules-parent"), "phone", Settings::default()).unwrap();
        s.change("rule:site:example.com", "24", t(100), false).unwrap();
        assert_eq!(s.change("rule:site:example.com", "off", t(110), true).unwrap(), "Your example.com rule is removed.");
        assert!(s.view(t(111)).settings.rules.is_empty());
        assert!(s.change("rule:game:x", "24", t(120), false).unwrap().starts_with("A rule is"));
        assert!(s.change("rule:app:snapchat", "40d", t(120), false).unwrap().contains("isn't a wait"));
        assert_eq!(s.change("rule:app:snapchat", "off", t(120), false).unwrap(), "There's no rule for that.");
    }

    #[test]
    fn the_phone_asks_the_core_whether_a_rule_change_loosens() {
        let mut s = Store::open(&temp("rules-loosens"), "phone", Settings::default()).unwrap();
        s.change("rule:site:example.com", "7d", t(100), false).unwrap();
        assert!(!s.rule_loosens("rule:site:example.com", "never", t(110)));
        assert!(s.rule_loosens("rule:site:www.Example.com", "remove", t(110)));
        assert!(s.rule_loosens("rule:site:example.com", "none", t(110)));
        assert!(s.rule_loosens("rule:site:example.com", "1", t(110)));
        assert!(s.rule_loosens("rule:site:example.com", "junk", t(110)));
    }

    #[test]
    fn joining_keeps_this_devices_rules() {
        let (da, db) = (temp("ja"), temp("jb"));
        let mut a = Store::open(&da, "pc", Settings::default()).unwrap();
        let mut b = Store::open(&db, "phone", Settings::default()).unwrap();
        b.change("rule:app:snapchat", "7d", clock::now(), false).unwrap();
        b.join("g", "k", a.events.clone()).unwrap();
        assert_eq!(b.view(clock::now() + 1).settings.rules["app:snapchat"], 168);
        a.merge(b.missing_for(&a.have())).unwrap();
        assert_eq!(a.view(clock::now() + 1).settings.rules["app:snapchat"], 168);
    }

    #[test]
    fn survives_a_restart() {
        let dir = temp("restart");
        let mut s = Store::open(&dir, "pc", Settings::default()).unwrap();
        s.change("passes-per-week", "2", t(100), false).unwrap();
        let device = s.meta.device.clone();
        drop(s);
        let s = Store::open(&dir, "pc", Settings::default()).unwrap();
        assert_eq!(s.meta.device, device);
        assert_eq!(s.view(t(200)).settings.passes_per_week, 2);
    }

    #[test]
    fn moving_the_week_reset_waits_unless_a_parent_says_so() {
        let day = Settings { delay_minutes: 24 * 60, ..Settings::default() };
        let mut s = Store::open(&temp("week"), "phone", day).unwrap();
        assert_eq!(s.view(t(0)).settings.week(), crate::clock::MONDAY_0);
        let reply = s.change("week-start", "sat 8", t(0), false).unwrap();
        assert!(reply.contains("Saturday 08:00"), "{reply}");
        assert_eq!(s.view(t(10)).settings.week(), crate::clock::MONDAY_0);
        assert_eq!(s.view(t(25 * 3600)).settings.week(), crate::clock::SATURDAY_8);
        s.change("week-start", "wed 20", t(26 * 3600), true).unwrap();
        assert_eq!(s.view(t(26 * 3600)).settings.week(), crate::clock::WeekStart { day: 3, hour: 20 });
        assert!(s.change("week-start", "someday", t(27 * 3600), true).unwrap().contains("isn't a time"));
    }

    #[test]
    fn two_devices_end_up_the_same() {
        let (da, db) = (temp("a"), temp("b"));
        let day = Settings { delay_minutes: 24 * 60, ..Settings::default() };
        let mut a = Store::open(&da, "pc", day.clone()).unwrap();
        let mut b = Store::open(&db, "phone", day).unwrap();
        b.join("g", "k", a.events.clone()).unwrap();
        a.change("pass-minutes", "60", t(10), false).unwrap();
        b.start_pass(t(20), false).unwrap();
        b.change("delay-hours", "1", t(30), false).unwrap();
        let for_b = a.missing_for(&b.have());
        let for_a = b.missing_for(&a.have());
        a.merge(for_a).unwrap();
        b.merge(for_b).unwrap();
        assert_eq!(a.view(t(40)), b.view(t(40)));
        assert_eq!(a.view(t(40)).settings.pass_minutes, 60);
        assert_eq!(a.view(t(40)).requests.len(), 1);
        assert!(a.view(t(40)).protection_off(t(40)));
    }

    #[test]
    fn passes_need_a_real_time_lock() {
        let mut s = Store::open(&temp("starter"), "pc", Settings::default()).unwrap();
        assert!(s.start_pass(t(10), false).unwrap().starts_with("Passes come with"));
        assert!(!s.view(t(11)).protection_off(t(11)));
        s.change("delay-hours", "12", t(20), false).unwrap();
        assert!(s.start_pass(t(30), false).unwrap().starts_with("Pass started"));
    }

    #[test]
    fn a_ready_pause_lapses_after_a_day() {
        let day = 24 * 3600;
        let mut s = Store::open(&temp("lapse"), "pc", Settings { delay_minutes: 24 * 60, ..Settings::default() }).unwrap();
        s.ask_pause(t(0), false).unwrap();
        let short = s.view(t(10)).requests[0].short.clone();
        assert!(short.starts_with(|c: char| c.is_ascii_lowercase() && c > 'f'), "{short}");
        assert_eq!(s.view(t(2 * day)).requests.len(), 1);
        assert!(s.view(t(2 * day + 1)).requests.is_empty());
        assert!(s.go(&short, t(2 * day + 1)).unwrap().is_none());
        assert!(!s.view(t(2 * day + 2)).paused);
    }

    #[test]
    fn joining_keeps_the_stricter_rules_and_waiting_requests() {
        let strict = Settings { delay_minutes: 48 * 60, passes_per_week: 2, ..Settings::default() };
        let mut phone = Store::open(&temp("join-phone"), "phone", strict).unwrap();
        phone.change("pass-minutes", "180", clock::now(), false).unwrap();
        let pc = Store::open(&temp("join-pc"), "pc", Settings { delay_minutes: 24 * 60, ..Settings::default() }).unwrap();
        phone.join("g", "k", pc.events.clone()).unwrap();
        let v = phone.view(clock::now());
        assert_eq!(v.settings.delay_minutes, 48 * 60);
        assert_eq!(v.settings.passes_per_week, 2);
        assert_eq!(v.requests.len(), 1);
    }

    #[test]
    fn a_cut_last_line_is_dropped_and_ids_stay_unique() {
        let dir = temp("cut");
        let mut s = Store::open(&dir, "pc", Settings::default()).unwrap();
        s.change("passes-per-week", "2", t(1), false).unwrap();
        let device = s.meta.device.clone();
        drop(s);
        let mut f = fs::OpenOptions::new().append(true).open(dir.join("events.jsonl")).unwrap();
        f.write_all(br#"{"device":"x","seq":9,"at":5,"ty"#).unwrap();
        drop(f);
        let mut meta: Meta = serde_json::from_str(&fs::read_to_string(dir.join("meta.json")).unwrap()).unwrap();
        meta.seq = 0;
        fs::write(dir.join("meta.json"), serde_json::to_vec(&meta).unwrap()).unwrap();
        let mut s = Store::open(&dir, "pc", Settings::default()).unwrap();
        assert_eq!(s.meta.device, device);
        let e = s.append(Kind::Resume, t(2)).unwrap();
        assert_eq!(e.seq, 3);
        let text = fs::read_to_string(dir.join("events.jsonl")).unwrap();
        assert_eq!(text.lines().count(), 3);
    }

    #[test]
    fn a_damaged_meta_file_keeps_the_pairing() {
        let dir = temp("meta");
        let mut s = Store::open(&dir, "pc", Settings::default()).unwrap();
        s.meta.group_key = Some("k".into());
        s.save_meta().unwrap();
        let device = s.meta.device.clone();
        drop(s);
        fs::write(dir.join("meta.json"), b"{ broken").unwrap();
        let s = Store::open(&dir, "pc", Settings::default()).unwrap();
        assert_eq!(s.meta.device, device);
        assert_eq!(s.meta.group_key.as_deref(), Some("k"));
    }

    #[test]
    fn a_clock_set_back_cant_date_a_request_before_known_history() {
        let mut s = Store::open(&temp("floor"), "phone", Settings::default()).unwrap();
        s.append(Kind::Resume, t(1000)).unwrap();
        let e = s.append(Kind::PauseAsk { ready: t(10) }, t(5)).unwrap();
        assert_eq!(e.at, t(1000));
    }

    #[test]
    fn a_parent_can_loosen_at_once() {
        let mut s = Store::open(&temp("parent"), "phone", Settings::default()).unwrap();
        s.change("site-filter", "off", t(10), true).unwrap();
        assert!(!s.view(t(11)).settings.site_filter);
    }

    #[test]
    fn asking_again_keeps_the_clock() {
        let mut s = Store::open(&temp("again"), "pc", Settings::default()).unwrap();
        s.change("pass-minutes", "180", t(10), false).unwrap();
        let again = s.change("pass-minutes", "180", t(500), false).unwrap();
        assert!(again.starts_with("Already waiting"));
        assert_eq!(s.view(t(600)).requests.len(), 1);
    }
}

