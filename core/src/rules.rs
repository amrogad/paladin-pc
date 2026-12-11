//! The rules every Paladin device shares, kept as an append-only list of events.
//! Folding the same events always gives the same result, on any device, in any order they arrived.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::clock::{self, left, local_text};

fn saturday() -> u32 {
    clock::SATURDAY_8.day
}

fn eight() -> u32 {
    clock::SATURDAY_8.hour
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default, remote = "Self")]
pub struct Settings {
    pub passes_per_week: i64,
    pub pass_minutes: i64,
    /// The time lock, in minutes. 0 is instant: loosening applies at once.
    pub delay_minutes: i64,
    pub site_filter: bool,
    pub time_zone: String,
    /// The weekday (0 Sunday to 6 Saturday) and hour the week's passes come back. Groups made before this
    /// existed keep Saturday 08:00.
    #[serde(default = "saturday")]
    pub week_day: u32,
    #[serde(default = "eight")]
    pub week_hour: u32,
    /// The person's own rules, like "app:snapchat" or "site:example.com", each with the hours an unblock
    /// waits (`RULE_NEVER`: it never unblocks).
    pub rules: BTreeMap<String, i64>,
    /// Rules that stay in force during passes. A pass lifts every other rule.
    pub keep: BTreeSet<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            passes_per_week: 4,
            pass_minutes: 120,
            delay_minutes: 2 * 60,
            site_filter: true,
            time_zone: "Africa/Cairo".into(),
            week_day: clock::MONDAY_0.day,
            week_hour: clock::MONDAY_0.hour,
            rules: BTreeMap::new(),
            keep: BTreeSet::new(),
        }
    }
}

// Builds before 2026-11-28 kept the time lock in whole hours as `delay_hours`. Reading, a value in hours is
// turned into minutes; writing, both go out, so a device not yet updated still reads a lock (rounded up).
impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let mut v = serde_json::Value::deserialize(d)?;
        if let Some(o) = v.as_object_mut() {
            if !o.contains_key("delay_minutes") {
                if let Some(h) = o.get("delay_hours").and_then(|h| h.as_i64()) {
                    o.insert("delay_minutes".into(), h.saturating_mul(60).into());
                }
            }
        }
        Settings::deserialize(v).map_err(serde::de::Error::custom)
    }
}

impl Serialize for Settings {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = Settings::serialize(self, serde_json::value::Serializer).map_err(serde::ser::Error::custom)?;
        if let Some(o) = v.as_object_mut() {
            o.insert("delay_hours".into(), ((self.delay_minutes + 59) / 60).max(1).into());
        }
        v.serialize(s)
    }
}

/// A rule whose app or site never unblocks.
pub const RULE_NEVER: i64 = 100_000;
/// The longest wait a rule can set, and the longest that removing or shortening a rule waits.
pub const RULE_MAX_HOURS: i64 = 30 * 24;

/// Hours, kept to a wait a rule can have: 0 (no rule), 1 to 30 days, or never.
pub fn clamp_rule(v: i64) -> i64 {
    if v <= 0 {
        0
    } else if v >= RULE_NEVER {
        RULE_NEVER
    } else {
        v.min(RULE_MAX_HOURS)
    }
}

/// "app:Snapchat" becomes "app:snapchat". None when the kind isn't app or site, or the name has odd signs.
pub fn rule_name(s: &str) -> Option<String> {
    let (kind, target) = s.trim().split_once(':')?;
    let kind = kind.trim().to_ascii_lowercase();
    let target = target.trim().to_ascii_lowercase();
    let target = target.trim_start_matches("https://").trim_start_matches("http://").trim_start_matches("www.").trim_end_matches('/');
    let plain = target.chars().all(|c| c.is_ascii_alphanumeric() || "._-".contains(c));
    let tidy = !target.starts_with('.') && !target.ends_with('.') && !target.contains("..");
    // A site needs a dot, so a rule can't be a whole ending like "com".
    let site_ok = kind != "site" || target.contains('.');
    if !matches!(kind.as_str(), "app" | "site") || target.len() < 2 || target.len() > 100 || !plain || !tidy || !site_ok {
        return None;
    }
    Some(format!("{kind}:{target}"))
}

/// Reads a rule's wait: "never", "off", days ("7d") or hours ("36", "36h").
pub fn parse_wait(s: &str) -> Option<i64> {
    let s = s.trim().to_ascii_lowercase();
    let v = match s.as_str() {
        "never" => RULE_NEVER,
        "off" | "none" | "remove" => 0,
        _ => {
            let (num, per) = if let Some(n) = s.strip_suffix('d') {
                (n, 24)
            } else if let Some(n) = s.strip_suffix('h') {
                (n, 1)
            } else {
                (s.as_str(), 1)
            };
            num.trim().parse::<i64>().ok().filter(|n| *n >= 0)?.checked_mul(per)?
        }
    };
    (v == 0 || v == RULE_NEVER || (1..=RULE_MAX_HOURS).contains(&v)).then_some(v)
}

/// "7 days", "36 hours", "never".
/// A time lock for people: "instant", "45 minutes", "2 hours", "3 days".
pub fn lock_text(minutes: i64) -> String {
    match minutes {
        m if m <= 0 => "instant".into(),
        m if m % (24 * 60) == 0 => format!("{} day{}", m / (24 * 60), if m == 24 * 60 { "" } else { "s" }),
        m if m % 60 == 0 => format!("{} hour{}", m / 60, if m == 60 { "" } else { "s" }),
        1 => "1 minute".into(),
        m => format!("{m} minutes"),
    }
}

pub fn wait_text(hours: i64) -> String {
    match hours {
        h if h >= RULE_NEVER => "never".into(),
        h if h % 24 == 0 => format!("{} day{}", h / 24, if h == 24 { "" } else { "s" }),
        1 => "1 hour".into(),
        h => format!("{h} hours"),
    }
}

/// A setting or one of the person's own rules: what a Set, Loosen or Force event changes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    Key(Key),
    Rule(String),
    /// Whether a rule stays in force during passes: 1 yes, 0 no.
    Keep(String),
}

impl Target {
    pub fn parse(name: &str) -> Option<Target> {
        let name = name.trim();
        if let Some(rest) = name.strip_prefix("rule:") {
            return rule_name(rest).map(Target::Rule);
        }
        if let Some(rest) = name.strip_prefix("keep:") {
            return rule_name(rest).map(Target::Keep);
        }
        Key::parse(name).map(Target::Key)
    }

    pub fn name(&self) -> String {
        match self {
            Target::Key(k) => k.name().into(),
            Target::Rule(r) => format!("rule:{r}"),
            Target::Keep(r) => format!("keep:{r}"),
        }
    }

    pub fn get(&self, s: &Settings) -> i64 {
        match self {
            Target::Key(k) => k.get(s),
            Target::Rule(r) => s.rules.get(r).copied().unwrap_or(0),
            Target::Keep(r) => s.keep.contains(r) as i64,
        }
    }

    pub fn put(&self, s: &mut Settings, v: i64) {
        match self {
            Target::Key(k) => k.put(s, v),
            Target::Rule(r) => match clamp_rule(v) {
                0 => {
                    s.rules.remove(r);
                    s.keep.remove(r);
                }
                v => {
                    s.rules.insert(r.clone(), v);
                }
            },
            // Only a rule that's there can be kept, so a rule added again later starts without it.
            Target::Keep(r) if v != 0 && s.rules.contains_key(r) => {
                s.keep.insert(r.clone());
            }
            Target::Keep(r) => {
                s.keep.remove(r);
            }
        }
    }

    pub fn loosens(&self, from: i64, to: i64) -> bool {
        match self {
            Target::Key(k) => k.loosens(from, to),
            Target::Rule(_) | Target::Keep(_) => to < from,
        }
    }

    pub fn show(&self, v: i64) -> String {
        match self {
            Target::Key(k) => k.show(v),
            Target::Rule(_) if v <= 0 => "off".into(),
            Target::Rule(_) => wait_text(v),
            Target::Keep(_) => (if v != 0 { "on" } else { "off" }).into(),
        }
    }

    /// The name as people read it: "Snapchat" for an app, the site as typed.
    pub fn target_name(&self) -> String {
        match self {
            Target::Key(k) => k.label().into(),
            Target::Rule(r) | Target::Keep(r) => {
                let (kind, target) = r.split_once(':').unwrap_or(("app", r));
                if kind == "app" {
                    let mut c = target.chars();
                    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
                } else {
                    target.to_string()
                }
            }
        }
    }

    pub fn describe(&self, v: i64) -> String {
        match self {
            Target::Key(k) => k.describe(v),
            Target::Rule(r) | Target::Keep(r) => {
                let kind = r.split_once(':').map_or("app", |(k, _)| k);
                let target = self.target_name();
                match (self, v) {
                    (Target::Keep(_), 0) => format!("passes lift the rule for the {kind} {target}"),
                    (Target::Keep(_), _) => format!("the rule for the {kind} {target} stays during passes"),
                    (_, 0) => format!("remove the rule for the {kind} {target}"),
                    (_, v) if v >= RULE_NEVER => format!("the {kind} {target} never unblocks"),
                    (_, v) => format!("the {kind} {target} waits {} to unblock", wait_text(v)),
                }
            }
        }
    }
}

impl Settings {
    pub fn week(&self) -> clock::WeekStart {
        clock::WeekStart { day: self.week_day, hour: self.week_hour }
    }
}

/// Passes in a week can add up to this many minutes at most, so one wait can't turn into "always off" (D16).
pub const WEEKLY_PASS_MINUTES: i64 = 12 * 60;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    PassesPerWeek,
    PassMinutes,
    DelayMinutes,
    SiteFilter,
    /// When the week's passes come back, as weekday * 24 + hour (0 is Sunday 00:00, 152 Saturday 08:00).
    WeekStart,
}

const DAYS: [&str; 7] = ["Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday"];

/// "sat 8", "Saturday 08:00", "6 8" or plain hours of the week ("152").
pub fn parse_week_start(s: &str) -> Option<i64> {
    let s = s.trim().to_ascii_lowercase();
    let mut words = s.split_whitespace();
    let first = words.next()?;
    let Some(hour) = words.next() else {
        return first.parse::<i64>().ok().filter(|v| (0..7 * 24).contains(v));
    };
    let day = match first.parse::<i64>() {
        Ok(d) => d,
        Err(_) => DAYS.iter().position(|d| first.len() >= 3 && d.to_ascii_lowercase().starts_with(first))? as i64,
    };
    let hour = hour.split(':').next()?.parse::<i64>().ok()?;
    ((0..7).contains(&day) && (0..24).contains(&hour) && words.next().is_none()).then_some(day * 24 + hour)
}

impl Key {
    pub const ALL: [Key; 4] = [Key::PassesPerWeek, Key::PassMinutes, Key::DelayMinutes, Key::SiteFilter];

    pub fn parse(name: &str) -> Option<Key> {
        match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "passes" | "passes-per-week" => Some(Key::PassesPerWeek),
            "pass-minutes" | "pass-length" => Some(Key::PassMinutes),
            "delay-minutes" | "delay-hours" | "delay" | "time-lock" => Some(Key::DelayMinutes),
            "site-filter" | "dns-filter" => Some(Key::SiteFilter),
            "week-start" | "week-reset" | "passes-reset" => Some(Key::WeekStart),
            _ => None,
        }
    }

    /// How many of the setting's own units one of `name`'s units is: "delay-hours" (from older builds and
    /// callers) counts in hours, so 60.
    pub fn unit_of(name: &str) -> i64 {
        match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "delay-hours" | "delay" => 60,
            _ => 1,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Key::PassesPerWeek => "passes-per-week",
            Key::PassMinutes => "pass-minutes",
            Key::DelayMinutes => "delay-minutes",
            Key::SiteFilter => "site-filter",
            Key::WeekStart => "week-start",
        }
    }

    pub fn range(self) -> (i64, i64) {
        match self {
            Key::PassesPerWeek => (0, 14),
            Key::PassMinutes => (5, 24 * 60),
            Key::DelayMinutes => (0, 30 * 24 * 60),
            Key::SiteFilter => (0, 1),
            Key::WeekStart => (0, 7 * 24 - 1),
        }
    }

    pub fn get(self, s: &Settings) -> i64 {
        match self {
            Key::PassesPerWeek => s.passes_per_week,
            Key::PassMinutes => s.pass_minutes,
            Key::DelayMinutes => s.delay_minutes,
            Key::SiteFilter => s.site_filter as i64,
            Key::WeekStart => (s.week_day * 24 + s.week_hour) as i64,
        }
    }

    /// Puts a value, kept inside the setting's range whoever sent it.
    pub fn put(self, s: &mut Settings, v: i64) {
        let (lo, hi) = self.range();
        let v = v.clamp(lo, hi);
        match self {
            Key::PassesPerWeek => s.passes_per_week = v,
            Key::PassMinutes => s.pass_minutes = v,
            Key::DelayMinutes => s.delay_minutes = v,
            Key::SiteFilter => s.site_filter = v != 0,
            Key::WeekStart => {
                s.week_day = (v / 24) as u32;
                s.week_hour = (v % 24) as u32;
            }
        }
    }

    /// True when going from `from` to `to` makes Paladin weaker.
    pub fn loosens(self, from: i64, to: i64) -> bool {
        match self {
            Key::DelayMinutes | Key::SiteFilter => to < from,
            Key::PassesPerWeek | Key::PassMinutes => to > from,
            // Moving the reset either way can bring passes back early, so any move waits.
            Key::WeekStart => to != from,
        }
    }

    /// The setting's name for people: "Time lock", "Pass length".
    pub fn label(self) -> &'static str {
        match self {
            Key::PassesPerWeek => "Passes per week",
            Key::PassMinutes => "Pass length",
            Key::DelayMinutes => "Time lock",
            Key::SiteFilter => "Site filter",
            Key::WeekStart => "Passes reset",
        }
    }

    /// A value with its unit: "2 hours", "7 days", "Saturday 08:00".
    pub fn show_long(self, v: i64) -> String {
        match self {
            Key::PassMinutes if v % 60 == 0 => format!("{} hour{}", v / 60, if v == 60 { "" } else { "s" }),
            Key::PassMinutes => format!("{v} minutes"),
            Key::DelayMinutes => lock_text(v),
            _ => self.show(v),
        }
    }

    pub fn show(self, v: i64) -> String {
        match self {
            Key::SiteFilter => (if v != 0 { "on" } else { "off" }).into(),
            Key::WeekStart => format!("{} {:02}:00", DAYS[(v / 24).clamp(0, 6) as usize], v % 24),
            _ => v.to_string(),
        }
    }

    pub fn describe(self, v: i64) -> String {
        match self {
            Key::PassesPerWeek => format!("{v} passes a week"),
            Key::PassMinutes => format!("passes of {v} minutes"),
            Key::DelayMinutes if v <= 0 => "an instant time lock".into(),
            Key::DelayMinutes => format!("a time lock of {}", lock_text(v)),
            Key::SiteFilter => format!("site filter {}", self.show(v)),
            Key::WeekStart => format!("passes reset {}", self.show(v)),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Kind {
    /// The first event of a group: its starting settings.
    Genesis { settings: Settings },
    /// A stricter value; applies at once (a looser value here is ignored).
    Set { key: String, value: i64 },
    /// A looser value; applies by itself at `ready` unless cancelled first.
    Loosen { key: String, value: i64, ready: i64 },
    /// A value applied at once whatever it is: a parent's PIN, or bringing in older settings.
    Force { key: String, value: i64 },
    Cancel { target: String },
    Pass { week: String, until: i64 },
    /// Ends a pass or a pause early.
    Resume,
    PauseAsk { ready: i64 },
    Pause { request: String },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub device: String,
    pub seq: u64,
    pub at: i64,
    #[serde(flatten)]
    pub kind: Kind,
}

impl Event {
    pub fn id(&self) -> String {
        format!("{}:{}", self.device, self.seq)
    }

    /// A short, stable name for showing a request to people, like "c3f1".
    pub fn short(&self) -> String {
        short_id(&self.id())
    }
}

/// Always starts with a letter outside a-f, so it can't be mistaken for a PC's own numbered request.
pub fn short_id(id: &str) -> String {
    let mut h: u32 = 2166136261;
    for b in id.bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    format!("{}{:03x}", (b'g' + ((h >> 12) & 0xf) as u8) as char, h & 0xfff)
}

/// A ready request that needs a "go" lapses this long after it became ready, so it can't sit waiting for a bad night.
pub const READY_LAPSE: i64 = 24 * 3600;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Request {
    pub id: String,
    pub short: String,
    pub what: String,
    pub ready: i64,
    /// Applies by itself when ready (setting changes); otherwise needs a "go".
    pub auto: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct View {
    pub settings: Settings,
    pub used: BTreeMap<String, i64>,
    pub pass_until: i64,
    pub paused: bool,
    pub requests: Vec<Request>,
}

impl View {
    pub fn tz(&self) -> chrono_tz::Tz {
        clock::zone(&self.settings.time_zone)
    }

    pub fn week_id(&self, now: i64) -> String {
        clock::week_id_in(now, self.tz(), self.settings.week())
    }

    pub fn next_week_start(&self, now: i64) -> i64 {
        clock::next_week_start_in(now, self.tz(), self.settings.week())
    }

    pub fn protection_off(&self, now: i64) -> bool {
        self.paused || self.pass_until > now
    }

    /// Passes used past the weekly number while devices were apart come off later weeks, however long the
    /// devices were apart, until they're paid off.
    pub fn passes_left(&self, now: i64) -> i64 {
        let per = self.settings.passes_per_week;
        let this = self.week_id(now);
        let mut debt = 0i64;
        let mut last: Option<&str> = None;
        for (week, used) in self.used.range(..this.clone()) {
            if let Some(prev) = last {
                // Each week in between with no passes pays a week's worth back.
                debt = (debt - per * (clock::weeks_between(prev, week) - 1).max(0)).max(0);
            }
            debt = (debt + used - per).max(0);
            last = Some(week);
        }
        if let Some(prev) = last {
            debt = (debt - per * (clock::weeks_between(prev, &this) - 1).max(0)).max(0);
        }
        let used = self.used.get(&this).copied().unwrap_or(0);
        (per - debt - used).max(0)
    }

    pub fn status(&self, now: i64) -> String {
        let tz = self.tz();
        let mut lines = vec![if self.paused {
            "Paused: everything is off until resumed.".to_string()
        } else if self.pass_until > now {
            format!("Pass running, {} left (until {}).", left(self.pass_until - now), local_text(self.pass_until, tz))
        } else {
            "Protection is on.".to_string()
        }];
        lines.push(format!(
            "{} of {} passes left this week ({} minutes each). They reset {}.",
            self.passes_left(now),
            self.settings.passes_per_week,
            self.settings.pass_minutes,
            local_text(self.next_week_start(now), tz)
        ));
        lines
            .into_iter()
            .chain(self.requests.iter().map(|r| {
                if r.ready <= now {
                    format!("Request {}: {}, ready now.", r.short, r.what)
                } else {
                    format!("Request {}: {}, ready in {}.", r.short, r.what, left(r.ready - now))
                }
            }))
            .collect::<Vec<_>>()
            .join("\n")
    }
}

/// What `fold` keeps while it walks through the events in time order.
struct Folding<'a> {
    settings: Settings,
    used: BTreeMap<String, i64>,
    pass_until: i64,
    paused: bool,
    superseded: HashMap<String, ()>,
    loosens: Vec<&'a Event>,
    pause_asks: Vec<&'a Event>,
    /// When each looser change or pause request really becomes ready (see `fold`).
    ready_of: HashMap<String, i64>,
    /// Looser changes waiting to apply, earliest first.
    pending: BinaryHeap<Reverse<(i64, usize)>>,
    /// Requests that were ready the moment they were made (by the device's own clock).
    forced: HashSet<String>,
}

impl<'a> Folding<'a> {
    /// Applies the looser changes that became ready up to `upto`.
    fn mature(&mut self, upto: i64, sorted: &[&'a Event], cancelled_before: &dyn Fn(&str, i64) -> bool) {
        while let Some(Reverse((ready, i))) = self.pending.peek().copied() {
            if ready > upto {
                break;
            }
            self.pending.pop();
            let e = sorted[i];
            let Kind::Loosen { key, value, .. } = &e.kind else { continue };
            // A raised lock moved this one later; the later entry applies it.
            if self.ready_of.get(&e.id()) != Some(&ready) {
                continue;
            }
            if self.superseded.contains_key(&e.id()) || cancelled_before(&e.id(), ready + 1) {
                continue;
            }
            if let Some(t) = Target::parse(key) {
                let mut next = self.settings.clone();
                t.put(&mut next, *value);
                // Passes never add up to more than the weekly ceiling, whoever asked.
                let pass_key = matches!(t, Target::Key(Key::PassesPerWeek | Key::PassMinutes));
                if next.passes_per_week * next.pass_minutes <= WEEKLY_PASS_MINUTES || !pass_key {
                    self.settings = next;
                }
            }
        }
    }

    /// A looser change can't be ready sooner than the time lock in force when it was asked for, even when the
    /// device that asked hadn't yet heard about a longer lock. One ready the moment it was made is a parent's
    /// (PIN-checked) or brought in from older settings, and stands as it is.
    fn ready_at(&self, e: &Event, asked_ready: i64) -> i64 {
        if self.forced.contains(&e.id()) {
            return asked_ready;
        }
        let lock = e.at + self.settings.delay_minutes.max(0) * 60;
        // Changing a rule waits the time lock and no longer (Amro, 2026-12-11: "blocking or allowing can't be
        // longer than the default time lock, rules and all"), a removal asked before then included.
        if let Kind::Loosen { key, .. } = &e.kind {
            if matches!(Target::parse(key), Some(Target::Rule(_) | Target::Keep(_))) {
                return lock;
            }
        }
        asked_ready.max(lock)
    }
}

/// An event from a build that counted the time lock in hours, read in minutes.
fn hours_to_minutes(kind: &mut Kind) {
    if let Kind::Set { key, value } | Kind::Loosen { key, value, .. } | Kind::Force { key, value } = kind {
        let unit = Key::unit_of(key);
        if unit != 1 && Key::parse(key) == Some(Key::DelayMinutes) {
            *key = Key::DelayMinutes.name().into();
            *value = value.saturating_mul(unit);
        }
    }
}

pub fn fold(events: &[Event], now: i64) -> View {
    // A device's clock can't go backwards: an event never counts as earlier than one the same device made
    // before it, so setting a phone's clock back can't make a new request look old (and ready).
    let mut own: Vec<Event> = events.to_vec();
    own.sort_by(|a, b| (&a.device, a.seq).cmp(&(&b.device, b.seq)));
    let mut last: HashMap<String, i64> = HashMap::new();
    let mut forced = HashSet::new();
    for e in own.iter_mut() {
        // A clock ahead can't push this device's later events (a cancel, a tightening, a resume) into the
        // future: no event counts as later than now. A looser change still waits from its own `ready`.
        e.at = e.at.min(now);
        hours_to_minutes(&mut e.kind);
        if let Kind::Loosen { ready, .. } | Kind::PauseAsk { ready } = e.kind {
            if ready <= e.at {
                forced.insert(e.id());
            }
        }
        let l = last.entry(e.device.clone()).or_insert(i64::MIN);
        if e.at < *l {
            e.at = *l;
        } else {
            *l = e.at;
        }
    }
    let mut sorted: Vec<&Event> = own.iter().collect();
    sorted.sort_by(|a, b| (a.at, &a.device, a.seq).cmp(&(b.at, &b.device, b.seq)));
    let mut cancels: HashMap<String, i64> = HashMap::new();
    for e in &sorted {
        if let Kind::Cancel { target } = &e.kind {
            let at = cancels.entry(target.clone()).or_insert(e.at);
            *at = (*at).min(e.at);
        }
    }
    let cancelled_before = |id: &str, t: i64| cancels.get(id).is_some_and(|c| *c < t);

    let mut f = Folding {
        settings: sorted
            .iter()
            .find_map(|e| if let Kind::Genesis { settings } = &e.kind { Some(settings.clone()) } else { None })
            .unwrap_or_default(),
        used: BTreeMap::new(),
        pass_until: 0,
        paused: false,
        superseded: HashMap::new(),
        loosens: Vec::new(),
        pause_asks: Vec::new(),
        ready_of: HashMap::new(),
        pending: BinaryHeap::new(),
        forced,
    };

    for (i, e) in sorted.iter().copied().enumerate() {
        if e.at > now {
            break;
        }
        let t = e.at;
        // Events at the same moment come before changes maturing then.
        f.mature(t - 1, &sorted, &cancelled_before);
        match &e.kind {
            Kind::Genesis { .. } | Kind::Cancel { .. } => {}
            Kind::Set { key, value } => {
                if let Some(k) = Target::parse(key) {
                    let raised = k == Target::Key(Key::DelayMinutes) && *value > f.settings.delay_minutes;
                    if !k.loosens(k.get(&f.settings), *value) {
                        k.put(&mut f.settings, *value);
                    }
                    // A longer lock also slows what's already waiting: nothing gets out on the old, shorter one.
                    if raised {
                        let lock = f.settings.delay_minutes * 60;
                        let waiting: Vec<(String, usize, i64)> = sorted[..i]
                            .iter()
                            .enumerate()
                            .filter(|(_, x)| matches!(x.kind, Kind::Loosen { .. } | Kind::PauseAsk { .. }) && !f.forced.contains(&x.id()))
                            .filter_map(|(j, x)| f.ready_of.get(&x.id()).filter(|r| **r >= t).map(|r| (x.id(), j, (*r).max(x.at + lock))))
                            .collect();
                        for (id, j, r) in waiting {
                            if f.ready_of.get(&id) != Some(&r) {
                                f.ready_of.insert(id, r);
                                if matches!(sorted[j].kind, Kind::Loosen { .. }) {
                                    f.pending.push(Reverse((r, j)));
                                }
                            }
                        }
                    }
                    // A stricter value replaces any looser change still waiting for the same setting.
                    for l in &f.loosens {
                        if let Kind::Loosen { key: lk, .. } = &l.kind {
                            if Target::parse(lk).as_ref() == Some(&k) && f.ready_of.get(&l.id()).is_some_and(|r| *r >= t) {
                                f.superseded.insert(l.id(), ());
                            }
                        }
                    }
                }
            }
            Kind::Force { key, value } => {
                if let Some(k) = Target::parse(key) {
                    k.put(&mut f.settings, *value);
                }
            }
            Kind::Loosen { ready, .. } => {
                let r = f.ready_at(e, *ready);
                f.ready_of.insert(e.id(), r);
                f.pending.push(Reverse((r, i)));
                f.loosens.push(e);
            }
            Kind::Pass { week, until } => {
                *f.used.entry(week.clone()).or_insert(0) += 1;
                // A pass never runs longer than the pass length in force, whoever sent it.
                f.pass_until = f.pass_until.max((*until).min(t.saturating_add(f.settings.pass_minutes.max(0) * 60)));
            }
            Kind::Resume => {
                if f.pass_until > t {
                    f.pass_until = t;
                }
                f.paused = false;
            }
            Kind::PauseAsk { ready } => {
                let r = f.ready_at(e, *ready);
                f.ready_of.insert(e.id(), r);
                f.pause_asks.push(e);
            }
            Kind::Pause { request } => {
                let ready = f.ready_of.get(request).copied();
                let ok = f.pause_asks.iter().any(|a| a.id() == *request)
                    && ready.is_some_and(|r| r <= t && t <= r.saturating_add(READY_LAPSE))
                    && !cancelled_before(request, t + 1);
                if ok {
                    f.paused = true;
                    f.pause_asks.retain(|a| a.id() != *request);
                }
            }
        }
    }
    f.mature(now, &sorted, &cancelled_before);

    let mut requests = Vec::new();
    for l in &f.loosens {
        if let Kind::Loosen { key, value, .. } = &l.kind {
            let ready = f.ready_of[&l.id()];
            if ready > now && !f.superseded.contains_key(&l.id()) && !cancelled_before(&l.id(), now + 1) {
                let what = Target::parse(key).map(|k| k.describe(*value)).unwrap_or_else(|| key.clone());
                requests.push(Request { id: l.id(), short: l.short(), what, ready, auto: true });
            }
        }
    }
    for a in &f.pause_asks {
        let ready = f.ready_of[&a.id()];
        if !cancelled_before(&a.id(), now + 1) && now <= ready.saturating_add(READY_LAPSE) {
            requests.push(Request { id: a.id(), short: a.short(), what: "pause".into(), ready, auto: false });
        }
    }
    View { settings: f.settings, used: f.used, pass_until: f.pass_until, paused: f.paused, requests }
}

#[cfg(test)]
mod tests {
    #[test]
    fn week_starts_read_from_words() {
        assert_eq!(parse_week_start("sat 8"), Some(152));
        assert_eq!(parse_week_start("Saturday 08:00"), Some(152));
        assert_eq!(parse_week_start("1 0"), Some(24));
        assert_eq!(parse_week_start("152"), Some(152));
        assert_eq!(parse_week_start("su 8"), None);
        assert_eq!(parse_week_start("sat 24"), None);
        assert_eq!(Key::WeekStart.show(152), "Saturday 08:00");
    }

    use super::*;

    fn ev(device: &str, seq: u64, at: i64, kind: Kind) -> Event {
        Event { device: device.into(), seq, at, kind }
    }

    fn genesis() -> Event {
        ev("a", 1, 0, Kind::Genesis { settings: Settings { week_day: 6, week_hour: 8, ..Settings::default() } })
    }

    #[test]
    fn stricter_applies_looser_ignored() {
        let es = vec![
            genesis(),
            ev("a", 2, 10, Kind::Set { key: "passes-per-week".into(), value: 2 }),
            ev("b", 1, 20, Kind::Set { key: "passes-per-week".into(), value: 3 }),
        ];
        assert_eq!(fold(&es, 100).settings.passes_per_week, 2);
    }

    const H: i64 = 3600;

    #[test]
    fn looser_waits_and_cancel_stops_it() {
        let mut es = vec![genesis(), ev("a", 2, 10, Kind::Loosen { key: "pass-minutes".into(), value: 180, ready: 10 + 2 * H })];
        assert_eq!(fold(&es, 9 + 2 * H).settings.pass_minutes, 120);
        assert_eq!(fold(&es, 9 + 2 * H).requests.len(), 1);
        assert_eq!(fold(&es, 10 + 2 * H).settings.pass_minutes, 180);
        es.push(ev("b", 1, 50, Kind::Cancel { target: "a:2".into() }));
        assert_eq!(fold(&es, 200 * H).settings.pass_minutes, 120);
    }

    #[test]
    fn a_short_wait_asked_before_hearing_of_a_longer_lock_still_waits_the_longer_one() {
        let es = vec![
            genesis(),
            ev("a", 2, 100, Kind::Set { key: "delay-hours".into(), value: 48 }),
            // The phone hadn't synced yet and asked with the old 2-hour wait.
            ev("b", 1, 200, Kind::Loosen { key: "pass-minutes".into(), value: 180, ready: 200 + 2 * H }),
        ];
        assert_eq!(fold(&es, 200 + 3 * H).settings.pass_minutes, 120);
        assert_eq!(fold(&es, 200 + 48 * H).settings.pass_minutes, 180);
    }

    #[test]
    fn setting_a_clock_back_does_not_make_a_request_ready() {
        let es = vec![
            genesis(),
            ev("b", 1, 1_000_000, Kind::Pass { week: "w".into(), until: 0 }),
            // Clock set back two days, then a loosening asked "two days ago".
            ev("b", 2, 1_000_000 - 48 * H, Kind::Loosen { key: "pass-minutes".into(), value: 180, ready: 1_000_000 - 46 * H }),
        ];
        assert_eq!(fold(&es, 1_000_000 + H).settings.pass_minutes, 120);
        assert_eq!(fold(&es, 1_000_000 + 2 * H).settings.pass_minutes, 180);
    }

    #[test]
    fn stricter_value_replaces_a_waiting_looser_one() {
        let es = vec![
            genesis(),
            ev("a", 2, 10, Kind::Loosen { key: "passes-per-week".into(), value: 6, ready: 10 + 2 * H }),
            ev("a", 3, 20, Kind::Set { key: "passes-per-week".into(), value: 3 }),
        ];
        let v = fold(&es, 200 * H);
        assert_eq!(v.settings.passes_per_week, 3);
        assert!(v.requests.is_empty());
    }

    #[test]
    fn same_result_whatever_the_arrival_order() {
        let a = vec![
            genesis(),
            ev("a", 2, 10, Kind::Pass { week: "w1".into(), until: 500 }),
            ev("b", 1, 30, Kind::Resume),
            ev("b", 2, 40, Kind::Set { key: "delay-hours".into(), value: 48 }),
        ];
        let mut b = a.clone();
        b.reverse();
        assert_eq!(fold(&a, 1000), fold(&b, 1000));
        assert_eq!(fold(&a, 35).pass_until, 30);
    }

    #[test]
    fn pause_needs_a_ready_request() {
        let es = vec![
            genesis(),
            ev("a", 2, 10, Kind::PauseAsk { ready: 10 + 2 * H }),
            ev("a", 3, 50, Kind::Pause { request: "a:2".into() }),
        ];
        assert!(!fold(&es, 60).paused);
        let mut es2 = es.clone();
        es2.push(ev("a", 4, 20 + 2 * H, Kind::Pause { request: "a:2".into() }));
        assert!(fold(&es2, 30 + 2 * H).paused);
        es2.push(ev("a", 5, 40 + 2 * H, Kind::Resume));
        assert!(!fold(&es2, 50 + 2 * H).paused);
    }

    #[test]
    fn a_parent_pause_applies_at_once() {
        let es = vec![genesis(), ev("a", 2, 10, Kind::PauseAsk { ready: 10 }), ev("a", 3, 10, Kind::Pause { request: "a:2".into() })];
        assert!(fold(&es, 11).paused);
    }

    #[test]
    fn raising_the_lock_slows_what_is_waiting() {
        let es = vec![
            genesis(),
            ev("a", 2, 10, Kind::Loosen { key: "pass-minutes".into(), value: 180, ready: 10 + 2 * H }),
            ev("a", 3, 20, Kind::Set { key: "delay-hours".into(), value: 48 }),
        ];
        assert_eq!(fold(&es, 10 + 3 * H).settings.pass_minutes, 120);
        assert_eq!(fold(&es, 10 + 48 * H).settings.pass_minutes, 180);
        assert_eq!(fold(&es, 10 + 3 * H).requests[0].ready, 10 + 48 * H);
    }

    #[test]
    fn a_clock_far_ahead_cant_hold_back_later_events() {
        let es = vec![
            genesis(),
            ev("a", 2, 10 + 1000 * H, Kind::Set { key: "passes-per-week".into(), value: 3 }),
            ev("a", 3, 20, Kind::Set { key: "passes-per-week".into(), value: 2 }),
        ];
        assert_eq!(fold(&es, 10 + 3 * H).settings.passes_per_week, 2);
    }

    #[test]
    fn passes_never_add_up_past_the_weekly_ceiling() {
        let es = vec![
            genesis(),
            ev("a", 2, 10, Kind::Loosen { key: "passes-per-week".into(), value: 14, ready: 10 + 2 * H }),
        ];
        // 14 passes of 120 minutes is 28 hours: past the 12-hour ceiling, so it doesn't apply.
        assert_eq!(fold(&es, 10 + 3 * H).settings.passes_per_week, 4);
    }

    fn rule(at: i64, seq: u64, name: &str, kind: &str, value: i64) -> Event {
        let key = format!("rule:{name}");
        ev("a", seq, at, match kind {
            "set" => Kind::Set { key, value },
            "force" => Kind::Force { key, value },
            _ => Kind::Loosen { key, value, ready: at + 2 * H },
        })
    }

    #[test]
    fn a_new_rule_applies_at_once() {
        let es = vec![genesis(), rule(10, 2, "app:Snapchat", "set", 168)];
        assert_eq!(fold(&es, 11).settings.rules.get("app:snapchat"), Some(&168));
    }

    #[test]
    fn removing_a_rule_waits_the_time_lock_only() {
        let es = vec![genesis(), rule(10, 2, "app:snapchat", "set", 168), rule(20, 3, "app:snapchat", "loosen", 0)];
        // A week rule still goes on the 2-hour lock.
        let v = fold(&es, 20 + H);
        assert_eq!(v.settings.rules.get("app:snapchat"), Some(&168));
        assert_eq!(v.requests[0].ready, 20 + 2 * H);
        assert_eq!(v.requests[0].what, "remove the rule for the app Snapchat");
        assert!(fold(&es, 20 + 2 * H).settings.rules.is_empty());
    }

    #[test]
    fn a_never_rule_and_a_removal_asked_for_thirty_days_wait_the_time_lock() {
        let mut es = vec![genesis(), rule(10, 2, "site:example.com", "set", RULE_NEVER), rule(20, 3, "site:example.com", "loosen", 24)];
        assert_eq!(fold(&es, 20 + H).settings.rules["site:example.com"], RULE_NEVER);
        assert_eq!(fold(&es, 20 + 2 * H).settings.rules["site:example.com"], 24);
        // Saved by an older build with the rule's own 30 days.
        es[2] = ev("a", 3, 20, Kind::Loosen { key: "rule:site:example.com".into(), value: 0, ready: 20 + 30 * 24 * H });
        assert!(fold(&es, 20 + 2 * H).settings.rules.is_empty());
    }

    #[test]
    fn a_longer_rule_replaces_a_waiting_removal() {
        let es = vec![
            genesis(),
            rule(10, 2, "app:snapchat", "set", 24),
            rule(20, 3, "app:snapchat", "loosen", 0),
            rule(30, 4, "app:snapchat", "set", 168),
        ];
        let v = fold(&es, 400 * H);
        assert_eq!(v.settings.rules["app:snapchat"], 168);
        assert!(v.requests.is_empty());
    }

    #[test]
    fn a_shorter_rule_sent_as_a_set_is_ignored_and_a_parent_can_force_it() {
        let mut es = vec![genesis(), rule(10, 2, "app:snapchat", "set", 168), rule(20, 3, "app:snapchat", "set", 1)];
        assert_eq!(fold(&es, 30).settings.rules["app:snapchat"], 168);
        es.push(rule(40, 4, "app:snapchat", "force", 0));
        assert!(fold(&es, 50).settings.rules.is_empty());
    }

    #[test]
    fn a_kept_rule_goes_with_the_rule_and_doesnt_come_back_with_a_new_one() {
        let es = vec![
            genesis(),
            rule(10, 2, "app:snapchat", "set", 24),
            ev("a", 3, 11, Kind::Set { key: "keep:app:snapchat".into(), value: 1 }),
            // Keeping a rule that isn't there does nothing.
            ev("a", 4, 12, Kind::Set { key: "keep:app:reddit".into(), value: 1 }),
        ];
        let v = fold(&es, 13);
        assert_eq!(v.settings.keep.iter().collect::<Vec<_>>(), vec!["app:snapchat"]);
        let mut es = es;
        es.push(rule(20, 5, "app:snapchat", "force", 0));
        es.push(rule(30, 6, "app:snapchat", "set", 24));
        assert!(fold(&es, 31).settings.keep.is_empty());
    }

    #[test]
    fn letting_passes_lift_a_kept_rule_waits_the_time_lock() {
        let es = vec![
            genesis(),
            rule(10, 2, "app:snapchat", "set", 168),
            ev("a", 3, 11, Kind::Set { key: "keep:app:snapchat".into(), value: 1 }),
            // Asked with only the 2-hour lock.
            ev("a", 4, 20, Kind::Loosen { key: "keep:app:snapchat".into(), value: 0, ready: 20 + 2 * H }),
        ];
        assert!(fold(&es, 20 + H).settings.keep.contains("app:snapchat"));
        assert!(fold(&es, 20 + 2 * H).settings.keep.is_empty());
        assert!(Target::parse("keep:site:Example.com") == Some(Target::Keep("site:example.com".into())));
    }

    #[test]
    fn rule_names_and_waits() {
        assert_eq!(rule_name("app:Com.Snapchat.Android"), Some("app:com.snapchat.android".into()));
        assert_eq!(rule_name("site:https://www.Example.com/"), Some("site:example.com".into()));
        assert_eq!(rule_name("game:x"), None);
        assert_eq!(rule_name("site:a b.com"), None);
        assert_eq!(rule_name("app:x"), None);
        assert_eq!(rule_name("site:com"), None);
        assert_eq!(rule_name("site:www.com"), None);
        assert_eq!(rule_name("site:a..b"), None);
        assert_eq!(rule_name("site:example.com."), None);
        assert_eq!(parse_wait("99999999999999999d"), None);
        assert_eq!(parse_wait("7d"), Some(168));
        assert_eq!(parse_wait("36h"), Some(36));
        assert_eq!(parse_wait("never"), Some(RULE_NEVER));
        assert_eq!(parse_wait("off"), Some(0));
        assert_eq!(parse_wait("31d"), None);
        assert_eq!(parse_wait("-3"), None);
        assert_eq!(wait_text(168), "7 days");
        assert_eq!(wait_text(24), "1 day");
        assert_eq!(wait_text(36), "36 hours");
        assert_eq!(clamp_rule(RULE_NEVER + 5), RULE_NEVER);
        assert_eq!(clamp_rule(5000), RULE_MAX_HOURS);
    }

    #[test]
    fn older_settings_without_rules_still_read() {
        let s: Settings = serde_json::from_str(r#"{"passes_per_week":4,"pass_minutes":60,"delay_hours":24,"site_filter":true,"time_zone":"UTC"}"#).unwrap();
        assert!(s.rules.is_empty());
        assert_eq!(s.delay_minutes, 24 * 60);
    }

    #[test]
    fn a_lock_in_minutes_also_goes_out_in_hours_for_older_devices() {
        let out = serde_json::to_value(Settings { delay_minutes: 90, ..Settings::default() }).unwrap();
        assert_eq!(out["delay_minutes"], 90);
        assert_eq!(out["delay_hours"], 2);
        let back: Settings = serde_json::from_value(out).unwrap();
        assert_eq!(back.delay_minutes, 90);
        let instant = serde_json::to_value(Settings { delay_minutes: 0, ..Settings::default() }).unwrap();
        assert_eq!(serde_json::from_value::<Settings>(instant).unwrap().delay_minutes, 0);
    }

    #[test]
    fn older_events_in_hours_fold_as_minutes() {
        let es = vec![genesis(), ev("a", 2, 10, Kind::Set { key: "delay-hours".into(), value: 48 })];
        assert_eq!(fold(&es, 20).settings.delay_minutes, 48 * 60);
        let es = vec![genesis(), ev("a", 2, 10, Kind::Loosen { key: "delay-hours".into(), value: 1, ready: 10 + 2 * H })];
        assert_eq!(fold(&es, 10 + 2 * H).settings.delay_minutes, 60);
    }

    #[test]
    fn overspend_is_paid_off_however_long_devices_were_apart() {
        let tz = "Africa/Cairo";
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-16T10:00:00Z").unwrap().timestamp();
        let mut es = vec![ev("a", 1, 0, Kind::Genesis { settings: Settings { week_day: 6, week_hour: 8, ..Settings::default() } })];
        // Three weeks ago: 12 passes against 4 allowed (8 over). The two weeks since pay back 4 each.
        let old = clock::week_id(now - 21 * 86400, clock::zone(tz));
        for i in 0..12 {
            es.push(ev("a", 10 + i, now - 21 * 86400 + i as i64, Kind::Pass { week: old.clone(), until: 0 }));
        }
        assert_eq!(fold(&es, now).passes_left(now), 4);
        let older = clock::week_id(now - 14 * 86400, clock::zone(tz));
        es.push(ev("a", 40, now - 14 * 86400, Kind::Pass { week: older.clone(), until: 0 }));
        // 8 over, then a week with 1 used pays back 3: 5 over; the last week pays back 4: 1 still owed.
        assert_eq!(fold(&es, now).passes_left(now), 3);
    }

    #[test]
    fn passes_used_apart_count_and_overspend_carries() {
        let tz = "Africa/Cairo";
        let now = chrono::DateTime::parse_from_rfc3339("2026-11-16T10:00:00Z").unwrap().timestamp();
        let this = clock::week_id(now, clock::zone(tz));
        let prev = clock::previous_week_id(now, clock::zone(tz));
        let mut es = vec![genesis()];
        for (i, d) in ["a", "b", "a", "b", "a"].iter().enumerate() {
            es.push(ev(d, 10 + i as u64, now - 8 * 86400 + i as i64, Kind::Pass { week: prev.clone(), until: 0 }));
        }
        es.push(ev("a", 30, now - 10, Kind::Pass { week: this.clone(), until: 0 }));
        let v = fold(&es, now);
        // 5 used last week with 4 allowed: 1 owed, and 1 used this week
        assert_eq!(v.passes_left(now), 2);
    }
}
