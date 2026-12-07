use crate::clock::{self, left};
use crate::service::state::{Kind, Scheduled, State};

pub fn used_this_week(s: &State, now: i64) -> u32 {
    if s.pass_week == clock::week_id(now) { s.pass_used } else { 0 }
}

pub fn left_this_week(s: &State, now: i64) -> u32 {
    s.settings.passes_per_week.saturating_sub(used_this_week(s, now))
}

/// Passes switch everything off at once, so they only come with a real time lock. With a short starter lock,
/// pausing waits only that long anyway.
pub const MIN_LOCK_HOURS: i64 = paladin_core::PASS_MIN_LOCK_HOURS;

pub fn too_short() -> String {
    format!("Passes come with a time lock of {MIN_LOCK_HOURS} hours or more. Raise the time lock first (that's instant), or ask to pause instead.")
}

pub fn start(s: &mut State, now: i64) -> Result<String, String> {
    if s.paused {
        return Err("Paladin is paused, so everything is already off.".into());
    }
    if s.pass_until > now {
        return Err(format!("A pass is already running, {} left.", left(s.pass_until - now)));
    }
    let week = clock::week_id(now);
    if s.pass_week != week {
        s.pass_week = week;
        s.pass_used = 0;
    }
    let per_week = s.settings.passes_per_week;
    if s.pass_used >= per_week {
        return Err(format!(
            "All {per_week} passes for this week are used. They come back {}.",
            clock::local_text(clock::next_week_start(now))
        ));
    }
    s.pass_used += 1;
    s.pass_until = now + s.settings.pass_minutes * 60;
    Ok(format!(
        "Pass started: everything is off for {} minutes, until {}. {} left this week.",
        s.settings.pass_minutes,
        clock::local_text(s.pass_until),
        per_week - s.pass_used
    ))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    PassesPerWeek,
    PassMinutes,
    DelayMinutes,
    DnsFilter,
    KeywordFilter,
    BlockBrowsers,
    ListedNever,
}

impl Setting {
    pub fn parse(name: &str) -> Option<Setting> {
        match name.trim().to_ascii_lowercase().replace('_', "-").as_str() {
            "passes" | "passes-per-week" => Some(Setting::PassesPerWeek),
            "pass-minutes" | "pass-length" => Some(Setting::PassMinutes),
            "delay-minutes" | "time-lock" | "delay-hours" | "delay" => Some(Setting::DelayMinutes),
            "dns-filter" | "site-filter" => Some(Setting::DnsFilter),
            "keyword-filter" => Some(Setting::KeywordFilter),
            "block-browsers" => Some(Setting::BlockBrowsers),
            "listed-never" => Some(Setting::ListedNever),
            _ => None,
        }
    }

    /// How many of the setting's own units one of `name`'s is: the lock was named in hours before 2026-11-28.
    pub fn unit_of(name: &str) -> i64 {
        paladin_core::rules::Key::unit_of(name)
    }

    /// The setting and value from a "name=value" or (name, value) given in `name`'s own unit.
    pub fn read(name: &str, value: i64) -> Option<(Setting, i64)> {
        Setting::parse(name).map(|s| (s, value.saturating_mul(Setting::unit_of(name))))
    }

    pub fn key(self) -> &'static str {
        match self {
            Setting::PassesPerWeek => "passes-per-week",
            Setting::PassMinutes => "pass-minutes",
            Setting::DelayMinutes => "delay-minutes",
            Setting::DnsFilter => "dns-filter",
            Setting::KeywordFilter => "keyword-filter",
            Setting::BlockBrowsers => "block-browsers",
            Setting::ListedNever => "listed-never",
        }
    }

    fn range(self) -> (i64, i64) {
        match self {
            Setting::PassesPerWeek => (0, 14),
            Setting::PassMinutes => (5, 24 * 60),
            Setting::DelayMinutes => (0, 30 * 24 * 60),
            Setting::DnsFilter | Setting::KeywordFilter | Setting::BlockBrowsers | Setting::ListedNever => (0, 1),
        }
    }

    pub fn get(self, s: &State) -> i64 {
        match self {
            Setting::PassesPerWeek => s.settings.passes_per_week as i64,
            Setting::PassMinutes => s.settings.pass_minutes,
            Setting::DelayMinutes => s.settings.delay_minutes,
            Setting::DnsFilter => s.settings.dns_filter as i64,
            Setting::KeywordFilter => s.settings.keyword_filter as i64,
            Setting::BlockBrowsers => s.settings.block_browsers as i64,
            Setting::ListedNever => s.settings.listed_never as i64,
        }
    }

    pub fn put(self, s: &mut State, value: i64) {
        match self {
            Setting::PassesPerWeek => s.settings.passes_per_week = value as u32,
            Setting::PassMinutes => s.settings.pass_minutes = value,
            Setting::DelayMinutes => s.settings.delay_minutes = value,
            Setting::DnsFilter => s.settings.dns_filter = value != 0,
            Setting::KeywordFilter => s.settings.keyword_filter = value != 0,
            Setting::BlockBrowsers => s.settings.block_browsers = value != 0,
            Setting::ListedNever => s.settings.listed_never = value != 0,
        }
    }

    pub fn show(self, value: i64) -> String {
        match self {
            Setting::DelayMinutes => paladin_core::rules::lock_text(value),
            Setting::DnsFilter | Setting::KeywordFilter | Setting::BlockBrowsers | Setting::ListedNever => {
                (if value != 0 { "on" } else { "off" }).into()
            }
            _ => value.to_string(),
        }
    }

    /// True when the new value makes Paladin weaker.
    pub fn loosens(self, current: i64, value: i64) -> bool {
        match self {
            Setting::DelayMinutes | Setting::DnsFilter | Setting::KeywordFilter | Setting::BlockBrowsers | Setting::ListedNever => {
                value < current
            }
            _ => value > current,
        }
    }
}

/// Tightening applies at once; loosening waits the current delay and then applies by itself.
pub fn change(s: &mut State, name: &str, value: &str, now: i64) -> String {
    let Some(setting) = Setting::parse(name) else {
        return format!(
            "Unknown setting '{name}'. Settings: passes-per-week, pass-minutes, delay-minutes, dns-filter, keyword-filter, block-browsers, listed-never."
        );
    };
    let value = match value.trim().to_ascii_lowercase().as_str() {
        "on" | "yes" | "true" => "1".to_string(),
        "off" | "no" | "false" => "0".to_string(),
        other => other.to_string(),
    };
    let Ok(value) = value.parse::<i64>() else {
        return format!("'{value}' is not a whole number.");
    };
    let value = value.saturating_mul(Setting::unit_of(name));
    let (lo, hi) = setting.range();
    if value < lo || value > hi {
        return format!("{} must be between {lo} and {hi}.", setting.key());
    }
    let current = setting.get(s);
    if value == current {
        return format!("{} is already {}.", setting.key(), setting.show(value));
    }
    if !setting.loosens(current, value) {
        setting.put(s, value);
        // A longer lock slows what's already waiting too: nothing gets out on the old, shorter one.
        if setting == Setting::DelayMinutes {
            let wait = s.delay();
            for r in s.requests.iter_mut() {
                r.wait = r.wait.max(wait);
            }
        }
        s.scheduled.retain(|x| x.name != setting.key());
        s.requests.retain(|r| !(r.kind == Kind::Setting && r.arg.starts_with(&format!("{}=", setting.key()))));
        return format!("{} is now {}.", setting.key(), setting.show(value));
    }
    let wait = s.delay();
    let (r, fresh) = s.request(Kind::Setting, &format!("{}={value}", setting.key()), wait, now);
    let when = left(r.ready_at() - now);
    if fresh {
        format!(
            "{} goes from {} to {} in {when}, by itself. Cancel it in Pending.",
            setting.key(),
            setting.show(current),
            setting.show(value)
        )
    } else {
        format!("Already waiting, applies in {when}.")
    }
}

/// Runs every tick: ends finished passes and applies matured setting changes.
pub fn tick(s: &mut State, now: i64) -> Vec<String> {
    let mut notes = Vec::new();
    for r in s.drop_lapsed(now) {
        notes.push(format!("request {} ({}) lapsed after a day ready", r.id, r.kind.label()));
    }
    if s.pass_until > 0 && s.pass_until <= now {
        s.pass_until = 0;
        notes.push("pass over".to_string());
    }
    let due: Vec<Scheduled> = s.scheduled.iter().filter(|x| x.at <= now).cloned().collect();
    s.scheduled.retain(|x| x.at > now);
    for x in due {
        if let Some((setting, value)) = Setting::read(&x.name, x.value) {
            setting.put(s, value);
            notes.push(format!("{} set to {}", x.name, x.value));
        }
    }
    let ripe: Vec<u32> = s
        .requests
        .iter()
        .filter(|r| r.kind == Kind::Setting && r.ready_at() <= now)
        .map(|r| r.id)
        .collect();
    for id in ripe {
        let r = s.take(id).unwrap();
        if let Some((name, value)) = r.arg.split_once('=') {
            if let Some((setting, v)) = value.parse::<i64>().ok().and_then(|v| Setting::read(name, v)) {
                setting.put(s, v);
                notes.push(format!("{name} set to {v}"));
            }
        }
    }
    notes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DAY;
    use chrono::DateTime;

    fn utc(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp()
    }

    #[test]
    fn four_per_week_then_no() {
        let mut s = State { settled: true, ..State::default() };
        let t = utc("2026-11-16T10:00:00Z");
        for i in 0..4 {
            let at = t + i * 3 * 3600;
            assert!(start(&mut s, at).is_ok());
            s.pass_until = 0;
        }
        assert!(start(&mut s, t + 20 * 3600).unwrap_err().contains("All 4"));
        // Saturday 08:00 Cairo resets the count
        assert!(start(&mut s, utc("2026-11-21T06:00:00Z")).is_ok());
    }

    #[test]
    fn pass_ends_on_tick() {
        let mut s = State { settled: true, ..State::default() };
        s.settings.pass_minutes = 60;
        let t = utc("2026-11-16T10:00:00Z");
        start(&mut s, t).unwrap();
        assert!(s.protection_off(t + 3599));
        tick(&mut s, t + 3600);
        assert!(!s.protection_off(t + 3600));
    }

    #[test]
    fn tightening_is_instant_loosening_waits() {
        let mut s = State { settled: true, ..State::default() };
        s.settings.delay_minutes = 24 * 60;
        let t = 1_000_000;
        assert!(change(&mut s, "pass-minutes", "60", t).contains("now 60"));
        assert_eq!(s.settings.pass_minutes, 60);
        assert!(change(&mut s, "pass-minutes", "180", t).contains("by itself"));
        assert_eq!(s.settings.pass_minutes, 60);
        tick(&mut s, t + DAY - 1);
        assert_eq!(s.settings.pass_minutes, 60);
        tick(&mut s, t + DAY);
        assert_eq!(s.settings.pass_minutes, 180);
    }

    #[test]
    fn shorter_delay_is_a_loosening() {
        let mut s = State { settled: true, ..State::default() };
        assert!(change(&mut s, "delay-hours", "48", 0).contains("now 2 days"));
        assert!(change(&mut s, "delay-minutes", "30", 0).contains("by itself"));
        assert_eq!(s.requests[0].wait, 48 * 3600);
        tick(&mut s, 48 * 3600);
        assert_eq!(s.settings.delay_minutes, 30);
        assert!(change(&mut s, "delay-minutes", "0", 48 * 3600).contains("by itself"));
        tick(&mut s, 48 * 3600 + 30 * 60);
        assert_eq!(s.delay(), 0);
    }

    #[test]
    fn a_longer_lock_slows_what_is_waiting() {
        let mut s = State { settled: true, ..State::default() };
        assert!(change(&mut s, "pass-minutes", "180", 0).contains("by itself"));
        assert!(change(&mut s, "delay-hours", "24", 60).contains("now 1 day"));
        tick(&mut s, 3 * 3600);
        assert_eq!(s.settings.pass_minutes, 120);
        tick(&mut s, DAY);
        assert_eq!(s.settings.pass_minutes, 180);
    }

    #[test]
    fn switching_a_filter_off_waits() {
        let mut s = State { settled: true, ..State::default() };
        s.settings.delay_minutes = 24 * 60;
        assert!(change(&mut s, "dns-filter", "off", 0).contains("by itself"));
        assert!(s.settings.dns_filter);
        tick(&mut s, 24 * 3600);
        assert!(!s.settings.dns_filter);
        assert!(change(&mut s, "dns-filter", "on", 24 * 3600).contains("now on"));
        assert!(s.settings.dns_filter);
    }

    #[test]
    fn scheduled_value_applies() {
        let mut s = State { settled: true, ..State::default() };
        s.settings.pass_minutes = 60;
        s.scheduled.push(Scheduled { at: 50, name: "pass-minutes".into(), value: 120 });
        tick(&mut s, 49);
        assert_eq!(s.settings.pass_minutes, 60);
        tick(&mut s, 50);
        assert_eq!(s.settings.pass_minutes, 120);
    }
}
