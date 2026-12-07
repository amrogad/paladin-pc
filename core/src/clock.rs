use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use chrono_tz::Tz;

pub const HOUR: i64 = 3600;
pub const DAY: i64 = 24 * HOUR;

/// The PC service doesn't take the PC's clock at its word: moving the clock forward (in Windows or the BIOS)
/// would end every wait at once. Once `trust_from` is called, time runs from an anchor (the last time seen, or
/// a time checked online) on the computer's own uptime counter, and never ahead of the system clock either.
static ANCHOR: std::sync::Mutex<Option<(i64, std::time::Instant)>> = std::sync::Mutex::new(None);

/// Starts the trusted clock from the last time this device knew to be true.
pub fn trust_from(floor: i64) {
    let mut a = ANCHOR.lock().unwrap();
    if a.is_none() {
        *a = Some((floor.max(0), std::time::Instant::now()));
    }
}

/// A time checked online (from a web server's Date header). Moves the anchor to it.
pub fn checked(real: i64) {
    *ANCHOR.lock().unwrap() = Some((real, std::time::Instant::now()));
}

/// The latest time handed out. Time never runs backwards, so setting the clock back can't make a new
/// request look old (and so already ready); it only makes waits longer.
static LAST: std::sync::atomic::AtomicI64 = std::sync::atomic::AtomicI64::new(0);

/// Time never shows earlier than this again (on a phone: the latest moment its stored history reached).
pub fn raise_floor(t: i64) {
    LAST.fetch_max(t, std::sync::atomic::Ordering::Relaxed);
}

pub fn now() -> i64 {
    let system = Utc::now().timestamp();
    let t = match *ANCHOR.lock().unwrap() {
        Some((t, at)) => system.min(t + at.elapsed().as_secs() as i64),
        None => system,
    };
    LAST.fetch_max(t, std::sync::atomic::Ordering::Relaxed).max(t)
}

pub fn zone(name: &str) -> Tz {
    name.parse().unwrap_or(chrono_tz::Africa::Cairo)
}

pub fn local(ts: i64, tz: Tz) -> DateTime<Tz> {
    Utc.timestamp_opt(ts, 0).single().unwrap_or_default().with_timezone(&tz)
}

pub fn local_text(ts: i64, tz: Tz) -> String {
    local(ts, tz).format("%a %d %b %H:%M").to_string()
}

pub fn left(seconds: i64) -> String {
    if seconds <= 0 {
        return "now".into();
    }
    let minutes = (seconds + 59) / 60;
    let (d, h, m) = (minutes / (24 * 60), minutes / 60 % 24, minutes % 60);
    let unit = |n: i64, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
    match (d, h, m) {
        (0, 0, _) => unit(m, "minute", "minutes"),
        (0, _, 0) => unit(h, "hour", "hours"),
        (0, _, _) => format!("{} {}", unit(h, "hour", "hours"), unit(m, "min", "min")),
        (_, 0, _) => unit(d, "day", "days"),
        _ => format!("{} {}", unit(d, "day", "days"), unit(h, "hour", "hours")),
    }
}

/// When a week starts: a weekday (0 Sunday to 6 Saturday) and an hour, in the group's time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WeekStart {
    pub day: u32,
    pub hour: u32,
}

/// Saturday 08:00: the week of every group made before weeks could start elsewhere.
pub const SATURDAY_8: WeekStart = WeekStart { day: 6, hour: 8 };
/// New groups: Monday 00:00 in their own time zone (D19).
pub const MONDAY_0: WeekStart = WeekStart { day: 1, hour: 0 };

pub fn week_start_in(ts: i64, tz: Tz, w: WeekStart) -> NaiveDate {
    let shifted = local(ts, tz) - Duration::hours(w.hour.min(23) as i64);
    let date = shifted.date_naive();
    let back = (date.weekday().num_days_from_sunday() + 7 - w.day.min(6)) % 7;
    date - Duration::days(back as i64)
}

pub fn week_id_in(ts: i64, tz: Tz, w: WeekStart) -> String {
    format!("w{}", week_start_in(ts, tz, w).format("%Y-%m-%d"))
}

pub fn next_week_start_in(ts: i64, tz: Tz, w: WeekStart) -> i64 {
    let next = week_start_in(ts, tz, w) + Duration::days(7);
    tz.from_local_datetime(&next.and_hms_opt(w.hour.min(23), 0, 0).unwrap())
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or(ts + 7 * DAY)
}

/// Weeks start on Saturday at 08:00 in the group's time zone.
pub fn week_start(ts: i64, tz: Tz) -> NaiveDate {
    week_start_in(ts, tz, SATURDAY_8)
}

pub fn week_id(ts: i64, tz: Tz) -> String {
    week_id_in(ts, tz, SATURDAY_8)
}

pub fn previous_week_id(ts: i64, tz: Tz) -> String {
    format!("w{}", (week_start(ts, tz) - Duration::days(7)).format("%Y-%m-%d"))
}

pub fn next_week_start(ts: i64, tz: Tz) -> i64 {
    next_week_start_in(ts, tz, SATURDAY_8)
}

/// Whole weeks from one week id to another ("w2026-11-14" to "w2026-11-28" is 2).
pub fn weeks_between(from: &str, to: &str) -> i64 {
    let parse = |w: &str| NaiveDate::parse_from_str(w.trim_start_matches('w'), "%Y-%m-%d").ok();
    match (parse(from), parse(to)) {
        (Some(a), Some(b)) => (b - a).num_days().div_euclid(7),
        _ => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clock_moved_forward_is_not_believed() {
        let real = Utc::now().timestamp();
        checked(real);
        // The system clock can't be moved here, but the anchored time must never run ahead of what elapsed.
        assert!(now() <= real + 2);
        assert!(now() >= real - 2);
        *ANCHOR.lock().unwrap() = None;
    }

    fn utc(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp()
    }

    #[test]
    fn week_resets_saturday_8am() {
        let cairo = zone("Africa/Cairo");
        assert_eq!(week_id(utc("2026-11-15T05:59:00Z"), cairo), "w2026-11-14");
        assert_eq!(week_id(utc("2026-11-14T06:00:00Z"), cairo), "w2026-11-14");
        assert_eq!(week_id(utc("2026-11-14T05:59:00Z"), cairo), "w2026-11-07");
        assert_eq!(previous_week_id(utc("2026-11-16T10:00:00Z"), cairo), "w2026-11-07");
        assert_eq!(next_week_start(utc("2026-11-16T10:00:00Z"), cairo), utc("2026-11-21T06:00:00Z"));
    }

    #[test]
    fn monday_weeks() {
        let cairo = zone("Africa/Cairo");
        // Mon 16 Nov 2026 00:00 Cairo is Sun 22:00 UTC
        assert_eq!(week_id_in(utc("2026-11-15T21:59:00Z"), cairo, MONDAY_0), "w2026-11-09");
        assert_eq!(week_id_in(utc("2026-11-15T22:00:00Z"), cairo, MONDAY_0), "w2026-11-16");
        assert_eq!(next_week_start_in(utc("2026-11-16T10:00:00Z"), cairo, MONDAY_0), utc("2026-11-22T22:00:00Z"));
        assert_eq!(weeks_between("w2026-11-14", "w2026-11-28"), 2);
    }

    #[test]
    fn other_zones_work() {
        let ny = zone("America/New_York");
        // Sat 14 Nov 2026 08:00 in New York is 13:00 UTC
        assert_eq!(week_id(utc("2026-11-14T12:59:00Z"), ny), "w2026-11-07");
        assert_eq!(week_id(utc("2026-11-14T13:00:00Z"), ny), "w2026-11-14");
    }
}
