use chrono::{DateTime, Datelike, Duration, NaiveDate, TimeZone, Utc};
use chrono_tz::{Africa::Cairo, Tz};

pub const HOUR: i64 = 3600;
pub const DAY: i64 = 24 * HOUR;

/// The trusted time (see the core's clock): the PC's clock alone can't make a wait end early.
pub fn now() -> i64 {
    paladin_core::clock::now()
}

pub use paladin_core::clock::trust_from;

/// Asks a web server for the real time (its Date header). None when offline.
pub fn online_time() -> Option<i64> {
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(std::time::Duration::from_secs(10)))
        .http_status_as_error(false)
        .build()
        .into();
    for url in ["https://www.google.com/generate_204", "https://www.cloudflare.com/cdn-cgi/trace"] {
        if let Ok(res) = agent.head(url).call() {
            if let Some(d) = res.headers().get("date").and_then(|v| v.to_str().ok()) {
                if let Ok(t) = DateTime::parse_from_rfc2822(d) {
                    return Some(t.timestamp());
                }
            }
        }
    }
    None
}

/// The zone times are shown in: the shared rules' zone once they're open (the PC's own zone until then).
static DISPLAY: std::sync::RwLock<Option<Tz>> = std::sync::RwLock::new(None);

pub fn set_display_zone(tz: Tz) {
    *DISPLAY.write().unwrap_or_else(|e| e.into_inner()) = Some(tz);
}

pub fn cairo(ts: i64) -> DateTime<Tz> {
    Utc.timestamp_opt(ts, 0).single().unwrap_or_default().with_timezone(&Cairo)
}

fn pc_zone() -> Tz {
    iana_time_zone::get_timezone().ok().and_then(|z| z.parse().ok()).unwrap_or(Tz::UTC)
}

fn shown(ts: i64) -> DateTime<Tz> {
    let tz = DISPLAY.read().unwrap_or_else(|e| e.into_inner()).unwrap_or_else(pc_zone);
    Utc.timestamp_opt(ts, 0).single().unwrap_or_default().with_timezone(&tz)
}

pub fn local_text(ts: i64) -> String {
    shown(ts).format("%a %d %b %H:%M").to_string()
}

pub fn left(seconds: i64) -> String {
    if seconds <= 0 {
        return "now".into();
    }
    let minutes = (seconds + 59) / 60;
    let (d, h, m) = (minutes / (24 * 60), minutes / 60 % 24, minutes % 60);
    match (d, h) {
        (0, 0) => format!("{m}m"),
        (0, _) => format!("{h}h {m}m"),
        _ => format!("{d}d {h}h"),
    }
}

/// Weeks start on Saturday at 08:00 Cairo time.
pub fn week_start(ts: i64) -> NaiveDate {
    let shifted = cairo(ts) - Duration::hours(8);
    let date = shifted.date_naive();
    let back = (date.weekday().num_days_from_sunday() + 1) % 7;
    date - Duration::days(back as i64)
}

pub fn week_id(ts: i64) -> String {
    format!("w{}", week_start(ts).format("%Y-%m-%d"))
}

pub fn next_week_start(ts: i64) -> i64 {
    let next = week_start(ts) + Duration::days(7);
    let local = next.and_hms_opt(8, 0, 0).unwrap();
    Cairo
        .from_local_datetime(&local)
        .earliest()
        .map(|t| t.timestamp())
        .unwrap_or(ts + 7 * DAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utc(s: &str) -> i64 {
        DateTime::parse_from_rfc3339(s).unwrap().timestamp()
    }

    #[test]
    fn week_resets_saturday_8am_cairo() {
        // Sat 14 Nov 2026 is a Saturday; Cairo is UTC+2 in November
        assert_eq!(week_id(utc("2026-11-15T05:59:00Z")), "w2026-11-14");
        assert_eq!(week_id(utc("2026-11-14T06:00:00Z")), "w2026-11-14");
        assert_eq!(week_id(utc("2026-11-14T05:59:00Z")), "w2026-11-07");
        assert_eq!(week_id(utc("2026-11-20T21:00:00Z")), "w2026-11-14");
    }

    #[test]
    fn week_handles_summer_time() {
        // Egypt is UTC+3 in summer: Sat 1 Aug 2026 08:00 Cairo is 05:00 UTC
        assert_eq!(week_id(utc("2026-08-01T04:59:00Z")), "w2026-07-25");
        assert_eq!(week_id(utc("2026-08-01T05:00:00Z")), "w2026-08-01");
    }

    #[test]
    fn next_reset_is_next_saturday() {
        assert_eq!(next_week_start(utc("2026-11-16T10:00:00Z")), utc("2026-11-21T06:00:00Z"));
    }

    #[test]
    fn left_reads_well() {
        assert_eq!(left(0), "now");
        assert_eq!(left(59), "1m");
        assert_eq!(left(3600), "1h 0m");
        assert_eq!(left(3 * DAY + 2 * HOUR), "3d 2h");
    }
}

#[cfg(test)]
mod online_tests {
    #[test]
    #[ignore = "needs the internet"]
    fn online_time_is_close_to_the_clock() {
        let t = super::online_time().expect("online time");
        assert!((t - chrono::Utc::now().timestamp()).abs() < 300);
    }
}
