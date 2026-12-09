use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};


/// Writes a file so a power cut leaves either the old or the new one, then a second copy next to it
/// (`<name>.bak`) to fall back on if the first is ever damaged anyway.
/// One write at a time, so two writers can't interleave their temporary files.
static WRITING: std::sync::Mutex<()> = std::sync::Mutex::new(());
static TMP_COUNT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

pub fn write_safely(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write;
    let _one = WRITING.lock().unwrap_or_else(|e| e.into_inner());
    fs::create_dir_all(path.parent().unwrap())?;
    for target in [path.to_path_buf(), backup_of(path)] {
        let n = TMP_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = PathBuf::from(format!("{}.{}-{n}.tmp", target.display(), std::process::id()));
        {
            let mut f = fs::File::create(&tmp)?;
            f.write_all(bytes)?;
            f.sync_all()?;
        }
        fs::rename(&tmp, &target)?;
    }
    Ok(())
}

pub fn backup_of(path: &Path) -> PathBuf {
    PathBuf::from(format!("{}.bak", path.display()))
}

pub fn home() -> PathBuf {
    std::env::var_os("PALADIN_HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData\Paladin"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// The user is still an administrator. Everything works, but they could undo it.
    #[default]
    Admin,
    /// The user is a standard user; admin sits behind the time lock.
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Admin,
    Unblock,
    Install,
    Upgrade,
    Pause,
    Retire,
    Setting,
    App,
    /// Pairing a new device: it shares rules, so a fake "device" could loosen them. Opens a pairing hour.
    Pair,
    /// Stopping partner emails, from before they were removed. Kept so an old saved request still loads.
    Partner,
    /// An installer file that isn't in winget. Paladin keeps an exact copy (`Request::hash`) and runs it when ready.
    File,
    /// A one-off admin command (`arg`), run as the system when ready.
    Command,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Admin => "admin password",
            Kind::Unblock => "unblock",
            Kind::Install => "install",
            Kind::Upgrade => "upgrade",
            Kind::Pause => "pause",
            Kind::Retire => "retire",
            Kind::Setting => "setting",
            Kind::App => "unlock app",
            Kind::Pair => "pair a device",
            Kind::File => "install file",
            Kind::Command => "admin command",
            Kind::Partner => "stop partner emails",
        }
    }

    /// Requests that would hurt most if run on a bad night: they need a second confirmation and lapse when left ready.
    pub fn risky(self) -> bool {
        matches!(self, Kind::Retire | Kind::Pause | Kind::Admin | Kind::Command)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Request {
    pub id: u32,
    pub kind: Kind,
    #[serde(default)]
    pub arg: String,
    pub created: i64,
    pub wait: i64,
    /// For a file install: the SHA-256 of the exact file that will run.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Notice {
    pub id: u64,
    pub text: String,
    pub at: i64,
}

impl Request {
    pub fn ready_at(&self) -> i64 {
        self.created + self.wait
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, remote = "Self")]
pub struct Settings {
    pub passes_per_week: u32,
    pub pass_minutes: i64,
    /// The time lock in minutes; 0 is instant.
    pub delay_minutes: i64,
    pub proxy_port: u16,
    /// Adult sites blocked by name through the local DNS filter.
    pub dns_filter: bool,
    /// Edge goes through Paladin's proxy, which blocks by address and hides NSFW Reddit posts.
    pub keyword_filter: bool,
    /// Other browsers can't run, so Edge is the only way onto the web.
    pub block_browsers: bool,
    /// Sites only on Paladin's adult lists (the family filters don't both flag them) are never unblocked;
    /// off, they unblock after the time lock.
    pub listed_never: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            passes_per_week: 4,
            pass_minutes: 120,
            // A new PC starts with a short lock that can be raised at once (raising is a tightening).
            delay_minutes: 2 * 60,
            proxy_port: 8787,
            dns_filter: true,
            keyword_filter: true,
            block_browsers: true,
            listed_never: false,
        }
    }
}

// State files from before 2026-11-28 kept the lock in hours as `delay_hours`; both are written, so a rollback
// to an older build still finds a lock.
impl<'de> Deserialize<'de> for Settings {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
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
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut v = Settings::serialize(self, serde_json::value::Serializer).map_err(serde::ser::Error::custom)?;
        if let Some(o) = v.as_object_mut() {
            o.insert("delay_hours".into(), ((self.delay_minutes + 59) / 60).max(1).into());
        }
        v.serialize(s)
    }
}

/// A setting change that applies by itself at `at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Scheduled {
    pub at: i64,
    pub name: String,
    pub value: i64,
}

/// Bumped when the state file changes shape.
pub const STATE_VERSION: u32 = 2;

/// Reads the waiting requests one by one, so a kind from a newer build (after a rollback) is skipped
/// instead of making the whole file unreadable.
fn lenient_requests<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Request>, D::Error> {
    let items: Vec<serde_json::Value> = Vec::deserialize(d)?;
    Ok(items.into_iter().filter_map(|v| serde_json::from_value(v).ok()).collect())
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct State {
    /// The shape of this file; 0 for files from before versions existed.
    pub version: u32,
    pub next_id: u32,
    #[serde(deserialize_with = "lenient_requests")]
    pub requests: Vec<Request>,
    pub settings: Settings,
    pub scheduled: Vec<Scheduled>,
    pub pass_week: String,
    pub pass_used: u32,
    pub pass_until: i64,
    pub paused: bool,
    /// Protection is currently switched off (pass or pause) and has to be restored after.
    pub off: bool,
    pub off_ifeo: Vec<String>,
    pub mode: Mode,
    pub lock_sid: String,
    pub lock_at: i64,
    /// The Administrators group when the account was locked (the hidden admin and any accounts that were
    /// already there). After a reveal, anyone added beyond these is taken out again.
    pub admin_baseline: Vec<String>,
    /// Pairing is allowed until then (set when a pair request has waited out the time lock).
    pub pair_until: i64,
    /// The last trusted time, so a restart doesn't fall back on the PC's clock.
    pub trusted_floor: i64,
    pub reveal_until: i64,
    /// On the user route, a pause hands out the admin password until resume, which changes it.
    pub pause_admin: bool,
    /// What happened by itself (a wait that ran out), newest last, for the window to show as notifications.
    pub notices: Vec<Notice>,
    pub next_notice: u64,
    /// Shared changes waiting to apply by themselves (id to what and when), so each one is announced once.
    pub watching: std::collections::BTreeMap<String, (String, i64)>,
    pub words: Vec<String>,
    /// Up to three short lines in the person's own words, shown on the blocked page. Never leaves the PC.
    pub reasons: Vec<String>,
    /// Sites the person unblocked; the page filter stops judging them by their name.
    pub allowed_sites: Vec<String>,
    /// From then on only the sites worth reading are decrypted (D13). A narrower filter is a loosening, so on
    /// a PC that already ran Paladin it starts a day after this version arrives.
    pub narrow_at: i64,
    pub locked_apps: Vec<String>,
    /// Set by `paladin settled`: from then on this PC's requests wait the time lock. Never unset.
    pub settled: bool,
    /// Paused on this PC only, before settling in; the shared rules aren't touched.
    pub pc_paused: bool,
    /// The person's own rules from the shared rules ("app:snapchat" or "site:example.com" to hours), copied
    /// in by `Group::mirror`.
    pub custom_rules: std::collections::BTreeMap<String, i64>,
    /// The rules that stay in force during passes, copied in by `Group::mirror`.
    pub kept_rules: std::collections::BTreeSet<String>,
    /// Program names blocked during the pass running now because a kept rule covers them.
    pub pass_kept: Vec<String>,
    /// The rules already put in place, so a new one is applied once and a removed one is undone.
    pub rules_applied: Vec<String>,
    /// Apps that a rule locked (not the person by hand), so removing the rule unlocks only those.
    pub rule_locked_apps: Vec<String>,
    /// Sites that a rule blocked (not the person by hand), so removing the rule unblocks only those.
    pub rule_blocked_sites: Vec<String>,
    /// The old worker's state was taken over (it was called antip then).
    #[serde(alias = "imported_antip")]
    pub imported_old: bool,
    /// Set by `retire`: the service stops changing anything.
    pub retired: bool,
    /// The first-start setup (DNS filter, firewall rules, browser block) has run.
    pub provisioned: bool,
    /// Which service the DNS filter asks (`filter::upstreams`); empty is the default, Quad9.
    pub dns_service: String,
    /// AdGuard's stored query log and statistics were cleared, and Paladin's own log from before 16 Nov deleted unread.
    pub history_cleared: bool,
    /// App Control was rebuilt with only the person's own app locks while the browser block is off.
    pub browsers_off_applied: bool,
    /// When Paladin started emptying uBlock's filter list; 0 once Edge has restarted and it's done.
    pub ublock_clear_since: i64,
}

impl State {
    pub fn path() -> PathBuf {
        home().join("state.json")
    }

    pub fn load() -> Result<State> {
        let path = Self::path();
        match fs::read_to_string(&path) {
            Ok(text) => match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
                Ok(s) => Ok(s),
                Err(e) => {
                    if let Some(s) = fs::read_to_string(backup_of(&path)).ok().and_then(|t| serde_json::from_str(t.trim_start_matches('\u{feff}')).ok()) {
                        eprintln!("state file was unreadable ({e}); using its backup copy");
                        return Ok(s);
                    }
                    // A cut-off write must not stop the service: keep the bad file and start clean.
                    let _ = fs::rename(&path, path.with_extension("json.bad"));
                    eprintln!("state file was unreadable ({e}); starting fresh");
                    Ok(State::default())
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(State::default()),
            Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
        }
    }

    pub fn save(&self) -> Result<()> {
        let mut out = serde_json::to_value(self)?;
        out["version"] = STATE_VERSION.into();
        write_safely(&Self::path(), &serde_json::to_vec_pretty(&out)?)
    }

    /// The time lock for this PC's own requests. Until the person says they've settled in, there's none: they
    /// use the PC as a standard user and fix what gets in the way, then start the waits themselves.
    pub fn delay(&self) -> i64 {
        if !self.settled {
            return 0;
        }
        self.settings.delay_minutes.max(0) * 60
    }

    /// Adds a time-locked request. Asking again returns the request that is already waiting, so the clock never resets.
    pub fn request(&mut self, kind: Kind, arg: &str, wait: i64, now: i64) -> (Request, bool) {
        if let Some(r) = self.requests.iter_mut().find(|r| r.kind == kind && r.arg == arg) {
            // A rule added since the request makes it wait longer; the answer says so.
            r.wait = r.wait.max(wait);
            return (r.clone(), false);
        }
        self.next_id = self.next_id.max(1);
        let r = Request { id: self.next_id, kind, arg: arg.to_string(), created: now, wait, hash: String::new() };
        self.next_id += 1;
        self.requests.push(r.clone());
        (r, true)
    }

    /// A file install waits like any loosening; the same file asked again keeps its clock.
    pub fn request_file(&mut self, name: &str, hash: &str, wait: i64, now: i64) -> (Request, bool) {
        if let Some(r) = self.requests.iter().find(|r| r.kind == Kind::File && r.hash == hash) {
            return (r.clone(), false);
        }
        let (mut r, _) = self.request(Kind::File, &format!("{name} {}", &hash[..hash.len().min(12)]), wait, now);
        r.arg = name.to_string();
        r.hash = hash.to_string();
        if let Some(x) = self.requests.iter_mut().find(|x| x.id == r.id) {
            *x = r.clone();
        }
        (r, true)
    }

    pub fn file_hashes(&self) -> Vec<String> {
        self.requests.iter().filter(|r| r.kind == Kind::File).map(|r| r.hash.clone()).collect()
    }

    /// Drops risky requests left ready for longer than a day. Returns what was dropped.
    pub fn drop_lapsed(&mut self, now: i64) -> Vec<Request> {
        let lapse = paladin_core::rules::READY_LAPSE;
        let (gone, keep): (Vec<Request>, Vec<Request>) =
            std::mem::take(&mut self.requests).into_iter().partition(|r| r.kind.risky() && r.ready_at() + lapse < now);
        self.requests = keep;
        gone
    }


    /// Keeps the last 20, which is more than the window can miss between two looks. The window shows each as a
    /// notification: the first line is its title, the rest its detail.
    pub fn notice(&mut self, text: String, now: i64) {
        self.next_notice += 1;
        self.notices.push(Notice { id: self.next_notice, text, at: now });
        let extra = self.notices.len().saturating_sub(20);
        self.notices.drain(..extra);
    }

    pub fn take(&mut self, id: u32) -> Option<Request> {
        let i = self.requests.iter().position(|r| r.id == id)?;
        Some(self.requests.remove(i))
    }

    pub fn pending(&self, kind: Kind) -> Option<&Request> {
        self.requests.iter().find(|r| r.kind == kind)
    }

    pub fn protection_off(&self, now: i64) -> bool {
        self.paused || self.pc_paused || self.pass_until > now
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::DAY;

    #[test]
    fn safe_writes_leave_a_backup() {
        let path = std::env::temp_dir().join("paladin-write-test").join("x.json");
        write_safely(&path, b"{\"a\":1}").unwrap();
        write_safely(&path, b"{\"a\":2}").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\"a\":2}");
        assert_eq!(fs::read_to_string(backup_of(&path)).unwrap(), "{\"a\":2}");
        let _ = fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn asking_again_keeps_the_clock() {
        let mut s = State::default();
        let (a, new_a) = s.request(Kind::Admin, "", DAY, 100);
        let (b, new_b) = s.request(Kind::Admin, "", DAY, 5000);
        assert!(new_a && !new_b);
        assert_eq!(a.id, b.id);
        assert_eq!(b.ready_at(), 100 + DAY);
    }

    #[test]
    fn ids_keep_counting() {
        let mut s = State::default();
        let (a, _) = s.request(Kind::Unblock, "a.com", DAY, 1);
        s.take(a.id);
        let (b, _) = s.request(Kind::Unblock, "a.com", DAY, 2);
        assert_ne!(a.id, b.id);
    }

    #[test]
    fn risky_ready_requests_lapse() {
        let mut s = State::default();
        s.request(Kind::Retire, "", DAY, 0);
        s.request(Kind::Unblock, "a.com", DAY, 0);
        assert!(s.drop_lapsed(2 * DAY).is_empty());
        let gone = s.drop_lapsed(2 * DAY + 1);
        assert_eq!(gone.len(), 1);
        assert_eq!(s.requests.len(), 1);
        assert_eq!(s.requests[0].kind, Kind::Unblock);
    }

    #[test]
    fn requests_from_a_newer_build_are_skipped_not_fatal() {
        let s: State = serde_json::from_str(
            r#"{"version":9,"pass_used":1,"requests":[{"id":1,"kind":"retire","created":0,"wait":5},{"id":2,"kind":"teleport","created":0,"wait":5}]}"#,
        )
        .unwrap();
        assert_eq!(s.pass_used, 1);
        assert_eq!(s.requests.len(), 1);
    }

    #[test]
    fn old_files_load() {
        let s: State = serde_json::from_str(r#"{"pass_used":2}"#).unwrap();
        assert_eq!(s.pass_used, 2);
        assert_eq!(s.settings.passes_per_week, 4);
    }
}
