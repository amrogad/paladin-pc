//! The service's loop: keeps everything in place, and switches it all off and back on around passes and pauses.

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Mutex;

use anyhow::Result;

use crate::filter::agh;
use crate::service::handler;
use crate::filter::proxy::{Ca, Shared};
use crate::service::state::{home, Mode, State};
use crate::system;

pub fn log(msg: &str) {
    use std::io::Write;
    let path = home().join("paladin.log");
    // At 1 MB the log moves to paladin.log.old, so the latest lines before a problem are kept.
    if std::fs::metadata(&path).is_ok_and(|m| m.len() > 1024 * 1024) {
        let _ = std::fs::rename(&path, home().join("paladin.log.old"));
    }
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
        let _ = writeln!(f, "{} {msg}", chrono::Utc::now().format("%Y-%m-%d %H:%M:%SZ"));
    }
}

/// The slower checks (PowerShell) run when something they look at changed, or every 10 minutes.
const RECHECK: i64 = 600;
static ADMIN_CHECKED: AtomicI64 = AtomicI64::new(0);
static SETUP_CHECKED: AtomicI64 = AtomicI64::new(0);
static VM_CHECKED: AtomicI64 = AtomicI64::new(0);
/// When Windows last refused the app block. A refused try can take many seconds, so it waits for the slower checks.
static APP_BLOCK_REFUSED: AtomicI64 = AtomicI64::new(0);
static EXIT_CHECKED: AtomicI64 = AtomicI64::new(0);
static PAUSE_ADMIN_GIVEN: AtomicBool = AtomicBool::new(false);
static DNS_SEEN: Mutex<(String, i64)> = Mutex::new((String::new(), 0));

/// What the last check found, for an honest status. Nothing in here says anything about browsing.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Health {
    /// When the last full check finished; 0 before the first one.
    pub checked: i64,
    pub proxy: bool,
    pub dns: bool,
    /// The local DNS filter is down, so Cloudflare's family DNS stands in for it.
    pub dns_fallback: bool,
    pub lists: bool,
    pub firewall: bool,
    pub certificate: bool,
    pub app_control: bool,
}

static HEALTH: Mutex<Option<Health>> = Mutex::new(None);

pub fn health() -> Health {
    HEALTH.lock().unwrap_or_else(|e| e.into_inner()).clone().unwrap_or_default()
}

fn set_health(h: Health) {
    *HEALTH.lock().unwrap_or_else(|e| e.into_inner()) = Some(h);
}

/// What isn't working, in plain words, with what to do. Empty when everything checked out recently.
pub fn problems(h: &Health, s: &State, now: i64) -> Vec<String> {
    let mut out = Vec::new();
    if s.retired || s.protection_off(now) {
        return out;
    }
    if h.checked == 0 {
        out.push("Paladin is still running its first check.".to_string());
        return out;
    }
    if now - h.checked > 300 {
        out.push(format!("Paladin's last check was {} ago, so this may be out of date. Restarting the PC usually fixes it.", crate::clock::left(now - h.checked)));
    }
    if s.settings.keyword_filter && !h.proxy {
        out.push("The page filter for Edge isn't running, so Edge only has the DNS filter. Paladin keeps trying to start it.".into());
    }
    if s.settings.keyword_filter && h.proxy && !h.certificate {
        out.push("Paladin's certificate isn't installed, so Edge skips the page filter. Paladin keeps trying to put it back.".into());
    }
    if s.settings.dns_filter {
        if h.dns_fallback {
            out.push("Paladin's DNS filter isn't answering, so Cloudflare's family DNS stands in until it's back.".into());
        } else if !h.dns {
            out.push("Paladin's DNS filter isn't answering. Paladin keeps trying to restart it.".into());
        }
        if h.dns && !h.lists {
            out.push("The adult lists haven't loaded yet. They need the internet once; Paladin tries again every 10 minutes.".into());
        }
        if !h.firewall {
            out.push("The rule that keeps other DNS servers out is missing. Paladin puts it back within 10 minutes.".into());
        }
    }
    if s.settings.block_browsers && !h.app_control {
        out.push("The block on other browsers isn't on. Paladin keeps trying to put it back.".into());
    }
    out
}

/// Copies back what the slow part of a round changed (it ran on a copy) without undoing what a command
/// changed meanwhile. Only these fields are the round's own.
pub fn write_back(before: &State, work: &State, s: &mut State) {
    s.off = work.off;
    s.pass_kept = work.pass_kept.clone();
    // An app allowed again by a command during the round stays allowed.
    let allowed_meanwhile: Vec<&String> = before.off_ifeo.iter().filter(|n| !s.off_ifeo.contains(n)).collect();
    s.off_ifeo = work.off_ifeo.iter().filter(|n| !allowed_meanwhile.contains(n)).cloned().collect();
    s.history_cleared |= work.history_cleared;
    // A command can ask for the full app block again during the round (Windows didn't take its change).
    if work.browsers_off_applied != before.browsers_off_applied {
        s.browsers_off_applied = work.browsers_off_applied;
    }
    s.vm_locked = work.vm_locked;
    s.provisioned |= work.provisioned;
    s.pause_admin = work.pause_admin;
    if work.reveal_until != before.reveal_until && s.reveal_until == before.reveal_until {
        s.reveal_until = work.reveal_until;
    }
    if work.ublock_clear_since != before.ublock_clear_since && s.ublock_clear_since == before.ublock_clear_since {
        s.ublock_clear_since = work.ublock_clear_since;
    }
}

/// Every check by name, for `paladin doctor`.
pub fn doctor(h: &Health, s: &State, now: i64) -> String {
    let mark = |ok: bool| if ok { "ok  " } else { "NOT " };
    let mut lines = vec![
        format!("{}last check {}", mark(h.checked > 0 && now - h.checked <= 300), if h.checked > 0 { format!("{} ago", crate::clock::left(now - h.checked)) } else { "not yet".into() }),
        format!("{}page filter for Edge (proxy on port {})", mark(h.proxy), s.settings.proxy_port),
        format!("{}certificate for the page filter", mark(h.certificate)),
        format!("{}DNS filter answering{}", mark(h.dns), if h.dns_fallback { " (family DNS standing in)" } else { "" }),
        format!("{}adult lists loaded", mark(h.lists)),
        format!("{}DNS firewall rules", mark(h.firewall)),
        format!("{}block on other browsers (App Control)", mark(h.app_control)),
    ];
    if s.mode == Mode::User && !s.retired {
        let (ok, what) = crate::system::exit::last_run();
        lines.push(format!("{}{what}", mark(ok)));
    }
    if s.protection_off(now) {
        lines.insert(0, "A pass or pause is on, so most of this is off on purpose.".into());
    }
    lines.join("\n")
}

fn step(name: &str, r: Result<bool>) {
    match r {
        Ok(true) => log(name),
        Ok(false) => {}
        Err(e) => log(&format!("{name} failed: {e:#}")),
    }
}

/// The safe exit gave admin back while the service was down, and the service works again: admin goes, and
/// the person is signed out after a warning, since a session that already had admin would keep it.
fn lock_back_after_exit(s: &mut State) {
    log("the safe exit gave admin back while Paladin wasn't working; Paladin works again, so the lock is back");
    if s.mode != Mode::User || s.lock_sid.is_empty() {
        return;
    }
    let r = system::is_admin(&s.lock_sid).and_then(|admin| if admin { system::remove_admin(&s.lock_sid).map(|_| true) } else { Ok(false) });
    step("took admin away again after the safe exit", r);
    // A session that already had admin keeps it until it ends, so it ends, after a warning (msg.exe isn't
    // on every edition of Windows; the sign-out happens anyway).
    let _ = system::run_for(
        "msg.exe",
        &["*", "Paladin works again, so your administrator rights from the safe exit are gone. Windows signs you out in two minutes: save your work."],
        30,
    );
    crate::system::exit::sign_out_later(&s.lock_sid, chrono::Utc::now().timestamp() + 120);
}

/// The slow part of each round: puts every layer back and records what it found. Runs on a copy of the
/// state, outside the lock, so `pass` and `status` answer meanwhile.
pub fn tick(s: &mut State, shared: &Shared, now: i64) {
    if s.retired {
        return;
    }
    let mut h = Health { checked: 0, ..health() };
    // The safe exit stays ready on a locked PC, passes and pauses included.
    if now - EXIT_CHECKED.load(Ordering::Relaxed) >= RECHECK {
        // Tried again in 10 minutes either way, not every round.
        EXIT_CHECKED.store(now, Ordering::Relaxed);
        let (used, ready) = crate::system::exit::ensure(s);
        if used {
            lock_back_after_exit(s);
        }
        if let Err(e) = ready {
            log(&format!("keeping the safe exit ready failed, will try again: {e:#}"));
        }
    }
    // Due even if the service restarted in between.
    if let Some(sid) = crate::system::exit::sign_out_due(chrono::Utc::now().timestamp()) {
        if let Err(e) = system::sign_out(&sid) {
            log(&format!("signing out after the safe exit failed: {e:#}"));
        }
    }
    tick_inner(s, shared, now, &mut h);
    h.checked = crate::clock::now();
    set_health(h);
}

/// Admin accounts made while the password was out don't stay admin.
fn drop_new_admins(s: &State) {
    if s.mode == Mode::User && !s.admin_baseline.is_empty() {
        if let Ok(members) = system::admin_members() {
            for m in members.iter().filter(|m| !s.admin_baseline.contains(m) && !m.ends_with("-500")) {
                step("an admin added while the password was out was taken out", system::remove_admin(m).map(|_| true));
            }
        }
    }
}

fn tick_inner(s: &mut State, shared: &Shared, now: i64, h: &mut Health) {
    if s.mode == Mode::User && s.paused && !s.pause_admin {
        s.pause_admin = true;
        log("paused: the admin password is out until resume");
    } else if s.pause_admin && !(s.mode == Mode::User && s.paused) {
        match crate::service::handler::rotate_admin() {
            Ok(()) => {
                s.pause_admin = false;
                ADMIN_CHECKED.store(0, Ordering::Relaxed);
                log("resumed: admin password changed");
                // A session that had admin keeps it until it ends, so it ends, after a warning.
                if !s.lock_sid.is_empty() && system::is_admin(&s.lock_sid).unwrap_or(true) {
                    step("resumed: your account is a standard user again", system::remove_admin(&s.lock_sid).map(|_| true));
                    let _ = system::run_for(
                        "msg.exe",
                        &["*", "Paladin is back on, so your account is a standard user again. Windows signs you out in two minutes: save your work."],
                        30,
                    );
                    crate::system::exit::sign_out_later(&s.lock_sid, chrono::Utc::now().timestamp() + 120);
                }
                PAUSE_ADMIN_GIVEN.store(false, Ordering::Relaxed);
                drop_new_admins(s);
            }
            Err(e) => log(&format!("changing the admin password after the pause failed, will retry: {e:#}")),
        }
    }
    // While paused, the person's own account is admin from its next sign-in. Nobody is signed out for it: a pause
    // that applies by itself can land in the middle of a game.
    if s.pause_admin && !s.lock_sid.is_empty() && !PAUSE_ADMIN_GIVEN.load(Ordering::Relaxed) {
        let r = system::is_admin(&s.lock_sid).and_then(|admin| if admin { Ok(false) } else { system::add_admin(&s.lock_sid).map(|_| true) });
        match r {
            Ok(added) => {
                PAUSE_ADMIN_GIVEN.store(true, Ordering::Relaxed);
                if added {
                    log("paused: your account is admin until resume, from its next sign-in");
                }
            }
            Err(e) => log(&format!("making your account admin for the pause failed, will retry: {e:#}")),
        }
    }
    let reveal = s.reveal_until > now || s.pause_admin;
    if s.reveal_until > 0 && !reveal {
        ADMIN_CHECKED.store(0, Ordering::Relaxed);
        match crate::service::handler::rotate_after_reveal(s.reveal_until) {
            Ok(false) => {}
            Ok(true) => {
                log("admin password changed after reveal");
                s.reveal_until = 0;
                drop_new_admins(s);
            }
            Err(e) => log(&format!("changing the admin password after reveal failed, will retry: {e:#}")),
        }
    }
    // A Windows update can switch the recovery screens back on; on a locked PC they stay off (D18).
    if s.mode == Mode::User && !reveal && now - ADMIN_CHECKED.load(Ordering::Relaxed) >= RECHECK && system::recovery_enabled() {
        system::recovery(false);
        log("recovery screens switched off again");
    }
    if s.mode == Mode::User && !reveal && !s.lock_sid.is_empty() && now - ADMIN_CHECKED.load(Ordering::Relaxed) >= RECHECK {
        let r = system::is_admin(&s.lock_sid).and_then(|admin| if admin { system::remove_admin(&s.lock_sid).map(|_| true) } else { Ok(false) });
        if r.is_ok() {
            ADMIN_CHECKED.store(now, Ordering::Relaxed);
        }
        step("took admin away again", r);
    }
    if s.mode == Mode::User && !reveal && !s.lock_sid.is_empty() {
        let apps = system::drop_run_as_admin(&s.lock_sid);
        if !apps.is_empty() {
            log(&format!("took \"run as administrator\" off {} apps", apps.len()));
            let names: Vec<&str> = apps.iter().map(|a| a.rsplit('\\').next().unwrap_or(a)).collect();
            s.notice(format!("{} can open now\nPaladin took off \"Run as administrator\", which this account can't use.", names.join(", ")), now);
        }
    }

    let off = s.protection_off(now);
    shared.off.store(off || !s.settings.keyword_filter, Ordering::Relaxed);
    h.proxy = system::proxy_alive(s.settings.proxy_port);
    if off {
        step("everything off", switch_off(s));
        step("your kept rules stay during the pass", keep_during_pass(s));
        step("pass DNS", system::set_pass_dns());
        step("DNS filter paused", agh::Agh::protection_off());
        return;
    }
    {
        let back_on = switch_on(s);
        if matches!(back_on, Ok(true)) {
            VM_CHECKED.store(0, Ordering::Relaxed);
        }
        step("everything back on", back_on);
        step("pass-only site blocks taken out", system::pass_hosts(&[]));
        // Checked every 10 minutes, and at once after a resume. Marked first, so a half-done try is still
        // taken away by a pause.
        if now - VM_CHECKED.load(Ordering::Relaxed) >= RECHECK {
            VM_CHECKED.store(now, Ordering::Relaxed);
            s.vm_locked = true;
            step("Windows Sandbox and WSL kept inside the filter", system::vm_lock(true, crate::system::provision::DOH_ADDRESSES));
        }
        // The parts first-start setup made (the DNS filter, its lists, the firewall rules) are checked again
        // every 10 minutes, so a failed download or a deleted rule doesn't stay broken.
        if now - SETUP_CHECKED.load(Ordering::Relaxed) >= RECHECK {
            // FanControl's service runs as the system only while what made it safe still holds.
            if let Some(msg) = crate::system::fan::guard() {
                log(&msg);
            }
            // Said once, not every 10 minutes while it keeps failing the same way.
            static FAN_SAID: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());
            if let Some(msg) = crate::system::fan::auto() {
                let mut said = FAN_SAID.lock().unwrap_or_else(|e| e.into_inner());
                if *said != msg {
                    log(&msg);
                    *said = msg;
                }
            }
            match crate::system::provision::ensure_parts() {
                Ok(()) => SETUP_CHECKED.store(now, Ordering::Relaxed),
                Err(e) => log(&format!("checking the setup failed, will try again: {e:#}")),
            }
        }
        let ca = ensure_ca(shared);
        let ca_ok = ca.is_ok();
        h.certificate = ca_ok;
        step("certificate put back", ca);
        if s.settings.block_browsers {
            if s.browsers_off_applied && now - APP_BLOCK_REFUSED.load(Ordering::Relaxed) >= RECHECK {
                // Back from "browsers allowed", or a change Windows didn't take: the full policy goes on.
                let r = handler::apply_app_locks(s);
                if r.is_err() {
                    APP_BLOCK_REFUSED.store(now, Ordering::Relaxed);
                }
                s.browsers_off_applied = r.is_err();
                step("browser block back on", r.map(|_| true));
            }
            let r = system::ensure_app_control();
            step("App Control put back", r);
            h.app_control = system::app_control_on();
        } else {
            let r = browsers_off(s);
            s.browsers_off_applied = r.is_ok();
            step("browser block switched off", r);
            h.app_control = true;
        }
        if s.ublock_clear_since > 0 && system::edge_started_after(s.ublock_clear_since + 60) {
            s.ublock_clear_since = 0;
            log("uBlock's old keyword filters are gone; it's his again");
        }
        let edge = system::ensure_edge_policies(s.settings.proxy_port, ca_ok, s.ublock_clear_since > 0);
        if edge.as_ref().is_ok_and(|c| *c) {
            system::refresh_browser_policy();
        }
        step("Edge policies put back", edge);
        step("Chrome and Chromium policies put back", system::ensure_chromium_policies(s.settings.proxy_port, ca_ok && h.proxy));
        if s.settings.block_browsers {
            let r = ensure_ifeo(s);
            step("browser block put back", r);
        }
        h.dns = system::local_dns_answers();
        h.firewall = system::dns_rules_present();
        if h.dns {
            h.dns_fallback = false;
            let print = system::dns_fingerprint();
            let mut seen = DNS_SEEN.lock().unwrap();
            if seen.0 != print || now - seen.1 >= RECHECK {
                let r = system::reset_dns();
                if r.is_ok() {
                    *seen = (system::dns_fingerprint(), now);
                }
                step("DNS and its firewall rules put back", r);
            }
        } else {
            // Its own restart actions give up after a few crashes a day; then all DNS would stay dead.
            let started = system::run("sc.exe", &["start", "AdGuardHome"]).is_ok_and(|(code, _)| code == 0);
            if started && (0..5).any(|_| {
                std::thread::sleep(std::time::Duration::from_secs(2));
                system::local_dns_answers()
            }) {
                log("AdGuard Home wasn't answering, so it was started again");
                h.dns = true;
            } else {
                // The internet mustn't die with it: Cloudflare's family DNS (which blocks adult sites too)
                // stands in until it answers again, and status says so.
                let r = system::set_family_dns().and_then(|changed| system::dns_firewall(false).map(|_| changed));
                h.dns_fallback = r.is_ok();
                step("AdGuard Home isn't answering, so family DNS stands in", r);
            }
        }
        if s.settings.dns_filter {
            step("DNS filter back on", agh::Agh::protection_on());
        } else {
            step("DNS filter switched off", agh::Agh::protection_off());
        }
        if let Ok(a) = handler::agh() {
            match a.ensure_lists(&crate::system::provision::LISTS) {
                Ok(loaded) => h.lists = loaded,
                Err(e) => log(&format!("checking the adult lists failed: {e:#}")),
            }
            step("keyword rules", a.ensure_keyword_rules(&agh::keyword_rules(&s.words)));
            step("your own site rules put back", a.ensure_site_blocks(&s.rule_blocked_sites));
            step("DNS speed settings", a.ensure_speed());
            step("DNS query log and statistics switched off", a.ensure_private());
            if !s.history_cleared {
                match a.clear_history() {
                    Ok(()) => {
                        // Paladin's own log from before 16 Nov may name sites, so it goes without being read.
                        let _ = std::fs::remove_file(home().join("paladin.log"));
                        let _ = std::fs::remove_file(home().join("paladin.log.old"));
                        s.history_cleared = true;
                        log("stored DNS history cleared and the old log deleted");
                    }
                    Err(e) => log(&format!("clearing stored DNS history failed: {e:#}")),
                }
            }
        }
    }
}

/// Saves what's in place once, then keeps every part switched off. Each part is retried on every tick.
fn switch_off(s: &mut State) -> Result<bool> {
    let first = !s.off;
    if first {
        let save = home().join("pass");
        system::export_policies(&save)?;
        s.off_ifeo = system::ifeo_blocked();
        system::save_app_control()?;
        s.off = true;
        s.save()?;
    }
    let mut errors = Vec::new();
    if let Err(e) = system::delete_policies() {
        errors.push(format!("{e:#}"));
    }
    let kept = handler::kept_app_names(s);
    for name in s.off_ifeo.iter().filter(|n| !kept.iter().any(|k| k.eq_ignore_ascii_case(n))) {
        if let Err(e) = system::ifeo_unblock(name) {
            errors.push(format!("{e:#}"));
        }
    }
    if let Err(e) = system::dns_firewall(false) {
        errors.push(format!("{e:#}"));
    }
    if s.vm_locked {
        match system::vm_lock(false, &[]) {
            Ok(_) => s.vm_locked = false,
            Err(e) => errors.push(format!("{e:#}")),
        }
    }
    if first {
        system::refresh_browser_policy();
    }
    if let Err(e) = system::remove_app_control() {
        errors.push(format!("{e:#}"));
    }
    if !errors.is_empty() {
        anyhow::bail!(errors.join("; "));
    }
    Ok(first)
}

fn switch_on(s: &mut State) -> Result<bool> {
    if !s.off {
        return Ok(false);
    }
    let save = home().join("pass");
    system::import_policies(&save)?;
    for name in &s.off_ifeo {
        system::ifeo_block(name)?;
    }
    // Names blocked only for the pass, by a kept rule that has since gone, come off again.
    for name in &s.pass_kept {
        let still = s.off_ifeo.iter().chain(&s.locked_apps).any(|n| n.eq_ignore_ascii_case(name));
        if !still {
            system::ifeo_unblock(name)?;
        }
    }
    s.off = false;
    s.off_ifeo.clear();
    s.pass_kept.clear();
    s.save()?;
    let _ = std::fs::remove_dir_all(save);
    system::refresh_browser_policy();
    Ok(true)
}

/// During a pass, the person's kept rules stay in force: their programs stay blocked by name and their sites
/// are blocked in the hosts file (the DNS filter is off). Runs every tick, so a rule kept or let go during the
/// pass applies within a round.
fn keep_during_pass(s: &mut State) -> Result<bool> {
    let wanted = handler::kept_app_names(s);
    let current = system::ifeo_blocked();
    let mut changed = false;
    for name in &wanted {
        if !current.iter().any(|c| c.eq_ignore_ascii_case(name)) {
            system::ifeo_block(name)?;
            changed = true;
        }
    }
    for name in s.pass_kept.iter().filter(|n| !wanted.iter().any(|w| w.eq_ignore_ascii_case(n))) {
        system::ifeo_unblock(name)?;
        changed = true;
    }
    s.pass_kept = wanted;
    let sites: Vec<String> = s.kept_rules.iter().filter_map(|r| r.strip_prefix("site:")).map(String::from).collect();
    Ok(system::pass_hosts(&sites)? || changed)
}

/// The "block other browsers" switch is off: no name blocks for browsers. Apps the person locked
/// themselves stay locked; App Control then holds only those.
fn browsers_off(s: &State) -> Result<bool> {
    let mut changed = false;
    for name in system::ifeo_blocked() {
        if system::BROWSERS.contains(&name.to_ascii_lowercase().as_str()) {
            system::ifeo_unblock(&name)?;
            changed = true;
        }
    }
    let products: Vec<String> = s.locked_apps.iter().filter(|a| !a.to_ascii_lowercase().ends_with(".exe")).cloned().collect();
    let names: Vec<String> = s.locked_apps.iter().filter(|a| a.to_ascii_lowercase().ends_with(".exe")).map(|a| a.to_ascii_lowercase()).collect();
    if names.is_empty() && products.is_empty() {
        if system::app_control_on() {
            system::save_app_control()?;
            system::remove_app_control()?;
            changed = true;
        }
    } else if !s.browsers_off_applied {
        system::apply_app_control(&names, &products)?;
        changed = true;
    }
    Ok(changed)
}

fn ensure_ifeo(s: &State) -> Result<bool> {
    let current = system::ifeo_blocked();
    let mut changed = false;
    let wanted = system::BROWSERS
        .iter()
        .map(|b| b.to_string())
        .filter(|b| !s.allowed_apps.iter().any(|a| a.eq_ignore_ascii_case(b)))
        .chain(s.locked_apps.iter().filter(|a| a.to_ascii_lowercase().ends_with(".exe")).map(|a| a.to_ascii_lowercase()));
    for name in wanted {
        if !current.iter().any(|c| c.eq_ignore_ascii_case(&name)) {
            system::ifeo_block(&name)?;
            changed = true;
        }
    }
    Ok(changed)
}

fn ensure_ca(shared: &Shared) -> Result<bool> {
    let (_, created) = Ca::load_or_create_new()?;
    if created {
        shared.ca_renew.notify_one();
    }
    if !created && system::ca_installed(&Ca::cert_path()) {
        return Ok(false);
    }
    system::remove_ca()?;
    system::install_ca(&Ca::cert_path())?;
    Ok(true)
}

impl agh::Agh {
    fn protection_off() -> Result<bool> {
        let a = handler::agh()?;
        if !a.protection()? {
            return Ok(false);
        }
        a.set_protection(false)?;
        Ok(true)
    }

    fn protection_on() -> Result<bool> {
        let a = handler::agh()?;
        if a.protection()? {
            return Ok(false);
        }
        a.set_protection(true)?;
        Ok(true)
    }
}
