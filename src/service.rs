pub mod tick;
pub mod handler;
pub mod ipc;
pub mod state;
pub mod passes;
pub mod group;
pub mod notes;
use std::ffi::OsString;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use anyhow::Result;
use windows_service::service::{ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

use crate::clock;
use self::handler::Ctx;
use crate::filter::proxy::{self, Ca, Shared};
use crate::system::setup;
use self::state::State;
use self::tick::log;

define_windows_service!(ffi_service_main, service_main);

pub fn start() -> Result<()> {
    service_dispatcher::start(setup::SERVICE, ffi_service_main)?;
    Ok(())
}

/// A crash anywhere leaves a line in the log instead of vanishing. Panic messages are Paladin's own text.
fn log_panics() {
    std::panic::set_hook(Box::new(|info| {
        let place = info.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
        log(&format!("crashed{place}"));
    }));
}

fn service_main(_args: Vec<OsString>) {
    log_panics();
    if let Err(e) = run_service() {
        log(&format!("service stopped with an error: {e:#}"));
    }
}

fn run_service() -> Result<()> {
    let (tx, rx) = tokio::sync::watch::channel(false);
    let handler = move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(true);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status = service_control_handler::register(setup::SERVICE, handler)?;
    let report = |state, accept| ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code: ServiceExitCode::Win32(0),
        checkpoint: 0,
        wait_hint: Duration::default(),
        process_id: None,
    };
    status.set_service_status(report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN))?;
    let result = tokio::runtime::Runtime::new()?.block_on(main_loop(rx));
    let mut last = report(ServiceState::Stopped, ServiceControlAccept::empty());
    if result.is_err() {
        // A non-zero exit code makes Windows run the restart actions.
        last.exit_code = ServiceExitCode::ServiceSpecific(1);
    }
    status.set_service_status(last)?;
    result
}

fn dry() -> bool {
    std::env::var_os("PALADIN_DRY").is_some()
}

/// A lock that a crash inside a check can't poison for good: the state is still read and saved after.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// One round of checks at a time. Remove holds it too, so no round puts anything back while it works.
pub static TICKING: Mutex<()> = Mutex::new(());
/// When the round now running started; None between rounds. The watchdog reads it.
static ROUND_STARTED: Mutex<Option<Instant>> = Mutex::new(None);
/// A round stuck this long (a hung PowerShell or AdGuard) restarts the service through its recovery actions.
const STUCK: Duration = Duration::from_secs(5 * 60);

/// One round: the quick rule work under the state lock, then the slow system work on a copy outside it.
/// `wait` is false for rounds asked for by a command, which are skipped when a round is already running.
fn do_tick(state: &Mutex<State>, shared: &Shared, group: Option<&crate::service::group::Group>, wait: bool) {
    let _one = if wait {
        lock(&TICKING)
    } else {
        match TICKING.try_lock() {
            Ok(g) => g,
            Err(std::sync::TryLockError::Poisoned(e)) => e.into_inner(),
            Err(std::sync::TryLockError::WouldBlock) => return,
        }
    };
    let now = clock::now();
    let before = {
        let mut s = lock(state);
        if let Some(g) = group {
            g.mirror(&mut s, now);
        }
        // Rules made in the shared rules take effect here; during a pause they wait until it ends.
        if !dry() && !s.protection_off(now) {
            match handler::apply_custom_rules(&mut s) {
                Ok(true) => {
                    shared.set_rules(&s.words, &s.allowed_sites);
                    log("your own rules changed and are in place")
                }
                Ok(false) => {}
                Err(e) => log(&format!("putting your own rules in place failed, will retry: {e:#}")),
            }
        }
        for note in crate::service::passes::tick(&mut s, now) {
            log(&note);
        }
        shared.off.store(s.protection_off(now), std::sync::atomic::Ordering::Relaxed);
        shared.narrow.store(s.narrow_at > 0 && now >= s.narrow_at, std::sync::atomic::Ordering::Relaxed);
        s.clone()
    };
    if !dry() {
        let mut work = before.clone();
        let started = Instant::now();
        *lock(&ROUND_STARTED) = Some(started);
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| tick::tick(&mut work, shared, now)));
        *lock(&ROUND_STARTED) = None;
        // A stop waits for the round, so a slow one shows here.
        if started.elapsed() > Duration::from_secs(30) {
            log(&format!("a round of checks took {}s", started.elapsed().as_secs()));
        }
        if r.is_err() {
            log("a check crashed; the next round tries again");
        } else {
            // The safe exit's sign that the service works: only rounds that finished count.
            crate::system::exit::heartbeat(now);
        }
        let mut s = lock(state);
        tick::write_back(&before, &work, &mut s);
    }
    let mut s = lock(state);
    s.trusted_floor = s.trusted_floor.max(clock::now());
    if let Err(e) = s.save() {
        log(&format!("saving state failed: {e:#}"));
    }
}

/// Waits that have run out apply by themselves, pausing included; only Remove waits for a tap. Each leaves a notice, which the window shows as a notification.
fn auto_apply(state: &Mutex<State>, shared: &Shared, group: Option<&crate::service::group::Group>) {
    use crate::service::state::Kind;
    let now = clock::now();
    if let Some(g) = group {
        let view = g.view(now);
        for r in view.requests.iter().filter(|r| !r.auto && r.ready <= now) {
            let went = g.store.lock().unwrap_or_else(|e| e.into_inner()).go(&r.short, now);
            match went {
                Ok(Some(_)) => {
                    let mut s = lock(state);
                    g.mirror(&mut s, now);
                    let text = if r.what == "pause" { paused_text(&s) } else { done_text(&r.what) };
                    s.notice(text, now);
                }
                Ok(None) => {}
                Err(e) => log(&format!("a shared request couldn't apply, will retry: {e:#}")),
            }
        }
        // Setting changes apply by themselves in the shared rules; each is announced once its time comes.
        let mut s = lock(state);
        let waiting: std::collections::BTreeMap<String, (String, i64)> =
            view.requests.iter().filter(|r| r.auto).map(|r| (r.id.clone(), (r.what.clone(), r.ready))).collect();
        let gone: Vec<(String, i64)> = s.watching.iter().filter(|(id, _)| !waiting.contains_key(*id)).map(|(_, w)| w.clone()).collect();
        for (what, ready) in gone {
            if ready <= now {
                s.notice(done_text(&what), now);
            }
        }
        s.watching = waiting;
    }
    let ready: Vec<(u32, Kind, String)> =
        lock(state).requests.iter().filter(|r| r.ready_at() <= now && r.kind != Kind::Retire).map(|r| (r.id, r.kind, r.arg.clone())).collect();
    for (id, kind, arg) in ready {
        let (reply, job) = {
            let mut s = lock(state);
            let mut ctx = Ctx { state: &mut s, group, shared, caller: None, elevated: false, caller_exe: None, now, job: None };
            let (cmd, arg) = if kind == Kind::Admin { ("admin-reveal", String::new()) } else { ("go", format!("{id} confirm")) };
            let reply = handler::handle(&mut ctx, cmd, &arg);
            (reply, ctx.job.take())
        };
        let reply = match job {
            Some(job) => handler::run_job(job, state, clock::now()),
            None => reply,
        };
        let mut s = lock(state);
        // A request that failed is put back and tried again next round, without a notice each time.
        if s.requests.iter().any(|r| r.id == id) {
            continue;
        }
        let text = match kind {
            Kind::Admin => "The admin password is out\nOpen Paladin to see it.".to_string(),
            Kind::Pause => paused_text(&s),
            Kind::Setting => setting_text(&arg),
            _ if reply.trim().is_empty() => format!("Done: {} {arg}", kind.label()).trim_end().to_string(),
            _ => first_sentence(&reply),
        };
        s.notice(text, now);
    }
    if let Err(e) = lock(state).save() {
        log(&format!("saving state failed: {e:#}"));
    }
}

/// What a pause that just applied says.
fn paused_text(s: &State) -> String {
    // No sign-out: a pause that applies by itself can land in the middle of a game.
    if s.mode == state::Mode::User && !s.lock_sid.is_empty() {
        "Paladin is paused\nEverything is off. To use admin, sign out and back in when you're ready.".into()
    } else {
        "Paladin is paused\nEverything is off until you resume.".into()
    }
}

/// A shared change that waited, as people say it: "remove the rule for the site x.com" is "Your rule for x.com
/// is gone".
fn done_text(what: &str) -> String {
    let name = |rest: &str| rest.split_once(' ').map_or(rest, |(_, n)| n).to_string();
    if let Some(rest) = what.strip_prefix("remove the rule for the ") {
        return format!("Your rule for {} is gone", name(rest));
    }
    if let Some((target, wait)) = what.strip_prefix("the ").and_then(|r| r.strip_suffix(" to unblock")).and_then(|r| r.split_once(" waits ")) {
        return format!("{} now waits {wait} to unblock", name(target));
    }
    match what {
        "site filter off" => "The adult filter is off".into(),
        "an instant time lock" => "Changes don't wait any more".into(),
        _ => what.strip_prefix("a time lock of ").map_or_else(|| format!("Done: {what}"), |wait| format!("Changes now wait {wait}")),
    }
}

/// The same for one of this PC's own settings ("delay-minutes=120").
fn setting_text(arg: &str) -> String {
    use passes::Setting;
    let read = arg.split_once('=').and_then(|(name, v)| v.trim().parse::<i64>().ok().and_then(|v| Setting::read(name, v)));
    let Some((setting, v)) = read else {
        return format!("Done: {arg}");
    };
    let label = match setting {
        Setting::DelayMinutes if v <= 0 => return "Changes don't wait any more".into(),
        Setting::DelayMinutes => return format!("Changes now wait {}", setting.show(v)),
        Setting::PassesPerWeek => return format!("{v} passes a week now"),
        Setting::PassMinutes => return format!("Passes last {v} minutes now"),
        Setting::DnsFilter => "The adult filter",
        Setting::KeywordFilter => "\"Filter page addresses\"",
        Setting::BlockBrowsers => "\"One browser only\"",
    };
    format!("{label} is {} now", setting.show(v))
}

/// A reply's first sentence, so a notification reads at a glance.
fn first_sentence(reply: &str) -> String {
    let line = reply.lines().next().unwrap_or_default().trim();
    let first = line.find(". ").map_or(line, |i| &line[..i]).trim_end_matches('.');
    match first.char_indices().nth(120) {
        Some((cut, _)) => format!("{}…", first[..cut].trim_end()),
        None => first.to_string(),
    }
}

fn watchdog() {
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_secs(30));
        if lock(&ROUND_STARTED).is_some_and(|t| t.elapsed() > STUCK) {
            log("a check hung for 5 minutes; restarting the service");
            // Exiting without reporting a stop makes Windows run the service's restart actions.
            std::process::exit(3);
        }
    });
}

fn start_proxy(port: u16, shared: Shared, stop: tokio::sync::watch::Receiver<bool>) {
    // Without a certificate the proxy can't run; the tick then keeps Edge off the proxy, so browsing still works.
    // The certificate is read on every start, so a new one made by the tick is picked up.
    tokio::spawn(async move {
        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        loop {
            let ok = match Ca::load_or_create() {
                Ok(ca) => {
                    let mut watch = stop.clone();
                    let renew = shared.ca_renew.clone();
                    let stopped = async move {
                        tokio::select! {
                            _ = watch.wait_for(|v| *v) => {}
                            _ = renew.notified() => {}
                        }
                    };
                    match proxy::run(addr, &ca, shared.clone(), stopped).await {
                        Ok(()) => true,
                        Err(e) => {
                            log(&format!("proxy stopped: {e:#}"));
                            false
                        }
                    }
                }
                Err(e) => {
                    log(&format!("Paladin's certificate couldn't be loaded: {e:#}"));
                    false
                }
            };
            if *stop.borrow() {
                break;
            }
            if !ok {
                tokio::time::sleep(Duration::from_secs(15)).await;
            }
        }
    });
}

/// The service: proxy, pipe and the self-healing loop. Also runs in the foreground for testing (`paladin run`).
pub async fn main_loop(mut stop: tokio::sync::watch::Receiver<bool>) -> Result<()> {
    // At boot another program (antivirus, backup) can hold the file for a moment.
    let mut s = State::load();
    for _ in 0..5 {
        if s.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
        s = State::load();
    }
    let mut s = s?;
    // Time runs from the last trusted moment until an online check moves it.
    clock::trust_from(if s.trusted_floor > 0 { s.trusted_floor } else { chrono::Utc::now().timestamp() });
    // The page filter starts first and on its own: Edge is sent through it, so nothing slower may keep it down.
    let shared = Shared::new(&s.words);
    shared.off.store(s.protection_off(clock::now()), std::sync::atomic::Ordering::Relaxed);
    start_proxy(s.settings.proxy_port, shared.clone(), stop.clone());
    watchdog();
    std::thread::spawn(|| loop {
        if let Some(t) = clock::online_time() {
            paladin_core::clock::checked(t);
        }
        std::thread::sleep(Duration::from_secs(600));
    });
    // Signed updates, checked once a day. The new build installs itself with `setup`, which puts the old one
    // back if the new one doesn't answer.
    if !dry() && !crate::system::update::PUBLIC_KEY.is_empty() {
        std::thread::spawn(|| loop {
            std::thread::sleep(Duration::from_secs(30 * 60));
            let device = std::env::var("COMPUTERNAME").unwrap_or_default();
            match crate::system::update::fetch(&device) {
                Ok(Some((m, path))) => {
                    log(&format!("installing update {}", m.version));
                    use std::os::windows::process::CommandExt;
                    let _ = std::process::Command::new(&path).arg("setup").creation_flags(0x0800_0000 | 0x0000_0008).spawn();
                }
                Ok(None) => {}
                Err(e) => log(&format!("update check: {e:#}")),
            }
            std::thread::sleep(Duration::from_secs(24 * 3600));
        });
    }
    if let Err(e) = crate::system::secrets::ensure_backup() {
        log(&format!("backing up the secrets failed: {e:#}"));
    }
    if s.retired && !dry() {
        // Keep trying until Remove is done. Nothing is put back meanwhile (rounds skip a retired state).
        loop {
            log("finishing a Remove that was cut short");
            match setup::retire(&mut s) {
                Ok(text) if text.starts_with("Paladin is retired") => {
                    log(&text.replace('\n', "; "));
                    return Ok(());
                }
                Ok(text) => log(&text.replace('\n', "; ")),
                Err(e) => log(&format!("finishing Remove failed: {e:#}")),
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(600)) => {}
                _ = stop.wait_for(|v| *v) => return Ok(()),
            }
        }
    }
    if !dry() {
        if let Err(e) = setup::take_over_old(&mut s) {
            log(&format!("taking over from the old worker failed: {e:#}"));
        }
        setup::drop_old_names(&s);
        if let Err(e) = crate::system::provision::provision(&mut s) {
            log(&format!("first-start setup failed, will try again: {e:#}"));
        }
        match crate::system::secrets::get("admin") {
            Ok(None) => {
                if let Err(e) = handler::rotate_admin() {
                    log(&format!("creating the hidden admin failed: {e:#}"));
                }
            }
            Ok(Some(_)) => {}
            Err(e) => log(&format!("reading the admin password failed: {e:#}")),
        }
    }
    let group = match crate::service::group::Group::open(&mut s, clock::now()) {
        Ok(g) => Some(Arc::new(g)),
        Err(e) => {
            log(&format!("the shared rules couldn't be opened: {e:#}"));
            // Without them the pass count and the time lock could be out of date, so nothing loosens.
            handler::SHARED_RULES_MISSING.store(true, std::sync::atomic::Ordering::Relaxed);
            None
        }
    };
    if !dry() {
        // Off the way to the pipe: PowerShell's firewall commands take seconds.
        std::thread::spawn(|| {
            if let Err(e) = crate::system::provision::remove_sync_rules() {
                log(&format!("taking out the old sync firewall rules failed: {e:#}"));
            }
        });
    }
    if let Some(g) = &group {
        g.mirror(&mut s, clock::now());
    }
    // D13: only the sites worth reading are decrypted. On a PC that already ran Paladin that's a loosening,
    // so it starts a day after this version arrives; a new install starts with it.
    if s.narrow_at == 0 {
        s.narrow_at = if s.provisioned { clock::now() + clock::DAY } else { clock::now() };
    }
    s.save()?;
    shared.set_rules(&s.words, &s.allowed_sites);
    shared.narrow.store(clock::now() >= s.narrow_at, std::sync::atomic::Ordering::Relaxed);
    shared.off.store(s.protection_off(clock::now()), std::sync::atomic::Ordering::Relaxed);
    let state = Arc::new(Mutex::new(s));
    log("service started");

    let pipe_state = state.clone();
    let pipe_shared = shared.clone();
    let pipe_group = group.clone();
    let on_ask: ipc::Handler = Arc::new(move |ask, who: ipc::Caller| {
        let (reply, job) = {
            let mut s = lock(&pipe_state);
            let mut ctx = Ctx {
                state: &mut s,
                group: pipe_group.as_deref(),
                shared: &pipe_shared,
                caller: who.sid,
                elevated: who.elevated,
                caller_exe: who.exe,
                now: clock::now(),
                job: None,
            };
            let reply = handler::handle(&mut ctx, &ask.cmd, &ask.arg);
            let job = ctx.job.take();
            if let Err(e) = s.save() {
                log(&format!("saving state failed: {e:#}"));
            }
            (reply, job)
        };
        let reply = match job {
            Some(job) => handler::run_job(job, &pipe_state, clock::now()),
            None => reply,
        };
        // Only commands that change something get a round of checks right after; a typo or a question doesn't.
        if matches!(
            ask.cmd.as_str(),
            "pass" | "resume" | "pause" | "go" | "cancel" | "set" | "rule" | "block" | "unblock" | "allow-now" | "block-word" | "lock-app" | "unlock-app" | "lock" | "admin-relock"
        ) {
            do_tick(&pipe_state, &pipe_shared, pipe_group.as_deref(), false);
        }
        reply
    });
    // The pipe is how the window, the AI and the command line reach Paladin: if it ever ends, it starts again.
    tokio::spawn(async move {
        loop {
            if let Err(e) = ipc::serve(on_ask.clone()).await {
                log(&format!("pipe failed, starting it again: {e:#}"));
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
    });

    // A pass starting or ending gets a tick within 5 seconds. If that tick couldn't finish the switch,
    // the next tries come at the normal pace instead of every 5 seconds.
    let switching = |s: &State, now: i64| (s.pass_until > 0 && s.pass_until <= now) || s.off != s.protection_off(now);
    let mut last = 0i64;
    let mut stuck = false;
    loop {
        let now = clock::now();
        let synced = group.as_ref().is_some_and(|g| g.changed.swap(false, std::sync::atomic::Ordering::Relaxed));
        let due = synced || {
            let s = lock(&state);
            now - last >= 60 || (now - last >= 5 && !stuck && switching(&s, now))
        };
        if due {
            last = now;
            let (st, sh, gr) = (state.clone(), shared.clone(), group.clone());
            let _ = tokio::task::spawn_blocking(move || {
                if !dry() {
                    auto_apply(&st, &sh, gr.as_deref());
                }
                do_tick(&st, &sh, gr.as_deref(), true)
            })
            .await;
            stuck = switching(&lock(&state), clock::now());
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(3)) => {}
            _ = stop.wait_for(|v| *v) => break,
        }
    }
    log("service stopped");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::service::state::Kind;

    #[test]
    fn waits_that_ran_out_apply_by_themselves_except_remove() {
        let now = clock::now();
        let mut s = State::default();
        s.settled = true;
        s.request(Kind::Setting, "passes-per-week=3", 0, now);
        s.request(Kind::Retire, "", 0, now);
        s.request(Kind::Setting, "pass-minutes=30", 3600, now);
        let state = Mutex::new(s);
        auto_apply(&state, &Shared::new(&[]), None);
        let s = lock(&state);
        assert_eq!(s.settings.passes_per_week, 3);
        assert_eq!(s.requests.iter().map(|r| r.kind).collect::<Vec<_>>(), vec![Kind::Retire, Kind::Setting]);
        assert_eq!(s.notices.len(), 1);
        assert_eq!(s.notices[0].text, "3 passes a week now");
    }

    #[test]
    fn a_round_keeps_its_own_fields_and_what_a_command_asked_meanwhile() {
        let before = State::default();
        let mut work = before.clone();
        work.vm_locked = true;
        let mut s = before.clone();
        s.browsers_off_applied = true;
        tick::write_back(&before, &work, &mut s);
        assert!(s.vm_locked);
        assert!(s.browsers_off_applied);
        work.browsers_off_applied = true;
        let mut s = before.clone();
        tick::write_back(&before, &work, &mut s);
        assert!(s.browsers_off_applied);
    }

    #[test]
    fn notices_read_like_people_talk() {
        assert_eq!(done_text("remove the rule for the site example.com"), "Your rule for example.com is gone");
        assert_eq!(done_text("the app snapchat waits 2 hours to unblock"), "snapchat now waits 2 hours to unblock");
        assert_eq!(done_text("a time lock of 2 hours"), "Changes now wait 2 hours");
        assert_eq!(done_text("an instant time lock"), "Changes don't wait any more");
        assert_eq!(done_text("site filter off"), "The adult filter is off");
        assert_eq!(setting_text("delay-minutes=120"), format!("Changes now wait {}", paladin_core::rules::lock_text(120)));
        assert_eq!(setting_text("block-browsers=0"), "\"One browser only\" is off now");
        assert_eq!(first_sentence("Unblocked example.com. It opens in a minute.\nMore"), "Unblocked example.com");
    }
}
