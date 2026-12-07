//! What each `paladin` command does. Every rule is enforced here, inside the service, whoever is asking.

use anyhow::{anyhow, Result};

use crate::filter::agh::Agh;
use crate::clock::{self, left, local_text, DAY};
use crate::filter::judge::{self, Verdict};
use crate::service::passes;
use crate::filter::proxy::Shared;
use crate::filter::rules;
use crate::system::secrets;
use crate::service::state::{Kind, Mode, State};
use crate::system;

/// Parts of the blocker winget must never uninstall.
fn protected_package(id: &str) -> bool {
    let id = id.to_ascii_lowercase();
    id.contains("adguard") || id.contains("paladin") || id == "microsoft.edge" || id.starts_with("microsoft.edge.")
}
/// The longest wait among the person's own rules that cover this site or app, in hours (0: no rule).
/// A site rule covers the site and its subdomains; an app rule covers any app name with its word in it.
pub fn rule_hours(s: &State, kind: &str, name: &str) -> i64 {
    let name = name.trim().to_ascii_lowercase();
    s.custom_rules
        .iter()
        .filter_map(|(r, h)| r.split_once(':').filter(|(k, _)| *k == kind).map(|(_, t)| (t, *h)))
        .filter(|(t, _)| match kind {
            "site" => name == *t || name.ends_with(&format!(".{t}")),
            // Short words count only as the whole name, as on the phone ("snap" alone would catch Snapseed).
            _ => name == *t || name.trim_end_matches(".exe") == *t || (t.len() >= 4 && name.contains(t)),
        })
        .map(|(_, h)| h)
        .max()
        .unwrap_or(0)
}

/// What to say when a rule says never, or None.
fn never_by_rule(s: &State, kind: &str, name: &str) -> Option<String> {
    (rule_hours(s, kind, name) >= paladin_core::rules::RULE_NEVER)
        .then(|| format!("No. Your own rule says {name} never unblocks. Removing that rule waits 30 days."))
}

/// The wait for unblocking this site or app: the time lock, or the person's own rule when that's longer.
fn wait_for(s: &State, kind: &str, name: &str) -> i64 {
    s.delay().max(rule_hours(s, kind, name) * 3600)
}

/// Set when the shared rules (passes, time lock, pause) couldn't be opened at start.
pub static SHARED_RULES_MISSING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub struct Ctx<'a> {
    pub state: &'a mut State,
    /// The rules shared with paired devices (passes, time lock, pause). None only in tests.
    pub group: Option<&'a crate::service::group::Group>,
    pub shared: &'a Shared,
    pub caller: Option<String>,
    /// Asked from an administrator window. Only on the admin route can that happen without the time lock.
    pub elevated: bool,
    /// The program that asked (its full path), when known.
    pub caller_exe: Option<String>,
    pub now: i64,
    /// Slow work for the caller to run after letting go of the state lock.
    pub job: Option<Job>,
}

/// winget can take many minutes, so it runs outside the state lock: passes, ticks and status keep going.
pub enum Job {
    /// Look the package up first; a VPN-type one turns into a waiting request instead.
    Check { verb: &'static str, id: String },
    /// Search winget's catalog; the reply is a JSON list for the window.
    Search { query: String },
    /// Remove, after its wait and the second yes: runs with the rounds of checks held off.
    Retire { request: Option<crate::service::state::Request> },
    /// Reading an installer's signature and fingerprint, which can take a while on a big file.
    FileCheck { path: String },
    /// `request` is the waited-out request behind it, put back if winget fails so the wait isn't lost.
    Winget { verb: &'static str, id: String, request: Option<crate::service::state::Request> },
    /// An installer file the person picked in the "Install this file?" window: copied and hashed, then it waits.
    Hold { path: String },
    /// A file request whose wait is over: runs Paladin's kept copy, put back if it fails.
    RunFile { request: crate::service::state::Request },
    /// An admin command whose wait is over: run once, put back only if it couldn't start.
    Command { request: crate::service::state::Request },
}

/// One winget at a time.
static WINGET: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn run_job(job: Job, state: &std::sync::Mutex<State>, now: i64) -> String {
    let _one = WINGET.lock().unwrap_or_else(|e| e.into_inner());
    let r = match job {
        Job::Winget { verb, id, request } => {
            let r = winget_job(verb, &id);
            let failed = r.as_ref().map_or(true, |m| m.starts_with("winget "));
            if let (true, Some(req)) = (failed, request) {
                let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                s.requests.push(req);
                let _ = s.save();
            }
            r
        }
        Job::Check { verb, id } => check_then_run(verb, &id, state, now),
        Job::Hold { path } => hold_file(&path, state, now),
        Job::Search { query } => search(&query),
        Job::Retire { request } => {
            let _rounds = crate::service::TICKING.lock().unwrap_or_else(|e| e.into_inner());
            let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
            let r = crate::system::setup::retire(&mut s);
            if let (Err(_), Some(request)) = (&r, request) {
                // Nothing was removed (giving admin back failed): the ready request stays.
                s.requests.push(request);
                let _ = s.save();
            }
            r
        }
        Job::FileCheck { path } => {
            let delay = state.lock().unwrap_or_else(|e| e.into_inner()).delay();
            let waiting = |hash: &str| state.lock().unwrap_or_else(|e| e.into_inner()).requests.iter().any(|r| r.kind == Kind::File && r.hash == hash);
            Ok(match crate::system::installer::inspect(std::path::Path::new(&path)) {
                Ok(info) => {
                    let mut v = serde_json::to_value(&info).unwrap_or_default();
                    v["wait"] = left(delay).into();
                    v["waiting"] = waiting(&info.sha256).into();
                    v.to_string()
                }
                Err(e) => serde_json::json!({ "error": format!("{e:#}") }).to_string(),
            })
        }
        Job::RunFile { request } => {
            let r = crate::system::installer::run_held(&request.hash, &request.arg);
            if r.is_err() && !r.as_ref().err().is_some_and(|e| e.to_string().contains("Ask again")) {
                let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                s.requests.push(request);
                let _ = s.save();
            }
            r
        }
        Job::Command { request } => {
            let r = crate::system::command::run(&request.arg);
            if r.is_err() {
                let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
                s.requests.push(request);
                let _ = s.save();
            }
            r
        }
    };
    r.unwrap_or_else(|e| format!("That didn't work: {e:#}"))
}

fn hold_file(path: &str, state: &std::sync::Mutex<State>, now: i64) -> Result<String> {
    {
        let s = state.lock().unwrap_or_else(|e| e.into_inner());
        if s.requests.iter().filter(|r| r.kind == Kind::File).count() >= crate::system::installer::MAX_WAITING {
            return Ok(format!(
                "{} files are already waiting. Cancel one in Waiting first.",
                crate::system::installer::MAX_WAITING
            ));
        }
    }
    let info = crate::system::installer::hold(std::path::Path::new(path))?;
    if !info.refusal.is_empty() {
        return Ok(info.refusal);
    }
    let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
    let wait = s.delay();
    // Not settled in yet: no time lock, so the kept copy runs now.
    if wait == 0 {
        drop(s);
        let r = crate::system::installer::run_held(&info.sha256, &info.name);
        crate::system::installer::prune(&state.lock().unwrap_or_else(|e| e.into_inner()).file_hashes());
        return r;
    }
    let msg = waiting(s.request_file(&info.name, &info.sha256, wait, now), now);
    s.save()?;
    crate::system::installer::prune(&s.file_hashes());
    Ok(format!("Paladin kept an exact copy of {} and will install it quietly when the time lock is over. {msg}", info.name))
}

pub fn agh() -> Result<Agh> {
    let pw = secrets::get("agh")?.ok_or_else(|| anyhow!("Paladin doesn't have the AdGuard Home password yet."))?;
    let user = secrets::get("agh_user")?.unwrap_or_else(|| "paladin".into());
    Ok(Agh::new("127.0.0.1:3010", &user, &pw))
}

pub fn help() -> &'static str {
    "paladin status                 what's on, passes left, waiting requests
paladin doctor                 every part of Paladin, checked one by one
paladin pass                   start a pass (everything off for a while)
paladin block <site>           block a site now
paladin unblock <site>         unblock a site (adult: never; VPN/proxy: waits)
paladin allow-now <site>       work exception from an admin window: no wait, adult still never
paladin block-word <word>      block any address with this word
paladin lock-app <name.exe>    stop an app from running (or a product name in quotes)
paladin unlock-app <name>      let a locked app run again (waits)
paladin apps                   list locked apps
paladin rule app|site <name> <wait>  your own rule: unblocking waits 36 (hours), 7d (up to 30d) or never
paladin rule app|site <name> off     remove a rule (waits as long as the rule, or the time lock)
paladin keep app|site <name> on|off  block in passes too (on: now; off waits like removing the rule)
paladin rules                  list your own rules
paladin search <words>         find an app in winget
paladin install <winget-id>    install an app as admin (VPN-type apps wait)
paladin install-file <path>    ask to install an installer file (waits, then runs that exact file)
paladin admin-run <command>    run one admin command hidden, after the time lock, and say what it changed
paladin settled                start the waits: until then this PC's requests run at once (can't be undone)
paladin fancontrol config <file>|undo  put in a FanControl configuration (the old one is kept), or go back
paladin upgrade <winget-id>    upgrade an app as admin
paladin uninstall <winget-id>  uninstall an app as admin
paladin mcp                    connect an AI assistant (Model Context Protocol, over stdin/stdout)
paladin set <setting> <value>  change passes-per-week, pass-minutes or delay-minutes (0 is instant)
paladin dns-service [name]     which service the DNS filter asks: quad9, cleanbrowsing, dns4eu, cloudflare, adguard (at once)
paladin admin request          ask for the admin password (waits)
paladin admin reveal           show it once the wait is over
paladin admin show             show it again while it's out
paladin admin relock           change the admin password now
paladin pause                  ask to switch everything off until 'resume' (waits)
paladin resume                 switch everything back on
paladin retire                 ask to remove Paladin for good (waits)
paladin note lock <wait> <name>  lock away a note (asks for the text): reading it waits 1h to 30d
paladin note open|show|close|delete <n>  ask to read a note, read it once open, lock it again, delete it
paladin notes                  list your locked notes
paladin requests               waiting requests
paladin go <id>                run a request whose wait is over
paladin cancel <id>            drop a request
paladin lock                   finish setup: your account stops being an administrator"
}

pub fn handle(ctx: &mut Ctx, cmd: &str, arg: &str) -> String {
    let first = ctx.state.next_id.max(1);
    let msg = match run(ctx, cmd, arg.trim()) {
        Ok(msg) => msg,
        Err(e) => return format!("That didn't work: {e:#}"),
    };
    // Before the person has settled in there's no time lock, so a request this command made runs at once.
    // Removing Paladin and pausing still ask for their second yes, and the admin password is shown by reveal.
    if ctx.state.settled || cmd == "go" || ctx.job.is_some() {
        return msg;
    }
    let ready: Vec<u32> = ctx
        .state
        .requests
        .iter()
        .filter(|r| r.id >= first && r.ready_at() <= ctx.now && !matches!(r.kind, Kind::Retire | Kind::Pause | Kind::Admin))
        .map(|r| r.id)
        .collect();
    match ready.as_slice() {
        [id] => go(ctx, &id.to_string()).unwrap_or_else(|e| format!("That didn't work: {e:#}")),
        _ => msg,
    }
}

/// What a ready request does that needs a second "yes", or None when one press is enough.
fn needs_confirm(ctx: &Ctx, id: &str) -> Option<&'static str> {
    if let Ok(n) = id.parse::<u32>() {
        // Only a ready request asks; one still waiting just says how long is left.
        return match ctx.state.requests.iter().find(|r| r.id == n && r.ready_at() <= ctx.now)?.kind {
            Kind::Retire if crate::service::notes::any() => Some("This removes Paladin from this PC for good, and your locked notes with it. Open any you still need first."),
            Kind::Retire => Some("This removes Paladin from this PC for good."),
            Kind::Pause => Some("This switches everything off until you resume."),
            _ => None,
        };
    }
    let view = ctx.group?.view(ctx.now);
    view.requests.iter().find(|r| (r.short == id || r.id == id) && !r.auto && r.ready <= ctx.now).map(|_| "This switches everything off on every paired device until you resume.")
}

fn run(ctx: &mut Ctx, cmd: &str, arg: &str) -> Result<String> {
    let now = ctx.now;
    ctx.state.drop_lapsed(now);
    // A ready Remove or Pause needs a second, deliberate "yes".
    let confirmed_arg;
    let arg = if cmd == "go" {
        let (id, confirmed) = match arg.strip_suffix(" confirm") {
            Some(id) => (id.trim(), true),
            None => (arg, false),
        };
        if !confirmed {
            if let Some(what) = needs_confirm(ctx, id) {
                let ready = id.parse::<u32>().ok().and_then(|n| ctx.state.requests.iter().find(|r| r.id == n)).is_none_or(|r| r.ready_at() <= now);
                if ready {
                    return Ok(format!("{what} If you're sure, run 'paladin go {id} confirm'."));
                }
            }
        }
        confirmed_arg = id.to_string();
        confirmed_arg.as_str()
    } else {
        arg
    };
    // Pairing hands the rules to another device, and leaving stops sharing them: both wait the time lock,
    // so a program can't pose as a paired device to switch protection off.
    if matches!(cmd, "pair" | "pair-with" | "unpair") && ctx.state.pair_until <= now {
        let wait = ctx.state.delay();
        return Ok(format!(
            "Pairing and unpairing wait the time lock. {}",
            waiting(ctx.state.request(Kind::Pair, "", wait, now), now)
        ));
    }
    // Before settling in, this PC switches off and on by itself at once, without touching the shared rules,
    // so a paired phone stays on.
    if !ctx.state.settled && (matches!(cmd, "pause" | "pass") || (cmd == "resume" && ctx.state.pc_paused)) {
        let s = &mut *ctx.state;
        let msg = match cmd {
            "resume" => {
                s.pc_paused = false;
                "Resumed. Everything on this PC turns back on within a minute.".to_string()
            }
            _ if s.pc_paused => "Already paused. Resume Paladin turns everything back on.".to_string(),
            _ => {
                s.pc_paused = true;
                "Paused on this PC: everything here switches off within a minute, until you press Resume Paladin. You haven't settled in, so there's no wait and no pass used.".to_string()
            }
        };
        ctx.shared.off.store(ctx.state.protection_off(now), std::sync::atomic::Ordering::Relaxed);
        return Ok(msg);
    }
    if ctx.group.is_none()
        && SHARED_RULES_MISSING.load(std::sync::atomic::Ordering::Relaxed)
        && matches!(cmd, "pass" | "pause")
    {
        return Ok("Paladin couldn't open its shared rules (passes and the time lock), so nothing can loosen right now. Restarting the PC usually fixes it.".into());
    }
    if let Some(g) = ctx.group {
        g.mirror(ctx.state, now);
        if let Some(msg) = crate::service::group::handle(g, cmd, arg, now, !ctx.state.settled)? {
            g.mirror(ctx.state, now);
            if cmd == "rule" && !ctx.state.protection_off(now) && std::env::var_os("PALADIN_DRY").is_none() {
                match apply_custom_rules(ctx.state) {
                    Ok(true) => ctx.shared.set_rules(&ctx.state.words, &ctx.state.allowed_sites),
                    Ok(false) => {}
                    Err(e) => crate::service::tick::log(&format!("putting a rule in place failed, the next round tries again: {e:#}")),
                }
            }
            ctx.shared.off.store(ctx.state.protection_off(now), std::sync::atomic::Ordering::Relaxed);
            return Ok(msg);
        }
    }
    let view = ctx.group.map(|g| g.view(now));
    let peers = ctx.group.map(|g| g.peers()).unwrap_or(0);
    let s = &mut *ctx.state;
    Ok(match cmd {
        "status" => status(s, view.as_ref(), peers, now),
        "doctor" => crate::service::tick::doctor(&crate::service::tick::health(), s, now),
        "status-json" => status_json(s, view.as_ref(), &ctx.group.map(|g| g.devices()).unwrap_or_default(), now),
        "help" => help().to_string(),
        "note" => crate::service::notes::handle(arg, now)?,
        "notes" => crate::service::notes::handle("list", now)?,
        "pass" if s.settings.delay_minutes < passes::MIN_LOCK_HOURS * 60 => passes::too_short(),
        "pass" => match passes::start(s, now) {
            Ok(msg) => {
                ctx.shared.off.store(true, std::sync::atomic::Ordering::Relaxed);
                msg
            }
            Err(msg) => msg,
        },
        "block" => {
            let host = host_arg(arg)?;
            agh()?.set_host_rule(&host, crate::filter::agh::HostRule::Block)?;
            if s.allowed_sites.iter().any(|a| *a == host) {
                s.allowed_sites.retain(|a| *a != host);
                ctx.shared.set_rules(&s.words, &s.allowed_sites);
            }
            format!("Blocked {host}.")
        }
        "unblock" => {
            let host = host_arg(arg)?;
            let msg = unblock(s, &host, false, now)?;
            remember_unblock(s, ctx.shared, &host, &msg);
            msg
        }
        "allow-now" => {
            // A work exception: a VPN- or proxy-type site needed for non-adult work, allowed at once
            // from an administrator window. Adult sites still never pass.
            let host = host_arg(arg)?;
            if rule_hours(s, "site", &host) > 0 {
                return Ok(never_by_rule(s, "site", &host)
                    .unwrap_or_else(|| format!("Your own rule for {host} says it waits, so it can't be a work exception. Use 'paladin unblock {host}'.")));
            }
            if !ctx.elevated {
                return Ok("A work exception has to come from an administrator window. Otherwise use 'paladin unblock', which waits.".into());
            }
            let msg = unblock(s, &host, true, now)?;
            if msg.starts_with("Unblocked") {
                s.requests.retain(|r| !(r.kind == Kind::Unblock && r.arg == host));
            }
            remember_unblock(s, ctx.shared, &host, &msg);
            msg
        }
        // The person's reasons for the blocked page: lines separated by "|", three at most.
        "set-reasons" => {
            let lines: Vec<String> = arg
                .split('|')
                .map(|l| l.trim().chars().filter(|c| !c.is_control()).take(140).collect::<String>())
                .filter(|l| !l.is_empty())
                .take(3)
                .collect();
            s.reasons = lines;
            *ctx.shared.reasons.write().unwrap_or_else(|e| e.into_inner()) = s.reasons.clone();
            if s.reasons.is_empty() { "Your reasons are cleared.".into() } else { "Saved. They show on the blocked page, and nowhere else.".into() }
        }
        "block-word" => {
            let w = arg.to_ascii_lowercase();
            if !rules::is_keyword(&w) {
                return Ok("A keyword is 3 to 30 plain letters or digits, and not a common part of web addresses (like com, www or http).".into());
            }
            if !s.words.contains(&w) {
                s.words.push(w.clone());
            }
            ctx.shared.set_rules(&s.words, &s.allowed_sites);
            agh()?.ensure_keyword_rules(&crate::filter::agh::keyword_rules(&s.words))?;
            format!("Any site or address with '{w}' in it is now blocked.")
        }
        "lock-app" => lock_app(s, arg)?,
        "unlock-app" => {
            let name = arg.trim().to_string();
            if !s.locked_apps.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
                return Ok(format!("{name} isn't on Paladin's own list. Browsers are always locked."));
            }
            if let Some(no) = never_by_rule(s, "app", &name) {
                return Ok(no);
            }
            waiting(s.request(Kind::App, &name, wait_for(s, "app", &name), now), now)
        }
        "apps" => {
            let mut lines = vec![format!("Browsers other than Edge: always locked ({} names).", system::BROWSERS.len())];
            if s.locked_apps.is_empty() {
                lines.push("No other apps locked.".into());
            } else {
                lines.push(format!("Also locked: {}.", s.locked_apps.join(", ")));
            }
            lines.join("\n")
        }
        // Any admin command can switch Paladin off, so every one waits the time lock.
        "admin-run" => {
            use crate::system::command;
            if let Some(why) = command::refusal(arg) {
                return Ok(why.into());
            }
            if let Some(why) = command::never(arg) {
                return Ok(why);
            }
            let wait = s.delay();
            waiting(s.request(Kind::Command, arg, wait, now), now)
        }
        // Moving between the services the DNS filter asks applies at once: Paladin's own lists block adult
        // sites whichever is picked. A service that doesn't answer from this PC is refused.
        "dns-service" => {
            use crate::filter::upstreams;
            let id = arg.trim().to_ascii_lowercase();
            if !upstreams::SERVICES.iter().any(|x| x.id == id) {
                let list: Vec<String> = upstreams::SERVICES.iter().map(|x| format!("{} ({})", x.id, x.name)).collect();
                return Ok(format!(
                    "The DNS filter asks {} now. Pick one with 'paladin dns-service <name>': {}.",
                    upstreams::service(&s.dns_service).name,
                    list.join(", ")
                ));
            }
            if std::env::var_os("PALADIN_DRY").is_none() {
                let agh = agh()?;
                upstreams::check(&agh, &id)?;
                crate::system::provision::use_service(&agh, &id)?;
            }
            s.dns_service = id;
            format!("The DNS filter asks {} now. Paladin's own lists keep blocking adult sites either way.", upstreams::service(&s.dns_service).name)
        }
        "fancontrol-config" => match arg {
            "undo" => crate::system::fan::undo_config()?,
            "" => "Use 'paladin fancontrol config <file.json>', or 'paladin fancontrol config undo' to go back.".into(),
            text => crate::system::fan::set_config(text)?,
        },
        "file-check" => {
            ctx.job = Some(Job::FileCheck { path: arg.trim().to_string() });
            String::new()
        }
        "install-file" => {
            // Nothing runs now: the file is copied and hashed, and the request waits the time lock.
            ctx.job = Some(Job::Hold { path: arg.trim().to_string() });
            String::new()
        }
        "search" => {
            let q = arg.trim();
            if q.len() < 2 || q.len() > 60 || q.chars().any(|c| c.is_control() || "\"'`&|<>;".contains(c)) {
                return Ok(serde_json::json!({ "error": "Type 2 to 60 letters, like the app's name." }).to_string());
            }
            ctx.job = Some(Job::Search { query: q.to_string() });
            String::new()
        }
        "install" | "upgrade" | "uninstall" => match winget_command(cmd, arg) {
            Ok(job) => {
                ctx.job = Some(job);
                String::new()
            }
            Err(msg) => msg,
        },
        "set" => {
            let mut parts = arg.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some(name), Some(value)) => passes::change(s, name, value, now),
                _ => {
                    let on = |b: bool| if b { "on" } else { "off" };
                    format!(
                        "Settings now: passes-per-week {}, pass-minutes {}, delay-minutes {}, dns-filter {}, keyword-filter {}, block-browsers {}, listed-never {}. Use 'paladin set <setting> <value>'.",
                        s.settings.passes_per_week,
                        s.settings.pass_minutes,
                        s.settings.delay_minutes,
                        on(s.settings.dns_filter),
                        on(s.settings.keyword_filter),
                        on(s.settings.block_browsers),
                        on(s.settings.listed_never)
                    )
                }
            }
        }
        "admin-request" => {
            if s.mode == Mode::Admin {
                return Ok("You're on the admin route, so you're already an administrator. The admin password is only for the user route.".into());
            }
            // Once settled in, Admin and Remove always wait at least a day, so a short lock asked for at the same
            // time can't turn one wait into a way out (D16).
            let wait = if s.settled { s.delay().max(DAY) } else { 0 };
            waiting(s.request(Kind::Admin, "", wait, now), now)
        }
        "admin-reveal" => {
            let Some(r) = s.pending(Kind::Admin).cloned() else {
                return Ok("No admin request. Run 'paladin admin request' first.".into());
            };
            if r.ready_at() > now {
                return Ok(format!("Not yet. Ready in {}.", left(r.ready_at() - now)));
            }
            let mut last = LAST_REVEAL.lock().unwrap_or_else(|e| e.into_inner());
            let pw = secrets::get("admin")?.ok_or_else(|| anyhow!("no admin password stored"))?;
            *last = now;
            drop(last);
            s.take(r.id);
            s.reveal_until = now + DAY;
            format!(
                "Admin account: {}\nPassword: {pw}\nIt changes by itself in 24h, or now with 'paladin admin relock'.",
                system::ADMIN_NAME
            )
        }
        // The password stays readable for as long as it's out, so closing a window doesn't lose it for a day.
        "admin-show" => {
            if s.pause_admin && s.paused {
                let pw = secrets::get("admin")?.ok_or_else(|| anyhow!("no admin password stored"))?;
                return Ok(format!("Admin account: {}
Password: {pw}
It changes when you resume Paladin.", system::ADMIN_NAME));
            }
            if s.reveal_until <= now {
                return Ok("The admin password isn't out. 'paladin admin request' asks for it (it waits).".into());
            }
            let pw = secrets::get("admin")?.ok_or_else(|| anyhow!("no admin password stored"))?;
            format!("Admin account: {}\nPassword: {pw}\nIt changes in {}.", system::ADMIN_NAME, left(s.reveal_until - now))
        }
        "admin-relock" => {
            rotate_admin()?;
            s.reveal_until = 0;
            "Admin password changed. The lock is back.".into()
        }
        "pause" => {
            if s.paused {
                return Ok("Already paused. Resume Paladin turns everything back on.".into());
            }
            waiting(s.request(Kind::Pause, "", s.delay(), now), now)
        }
        "resume" => {
            if !s.paused && s.pass_until <= now {
                return Ok("Nothing to resume: Paladin is on.".into());
            }
            s.paused = false;
            s.pass_until = 0;
            ctx.shared.off.store(false, std::sync::atomic::Ordering::Relaxed);
            "Resumed. Everything turns back on within a minute.".into()
        }
        // Remove has no wait of its own: it works while Paladin is paused, at once, with a second yes, and before
        // settling in, as on the phone.
        "retire" => {
            if s.settled && !(s.paused || s.pc_paused) {
                return Ok("Removing Paladin works while it's paused. Pause it first: that waits the time lock, then everything turns off and Remove is instant.".into());
            }
            if arg != "confirm" {
                let notes = if crate::service::notes::any() { ", and your locked notes with it. Open any you still need first" } else { "" };
                return Ok(format!("This removes Paladin from this PC for good{notes}. If you're sure, run 'paladin retire confirm'."));
            }
            ctx.job = Some(Job::Retire { request: None });
            String::new()
        }
        "requests" => {
            let mut lines: Vec<String> = s.requests.iter().map(|r| request_line(r, now)).collect();
            lines.extend(view.iter().flat_map(|v| v.requests.iter().map(|r| shared_request_line(r, now))));
            if lines.is_empty() { "No waiting requests.".into() } else { lines.join("\n") }
        }
        "cancel" if arg.starts_with("note:") => crate::service::notes::handle(&format!("close {}", &arg[5..]), now)?,
        "cancel" => {
            let id: u32 = arg.parse().map_err(|_| anyhow!("Give the request number, like 'paladin cancel 3'."))?;
            match s.take(id) {
                Some(r) => {
                    if r.kind == Kind::File {
                        crate::system::installer::prune(&s.file_hashes());
                    }
                    format!("Cancelled: {}.", r.kind.label())
                }
                None => format!("No request {id}."),
            }
        }
        "go" => go(ctx, arg)?,
        // Starting the waits makes Paladin stricter, so it's at once, and there's no way back.
        "settled" if s.settled => format!("Already settled in: requests wait the time lock ({}).", left(s.delay())),
        "settled" => {
            s.settled = true;
            s.pc_paused = false;
            ctx.shared.off.store(s.protection_off(now), std::sync::atomic::Ordering::Relaxed);
            let wait = s.delay();
            for r in s.requests.iter_mut() {
                r.wait = r.wait.max(wait);
            }
            format!(
                "Settled in. From now on admin jobs, installs and unblocks wait the time lock ({}), and the admin password waits {} at least. This can't be undone.",
                left(wait),
                left(wait.max(DAY))
            )
        }
        "lock" => lock(s, ctx.caller.as_deref(), now)?,
        _ => format!("Unknown command '{cmd}'.\n{}", help()),
    })
}

/// An unblocked site also stops being judged by its name in the page filter, so "unblocked" is true in Edge.
fn remember_unblock(s: &mut State, shared: &Shared, host: &str, msg: &str) {
    if msg.starts_with("Unblocked") && !s.allowed_sites.iter().any(|a| a == host) {
        s.allowed_sites.push(host.to_string());
        shared.set_rules(&s.words, &s.allowed_sites);
    }
}

fn host_arg(arg: &str) -> Result<String> {
    let host = arg.trim().trim_end_matches('.').to_ascii_lowercase();
    let host = host.trim_start_matches("https://").trim_start_matches("http://").split('/').next().unwrap_or("").to_string();
    if !rules::is_hostname(&host) {
        return Err(anyhow!("'{arg}' is not a plain site name like example.com."));
    }
    Ok(host)
}

fn waiting((r, fresh): (crate::service::state::Request, bool), now: i64) -> String {
    let when = left(r.ready_at() - now);
    if fresh {
        format!(
            "Request {} ({}) is waiting. Ready in {when}, at {}. Then run 'paladin go {}'. 'paladin cancel {}' drops it.",
            r.id,
            r.kind.label(),
            local_text(r.ready_at()),
            r.id,
            r.id
        )
    } else {
        format!("Already waiting: request {}, ready in {when}. Asking again doesn't reset the clock.", r.id)
    }
}

fn request_line(r: &crate::service::state::Request, now: i64) -> String {
    let what = if r.arg.is_empty() { r.kind.label().to_string() } else { format!("{} {}", r.kind.label(), r.arg) };
    if r.ready_at() <= now && r.kind == Kind::Admin {
        format!("Request {}: {what}, ready now ('paladin admin reveal').", r.id)
    } else if r.ready_at() <= now {
        format!("Request {}: {what}, ready now ('paladin go {}').", r.id, r.id)
    } else {
        format!("Request {}: {what}, ready in {}.", r.id, left(r.ready_at() - now))
    }
}

fn shared_request_line(r: &paladin_core::Request, now: i64) -> String {
    let tail = if r.auto { " It applies by itself." } else { "" };
    if r.ready <= now {
        format!("Request {}: {}, ready now ('paladin go {}').", r.short, r.what, r.short)
    } else {
        format!("Request {}: {}, ready in {}.{tail}", r.short, r.what, left(r.ready - now))
    }
}

fn passes_left(s: &State, view: Option<&paladin_core::View>, now: i64) -> i64 {
    match view {
        Some(v) => v.passes_left(now),
        None => passes::left_this_week(s, now) as i64,
    }
}

pub fn status(s: &State, view: Option<&paladin_core::View>, peers: usize, now: i64) -> String {
    let mut lines = Vec::new();
    lines.push(match s.mode {
        Mode::Admin => "Setup isn't finished: your account is still an administrator, so Paladin can be undone. 'paladin lock' finishes it.".to_string(),
        Mode::User => format!("User route: locked since {}.", local_text(s.lock_at)),
    });
    if s.paused || s.pc_paused {
        lines.push("Paused: everything is off until you press Resume Paladin.".into());
    } else if s.pass_until > now {
        lines.push(format!("Pass running, {} left (until {}).", left(s.pass_until - now), local_text(s.pass_until)));
    } else {
        // "On" only when the last check found every part working; otherwise what isn't, and what happens next.
        let problems = crate::service::tick::problems(&crate::service::tick::health(), s, now);
        if problems.is_empty() {
            lines.push("Protection is on.".into());
        } else {
            lines.push("Protection is on, but something needs attention:".into());
            lines.extend(problems.iter().map(|p| format!("- {p}")));
        }
    }
    if s.settings.passes_per_week > 0 {
        lines.push(format!(
            "{} of {} passes left this week ({} minutes each). They reset {}.",
            passes_left(s, view, now),
            s.settings.passes_per_week,
            s.settings.pass_minutes,
            local_text(view.map(|v| v.next_week_start(now)).unwrap_or_else(|| clock::next_week_start(now)))
        ));
    }
    if !s.settled {
        lines.push("Settling in: this PC's admin jobs, installs and unblocks run at once. 'paladin settled' starts the time lock.".into());
    }
    if s.pause_admin && s.paused {
        lines.push("Your account is admin until you resume (sign out and back in if it isn't yet). The hidden admin's password is out too ('paladin admin show').".into());
    } else if s.reveal_until > now {
        lines.push(format!("The admin password is out; it changes in {}.", left(s.reveal_until - now)));
    }
    for x in &s.scheduled {
        lines.push(format!("{} becomes {} on {}.", x.name, x.value, local_text(x.at)));
    }
    lines.extend(s.requests.iter().map(|r| request_line(r, now)));
    lines.extend(view.iter().flat_map(|v| v.requests.iter().map(|r| shared_request_line(r, now))));
    if peers > 0 {
        lines.push(format!("Synced over Wi-Fi with {peers} other device{}.", if peers == 1 { "" } else { "s" }));
    }
    lines.join("\n")
}

/// A short title for a waiting change in the window, like "Passes" or "Time lock".
fn request_title(what: &str) -> String {
    let w = what.to_ascii_lowercase();
    let title = if w.contains("pass-minutes") || w.starts_with("passes of") {
        "Passes"
    } else if w.contains("passes-per-week") || w.ends_with("passes a week") {
        "Passes per week"
    } else if w.contains("delay-minutes") || w.contains("delay-hours") || w.contains("time lock") {
        "Time lock"
    } else if w.contains("dns-filter") || w.starts_with("site filter") {
        "Filter adult sites"
    } else if w.contains("keyword-filter") {
        "Filter page addresses"
    } else if w.contains("block-browsers") {
        "One browser only"
    } else if w.contains("listed-never") {
        "Never unblock listed sites"
    } else {
        return what.to_string();
    };
    title.to_string()
}

/// The same as `status`, for the window.
pub fn status_json(s: &State, view: Option<&paladin_core::View>, devices: &[paladin_core::sync::Peer], now: i64) -> String {
    let mut requests: Vec<serde_json::Value> = s
        .requests
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.id,
                "what": request_title(&if r.arg.is_empty() { r.kind.label().to_string() } else { format!("{} {}", r.kind.label(), r.arg) }),
                "ready": r.ready_at() <= now,
                "left": left(r.ready_at() - now),
                "progress": if r.wait > 0 { ((now - r.created) as f64 / r.wait as f64).clamp(0.0, 1.0) } else { 1.0 },
                "auto": r.kind == Kind::Setting,
                "admin": r.kind == Kind::Admin,
                "confirm": matches!(r.kind, Kind::Retire | Kind::Pause),
            })
        })
        .collect();
    for r in view.iter().flat_map(|v| v.requests.iter()) {
        requests.push(serde_json::json!({
            "id": r.short,
            "what": request_title(&r.what),
            "ready": r.ready <= now,
            "left": left(r.ready - now),
            "auto": r.auto,
            "admin": false,
            "confirm": !r.auto,
        }));
    }
    let notes = crate::service::notes::shown(now);
    for n in notes.iter().filter(|n| n.state == paladin_core::notes::State::Waiting) {
        requests.push(serde_json::json!({
            "id": format!("note:{}", n.id),
            "what": format!("Read the note \"{}\"", n.title),
            "ready": false,
            "left": left(n.until - now),
            "auto": true,
            "admin": false,
            "confirm": false,
        }));
    }
    serde_json::json!({
        "notes": notes.iter().map(|n| serde_json::json!({
            "id": n.id,
            "title": n.title,
            "wait": paladin_core::rules::wait_text(n.hours),
            "state": n.state,
            "left": if n.until > now { left(n.until - now) } else { String::new() },
        })).collect::<Vec<_>>(),
        "route": if s.mode == Mode::User { "user" } else { "admin" },
        "paused": s.paused || s.pc_paused,
        "pause_admin": s.pause_admin && s.paused,
        "admin_out": (s.pause_admin && s.paused) || s.reveal_until > now,
        "can_remove": !s.settled || s.paused || s.pc_paused,
        "notices": s.notices.iter().map(|n| serde_json::json!({ "id": n.id, "text": n.text })).collect::<Vec<_>>(),
        "pass_left": if s.pass_until > now { left(s.pass_until - now) } else { String::new() },
        "back_at": if s.pass_until > now { local_text(s.pass_until) } else { String::new() },
        "passes_left": passes_left(s, view, now),
        "passes_per_week": s.settings.passes_per_week,
        "pass_minutes": s.settings.pass_minutes,
        "dns_filter": s.settings.dns_filter,
        "dns_service": crate::filter::upstreams::service(&s.dns_service).id,
        "dns_services": crate::filter::upstreams::SERVICES.iter().map(|x| serde_json::json!({ "id": x.id, "name": x.name, "note": x.note })).collect::<Vec<_>>(),
        "reasons": s.reasons,
        "keyword_filter": s.settings.keyword_filter,
        "block_browsers": s.settings.block_browsers,
        "listed_never": s.settings.listed_never,
        "delay_minutes": s.settings.delay_minutes,
        "settled": s.settled,
        "reset": local_text(view.map(|v| v.next_week_start(now)).unwrap_or_else(|| clock::next_week_start(now))),
        "problems": crate::service::tick::problems(&crate::service::tick::health(), s, now),
        "passes_on": s.settings.delay_minutes >= passes::MIN_LOCK_HOURS * 60,
        "requests": requests,
        "devices": devices,
        "rules": s.custom_rules.iter().map(|(r, h)| {
            let (kind, name) = r.split_once(':').unwrap_or(("app", r));
            serde_json::json!({ "kind": kind, "name": name, "wait": paladin_core::rules::wait_text(*h), "keep": s.kept_rules.contains(r) })
        }).collect::<Vec<_>>(),
    })
    .to_string()
}

/// Why an unblock has to wait the time lock, or None when it can open at once.
fn unblock_wait_reason(verdict: Verdict, hits: &crate::filter::agh::Hits) -> Option<&'static str> {
    if verdict == Verdict::Unknown {
        Some("Couldn't reach the adult checkers.")
    } else if verdict == Verdict::Flagged {
        Some("One of the two family filters flags it as adult.")
    } else if hits.bypass {
        Some("It's a VPN, proxy or DNS-bypass site.")
    } else if hits.adult_list {
        Some("It's on Paladin's adult list.")
    } else if hits.user {
        Some("A site you blocked, or an adult word rule, catches it.")
    } else {
        None
    }
}

fn unblock(s: &mut State, host: &str, matured: bool, now: i64) -> Result<String> {
    let verdict = judge::judge(host);
    if verdict == Verdict::Adult {
        return Ok(format!("No. {host} is flagged as adult by both Cloudflare Family and OpenDNS FamilyShield. Adult sites are never unblocked."));
    }
    if matured && verdict == Verdict::Unknown {
        anyhow::bail!("couldn't reach the adult checkers, so {host} stays blocked for now. The request is kept; try again when you're online");
    }
    if let Some(no) = never_by_rule(s, "site", host) {
        return Ok(no);
    }
    let agh = agh()?;
    let hits = agh.hits(host)?;
    if s.settings.listed_never && hits.adult_list {
        return Ok(format!("No. {host} is on Paladin's adult list, and your rules say listed sites are never unblocked."));
    }
    if !matured {
        let ruled = rule_hours(s, "site", host) > 0;
        let why = unblock_wait_reason(verdict, &hits).or(ruled.then_some("Your own rule for this site says it waits."));
        if let Some(why) = why {
            return Ok(format!("{why} {}", waiting(s.request(Kind::Unblock, host, wait_for(s, "site", host), now), now)));
        }
    }
    // Only this exact name opens, even after a wait: allowing every subdomain would open adult ones too.
    agh.set_host_rule(host, crate::filter::agh::HostRule::AllowExact)?;
    Ok(format!("Unblocked {host} (this exact name; ask again for a subdomain that's still blocked)."))
}

fn winget_command(cmd: &str, id: &str) -> std::result::Result<Job, String> {
    let valid = id.len() > 1
        && id.len() < 100
        && id.chars().next().is_some_and(|c| c.is_ascii_alphanumeric())
        && id.chars().all(|c| c.is_ascii_alphanumeric() || "._+-".contains(c));
    if !valid {
        return Err(format!("'{id}' is not a winget package id."));
    }
    let id = id.to_string();
    match cmd {
        "uninstall" if protected_package(&id) => Err(format!("No. {id} is part of the blocker.")),
        "uninstall" => Ok(Job::Winget { verb: "uninstall", id, request: None }),
        "install" => Ok(Job::Check { verb: "install", id }),
        _ => Ok(Job::Check { verb: "upgrade", id }),
    }
}

fn check_then_run(verb: &'static str, id: &str, state: &std::sync::Mutex<State>, now: i64) -> Result<String> {
    let (code, text) = system::winget(&["show", "--id", id, "--exact", "--source", "winget", "--accept-source-agreements", "--disable-interactivity"])?;
    if code != 0 {
        return Ok(format!("winget can't find the package id {id}. Try 'winget search' first."));
    }
    if rules::is_bypass_package(&package_words(id, &text)) {
        let kind = if verb == "install" { Kind::Install } else { Kind::Upgrade };
        let mut s = state.lock().unwrap_or_else(|e| e.into_inner());
        let delay = s.delay();
        if delay > 0 {
            let msg = waiting(s.request(kind, id, delay, now), now);
            s.save()?;
            return Ok(format!("{id} can get around the filter (VPN, proxy, DNS or VM type). {msg}"));
        }
    }
    winget_job(verb, id)
}

/// The words the bypass check reads from `winget show`: the name, publisher, short description and tags.
fn package_words(id: &str, show: &str) -> String {
    let mut words = vec![id.to_string()];
    let mut in_tags = false;
    for line in show.lines() {
        if let Some(rest) = line.strip_prefix("Found ") {
            words.push(rest.split(" [").next().unwrap_or("").to_string());
            continue;
        }
        for field in ["Publisher:", "Author:", "Moniker:", "Description:"] {
            if let Some(rest) = line.strip_prefix(field) {
                words.push(rest.trim().to_string());
            }
        }
        if line.starts_with("Tags:") {
            in_tags = true;
            continue;
        }
        if in_tags {
            if line.starts_with(char::is_whitespace) && !line.trim().is_empty() {
                words.push(line.trim().to_string());
            } else {
                in_tags = false;
            }
        }
    }
    words.join(" ")
}

/// `winget search` prints a table whose columns line up under its header; this reads name, id and version.
fn parse_search(text: &str) -> Vec<serde_json::Value> {
    let lines: Vec<&str> = text.lines().map(|l| l.rsplit('\r').next().unwrap_or(l)).collect();
    let Some(head) = lines.iter().position(|l| l.contains(" Id ") && l.contains("Version")) else { return Vec::new() };
    let header: String = lines[head].trim_start_matches(|c: char| !c.is_alphanumeric()).to_string();
    let col = |name: &str| header.find(name).map(|b| header[..b].chars().count());
    let (Some(id_at), Some(ver_at)) = (col(" Id ").map(|c| c + 1), col("Version")) else { return Vec::new() };
    let after_ver = ["Match", "Source"].iter().filter_map(|n| col(n)).min();
    let mut out = Vec::new();
    for line in lines.iter().skip(head + 1) {
        let chars: Vec<char> = line.chars().collect();
        if chars.iter().all(|c| *c == '-' || c.is_whitespace()) || chars.len() <= ver_at {
            continue;
        }
        let cut = |a: usize, b: usize| chars[a.min(chars.len())..b.min(chars.len())].iter().collect::<String>().trim().to_string();
        let name = cut(0, id_at);
        let id = cut(id_at, ver_at);
        let version = cut(ver_at, after_ver.unwrap_or(chars.len()));
        if id.is_empty() || id.contains(' ') || name.is_empty() {
            continue;
        }
        let words = package_words(&id, &format!("Found {name} [{id}]"));
        out.push(serde_json::json!({ "name": name, "id": id, "version": version, "waits": rules::is_bypass_package(&words) }));
        if out.len() >= 20 {
            break;
        }
    }
    out
}

fn search(query: &str) -> Result<String> {
    let (code, text) = system::winget(&["search", query, "--source", "winget", "--accept-source-agreements", "--disable-interactivity"])?;
    let found = parse_search(&text);
    if code != 0 && found.is_empty() {
        return Ok(serde_json::json!({ "results": [], "note": format!("Nothing in winget matches '{query}'.") }).to_string());
    }
    Ok(serde_json::json!({ "results": found }).to_string())
}

fn winget_job(verb: &str, id: &str) -> Result<String> {
    let mut args = vec![verb, "--id", id, "--exact", "--source", "winget", "--silent", "--accept-source-agreements", "--disable-interactivity"];
    if verb != "uninstall" {
        args.extend(["--scope", "machine", "--accept-package-agreements"]);
    }
    let (code, text) = system::winget(&args)?;
    let tail: Vec<&str> = text.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    let tail = tail[tail.len().saturating_sub(3)..].join(" / ");
    Ok(if code == 0 { format!("Done: {verb} {id}. {tail}") } else { format!("winget {verb} {id} failed (code {code}): {tail}") })
}

fn lock_app(s: &mut State, arg: &str) -> Result<String> {
    let name = arg.trim().trim_matches('"').to_string();
    let plain = name.chars().all(|c| c.is_ascii_alphanumeric() || " ._-".contains(c));
    if name.len() < 3 || name.len() > 60 || !plain {
        return Ok("Give an exe name like game.exe, or a product name with plain letters, digits, spaces, dots or dashes.".into());
    }
    if let Some(why) = protected_app(&name) {
        return Ok(format!("{name} can't be locked: {why}"));
    }
    if s.locked_apps.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
        return Ok(format!("{name} is already locked."));
    }
    s.locked_apps.push(name.clone());
    if let Err(e) = apply_app_locks(s) {
        s.locked_apps.retain(|a| a != &name);
        if name.to_ascii_lowercase().ends_with(".exe") {
            let _ = system::ifeo_unblock(&name.to_ascii_lowercase());
        }
        return Err(e);
    }
    Ok(format!("{name} is locked. It won't start anymore."))
}

/// Windows itself, Paladin and the tools Paladin runs can never be locked.
fn protected_app(name: &str) -> Option<&'static str> {
    let lower = name.to_ascii_lowercase();
    if lower.starts_with("microsoft") || lower.starts_with("windows") {
        return Some("it's part of Windows.");
    }
    const NEEDED: [&str; 24] = [
        "msedge.exe", "paladin.exe", "paladin-app.exe", "powershell.exe", "pwsh.exe", "cmd.exe", "conhost.exe", "reg.exe", "sc.exe",
        "citool.exe", "certutil.exe", "gpupdate.exe", "icacls.exe", "netsh.exe", "schtasks.exe", "explorer.exe", "taskkill.exe",
        "winget.exe", "reagentc.exe", "adguardhome.exe", "svchost.exe", "systray.exe", "msiexec.exe", "taskmgr.exe",
    ];
    if NEEDED.contains(&lower.as_str()) {
        return Some("Paladin or Windows needs it.");
    }
    if lower.ends_with(".exe") {
        let windir = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
        for dir in ["", "System32", "SysWOW64"] {
            if std::path::Path::new(&windir).join(dir).join(&lower).exists() {
                return Some("it's part of Windows.");
            }
        }
    }
    None
}

/// Puts the person's own rules in place when they change, on this PC or a paired device: a new site rule
/// blocks the site, a new app rule locks the app. A removed rule undoes only what it did itself. Returns
/// true when something changed.
pub fn apply_custom_rules(s: &mut State) -> Result<bool> {
    let added: Vec<String> = s.custom_rules.keys().filter(|r| !s.rules_applied.contains(r)).cloned().collect();
    let removed: Vec<String> = s.rules_applied.iter().filter(|r| !s.custom_rules.contains_key(*r)).cloned().collect();
    if added.is_empty() && removed.is_empty() {
        return Ok(false);
    }
    let mut apps = false;
    for r in &added {
        match r.split_once(':') {
            Some(("site", host)) => {
                let agh = agh()?;
                // A site the person blocked by hand stays theirs: removing the rule later leaves it blocked.
                let by_hand = agh.user_rules()?.contains(&format!("||{host}^")) && !s.rule_blocked_sites.iter().any(|h| h == host);
                agh.set_host_rule(host, crate::filter::agh::HostRule::Block)?;
                // Names under it that were opened one by one close with the rule too.
                agh.drop_allows_under(host)?;
                if !by_hand && !s.rule_blocked_sites.iter().any(|h| h == host) {
                    s.rule_blocked_sites.push(host.to_string());
                }
                s.allowed_sites.retain(|a| !(a == host || a.ends_with(&format!(".{host}"))));
            }
            Some(("app", name)) => {
                for name in rule_app_names(name) {
                    // Names Windows or Paladin needs are never locked; the rule still sets the wait.
                    if protected_app(&name).is_none() && !s.locked_apps.iter().any(|a| a.eq_ignore_ascii_case(&name)) {
                        s.locked_apps.push(name.clone());
                        s.rule_locked_apps.push(name.clone());
                    }
                    // Also when a round before failed after the name went on the list.
                    apps |= s.rule_locked_apps.iter().any(|a| *a == name);
                }
            }
            _ => {}
        }
    }
    for r in &removed {
        match r.split_once(':') {
            Some(("site", host)) if s.rule_blocked_sites.iter().any(|h| h == host) => {
                agh()?.drop_block(host)?;
                s.rule_blocked_sites.retain(|h| h != host);
            }
            Some(("app", name)) => {
                for name in rule_app_names(name) {
                    if !s.rule_locked_apps.contains(&name) {
                        continue;
                    }
                    // The block comes off first, so a failure leaves the name on the list for the next round.
                    if name.ends_with(".exe") && !system::BROWSERS.contains(&name.as_str()) {
                        system::ifeo_unblock(&name)?;
                    }
                    s.locked_apps.retain(|a| *a != name);
                    s.rule_locked_apps.retain(|a| *a != name);
                    apps = true;
                }
            }
            _ => {}
        }
    }
    if apps {
        apply_app_locks(s)?;
    }
    // Only once everything is in place: a step that failed is tried again next round (each one is safe to repeat).
    s.rules_applied.extend(added);
    s.rules_applied.retain(|x| !removed.contains(x));
    Ok(true)
}

/// The program names the person's kept rules cover, which stay blocked by name during a pass.
pub fn kept_app_names(s: &State) -> Vec<String> {
    s.kept_rules
        .iter()
        .filter_map(|r| r.strip_prefix("app:"))
        .flat_map(rule_app_names)
        .map(|n| n.to_ascii_lowercase())
        .filter(|n| n.ends_with(".exe") && protected_app(n).is_none())
        .collect()
}

/// What an app rule locks on this PC: the name as given, and for a plain word ("snapchat") its program
/// name too ("snapchat.exe"), since the word alone only matches an exact product name.
fn rule_app_names(name: &str) -> Vec<String> {
    let mut names = vec![name.to_string()];
    if !name.contains('.') && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        names.push(format!("{}.exe", name.to_ascii_lowercase()));
    }
    names
}

/// Exe names go into the quick name block and the App Control policy; other names are product names.
pub fn apply_app_locks(s: &State) -> Result<()> {
    let mut names: Vec<String> = system::BROWSERS.iter().map(|b| b.to_string()).collect();
    let mut products = system::default_denied_products();
    for app in &s.locked_apps {
        if app.to_ascii_lowercase().ends_with(".exe") {
            names.push(app.to_ascii_lowercase());
            system::ifeo_block(&app.to_ascii_lowercase())?;
        } else {
            products.push(app.clone());
        }
    }
    names.sort();
    names.dedup();
    system::apply_app_control(&names, &products)
}

/// When the admin password was last shown. Held while showing it and while a round changes it after a
/// reveal, so a round that started before a new reveal can't change the password just shown.
static LAST_REVEAL: std::sync::Mutex<i64> = std::sync::Mutex::new(0);

/// Changes the password once the reveal that ended at `until` is over. False when a newer reveal came since.
pub fn rotate_after_reveal(until: i64) -> Result<bool> {
    let last = LAST_REVEAL.lock().unwrap_or_else(|e| e.into_inner());
    if *last > until - DAY {
        return Ok(false);
    }
    rotate_admin()?;
    Ok(true)
}

/// Stores the new password before Windows gets it, so a failure never leaves a password nobody knows.
pub fn rotate_admin() -> Result<()> {
    let old = secrets::get("admin")?;
    let pw = secrets::new_password();
    secrets::set("admin", &pw)?;
    if let Err(e) = system::set_hidden_admin(&pw) {
        // A later step can fail after Windows already took the new password; then the new one stays stored.
        if !system::admin_password_works(&pw).unwrap_or(false) {
            if let Some(old) = old {
                secrets::set("admin", &old)?;
            }
        }
        return Err(e);
    }
    Ok(())
}

fn lock(s: &mut State, caller: Option<&str>, now: i64) -> Result<String> {
    if s.mode == Mode::User {
        return Ok("Already on the user route.".into());
    }
    let Some(sid) = caller.filter(|c| c.starts_with("S-1-5-21-")) else {
        return Ok("Run 'paladin lock' from your own account, so I know which account to lock.".into());
    };
    if !system::is_admin(sid)? {
        return Ok("That account is not an administrator, nothing to lock.".into());
    }
    if system::hidden_admin_sid()?.as_deref() == Some(sid) {
        return Ok("That's the hidden admin itself.".into());
    }
    let pw = secrets::get("admin")?.ok_or_else(|| anyhow!("no hidden admin yet"))?;
    if !system::admin_password_works(&pw)? {
        return Ok("The hidden admin's password check failed, so I didn't lock. Nothing changed.".into());
    }
    system::remove_admin(sid)?;
    system::recovery(false);
    s.admin_baseline = system::admin_members().unwrap_or_default();
    s.mode = Mode::User;
    s.lock_sid = sid.to_string();
    s.lock_at = now;
    // Windows keeps the old admin rights in the open session until it ends, so it ends shortly.
    let who = sid.to_string();
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(60));
        if let Err(e) = system::sign_out(&who) {
            crate::service::tick::log(&format!("signing out after the lock failed: {e:#}"));
        }
    });
    Ok(format!(
        "Locked: your account is a standard user now. Windows signs you out in one minute, so save your work. Paladin does admin jobs for you (installs, updates), and the admin password comes out after the time lock ({}).",
        left(s.delay())
    ))
}

/// A rule made after an unblock or unlock request still holds: the request waits the rule from when it was
/// asked, and a never rule drops it. Returns what to say, or None when the request may run.
fn held_by_rule(s: &mut State, r: &crate::service::state::Request, now: i64) -> Option<String> {
    let kind = match r.kind {
        Kind::Unblock => "site",
        Kind::App => "app",
        _ => return None,
    };
    if let Some(no) = never_by_rule(s, kind, &r.arg) {
        s.take(r.id);
        return Some(no);
    }
    let wait = wait_for(s, kind, &r.arg);
    if r.created + wait <= now {
        return None;
    }
    if let Some(x) = s.requests.iter_mut().find(|x| x.id == r.id) {
        x.wait = x.wait.max(wait);
    }
    Some(format!("Not yet: your own rule for {} makes it wait longer. Ready in {}.", r.arg, left(r.created + wait - now)))
}

fn go(ctx: &mut Ctx, arg: &str) -> Result<String> {
    let now = ctx.now;
    let s = &mut *ctx.state;
    let id: u32 = arg.parse().map_err(|_| anyhow!("Give the request number, like 'paladin go 3'."))?;
    let Some(r) = s.requests.iter().find(|r| r.id == id).cloned() else {
        return Ok(format!("No request {id}."));
    };
    if r.kind == Kind::Admin {
        return Ok("Use 'paladin admin reveal' for that one.".into());
    }
    if let Some(msg) = held_by_rule(s, &r, now) {
        return Ok(msg);
    }
    if r.ready_at() > now {
        return Ok(format!("Not yet. Ready in {}.", left(r.ready_at() - now)));
    }
    s.take(id);
    let result = run_matured(ctx, &r);
    if result.is_err() {
        ctx.state.requests.push(r);
    }
    result
}

fn run_matured(ctx: &mut Ctx, r: &crate::service::state::Request) -> Result<String> {
    let now = ctx.now;
    let s = &mut *ctx.state;
    Ok(match r.kind {
        Kind::Unblock => {
            let msg = unblock(s, &r.arg, true, now)?;
            if msg.starts_with("Unblocked") {
                // Opened after the wait, so the rule's block is no longer put back.
                s.rule_blocked_sites.retain(|h| *h != r.arg);
            }
            remember_unblock(s, ctx.shared, &r.arg, &msg);
            msg
        }
        Kind::Install | Kind::Upgrade => {
            let verb = if r.kind == Kind::Install { "install" } else { "upgrade" };
            ctx.job = Some(Job::Winget { verb, id: r.arg.clone(), request: Some(r.clone()) });
            String::new()
        }
        Kind::App => {
            s.locked_apps.retain(|a| !a.eq_ignore_ascii_case(&r.arg));
            // Unlocked after the wait, it's no longer the rule's: a later lock by hand stays when the rule goes.
            s.rule_locked_apps.retain(|a| !a.eq_ignore_ascii_case(&r.arg));
            // During a pass the name blocks were saved to come back afterwards; this one mustn't.
            s.off_ifeo.retain(|n| !n.eq_ignore_ascii_case(&r.arg));
            if r.arg.to_ascii_lowercase().ends_with(".exe") && !system::BROWSERS.contains(&r.arg.to_ascii_lowercase().as_str()) {
                system::ifeo_unblock(&r.arg.to_ascii_lowercase())?;
            }
            apply_app_locks(s)?;
            format!("{} can run again.", r.arg)
        }
        Kind::Pause => {
            s.paused = true;
            ctx.shared.off.store(true, std::sync::atomic::Ordering::Relaxed);
"Paused: everything switches off within a minute and stays off until you press Resume Paladin. On a locked account, 'paladin admin show' gives the admin password until then.".into()
        }
        Kind::Retire => {
            ctx.job = Some(Job::Retire { request: Some(r.clone()) });
            String::new()
        }
        Kind::Setting => {
            if let Some((name, value)) = r.arg.split_once('=') {
                if let Some((setting, v)) = value.parse::<i64>().ok().and_then(|v| passes::Setting::read(name, v)) {
                    setting.put(s, v);
                }
            }
            format!("Applied: {}.", r.arg)
        }
        Kind::Admin => "Use 'paladin admin reveal' for that one.".into(),
        Kind::Pair => {
            s.pair_until = now + 3600;
            "Pairing is open for the next hour. Press Pair a phone again.".into()
        }
        Kind::Command => {
            ctx.job = Some(Job::Command { request: r.clone() });
            String::new()
        }
        Kind::File => {
            ctx.job = Some(Job::RunFile { request: r.clone() });
            String::new()
        }
        // Partner emails are gone; a request saved before then ends quietly.
        Kind::Partner => "Partner emails are no longer part of Paladin.".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_app_rule_word_locks_its_program_too() {
        assert_eq!(rule_app_names("snapchat"), vec!["snapchat".to_string(), "snapchat.exe".to_string()]);
        assert_eq!(rule_app_names("game.exe"), vec!["game.exe".to_string()]);
        assert_eq!(rule_app_names("Snapchat Desktop"), vec!["Snapchat Desktop".to_string()]);
    }

    #[test]
    fn winget_runs_as_a_job_outside_the_lock() {
        let mut state = State::default();
        let shared = Shared::new(&[]);
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now: 1_800_000_000, job: None };
        assert_eq!(handle(&mut ctx, "install", "Mozilla.Firefox"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Check { verb: "install", .. })));
        assert_eq!(handle(&mut ctx, "uninstall", "Some.App"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Winget { verb: "uninstall", .. })));
        assert!(handle(&mut ctx, "uninstall", "AdGuard.AdGuardHome").starts_with("No."));
        assert!(handle(&mut ctx, "install", "bad id;rm").contains("not a winget package id"));
        assert!(ctx.job.is_none());
    }

    #[test]
    fn package_words_reads_winget_show() {
        let show = "Found Cloudflare WARP [Cloudflare.Warp]\nVersion: 1\nTags:\n  vpn\n  privacy\nInstaller:\n";
        let w = package_words("Cloudflare.Warp", show);
        assert!(w.contains("Cloudflare WARP") && w.contains("vpn"));
        assert!(rules::is_bypass_package(&w));
    }

    #[test]
    fn package_words_read_publisher_and_description() {
        let show = "Found Some Tool [Some.Tool]\nVersion: 1\nPublisher: Acme\nDescription: Browse privately through a secure tunnel\nTags:\n  network\n";
        assert!(rules::is_bypass_package(&package_words("Some.Tool", show)));
    }

    #[test]
    fn winget_search_tables_are_read() {
        let text = "   - \r   \\ \r\nName                    Id                         Version      Match        Source\n----------------------------------------------------------------------------------\nSteam                   Valve.Steam                2.10.91.91   Moniker: steam winget\nProtonVPN               Proton.ProtonVPN           3.2.11                    winget\n";
        let r = parse_search(text);
        assert_eq!(r.len(), 2, "{r:?}");
        assert_eq!(r[0]["id"], "Valve.Steam");
        assert_eq!(r[0]["name"], "Steam");
        assert_eq!(r[0]["version"], "2.10.91.91");
        assert_eq!(r[0]["waits"], false);
        assert_eq!(r[1]["waits"], true);
    }

    #[test]
    fn admin_commands_wait_the_lock_or_never_run() {
        let mut state = State { settled: true, ..State::default() };
        let shared = Shared::new(&[]);
        let now = 1_800_000_000;
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now, job: None };
        assert!(handle(&mut ctx, "admin-run", "sc stop Paladin").starts_with("No."));
        assert!(ctx.state.requests.is_empty() && ctx.job.is_none());
        // Windows' own repair tools wait like anything else: one rule, no list.
        for t in ["sfc /scannow", "net user x /add"] {
            assert!(handle(&mut ctx, "admin-run", t).contains("is waiting"), "{t}");
        }
        assert!(ctx.job.is_none());
        let r = &ctx.state.requests[0];
        assert!(r.kind == Kind::Command && r.wait == ctx.state.delay(), "the time lock, not a day at least");
    }

    #[test]
    fn before_settling_in_requests_run_at_once() {
        let mut state = State::default();
        let shared = Shared::new(&[]);
        let now = 1_800_000_000;
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now, job: None };
        assert_eq!(ctx.state.delay(), 0);
        // A command that makes a request goes straight to its job, with nothing left waiting.
        assert_eq!(handle(&mut ctx, "admin-run", "sfc /scannow"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Command { .. })));
        assert!(ctx.state.requests.is_empty());
        // Naming Paladin still never runs.
        assert!(handle(&mut ctx, "admin-run", "sc stop Paladin").starts_with("No."));
        // The admin password and removing Paladin are ready at once too.
        ctx.state.mode = Mode::User;
        assert!(handle(&mut ctx, "admin-request", "").contains("waiting"));
        assert!(ctx.state.requests.iter().any(|r| r.kind == Kind::Admin && r.ready_at() <= now));
        // Removing asks for a second yes, then runs at once.
        assert!(handle(&mut ctx, "retire", "").contains("retire confirm"));
        assert_eq!(handle(&mut ctx, "retire", "confirm"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Retire { request: None })));
        // Pause and pass switch this PC off at once, and resume turns it back on.
        assert!(handle(&mut ctx, "pass", "").starts_with("Paused on this PC"));
        assert!(ctx.state.protection_off(now) && !ctx.state.paused);
        assert!(handle(&mut ctx, "resume", "").starts_with("Resumed"));
        assert!(!ctx.state.protection_off(now));
        handle(&mut ctx, "pause", "");
        // Settling in starts the waits, for what's already there too, and can't be undone.
        assert!(handle(&mut ctx, "settled", "").starts_with("Settled in."));
        assert!(ctx.state.delay() > 0 && ctx.state.requests.iter().all(|r| r.ready_at() > now));
        assert!(!ctx.state.protection_off(now), "settling in ends a PC pause");
        // Once settled in, Remove works only while paused.
        assert!(handle(&mut ctx, "retire", "confirm").starts_with("Removing Paladin works while it's paused"));
        ctx.state.paused = true;
        assert_eq!(handle(&mut ctx, "retire", "confirm"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Retire { request: None })));
        ctx.state.paused = false;
        assert!(handle(&mut ctx, "settled", "").starts_with("Already"));
        assert!(handle(&mut ctx, "admin-run", "sfc /scannow").contains("is waiting"));
        assert!(ctx.job.is_none());
    }

    #[test]
    fn file_installs_wait_and_never_run_at_once() {
        let mut state = State::default();
        let shared = Shared::new(&[]);
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now: 1_800_000_000, job: None };
        assert_eq!(handle(&mut ctx, "install-file", r"C:\x\setup.exe"), "");
        assert!(matches!(ctx.job.take(), Some(Job::Hold { .. })));
        let (r, fresh) = ctx.state.request_file("setup.exe", &"a".repeat(64), 3600, 1_800_000_000);
        assert!(fresh && r.kind == Kind::File && r.arg == "setup.exe");
        let (again, fresh2) = ctx.state.request_file("other-name.exe", &"a".repeat(64), 3600, 1_800_000_500);
        assert!(!fresh2 && again.id == r.id);
        assert!(handle(&mut ctx, "go", &r.id.to_string()).starts_with("Not yet"));
        ctx.now += 3600;
        assert_eq!(handle(&mut ctx, "go", &r.id.to_string()), "");
        assert!(matches!(ctx.job.take(), Some(Job::RunFile { .. })));
    }

    #[test]
    fn kept_app_rules_name_their_programs_and_never_windows_ones() {
        let mut s = State::default();
        for r in ["app:snapchat", "app:Discord.exe", "app:powershell", "site:example.com"] {
            s.kept_rules.insert(r.into());
        }
        assert_eq!(kept_app_names(&s), vec!["discord.exe", "snapchat.exe"]);
    }

    #[test]
    fn own_rules_cover_subdomains_and_app_names() {
        let mut s = State { settled: true, ..State::default() };
        s.custom_rules.insert("site:example.com".into(), 168);
        s.custom_rules.insert("app:snapchat".into(), 24);
        s.custom_rules.insert("app:snap".into(), 48);
        s.custom_rules.insert("site:bad.net".into(), paladin_core::rules::RULE_NEVER);
        assert_eq!(rule_hours(&s, "site", "example.com"), 168);
        assert_eq!(rule_hours(&s, "site", "Www.Example.com"), 168);
        assert_eq!(rule_hours(&s, "site", "notexample.com"), 0);
        assert_eq!(rule_hours(&s, "site", "snapchat"), 0);
        assert_eq!(rule_hours(&s, "app", "Snapchat.exe"), 48);
        assert_eq!(wait_for(&s, "site", "a.example.com"), 168 * 3600);
        // The time lock stays the floor.
        s.settings.delay_minutes = 200 * 60;
        assert_eq!(wait_for(&s, "site", "example.com"), 200 * 3600);
        assert!(never_by_rule(&s, "site", "x.bad.net").is_some());
        assert!(never_by_rule(&s, "site", "example.com").is_none());
    }

    #[test]
    fn unlocking_an_app_waits_its_rule_and_a_later_rule_still_holds() {
        let mut state = State::default();
        state.settled = true;
        state.locked_apps = vec!["game.exe".into(), "snapchat.exe".into(), "bad.exe".into()];
        state.custom_rules.insert("app:snapchat".into(), 168);
        state.custom_rules.insert("app:bad".into(), paladin_core::rules::RULE_NEVER);
        let shared = Shared::new(&[]);
        let now = 1_800_000_000;
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now, job: None };
        assert!(handle(&mut ctx, "unlock-app", "snapchat.exe").contains("Ready in 7d"));
        assert!(handle(&mut ctx, "unlock-app", "bad.exe").starts_with("No. Your own rule"));
        // game.exe waits the 2-hour lock, then a week rule arrives from the phone before 'go'.
        handle(&mut ctx, "unlock-app", "game.exe");
        let id = ctx.state.requests.iter().find(|r| r.arg == "game.exe").unwrap().id;
        ctx.state.custom_rules.insert("app:game".into(), 168);
        ctx.now += 3 * 3600;
        assert!(handle(&mut ctx, "go", &id.to_string()).starts_with("Not yet: your own rule"));
        assert_eq!(ctx.state.requests.iter().find(|r| r.id == id).unwrap().wait, 168 * 3600);
        // A never rule drops the request.
        ctx.state.custom_rules.insert("app:game".into(), paladin_core::rules::RULE_NEVER);
        assert!(handle(&mut ctx, "go", &id.to_string()).starts_with("No. Your own rule"));
        assert!(!ctx.state.requests.iter().any(|r| r.id == id));
    }

    #[test]
    fn a_site_with_a_rule_is_no_work_exception() {
        let mut state = State::default();
        state.custom_rules.insert("site:example.com".into(), 24);
        let shared = Shared::new(&[]);
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: true, caller_exe: None, now: 1_800_000_000, job: None };
        assert!(handle(&mut ctx, "allow-now", "example.com").contains("can't be a work exception"));
    }

    #[test]
    fn rules_list_reads_well() {
        let mut v = paladin_core::fold(&[], 0);
        assert!(crate::service::group::list_rules(&v).starts_with("No rules"));
        v.settings.rules.insert("app:snapchat".into(), 168);
        v.settings.rules.insert("site:example.com".into(), paladin_core::rules::RULE_NEVER);
        assert_eq!(crate::service::group::list_rules(&v), "app snapchat: unblocking waits 7 days\nsite example.com: never unblocks");
    }

    #[test]
    fn unblocks_wait_unless_nothing_flags_them() {
        use crate::filter::agh::Hits;
        let none = Hits::default();
        assert!(unblock_wait_reason(Verdict::Clean, &none).is_none());
        assert!(unblock_wait_reason(Verdict::Flagged, &none).is_some());
        assert!(unblock_wait_reason(Verdict::Unknown, &none).is_some());
        for h in [Hits { bypass: true, ..Default::default() }, Hits { adult_list: true, ..Default::default() }, Hits { user: true, ..Default::default() }] {
            assert!(unblock_wait_reason(Verdict::Clean, &h).is_some(), "{h:?}");
        }
    }

    #[test]
    fn a_ready_remove_needs_a_second_yes() {
        let mut state = State::default();
        let (r, _) = state.request(Kind::Retire, "", 3600, 0);
        let (u, _) = state.request(Kind::App, "game.exe", 3600, 0);
        let shared = Shared::new(&[]);
        let mut ctx = Ctx { state: &mut state, group: None, shared: &shared, caller: None, elevated: false, caller_exe: None, now: 3600, job: None };
        let first = handle(&mut ctx, "go", &r.id.to_string());
        assert!(first.contains("for good") && first.contains("confirm"), "{first}");
        assert!(ctx.state.requests.iter().any(|x| x.id == r.id));
        assert!(needs_confirm(&ctx, &u.id.to_string()).is_none());
        ctx.now = 3600 + 2 * DAY;
        assert!(handle(&mut ctx, "go", &format!("{} confirm", r.id)).starts_with("No request"));
    }

    #[test]
    fn site_names_are_strict() {
        assert_eq!(host_arg("HTTPS://Example.com/path").unwrap(), "example.com");
        assert!(host_arg("@@||x.com^").is_err());
    }

    #[test]
    fn windows_and_paladin_stay_unlockable() {
        assert!(protected_app("powershell.exe").is_some());
        assert!(protected_app("PowerShell.EXE").is_some());
        assert!(protected_app("notepad.exe").is_some());
        assert!(protected_app("Microsoft Edge").is_some());
        assert!(protected_app("Windows Security").is_some());
        assert!(protected_app("paladin.exe").is_some());
        assert!(protected_app("someGame.exe").is_none());
        assert!(protected_app("Telegram Desktop").is_none());
    }

    #[test]
    fn lock_app_refuses_odd_names() {
        let mut s = State::default();
        for bad in ["x\u{2019});calc;(@(\u{2019}", "a/b.exe", "ab", "x'y.exe"] {
            assert!(lock_app(&mut s, bad).unwrap().starts_with("Give an exe name"), "{bad}");
        }
        assert!(s.locked_apps.is_empty());
    }

    #[test]
    fn status_reads() {
        let s = State::default();
        let text = status(&s, None, 0, 1_800_000_000);
        assert!(text.contains("Setup isn't finished"));
        assert!(text.contains("4 of 4 passes"));
    }
}
