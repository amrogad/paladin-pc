//! Paladin's installer: one file to download and double-click. It carries paladin.exe and paladin-app.exe,
//! asks Windows for admin rights once, shows the tour (how Paladin works, the standard account, the time lock,
//! your browser, what Paladin locks), then installs with those choices and opens Paladin. An update skips the
//! tour. `paladin-setup.exe /S` installs with the defaults and no window (for winget and tests). Built by
//! `scripts/build-setup.sh`, after the two programs it carries.
#![windows_subsystem = "windows"]

use std::path::Path;
use std::sync::{Arc, Mutex};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, FontId, Layout, Margin, Mesh, Pos2, Rect,
    Response, RichText, Sense, Shadow, Stroke, TextureHandle, TextureOptions, Theme, Ui, Vec2,
};

#[allow(dead_code, unused_imports)]
#[path = "../paladin-app/theme.rs"]
mod theme;
#[allow(dead_code, unused_imports)]
#[path = "../paladin-app/widgets.rs"]
mod widgets;

use theme::*;
use widgets::*;

const SERVICE_EXE: &[u8] = include_bytes!(concat!(env!("PALADIN_PAYLOAD"), "/paladin.exe"));
const APP_EXE: &[u8] = include_bytes!(concat!(env!("PALADIN_PAYLOAD"), "/paladin-app.exe"));

fn is_admin() -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
    use windows_sys::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut e = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(token, TokenElevation, &mut e as *mut _ as _, std::mem::size_of::<TOKEN_ELEVATION>() as u32, &mut len);
        CloseHandle(token);
        ok != 0 && e.TokenIsElevated != 0
    }
}

/// Starts this installer again with admin rights (Windows asks the person). False if they said no.
fn elevate(args: &str) -> bool {
    use windows_sys::Win32::UI::Shell::ShellExecuteW;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let Ok(me) = std::env::current_exe() else { return false };
    let (verb, file, params) = (wide("runas"), wide(&me.display().to_string()), wide(args));
    let r = unsafe { ShellExecuteW(std::ptr::null_mut(), verb.as_ptr(), file.as_ptr(), params.as_ptr(), std::ptr::null(), SW_SHOWNORMAL) };
    r as usize > 32
}

/// Closes Paladin's window wherever it's open, so the new one can take its place. True when one was open.
fn close_app() -> bool {
    let open = paladin::system::run_for("tasklist.exe", &["/FI", "IMAGENAME eq paladin-app.exe", "/NH"], 30)
        .is_ok_and(|(_, out)| out.to_ascii_lowercase().contains("paladin-app.exe"));
    if open {
        let _ = paladin::system::run_for("taskkill.exe", &["/IM", "paladin-app.exe", "/F"], 30);
    }
    open
}

/// Writes the two programs into a folder only administrators can change, runs setup, and tidies up. Each
/// "[n/6] what" line setup prints moves `progress` on. An update closes the open window first and opens the
/// new one after; the answer says whether that happened.
fn install(progress: Option<Arc<Mutex<State>>>) -> anyhow::Result<bool> {
    let dir = paladin::system::setup::install_dir();
    let updating = dir.join("paladin.exe").exists();
    let was_open = close_app();
    let staging = dir.join("setup-files");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging)?;
    let service = staging.join("paladin.exe");
    std::fs::write(&service, SERVICE_EXE)?;
    std::fs::write(staging.join("paladin-app.exe"), APP_EXE)?;
    let r = paladin::system::run_watching(&service.display().to_string(), &["setup"], 10 * 60, move |line| {
        if let (Some(p), Some((n, total, what))) = (&progress, parse_step(line)) {
            let mut s = p.lock().unwrap();
            s.stage = (n, total);
            s.label = what.to_string();
            s.stage_started = Some(std::time::Instant::now());
        }
    });
    let _ = std::fs::remove_dir_all(&staging);
    let (code, out) = r?;
    let out = out.lines().filter(|l| parse_step(l).is_none()).collect::<Vec<_>>().join("\n").trim().to_string();
    if code != 0 {
        if was_open {
            open_app(&dir);
        }
        anyhow::bail!("{}", if out.is_empty() { format!("setup stopped with code {code}") } else { out });
    }
    if was_open {
        open_app(&dir);
    }
    Ok(updating)
}

fn parse_step(line: &str) -> Option<(u32, u32, &str)> {
    let (count, what) = line.strip_prefix('[')?.split_once("] ")?;
    let (n, total) = count.split_once('/')?;
    Some((n.parse().ok()?, total.parse().ok()?, what))
}

/// How full the bar is: writing the files is the first sliver, then each setup stage gets an equal share and
/// creeps toward its end while it runs, so the bar never sits still and never claims a stage that isn't done.
fn fraction(s: &State) -> f32 {
    const FILES: f32 = 0.06;
    let (n, total) = s.stage;
    if total == 0 {
        return FILES * 0.5;
    }
    let share = (1.0 - FILES) / total as f32;
    let start = FILES + share * (n.saturating_sub(1)) as f32;
    let t = s.stage_started.map_or(0.0, |t| t.elapsed().as_secs_f32());
    start + share * 0.9 * (1.0 - (-t / 6.0).exp())
}

/// Opens Paladin as the person, not as admin: Explorer starts what it's handed with the person's own rights.
fn open_app(dir: &Path) {
    let _ = std::process::Command::new("explorer.exe").arg(dir.join("paladin-app.exe")).spawn();
}

/// The time locks the tour offers, in minutes. Until the person starts the lock in Paladin, nothing waits.
const LOCKS: [(&str, i64); 4] = [("2 hours", 120), ("1 day", 24 * 60), ("3 days", 3 * 24 * 60), ("1 week", 7 * 24 * 60)];
const TOUR_PAGES: usize = 5;

/// A browser on this PC that Paladin would lock: its name, its program, and whether it stays locked.
struct Browser {
    label: String,
    path: String,
    locked: bool,
}

/// The tour's choices, applied right after installing. Nothing is protected before then, so they apply at once.
fn apply_choices(lock_minutes: i64, allow: &[String]) -> Vec<String> {
    use paladin::service::ipc;
    let mut problems = Vec::new();
    // The service may take a moment to answer after it starts.
    let ask = |cmd: &str, arg: &str| {
        let mut last = String::new();
        for _ in 0..20 {
            match ipc::ask(cmd, arg) {
                // The service answered but couldn't do it: asking again won't help.
                Ok(reply) if reply.starts_with("That didn't work") => return Err(reply),
                Ok(reply) => return Ok(reply),
                Err(e) => last = format!("{e:#}"),
            }
            std::thread::sleep(std::time::Duration::from_millis(500));
        }
        Err(last)
    };
    if let Err(e) = ask("set", &format!("delay-minutes {lock_minutes}")) {
        problems.push(format!("The time lock wasn't set ({e}). Set it under Rules."));
    }
    for path in allow {
        if let Err(e) = ask("allow-file", path) {
            problems.push(format!("{path} wasn't allowed ({e}). Allow it under Settings, Show the tour."));
        }
    }
    problems
}

#[derive(Default)]
struct State {
    busy: bool,
    /// Said after installing when a choice from the tour didn't take.
    problems: Vec<String>,
    /// Ok(true) when an installed Paladin was updated.
    done: Option<Result<bool, String>>,
    stage: (u32, u32),
    label: String,
    stage_started: Option<std::time::Instant>,
}

struct Setup {
    state: Arc<Mutex<State>>,
    logo: TextureHandle,
    /// An installed Paladin is being updated: no tour.
    updating: bool,
    page: usize,
    lock: usize,
    /// None while the browsers on this PC are being read.
    browsers: Arc<Mutex<Option<Vec<Browser>>>>,
}

impl Setup {
    fn start_install(&mut self, ctx: &egui::Context) {
        self.state.lock().unwrap().busy = true;
        let lock_minutes = LOCKS[self.lock].1;
        let allow: Vec<String> =
            if self.updating { Vec::new() } else { self.browsers.lock().unwrap().iter().flatten().filter(|b| !b.locked).map(|b| b.path.clone()).collect() };
        let (st, ctx, updating) = (self.state.clone(), ctx.clone(), self.updating);
        std::thread::spawn(move || {
            let r = install(Some(st.clone())).map_err(|e| format!("{e:#}"));
            let problems = if r.is_ok() && !updating { apply_choices(lock_minutes, &allow) } else { Vec::new() };
            let mut s = st.lock().unwrap();
            s.busy = false;
            s.problems = problems;
            s.done = Some(r);
            ctx.request_repaint();
        });
    }

    /// One tour page; returns its main button's label.
    fn tour_page(&mut self, ui: &mut Ui, p: &Palette) -> &'static str {
        let head = |ui: &mut Ui, text: &str| {
            ui.label(t(text, 24.0, "x", p.ink));
            ui.add_space(8.0);
        };
        let points = |ui: &mut Ui, items: &[(&str, &str)]| {
            card(ui, p, |ui| {
                for (h, text) in items {
                    ui.label(t(*h, 15.5, "semi", p.ink));
                    ui.add_space(4.0);
                    note(ui, p, text, 14.0);
                    ui.add_space(10.0);
                }
            });
        };
        match self.page {
            0 => {
                head(ui, "Install Paladin");
                note(ui, p, "Paladin blocks adult content on this computer. It works offline, with no account and no ads, and it never records what you visit.", 15.0);
                ui.add_space(16.0);
                points(ui, &[
                    ("Tighten now, loosen later", "Blocking more applies at once. Anything that loosens Paladin waits your time lock first, so a weak moment passes before it takes effect."),
                    ("A way out that respects you", "Pause Paladin, which waits the time lock, then uninstall it from Windows Settings like any app."),
                ]);
                "Get started"
            }
            1 => {
                head(ui, "Your account becomes a standard user");
                note(ui, p, "That's what makes Paladin hold: an administrator could switch it off in a weak moment. Paladin does it with one button when it opens.", 15.0);
                ui.add_space(16.0);
                points(ui, &[
                    ("What stays the same", "Your files, apps, games and settings. Windows updates keep working."),
                    ("Getting admin back", "Ask for the admin password in Paladin. It comes out after the time lock, never before."),
                ]);
                "Continue"
            }
            2 => {
                head(ui, "Time lock");
                note(ui, p, "Anything that loosens Paladin waits this long. It starts when you press Start my time lock in Paladin, so you can settle in first. You can raise it any time.", 15.0);
                ui.add_space(16.0);
                ui.horizontal_wrapped(|ui| {
                    ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                    for (i, (label, _)) in LOCKS.iter().enumerate() {
                        let kind = if self.lock == i { Kind::Primary } else { Kind::Secondary };
                        if button(ui, p, label, kind, Vec2::new(96.0, 44.0), 12, 15.0).clicked() {
                            self.lock = i;
                        }
                    }
                });
                "Continue"
            }
            3 => {
                head(ui, "Your browser");
                note(ui, p, "Paladin works in Microsoft Edge. It filters every page there, and private windows stay off.", 15.0);
                ui.add_space(16.0);
                points(ui, &[
                    ("Other browsers", "They can't run while Paladin is on, so the filter can't be skipped. The next step shows the ones on this PC."),
                    ("Allowing one", "An allowed browser still goes through Paladin's site filter."),
                ]);
                "Continue"
            }
            _ => {
                head(ui, "What Paladin locks");
                note(ui, p, "The other browsers on this PC. Untick one you need and it stays usable. Later, allowing one waits your time lock.", 15.0);
                ui.add_space(16.0);
                let mut list = self.browsers.lock().unwrap();
                match list.as_mut() {
                    None => note(ui, p, "Looking for browsers…", 14.5),
                    Some(found) if found.is_empty() => note(ui, p, "No other browsers on this PC.", 14.5),
                    Some(found) => card(ui, p, |ui| {
                        for (i, b) in found.iter_mut().enumerate() {
                            if i > 0 {
                                divider(ui, p, 8.0);
                            }
                            row(ui, p, &b.label, Some(if b.locked { "Locked" } else { "Stays usable" }), 60.0, |ui| {
                                if switch(ui, p, b.locked).clicked() {
                                    b.locked = !b.locked;
                                }
                            });
                        }
                    }),
                }
                "Install"
            }
        }
    }
}

impl eframe::App for Setup {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = palette(ctx.theme());
        ui.painter().rect_filled(ui.max_rect(), 0.0, p.page);
        let (busy, done, bar, label) = {
            let s = self.state.lock().unwrap();
            (s.busy, s.done.clone(), fraction(&s), s.label.clone())
        };
        egui::Frame::new().inner_margin(Margin::same(28)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            logo(ui, &self.logo, 48.0);
            ui.add_space(16.0);
            match done {
                Some(Ok(true)) => {
                    ui.label(t("Paladin is updated", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, "Your settings and rules stayed as they were.", 15.0);
                    ui.add_space(24.0);
                    if wide(ui, &p, "Done", Kind::Primary) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                Some(Ok(false)) => {
                    ui.label(t("Paladin is on", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, "One step left: Paladin opens and makes your account a standard user. Windows signs you out a minute after, so save your work first.", 15.0);
                    for problem in &self.state.lock().unwrap().problems {
                        ui.add_space(8.0);
                        note(ui, &p, problem, 14.0);
                    }
                    ui.add_space(24.0);
                    if wide(ui, &p, "Open Paladin", Kind::Primary) {
                        open_app(&paladin::system::setup::install_dir());
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                Some(Err(e)) => {
                    ui.label(t("Paladin didn't install", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, &e, 14.5);
                    ui.add_space(24.0);
                    if wide(ui, &p, "Close", Kind::Secondary) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                }
                None if busy => {
                    ui.label(t(if self.updating { "Updating Paladin" } else { "Installing Paladin" }, 24.0, "x", p.ink));
                    ui.add_space(24.0);
                    progress(ui, &p, bar, 8.0);
                    ui.add_space(12.0);
                    let label = if label.is_empty() { "Getting ready" } else { label.as_str() };
                    note(ui, &p, &format!("{label}…"), 15.0);
                    ctx.request_repaint_after(std::time::Duration::from_millis(50));
                }
                None if self.updating => {
                    ui.label(t("Update Paladin", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, "Your settings and rules stay as they are.", 15.0);
                    ui.add_space(24.0);
                    if wide(ui, &p, "Update", Kind::Primary) {
                        self.start_install(&ctx);
                    }
                }
                None => {
                    ui.label(t(format!("Step {} of {TOUR_PAGES}", self.page + 1), 14.0, "", p.soft));
                    ui.add_space(10.0);
                    let label = self.tour_page(ui, &p);
                    ui.add_space(20.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 10.0;
                        let w = (ui.available_width() - 10.0) / 2.0;
                        if self.page > 0 && button(ui, &p, "Back", Kind::Secondary, Vec2::new(w, 48.0), 14, 16.0).clicked() {
                            self.page -= 1;
                        }
                        let w = if self.page > 0 { w } else { ui.available_width() };
                        let ready = self.page + 1 < TOUR_PAGES || self.browsers.lock().unwrap().is_some();
                        if button(ui, &p, label, if ready { Kind::Primary } else { Kind::Secondary }, Vec2::new(w, 48.0), 14, 16.0).clicked() && ready {
                            if self.page + 1 < TOUR_PAGES {
                                self.page += 1;
                            } else {
                                self.start_install(&ctx);
                            }
                        }
                    });
                }
            }
        });
    }
}

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let silent = args.iter().any(|a| matches!(a.to_ascii_lowercase().as_str(), "/s" | "-s" | "--silent" | "setup"));
    if !is_admin() {
        // Windows asks for admin once; this copy ends and the one with admin rights carries on.
        return if elevate(&args.join(" ")) { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE };
    }
    if silent {
        return match install(None) {
            Ok(_) => std::process::ExitCode::SUCCESS,
            Err(_) => std::process::ExitCode::FAILURE,
        };
    }
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Paladin setup")
            .with_inner_size([520.0, 640.0])
            .with_resizable(false)
            .with_icon(egui::IconData { rgba: include_bytes!("../../../assets/icon64.rgba").to_vec(), width: 64, height: 64 }),
        ..Default::default()
    };
    let r = eframe::run_native(
        "Paladin setup",
        options,
        Box::new(|cc| {
            style(&cc.egui_ctx);
            let browsers: Arc<Mutex<Option<Vec<Browser>>>> = Arc::default();
            let (found, ctx) = (browsers.clone(), cc.egui_ctx.clone());
            std::thread::spawn(move || {
                let list = paladin::system::browsers_on_pc()
                    .into_iter()
                    .filter_map(|(label, exe)| {
                        let names = paladin::system::installer::app_names(&exe).unwrap_or_default();
                        paladin::service::handler::blocked_by_default(&names).then(|| Browser { label, path: exe.display().to_string(), locked: true })
                    })
                    .collect();
                *found.lock().unwrap() = Some(list);
                ctx.request_repaint();
            });
            Ok(Box::new(Setup {
                state: Arc::new(Mutex::new(State::default())),
                logo: texture(&cc.egui_ctx, "logo112", 112, include_bytes!("../../../assets/logo112.rgba")),
                updating: paladin::system::setup::install_dir().join("paladin.exe").exists(),
                page: 0,
                lock: 0,
                browsers,
            }))
        }),
    );
    if r.is_ok() { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE }
}
