//! Paladin's installer: one file to download and double-click. It carries paladin.exe and paladin-app.exe,
//! asks Windows for admin rights once, installs, and opens Paladin. `paladin-setup.exe /S` installs with no
//! window (for winget and tests). Built by `scripts/build-setup.sh`, after the two programs it carries.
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

#[derive(Default)]
struct State {
    busy: bool,
    /// Ok(true) when an installed Paladin was updated.
    done: Option<Result<bool, String>>,
    stage: (u32, u32),
    label: String,
    stage_started: Option<std::time::Instant>,
}

struct Setup {
    state: Arc<Mutex<State>>,
    logo: TextureHandle,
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
                    ui.label(t("Paladin is installed", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, "Protection is on. Open Paladin to finish setup: it walks you through the rest.", 15.0);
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
                None => {
                    ui.label(t("Install Paladin", 24.0, "x", p.ink));
                    ui.add_space(8.0);
                    note(ui, &p, "Paladin blocks adult content on this computer. It works offline and never records what you visit. Protection turns on as soon as it's installed.", 15.0);
                    ui.add_space(24.0);
                    if busy {
                        progress(ui, &p, bar, 8.0);
                        ui.add_space(12.0);
                        let label = if label.is_empty() { "Getting ready" } else { label.as_str() };
                        note(ui, &p, &format!("{label}…"), 15.0);
                        ctx.request_repaint_after(std::time::Duration::from_millis(50));
                    } else if wide(ui, &p, "Install", Kind::Primary) {
                        self.state.lock().unwrap().busy = true;
                        let (st, ctx) = (self.state.clone(), ctx.clone());
                        std::thread::spawn(move || {
                            let r = install(Some(st.clone())).map_err(|e| format!("{e:#}"));
                            let mut s = st.lock().unwrap();
                            s.busy = false;
                            s.done = Some(r);
                            ctx.request_repaint();
                        });
                    }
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
            .with_inner_size([480.0, 400.0])
            .with_resizable(false)
            .with_icon(egui::IconData { rgba: include_bytes!("../../../assets/icon64.rgba").to_vec(), width: 64, height: 64 }),
        ..Default::default()
    };
    let r = eframe::run_native(
        "Paladin setup",
        options,
        Box::new(|cc| {
            style(&cc.egui_ctx);
            Ok(Box::new(Setup {
                state: Arc::new(Mutex::new(State::default())),
                logo: texture(&cc.egui_ctx, "logo112", 112, include_bytes!("../../../assets/logo112.rgba")),
            }))
        }),
    );
    if r.is_ok() { std::process::ExitCode::SUCCESS } else { std::process::ExitCode::FAILURE }
}
