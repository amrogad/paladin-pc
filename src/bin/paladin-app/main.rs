#![windows_subsystem = "windows"]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use eframe::egui::{
    self, Align, Align2, Color32, CornerRadius, CursorIcon, FontData, FontDefinitions, FontFamily, FontId, Layout, Margin, Mesh, Pos2, Rect,
    Response, RichText, Sense, Shadow, Stroke, TextureHandle, TextureOptions, Theme, Ui, Vec2,
};
use paladin::service::ipc;
use serde_json::Value;

mod installer;
mod theme;
mod widgets;

use installer::install_window;
use theme::*;
use widgets::*;


#[derive(Default)]
struct Shared {
    status: Option<Value>,
    message: String,
    busy: bool,
    /// An open locked note being read: its number and text. Gone when hidden or when the window closes.
    note_shown: Option<(u64, String)>,
}

/// The app search on the Sites and apps page.
#[derive(Default)]
struct Found {
    results: Vec<Value>,
    note: String,
    busy: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Screen {
    Home,
    Sites,
    Rules,
    Waiting,
    Settings,
}

const SCREENS: [(Screen, &str); 5] =
    [(Screen::Home, "Home"), (Screen::Sites, "Sites and apps"), (Screen::Rules, "Rules"), (Screen::Waiting, "Pending"), (Screen::Settings, "Settings")];

#[derive(Clone, Copy, PartialEq)]
enum Length {
    Pass,
    Lock,
}

impl Length {
    /// The setting it changes, its two units with their size in the setting's own unit, and the label.
    fn spec(self) -> (&'static str, &'static [(&'static str, i64)], &'static str, &'static str) {
        match self {
            Length::Pass => ("pass-minutes", &[("minutes", 1), ("hours", 60), ("days", 24 * 60)], "Pass length", "How long a pass lasts."),
            Length::Lock => ("delay-minutes", &[("instant", 0), ("minutes", 1), ("hours", 60), ("days", 24 * 60)], "Time lock", "How long looser changes wait."),
        }
    }
}

struct App {
    shared: Arc<Mutex<Shared>>,
    /// Started at sign-in: the window hides on its first frame and Paladin waits by the clock.
    start_hidden: u8,
    /// The icon next to the clock. Closing the window hides it there; Paladin itself keeps running either way.
    tray: Option<tray::Tray>,
    screen: Screen,
    /// What's typed in the pass-length and time-lock boxes, with the unit picked, until it's set.
    lengths: [(String, usize); 2],
    /// "Start my time lock" was pressed once and waits for the second, deliberate press.
    settle_asked: bool,
    /// The block form: app (0) or site (1), the name, and how long unblocking waits (0 = the time lock).
    rule_kind: usize,
    rule_name: String,
    rule_wait: usize,
    /// The new locked note form: its name, its text, and which wait is picked.
    note_title: String,
    note_text: String,
    note_wait: usize,
    /// A note waiting for its second "yes" to be deleted.
    note_delete: Option<u64>,
    app_query: String,
    found: Arc<Mutex<Found>>,
    /// A ready Remove or Pause waiting for its second "yes".
    confirming: Option<String>,
    /// The reasons typed in the tour or Settings, until they're saved.
    reasons: [String; 3],
    last_refresh: Instant,
    tour: Option<usize>,
    logo_small: TextureHandle,
    logo_big: TextureHandle,
    scroll_to: Option<f32>,
    #[cfg(debug_assertions)]
    shots: Option<shots::Shots>,
}

const TOUR_STEPS: usize = 6;

/// The tour shows once per Windows account. It's only a convenience, so a plain file is enough.
/// Shows each thing that happened by itself (a wait that ran out) as a notification, once, even when the
/// window is hidden. The last one shown is kept on disk, so a restart doesn't repeat them.
fn watch_notices() {
    let seen_file = tour_marker().with_file_name("notices-seen");
    std::thread::spawn(move || {
        let _ = tray::register_notifications();
        let mut seen: u64 = std::fs::read_to_string(&seen_file).ok().and_then(|t| t.trim().parse().ok()).unwrap_or(0);
        loop {
            let status: Option<Value> = ipc::ask("status-json", "").ok().and_then(|t| serde_json::from_str(&t).ok());
            if let Some(list) = status.as_ref().and_then(|s| s["notices"].as_array()) {
                for n in list {
                    let id = n["id"].as_u64().unwrap_or(0);
                    if id > seen && tray::notify(n["text"].as_str().unwrap_or("")) {
                        seen = id;
                        let _ = std::fs::create_dir_all(seen_file.parent().unwrap());
                        let _ = std::fs::write(&seen_file, seen.to_string());
                        std::thread::sleep(std::time::Duration::from_secs(5));
                    }
                }
            }
            std::thread::sleep(std::time::Duration::from_secs(20));
        }
    });
}

/// Uninstall from Apps & features: the same Remove as in the window, which works while Paladin is paused.
fn remove_from_windows() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONINFORMATION, MB_ICONWARNING, MB_YESNO};
    let wide = |s: &str| s.encode_utf16().chain(std::iter::once(0)).collect::<Vec<u16>>();
    let say = |text: &str, flags| unsafe { MessageBoxW(std::ptr::null_mut(), wide(text).as_ptr(), wide("Paladin").as_ptr(), flags) };
    let first = ipc::ask("retire", "").unwrap_or_else(|e| format!("Paladin's service isn't answering: {e}"));
    if !first.contains("retire confirm") {
        say(&first, MB_ICONINFORMATION);
        return;
    }
    if say("This removes Paladin from this PC for good. Are you sure?", MB_YESNO | MB_ICONWARNING) == IDYES {
        let done = ipc::ask("retire", "confirm").unwrap_or_else(|e| e.to_string());
        say(&done, MB_ICONINFORMATION);
    }
}

fn tour_marker() -> PathBuf {
    let base = std::env::var_os("APPDATA").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
    base.join("Paladin").join("tour-done")
}


impl App {
    fn new(cc: &eframe::CreationContext) -> App {
        let ctx = &cc.egui_ctx;
        style(ctx);
        let tour = match std::fs::read_to_string(tour_marker()) {
            Ok(text) => text.trim().strip_prefix("page ").and_then(|n| n.parse().ok()),
            Err(_) => Some(0),
        };
        paladin::partner::forget_old_key();
        let app_shared: Arc<Mutex<Shared>> = Arc::default();
        if std::env::args().any(|a| a == "--background") {
            if let Some(h) = tray::hwnd_of(cc) {
                tray::start_hidden(h);
            }
        }
        let tray = if std::env::var_os("PALADIN_SHOTS").is_some() || std::env::var_os("PALADIN_NO_TRAY").is_some() { None } else { tray::Tray::new(cc) };
        if tray.is_some() {
            watch_notices();
        }
        let app = App {
            start_hidden: if std::env::args().any(|a| a == "--background") { 3 } else { 0 },
            shared: app_shared,
            tray,
            screen: Screen::Home,
            lengths: Default::default(),
            settle_asked: false,
            rule_kind: 1,
            rule_name: String::new(),
            rule_wait: 0,
            note_title: String::new(),
            note_text: String::new(),
            note_wait: 2,
            note_delete: None,
            app_query: String::new(),
            found: Arc::default(),
            confirming: None,
            reasons: Default::default(),
            last_refresh: Instant::now(),
            tour,
            logo_small: texture(ctx, "logo60", 60, include_bytes!("../../../assets/logo60.rgba")),
            logo_big: texture(ctx, "logo112", 112, include_bytes!("../../../assets/logo112.rgba")),
            scroll_to: None,
            #[cfg(debug_assertions)]
            shots: shots::Shots::from_env(),
        };
        app.refresh(ctx);
        app
    }

    fn refresh(&self, ctx: &egui::Context) {
        let shared = self.shared.clone();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let status = ipc::ask("status-json", "").ok().and_then(|t| serde_json::from_str(&t).ok());
            let mut s = shared.lock().unwrap();
            if status.is_none() && s.message.is_empty() {
                s.message = "Paladin's service isn't running.".into();
            }
            s.status = status;
            ctx.request_repaint();
        });
    }

    fn send(&self, ctx: &egui::Context, cmd: &str, arg: &str) {
        let (shared, ctx2) = (self.shared.clone(), ctx.clone());
        let (cmd, arg) = (cmd.to_string(), arg.to_string());
        shared.lock().unwrap().busy = true;
        std::thread::spawn(move || {
            let reply = ipc::ask(&cmd, &arg).unwrap_or_else(|e| e.to_string());
            let status = ipc::ask("status-json", "").ok().and_then(|t| serde_json::from_str(&t).ok());
            let mut s = shared.lock().unwrap();
            s.message = reply;
            s.status = status;
            s.busy = false;
            ctx2.request_repaint();
        });
    }

    fn finish_tour(&mut self) {
        let marker = tour_marker();
        let _ = std::fs::create_dir_all(marker.parent().unwrap());
        let _ = std::fs::write(marker, "done");
        self.tour = None;
    }
}


// ---------- Screens ----------

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        #[cfg(debug_assertions)]
        self.shoot(&ctx);
        // eframe shows the window itself after its first frame, so the hide waits a couple of frames.
        if self.start_hidden > 0 {
            self.start_hidden -= 1;
            ctx.request_repaint();
        }
        if self.start_hidden == 1 {
            // Hidden through Windows only, the same as closing to the tray: egui keeps drawing, so the window
            // has its content the moment it's shown again.
            tray::hide_frame(frame);
        }
        if let Some(tray) = &self.tray {
            if ctx.input(|i| i.viewport().close_requested()) && !tray.quitting() {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                tray.hide();
            }
        }
        if self.last_refresh.elapsed() > Duration::from_secs(20) {
            self.last_refresh = Instant::now();
            self.refresh(&ctx);
        }
        ctx.request_repaint_after(Duration::from_secs(20));
        let p = palette(ctx.theme());
        let window = ui.max_rect();
        ui.painter().rect_filled(window, 0.0, p.page);
        let (status, message, busy) = {
            let s = self.shared.lock().unwrap();
            (s.status.clone(), s.message.clone(), s.busy)
        };
        let Some(st) = status else {
            if p.glow {
                glow(ui, window, 560.0, 300.0);
            }
            egui::Frame::new().inner_margin(Margin::same(24)).show(ui, |ui| {
                self.header(ui, &p);
                note(ui, &p, if message.is_empty() { "Connecting…" } else { &message }, 15.0);
            });
            return;
        };
        if let Some(page) = self.tour {
            if p.glow {
                glow(ui, window, 560.0, 300.0);
            }
            // The tour keeps the design's narrow column, centred in the window.
            let viewport_h = ui.available_height();
            egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
                egui::Frame::new().inner_margin(Margin { left: 28, right: 28, top: 16, bottom: 28 }).show(ui, |ui| {
                    centered(ui, 404.0, |ui| self.tour_page(ui, &ctx, &p, page, &st, viewport_h - 72.0));
                });
            });
            return;
        }

        egui::Panel::left("nav")
            .exact_size(212.0)
            .resizable(false)
            .show_separator_line(false)
            .frame(egui::Frame::new().fill(p.card).inner_margin(Margin { left: 14, right: 14, top: 16, bottom: 16 }))
            .show(ui, |ui| self.sidebar(ui, &p, &st));
        let content = ui.max_rect();
        ui.painter().line_segment([content.left_top(), content.left_bottom()], Stroke::new(1.0, p.border));
        if p.glow {
            glow(ui, content, 520.0, 260.0);
        }
        let mut area = egui::ScrollArea::vertical().auto_shrink([false, false]).id_salt(self.screen as u8);
        if let Some(y) = self.scroll_to {
            area = area.vertical_scroll_offset(y);
        }
        area.show(ui, |ui| {
            egui::Frame::new().inner_margin(Margin { left: 28, right: 28, top: 28, bottom: 28 }).show(ui, |ui| centered(ui, 540.0, |ui| {
                if busy || !message.is_empty() {
                    egui::Frame::new().fill(p.chip).corner_radius(14).inner_margin(Margin::symmetric(16, 12)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(t(if busy { "Working…" } else { &message }, 14.5, "", p.ink));
                    });
                    ui.add_space(16.0);
                }
                match self.screen {
                    Screen::Home => self.home(ui, &ctx, &p, &st),
                    Screen::Sites => self.sites(ui, &ctx, &p, &st),
                    Screen::Rules => {
                        card(ui, &p, |ui| self.rules(ui, &ctx, &p, &st));
                        self.notes_card(ui, &ctx, &p, &st);
                    }
                    Screen::Waiting => self.waiting_card(ui, &ctx, &p, &st),
                    Screen::Settings => self.settings(ui, &ctx, &p, &st),
                }
            }));
        });
    }
}

impl App {
    fn header(&self, ui: &mut Ui, p: &Palette) {
        ui.horizontal(|ui| {
            ui.set_height(48.0);
            ui.add_space(4.0);
            logo(ui, &self.logo_small, 30.0);
            ui.add_space(4.0);
            ui.label(t("Paladin", 22.0, "x", p.ink));
            ui.add_space(4.0);
            let text = ui.painter().layout_no_wrap("Beta".into(), FontId::new(12.0, FontFamily::Name("semi".into())), p.soft);
            let (rect, _) = ui.allocate_exact_size(text.size() + Vec2::new(16.0, 6.0), Sense::hover());
            ui.painter().rect_filled(rect, 8, p.chip);
            ui.painter().galley(rect.center() - text.size() / 2.0, text, p.soft);
        });
        ui.add_space(16.0);
    }

    fn sidebar(&mut self, ui: &mut Ui, p: &Palette, st: &Value) {
        self.header(ui, p);
        ui.add_space(4.0);
        let requests = st["requests"].as_array().map_or(0, |r| r.len());
        ui.spacing_mut().item_spacing.y = 4.0;
        for (screen, label) in SCREENS {
            let (rect, r) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 42.0), Sense::click());
            let selected = self.screen == screen;
            if selected {
                ui.painter().rect_filled(rect, 12, p.chip);
            } else if r.hovered() {
                ui.painter().rect_filled(rect, 12, p.chip.gamma_multiply(0.5));
            }
            let color = if selected { p.ink } else { p.soft };
            let weight = if selected { "bold" } else { "semi" };
            r.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, selected, label));
            focus_ring(ui, &r, rect, 12, p);
            ui.painter().text(rect.left_center() + Vec2::new(14.0, 0.0), Align2::LEFT_CENTER, label, FontId::new(15.5, FontFamily::Name(weight.into())), color);
            if screen == Screen::Waiting && requests > 0 {
                let c = Pos2::new(rect.right() - 22.0, rect.center().y);
                ui.painter().circle_filled(c, 10.0, p.primary);
                ui.painter().text(c, Align2::CENTER_CENTER, requests.to_string(), FontId::new(12.0, FontFamily::Name("bold".into())), Color32::WHITE);
            }
            hand(&r);
            if r.clicked() {
                self.screen = screen;
                self.scroll_to = None;
            }
        }
    }

    fn home(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        self.status_card(ui, ctx, p, st);
        let requests = st["requests"].as_array().cloned().unwrap_or_default();
        let ready = requests.iter().filter(|r| r["ready"].as_bool() == Some(true) && r["auto"].as_bool() != Some(true)).count();
        card(ui, p, |ui| {
            title(ui, p, "Pending changes");
            ui.add_space(4.0);
            let text = match (requests.len(), ready) {
                (0, _) => "Nothing is waiting.".to_string(),
                (n, 0) => format!("{n} change{} counting down.", if n == 1 { "" } else { "s" }),
                (n, r) => format!("{n} change{} waiting, {r} ready now.", if n == 1 { "" } else { "s" }),
            };
            note(ui, p, &text, 15.0);
            if !requests.is_empty() {
                ui.add_space(16.0);
                if wide(ui, p, "See pending changes", Kind::Secondary) {
                    self.screen = Screen::Waiting;
                }
            }
        });
    }

    fn sites(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        self.block_card(ui, ctx, p, st);
        self.install_card(ui, ctx, p);
    }

    /// Blocking an app or site, with how long unblocking it waits: the time lock, longer, or never. A longer
    /// wait is one of the person's own rules, listed below the form.
    fn block_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        const WAITS: [(&str, &str); 6] = [("Time lock", ""), ("1 day", "24"), ("3 days", "72"), ("1 week", "7d"), ("30 days", "30d"), ("Never", "never")];
        let rules = st["rules"].as_array().cloned().unwrap_or_default();
        let waiting: Vec<String> = st["requests"].as_array().into_iter().flatten().filter_map(|r| r["what"].as_str()).map(|w| w.to_lowercase()).collect();
        card(ui, p, |ui| {
            title(ui, p, "Block an app or site");
            ui.add_space(14.0);
            let site = self.rule_kind == 1;
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                for (i, label) in ["App", "Site"].iter().enumerate() {
                    let kind = if self.rule_kind == i { Kind::Primary } else { Kind::Secondary };
                    if button(ui, p, label, kind, Vec2::new(72.0, 44.0), 12, 15.0).clicked() {
                        self.rule_kind = i;
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut self.rule_name)
                        .hint_text(t(if site { "example.com" } else { "snapchat or game.exe" }, 16.0, "", p.soft))
                        .font(FontId::new(16.0, FontFamily::Proportional))
                        .margin(Margin::symmetric(14, 13))
                        .desired_width((ui.available_width() - 8.0).clamp(160.0, 360.0)),
                );
            });
            ui.add_space(10.0);
            let name = self.rule_name.trim().to_string();
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                ui.spacing_mut().interact_size.y = 42.0;
                ui.add_sized(Vec2::new(0.0, 42.0), egui::Label::new(t("Unblocking waits", 15.0, "", p.soft)));
                self.rule_wait = self.rule_wait.min(WAITS.len() - 1);
                let picked = &mut self.rule_wait;
                combo(ui, p, "block-wait", WAITS[*picked].0, 130.0, |ui| {
                    for (i, (label, _)) in WAITS.iter().enumerate() {
                        ui.selectable_value(picked, i, t(*label, 16.0, "", p.ink));
                    }
                });
            });
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let half = ((ui.available_width() - 8.0) / 2.0).max(100.0);
                if button(ui, p, "Block", Kind::Primary, Vec2::new(half, 44.0), 12, 15.0).clicked() && !name.is_empty() {
                    let kind = if site { "site" } else { "app" };
                    match WAITS[self.rule_wait].1 {
                        "" => self.send(ctx, if site { "block" } else { "lock-app" }, &name),
                        w => self.send(ctx, "rule", &format!("{kind} {name} {w}")),
                    }
                    self.rule_name.clear();
                }
                if button(ui, p, if site { "Unblock" } else { "Allow" }, Kind::Secondary, Vec2::new(half, 44.0), 12, 15.0).clicked() && !name.is_empty() {
                    self.send(ctx, if site { "unblock" } else { "unlock-app" }, &name);
                    self.rule_name.clear();
                }
            });
            ui.add_space(12.0);
            note(ui, p, &if site {
                "Blocking applies now. Adult sites never unblock.".to_string()
            } else {
                "Blocking applies now. A name covers every app with that word in it.".to_string()
            }, 14.0);
            if rules.is_empty() {
                return;
            }
            ui.add_space(6.0);
            for r in &rules {
                divider(ui, p, 10.0);
                let (kind, name, wait) = (r["kind"].as_str().unwrap_or("app"), r["name"].as_str().unwrap_or(""), r["wait"].as_str().unwrap_or(""));
                let leaving = waiting.iter().any(|w| *w == format!("remove the rule for the {kind} {name}"));
                let keep = r["keep"].as_bool() == Some(true);
                let letting_go = waiting.iter().any(|w| *w == format!("passes lift the rule for the {kind} {name}"));
                let mut hint = match (wait, leaving) {
                    (_, true) => format!("{} · removal is waiting (see Pending)", capital(kind)),
                    ("never", _) => format!("{} · never unblocks", capital(kind)),
                    _ => format!("{} · unblocking waits {wait}", capital(kind)),
                };
                if keep {
                    hint.push_str(if letting_go { " · blocked in passes until Pending ends" } else { " · blocked in passes too" });
                }
                row(ui, p, name, Some(&hint), 254.0, |ui| {
                    if !leaving && button(ui, p, "Remove", Kind::Secondary, Vec2::new(104.0, 38.0), 10, 14.5).clicked() {
                        self.send(ctx, "rule", &format!("{kind} {name} off"));
                    }
                    if !leaving && !letting_go {
                        let label = if keep { "Lift in passes" } else { "Block in passes" };
                        if button(ui, p, label, Kind::Secondary, Vec2::new(140.0, 38.0), 10, 14.5).clicked() {
                            self.send(ctx, "keep", &format!("{kind} {name} {}", if keep { "off" } else { "on" }));
                        }
                    }
                });
            }
            ui.add_space(8.0);
            note(ui, p, "Passes lift these unless you press Block in passes.", 13.5);
        });
    }

    /// Locked notes: a text sealed away, readable only after its own wait. Passes never open one.
    fn notes_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        const WAITS: [(&str, i64); 5] = [("1 day", 24), ("3 days", 72), ("1 week", 168), ("2 weeks", 336), ("30 days", 720)];
        let notes = st["notes"].as_array().cloned().unwrap_or_default();
        let shown = self.shared.lock().unwrap().note_shown.clone();
        card(ui, p, |ui| {
            title(ui, p, "Locked notes");
            ui.add_space(4.0);
            note(ui, p, "Lock away a text, like a password. Reading it waits the time you picked.", 14.0);
            for n in &notes {
                divider(ui, p, 10.0);
                let id = n["id"].as_u64().unwrap_or(0);
                let (name, wait, state, left) = (n["title"].as_str().unwrap_or(""), n["wait"].as_str().unwrap_or(""), n["state"].as_str().unwrap_or(""), n["left"].as_str().unwrap_or(""));
                let hint = match state {
                    "waiting" => format!("Opens in {left}"),
                    "open" => format!("Open for {left}"),
                    _ => format!("Locked · waits {wait}"),
                };
                let deleting = self.note_delete == Some(id);
                row(ui, p, name, Some(&hint), 254.0, |ui| {
                    if deleting {
                        if button(ui, p, "Delete for good", Kind::Primary, Vec2::new(150.0, 38.0), 10, 14.5).clicked() {
                            self.note_delete = None;
                            self.send(ctx, "note", &format!("delete {id}"));
                        }
                        if button(ui, p, "Keep it", Kind::Plain, Vec2::new(90.0, 38.0), 10, 14.5).clicked() {
                            self.note_delete = None;
                        }
                        return;
                    }
                    if button(ui, p, "Delete", Kind::Plain, Vec2::new(80.0, 38.0), 10, 14.5).clicked() {
                        self.note_delete = Some(id);
                    }
                    match state {
                        "open" => {
                            if button(ui, p, "Lock", Kind::Secondary, Vec2::new(70.0, 38.0), 10, 14.5).clicked() {
                                self.shared.lock().unwrap().note_shown = None;
                                self.send(ctx, "note", &format!("close {id}"));
                            }
                            if shown.as_ref().map(|s| s.0) != Some(id) && button(ui, p, "Show", Kind::Primary, Vec2::new(80.0, 38.0), 10, 14.5).clicked() {
                                self.show_note(ctx, id);
                            }
                        }
                        "waiting" => {
                            if button(ui, p, "Cancel", Kind::Secondary, Vec2::new(90.0, 38.0), 10, 14.5).clicked() {
                                self.send(ctx, "note", &format!("close {id}"));
                            }
                        }
                        _ => {
                            if button(ui, p, "Ask to read", Kind::Secondary, Vec2::new(120.0, 38.0), 10, 14.5).clicked() {
                                self.send(ctx, "note", &format!("open {id}"));
                            }
                        }
                    }
                });
                if let Some((_, text)) = shown.as_ref().filter(|s| s.0 == id && state == "open") {
                    ui.add_space(10.0);
                    egui::Frame::new().fill(p.chip).corner_radius(12).inner_margin(Margin::symmetric(14, 12)).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(t(text, 15.0, "", p.ink));
                    });
                    ui.add_space(8.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if button(ui, p, "Copy", Kind::Secondary, Vec2::new(80.0, 36.0), 10, 14.0).clicked() {
                            ctx.copy_text(text.clone());
                        }
                        if button(ui, p, "Hide", Kind::Plain, Vec2::new(70.0, 36.0), 10, 14.0).clicked() {
                            self.shared.lock().unwrap().note_shown = None;
                        }
                    });
                }
            }
            divider(ui, p, if notes.is_empty() { 8.0 } else { 10.0 });
            ui.add_space(6.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.note_title)
                    .hint_text(t("Name, like Signing key", 16.0, "", p.soft))
                    .char_limit(60)
                    .font(FontId::new(16.0, FontFamily::Proportional))
                    .margin(Margin::symmetric(14, 11))
                    .desired_width(ui.available_width().min(420.0)),
            );
            ui.add_space(8.0);
            ui.add(
                egui::TextEdit::singleline(&mut self.note_text)
                    .password(true)
                    .hint_text(t("The text to lock (hidden as you type)", 16.0, "", p.soft))
                    .char_limit(4000)
                    .font(FontId::new(16.0, FontFamily::Proportional))
                    .margin(Margin::symmetric(14, 11))
                    .desired_width(ui.available_width().min(420.0)),
            );
            ui.add_space(8.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = Vec2::new(8.0, 8.0);
                for (i, (label, _)) in WAITS.iter().enumerate() {
                    let kind = if self.note_wait == i { Kind::Primary } else { Kind::Secondary };
                    if button(ui, p, label, kind, Vec2::new(84.0, 38.0), 10, 14.0).clicked() {
                        self.note_wait = i;
                    }
                }
            });
            ui.add_space(12.0);
            let ready = !self.note_title.trim().is_empty() && !self.note_text.trim().is_empty();
            if wide(ui, p, "Lock note", if ready { Kind::Primary } else { Kind::Secondary }) && ready {
                let arg = paladin::service::notes::seal_arg(self.note_title.trim(), WAITS[self.note_wait.min(4)].1, &self.note_text);
                self.send(ctx, "note", &arg);
                self.note_title.clear();
                self.note_text.clear();
            }
            ui.add_space(8.0);
            note(ui, p, "Notes stay on this PC. Removing Paladin deletes them.", 13.5);
        });
    }

    /// Fetches an open note's text from the service, off the window's thread.
    fn show_note(&self, ctx: &egui::Context, id: u64) {
        let (shared, ctx2) = (self.shared.clone(), ctx.clone());
        std::thread::spawn(move || {
            let reply = ipc::ask("note", &format!("show {id}")).unwrap_or_else(|e| e.to_string());
            shared.lock().unwrap().note_shown = Some((id, reply));
            ctx2.request_repaint();
        });
    }

    /// Tier 1 of installing: search winget's catalog and install at once; apps that can get around the
    /// filter wait the time lock. Installer files go through the right-click "Install with Paladin" instead.
    fn install_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette) {
        let (results, found_note, searching) = {
            let f = self.found.lock().unwrap();
            (f.results.clone(), f.note.clone(), f.busy)
        };
        card(ui, p, |ui| {
            title(ui, p, "Install an app");
            ui.add_space(4.0);
            note(ui, p, "VPNs, proxies, browsers and remote-access apps wait the time lock.", 14.0);
            ui.add_space(14.0);
            let mut go = false;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let field = ui.add(
                    egui::TextEdit::singleline(&mut self.app_query)
                        .hint_text(t("Steam, VLC, 7-Zip…", 16.0, "", p.soft))
                        .font(FontId::new(16.0, FontFamily::Proportional))
                        .margin(Margin::symmetric(14, 13))
                        .desired_width((ui.available_width() - 108.0).max(120.0)),
                );
                go = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if button(ui, p, "Search", Kind::Primary, Vec2::new(100.0, 44.0), 12, 15.0).clicked() {
                    go = true;
                }
            });
            let q = self.app_query.trim().to_string();
            if go && !q.is_empty() && !searching {
                let (found, c) = (self.found.clone(), ctx.clone());
                found.lock().unwrap().busy = true;
                std::thread::spawn(move || {
                    let reply = ipc::ask("search", &q).unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }).to_string());
                    let v: Value = serde_json::from_str(&reply).unwrap_or_else(|_| serde_json::json!({ "error": reply }));
                    let mut f = found.lock().unwrap();
                    f.busy = false;
                    f.results = v["results"].as_array().cloned().unwrap_or_default();
                    f.note = v["error"].as_str().or(v["note"].as_str()).unwrap_or("").to_string();
                    if f.results.is_empty() && f.note.is_empty() {
                        f.note = "Nothing found. Try the app's plain name.".into();
                    }
                    c.request_repaint();
                });
            }
            if searching {
                ui.add_space(12.0);
                note(ui, p, "Searching…", 14.5);
            } else if !found_note.is_empty() {
                ui.add_space(12.0);
                note(ui, p, &found_note, 14.5);
            }
            for r in &results {
                divider(ui, p, 10.0);
                let id = r["id"].as_str().unwrap_or("").to_string();
                let waits = r["waits"].as_bool() == Some(true);
                let hint = format!("{id} · {}{}", r["version"].as_str().unwrap_or(""), if waits { " · waits the time lock" } else { "" });
                row(ui, p, r["name"].as_str().unwrap_or(&id), Some(&hint), 100.0, |ui| {
                    let (label, kind) = if waits { ("Ask", Kind::Secondary) } else { ("Install", Kind::Primary) };
                    if button(ui, p, label, kind, Vec2::new(96.0, 38.0), 10, 14.5).clicked() {
                        self.send(ctx, "install", &id);
                    }
                });
            }
            ui.add_space(14.0);
            note(ui, p, "Got an installer file? Right-click it, then Install with Paladin.", 13.5);
        });
    }

    /// The reasons shown on the blocked page.
    fn reasons_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let saved: Vec<String> = st["reasons"].as_array().map(|a| a.iter().filter_map(|r| r.as_str().map(String::from)).collect()).unwrap_or_default();
        if self.reasons.iter().all(|r| r.is_empty()) && !saved.is_empty() {
            for (i, r) in saved.iter().take(3).enumerate() {
                self.reasons[i] = r.clone();
            }
        }
        card(ui, p, |ui| {
            title(ui, p, "Your reasons");
            ui.add_space(4.0);
            note(ui, p, "They show on the blocked page, and stay on this PC.", 14.0);
            ui.add_space(12.0);
            for i in 0..3 {
                ui.add(
                    egui::TextEdit::singleline(&mut self.reasons[i])
                        .hint_text(t(if i == 0 { "A reason in your own words" } else { "Optional" }, 16.0, "", p.soft))
                        .font(FontId::new(16.0, FontFamily::Proportional))
                        .margin(Margin::symmetric(14, 11))
                        .char_limit(140)
                        .desired_width(f32::INFINITY),
                );
                ui.add_space(8.0);
            }
            let lines: Vec<String> = self.reasons.iter().map(|r| r.trim().to_string()).filter(|r| !r.is_empty()).collect();
            if lines != saved && wide(ui, p, "Save", Kind::Secondary) {
                self.send(ctx, "set-reasons", &lines.join("|"));
            }
        });
    }

    fn settings(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let wait = pc_wait(st);
        self.route_card(ui, ctx, p, st, &wait);
        self.reasons_card(ui, ctx, p, st);
        card(ui, p, |ui| {
            title(ui, p, "Other devices");
            ui.add_space(4.0);
            note(ui, p, "Paired devices share passes, the time lock and the filter over your Wi-Fi.", 14.0);
            let devices = st["devices"].as_array().cloned().unwrap_or_default();
            if devices.is_empty() {
                ui.add_space(12.0);
                note(ui, p, "No devices paired yet.", 15.0);
            }
            for d in &devices {
                divider(ui, p, 10.0);
                let when = match d["ago"].as_u64() {
                    Some(s) if s < 90 => "Synced just now".to_string(),
                    Some(s) if s < 3600 => format!("Synced {} min ago", s / 60),
                    Some(s) => format!("Synced {} h ago", s / 3600),
                    None => "Not synced since Paladin started".to_string(),
                };
                row(ui, p, d["name"].as_str().unwrap_or("Another device"), Some(&when), 0.0, |_| {});
            }
            ui.add_space(16.0);
            if wide(ui, p, "Pair a phone", Kind::Secondary) {
                self.send(ctx, "pair", "");
            }
        });
        ui.add_space(8.0);
        ui.label(t("More", 14.0, "semi", p.soft));
        ui.add_space(8.0);
        egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(16).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            if st["paused"].as_bool() == Some(true) {
                if self.more_row(ui, p, "Resume Paladin", "Paladin is paused") {
                    self.send(ctx, "resume", "");
                }
            } else if self.more_row(ui, p, "Pause Paladin", &waits_label(st, &wait)) {
                self.send(ctx, "pause", "");
            }
            if st["can_remove"].as_bool() == Some(true) {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                ui.painter().rect_filled(rect, 0.0, p.divider);
                if self.more_row(ui, p, "Remove Paladin", "Removes Paladin from this PC for good") {
                    self.confirming = Some("remove".into());
                }
                if self.confirming.as_deref() == Some("remove") {
                    ui.add_space(12.0);
                    ui.horizontal(|ui| {
                        ui.add_space(16.0);
                        ui.label(t("This removes Paladin for good. Are you sure?", 15.0, "semi", p.ink));
                    });
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.add_space(16.0);
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if button(ui, p, "Not now", Kind::Secondary, Vec2::new(110.0, 40.0), 10, 14.5).clicked() {
                            self.confirming = None;
                        }
                        if button(ui, p, "Yes, remove", Kind::Primary, Vec2::new(120.0, 40.0), 10, 14.5).clicked() {
                            self.confirming = None;
                            self.send(ctx, "retire", "confirm");
                        }
                    });
                    ui.add_space(12.0);
                }
            }
        });
    }

    fn status_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let paused = st["paused"].as_bool() == Some(true);
        let pass_left = st["pass_left"].as_str().unwrap_or("").to_string();
        let unfinished = st["route"] == "admin";
        let passes_on = st["delay_minutes"].as_i64().unwrap_or(0) >= paladin::service::passes::MIN_LOCK_HOURS * 60;
        let (head, sub) = if paused {
            let more = if unfinished { " Setup isn't finished yet either." } else { "" };
            // A locked account is admin while paused, from its next sign-in; nobody is signed out for it.
            static ADMIN_NOW: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
            let sign_in = st["route"] == "user" && !*ADMIN_NOW.get_or_init(paladin::system::signed_in_as_admin);
            let admin = if sign_in { " To use admin, sign out and back in." } else { "" };
            ("Paused".to_string(), format!("Everything is off until you resume.{admin}{more}"))
        } else if !pass_left.is_empty() {
            ("Off for a pass".to_string(), format!("Everything comes back on at {} ({pass_left} from now).", st["back_at"].as_str().unwrap_or("")))
        } else if unfinished {
            ("Setup isn't finished".to_string(), "Your account is still an administrator. Finishing makes it a standard user.".to_string())
        } else if let Some(first) = st["problems"].as_array().and_then(|p| p.first()).and_then(|p| p.as_str()) {
            ("On, but something needs you".to_string(), first.to_string())
        } else if !passes_on {
            (
                "Protection is on".to_string(),
                format!("Passes come with a time lock of {} hours or more.", paladin::service::passes::MIN_LOCK_HOURS),
            )
        } else {
            (
                "Protection is on".to_string(),
                format!("{} of {} passes left this week", st["passes_left"], st["passes_per_week"]),
            )
        };
        card(ui, p, |ui| {
            ui.add_space(4.0);
            logo(ui, &self.logo_big, 56.0);
            ui.add_space(20.0);
            ui.label(t(head, 28.0, "x", p.ink));
            ui.add_space(4.0);
            note(ui, p, &sub, 15.0);
            ui.add_space(20.0);
            if paused || !pass_left.is_empty() {
                if wide(ui, p, "Resume Paladin", Kind::Primary) {
                    self.send(ctx, "resume", "");
                }
                if unfinished {
                    ui.add_space(8.0);
                    if wide(ui, p, "Finish setup", Kind::Secondary) {
                        self.tour = Some(2);
                    }
                }
            } else if unfinished {
                if wide(ui, p, "Finish setup", Kind::Primary) {
                    self.tour = Some(2);
                }
            } else if !passes_on {
                if wide(ui, p, "Change the time lock", Kind::Secondary) {
                    self.screen = Screen::Rules;
                }
            } else if wide(ui, p, &format!("Start a {}-minute pass", st["pass_minutes"]), Kind::Primary) {
                self.send(ctx, "pass", "");
            }
        });
    }

    fn rules(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let per_week = st["passes_per_week"].as_i64().unwrap_or(4);
        let minutes = st["pass_minutes"].as_i64().unwrap_or(60);
        let delay = st["delay_minutes"].as_i64().unwrap_or(24 * 60);
        title(ui, p, "Rules");
        ui.add_space(12.0);
        for (i, (key, label, hint)) in [
            ("dns_filter", "Filter adult sites", "Checked on this computer, offline."),
            ("keyword_filter", "Filter page addresses", "Blocks adult searches, words in addresses and subreddits."),
            ("block_browsers", "One browser only", "Other browsers can't run, so the filter can't be skipped."),
            ("listed_never", "Never unblock listed sites", "Sites on Paladin's adult lists. Off: they unblock after the time lock."),
        ]
        .into_iter()
        .enumerate()
        {
            if i > 0 {
                divider(ui, p, 12.0);
            }
            let on = st[key].as_bool().unwrap_or(true);
            row(ui, p, label, Some(hint), 48.0, |ui| {
                if switch(ui, p, on).clicked() {
                    self.send(ctx, "set", &format!("{} {}", key.replace('_', "-"), if on { "off" } else { "on" }));
                }
            });
        }
        divider(ui, p, 14.0);
        self.dns_service(ui, ctx, p, st);
        divider(ui, p, 14.0);
        row(ui, p, "Passes per week", None, 140.0, |ui| {
            if let Some(n) = counter(ui, p, per_week) {
                self.send(ctx, "set", &format!("passes-per-week {n}"));
            }
        });
        divider(ui, p, 14.0);
        self.duration(ui, ctx, p, Length::Pass, minutes);
        divider(ui, p, 14.0);
        self.duration(ui, ctx, p, Length::Lock, delay);
        ui.add_space(14.0);
        if st["settled"].as_bool() == Some(false) {
            divider(ui, p, 14.0);
            ui.label(t("Start my time lock", 16.0, "semi", p.ink));
            ui.add_space(4.0);
            note(ui, p, "Until you start it, everything on this PC is instant. Set your passes and time lock first. Starting it can't be undone.", 14.0);
            ui.add_space(12.0);
            if !self.settle_asked {
                if wide(ui, p, "Start my time lock", Kind::Secondary) {
                    self.settle_asked = true;
                }
            } else {
                note(ui, p, &format!("From now on, anything that loosens Paladin waits {}. Sure?", delay_text(delay)), 14.5);
                ui.add_space(10.0);
                if wide(ui, p, "Yes, start it", Kind::Primary) {
                    self.settle_asked = false;
                    self.send(ctx, "settled", "");
                }
                ui.add_space(6.0);
                if wide(ui, p, "Not yet", Kind::Secondary) {
                    self.settle_asked = false;
                }
            }
        } else {
            note(ui, p, &format!("Stricter changes apply right away. Looser ones wait {}.", delay_text(delay)), 13.5);
        }
    }

    /// Which service the DNS filter asks about what Paladin's own lists let through. Moving between them applies
    /// at once, so one that stops working or blocks too much can be swapped right away.
    fn dns_service(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let Some(services) = st["dns_services"].as_array() else { return };
        let current = st["dns_service"].as_str().unwrap_or("quad9");
        let picked = services.iter().find(|v| v["id"] == current);
        let shown = picked.and_then(|v| v["name"].as_str()).unwrap_or("");
        let hint = picked.and_then(|v| v["note"].as_str()).unwrap_or("");
        let mut choice = None;
        row(ui, p, "DNS service", Some(hint), 220.0, |ui| {
            combo(ui, p, "dns-service", shown, 200.0, |ui| {
                for v in services {
                    if ui.selectable_label(v["id"] == current, t(v["name"].as_str().unwrap_or(""), 16.0, "", p.ink)).clicked() {
                        choice = v["id"].as_str();
                    }
                }
            });
        });
        if let Some(id) = choice.filter(|id| *id != current) {
            self.send(ctx, "dns-service", id);
        }
    }

    /// A number box, a unit picker and a Set button, so any length can be picked. A unit of size 0 is
    /// "instant": no number, the value is 0.
    fn duration(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, which: Length, current: i64) {
        let (key, units, label, hint) = which.spec();
        let slot = which as usize;
        // The biggest unit the value divides into evenly: 120 minutes shows as 2 hours.
        let best = if current <= 0 {
            units.iter().position(|u| u.1 == 0).unwrap_or(0)
        } else {
            units.iter().rposition(|u| u.1 > 0 && current % u.1 == 0).unwrap_or(0)
        };
        if self.lengths[slot].0.is_empty() {
            let n = if units[best].1 > 0 { current / units[best].1 } else { 1 };
            self.lengths[slot] = (n.to_string(), best);
        }
        let shown = match units[best] {
            (name, 0) => capital(name),
            (name, size) => {
                let n = current / size;
                format!("{n} {}", if n == 1 { name.trim_end_matches('s') } else { name })
            }
        };
        row(ui, p, label, Some(hint), 120.0, |ui| {
            ui.label(t(shown, 16.0, "semi", p.ink));
        });
        ui.add_space(10.0);
        let (text, unit) = &mut self.lengths[slot];
        *unit = (*unit).min(units.len() - 1);
        let mut set = None;
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 8.0;
            let mut enter = false;
            if units[*unit].1 > 0 {
                let field = ui.add(
                    egui::TextEdit::singleline(text)
                        .font(FontId::new(16.0, FontFamily::Proportional))
                        .margin(Margin::symmetric(12, 11))
                        .desired_width(70.0),
                );
                text.retain(|c| c.is_ascii_digit());
                enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            }
            combo(ui, p, key, units[*unit].0, 120.0, |ui| {
                for (i, (name, _)) in units.iter().enumerate() {
                    ui.selectable_value(unit, i, t(*name, 16.0, "", p.ink));
                }
            });
            let w = ui.available_width();
            if button(ui, p, "Set", Kind::Secondary, Vec2::new(w.min(80.0), 42.0), 12, 15.0).clicked() || enter {
                set = match units[*unit].1 {
                    0 => Some(0),
                    size => text.parse::<i64>().ok().map(|n| n.saturating_mul(size)),
                };
            }
        });
        if let Some(v) = set {
            self.lengths[slot].0.clear();
            if v != current {
                self.send(ctx, "set", &format!("{key} {v}"));
            }
        }
    }

    fn waiting_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value) {
        let requests = st["requests"].as_array().cloned().unwrap_or_default();
        card(ui, p, |ui| {
            title(ui, p, "Pending changes");
            ui.add_space(4.0);
            note(ui, p, "Changes that loosen Paladin wait out your time lock here.", 14.0);
            ui.add_space(8.0);
            if requests.is_empty() {
                ui.add_space(8.0);
                note(ui, p, "Nothing is waiting.", 15.0);
            }
            for (i, r) in requests.iter().enumerate() {
                if i > 0 {
                    divider(ui, p, 0.0);
                }
                ui.add_space(14.0);
                let id = r["id"].as_str().map(str::to_string).unwrap_or_else(|| r["id"].to_string());
                let ready = r["ready"].as_bool() == Some(true);
                let can_do = ready && r["auto"].as_bool() != Some(true);
                let admin = r["admin"].as_bool() == Some(true);
                let right_w = if can_do { 160.0 } else { 80.0 };
                ui.horizontal(|ui| {
                    let left_w = (ui.available_width() - right_w - 8.0).max(80.0);
                    ui.allocate_ui_with_layout(Vec2::new(left_w, 0.0), Layout::top_down(Align::Min), |ui| {
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.label(t(capital(r["what"].as_str().unwrap_or("")), 16.0, "semi", p.ink));
                        if ready {
                            ui.horizontal(|ui| {
                                let (dot, _) = ui.allocate_exact_size(Vec2::new(8.0, 14.0), Sense::hover());
                                ui.painter().circle_filled(dot.center(), 3.5, p.primary);
                                ui.label(t("Ready now", 13.5, "", p.ink));
                            });
                        } else {
                            note(ui, p, &format!("{} left", r["left"].as_str().unwrap_or("")), 13.5);
                        }
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 4.0;
                        if button(ui, p, "Cancel", Kind::Plain, Vec2::new(76.0, 44.0), 12, 15.0).clicked() {
                            self.send(ctx, "cancel", &id);
                        }
                        if can_do && button(ui, p, if admin { "Show" } else { "Do it" }, Kind::Primary, Vec2::new(72.0, 44.0), 12, 15.0).clicked() {
                            if admin {
                                self.send(ctx, "admin-reveal", "");
                            } else if r["confirm"].as_bool() == Some(true) {
                                self.confirming = Some(id.clone());
                            } else {
                                self.send(ctx, "go", &id);
                            }
                        }
                    });
                });
                if self.confirming.as_deref() == Some(id.as_str()) {
                    ui.add_space(12.0);
                    let what = r["what"].as_str().unwrap_or("").to_ascii_lowercase();
                    let warn = if what.contains("retire") || what.contains("remove") {
                        "This removes Paladin for good. Are you sure?"
                    } else {
                        "This switches everything off until you resume. Are you sure?"
                    };
                    ui.label(t(warn, 15.0, "semi", p.ink));
                    ui.add_space(10.0);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 8.0;
                        if button(ui, p, "Not now", Kind::Secondary, Vec2::new(110.0, 40.0), 10, 14.5).clicked() {
                            self.confirming = None;
                        }
                        if button(ui, p, "Yes, do it", Kind::Primary, Vec2::new(110.0, 40.0), 10, 14.5).clicked() {
                            self.confirming = None;
                            self.send(ctx, "go", &format!("{id} confirm"));
                        }
                    });
                }
                if !ready {
                    if let Some(f) = r["progress"].as_f64() {
                        ui.add_space(12.0);
                        progress(ui, p, f as f32, 4.0);
                    }
                }
                ui.add_space(14.0);
            }
        });
    }

    fn route_card(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, st: &Value, wait: &str) {
        let user = st["route"] == "user";
        card(ui, p, |ui| {
            title(ui, p, "Your account");
            ui.add_space(14.0);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                route_icon(ui, p, true);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(t(if user { "Standard user" } else { "Administrator" }, 17.0, "semi", p.ink));
                    let desc = if user {
                        "Paladin does admin jobs for you. The admin password only comes out after the time lock."
                    } else {
                        "Setup isn't finished: an administrator could switch Paladin off."
                    };
                    note(ui, p, desc, 14.0);
                });
            });
            ui.add_space(18.0);
            if user && st["admin_out"] == true {
                if wide(ui, p, "Show the admin password", Kind::Primary) {
                    self.send(ctx, "admin-show", "");
                }
                ui.add_space(10.0);
                let when = if st["pause_admin"] == true { "Paladin is paused. The password changes when you resume." } else { "The password changes by itself in a day." };
                ui.vertical_centered(|ui| note(ui, p, when, 13.5));
            } else if user {
                if wide(ui, p, "Ask for the admin password", Kind::Secondary) {
                    self.send(ctx, "admin-request", "");
                }
                ui.add_space(10.0);
                ui.vertical_centered(|ui| note(ui, p, &format!("The password comes out after {wait}."), 13.5));
            } else if wide(ui, p, "Finish setup", Kind::Primary) {
                self.tour = Some(2);
            }
        });
    }

    fn more_row(&self, ui: &mut Ui, p: &Palette, name: &str, sub: &str) -> bool {
        let (rect, r) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 62.0), Sense::click());
        if r.hovered() {
            ui.painter().rect_filled(rect.shrink(1.0), 15, p.chip.gamma_multiply(0.5));
        }
        let painter = ui.painter();
        painter.text(rect.left_top() + Vec2::new(18.0, 12.0), Align2::LEFT_TOP, name, FontId::new(16.0, FontFamily::Name("semi".into())), p.ink);
        painter.text(rect.left_top() + Vec2::new(18.0, 34.0), Align2::LEFT_TOP, sub, FontId::new(13.5, FontFamily::Proportional), p.soft);
        chevron(ui, Pos2::new(rect.right() - 24.0, rect.center().y), false, p.soft);
        hand(&r);
        r.clicked()
    }

    // ---------- Tour ----------

    fn tour_page(&mut self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, page: usize, st: &Value, viewport_h: f32) {
        let top = ui.cursor().top();
        ui.horizontal(|ui| {
            ui.set_height(40.0);
            if matches!(page, 1 | 2 | 4) {
                let (rect, r) = ui.allocate_exact_size(Vec2::new(80.0, 40.0), Sense::click());
                chevron(ui, Pos2::new(rect.left() + 6.0, rect.center().y), true, p.ink);
                ui.painter().text(Pos2::new(rect.left() + 24.0, rect.center().y), Align2::LEFT_CENTER, "Back", FontId::new(17.0, FontFamily::Name("semi".into())), p.ink);
                hand(&r);
                if r.clicked() {
                    self.tour = Some(page - 1);
                }
            }
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(t(format!("Step {} of {TOUR_STEPS}", page + 1), 15.0, "", p.soft));
            });
        });
        ui.add_space(14.0);
        ui.horizontal(|ui| {
            let gap = 6.0;
            ui.spacing_mut().item_spacing.x = gap;
            let w = (ui.available_width() - gap * (TOUR_STEPS - 1) as f32) / TOUR_STEPS as f32;
            for i in 0..TOUR_STEPS {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(w, 4.0), Sense::hover());
                ui.painter().rect_filled(rect, 2, if i <= page { p.primary } else { p.track });
            }
        });
        ui.add_space(28.0);
        ui.spacing_mut().item_spacing.y = 0.0;

        let big = |ui: &mut Ui, text: &str| {
            ui.label(t(text, 32.0, "x", p.ink));
        };
        let body = |ui: &mut Ui, text: &str| {
            ui.add_space(10.0);
            ui.label(t(text, 16.5, "", p.soft));
        };
        let per_week = st["passes_per_week"].as_i64().unwrap_or(4);
        let minutes = st["pass_minutes"].as_i64().unwrap_or(60);
        let delay = st["delay_minutes"].as_i64().unwrap_or(24 * 60);
        let on_user = st["route"] == "user";

        let label = match page {
            0 => {
                ui.add_space(24.0);
                logo(ui, &self.logo_big, 64.0);
                ui.add_space(36.0);
                big(ui, "Welcome to Paladin");
                body(ui, "Paladin blocks adult content on this computer. It works offline, with no account and no ads, and it never records what you visit.");
                ui.add_space(20.0);
                card(ui, p, |ui| {
                    for (head, text) in [
                        ("Tighten now, loosen later", "Blocking more applies at once. Anything that loosens Paladin waits your time lock first, so a weak moment passes before it takes effect."),
                        ("A way out that respects you", "You can always remove Paladin. It waits the time lock and asks you twice, so nobody ends up stuck."),
                    ] {
                        ui.label(t(head, 16.0, "semi", p.ink));
                        ui.add_space(4.0);
                        note(ui, p, text, 14.5);
                        ui.add_space(12.0);
                    }
                });
                "Get started"
            }
            1 => {
                big(ui, "Your reasons");
                body(ui, "Up to three short lines, in your own words. They show on the blocked page, when they matter most. They stay on this PC.");
                ui.add_space(20.0);
                for (i, hint) in ["I want to be present with my family", "I sleep better without it", "Optional"].iter().enumerate() {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.reasons[i])
                            .hint_text(t(*hint, 16.0, "", p.soft))
                            .font(FontId::new(16.0, FontFamily::Proportional))
                            .margin(Margin::symmetric(14, 13))
                            .char_limit(140)
                            .desired_width(f32::INFINITY),
                    );
                    ui.add_space(10.0);
                }
                note(ui, p, "You can skip this and add them later in Settings.", 14.0);
                if self.reasons.iter().any(|r| !r.trim().is_empty()) { "Save and continue" } else { "Skip for now" }
            }
            2 => {
                big(ui, if on_user { "Your account is a standard user" } else { "Your account becomes a standard user" });
                body(ui, "That's what makes Paladin hold: an administrator could switch it off in a weak moment.");
                ui.add_space(20.0);
                card(ui, p, |ui| {
                    for (head, text) in [
                        ("What stays the same", "Your files, apps, games and settings. Installing from Paladin's app search and Windows updates keep working."),
                        ("What Paladin does for you", "Admin jobs: installing apps, updates, unlocking an app. Installer files and VPN-type apps wait the time lock."),
                        ("Getting admin back", "Ask for the admin password. It comes out after the time lock, never before."),
                    ] {
                        ui.label(t(head, 16.0, "semi", p.ink));
                        ui.add_space(4.0);
                        note(ui, p, text, 14.5);
                        ui.add_space(12.0);
                    }
                });
                if !on_user {
                    ui.add_space(4.0);
                    ui.label(t("Windows signs you out one minute after you press the button, so save your work first. The tour carries on when you sign back in.", 14.5, "semi", p.ink));
                }
                if on_user { "Continue" } else { "Make me a standard user" }
            }
            3 => {
                big(ui, "Time lock and passes");
                ui.add_space(20.0);
                note(ui, p, "Tightening applies at once. Anything looser waits this long first. Start short while you settle in, and raise it any time.", 15.0);
                ui.add_space(16.0);
                card(ui, p, |ui| self.duration(ui, ctx, p, Length::Lock, delay));
                if delay >= paladin::service::passes::MIN_LOCK_HOURS * 60 {
                    card(ui, p, |ui| {
                        row(ui, p, "Passes per week", Some("A pass lifts blocks for a short time."), 140.0, |ui| {
                            if let Some(n) = counter(ui, p, per_week) {
                                self.send(ctx, "set", &format!("passes-per-week {n}"));
                            }
                        });
                        divider(ui, p, 14.0);
                        self.duration(ui, ctx, p, Length::Pass, minutes);
                    });
                } else {
                    note(ui, p, &format!("Passes switch everything off at once, so they come with a time lock of {} hours or more.", paladin::service::passes::MIN_LOCK_HOURS), 14.5);
                }
                "Continue"
            }
            4 => {
                // The live check: green only when Paladin's own check found every part working.
                let problems: Vec<String> = st["problems"].as_array().map(|a| a.iter().filter_map(|p| p.as_str().map(String::from)).collect()).unwrap_or_default();
                let ok = problems.is_empty() && on_user;
                big(ui, if ok { "Everything checks out" } else { "Checking Paladin" });
                body(ui, if ok {
                    "The page filter, the site filter, the adult lists and the browser block all answered."
                } else {
                    "Paladin checks every part of itself every minute. This is what it found last time:"
                });
                ui.add_space(16.0);
                if !ok {
                    card(ui, p, |ui| {
                        if !on_user {
                            note(ui, p, "Your account is still an administrator. Go back one step to finish that.", 14.5);
                        }
                        for problem in &problems {
                            note(ui, p, problem, 14.5);
                            ui.add_space(8.0);
                        }
                    });
                    ui.add_space(8.0);
                    note(ui, p, "You can carry on: Paladin keeps fixing these by itself, and Home shows what's still off.", 14.0);
                }
                "Continue"
            }
            _ => {
                ui.add_space(24.0);
                logo(ui, &self.logo_big, 64.0);
                ui.add_space(36.0);
                big(ui, "Paladin is on");
                body(ui, "You can close this window. Paladin keeps working in the background. Close every Edge window and open it again so it picks up the filter.");
                ui.add_space(24.0);
                egui::Frame::new().fill(p.card).stroke(Stroke::new(1.0, p.border)).corner_radius(24).inner_margin(Margin::symmetric(20, 6)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    let rows = [
                        ("Your account", if on_user { "Standard user".to_string() } else { "Administrator (setup not finished)".to_string() }),
                        ("Time lock", capital(&paladin_core::rules::lock_text(delay))),
                        ("Passes", format!("{per_week} a week, {minutes} min each")),
                        ("Adult sites", if st["dns_filter"].as_bool() != Some(false) { "Filtered".into() } else { "Not filtered".into() }),
                    ];
                    for (i, (k, v)) in rows.iter().enumerate() {
                        if i > 0 {
                            let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
                            ui.painter().rect_filled(rect, 0.0, p.divider);
                        }
                        ui.horizontal(|ui| {
                            ui.set_height(48.0);
                            ui.label(t(*k, 16.0, "", p.soft));
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(t(v.as_str(), 16.0, "semi", p.ink));
                            });
                        });
                    }
                });
                ui.add_space(16.0);
                ui.horizontal(|ui| {
                    padlock(ui, p);
                    ui.add_space(2.0);
                    ui.label(t("Works offline. Nothing leaves this computer.", 13.0, "", p.soft));
                });
                "Done"
            }
        };

        // The main button sits at the bottom of the window when there's room.
        let used = ui.cursor().top() - top;
        let free = viewport_h - used - 48.0;
        ui.add_space(free.max(24.0));
        if wide(ui, p, label, Kind::Primary) {
            match page {
                1 => {
                    let lines: Vec<&str> = self.reasons.iter().map(|r| r.trim()).filter(|r| !r.is_empty()).collect();
                    if !lines.is_empty() {
                        self.send(ctx, "set-reasons", &lines.join("|"));
                    }
                    self.tour = Some(2);
                }
                2 => {
                    if !on_user {
                        let marker = tour_marker();
                        let _ = std::fs::create_dir_all(marker.parent().unwrap());
                        let _ = std::fs::write(marker, "page 3");
                        self.send(ctx, "lock", "");
                    }
                    self.tour = Some(3);
                }
                n if n + 1 >= TOUR_STEPS => self.finish_tour(),
                n => self.tour = Some(n + 1),
            }
        }
    }
}

fn main() -> eframe::Result {
    let args: Vec<String> = std::env::args().collect();
    if let Some(i) = args.iter().position(|a| a == "--install") {
        let path = args.get(i + 1).cloned().unwrap_or_default();
        return install_window(path);
    }
    if args.iter().any(|a| a == "--remove") {
        remove_from_windows();
        return Ok(());
    }
    // At sign-in Paladin starts by the clock only; opening it from Start shows the window.
    let background = args.iter().any(|a| a == "--background");
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Paladin")
            .with_inner_size([820.0, 780.0])
            .with_min_inner_size([640.0, 520.0])
            .with_visible(!background)
            .with_icon(egui::IconData { rgba: include_bytes!("../../../assets/icon64.rgba").to_vec(), width: 64, height: 64 }),
        ..Default::default()
    };
    if std::env::var_os("PALADIN_SHOTS").is_none() && tray::show_running(!background) {
        return Ok(());
    }
    eframe::run_native("Paladin", options, Box::new(|cc| Ok(Box::new(App::new(cc)))))
}


mod tray;

/// Development only: `PALADIN_SHOTS=<folder>` walks through every screen in both themes and saves each as raw RGBA,
/// so the look can be checked against the design without a window on anyone's screen.
#[cfg(debug_assertions)]
mod shots;

/// A drop-down that looks like the text boxes beside it: same height, border and fill.
fn combo(ui: &mut Ui, p: &Palette, id: &str, shown: &str, width: f32, items: impl FnOnce(&mut Ui)) {
    ui.scope(|ui| {
        let s = ui.style_mut();
        s.spacing.interact_size.y = 42.0;
        s.spacing.button_padding = Vec2::new(12.0, 11.0);
        for w in [&mut s.visuals.widgets.inactive, &mut s.visuals.widgets.hovered, &mut s.visuals.widgets.active, &mut s.visuals.widgets.open] {
            w.weak_bg_fill = p.card;
            w.bg_fill = p.card;
            w.corner_radius = CornerRadius::same(12);
            w.bg_stroke = Stroke::new(1.5, p.input);
            w.fg_stroke = Stroke::new(1.5, p.ink);
        }
        egui::ComboBox::from_id_salt(id).selected_text(t(shown, 16.0, "", p.ink)).width(width).height(260.0).show_ui(ui, items);
    });
}

/// How long this PC's own changes wait: nothing while settling in (until "Start my time lock"), then the lock.
fn pc_wait(st: &Value) -> String {
    if st["settled"].as_bool() == Some(false) { delay_text(0) } else { delay_text(st["delay_minutes"].as_i64().unwrap_or(24 * 60)) }
}

fn waits_label(st: &Value, wait: &str) -> String {
    if st["settled"].as_bool() == Some(false) { "Instant while you're settling in".into() } else { format!("Waits {wait}") }
}
