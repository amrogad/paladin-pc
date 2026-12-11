use super::*;

/// The window the right-click "Paladin" menu opens: "Run as admin" (one run of this exact file, after the
/// time lock) or "Allow this app" (it runs normally after the time lock).
pub(crate) fn install_window(path: String, allow: bool) -> eframe::Result {
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Paladin")
            .with_inner_size([480.0, 480.0])
            .with_resizable(false)
            .with_icon(egui::IconData { rgba: include_bytes!("../../../assets/icon64.rgba").to_vec(), width: 64, height: 64 }),
        ..Default::default()
    };
    eframe::run_native("Paladin", options, Box::new(move |cc| Ok(Box::new(Installer::new(cc, path, allow)))))
}

#[derive(Default)]
pub(crate) struct InstallState {
    info: Option<Value>,
    busy: bool,
    done: Option<String>,
}

pub(crate) struct Installer {
    path: String,
    allow: bool,
    state: Arc<Mutex<InstallState>>,
    logo: TextureHandle,
}

impl Installer {
    fn new(cc: &eframe::CreationContext, path: String, allow: bool) -> Installer {
        style(&cc.egui_ctx);
        let state = Arc::new(Mutex::new(InstallState::default()));
        let (st, ctx, p) = (state.clone(), cc.egui_ctx.clone(), path.clone());
        // Allowing needs nothing read first: the service reads the app's names when asked.
        if allow {
            state.lock().unwrap().info = Some(serde_json::json!({}));
        }
        std::thread::spawn(move || {
            if allow {
                return;
            }
            let info = ipc::ask("file-check", &p)
                .map(|t| serde_json::from_str(&t).unwrap_or_else(|_| serde_json::json!({ "error": t })))
                .unwrap_or_else(|e| serde_json::json!({ "error": e.to_string() }));
            st.lock().unwrap().info = Some(info);
            ctx.request_repaint();
        });
        Installer { path, allow, state, logo: texture(&cc.egui_ctx, "logo112", 112, include_bytes!("../../../assets/logo112.rgba")) }
    }
}

impl eframe::App for Installer {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let p = palette(ctx.theme());
        ui.painter().rect_filled(ui.max_rect(), 0.0, p.page);
        let (info, busy, done) = {
            let s = self.state.lock().unwrap();
            (s.info.clone(), s.busy, s.done.clone())
        };
        egui::Frame::new().inner_margin(Margin::same(28)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            logo(ui, &self.logo, 48.0);
            ui.add_space(16.0);
            ui.label(t(if self.allow { "Allow this app?" } else { "Run this as admin?" }, 24.0, "x", p.ink));
            ui.add_space(8.0);
            let name = std::path::Path::new(&self.path).file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
            let Some(info) = info else {
                note(ui, &p, &format!("Checking {name}…"), 15.0);
                return;
            };
            if let Some(err) = info["error"].as_str() {
                note(ui, &p, err, 15.0);
                ui.add_space(20.0);
                if wide(ui, &p, "Close", Kind::Secondary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                return;
            }
            let product = info["product"].as_str().filter(|s| !s.is_empty()).unwrap_or(&name).to_string();
            ui.label(t(product, 17.0, "semi", p.ink));
            if self.allow {
                ui.add_space(18.0);
                if let Some(result) = done {
                    ui.label(t(result, 15.5, "", p.ink));
                    ui.add_space(20.0);
                    if wide(ui, &p, "Close", Kind::Primary) {
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                    return;
                }
                if busy {
                    note(ui, &p, "Reading the app's names…", 14.5);
                    return;
                }
                note(ui, &p, "If Paladin blocks this app (another browser, or one you locked), it can run once your time lock is over. Nothing changes before then, and you can cancel it under Pending.", 14.5);
                ui.add_space(20.0);
                self.buttons(ui, &ctx, &p, "Ask to allow", "allow-file");
                return;
            }
            ui.add_space(4.0);
            let publisher = info["publisher"].as_str().unwrap_or("");
            let from = if info["signed"].as_bool() == Some(true) {
                format!("From {publisher}, checked by its signature.")
            } else {
                "Not signed by its maker.".to_string()
            };
            note(ui, &p, &from, 14.5);
            let hash = info["sha256"].as_str().unwrap_or("");
            if !hash.is_empty() {
                ui.add_space(4.0);
                note(ui, &p, &format!("Fingerprint {}…{}", &hash[..8], &hash[hash.len() - 8..]), 13.0);
            }
            ui.add_space(18.0);
            if let Some(result) = done {
                ui.label(t(result, 15.5, "", p.ink));
                ui.add_space(20.0);
                if wide(ui, &p, "Close", Kind::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                return;
            }
            let refusal = info["refusal"].as_str().unwrap_or("");
            if !refusal.is_empty() {
                note(ui, &p, refusal, 14.5);
                ui.add_space(20.0);
                if wide(ui, &p, "Close", Kind::Secondary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                return;
            }
            if busy {
                note(ui, &p, "Keeping a copy of the file…", 14.5);
                return;
            }
            if info["waiting"].as_bool() == Some(true) {
                note(ui, &p, "This exact file is already waiting. You'll find it under Waiting in Paladin.", 14.5);
                ui.add_space(20.0);
                if wide(ui, &p, "Close", Kind::Primary) {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
                return;
            }
            let wait = info["wait"].as_str().unwrap_or("the time lock");
            // An installer with no quiet mode Paladin knows opens its own window on this screen instead.
            let how = if info["silent"].as_str() == Some("unknown") { "runs it on your screen as admin, once," } else { "installs it quietly" };
            let mut text = if wait == "now" {
                format!("Paladin keeps an exact copy of this file and {how} now: you haven't started your time lock yet.")
            } else {
                format!("Paladin keeps an exact copy of this file and {how} in {wait}, when your time lock is over. Nothing runs before then, and you can cancel it under Waiting.")
            };
            if info["bypass"].as_bool() == Some(true) {
                text.push_str(" It looks like a way around the filter (a VPN, proxy, browser or remote access).");
            }
            note(ui, &p, &text, 14.5);
            ui.add_space(20.0);
            self.buttons(ui, &ctx, &p, "Ask to run as admin", "install-file");
        });
    }
}

impl Installer {
    /// Cancel, and the button that sends the request to the service.
    fn buttons(&self, ui: &mut Ui, ctx: &egui::Context, p: &Palette, label: &str, command: &'static str) {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = 10.0;
            let w = (ui.available_width() - 10.0) / 2.0;
            if button(ui, p, "Cancel", Kind::Secondary, Vec2::new(w, 48.0), 14, 16.0).clicked() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
            if button(ui, p, label, Kind::Primary, Vec2::new(w, 48.0), 14, 16.0).clicked() {
                let (st, c, path) = (self.state.clone(), ctx.clone(), self.path.clone());
                st.lock().unwrap().busy = true;
                std::thread::spawn(move || {
                    let reply = ipc::ask(command, &path).unwrap_or_else(|e| e.to_string());
                    let mut s = st.lock().unwrap();
                    s.busy = false;
                    s.done = Some(reply);
                    c.request_repaint();
                });
            }
        });
    }
}
