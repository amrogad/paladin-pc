use super::*;

pub struct Shots {
    dir: PathBuf,
    index: usize,
    frames: u32,
    asked: bool,
}

const VIEWS: &[(&str, Screen, Option<usize>, Option<f32>)] = &[
    ("1-home", Screen::Home, None, None),
    ("2-sites", Screen::Sites, None, None),
    ("3-rules", Screen::Rules, None, None),
    ("3b-notes", Screen::Rules, None, Some(700.0)),
    ("2b-own-rules", Screen::Sites, None, Some(520.0)),
    ("4-waiting", Screen::Waiting, None, None),
    ("5-settings", Screen::Settings, None, None),
    ("tour-1", Screen::Home, Some(0), None),
    ("tour-2", Screen::Home, Some(1), None),
    ("tour-3", Screen::Home, Some(2), None),
    ("tour-4", Screen::Home, Some(3), None),
    ("tour-5", Screen::Home, Some(4), None),
    ("tour-6", Screen::Home, Some(5), None),
    ("tour-7", Screen::Home, Some(6), None),
];

impl Shots {
    pub fn from_env() -> Option<Shots> {
        std::env::var_os("PALADIN_SHOTS").map(|d| Shots { dir: PathBuf::from(d), index: 0, frames: 0, asked: false })
    }
}

impl App {
    pub fn shoot(&mut self, ctx: &egui::Context) {
        let Some(sh) = self.shots.as_mut() else { return };
        let total = VIEWS.len() * 2;
        let shots_taken: Vec<_> = ctx.input(|i| {
            i.raw.events.iter().filter_map(|e| if let egui::Event::Screenshot { image, .. } = e { Some(image.clone()) } else { None }).collect()
        });
        for image in shots_taken {
            let (name, ..) = VIEWS[sh.index % VIEWS.len()];
            let theme = if sh.index < VIEWS.len() { "light" } else { "dark" };
            let [w, h] = image.size;
            let bytes: Vec<u8> = image.pixels.iter().flat_map(|c| c.to_array()).collect();
            let _ = std::fs::write(sh.dir.join(format!("{name}-{theme}-{w}x{h}.rgba")), bytes);
            sh.index += 1;
            sh.frames = 0;
            sh.asked = false;
        }
        if sh.index >= total {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        let (_, screen, tour, scroll) = VIEWS[sh.index % VIEWS.len()];
        let theme = if sh.index < VIEWS.len() { Theme::Light } else { Theme::Dark };
        ctx.set_theme(theme);
        sh.frames += 1;
        let ready = sh.frames > 8 && self.shared.lock().unwrap().status.is_some();
        if ready && !sh.asked {
            sh.asked = true;
            ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
        }
        self.tour = tour;
        self.screen = screen;
        self.scroll_to = scroll;
        ctx.request_repaint();
    }
}
