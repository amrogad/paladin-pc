use super::*;

/// The design's colours for one theme.
pub(crate) struct Palette {
    pub(crate) page: Color32,
    pub(crate) glow: bool,
    pub(crate) card: Color32,
    pub(crate) border: Color32,
    pub(crate) ink: Color32,
    pub(crate) soft: Color32,
    pub(crate) chip: Color32,
    pub(crate) primary: Color32,
    pub(crate) divider: Color32,
    pub(crate) input: Color32,
    pub(crate) track: Color32,
    pub(crate) shadow: bool,
}

pub(crate) const BLUE: Color32 = Color32::from_rgb(0x25, 0x63, 0xeb);

pub(crate) fn rgba(r: u8, g: u8, b: u8, a: f32) -> Color32 {
    Color32::from_rgba_unmultiplied(r, g, b, (a * 255.0).round() as u8)
}

pub(crate) fn palette(theme: Theme) -> Palette {
    match theme {
        Theme::Light => Palette {
            page: Color32::from_rgb(0xef, 0xf4, 0xfc),
            glow: true,
            card: Color32::WHITE,
            border: Color32::from_rgb(0xdf, 0xe7, 0xf5),
            ink: Color32::from_rgb(0x14, 0x1b, 0x2d),
            soft: Color32::from_rgb(0x4a, 0x54, 0x70),
            chip: Color32::from_rgb(0xe7, 0xee, 0xfa),
            primary: BLUE,
            divider: rgba(20, 27, 45, 0.08),
            input: rgba(20, 27, 45, 0.5),
            track: rgba(20, 27, 45, 0.10),
            shadow: true,
        },
        Theme::Dark => Palette {
            page: Color32::from_rgb(0x0d, 0x13, 0x22),
            glow: false,
            card: Color32::from_rgb(0x16, 0x1f, 0x35),
            border: Color32::from_rgb(0x22, 0x2c, 0x47),
            ink: Color32::from_rgb(0xf6, 0xf2, 0xe7),
            soft: Color32::from_rgb(0xaa, 0xb2, 0xc7),
            chip: Color32::from_rgb(0x22, 0x2c, 0x47),
            primary: BLUE,
            divider: rgba(255, 255, 255, 0.08),
            input: rgba(255, 255, 255, 0.4),
            track: rgba(255, 255, 255, 0.12),
            shadow: false,
        },
    }
}

pub(crate) fn fonts() -> FontDefinitions {
    let mut f = FontDefinitions::default();
    for (name, bytes) in [
        ("inter", &include_bytes!("../../../assets/fonts/Inter-Regular.ttf")[..]),
        ("inter-semi", &include_bytes!("../../../assets/fonts/Inter-SemiBold.ttf")[..]),
    ] {
        f.font_data.insert(name.into(), Arc::new(FontData::from_static(bytes)));
    }
    // Inter covers Latin, Greek and Cyrillic; the built-in fonts stay behind it for anything else.
    let fallback = f.families[&FontFamily::Proportional].clone();
    f.families.get_mut(&FontFamily::Proportional).unwrap().insert(0, "inter".into());
    // Two weights only, as on the phone: regular text, semi-bold for everything heavier.
    for (family, font) in [("semi", "inter-semi"), ("bold", "inter-semi"), ("x", "inter-semi")] {
        let mut list = vec![font.to_string()];
        list.extend(fallback.iter().cloned());
        f.families.insert(FontFamily::Name(family.into()), list);
    }
    f
}

/// Text in Inter: "" regular; "semi", "bold" and "x" all draw semi-bold.
pub(crate) fn t(text: impl Into<String>, size: f32, weight: &str, color: Color32) -> RichText {
    let family = if weight.is_empty() { FontFamily::Proportional } else { FontFamily::Name(weight.into()) };
    RichText::new(text).font(FontId::new(size, family)).color(color).line_height(Some((size * 1.4).round()))
}

pub(crate) fn texture(ctx: &egui::Context, name: &str, side: usize, rgba: &[u8]) -> TextureHandle {
    ctx.load_texture(name, egui::ColorImage::from_rgba_unmultiplied([side, side], rgba), TextureOptions::LINEAR)
}

pub(crate) fn style(ctx: &egui::Context) {
    ctx.set_fonts(fonts());
    for theme in [Theme::Light, Theme::Dark] {
        let p = palette(theme);
        let mut v = if theme == Theme::Light { egui::Visuals::light() } else { egui::Visuals::dark() };
        v.panel_fill = p.page;
        v.window_fill = p.card;
        v.extreme_bg_color = p.card;
        v.override_text_color = Some(p.ink);
        v.selection.bg_fill = p.primary;
        v.selection.stroke = Stroke::new(1.0, Color32::WHITE);
        v.text_cursor.stroke = Stroke::new(2.0, p.primary);
        v.widgets.inactive.bg_stroke = Stroke::new(1.5, p.input);
        v.widgets.hovered.bg_stroke = Stroke::new(1.5, p.input);
        v.widgets.active.bg_stroke = Stroke::new(2.0, p.primary);
        v.widgets.inactive.corner_radius = CornerRadius::same(12);
        v.widgets.hovered.corner_radius = CornerRadius::same(12);
        v.widgets.active.corner_radius = CornerRadius::same(12);
        ctx.set_visuals_of(theme, v);
    }
}
