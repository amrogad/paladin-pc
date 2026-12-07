use super::*;

pub(crate) fn hand(r: &Response) {
    if r.hovered() {
        r.ctx.set_cursor_icon(CursorIcon::PointingHand);
    }
}

/// The soft gold light at the top of the page (light theme only).
pub(crate) fn glow(ui: &Ui, rect: Rect, rx: f32, ry: f32) {
    let center = Pos2::new(rect.center().x, rect.top());
    let mut mesh = Mesh::default();
    mesh.colored_vertex(center, rgba(255, 217, 120, 0.30));
    let steps = 64;
    for i in 0..=steps {
        let a = std::f32::consts::PI * i as f32 / steps as f32;
        mesh.colored_vertex(Pos2::new(center.x + rx * a.cos(), center.y + ry * a.sin()), Color32::TRANSPARENT);
    }
    for i in 1..=steps as u32 {
        mesh.add_triangle(0, i, i + 1);
    }
    ui.painter().with_clip_rect(rect).add(egui::Shape::mesh(mesh));
}

pub(crate) fn logo(ui: &mut Ui, tex: &TextureHandle, side: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(side), Sense::hover());
    ui.painter().image(tex.id(), rect, Rect::from_min_max(Pos2::ZERO, Pos2::new(1.0, 1.0)), Color32::WHITE);
}

pub(crate) fn card(ui: &mut Ui, p: &Palette, add: impl FnOnce(&mut Ui)) {
    let shadow = if p.shadow { Shadow { offset: [0, 10], blur: 28, spread: 0, color: rgba(20, 40, 90, 0.07) } } else { Shadow::NONE };
    egui::Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(24)
        .shadow(shadow)
        .inner_margin(Margin { left: 24, right: 24, top: 20, bottom: 24 })
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.spacing_mut().item_spacing.y = 0.0;
            add(ui);
        });
    ui.add_space(16.0);
}

pub(crate) fn title(ui: &mut Ui, p: &Palette, text: &str) {
    ui.label(t(text, 20.0, "x", p.ink));
}

pub(crate) fn note(ui: &mut Ui, p: &Palette, text: &str, size: f32) {
    ui.label(t(text, size, "", p.soft));
}

pub(crate) fn divider(ui: &mut Ui, p: &Palette, space: f32) {
    ui.add_space(space);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.0), Sense::hover());
    ui.painter().rect_filled(rect, 0.0, p.divider);
    ui.add_space(space);
}

#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Kind {
    Primary,
    Secondary,
    Plain,
}

/// A button with a fixed size, in the design's three styles.
pub(crate) fn button(ui: &mut Ui, p: &Palette, text: &str, kind: Kind, size: Vec2, radius: u8, font: f32) -> Response {
    let (rect, r) = ui.allocate_exact_size(size, Sense::click());
    let (fill, color) = match kind {
        Kind::Primary => (p.primary, Color32::WHITE),
        Kind::Secondary => (p.chip, p.ink),
        Kind::Plain => (Color32::TRANSPARENT, p.ink),
    };
    let fill = if r.hovered() && kind != Kind::Plain { fill.gamma_multiply(0.9) } else { fill };
    ui.painter().rect_filled(rect, radius, fill);
    let text_color = if r.hovered() && kind == Kind::Plain { p.primary } else { color };
    ui.painter().text(rect.center(), Align2::CENTER_CENTER, text, FontId::new(font, FontFamily::Name("semi".into())), text_color);
    focus_ring(ui, &r, rect, radius, p);
    // Screen readers hear a name, not a symbol.
    let name = match text {
        "+" => "One more",
        "−" => "One less",
        other => other,
    }
    .to_string();
    r.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, name.clone()));
    hand(&r);
    r
}

/// A visible ring on the control that has keyboard focus (WCAG 2.4.7).
pub(crate) fn focus_ring(ui: &Ui, r: &Response, rect: Rect, radius: u8, p: &Palette) {
    if r.has_focus() {
        ui.painter().rect_stroke(rect.expand(3.0), radius.saturating_add(3), Stroke::new(2.0, p.primary), egui::StrokeKind::Outside);
    }
}

pub(crate) fn wide(ui: &mut Ui, p: &Palette, text: &str, kind: Kind) -> bool {
    let w = ui.available_width();
    button(ui, p, text, kind, Vec2::new(w, 48.0), 14, 16.0).clicked()
}

/// The design's switch: a blue pill with a white knob and a check when on.
pub(crate) fn switch(ui: &mut Ui, p: &Palette, on: bool) -> Response {
    let (rect, r) = ui.allocate_exact_size(Vec2::new(48.0, 28.0), Sense::click());
    let painter = ui.painter();
    painter.rect_filled(rect, 14, if on { p.primary } else { p.track.gamma_multiply(2.0) });
    let knob = if on { Pos2::new(rect.right() - 14.0, rect.center().y) } else { Pos2::new(rect.left() + 14.0, rect.center().y) };
    painter.circle_filled(knob, 11.0, Color32::WHITE);
    if on {
        let c = knob;
        painter.line_segment([c + Vec2::new(-4.5, 0.0), c + Vec2::new(-1.2, 3.3)], Stroke::new(2.0, p.primary));
        painter.line_segment([c + Vec2::new(-1.2, 3.3), c + Vec2::new(4.8, -3.3)], Stroke::new(2.0, p.primary));
    }
    focus_ring(ui, &r, rect, 14, p);
    r.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, on, if on { "On" } else { "Off" }));
    hand(&r);
    r
}

/// A row with a title and note on the left and something (a switch, a counter) on the right.
pub(crate) fn row(ui: &mut Ui, p: &Palette, name: &str, hint: Option<&str>, right_w: f32, right: impl FnOnce(&mut Ui)) {
    ui.horizontal(|ui| {
        let left_w = (ui.available_width() - right_w - 12.0).max(80.0);
        ui.allocate_ui_with_layout(Vec2::new(left_w, 0.0), Layout::top_down(Align::Min), |ui| {
            ui.spacing_mut().item_spacing.y = 2.0;
            ui.label(t(name, 16.0, "semi", p.ink));
            if let Some(h) = hint {
                note(ui, p, h, 13.5);
            }
        });
        ui.with_layout(Layout::right_to_left(Align::Center), right);
    });
}

pub(crate) fn counter(ui: &mut Ui, p: &Palette, value: i64) -> Option<i64> {
    let mut out = None;
    ui.spacing_mut().item_spacing.x = 12.0;
    // Right-to-left layout: plus first.
    if button(ui, p, "+", Kind::Secondary, Vec2::splat(40.0), 20, 20.0).clicked() {
        out = Some(value + 1);
    }
    ui.add_sized(Vec2::new(24.0, 40.0), egui::Label::new(t(value.to_string(), 20.0, "semi", p.ink)));
    if button(ui, p, "−", Kind::Secondary, Vec2::splat(40.0), 20, 20.0).clicked() && value > 0 {
        out = Some(value - 1);
    }
    out
}

pub(crate) fn progress(ui: &mut Ui, p: &Palette, fraction: f32, height: f32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    let r = (height / 2.0) as u8;
    ui.painter().rect_filled(rect, r, p.track);
    let mut done = rect;
    done.set_width(rect.width() * fraction.clamp(0.0, 1.0));
    if done.width() > 0.5 {
        ui.painter().rect_filled(done, r, p.primary);
    }
}

pub(crate) fn chevron(ui: &Ui, center: Pos2, left: bool, color: Color32) {
    let d = if left { -1.0 } else { 1.0 };
    let s = Stroke::new(2.0, color);
    ui.painter().line_segment([center + Vec2::new(-3.0 * d, -6.0), center + Vec2::new(3.0 * d, 0.0)], s);
    ui.painter().line_segment([center + Vec2::new(3.0 * d, 0.0), center + Vec2::new(-3.0 * d, 6.0)], s);
}

/// Small line icons for the route card: a monitor or a person.
pub(crate) fn route_icon(ui: &mut Ui, p: &Palette, person: bool) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
    let painter = ui.painter();
    painter.rect_filled(rect, 10, p.chip);
    let c = rect.center();
    let s = Stroke::new(1.6, p.ink);
    if person {
        painter.circle_stroke(c + Vec2::new(0.0, -4.0), 3.5, s);
        let arc: Vec<Pos2> = (0..=12)
            .map(|i| {
                let a = std::f32::consts::PI * (1.0 + i as f32 / 12.0);
                c + Vec2::new(7.0 * a.cos(), 9.0 + 6.0 * a.sin())
            })
            .collect();
        painter.add(egui::Shape::line(arc, s));
    } else {
        painter.rect_stroke(Rect::from_center_size(c + Vec2::new(0.0, -2.0), Vec2::new(16.0, 11.0)), 2, s, egui::StrokeKind::Middle);
        painter.line_segment([c + Vec2::new(-4.0, 7.0), c + Vec2::new(4.0, 7.0)], s);
        painter.line_segment([c + Vec2::new(0.0, 3.5), c + Vec2::new(0.0, 7.0)], s);
    }
}

pub(crate) fn padlock(ui: &mut Ui, p: &Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(12.0, 14.0), Sense::hover());
    let s = Stroke::new(1.3, p.soft);
    let body = Rect::from_min_max(rect.left_top() + Vec2::new(1.0, 6.0), rect.right_bottom());
    ui.painter().rect_stroke(body, 2, s, egui::StrokeKind::Middle);
    let top: Vec<Pos2> = (0..=10)
        .map(|i| {
            let a = std::f32::consts::PI * (1.0 + i as f32 / 10.0);
            Pos2::new(rect.center().x + 0.5 + 3.2 * a.cos(), body.top() + 4.5 * a.sin())
        })
        .collect();
    ui.painter().add(egui::Shape::line(top, s));
}

/// Lays out a column at most `max` wide, centred in the space there is.
pub(crate) fn centered(ui: &mut Ui, max: f32, add: impl FnOnce(&mut Ui)) {
    let w = ui.available_width().min(max);
    let left = ui.cursor().left() + (ui.available_width() - w) / 2.0;
    let rect = Rect::from_min_size(Pos2::new(left, ui.cursor().top()), Vec2::new(w, f32::INFINITY));
    ui.scope_builder(egui::UiBuilder::new().max_rect(rect).layout(Layout::top_down(Align::Min)), |ui| {
        ui.set_width(w);
        add(ui);
    });
}

/// The time lock inside a sentence ("waits 2 hours"); an instant lock reads "waits 0 minutes".
pub(crate) fn delay_text(minutes: i64) -> String {
    if minutes <= 0 { "0 minutes".into() } else { paladin_core::rules::lock_text(minutes) }
}

pub(crate) fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next().map(|f| f.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default()
}
