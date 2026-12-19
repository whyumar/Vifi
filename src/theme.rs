//! Look and feel: one accent colour, soft cards, generous spacing, light and dark.

use eframe::egui::{
    self, Color32, FontFamily, FontId, Frame, Margin, Response, RichText, Rounding, Stroke, TextStyle, Theme, Ui, Vec2,
};

pub const ACCENT: Color32 = Color32::from_rgb(86, 104, 255);
pub const GOOD: Color32 = Color32::from_rgb(34, 180, 94);
pub const BAD: Color32 = Color32::from_rgb(235, 68, 68);
pub const WARN: Color32 = Color32::from_rgb(235, 150, 15);

pub struct Pal {
    pub bg: Color32,
    pub card: Color32,
    pub field: Color32,
    pub stroke: Color32,
    pub text: Color32,
    pub muted: Color32,
}

pub fn pal(dark: bool) -> Pal {
    if dark {
        Pal {
            bg: Color32::from_rgb(15, 17, 21),
            card: Color32::from_rgb(23, 26, 33),
            field: Color32::from_rgb(32, 36, 45),
            stroke: Color32::from_rgb(40, 45, 56),
            text: Color32::from_rgb(230, 232, 238),
            muted: Color32::from_rgb(141, 148, 163),
        }
    } else {
        Pal {
            bg: Color32::from_rgb(244, 245, 248),
            card: Color32::WHITE,
            field: Color32::from_rgb(241, 242, 246),
            stroke: Color32::from_rgb(227, 230, 236),
            text: Color32::from_rgb(20, 23, 31),
            muted: Color32::from_rgb(107, 114, 128),
        }
    }
}

fn visuals(dark: bool) -> egui::Visuals {
    let p = pal(dark);
    let mut v = if dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    v.panel_fill = p.bg;
    v.window_fill = p.card;
    v.window_stroke = Stroke::new(1.0, p.stroke);
    v.window_rounding = Rounding::same(16.0);
    v.extreme_bg_color = p.field;
    v.faint_bg_color = p.field;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = ACCENT;
    v.selection.bg_fill = ACCENT.gamma_multiply(0.45);
    v.selection.stroke = Stroke::new(1.0, ACCENT);
    let r = Rounding::same(10.0);
    for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
        w.rounding = r;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.stroke);
    v.widgets.inactive.bg_fill = p.field;
    v.widgets.inactive.weak_bg_fill = p.field;
    v.widgets.inactive.bg_stroke = Stroke::new(1.0, p.stroke);
    v.widgets.hovered.bg_fill = p.field;
    v.widgets.hovered.weak_bg_fill = if dark { Color32::from_rgb(40, 45, 57) } else { Color32::from_rgb(232, 234, 240) };
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, ACCENT.gamma_multiply(0.7));
    v.widgets.active.bg_stroke = Stroke::new(1.0, ACCENT);
    v
}

pub fn install(ctx: &egui::Context) {
    ctx.set_visuals_of(Theme::Dark, visuals(true));
    ctx.set_visuals_of(Theme::Light, visuals(false));
    for theme in [Theme::Dark, Theme::Light] {
        ctx.style_mut_of(theme, |s| {
            s.spacing.item_spacing = Vec2::new(8.0, 8.0);
            s.spacing.button_padding = Vec2::new(14.0, 7.0);
            s.spacing.interact_size.y = 32.0;
            s.spacing.text_edit_width = 200.0;
            s.text_styles = [
                (TextStyle::Heading, FontId::new(20.0, FontFamily::Proportional)),
                (TextStyle::Body, FontId::new(14.5, FontFamily::Proportional)),
                (TextStyle::Button, FontId::new(14.5, FontFamily::Proportional)),
                (TextStyle::Small, FontId::new(12.0, FontFamily::Proportional)),
                (TextStyle::Monospace, FontId::new(12.5, FontFamily::Monospace)),
            ]
            .into();
        });
    }
}

pub fn dark(ui: &Ui) -> bool {
    ui.visuals().dark_mode
}

/// A titled rounded container.
pub fn card<R>(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui) -> R) -> R {
    let p = pal(dark(ui));
    Frame::none()
        .fill(p.card)
        .stroke(Stroke::new(1.0, p.stroke))
        .rounding(Rounding::same(14.0))
        .inner_margin(Margin::same(14.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            if !title.is_empty() {
                ui.label(RichText::new(title.to_uppercase()).size(11.5).color(p.muted).strong());
                ui.add_space(2.0);
            }
            add(ui)
        })
        .inner
}

pub fn muted(ui: &Ui, text: &str) -> RichText {
    RichText::new(text).color(pal(dark(ui)).muted)
}

pub fn small_label(ui: &mut Ui, text: &str) {
    let m = muted(ui, text).size(12.0);
    ui.label(m);
}

/// Equal-width pill buttons; returns true if the selection changed.
pub fn segmented<T: Copy + PartialEq>(ui: &mut Ui, value: &mut T, opts: &[(T, &str)]) -> bool {
    let p = pal(dark(ui));
    let mut changed = false;
    let gap = ui.spacing().item_spacing.x;
    let w = ((ui.available_width() - gap * (opts.len() as f32 - 1.0)) / opts.len() as f32).max(40.0);
    ui.horizontal(|ui| {
        for (v, label) in opts {
            let sel = *value == *v;
            let btn = egui::Button::new(RichText::new(*label).color(if sel { Color32::WHITE } else { p.text }))
                .fill(if sel { ACCENT } else { p.field })
                .stroke(Stroke::NONE)
                .rounding(Rounding::same(10.0))
                .min_size(Vec2::new(w, 34.0));
            if ui.add(btn).clicked() && !sel {
                *value = *v;
                changed = true;
            }
        }
    });
    changed
}

/// Wide call-to-action button.
pub fn primary_button(ui: &mut Ui, text: &str, color: Color32, enabled: bool) -> Response {
    let btn = egui::Button::new(RichText::new(text).size(16.0).strong().color(Color32::WHITE))
        .fill(color)
        .stroke(Stroke::NONE)
        .rounding(Rounding::same(12.0))
        .min_size(Vec2::new(ui.available_width(), 46.0));
    ui.add_enabled(enabled, btn)
}

pub fn secondary_button(ui: &mut Ui, text: &str) -> Response {
    let p = pal(dark(ui));
    ui.add(
        egui::Button::new(RichText::new(text).color(p.text))
            .fill(p.field)
            .stroke(Stroke::new(1.0, p.stroke))
            .rounding(Rounding::same(10.0)),
    )
}

pub fn text_field(ui: &mut Ui, label: &str, value: &mut String, hint: &str, password: bool) -> Response {
    small_label(ui, label);
    ui.add(egui::TextEdit::singleline(value).hint_text(hint).password(password).desired_width(f32::INFINITY).margin(Margin::symmetric(10.0, 8.0)))
}

pub fn dot(ui: &mut Ui, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(10.0), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 5.0, color);
}

pub fn banner(ui: &mut Ui, color: Color32, add: impl FnOnce(&mut Ui)) {
    Frame::none()
        .fill(color.gamma_multiply(0.14))
        .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
        .rounding(Rounding::same(12.0))
        .inner_margin(Margin::same(12.0))
        .show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            add(ui)
        });
}
