use crate::store::Appearance;
use eframe::egui::{self, Align2, Color32 as C, FontId, Rect, RichText, Stroke, TextureHandle, Vec2};

#[derive(Clone, Copy)]
pub struct Palette {
    pub background: C,
    pub surface: C,
    pub hover: C,
    pub text: C,
    pub muted: C,
    pub hairline: C,
    pub accent: C,
    pub tint: C,
    pub pressed: C,
    pub warning: C,
    pub warning_bg: C,
    pub safe: C,
    pub safe_bg: C,
}

impl Palette {
    pub fn from_visuals(visuals: &egui::Visuals) -> Self {
        Self::for_mode(if visuals.dark_mode {
            Appearance::Dark
        } else {
            Appearance::Light
        })
    }

    fn for_mode(mode: Appearance) -> Self {
        match mode {
            Appearance::Light => Self {
                background: C::from_rgb(249, 249, 251),
                surface: C::from_rgb(242, 243, 247),
                hover: C::from_rgb(235, 236, 242),
                text: C::from_rgb(44, 46, 54),
                muted: C::from_rgb(108, 112, 124),
                hairline: C::from_rgb(225, 227, 234),
                accent: C::from_rgb(212, 24, 54),
                tint: C::from_rgb(255, 236, 240),
                pressed: C::from_rgb(248, 214, 222),
                warning: C::from_rgb(168, 84, 18),
                warning_bg: C::from_rgb(255, 244, 232),
                safe: C::from_rgb(20, 134, 74),
                safe_bg: C::from_rgb(232, 249, 239),
            },
            Appearance::Dark => Self {
                background: C::from_rgb(12, 12, 14),
                surface: C::from_rgb(18, 18, 21),
                hover: C::from_rgb(25, 25, 29),
                text: C::from_rgb(244, 244, 247),
                muted: C::from_rgb(142, 142, 152),
                hairline: C::from_rgb(34, 34, 40),
                accent: C::from_rgb(255, 64, 92),
                tint: C::from_rgb(44, 19, 26),
                pressed: C::from_rgb(66, 26, 36),
                warning: C::from_rgb(248, 178, 102),
                warning_bg: C::from_rgb(46, 30, 17),
                safe: C::from_rgb(76, 212, 134),
                safe_bg: C::from_rgb(18, 42, 29),
            },
        }
    }
}

pub const ACTION: C = C::from_rgb(220, 26, 56);
pub const TITLE_HEIGHT: f32 = 44.;
const CAPTION_WIDTH: f32 = 40.;
const CAPTION_RIGHT: f32 = 6.;
pub const TITLE_CONTROLS: f32 = CAPTION_WIDTH * 3. + CAPTION_RIGHT;

/// Loads the exact embedded Serra angel-wing logo PNG pre-downsampled with Lanczos3
/// directly to the exact physical pixel size for 1:1 razor-smooth edges (zero GPU downscale aliasing).
pub fn load_logo_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let px = (46.0 * ctx.pixels_per_point()).round().max(46.0) as u32;
    let img = image::load_from_memory(include_bytes!("../assets/serra.png"))
        .ok()?
        .resize_exact(px, px, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let (w, h) = img.dimensions();
    let color = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture("serra_brand_logo", color, egui::TextureOptions::LINEAR))
}

pub fn load_logo_small_texture(ctx: &egui::Context) -> Option<TextureHandle> {
    let px = (26.0 * ctx.pixels_per_point()).round().max(26.0) as u32;
    let img = image::load_from_memory(include_bytes!("../assets/serra.png"))
        .ok()?
        .resize_exact(px, px, image::imageops::FilterType::Lanczos3)
        .to_rgba8();
    let (w, h) = img.dimensions();
    let color = egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], img.as_raw());
    Some(ctx.load_texture(
        "serra_brand_logo_small",
        color,
        egui::TextureOptions::LINEAR,
    ))
}

pub fn draw_logo(ui: &mut egui::Ui, logo: Option<&TextureHandle>, size: f32) {
    if let Some(tex) = logo {
        ui.add(egui::Image::from_texture((tex.id(), Vec2::splat(size))));
    }
}

pub fn title_bar(ctx: &egui::Context, palette: Palette, logo: Option<&TextureHandle>) {
    use egui::{pos2, vec2, ViewportCommand};
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    egui::TopBottomPanel::top("window_title")
        .exact_height(TITLE_HEIGHT)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(palette.background))
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width(), TITLE_HEIGHT),
                egui::Sense::hover(),
            );
            let center = rect.center().y;
            let painter = ui.painter();

            // Exact same full-bleed Serra angel-wing logo as taskbar, tray, and shortcuts
            let logo_rect = Rect::from_center_size(pos2(rect.left() + 28., center), vec2(26., 26.));
            if let Some(tex) = logo {
                painter.image(
                    tex.id(),
                    logo_rect,
                    Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
                    C::WHITE,
                );
            }
            painter.text(
                pos2(logo_rect.right() + 9., center),
                Align2::LEFT_CENTER,
                "Serra",
                bold(15.5),
                palette.text,
            );

            let controls = [
                ("Minimize", ViewportCommand::Minimized(true)),
                (
                    if maximized {
                        "Restore down"
                    } else {
                        "Maximize"
                    },
                    ViewportCommand::Maximized(!maximized),
                ),
                ("Close", ViewportCommand::Close),
            ];
            for (index, (label, command)) in controls.into_iter().enumerate() {
                let x = rect.right() - CAPTION_RIGHT - (3 - index) as f32 * CAPTION_WIDTH;
                let bounds = Rect::from_min_size(pos2(x + 2., center - 14.), vec2(36., 28.));
                let response = ui.interact(bounds, ui.id().with(index), egui::Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                });
                let close = index == 2;
                let hover = response.hovered() || response.has_focus();
                if hover {
                    painter.rect_filled(bounds, 7., if close { ACTION } else { palette.hover });
                }
                let ink = if close && hover {
                    C::WHITE
                } else {
                    palette.muted
                };
                let stroke = Stroke::new(1.25_f32, ink);
                let at = bounds.center();
                let tile = |at| Rect::from_center_size(at, vec2(9.5, 9.5));
                match index {
                    0 => {
                        painter.line_segment([at - vec2(4.5, 0.), at + vec2(4.5, 0.)], stroke);
                    }
                    1 => {
                        if maximized {
                            painter.rect_stroke(
                                tile(at + vec2(1.5, -1.5)),
                                1.,
                                stroke,
                                egui::StrokeKind::Inside,
                            );
                            painter.rect_filled(
                                tile(at + vec2(-1.5, 1.5)),
                                1.,
                                if hover {
                                    palette.hover
                                } else {
                                    palette.background
                                },
                            );
                            painter.rect_stroke(
                                tile(at + vec2(-1.5, 1.5)),
                                1.,
                                stroke,
                                egui::StrokeKind::Inside,
                            );
                        } else {
                            painter.rect_stroke(tile(at), 1., stroke, egui::StrokeKind::Inside);
                        }
                    }
                    _ => {
                        for dy in [-4.2, 4.2] {
                            let delta = vec2(4.2, dy);
                            painter.line_segment([at - delta, at + delta], stroke);
                        }
                    }
                }
                if response.on_hover_text(label).clicked() {
                    ctx.send_viewport_cmd(command);
                }
            }
        });
}

pub fn window_outline(ctx: &egui::Context, palette: Palette) {
    if !ctx.input(|i| i.viewport().maximized.unwrap_or(false)) {
        let pixel = 1. / ctx.pixels_per_point();
        let painter = ctx.layer_painter(egui::LayerId::new(
            egui::Order::Foreground,
            egui::Id::new("window_outline"),
        ));
        painter.rect_stroke(
            ctx.screen_rect(),
            12.,
            Stroke::new(pixel, palette.hairline),
            egui::StrokeKind::Inside,
        );
    }
}

pub fn bold(n: f32) -> FontId {
    FontId::new(n, egui::FontFamily::Name("Strong".into()))
}

pub fn install(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::default();
    let regular = std::fs::read(r"C:\Windows\Fonts\segoeui.ttf")
        .map(egui::FontData::from_owned)
        .unwrap_or_else(|_| egui::FontData::from_static(include_bytes!("../assets/Inter-Text.ttf")));
    let semibold = std::fs::read(r"C:\Windows\Fonts\seguisb.ttf")
        .map(egui::FontData::from_owned)
        .unwrap_or_else(|_| {
            egui::FontData::from_static(include_bytes!("../assets/Inter-Semibold.ttf"))
        });
    f.font_data.insert("UiRegular".into(), regular.into());
    f.font_data.insert("UiMedium".into(), semibold.into());
    let a = f.families.get_mut(&egui::FontFamily::Proportional).unwrap();
    a.insert(0, "UiRegular".into());
    let mut b = a.clone();
    b.insert(0, "UiMedium".into());
    f.families
        .insert(egui::FontFamily::Name("Strong".into()), b);
    ctx.set_fonts(f);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8., 6.);
        s.spacing.button_padding = egui::vec2(13., 6.);
        s.spacing.interact_size.y = 30.;
        s.text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(14.));
        s.text_styles.insert(egui::TextStyle::Button, bold(13.));
    });
    ctx.tessellation_options_mut(|t| {
        t.feathering = true;
        t.feathering_size_in_pixels = 1.0;
    });
}

pub fn apply(ctx: &egui::Context, mode: Appearance) {
    let p = Palette::for_mode(mode);
    let (theme, native, mut v) = match mode {
        Appearance::Light => (
            egui::ThemePreference::Light,
            egui::SystemTheme::Light,
            egui::Visuals::light(),
        ),
        Appearance::Dark => (
            egui::ThemePreference::Dark,
            egui::SystemTheme::Dark,
            egui::Visuals::dark(),
        ),
    };
    v.panel_fill = p.background;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.background;
    v.faint_bg_color = p.surface;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.accent;
    v.selection.bg_fill = p.tint;
    v.selection.stroke = Stroke::new(1.0_f32, p.accent);
    v.window_corner_radius = 14.into();
    v.menu_corner_radius = 10.into();
    v.window_stroke = Stroke::new(1.0_f32, p.hairline);
    let control_border = match mode {
        Appearance::Light => C::from_rgb(206, 208, 216),
        Appearance::Dark => p.hairline,
    };
    for (w, fill) in [
        (&mut v.widgets.inactive, p.surface),
        (&mut v.widgets.hovered, p.hover),
        (&mut v.widgets.active, p.pressed),
        (&mut v.widgets.open, p.hover),
    ] {
        w.weak_bg_fill = fill;
        w.bg_fill = fill;
        w.corner_radius = 8.into();
        w.bg_stroke = Stroke::new(1.0_f32, control_border);
        w.fg_stroke = Stroke::new(1.3_f32, p.text);
        w.expansion = 0.;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.hairline);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.muted);
    ctx.set_theme(theme);
    ctx.set_visuals(v);
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(native));
}

pub fn hairline(ui: &mut egui::Ui, p: Palette) {
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.), egui::Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, Stroke::new(1.0_f32, p.hairline));
}

pub fn note(ui: &mut egui::Ui, s: impl Into<String>) {
    ui.label(
        RichText::new(s.into())
            .size(12.5)
            .color(Palette::from_visuals(ui.visuals()).muted),
    );
}

fn paint_centered_button(
    ui: &mut egui::Ui,
    label: &str,
    font: FontId,
    text_color: C,
    fill: C,
    hover_fill: C,
    active_fill: C,
    stroke: Stroke,
    corner_radius: f32,
    pad_x: f32,
    height: f32,
) -> egui::Response {
    let enabled = ui.is_enabled();
    let fg = if enabled {
        text_color
    } else {
        text_color.gamma_multiply(0.6)
    };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    let size = Vec2::new(galley.size().x + pad_x * 2., height);
    let (rect, resp) = ui.allocate_exact_size(size, egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let bg = if !enabled {
            fill.gamma_multiply(0.55)
        } else if resp.is_pointer_button_down_on() {
            active_fill
        } else if resp.hovered() {
            hover_fill
        } else {
            fill
        };
        if bg != C::TRANSPARENT {
            ui.painter().rect_filled(rect, corner_radius, bg);
        }
        if stroke != Stroke::NONE {
            ui.painter()
                .rect_stroke(rect, corner_radius, stroke, egui::StrokeKind::Inside);
        }
        let bounds = galley.mesh_bounds;
        let center_offset = if bounds.is_positive() {
            bounds.center().to_vec2()
        } else {
            galley.size() * 0.5
        };
        let pos = egui::pos2(
            (rect.center().x - center_offset.x).round(),
            (rect.center().y - center_offset.y).round(),
        );
        ui.painter().galley(pos, galley, fg);
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn primary(ui: &mut egui::Ui, s: &str) -> egui::Response {
    paint_centered_button(
        ui,
        s,
        bold(13.),
        C::WHITE,
        ACTION,
        C::from_rgb(224, 34, 68),
        C::from_rgb(176, 16, 46),
        Stroke::NONE,
        8.,
        13.,
        32.,
    )
}

pub fn subtle_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    paint_centered_button(
        ui,
        label,
        bold(12.5),
        p.text,
        p.surface,
        p.hover,
        p.pressed,
        Stroke::new(1.0_f32, p.hairline),
        8.,
        13.,
        28.,
    )
}

pub fn ghost_button(ui: &mut egui::Ui, label: &str, destructive: bool) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    let color = if destructive { p.accent } else { p.muted };
    paint_centered_button(
        ui,
        label,
        bold(12.5),
        color,
        C::TRANSPARENT,
        p.hover,
        p.pressed,
        Stroke::NONE,
        7.,
        10.,
        26.,
    )
}

/// Ultra-minimalist top text tab with a razor-thin crimson underline when active.
pub fn top_tab(ui: &mut egui::Ui, label: &str, active: bool, badge: usize) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let fg = if active { p.text } else { p.muted };
    let font = if active {
        bold(13.5)
    } else {
        FontId::proportional(13.5)
    };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    let badge_w = if badge > 0 { 22. } else { 0. };
    let w = galley.size().x + 22. + badge_w;
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(w, 36.), egui::Sense::click());
    let text_fg = if active || resp.hovered() { p.text } else { p.muted };
    let text_x = rect.left() + 11.;
    ui.painter().text(
        egui::pos2(text_x, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        if active {
            bold(14.)
        } else {
            FontId::proportional(14.)
        },
        text_fg,
    );
    if badge > 0 {
        let btxt = if badge > 99 {
            "99+".to_owned()
        } else {
            badge.to_string()
        };
        let pill = Rect::from_center_size(
            egui::pos2(rect.right() - 14., rect.center().y),
            Vec2::new(if btxt.len() > 2 { 24. } else { 18. }, 16.),
        );
        ui.painter().rect_filled(pill, 8., ACTION);
        ui.painter()
            .text(pill.center(), Align2::CENTER_CENTER, btxt, bold(10.5), C::WHITE);
    }
    if active {
        ui.painter().hline(
            (rect.left() + 8.)..=(rect.right() - 8.),
            rect.bottom() - 1.,
            Stroke::new(2.0_f32, p.accent),
        );
    }
    resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked()
}

pub fn segment(ui: &mut egui::Ui, label: &str, active: bool) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let btn = egui::Button::new(
        RichText::new(label)
            .font(if active {
                bold(12.5)
            } else {
                FontId::proportional(12.5)
            })
            .color(if active { p.text } else { p.muted }),
    )
    .fill(if active { p.hover } else { C::TRANSPARENT })
    .stroke(if active {
        Stroke::new(1.0_f32, p.hairline)
    } else {
        Stroke::NONE
    })
    .corner_radius(7)
    .min_size(egui::vec2(0., 28.));
    ui.add(btn)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}

pub fn status_pill(ui: &mut egui::Ui, label: &str, ok: bool) {
    let p = Palette::from_visuals(ui.visuals());
    let (bg, fg) = if ok {
        (p.safe_bg, p.safe)
    } else {
        (p.warning_bg, p.warning)
    };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), bold(11.5), fg);
    let size = Vec2::new(galley.size().x + 18., 22.);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().rect_filled(rect, 11., bg);
    ui.painter().galley(
        egui::pos2(
            rect.center().x - galley.size().x * 0.5,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg,
    );
}

pub fn status_dot(ui: &mut egui::Ui, ok: bool) {
    let p = Palette::from_visuals(ui.visuals());
    let color = if ok { p.safe } else { p.warning };
    let (rect, _) = ui.allocate_exact_size(egui::vec2(10., 10.), egui::Sense::hover());
    ui.painter().circle_filled(rect.center(), 4.0, color);
}
