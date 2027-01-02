use crate::store::Appearance;
use eframe::egui::{
    self, Align2, Color32 as C, CornerRadius, FontId, Pos2, Rect, RichText, Stroke, TextureHandle,
    Vec2,
};
use std::sync::atomic::{AtomicU32, Ordering};

#[derive(Clone, Copy)]
pub struct Palette {
    pub background: C,
    pub footer_bg: C,
    pub surface: C,
    pub surface_mid: C,
    pub hover: C,
    pub text: C,
    pub secondary_text: C,
    pub muted: C,
    pub hairline: C,
    pub accent: C,
    pub accent_hover: C,
    pub accent_pressed: C,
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

    /// Stitch "Serra — Calm Desktop Security" tonal palette tokens.
    fn for_mode(mode: Appearance) -> Self {
        match mode {
            Appearance::Light => Self {
                background: C::from_rgb(249, 249, 255),
                footer_bg: C::from_rgb(241, 241, 248),
                surface: C::from_rgb(255, 255, 255),
                surface_mid: C::from_rgb(243, 243, 250),
                hover: C::from_rgb(232, 231, 239),
                text: C::from_rgb(26, 27, 33),
                secondary_text: C::from_rgb(69, 71, 76),
                muted: C::from_rgb(110, 112, 120),
                hairline: C::from_rgb(226, 226, 233),
                accent: C::from_rgb(220, 38, 38),
                accent_hover: C::from_rgb(183, 0, 17),
                accent_pressed: C::from_rgb(147, 0, 10),
                tint: C::from_rgb(254, 226, 226),
                pressed: C::from_rgb(221, 220, 229),
                warning: C::from_rgb(180, 83, 9),
                warning_bg: C::from_rgb(254, 243, 226),
                safe: C::from_rgb(22, 163, 74),
                safe_bg: C::from_rgb(230, 247, 236),
            },
            Appearance::Dark => Self {
                background: C::from_rgb(17, 19, 24),
                footer_bg: C::from_rgb(12, 14, 19),
                surface: C::from_rgb(26, 27, 33),
                surface_mid: C::from_rgb(30, 32, 37),
                hover: C::from_rgb(40, 42, 47),
                text: C::from_rgb(226, 226, 233),
                secondary_text: C::from_rgb(170, 171, 178),
                muted: C::from_rgb(143, 144, 151),
                hairline: C::from_rgb(42, 44, 52),
                accent: C::from_rgb(220, 38, 38),
                accent_hover: C::from_rgb(185, 28, 28),
                accent_pressed: C::from_rgb(153, 27, 27),
                tint: C::from_rgb(45, 22, 25),
                pressed: C::from_rgb(51, 53, 58),
                warning: C::from_rgb(245, 158, 11),
                warning_bg: C::from_rgb(45, 33, 18),
                safe: C::from_rgb(34, 197, 94),
                safe_bg: C::from_rgb(19, 43, 29),
            },
        }
    }
}

pub const ON_ACCENT: C = C::from_rgb(255, 246, 245);
pub const TITLE_HEIGHT: f32 = 58.;
const CAPTION_WIDTH: f32 = 36.;
const CAPTION_RIGHT: f32 = 14.;
pub const TITLE_CONTROLS: f32 = CAPTION_WIDTH * 3. + CAPTION_RIGHT + 6.;

static NAV_LEFT_BITS: AtomicU32 = AtomicU32::new(0);
static NAV_RIGHT_BITS: AtomicU32 = AtomicU32::new(0);

pub fn nav_pill_bounds() -> (f32, f32) {
    (
        f32::from_bits(NAV_LEFT_BITS.load(Ordering::Relaxed)),
        f32::from_bits(NAV_RIGHT_BITS.load(Ordering::Relaxed)),
    )
}

fn set_nav_pill_bounds(left: f32, right: f32) {
    NAV_LEFT_BITS.store(left.to_bits(), Ordering::Relaxed);
    NAV_RIGHT_BITS.store(right.to_bits(), Ordering::Relaxed);
}

/// Loads the embedded Serra angel-wing logo pre-downsampled with Lanczos3 for crisp edges.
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

/// Stitch Option 2 unified top header: Brand left, centered floating pill nav, minimal controls right.
pub fn unified_header(
    ctx: &egui::Context,
    palette: Palette,
    logo: Option<&TextureHandle>,
    active_tab: usize,
    alerts: usize,
) -> Option<usize> {
    use egui::{pos2, vec2, ViewportCommand};
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    let mut clicked_tab = None;

    egui::TopBottomPanel::top("window_header")
        .exact_height(TITLE_HEIGHT)
        .show_separator_line(false)
        .frame(egui::Frame::new().fill(palette.background))
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width(), TITLE_HEIGHT),
                egui::Sense::hover(),
            );
            let center_y = rect.center().y;
            let painter = ui.painter();

            // Left: Serra angel-wing emblem + brand wordmark
            let logo_rect =
                Rect::from_center_size(pos2(rect.left() + 34., center_y), vec2(24., 24.));
            if let Some(tex) = logo {
                painter.image(
                    tex.id(),
                    logo_rect,
                    Rect::from_min_max(pos2(0., 0.), pos2(1., 1.)),
                    C::WHITE,
                );
            }
            painter.text(
                pos2(logo_rect.right() + 9., center_y),
                Align2::LEFT_CENTER,
                "Serra",
                bold(16.5),
                palette.text,
            );

            // Center: Floating rounded-full pill navigation bar (2 clean tabs, pixel-locked)
            let tabs = ["Home", "Settings"];
            let mut item_widths = [0.0_f32; 2];
            let mut total_w = 8.0_f32; // outer left + right 4px pad
            for (idx, label) in tabs.iter().enumerate() {
                let g = painter.layout_no_wrap((*label).to_owned(), bold(13.), palette.text);
                let badge_space = if idx == 0 && alerts > 0 { 22. } else { 0. };
                let w = (g.size().x + 48. + badge_space).max(96.).round();
                item_widths[idx] = w;
                total_w += w;
                if idx + 1 < tabs.len() {
                    total_w += 4.;
                }
            }

            let pill_h = 36.;
            let pill_rect = Rect::from_center_size(
                pos2(rect.center().x.round(), center_y),
                vec2(total_w, pill_h),
            );
            set_nav_pill_bounds(pill_rect.left() - 2., pill_rect.right() + 2.);

            painter.rect_filled(pill_rect, pill_h * 0.5, palette.surface);
            painter.rect_stroke(
                pill_rect,
                pill_h * 0.5,
                Stroke::new(1.0_f32, palette.hairline),
                egui::StrokeKind::Inside,
            );

            let mut cur_x = pill_rect.left() + 4.;
            for (idx, label) in tabs.iter().enumerate() {
                let is_active = idx == active_tab;
                let w = item_widths[idx];
                let item_rect =
                    Rect::from_min_size(pos2(cur_x, pill_rect.top() + 4.), vec2(w, pill_h - 8.));
                let resp = ui.interact(
                    item_rect,
                    ui.id().with(("nav_tab", idx)),
                    egui::Sense::click(),
                );
                let hovered = resp.hovered();
                if is_active {
                    painter.rect_filled(item_rect, (pill_h - 8.) * 0.5, palette.hover);
                } else if hovered {
                    painter.rect_filled(item_rect, (pill_h - 8.) * 0.5, palette.surface_mid);
                }

                let text_color = if is_active || hovered {
                    palette.text
                } else {
                    palette.secondary_text
                };
                let galley = painter.layout_no_wrap((*label).to_owned(), bold(13.), text_color);
                let badge_space = if idx == 0 && alerts > 0 { 22. } else { 0. };
                let text_x = (item_rect.center().x - galley.size().x * 0.5 - badge_space * 0.5
                    + 3.0)
                    .round();
                let text_y = (item_rect.center().y - galley.size().y * 0.5).round();
                if is_active {
                    painter.circle_filled(
                        pos2(text_x - 8.5, item_rect.center().y),
                        3.0,
                        palette.accent,
                    );
                }
                painter.galley(pos2(text_x, text_y), galley, text_color);

                if idx == 0 && alerts > 0 {
                    let btxt = if alerts > 99 {
                        "99+".to_owned()
                    } else {
                        alerts.to_string()
                    };
                    let bw = if btxt.len() > 2 { 22. } else { 17. };
                    let badge_rect = Rect::from_center_size(
                        pos2(item_rect.right() - 13., item_rect.center().y),
                        vec2(bw, 16.),
                    );
                    painter.rect_filled(badge_rect, 8., palette.accent);
                    painter.text(
                        badge_rect.center(),
                        Align2::CENTER_CENTER,
                        btxt,
                        bold(10.),
                        ON_ACCENT,
                    );
                }

                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    clicked_tab = Some(idx);
                }
                cur_x += w + 4.;
            }

            // Right: Minimal custom window controls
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
                let bounds = Rect::from_min_size(pos2(x + 2., center_y - 14.), vec2(32., 28.));
                let response =
                    ui.interact(bounds, ui.id().with(("win_ctrl", index)), egui::Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                });
                let close = index == 2;
                let hover = response.hovered() || response.has_focus();
                if hover {
                    painter.rect_filled(
                        bounds,
                        6.,
                        if close { palette.accent } else { palette.hover },
                    );
                }
                let ink = if close && hover {
                    ON_ACCENT
                } else if hover {
                    palette.text
                } else {
                    palette.secondary_text
                };
                let stroke = Stroke::new(1.25_f32, ink);
                let at = bounds.center();
                let tile = |at| Rect::from_center_size(at, vec2(9.0, 9.0));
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
                        for dy in [-4.0, 4.0] {
                            let delta = vec2(4.0, dy);
                            painter.line_segment([at - delta, at + delta], stroke);
                        }
                    }
                }
                if response
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(label)
                    .clicked()
                {
                    ctx.send_viewport_cmd(command);
                }
            }
        });

    clicked_tab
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
            16.,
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
            .insert(egui::TextStyle::Body, FontId::proportional(13.5));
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
    v.extreme_bg_color = p.footer_bg;
    v.faint_bg_color = p.surface;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.accent;
    v.selection.bg_fill = p.tint;
    v.selection.stroke = Stroke::new(1.0_f32, p.accent);
    v.window_corner_radius = 12.into();
    v.menu_corner_radius = 10.into();
    v.window_stroke = Stroke::new(1.0_f32, p.hairline);
    let control_border = match mode {
        Appearance::Light => C::from_rgb(206, 208, 218),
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

/// Stitch Option 2 rounded-md (12px) elevated surface container card.
pub fn card_frame(p: Palette) -> egui::Frame {
    egui::Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0_f32, p.hairline))
        .corner_radius(CornerRadius::same(12))
}

pub fn hairline(ui: &mut egui::Ui, p: Palette) {
    let (rect, _) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 1.), egui::Sense::hover());
    ui.painter()
        .hline(rect.x_range(), rect.center().y, Stroke::new(1.0_f32, p.hairline));
}

pub fn note(ui: &mut egui::Ui, s: impl Into<String>) {
    ui.label(
        RichText::new(s.into())
            .size(12.2)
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
    with_radar_icon: bool,
) -> egui::Response {
    let enabled = ui.is_enabled();
    let fg = if enabled {
        text_color
    } else {
        text_color.gamma_multiply(0.6)
    };
    let galley = ui.painter().layout_no_wrap(label.to_owned(), font, fg);
    let icon_gap = if with_radar_icon { 22. } else { 0. };
    let size = Vec2::new(galley.size().x + pad_x * 2. + icon_gap, height);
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
        let text_h_center = if bounds.is_positive() {
            bounds.center().y
        } else {
            galley.size().y * 0.5
        };
        let total_content_w = icon_gap + galley.size().x;
        let start_x = rect.center().x - total_content_w * 0.5;
        if with_radar_icon {
            draw_radar_icon(
                ui.painter(),
                egui::pos2(start_x + 7.5, rect.center().y),
                fg,
            );
        }
        let pos = egui::pos2(
            (start_x + icon_gap).round(),
            (rect.center().y - text_h_center).round(),
        );
        ui.painter().galley(pos, galley, fg);
    }
    if enabled {
        resp.on_hover_cursor(egui::CursorIcon::PointingHand)
    } else {
        resp
    }
}

pub fn draw_radar_icon(painter: &egui::Painter, c: Pos2, color: C) {
    let stroke = Stroke::new(1.4_f32, color);
    painter.circle_stroke(c, 6.2, stroke);
    painter.circle_stroke(c, 3.0, Stroke::new(1.1_f32, color.gamma_multiply(0.75)));
    painter.circle_filled(c, 1.3, color);
    painter.line_segment([c, c + Vec2::new(4.4, -4.4)], Stroke::new(1.4_f32, color));
}

pub fn draw_pillar_icon(painter: &egui::Painter, c: Pos2, idx: usize, color: C) {
    let stroke = Stroke::new(1.4_f32, color);
    match idx {
        // 0: Passwords & Browsers — minimal key/lock silhouette
        0 => {
            painter.circle_stroke(c + Vec2::new(0., -3.0), 3.2, stroke);
            let body = Rect::from_center_size(c + Vec2::new(0., 3.2), Vec2::new(10.5, 7.2));
            painter.rect_stroke(body, 2.0, stroke, egui::StrokeKind::Inside);
        }
        // 1: Scripts & Downloads — minimal terminal frame
        1 => {
            let box_r = Rect::from_center_size(c, Vec2::new(13.0, 10.5));
            painter.rect_stroke(box_r, 2.2, stroke, egui::StrokeKind::Inside);
            painter.line_segment(
                [c + Vec2::new(-3.6, -2.0), c + Vec2::new(-1.0, 0.2)],
                stroke,
            );
            painter.line_segment(
                [c + Vec2::new(-1.0, 0.2), c + Vec2::new(-3.6, 2.4)],
                stroke,
            );
            painter.line_segment(
                [c + Vec2::new(0.8, 2.4), c + Vec2::new(4.0, 2.4)],
                stroke,
            );
        }
        // 2: Windows & Admin Guard — minimal shield outline
        2 => {
            let pts = vec![
                c + Vec2::new(0., -6.5),
                c + Vec2::new(5.6, -4.2),
                c + Vec2::new(5.0, 1.8),
                c + Vec2::new(0., 6.6),
                c + Vec2::new(-5.0, 1.8),
                c + Vec2::new(-5.6, -4.2),
                c + Vec2::new(0., -6.5),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        // 3: Ransomware & Startup — minimal protected folder
        3 => {
            let pts = vec![
                c + Vec2::new(-6.2, -4.8),
                c + Vec2::new(-1.5, -4.8),
                c + Vec2::new(0.2, -3.0),
                c + Vec2::new(6.2, -3.0),
                c + Vec2::new(6.2, 5.0),
                c + Vec2::new(-6.2, 5.0),
                c + Vec2::new(-6.2, -4.8),
            ];
            painter.add(egui::Shape::line(pts, stroke));
        }
        // 4: Network & Updates — minimal globe
        _ => {
            painter.circle_stroke(c, 6.2, stroke);
            painter.line_segment([c + Vec2::new(-6.0, 0.), c + Vec2::new(6.0, 0.)], stroke);
            painter.line_segment(
                [c + Vec2::new(0., -6.0), c + Vec2::new(0., 6.0)],
                Stroke::new(1.1_f32, color),
            );
        }
    }
}

pub fn draw_chevron_right(painter: &egui::Painter, c: Pos2, color: C) {
    let stroke = Stroke::new(1.4_f32, color);
    painter.line_segment([c + Vec2::new(-2.2, -4.0), c + Vec2::new(2.0, 0.0)], stroke);
    painter.line_segment([c + Vec2::new(2.0, 0.0), c + Vec2::new(-2.2, 4.0)], stroke);
}

pub fn draw_chevron_down(painter: &egui::Painter, c: Pos2, color: C) {
    let stroke = Stroke::new(1.6_f32, color);
    painter.line_segment([c + Vec2::new(-4.2, -2.0), c + Vec2::new(0.0, 2.2)], stroke);
    painter.line_segment([c + Vec2::new(0.0, 2.2), c + Vec2::new(4.2, -2.0)], stroke);
}

pub fn primary(ui: &mut egui::Ui, s: &str) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    paint_centered_button(
        ui,
        s,
        bold(13.),
        ON_ACCENT,
        p.accent,
        p.accent_hover,
        p.accent_pressed,
        Stroke::NONE,
        8.,
        18.,
        36.,
        false,
    )
}

pub fn primary_scan(ui: &mut egui::Ui, s: &str) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    paint_centered_button(
        ui,
        s,
        bold(13.),
        ON_ACCENT,
        p.accent,
        p.accent_hover,
        p.accent_pressed,
        Stroke::NONE,
        8.,
        20.,
        38.,
        true,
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
        14.,
        30.,
        false,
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
        false,
    )
}

pub fn segment(ui: &mut egui::Ui, label: &str, active: bool) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let btn = egui::Button::new(
        RichText::new(label)
            .font(bold(12.5))
            .color(if active { p.text } else { p.secondary_text }),
    )
    .fill(if active { p.hover } else { p.surface })
    .stroke(Stroke::new(
        1.0_f32,
        if active { p.hairline } else { C::TRANSPARENT },
    ))
    .corner_radius(14)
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
            (rect.center().x - galley.size().x * 0.5).round(),
            (rect.center().y - galley.size().y * 0.5).round(),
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

/// Smooth sliding pill toggle switch (emerald green when on, muted gray when off).
pub fn toggle(ui: &mut egui::Ui, on: &mut bool) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let desired = egui::vec2(42., 24.);
    let (rect, mut resp) = ui.allocate_exact_size(desired, egui::Sense::click());
    resp = resp.on_hover_cursor(egui::CursorIcon::PointingHand);
    let mut changed = false;
    if resp.clicked() {
        *on = !*on;
        changed = true;
        resp.mark_changed();
    }
    let how_on = ui.ctx().animate_bool_responsive(resp.id, *on);
    let track_bg = if *on {
        if resp.hovered() {
            p.safe.gamma_multiply(0.9)
        } else {
            p.safe
        }
    } else if resp.hovered() {
        p.pressed
    } else {
        p.hover
    };
    let radius = rect.height() * 0.5;
    ui.painter().rect_filled(rect, radius, track_bg);
    if !*on {
        ui.painter().rect_stroke(
            rect,
            radius,
            Stroke::new(1.0_f32, p.hairline),
            egui::StrokeKind::Inside,
        );
    }
    let thumb_r = radius - 3.0;
    let thumb_x = egui::lerp((rect.left() + radius)..=(rect.right() - radius), how_on);
    let thumb_color = if *on {
        C::WHITE
    } else {
        p.secondary_text
    };
    ui.painter()
        .circle_filled(egui::pos2(thumb_x, rect.center().y), thumb_r, thumb_color);
    changed
}
