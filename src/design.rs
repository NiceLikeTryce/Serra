use crate::store::Appearance;
use eframe::egui::{self, Align2, Color32 as C, FontId, Rect, RichText, Stroke, Vec2};

#[derive(Clone, Copy)]
pub struct Palette {
    pub background: C,
    pub panel: C,
    pub text: C,
    pub muted: C,
    pub border: C,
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
                background: C::WHITE,
                panel: C::WHITE,
                text: C::from_rgb(26, 24, 28),
                muted: C::from_rgb(95, 88, 96),
                border: C::from_rgb(226, 222, 226),
                accent: C::from_rgb(178, 28, 52),
                tint: C::from_rgb(255, 232, 236),
                pressed: C::from_rgb(249, 211, 219),
                warning: C::from_rgb(154, 72, 18),
                warning_bg: C::from_rgb(255, 243, 232),
                safe: C::from_rgb(22, 128, 72),
                safe_bg: C::from_rgb(232, 249, 239),
            },
            Appearance::Dark => Self {
                background: C::from_rgb(11, 11, 13),
                panel: C::from_rgb(19, 19, 22),
                text: C::from_rgb(245, 244, 247),
                muted: C::from_rgb(158, 155, 165),
                border: C::from_rgb(42, 40, 46),
                accent: C::from_rgb(255, 108, 126),
                tint: C::from_rgb(46, 22, 30),
                pressed: C::from_rgb(68, 29, 39),
                warning: C::from_rgb(255, 184, 116),
                warning_bg: C::from_rgb(52, 33, 19),
                safe: C::from_rgb(82, 214, 138),
                safe_bg: C::from_rgb(20, 46, 33),
            },
        }
    }
}
pub const ACTION: C = C::from_rgb(184, 31, 55);
const BRAND_RED: C = C::from_rgb(255, 40, 64);
pub const TITLE_HEIGHT: f32 = 46.;
const CAPTION_WIDTH: f32 = 40.;
const CAPTION_RIGHT: f32 = 7.;
pub const TITLE_CONTROLS: f32 = CAPTION_WIDTH * 3. + CAPTION_RIGHT;

pub fn title_bar(ctx: &egui::Context, palette: Palette) {
    use egui::{pos2, vec2, ViewportCommand};
    let maximized = ctx.input(|i| i.viewport().maximized.unwrap_or(false));
    egui::TopBottomPanel::top("window_title")
        .exact_height(TITLE_HEIGHT)
        .frame(egui::Frame::new().fill(palette.panel))
        .show(ctx, |ui| {
            let (rect, _) = ui.allocate_exact_size(
                vec2(ui.available_width(), TITLE_HEIGHT),
                egui::Sense::hover(),
            );
            let center = rect.center().y;
            let brand = Rect::from_center_size(pos2(rect.left() + 30., center), vec2(32., 32.));
            let painter = ui.painter();
            glyph(painter, brand.center(), 30., Icon::Shield, BRAND_RED);
            painter.text(
                pos2(brand.right() + 9., center),
                Align2::LEFT_CENTER,
                "Serra",
                bold(16.),
                palette.text,
            );
            let beta_pill = Rect::from_min_size(
                pos2(brand.right() + 60., center - 9.),
                vec2(40., 18.),
            );
            painter.rect_filled(beta_pill, 6., palette.tint);
            painter.text(
                beta_pill.center(),
                Align2::CENTER_CENTER,
                "BETA",
                bold(10.),
                palette.accent,
            );
            painter.hline(
                rect.x_range(),
                rect.bottom() - 0.5,
                Stroke::new(1.0_f32, palette.border),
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
                let bounds = Rect::from_min_size(pos2(x + 2., center - 15.), vec2(36., 30.));
                let response = ui.interact(bounds, ui.id().with(index), egui::Sense::click());
                response.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::WidgetType::Button, true, label)
                });
                let close = index == 2;
                let hover = response.hovered() || response.has_focus();
                if hover {
                    painter.rect_filled(bounds, 7., if close { ACTION } else { palette.tint });
                }
                let ink = if close && hover {
                    C::WHITE
                } else {
                    palette.text
                };
                let stroke = Stroke::new(1.25_f32, ink);
                let at = bounds.center();
                let tile = |at| Rect::from_center_size(at, vec2(10., 10.));
                match index {
                    0 => {
                        painter.line_segment([at - vec2(5., 0.), at + vec2(5., 0.)], stroke);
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
                                if hover { palette.tint } else { palette.panel },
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
                        for dy in [-4.5, 4.5] {
                            let delta = vec2(4.5, dy);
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
            Stroke::new(pixel, palette.border),
            egui::StrokeKind::Inside,
        );
    }
}
pub fn bold(n: f32) -> FontId {
    FontId::new(n, egui::FontFamily::Name("Strong".into()))
}
pub fn install(ctx: &egui::Context) {
    let mut f = egui::FontDefinitions::default();
    for (n, b) in [
        (
            "Inter",
            include_bytes!("../assets/Inter-Text.ttf").as_slice(),
        ),
        (
            "Inter Medium",
            include_bytes!("../assets/Inter-Semibold.ttf").as_slice(),
        ),
    ] {
        f.font_data
            .insert(n.into(), egui::FontData::from_static(b).into());
    }
    let a = f.families.get_mut(&egui::FontFamily::Proportional).unwrap();
    a.insert(0, "Inter".into());
    let mut b = a.clone();
    b.insert(0, "Inter Medium".into());
    f.families
        .insert(egui::FontFamily::Name("Strong".into()), b);
    ctx.set_fonts(f);
    ctx.all_styles_mut(|s| {
        s.spacing.item_spacing = egui::vec2(8., 7.);
        s.spacing.button_padding = egui::vec2(14., 7.);
        s.spacing.interact_size.y = 32.;
        s.text_styles
            .insert(egui::TextStyle::Body, FontId::proportional(14.));
        s.text_styles.insert(egui::TextStyle::Button, bold(13.));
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
    v.window_fill = p.panel;
    v.extreme_bg_color = p.background;
    v.faint_bg_color = p.tint;
    v.override_text_color = Some(p.text);
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warning;
    v.error_fg_color = p.accent;
    v.selection.bg_fill = p.tint;
    v.selection.stroke = Stroke::new(1.0_f32, p.accent);
    v.window_corner_radius = 16.into();
    v.menu_corner_radius = 12.into();
    v.window_stroke = Stroke::new(1.0_f32, p.border);
    for (w, fill) in [
        (&mut v.widgets.inactive, p.panel),
        (&mut v.widgets.hovered, p.tint),
        (&mut v.widgets.active, p.pressed),
        (&mut v.widgets.open, p.tint),
    ] {
        w.weak_bg_fill = fill;
        w.bg_fill = fill;
        w.corner_radius = 9.into();
        w.bg_stroke = Stroke::new(1.0_f32, p.border);
        w.fg_stroke = Stroke::new(1.3_f32, p.text);
        w.expansion = 0.;
    }
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, p.border);
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.muted);
    ctx.set_theme(theme);
    ctx.set_visuals(v);
    ctx.send_viewport_cmd(egui::ViewportCommand::SetTheme(native));
}

#[derive(Clone, Copy, PartialEq)]
pub enum Icon {
    Shield,
    Home,
    Scan,
    Network,
    Startup,
    Update,
    Vault,
    Clock,
    Settings,
}
pub fn glyph(p: &egui::Painter, at: egui::Pos2, size: f32, icon: Icon, c: C) {
    let pt = |x: f32, y: f32| at + egui::vec2(x - 12., y - 12.) * (size / 24.);
    let st = Stroke::new((size / 15.).clamp(1.4, 4.), c);
    let path = |points: &[(f32, f32)]| {
        p.add(egui::Shape::line(
            points.iter().map(|&(x, y)| pt(x, y)).collect(),
            st,
        ));
    };
    match icon {
        Icon::Shield => {
            let shield_pts: Vec<egui::Pos2> = [
                (12., 2.),
                (20.5, 5.5),
                (20.1, 12.),
                (18.6, 16.),
                (15.6, 19.5),
                (12., 22.),
                (8.4, 19.5),
                (5.4, 16.),
                (3.9, 12.),
                (3.5, 5.5),
            ]
            .iter()
            .map(|&(x, y)| pt(x, y))
            .collect();
            p.add(egui::Shape::convex_polygon(shield_pts, c, Stroke::NONE));
            let wst = Stroke::new((size / 14.).clamp(1.3, 3.6), C::WHITE);
            let wpath = |points: &[(f32, f32)]| {
                p.add(egui::Shape::line(
                    points.iter().map(|&(x, y)| pt(x, y)).collect(),
                    wst,
                ));
            };
            // White angel wing inside the filled shield
            wpath(&[
                (8.2, 15.6),
                (8.4, 12.2),
                (10.6, 9.2),
                (15.8, 7.6),
                (14.2, 10.6),
                (11.4, 11.4),
            ]);
            wpath(&[(11.4, 11.4), (15.0, 12.0), (13.0, 14.0), (10.2, 14.0)]);
            wpath(&[(10.2, 14.0), (13.2, 15.2), (10.6, 16.4), (8.2, 15.6)]);
        }
        Icon::Home => {
            for (x, y) in [(3., 3.), (13., 3.), (3., 13.), (13., 13.)] {
                p.rect_stroke(
                    Rect::from_two_pos(pt(x, y), pt(x + 7., y + 7.)),
                    1.4,
                    st,
                    egui::StrokeKind::Inside,
                );
            }
        }
        Icon::Network => {
            p.circle_stroke(pt(12., 12.), size * 0.38, st);
            path(&[(3., 12.), (21., 12.)]);
            path(&[(12., 3.), (12., 21.)]);
            path(&[(12., 3.), (16., 12.), (12., 21.)]);
            path(&[(12., 3.), (8., 12.), (12., 21.)]);
        }
        Icon::Startup => {
            path(&[(13.5, 2.5), (6.5, 13.), (12., 13.), (10.5, 21.5), (17.5, 11.), (12., 11.), (13.5, 2.5)]);
        }
        Icon::Scan => {
            for (x, y, sx, sy) in [
                (3., 3., 1., 1.),
                (21., 3., -1., 1.),
                (3., 21., 1., -1.),
                (21., 21., -1., -1.),
            ] {
                path(&[(x + 5. * sx, y), (x, y), (x, y + 5. * sy)]);
            }
            path(&[(6., 12.), (18., 12.)]);
        }
        Icon::Update => {
            path(&[(20., 9.), (16., 4.5), (11., 4.), (6.5, 6.), (4., 10.)]);
            path(&[(20., 3.), (20., 9.5), (14., 9.5)]);
            path(&[(4., 15.), (8., 19.5), (13., 20.), (17.5, 18.), (20., 14.)]);
            path(&[(4., 21.), (4., 14.5), (10., 14.5)]);
        }
        Icon::Vault => {
            p.rect_stroke(
                Rect::from_two_pos(pt(3., 4.), pt(21., 20.)),
                3.,
                st,
                egui::StrokeKind::Inside,
            );
            p.circle_stroke(pt(12., 12.), size * 0.14, st);
            path(&[(17., 10.), (17., 14.)]);
        }
        Icon::Clock => {
            p.circle_stroke(at, size * 0.39, st);
            path(&[(12., 6.), (12., 12.), (16., 15.)]);
        }
        Icon::Settings => {
            for (y, x) in [(7., 9.), (17., 15.)] {
                path(&[(3., y), (x - 3., y)]);
                path(&[(x + 3., y), (21., y)]);
                p.circle_stroke(pt(x, y), size * 0.12, st);
            }
        }
    }
}
pub fn card(ui: &egui::Ui) -> egui::Frame {
    let p = Palette::from_visuals(ui.visuals());
    egui::Frame::new()
        .fill(p.panel)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(14)
        .inner_margin(16)
}
pub fn stretch(ui: &mut egui::Ui) {
    ui.set_min_width(ui.available_width().max(0.));
}
pub fn heading(ui: &mut egui::Ui, s: &str) {
    ui.label(RichText::new(s).font(bold(17.)));
}
pub fn note(ui: &mut egui::Ui, s: impl Into<String>) {
    ui.label(
        RichText::new(s.into())
            .size(13.)
            .color(Palette::from_visuals(ui.visuals()).muted),
    );
}
pub fn primary(ui: &mut egui::Ui, s: &str) -> egui::Response {
    ui.add(primary_button(s))
}
pub fn primary_button(s: &str) -> egui::Button<'_> {
    egui::Button::new(RichText::new(s).font(bold(13.5)).color(C::WHITE))
        .fill(ACTION)
        .stroke(Stroke::NONE)
        .corner_radius(9)
        .min_size(egui::vec2(0., 34.))
}
pub fn subtle_button(ui: &mut egui::Ui, label: &str) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    let btn = egui::Button::new(RichText::new(label).font(bold(12.5)).color(p.text))
        .fill(p.panel)
        .stroke(Stroke::new(1.0_f32, p.border))
        .corner_radius(8)
        .min_size(egui::vec2(0., 28.));
    ui.add(btn)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}
pub fn ghost_button(ui: &mut egui::Ui, label: &str, destructive: bool) -> egui::Response {
    let p = Palette::from_visuals(ui.visuals());
    let color = if destructive { p.accent } else { p.muted };
    let btn = egui::Button::new(RichText::new(label).font(bold(12.5)).color(color))
        .fill(C::TRANSPARENT)
        .stroke(Stroke::NONE)
        .corner_radius(8)
        .min_size(egui::vec2(0., 28.));
    ui.add(btn)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
}
pub fn segment(ui: &mut egui::Ui, label: &str, active: bool) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let btn = egui::Button::new(
        RichText::new(label)
            .font(if active {
                bold(13.5)
            } else {
                FontId::proportional(13.5)
            })
            .color(if active { p.accent } else { p.text }),
    )
    .fill(if active { p.tint } else { p.panel })
    .stroke(Stroke::new(1.0_f32, if active { p.accent } else { p.border }))
    .corner_radius(9)
    .min_size(egui::vec2(0., 32.));
    ui.add(btn)
        .on_hover_cursor(egui::CursorIcon::PointingHand)
        .clicked()
}
pub fn nav(ui: &mut egui::Ui, id: Icon, title: &str, active: bool, badge: usize) -> bool {
    let p = Palette::from_visuals(ui.visuals());
    let (r, response) =
        ui.allocate_exact_size(Vec2::new(ui.available_width(), 40.), egui::Sense::click());
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, title));
    if active || response.hovered() || response.has_focus() {
        ui.painter()
            .rect_filled(r, 10., if active { p.tint } else { p.background });
    }
    let c = if active { p.accent } else { p.muted };
    glyph(
        ui.painter(),
        egui::pos2(r.left() + 20., r.center().y),
        21.,
        id,
        c,
    );
    ui.painter().text(
        egui::pos2(r.left() + 42., r.center().y),
        Align2::LEFT_CENTER,
        title,
        if active {
            bold(14.)
        } else {
            FontId::proportional(14.)
        },
        if active { p.accent } else { p.text },
    );
    if badge > 0 {
        let text = if badge > 99 {
            "99+".to_owned()
        } else {
            badge.to_string()
        };
        let pill = Rect::from_center_size(
            egui::pos2(r.right() - 18., r.center().y),
            Vec2::new(if text.len() > 2 { 30. } else { 22. }, 18.),
        );
        ui.painter().rect_filled(pill, 9., ACTION);
        ui.painter().text(
            pill.center(),
            Align2::CENTER_CENTER,
            text,
            bold(11.),
            C::WHITE,
        );
    }
    response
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
    let size = Vec2::new(galley.size().x + 20., 24.);
    let (rect, _) = ui.allocate_exact_size(size, egui::Sense::hover());
    ui.painter().rect_filled(rect, 12., bg);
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
    ui.painter().circle_filled(rect.center(), 4.5, color);
}
