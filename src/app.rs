use crate::{
    context,
    definitions::{self, Update},
    design::{self as d, Icon},
    engine::{self, Kind},
    network, platform, startup,
    store::{self, Appearance, Config, Finding, Health, Report, ScanSchedule, Startup, UpdateSchedule},
    vault::{self, Entry},
};
use anyhow::Result;
use eframe::egui::{self, Align, RichText};
use std::{
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Home,
    Scan,
    Protection,
    Findings,
    Settings,
}
impl Page {
    fn name(self) -> &'static str {
        match self {
            Self::Home => "Home",
            Self::Scan => "Scan",
            Self::Protection => "Protection",
            Self::Findings => "Findings",
            Self::Settings => "Settings",
        }
    }
}
#[derive(Clone, Copy, PartialEq)]
enum ProtectionTab {
    Realtime,
    Network,
    Startup,
}
#[derive(Clone, Copy, PartialEq)]
enum FindingsTab {
    Review,
    Quarantine,
}
enum Message {
    Progress(Report, PathBuf),
    Scanned(Result<Report>),
    Done(Result<String>),
}
enum Confirm {
    Isolate(Finding),
    Restore(Entry, PathBuf),
    Batch(Vec<Entry>, bool),
    Exit,
}
struct VtPicker {
    files: Vec<PathBuf>,
    selected: Vec<bool>,
    limit: usize,
}
pub struct App {
    minimize_once: bool,
    selected: std::collections::HashSet<String>,
    corners: platform::WindowCorners,
    root: PathBuf,
    config: Config,
    health: Health,
    monitor_live: bool,
    update: Update,
    page: Page,
    protection_tab: ProtectionTab,
    findings_tab: FindingsTab,
    kind: Kind,
    targets: Vec<PathBuf>,
    last: Option<Report>,
    findings: Vec<Finding>,
    vault: Vec<Entry>,
    net: network::NetSnapshot,
    startup_items: Vec<startup::StartupItem>,
    extensions: Vec<startup::BrowserExtension>,
    startup_loaded: bool,
    notice: String,
    failed: bool,
    poll: Instant,
    req_poll: Instant,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    job: Option<String>,
    progress: Option<(Report, PathBuf)>,
    bg_scan: Option<engine::ActiveScan>,
    vt_picker: Option<VtPicker>,
    cancel: Arc<AtomicBool>,
    confirm: Option<Confirm>,
    exit: bool,
}
fn when(t: u64) -> String {
    if t == 0 {
        return "Never".into();
    }
    chrono::DateTime::from_timestamp(t as i64, 0)
        .map(|v| {
            v.with_timezone(&chrono::Local)
                .format("%b %e, %Y · %H:%M")
                .to_string()
        })
        .unwrap_or_else(|| "Unknown".into())
}
impl App {
    pub fn new(root: PathBuf, config: Config, notice: String, minimize_once: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        let mut s = Self {
            minimize_once,
            selected: Default::default(),
            corners: platform::WindowCorners::default(),
            root,
            config,
            health: Health::default(),
            monitor_live: false,
            update: Update::default(),
            page: Page::Home,
            protection_tab: ProtectionTab::Realtime,
            findings_tab: FindingsTab::Review,
            kind: Kind::Quick,
            targets: vec![],
            last: None,
            findings: vec![],
            vault: vec![],
            net: network::NetSnapshot::default(),
            startup_items: vec![],
            extensions: vec![],
            startup_loaded: false,
            notice,
            failed: false,
            poll: Instant::now(),
            req_poll: Instant::now() - Duration::from_secs(1),
            tx,
            rx,
            job: None,
            progress: None,
            bg_scan: None,
            vt_picker: None,
            cancel: Arc::new(AtomicBool::new(false)),
            confirm: None,
            exit: false,
        };
        s.refresh();
        s
    }
    fn refresh(&mut self) {
        self.monitor_live =
            platform::Instance::present(&platform::Instance::monitor_name(&self.root));
        self.health = store::read(&self.root.join("monitor.json")).unwrap_or_default();
        self.update = store::read(&self.root.join("update.json")).unwrap_or_default();
        self.findings = store::items(&self.root.join("findings"));
        self.findings.sort_by_key(|v| std::cmp::Reverse(v.at));
        self.vault = store::items(&self.root.join("vault"));
        self.selected
            .retain(|key| self.vault.iter().any(|entry| &entry.key == key));
        self.vault.sort_by_key(|v| std::cmp::Reverse(v.finding.at));
        self.last = store::items::<Report>(&self.root.join("history"))
            .into_iter()
            .max_by_key(|r| r.ended);
        self.net = network::load_snapshot(&self.root);
        self.poll = Instant::now()
    }
    fn healthy(&self) -> bool {
        self.config.realtime
            && self.health.time > 0
            && self.monitor_live
            && self.health.watched > 0
            && self.health.watched == self.health.asked
            && self.update.rules > 0
            && self.health.detail.is_empty()
    }
    fn status(&self) -> (&'static str, String) {
        if !self.config.realtime {
            return (
                "Protection is paused",
                "Turn on real-time protection to watch new files automatically.".into(),
            );
        }
        if self.update.rules == 0 {
            return (
                "Definitions needed",
                "Download threat definitions in Settings to start scanning.".into(),
            );
        }
        if !self.healthy() {
            return (
                "Protection needs attention",
                if self.health.detail.is_empty() {
                    "Check real-time protection settings to reconnect.".into()
                } else {
                    self.health.detail.clone()
                },
            );
        }
        (
            "You're protected",
            format!(
                "Watching {} folders · {} programs checked · {} blocked",
                self.health.watched, self.health.live_checked, self.health.live_blocked
            ),
        )
    }
    fn feedback(&mut self, r: Result<String>) {
        match r {
            Ok(s) => {
                self.notice = s;
                self.failed = false
            }
            Err(e) => {
                self.notice = format!("{e:#}");
                self.failed = true
            }
        }
    }
    fn persist(&mut self) {
        let result = (|| -> Result<String> {
            self.config.save(&self.root)?;
            platform::autostart(&self.config)?;
            if self.config.auto
                || self.config.realtime
                || self.config.live_monitor
                || self.config.network_monitor
                || self.config.usb_guard
                || self.config.scan_schedule != ScanSchedule::Off
            {
                platform::launch_watch()?
            }
            Ok("Settings saved.".into())
        })();
        self.feedback(result)
    }
    fn task(
        &mut self,
        ctx: &egui::Context,
        name: &str,
        work: impl FnOnce() -> Result<String> + Send + 'static,
    ) {
        if self.job.is_some() {
            return;
        }
        self.job = Some(name.into());
        self.notice.clear();
        self.progress = None;
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::Done(work()));
            ctx.request_repaint();
        });
    }
    fn check(&mut self, ctx: &egui::Context) {
        let root = self.root.clone();
        self.task(ctx, "Updating definitions", move || {
            let v = definitions::update(&root)?;
            Ok(format!(
                "Updated to release {} ({} rules · {} hashes).",
                v.release, v.rules, v.hashes
            ))
        })
    }
    fn bring_to_front(&self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let title: Vec<u16> = "Serra\0".encode_utf16().collect();
        unsafe {
            let h = FindWindowW(std::ptr::null(), title.as_ptr());
            if !h.is_null() {
                if IsIconic(h) != 0 {
                    ShowWindowAsync(h, SW_RESTORE);
                } else {
                    ShowWindowAsync(h, SW_SHOW);
                }
                BringWindowToTop(h);
                SetForegroundWindow(h);
            }
        }
    }
    fn scan(&mut self, ctx: &egui::Context, kind: Kind) {
        if self.job.is_some() {
            return;
        }
        if self.update.rules == 0 {
            self.page = Page::Settings;
            self.notice = "Download threat definitions before starting a scan.".into();
            return;
        }
        self.kind = kind;
        self.page = Page::Scan;
        self.bring_to_front(ctx);
        self.notice.clear();
        self.job = Some(kind.title().into());
        self.progress = Some((Report::default(), PathBuf::new()));
        self.cancel = Arc::new(AtomicBool::new(false));
        let (root, custom, cancel, tx, ctx) = (
            self.root.clone(),
            self.targets.clone(),
            self.cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
        thread::spawn(move || {
            let r = engine::scan(&root, kind, custom, &cancel, |r, p| {
                let _ = tx.send(Message::Progress(r.clone(), p.into()));
                ctx.request_repaint();
            });
            let _ = tx.send(Message::Scanned(r));
            ctx.request_repaint();
        });
    }
    fn start_vt_request(&mut self, ctx: &egui::Context, paths: Vec<PathBuf>) {
        self.bring_to_front(ctx);
        if self.config.virustotal_key.trim().is_empty() {
            self.page = Page::Settings;
            self.failed = true;
            self.notice = "Add your free VirusTotal key in Settings first.".into();
            return;
        }
        let files = context::expand_files(&paths);
        if files.is_empty() {
            self.page = Page::Scan;
            self.failed = false;
            self.notice = "No files were found to scan with VirusTotal.".into();
            return;
        }
        let remaining = context::vt_remaining(&self.root);
        self.page = Page::Scan;
        if remaining == 0 || files.len() > remaining || files.len() >= 5 {
            let limit = remaining;
            let selected: Vec<bool> = (0..files.len()).map(|i| i < limit).collect();
            self.vt_picker = Some(VtPicker {
                files,
                selected,
                limit,
            });
            return;
        }
        self.run_vt_files(ctx, files);
    }
    fn run_vt_files(&mut self, ctx: &egui::Context, files: Vec<PathBuf>) {
        if files.is_empty() {
            return;
        }
        if self.job.is_some() {
            self.page = Page::Scan;
            self.failed = true;
            self.notice =
                "Another scan is already running. Wait for it to finish or cancel it first.".into();
            return;
        }
        self.page = Page::Scan;
        self.bring_to_front(ctx);
        self.notice.clear();
        self.job = Some("VirusTotal scan".into());
        self.progress = Some((
            Report {
                kind: "VirusTotal scan".into(),
                total: files.len() as u64,
                ..Default::default()
            },
            files[0].clone(),
        ));
        self.cancel = Arc::new(AtomicBool::new(false));
        let (root, cancel, tx, ctx) = (
            self.root.clone(),
            self.cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
        thread::spawn(move || {
            let r = context::run_virustotal_selected(&root, &files, &cancel, |r, p| {
                let _ = tx.send(Message::Progress(r.clone(), p.into()));
                ctx.request_repaint();
            });
            let _ = tx.send(Message::Done(r));
            ctx.request_repaint();
        });
    }
    fn card_header(&self, ui: &mut egui::Ui, icon: Icon, title: &str) {
        let palette = d::Palette::from_visuals(ui.visuals());
        ui.horizontal(|ui| {
            let (r, _) = ui.allocate_exact_size(egui::vec2(28., 28.), egui::Sense::hover());
            ui.painter().rect_filled(r, 7., palette.tint);
            d::glyph(ui.painter(), r.center(), 18., icon, palette.accent);
            ui.label(RichText::new(title).font(d::bold(14.5)));
        });
    }
    fn active_scan_card(&mut self, ui: &mut egui::Ui, show_view_link: bool) {
        let palette = d::Palette::from_visuals(ui.visuals());
        if let Some((r, path)) = &self.progress {
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                let done = r.scanned + r.skipped;
                let (frac, pct) = if r.total > 0 {
                    let f = (done as f32 / r.total as f32).clamp(0.0, 1.0);
                    (f, (f * 100.0).round() as u32)
                } else {
                    (0.0, 0)
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    d::heading(
                        ui,
                        &format!(
                            "Currently scanning · {}",
                            self.job.as_deref().unwrap_or("Scanning")
                        ),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if show_view_link && ui.link("View scan").clicked() {
                            self.page = Page::Scan;
                        }
                        if r.total > 0 {
                            ui.label(
                                RichText::new(format!("{pct}%"))
                                    .font(d::bold(17.))
                                    .color(palette.accent),
                            );
                        }
                    });
                });
                ui.add_space(4.);
                if r.total > 0 {
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .fill(palette.accent)
                            .corner_radius(6)
                            .desired_height(18.)
                            .text(format!("{done} / {} files ({pct}%)", r.total)),
                    );
                    d::note(
                        ui,
                        format!(
                            "{done} of {} files checked ({pct}%) · {} findings",
                            r.total, r.detected
                        ),
                    );
                } else {
                    ui.add(
                        egui::ProgressBar::new(0.0)
                            .fill(palette.accent)
                            .corner_radius(6)
                            .desired_height(18.)
                            .animate(true)
                            .text("Counting files…"),
                    );
                    d::note(
                        ui,
                        format!("{} files checked · {} findings", r.scanned, r.detected),
                    );
                }
                ui.add(egui::Label::new(path.display().to_string()).truncate())
                    .on_hover_text(path.display().to_string());
                if !show_view_link
                    && ui
                        .add_enabled(
                            !self.cancel.load(Ordering::Relaxed),
                            egui::Button::new("Cancel scan"),
                        )
                        .clicked()
                {
                    self.cancel.store(true, Ordering::Relaxed);
                }
            });
            ui.add_space(6.);
        } else if let Some(bg) = &self.bg_scan {
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                let done = bg.scanned + bg.skipped;
                let (frac, pct) = if bg.total > 0 {
                    let f = (done as f32 / bg.total as f32).clamp(0.0, 1.0);
                    (f, (f * 100.0).round() as u32)
                } else {
                    (0.0, 0)
                };
                ui.horizontal(|ui| {
                    ui.spinner();
                    d::heading(ui, &format!("Currently scanning · {} (Scheduled)", bg.kind));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if show_view_link && ui.link("View scan").clicked() {
                            self.page = Page::Scan;
                        }
                        if bg.total > 0 {
                            ui.label(
                                RichText::new(format!("{pct}%"))
                                    .font(d::bold(17.))
                                    .color(palette.accent),
                            );
                        }
                    });
                });
                ui.add_space(4.);
                if bg.total > 0 {
                    ui.add(
                        egui::ProgressBar::new(frac)
                            .fill(palette.accent)
                            .corner_radius(6)
                            .desired_height(18.)
                            .text(format!("{done} / {} files ({pct}%)", bg.total)),
                    );
                    d::note(
                        ui,
                        format!(
                            "{done} of {} files checked ({pct}%) · {} findings",
                            bg.total, bg.detected
                        ),
                    );
                } else {
                    ui.add(
                        egui::ProgressBar::new(0.0)
                            .fill(palette.accent)
                            .corner_radius(6)
                            .desired_height(18.)
                            .animate(true)
                            .text("Counting files…"),
                    );
                }
                ui.add(egui::Label::new(&bg.current).truncate())
                    .on_hover_text(&bg.current);
            });
            ui.add_space(6.);
        }
    }
    fn last_scan_bar(&self, ui: &mut egui::Ui) {
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal_wrapped(|ui| {
                let palette = d::Palette::from_visuals(ui.visuals());
                let (r, _) = ui.allocate_exact_size(egui::vec2(22., 22.), egui::Sense::hover());
                d::glyph(ui.painter(), r.center(), 17., Icon::Clock, palette.muted);
                if let Some(r) = &self.last {
                    let state = if r.cancelled { " (cancelled)" } else { "" };
                    ui.label(RichText::new(format!("Last scan: {}{state}", r.kind)).font(d::bold(13.5)));
                    d::note(
                        ui,
                        format!(
                            "{} · {} files · {} findings",
                            when(r.ended),
                            r.scanned,
                            r.detected
                        ),
                    );
                } else {
                    d::note(ui, "No scans completed yet.");
                }
            });
        });
    }
    fn home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        self.active_scan_card(ui, true);
        let palette = d::Palette::from_visuals(ui.visuals());
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let (title, detail) = self.status();
            ui.horizontal(|ui| {
                let (badge, _) = ui.allocate_exact_size(egui::vec2(52., 52.), egui::Sense::hover());
                let (fill, stroke) = if self.healthy() {
                    (palette.tint, palette.accent)
                } else {
                    (palette.warning_bg, palette.warning)
                };
                ui.painter().rect_filled(badge, 13., fill);
                d::glyph(ui.painter(), badge.center(), 35., Icon::Shield, stroke);
                ui.vertical(|ui| {
                    ui.label(RichText::new(title).font(d::bold(21.)));
                    d::note(ui, detail);
                });
            });
            ui.add_space(6.);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(
                        self.job.is_none() && self.bg_scan.is_none(),
                        d::primary_button("Quick scan"),
                    )
                    .clicked()
                {
                    self.scan(ctx, Kind::Quick);
                }
                if ui.button("Custom scan").clicked() {
                    self.kind = Kind::Custom;
                    self.page = Page::Scan;
                }
            });
        });
        ui.add_space(6.);
        ui.columns(3, |cols| {
            d::card(&cols[0]).show(&mut cols[0], |ui| {
                d::stretch(ui);
                self.card_header(ui, Icon::Update, "Definitions");
                ui.add_space(4.);
                ui.label(
                    RichText::new(if self.update.rules > 0 {
                        format!("{} rules", self.update.rules)
                    } else {
                        "Not installed".into()
                    })
                    .font(d::bold(16.)),
                );
                d::note(
                    ui,
                    if self.update.rules > 0 {
                        format!("{} hashes", self.update.hashes)
                    } else {
                        "Download to scan".into()
                    },
                );
                ui.horizontal(|ui| {
                    if ui
                        .add_enabled(self.job.is_none(), egui::Button::new("Update").frame(false))
                        .clicked()
                    {
                        self.check(ctx);
                    }
                    if ui.link("Settings").clicked() {
                        self.page = Page::Settings;
                    }
                });
            });
            d::card(&cols[1]).show(&mut cols[1], |ui| {
                d::stretch(ui);
                self.card_header(ui, Icon::Vault, "Findings");
                ui.add_space(4.);
                ui.label(
                    RichText::new(format!("{} to review", self.findings.len())).font(d::bold(16.)),
                );
                d::note(ui, format!("{} in quarantine", self.vault.len()));
                if ui.link("Open findings").clicked() {
                    self.page = Page::Findings;
                }
            });
            d::card(&cols[2]).show(&mut cols[2], |ui| {
                d::stretch(ui);
                self.card_header(ui, Icon::Network, "Network");
                ui.add_space(4.);
                ui.label(
                    RichText::new(format!("{} active apps", self.net.connections.len()))
                        .font(d::bold(16.)),
                );
                d::note(
                    ui,
                    if self.config.network_monitor {
                        format!("{} flagged", self.net.flagged_total)
                    } else {
                        "Monitor off".into()
                    },
                );
                if ui.link("View network").clicked() {
                    self.net = network::load_snapshot(&self.root);
                    self.protection_tab = ProtectionTab::Network;
                    self.page = Page::Protection;
                }
            });
        });
        ui.add_space(6.);
        self.last_scan_bar(ui);
    }
    fn scanner(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let palette = d::Palette::from_visuals(ui.visuals());
        self.active_scan_card(ui, false);

        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal_wrapped(|ui| {
                for (k, label) in [
                    (Kind::Quick, "Quick"),
                    (Kind::Complete, "Complete"),
                    (Kind::Custom, "Custom"),
                ] {
                    if d::segment(ui, label, self.kind == k) {
                        self.kind = k;
                    }
                }
            });
            let desc = match self.kind {
                Kind::Quick => "Checks Downloads, Desktop, temporary files, and startup folders.",
                Kind::Complete => "Scans all accessible files across your drives.",
                Kind::Custom => "Drop or pick specific files and folders to scan.",
            };
            d::note(ui, desc);

            if self.kind == Kind::Custom {
                let hovering = ctx.input(|i| !i.raw.hovered_files.is_empty());
                let dropped: Vec<PathBuf> = ctx.input(|i| {
                    i.raw
                        .dropped_files
                        .iter()
                        .filter_map(|f| f.path.clone())
                        .collect()
                });
                if !dropped.is_empty() {
                    self.targets.extend(dropped);
                }
                egui::Frame::new()
                    .fill(if hovering {
                        palette.tint
                    } else {
                        palette.background
                    })
                    .stroke(egui::Stroke::new(
                        if hovering { 1.8_f32 } else { 1.0_f32 },
                        if hovering {
                            palette.accent
                        } else {
                            palette.border
                        },
                    ))
                    .corner_radius(10)
                    .inner_margin(egui::Margin::symmetric(12, 12))
                    .show(ui, |ui| {
                        d::stretch(ui);
                        ui.vertical_centered(|ui| {
                            ui.label(
                                RichText::new(if hovering {
                                    "Release to add files"
                                } else {
                                    "Drag and drop files or folders here"
                                })
                                .font(d::bold(13.5))
                                .color(if hovering {
                                    palette.accent
                                } else {
                                    palette.text
                                }),
                            );
                        });
                    });
                ui.horizontal(|ui| {
                    if ui.button("Add files").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_files() {
                            self.targets.extend(p)
                        }
                    }
                    if ui.button("Add folder").clicked() {
                        if let Some(p) = rfd::FileDialog::new().pick_folder() {
                            self.targets.push(p)
                        }
                    }
                    if !self.targets.is_empty() && ui.button("Clear").clicked() {
                        self.targets.clear();
                    }
                });
                self.targets.sort();
                self.targets.dedup();
                if !self.targets.is_empty() {
                    d::note(
                        ui,
                        format!(
                            "{} {} selected",
                            self.targets.len(),
                            if self.targets.len() == 1 { "item" } else { "items" }
                        ),
                    );
                    let mut remove = None;
                    egui::ScrollArea::vertical()
                        .id_salt("custom_scan_targets")
                        .max_height(145.)
                        .show(ui, |ui| {
                            for (i, p) in self.targets.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    if ui.small_button("Remove").clicked() {
                                        remove = Some(i)
                                    }
                                    ui.add(egui::Label::new(p.display().to_string()).truncate())
                                        .on_hover_text(p.display().to_string());
                                });
                            }
                        });
                    if let Some(i) = remove {
                        self.targets.remove(i);
                    }
                }
            }
            ui.add_space(4.);
            ui.horizontal(|ui| {
                ui.add_enabled_ui(
                    self.job.is_none()
                        && self.bg_scan.is_none()
                        && (self.kind != Kind::Custom || !self.targets.is_empty()),
                    |ui| {
                        if d::primary(ui, "Start scan").clicked() {
                            self.scan(ctx, self.kind)
                        }
                    },
                );
                if self.kind == Kind::Custom {
                    ui.add_enabled_ui(
                        self.job.is_none() && !self.targets.is_empty(),
                        |ui| {
                            if ui.button("Scan with VirusTotal").clicked() {
                                let targets = self.targets.clone();
                                self.start_vt_request(ctx, targets);
                            }
                        },
                    );
                }
            });
        });

        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal_wrapped(|ui| {
                d::heading(ui, "Scheduled scans");
                ui.add_space(8.);
                let mut changed = false;
                for (mode, label) in [
                    (ScanSchedule::Off, "Off"),
                    (ScanSchedule::Daily, "Daily"),
                    (ScanSchedule::Weekly, "Weekly"),
                ] {
                    changed |= ui
                        .selectable_value(&mut self.config.scan_schedule, mode, label)
                        .changed();
                }
                if changed {
                    self.persist();
                }
            });
            if self.config.scan_schedule != ScanSchedule::Off {
                ui.horizontal_wrapped(|ui| {
                    let mut changed = false;
                    changed |= ui
                        .selectable_value(
                            &mut self.config.scan_schedule_kind,
                            "Quick".to_owned(),
                            "Quick",
                        )
                        .changed();
                    changed |= ui
                        .selectable_value(
                            &mut self.config.scan_schedule_kind,
                            "Complete".to_owned(),
                            "Complete",
                        )
                        .changed();
                    if self.config.scan_schedule == ScanSchedule::Weekly {
                        const DAYS: [&str; 7] = [
                            "Sunday",
                            "Monday",
                            "Tuesday",
                            "Wednesday",
                            "Thursday",
                            "Friday",
                            "Saturday",
                        ];
                        let cur = DAYS[(self.config.scan_weekday as usize).min(6)];
                        egui::ComboBox::from_id_salt("scan_weekday")
                            .width(100.)
                            .selected_text(cur)
                            .show_ui(ui, |ui| {
                                for (i, day) in DAYS.iter().enumerate() {
                                    changed |= ui
                                        .selectable_value(
                                            &mut self.config.scan_weekday,
                                            i as u32,
                                            *day,
                                        )
                                        .changed();
                                }
                            });
                    }
                    ui.label("at");
                    let mut pm = self.config.scan_hour >= 12;
                    let mut hour12 = match self.config.scan_hour % 12 {
                        0 => 12,
                        h => h,
                    };
                    let mut minute = self.config.scan_minute;
                    egui::ComboBox::from_id_salt("scan_hour_12")
                        .width(52.)
                        .selected_text(format!("{hour12}"))
                        .show_ui(ui, |ui| {
                            for h in 1..=12 {
                                changed |= ui
                                    .selectable_value(&mut hour12, h, format!("{h}"))
                                    .changed();
                            }
                        });
                    ui.label(":");
                    egui::ComboBox::from_id_salt("scan_minute")
                        .width(52.)
                        .selected_text(format!("{minute:02}"))
                        .show_ui(ui, |ui| {
                            for m in [0, 15, 30, 45] {
                                changed |= ui
                                    .selectable_value(&mut minute, m, format!("{m:02}"))
                                    .changed();
                            }
                        });
                    changed |= ui.selectable_value(&mut pm, false, "AM").changed();
                    changed |= ui.selectable_value(&mut pm, true, "PM").changed();
                    if changed {
                        self.config.scan_hour = match (hour12, pm) {
                            (12, false) => 0,
                            (12, true) => 12,
                            (h, false) => h,
                            (h, true) => h + 12,
                        };
                        self.config.scan_minute = minute;
                        self.persist();
                    }
                });
                d::note(ui, "Runs quietly in the tray.");
            }
        });
        ui.add_space(6.);
        self.last_scan_bar(ui);
    }
    fn protection(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if d::segment(
                ui,
                "Real-time",
                self.protection_tab == ProtectionTab::Realtime,
            ) {
                self.protection_tab = ProtectionTab::Realtime;
            }
            if d::segment(
                ui,
                &format!("Network ({})", self.net.connections.len()),
                self.protection_tab == ProtectionTab::Network,
            ) {
                self.net = network::load_snapshot(&self.root);
                self.protection_tab = ProtectionTab::Network;
            }
            if d::segment(
                ui,
                "Startup & Browser",
                self.protection_tab == ProtectionTab::Startup,
            ) {
                self.startup_loaded = false;
                self.protection_tab = ProtectionTab::Startup;
            }
        });
        ui.add_space(4.);
        match self.protection_tab {
            ProtectionTab::Realtime => self.protection_realtime(ui),
            ProtectionTab::Network => self.protection_network(ui),
            ProtectionTab::Startup => self.protection_startup(ui),
        }
    }
    fn protection_realtime(&mut self, ui: &mut egui::Ui) {
        let mut dirty = false;
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            dirty |= ui
                .checkbox(&mut self.config.realtime, "Real-time file protection")
                .changed();
            dirty |= ui
                .checkbox(&mut self.config.downloads, "Scan new downloads automatically")
                .changed();
            dirty |= ui
                .checkbox(
                    &mut self.config.usb_guard,
                    "Scan new USB & external drives",
                )
                .changed();
            dirty |= ui
                .checkbox(&mut self.config.live_monitor, "Live program & startup monitoring")
                .changed();
            ui.add_space(2.);
            d::note(
                ui,
                format!(
                    "{} watched · {} files checked · {} programs checked · {} blocked",
                    self.health.watched,
                    self.health.scans,
                    self.health.live_checked,
                    self.health.live_blocked
                ),
            );
            if !self.health.detail.is_empty() {
                ui.colored_label(ui.visuals().warn_fg_color, &self.health.detail);
            }
            if self.config.realtime && !self.healthy() && ui.button("Reconnect monitor").clicked() {
                self.feedback(platform::launch_watch().map(|_| "Monitor requested.".into()));
            }
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            egui::CollapsingHeader::new(
                RichText::new(format!("Watched folders ({})", self.config.folders.len()))
                    .font(d::bold(15.)),
            )
            .id_salt("watched_folders_section")
            .default_open(!self.config.folders.is_empty())
            .show(ui, |ui| {
                let mut remove = None;
                for (i, p) in self.config.folders.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("Remove").clicked() {
                            remove = Some(i)
                        }
                        ui.add(egui::Label::new(p.display().to_string()).truncate())
                            .on_hover_text(p.display().to_string());
                    });
                }
                if let Some(i) = remove {
                    self.config.folders.remove(i);
                    dirty = true;
                }
                if ui.button("Add folder").clicked() {
                    if let Some(p) = rfd::FileDialog::new().pick_folder() {
                        if !self.config.folders.contains(&p) {
                            self.config.folders.push(p);
                            dirty = true
                        }
                    }
                }
            });
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "Trusted allowlist ({})",
                    self.config.allowlist.len()
                ))
                .font(d::bold(15.)),
            )
            .id_salt("allowlist_section")
            .default_open(!self.config.allowlist.is_empty())
            .show(ui, |ui| {
                d::note(ui, "Skipped by all scans and live protection.");
                let mut remove_allow = None;
                for (i, p) in self.config.allowlist.iter().enumerate() {
                    ui.horizontal(|ui| {
                        if ui.small_button("Remove").clicked() {
                            remove_allow = Some(i);
                        }
                        ui.add(egui::Label::new(p.display().to_string()).truncate())
                            .on_hover_text(p.display().to_string());
                    });
                }
                if let Some(i) = remove_allow {
                    self.config.allowlist.remove(i);
                    dirty = true;
                }
                ui.horizontal(|ui| {
                    if ui.button("Add file").clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            for f in files {
                                if !self.config.allowlist.contains(&f) {
                                    self.config.allowlist.push(f);
                                    dirty = true;
                                }
                            }
                        }
                    }
                    if ui.button("Add folder").clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            if !self.config.allowlist.contains(&folder) {
                                self.config.allowlist.push(folder);
                                dirty = true;
                            }
                        }
                    }
                });
            });
        });
        if dirty {
            self.persist()
        }
    }
    fn protection_network(&mut self, ui: &mut egui::Ui) {
        let mut dirty = false;
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                dirty |= ui
                    .checkbox(
                        &mut self.config.network_monitor,
                        "Monitor outgoing app connections",
                    )
                    .changed();
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.net = network::load_snapshot(&self.root);
                    }
                });
            });
            d::note(
                ui,
                format!(
                    "{} active connections · {} flagged this session",
                    self.net.connections.len(),
                    self.net.flagged_total
                ),
            );
        });
        if dirty {
            self.persist();
        }
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "Active connections");
            if self.net.connections.is_empty() {
                d::note(ui, "No active public internet connections detected.");
            }
            let conns = self.net.connections.clone();
            for c in conns {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&c.app).font(d::bold(14.)));
                    ui.label(format!("→ {}:{}", c.remote_ip, c.remote_port));
                    if c.suspicious {
                        ui.colored_label(ui.visuals().error_fg_color, "Flagged");
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Block IP").clicked() {
                            let res = network::block_ip(&c.remote_ip);
                            self.feedback(res);
                        }
                        if !c.path.is_empty() && ui.small_button("Block app").clicked() {
                            let res = network::block_app(std::path::Path::new(&c.path));
                            self.feedback(res);
                        }
                    });
                });
                if !c.reason.is_empty() {
                    ui.colored_label(ui.visuals().warn_fg_color, &c.reason);
                }
            }
        });
    }
    fn protection_startup(&mut self, ui: &mut egui::Ui) {
        if !self.startup_loaded {
            self.startup_items = startup::list_startup_items();
            self.extensions = startup::list_browser_extensions();
            self.startup_loaded = true;
        }
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                self.card_header(ui, Icon::Startup, "Startup programs");
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.startup_items = startup::list_startup_items();
                        self.extensions = startup::list_browser_extensions();
                    }
                });
            });
            if self.startup_items.is_empty() {
                d::note(ui, "No user startup programs found.");
            }
            let items = self.startup_items.clone();
            let mut changed = false;
            for item in items {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&item.name).font(d::bold(14.)));
                    d::note(ui, &item.source);
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if !item.name.eq_ignore_ascii_case("SerraMonitor")
                            && ui.small_button("Disable").clicked()
                        {
                            let res = startup::disable_startup_item(&item);
                            if res.is_ok() {
                                changed = true;
                            }
                            self.feedback(res);
                        }
                    });
                });
                ui.add(egui::Label::new(&item.command).truncate())
                    .on_hover_text(&item.command);
            }
            if changed {
                self.startup_items = startup::list_startup_items();
            }
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "Browser extensions");
            if self.extensions.is_empty() {
                d::note(ui, "No Chrome, Edge, or Brave extensions found.");
            }
            let exts = self.extensions.clone();
            let mut removed = false;
            for ext in exts {
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&ext.name).font(d::bold(14.)));
                    d::note(ui, format!("{} · v{}", ext.browser, ext.version));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Remove").clicked() {
                            let res = startup::remove_extension(&ext);
                            if res.is_ok() {
                                removed = true;
                            }
                            self.feedback(res);
                        }
                    });
                });
                if !ext.risky_permissions.is_empty() {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        format!("High access: {}", ext.risky_permissions.join(", ")),
                    );
                }
            }
            if removed {
                self.extensions = startup::list_browser_extensions();
            }
        });
    }
    fn findings(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            if d::segment(
                ui,
                &format!("Needs review ({})", self.findings.len()),
                self.findings_tab == FindingsTab::Review,
            ) {
                self.findings_tab = FindingsTab::Review;
            }
            if d::segment(
                ui,
                &format!("Quarantine ({})", self.vault.len()),
                self.findings_tab == FindingsTab::Quarantine,
            ) {
                self.findings_tab = FindingsTab::Quarantine;
            }
        });
        ui.add_space(4.);
        match self.findings_tab {
            FindingsTab::Review => {
                d::card(ui).show(ui, |ui| {
                    d::stretch(ui);
                    if self.findings.is_empty() {
                        d::note(ui, "No files awaiting review.");
                        return;
                    }
                    for (idx, f) in self.findings.iter().take(100).enumerate() {
                        if idx > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(&f.name).font(d::bold(14.)));
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add_enabled(
                                        self.job.is_none(),
                                        egui::Button::new("Quarantine"),
                                    )
                                    .clicked()
                                {
                                    self.confirm = Some(Confirm::Isolate(f.clone()));
                                }
                            });
                        });
                        ui.add(egui::Label::new(f.path.display().to_string()).truncate())
                            .on_hover_text(f.path.display().to_string());
                        d::note(
                            ui,
                            format!(
                                "{} · {}{}",
                                f.origin,
                                when(f.at),
                                if f.confirmed { " · Confirmed" } else { "" }
                            ),
                        );
                        if !f.detail.is_empty() {
                            ui.colored_label(ui.visuals().warn_fg_color, &f.detail);
                        }
                    }
                });
            }
            FindingsTab::Quarantine => {
                d::card(ui).show(ui, |ui| {
                    d::stretch(ui);
                    if self.vault.is_empty() {
                        d::note(ui, "No files in quarantine.");
                        return;
                    }
                    let count = self
                        .vault
                        .iter()
                        .filter(|e| self.selected.contains(&e.key))
                        .count();
                    let mut all = count == self.vault.len();
                    ui.horizontal_wrapped(|ui| {
                        if ui.checkbox(&mut all, "Select all").changed() {
                            self.selected.clear();
                            if all {
                                self.selected
                                    .extend(self.vault.iter().map(|e| e.key.clone()));
                            }
                        }
                        let chosen: Vec<_> = self
                            .vault
                            .iter()
                            .filter(|e| self.selected.contains(&e.key))
                            .cloned()
                            .collect();
                        let group = if chosen.len() == self.vault.len() {
                            "all"
                        } else {
                            "selected"
                        };
                        for (action, restore) in [("Restore", true), ("Destroy", false)] {
                            if ui
                                .add_enabled(
                                    !chosen.is_empty() && self.job.is_none(),
                                    egui::Button::new(format!("{action} {group}")),
                                )
                                .clicked()
                            {
                                self.confirm = Some(Confirm::Batch(chosen.clone(), restore));
                            }
                        }
                    });
                    for e in &self.vault {
                        ui.separator();
                        if !e.isolated {
                            ui.colored_label(
                                ui.visuals().warn_fg_color,
                                "Recovery copy only · isolation unconfirmed",
                            );
                        }
                        let mut checked = self.selected.contains(&e.key);
                        ui.horizontal(|ui| {
                            ui.push_id(&e.key, |ui| {
                                if ui
                                    .checkbox(
                                        &mut checked,
                                        RichText::new(
                                            e.finding
                                                .path
                                                .file_name()
                                                .unwrap_or_default()
                                                .to_string_lossy(),
                                        )
                                        .font(d::bold(14.)),
                                    )
                                    .on_hover_text(&e.finding.name)
                                    .changed()
                                {
                                    if checked {
                                        self.selected.insert(e.key.clone());
                                    } else {
                                        self.selected.remove(&e.key);
                                    }
                                }
                            });
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if ui
                                    .add_enabled(
                                        self.job.is_none(),
                                        egui::Button::new("Save copy").frame(false),
                                    )
                                    .clicked()
                                {
                                    if let Some(p) = rfd::FileDialog::new()
                                        .set_file_name(
                                            e.finding
                                                .path
                                                .file_name()
                                                .unwrap_or_default()
                                                .to_string_lossy(),
                                        )
                                        .save_file()
                                    {
                                        self.confirm = Some(Confirm::Restore(e.clone(), p));
                                    }
                                }
                            });
                        });
                        ui.add(egui::Label::new(e.finding.path.display().to_string()).truncate())
                            .on_hover_text(e.finding.path.display().to_string());
                    }
                });
            }
        }
    }
    fn settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                self.card_header(ui, Icon::Update, "Threat definitions");
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    ui.add_enabled_ui(self.job.is_none(), |ui| {
                        if d::primary(ui, "Check for updates").clicked() {
                            self.check(ctx);
                        }
                    });
                });
            });
            d::note(
                ui,
                if self.update.rules > 0 {
                    format!(
                        "Release {} · {} rules · {} hashes · Last checked {}",
                        self.update.release,
                        self.update.rules,
                        self.update.hashes,
                        when(self.update.checked)
                    )
                } else {
                    "No definitions installed yet.".into()
                },
            );
            if !self.update.error.is_empty() {
                ui.colored_label(ui.visuals().warn_fg_color, &self.update.error);
            }
            ui.separator();
            ui.horizontal_wrapped(|ui| {
                ui.label("Updates:");
                let mut changed = false;
                changed |= ui
                    .selectable_value(&mut self.config.auto, true, "Automatic")
                    .changed();
                changed |= ui
                    .selectable_value(&mut self.config.auto, false, "Manual")
                    .changed();
                if self.config.auto {
                    ui.add_space(6.);
                    changed |= ui
                        .selectable_value(
                            &mut self.config.update_schedule,
                            UpdateSchedule::Interval,
                            "Every interval",
                        )
                        .changed();
                    changed |= ui
                        .selectable_value(
                            &mut self.config.update_schedule,
                            UpdateSchedule::DailyTime,
                            "Daily time",
                        )
                        .changed();
                }
                if changed {
                    self.persist();
                }
            });
            if self.config.auto {
                match self.config.update_schedule {
                    UpdateSchedule::Interval => {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("Every:");
                            let mut changed = false;
                            for (hours, label) in [
                                (1, "1h"),
                                (2, "2h"),
                                (4, "4h"),
                                (6, "6h"),
                                (12, "12h"),
                                (24, "24h"),
                            ] {
                                changed |= ui
                                    .selectable_value(&mut self.config.update_hours, hours, label)
                                    .changed();
                            }
                            if changed {
                                self.persist();
                            }
                        });
                    }
                    UpdateSchedule::DailyTime => {
                        ui.horizontal(|ui| {
                            ui.label("Daily at:");
                            let mut pm = self.config.update_hour >= 12;
                            let mut hour12 = match self.config.update_hour % 12 {
                                0 => 12,
                                h => h,
                            };
                            let mut minute = self.config.update_minute;
                            let mut changed = false;
                            egui::ComboBox::from_id_salt("update_hour_12")
                                .width(52.)
                                .selected_text(format!("{hour12}"))
                                .show_ui(ui, |ui| {
                                    for h in 1..=12 {
                                        changed |= ui
                                            .selectable_value(&mut hour12, h, format!("{h}"))
                                            .changed();
                                    }
                                });
                            ui.label(":");
                            egui::ComboBox::from_id_salt("update_minute")
                                .width(52.)
                                .selected_text(format!("{minute:02}"))
                                .show_ui(ui, |ui| {
                                    for m in [0, 15, 30, 45] {
                                        changed |= ui
                                            .selectable_value(&mut minute, m, format!("{m:02}"))
                                            .changed();
                                    }
                                });
                            changed |= ui.selectable_value(&mut pm, false, "AM").changed();
                            changed |= ui.selectable_value(&mut pm, true, "PM").changed();
                            if changed {
                                self.config.update_hour = match (hour12, pm) {
                                    (12, false) => 0,
                                    (12, true) => 12,
                                    (h, false) => h,
                                    (h, true) => h + 12,
                                };
                                self.config.update_minute = minute;
                                self.persist();
                            }
                        });
                    }
                }
            }
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "VirusTotal");
            ui.horizontal_wrapped(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.config.virustotal_key)
                        .password(true)
                        .desired_width(260.)
                        .hint_text("Paste your free VirusTotal key"),
                );
                if d::primary(ui, "Save").clicked() {
                    self.config.virustotal_key = self.config.virustotal_key.trim().to_owned();
                    self.persist();
                    self.feedback(Ok(if self.config.virustotal_key.is_empty() {
                        "VirusTotal key cleared.".into()
                    } else {
                        "VirusTotal key saved.".into()
                    }));
                }
                if !self.config.virustotal_key.is_empty() && ui.button("Clear").clicked() {
                    self.config.virustotal_key.clear();
                    self.persist();
                    self.feedback(Ok("VirusTotal key cleared.".into()));
                }
                if ui.button("Get free key").clicked() {
                    ui.ctx()
                        .open_url(egui::OpenUrl::new_tab("https://www.virustotal.com/gui/join-us"));
                }
            });
            d::note(
                ui,
                if self.config.virustotal_key.trim().is_empty() {
                    "Not connected — using built-in offline virus lists."
                } else {
                    "Connected — prioritizes newest Downloads & watched files (4 checks/min)."
                },
            );
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "General");
            ui.horizontal_wrapped(|ui| {
                ui.label("Appearance:");
                let previous = self.config.appearance;
                ui.selectable_value(&mut self.config.appearance, Appearance::Light, "Light");
                ui.selectable_value(&mut self.config.appearance, Appearance::Dark, "Dark");
                if previous != self.config.appearance {
                    match self.config.save(&self.root) {
                        Ok(()) => d::apply(ui.ctx(), self.config.appearance),
                        Err(error) => {
                            self.config.appearance = previous;
                            self.feedback(Err(error));
                        }
                    }
                }
            });
            ui.horizontal_wrapped(|ui| {
                ui.label("Windows startup:");
                let was = self.config.startup;
                for (mode, label) in [
                    (Startup::Background, "Background only"),
                    (Startup::Dashboard, "Open window"),
                    (Startup::Minimized, "Start minimized"),
                    (Startup::Off, "Manual"),
                ] {
                    ui.selectable_value(&mut self.config.startup, mode, label);
                }
                if was != self.config.startup {
                    self.persist();
                }
            });
        });
    }
}
impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _: &mut eframe::Frame) {
        let palette = d::Palette::from_visuals(&ctx.style().visuals);
        if std::mem::take(&mut self.minimize_once) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        self.corners.apply(ctx.pixels_per_point());
        while let Ok(m) = self.rx.try_recv() {
            match m {
                Message::Progress(r, p) => self.progress = Some((r, p)),
                Message::Scanned(r) => {
                    self.job = None;
                    self.progress = None;
                    self.feedback(r.map(|r| {
                        format!(
                            "{} {} · {} files · {} findings.",
                            r.kind,
                            if r.cancelled { "cancelled" } else { "completed" },
                            r.scanned,
                            r.detected
                        )
                    }));
                    self.refresh();
                }
                Message::Done(r) => {
                    self.job = None;
                    self.progress = None;
                    self.feedback(r);
                    self.refresh();
                }
            }
        }
        if self.req_poll.elapsed() >= Duration::from_millis(350) {
            self.req_poll = Instant::now();
            if let Some(req) = context::take_ui_request(&self.root) {
                match req.kind.as_str() {
                    "quick" => self.scan(ctx, Kind::Quick),
                    "custom" => {
                        self.targets = req.paths;
                        self.scan(ctx, Kind::Custom);
                    }
                    "virustotal" => {
                        self.start_vt_request(ctx, req.paths);
                    }
                    _ => {}
                }
            }
            self.bg_scan = if self.progress.is_none() {
                engine::load_active_scan(&self.root)
            } else {
                None
            };
        }
        ctx.request_repaint_after(Duration::from_millis(400));
        if self.poll.elapsed() >= Duration::from_secs(3) {
            self.refresh()
        }
        if self.exit && self.job.is_none() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        if ctx.input(|i| i.viewport().close_requested()) && self.job.is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if !self.exit {
                self.confirm = Some(Confirm::Exit);
            }
        }
        d::title_bar(ctx, palette);
        egui::SidePanel::left("rail")
            .exact_width(172.)
            .resizable(false)
            .frame(
                egui::Frame::new()
                    .fill(palette.panel)
                    .inner_margin(12)
                    .stroke(egui::Stroke::new(1.0_f32, palette.border)),
            )
            .show(ctx, |ui| {
                ui.add_space(2.);
                for (page, icon, badge) in [
                    (Page::Home, Icon::Home, 0),
                    (Page::Scan, Icon::Scan, 0),
                    (Page::Protection, Icon::Shield, 0),
                    (Page::Findings, Icon::Vault, self.findings.len()),
                    (Page::Settings, Icon::Settings, 0),
                ] {
                    if d::nav(ui, icon, page.name(), self.page == page, badge) {
                        self.page = page;
                        if page == Page::Protection {
                            self.net = network::load_snapshot(&self.root);
                        }
                    }
                }
                ui.with_layout(egui::Layout::bottom_up(Align::Min), |ui| {
                    d::note(ui, concat!("v", env!("CARGO_PKG_VERSION")));
                });
            });
        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(palette.background)
                    .inner_margin(egui::Margin::symmetric(22, 20)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(960.));
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(self.page.name()).font(d::bold(26.)));
                            if let Some(job) = &self.job {
                                ui.spinner();
                                ui.label(
                                    RichText::new(job)
                                        .size(12.5)
                                        .color(palette.muted),
                                );
                            }
                        });
                        ui.add_space(6.);
                        if !self.notice.is_empty() {
                            egui::Frame::new()
                                .fill(if self.failed {
                                    palette.warning_bg
                                } else {
                                    palette.tint
                                })
                                .corner_radius(8)
                                .inner_margin(8)
                                .show(ui, |ui| {
                                    ui.horizontal(|ui| {
                                        let (btn, resp) = ui.allocate_exact_size(
                                            egui::vec2(26., 26.),
                                            egui::Sense::click(),
                                        );
                                        let vis = ui.style().interact(&resp);
                                        ui.painter().rect(
                                            btn,
                                            7.,
                                            vis.bg_fill,
                                            vis.bg_stroke,
                                            egui::StrokeKind::Inside,
                                        );
                                        let c = btn.center();
                                        let st = egui::Stroke::new(1.5_f32, vis.fg_stroke.color);
                                        for dy in [-4.5_f32, 4.5] {
                                            let delta = egui::vec2(4.5, dy);
                                            ui.painter().line_segment([c - delta, c + delta], st);
                                        }
                                        if resp.on_hover_text("Dismiss").clicked() {
                                            self.notice.clear();
                                        }
                                        ui.add(egui::Label::new(&self.notice).wrap());
                                    });
                                });
                            ui.add_space(4.);
                        }
                        match self.page {
                            Page::Home => self.home(ui, ctx),
                            Page::Scan => self.scanner(ui, ctx),
                            Page::Protection => self.protection(ui),
                            Page::Findings => self.findings(ui),
                            Page::Settings => self.settings(ui, ctx),
                        }
                    });
            });
        d::window_outline(ctx, palette);
        if self.vt_picker.is_some() {
            let mut cancel_vt = false;
            let mut chosen_files: Option<Vec<PathBuf>> = None;
            egui::Modal::new(egui::Id::new("vt_file_picker")).show(ctx, |ui| {
                ui.set_max_width(470.);
                let picker = self.vt_picker.as_mut().unwrap();
                if picker.limit == 0 {
                    d::heading(ui, "VirusTotal limit reached");
                    ui.label(
                        "All 4 VirusTotal scans allowed per minute have been used. Please wait 1 minute to scan more files.",
                    );
                    ui.add_space(6.);
                    if d::primary(ui, "OK").clicked() {
                        cancel_vt = true;
                    }
                } else {
                    d::heading(ui, "Choose files for VirusTotal");
                    let count_selected = picker.selected.iter().filter(|&&b| b).count();
                    ui.label(format!(
                        "VirusTotal allows 4 scans per minute ({} left now). Choose up to {} file(s) to scan now.",
                        picker.limit, picker.limit
                    ));
                    d::note(
                        ui,
                        format!("Selected: {count_selected} / {}", picker.limit),
                    );
                    ui.add_space(4.);
                    egui::ScrollArea::vertical()
                        .id_salt("vt_picker_scroll")
                        .max_height(240.)
                        .show(ui, |ui| {
                            for i in 0..picker.files.len() {
                                let name = picker.files[i]
                                    .file_name()
                                    .and_then(|s| s.to_str())
                                    .unwrap_or("File")
                                    .to_owned();
                                let full = picker.files[i].display().to_string();
                                let is_checked = picker.selected[i];
                                let can_enable = is_checked || count_selected < picker.limit;
                                ui.add_enabled_ui(can_enable, |ui| {
                                    ui.checkbox(&mut picker.selected[i], name)
                                        .on_hover_text(full);
                                });
                            }
                        });
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        if ui.button("Cancel").clicked() {
                            cancel_vt = true;
                        }
                        let selected_now: Vec<PathBuf> = picker
                            .files
                            .iter()
                            .zip(picker.selected.iter())
                            .filter(|(_, &on)| on)
                            .map(|(p, _)| p.clone())
                            .collect();
                        ui.add_enabled_ui(!selected_now.is_empty(), |ui| {
                            if d::primary(
                                ui,
                                &format!("Scan selected ({})", selected_now.len()),
                            )
                            .clicked()
                            {
                                chosen_files = Some(selected_now);
                            }
                        });
                    });
                }
            });
            if cancel_vt {
                self.vt_picker = None;
            } else if let Some(files) = chosen_files {
                self.vt_picker = None;
                self.run_vt_files(ctx, files);
            }
        }
        if self.confirm.is_some() {
            let mut yes = false;
            let mut no = false;
            egui::Modal::new(egui::Id::new("consent")).show(ctx, |ui| {
                ui.set_max_width(375.);
                let (title, detail) = match self.confirm.as_ref().unwrap() {
                    Confirm::Isolate(f) => (
                        "Quarantine this file?",
                        format!(
                            "{} will be encrypted and moved out of its folder.",
                            f.path.display()
                        ),
                    ),
                    Confirm::Restore(_, p) => (
                        "Save a copy?",
                        format!("A usable copy will be written to {}.", p.display()),
                    ),
                    Confirm::Batch(entries, true) => (
                        "Restore quarantined files?",
                        format!(
                            "Return {} file(s) to their original locations.",
                            entries.len()
                        ),
                    ),
                    Confirm::Batch(entries, false) => (
                        "Permanently destroy files?",
                        format!(
                            "Delete {} file(s) from quarantine. This cannot be undone.",
                            entries.len()
                        ),
                    ),
                    Confirm::Exit => (
                        "Close Serra?",
                        "An active scan will be cancelled.".into(),
                    ),
                };
                d::heading(ui, title);
                ui.label(detail);
                let action = match &self.confirm {
                    Some(Confirm::Batch(_, true)) => "Restore",
                    Some(Confirm::Batch(_, false)) => "Destroy",
                    _ => "Continue",
                };
                ui.horizontal(|ui| {
                    no = ui.button("Cancel").clicked();
                    yes = d::primary(ui, action).clicked();
                });
            });
            if no {
                self.confirm = None;
            } else if yes {
                match self.confirm.take().unwrap() {
                    Confirm::Batch(entries, restore) => {
                        self.selected.clear();
                        let root = self.root.clone();
                        self.task(
                            ctx,
                            if restore { "Restoring" } else { "Destroying" },
                            move || {
                                let mut completed = 0;
                                let mut errors = Vec::new();
                                for e in entries {
                                    match vault::resolve(&root, &e, restore) {
                                        Ok(()) => completed += 1,
                                        Err(err) => errors
                                            .push(format!("{}: {err}", e.finding.path.display())),
                                    }
                                }
                                let action = if restore { "Restored" } else { "Destroyed" };
                                if let Some(first) = errors.first() {
                                    anyhow::bail!(
                                        "{action} {completed}. {} failed. {first}",
                                        errors.len()
                                    )
                                }
                                Ok(format!("{action} {completed} file(s)."))
                            },
                        );
                    }
                    Confirm::Isolate(f) => {
                        let r = self.root.clone();
                        self.task(ctx, "Quarantining", move || {
                            vault::isolate(&r, &f)?;
                            Ok("File quarantined.".into())
                        });
                    }
                    Confirm::Restore(e, p) => {
                        let r = self.root.clone();
                        self.task(ctx, "Restoring", move || {
                            vault::restore_copy(&r, &e, &p)?;
                            Ok("Recovery copy saved.".into())
                        });
                    }
                    Confirm::Exit => {
                        self.exit = true;
                        self.cancel.store(true, Ordering::Relaxed);
                    }
                }
            }
        }
    }
}
