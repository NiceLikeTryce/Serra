use crate::{
    adblock::{self, AdBlockMode},
    context,
    definitions::{self, Update},
    design::{self as d, Icon},
    engine::{self, Kind},
    exploit_guard,
    hardening::{self, AuditReport, CheckId, OutdatedApp, Pillar},
    monitor, network, platform, startup,
    store::{self, Appearance, Config, Finding, Health, Report, Startup, VtReport},
    vault::{self, Entry},
};
use anyhow::Result;
use eframe::egui::{self, Align, RichText};
use std::{
    collections::HashSet,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    Shields,
    Scan,
    Settings,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ScanTab {
    Alerts,
    Quarantine,
    Allowed,
}

enum Message {
    AuditDone(AuditReport),
    StartupLoaded(Vec<startup::StartupItem>, Vec<startup::BrowserExtension>),
    AppsChecked(Result<Vec<OutdatedApp>>),
    Progress(Report, PathBuf),
    Scanned(Result<Report>),
    VtScanned(Result<context::VtScanSummary>),
    Done(Result<String>),
    HardeningDone(Result<String>),
}

struct VtPicker {
    files: Vec<PathBuf>,
    selected: Vec<bool>,
    limit: usize,
}

pub struct App {
    minimize_once: bool,
    corners: platform::WindowCorners,
    root: PathBuf,
    config: Config,
    health: Health,
    monitor_live: bool,
    update: Update,
    page: Page,
    pillar: Pillar,
    scan_tab: ScanTab,

    // Security audit & 5-pillar data
    audit: AuditReport,
    audit_busy: bool,
    outdated_apps: Vec<OutdatedApp>,
    apps_checked: bool,
    apps_busy: bool,

    // Existing live data
    last_scan: Option<Report>,
    findings: Vec<Finding>,
    vault: Vec<Entry>,
    net: network::NetSnapshot,
    adblock_snap: adblock::AdBlockSnapshot,
    startup_items: Vec<startup::StartupItem>,
    extensions: Vec<startup::BrowserExtension>,
    exploit_running: HashSet<String>,
    exploit_events: Vec<exploit_guard::ExploitEvent>,
    exploit_input: String,
    exploit_allow_input: String,
    startup_loaded: bool,

    // Notices & popups
    notice: String,
    failed: bool,
    vt_key_draft: String,
    poll: Instant,
    req_poll: Instant,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    job: Option<String>,
    progress: Option<(Report, PathBuf)>,
    bg_scan: Option<engine::ActiveScan>,
    vt_picker: Option<VtPicker>,
    vt_popup: Option<context::VtScanSummary>,
    detail_popup: Option<Finding>,
    cancel: Arc<AtomicBool>,
}

impl App {
    pub fn new(root: PathBuf, config: Config, notice: String, minimized: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        let vt_key_draft = config.virustotal_key.clone();
        let mut app = Self {
            minimize_once: minimized,
            corners: platform::WindowCorners::default(),
            root,
            config,
            health: Health::default(),
            monitor_live: false,
            update: Update::default(),
            page: Page::Overview,
            pillar: Pillar::Passwords,
            scan_tab: ScanTab::Alerts,
            audit: AuditReport::default(),
            audit_busy: false,
            outdated_apps: Vec::new(),
            apps_checked: false,
            apps_busy: false,
            last_scan: None,
            findings: Vec::new(),
            vault: Vec::new(),
            net: network::NetSnapshot::default(),
            adblock_snap: adblock::AdBlockSnapshot::default(),
            startup_items: Vec::new(),
            extensions: Vec::new(),
            exploit_running: HashSet::new(),
            exploit_events: Vec::new(),
            exploit_input: String::new(),
            exploit_allow_input: String::new(),
            startup_loaded: false,
            notice,
            failed: false,
            vt_key_draft,
            poll: Instant::now() - Duration::from_secs(10),
            req_poll: Instant::now() - Duration::from_secs(10),
            tx,
            rx,
            job: None,
            progress: None,
            bg_scan: None,
            vt_picker: None,
            vt_popup: None,
            detail_popup: None,
            cancel: Arc::new(AtomicBool::new(false)),
        };
        app.refresh();
        app.trigger_audit();
        app
    }

    fn set_notice(&mut self, msg: impl Into<String>, failed: bool) {
        self.notice = msg.into();
        self.failed = failed;
    }

    fn refresh(&mut self) {
        self.health = store::read(&self.root.join("monitor.json")).unwrap_or_default();
        self.monitor_live =
            platform::Instance::present(&platform::Instance::monitor_name(&self.root));
        self.update = store::read(&self.root.join("update.json")).unwrap_or_default();
        self.last_scan = store::read(&self.root.join("last.json")).ok();
        self.findings = store::items(&self.root.join("findings"));
        self.findings.sort_by_key(|a| std::cmp::Reverse(a.at));
        self.vault = store::items(&self.root.join("vault"));
        self.vault.sort_by_key(|a| std::cmp::Reverse(a.finding.at));
        self.net = network::load_snapshot(&self.root);
        self.adblock_snap = adblock::load_snapshot(&self.root);
        self.bg_scan = engine::load_active_scan(&self.root);
        self.exploit_events = exploit_guard::load_events(&self.root);
        let procs = monitor::running_process_names();
        self.exploit_running =
            exploit_guard::running_protected_names(&procs, &self.config.exploit_guard_apps);
    }

    fn refresh_startup_and_extensions(&mut self) {
        self.startup_loaded = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let items = startup::list_startup_items();
            let exts = startup::list_browser_extensions();
            let _ = tx.send(Message::StartupLoaded(items, exts));
        });
    }

    fn trigger_audit(&mut self) {
        if self.audit_busy {
            return;
        }
        self.audit_busy = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let report = hardening::run_audit();
            let _ = tx.send(Message::AuditDone(report));
        });
    }

    fn trigger_apps_check(&mut self) {
        if self.apps_busy {
            return;
        }
        self.apps_busy = true;
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::AppsChecked(hardening::check_outdated_apps()));
        });
    }

    fn save_config(&mut self) {
        if let Err(e) = self.config.save(&self.root) {
            self.set_notice(format!("Could not save settings: {e}"), true);
            return;
        }
        let _ = platform::autostart(&self.config);
        if self.any_background_enabled() && !self.monitor_live {
            let _ = platform::launch_watch();
        }
    }

    fn any_background_enabled(&self) -> bool {
        self.config.realtime
            || self.config.auto
            || self.config.live_monitor
            || self.config.network_monitor
            || self.config.usb_guard
            || self.config.credential_guard
            || self.config.ransomware_guard
            || self.config.exploit_guard
            || self.config.adblock_mode == AdBlockMode::LocalBlocker
    }

    fn start_scan(&mut self, kind: Kind, targets: Vec<PathBuf>) {
        if self.job.is_some() {
            self.set_notice("Another task is already running.", true);
            return;
        }
        self.page = Page::Scan;
        self.cancel.store(false, Ordering::Release);
        let label = match kind {
            Kind::Quick => "Running Quick Scan...",
            Kind::Complete => "Running Full Scan...",
            Kind::Custom => "Scanning selected files...",
        };
        self.job = Some(label.into());
        self.progress = None;
        let root = self.root.clone();
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let res = engine::scan(&root, kind, targets, &cancel, move |rep, path| {
                let _ = tx_p.send(Message::Progress(rep.clone(), path.to_path_buf()));
            });
            let _ = tx.send(Message::Scanned(res));
        });
    }

    fn start_vt_scan(&mut self, paths: Vec<PathBuf>) {
        if self.job.is_some() {
            self.set_notice("Wait for the current task to finish first.", true);
            return;
        }
        if self.config.virustotal_key.trim().is_empty() {
            self.set_notice(
                "Add your free VirusTotal key in Settings to scan files online.",
                true,
            );
            self.page = Page::Settings;
            return;
        }
        let expanded = context::expand_files(&paths);
        if expanded.is_empty() {
            self.set_notice("No files selected to scan.", true);
            return;
        }
        let limit = context::vt_remaining(&self.root);
        if expanded.len() > limit && limit > 0 {
            let selected: Vec<bool> = (0..expanded.len()).map(|i| i < limit).collect();
            self.vt_picker = Some(VtPicker {
                files: expanded,
                selected,
                limit,
            });
            return;
        }
        self.run_vt_selected(expanded);
    }

    fn run_vt_selected(&mut self, files: Vec<PathBuf>) {
        self.cancel.store(false, Ordering::Release);
        self.job = Some("Checking files with VirusTotal...".into());
        let root = self.root.clone();
        let tx = self.tx.clone();
        let cancel = self.cancel.clone();
        thread::spawn(move || {
            let tx_p = tx.clone();
            let res = context::run_virustotal_selected(&root, &files, &cancel, move |rep, path| {
                let _ = tx_p.send(Message::Progress(rep.clone(), path.to_path_buf()));
            });
            let _ = tx.send(Message::VtScanned(res));
        });
    }

    fn run_hardening_fix(&mut self, id: CheckId) {
        if self.job.is_some() {
            return;
        }
        self.job = Some("Applying Windows protection...".into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::HardeningDone(hardening::apply_fix(id)));
        });
    }

    fn run_hardening_revert(&mut self, id: CheckId) {
        if self.job.is_some() {
            return;
        }
        self.job = Some("Restoring Windows default...".into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::HardeningDone(hardening::revert_fix(id)));
        });
    }

    fn run_hardening_batch(&mut self, ids: Vec<CheckId>) {
        if self.job.is_some() || ids.is_empty() {
            return;
        }
        self.job = Some("Locking down Windows protections...".into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::HardeningDone(hardening::apply_fixes(&ids)));
        });
    }

    fn run_background_task(
        &mut self,
        label: impl Into<String>,
        work: impl FnOnce() -> Result<String> + Send + 'static,
    ) {
        if self.job.is_some() {
            return;
        }
        self.job = Some(label.into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::Done(work()));
        });
    }

    fn pump_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                Message::AuditDone(report) => {
                    self.audit = report;
                    self.audit_busy = false;
                }
                Message::StartupLoaded(items, exts) => {
                    self.startup_items = items;
                    self.extensions = exts;
                }
                Message::AppsChecked(res) => {
                    self.apps_busy = false;
                    self.apps_checked = true;
                    match res {
                        Ok(list) => self.outdated_apps = list,
                        Err(e) => self.set_notice(e.to_string(), true),
                    }
                }
                Message::Progress(rep, path) => {
                    self.progress = Some((rep, path));
                }
                Message::Scanned(res) => {
                    self.job = None;
                    self.progress = None;
                    self.refresh();
                    match res {
                        Ok(rep) => {
                            if rep.cancelled {
                                self.set_notice("Scan stopped.", false);
                            } else if rep.detected > 0 {
                                self.set_notice(
                                    format!(
                                        "Scan finished. Found {} alert(s) in {} files.",
                                        rep.detected, rep.scanned
                                    ),
                                    true,
                                );
                            } else {
                                self.set_notice(
                                    format!("All clear. Checked {} files.", rep.scanned),
                                    false,
                                );
                            }
                        }
                        Err(e) => self.set_notice(format!("Scan failed: {e}"), true),
                    }
                }
                Message::VtScanned(res) => {
                    self.job = None;
                    self.refresh();
                    match res {
                        Ok(summary) => {
                            self.vt_popup = Some(summary);
                        }
                        Err(e) => self.set_notice(format!("VirusTotal error: {e}"), true),
                    }
                }
                Message::Done(res) => {
                    self.job = None;
                    self.refresh();
                    match res {
                        Ok(m) => self.set_notice(m, false),
                        Err(e) => self.set_notice(e.to_string(), true),
                    }
                }
                Message::HardeningDone(res) => {
                    self.job = None;
                    self.trigger_audit();
                    self.refresh();
                    match res {
                        Ok(m) => self.set_notice(m, false),
                        Err(e) => self.set_notice(e.to_string(), true),
                    }
                }
            }
        }
    }

    fn check_ui_requests(&mut self) {
        if self.req_poll.elapsed() < Duration::from_millis(600) {
            return;
        }
        self.req_poll = Instant::now();
        if let Some(req) = context::take_ui_request(&self.root) {
            match req.kind.as_str() {
                "quick" => self.start_scan(Kind::Quick, Vec::new()),
                "custom" => self.start_scan(Kind::Custom, req.paths),
                "virustotal" => self.start_vt_scan(req.paths),
                _ => {}
            }
        }
    }

    fn handle_dropped_files(&mut self, ctx: &egui::Context) {
        let dropped: Vec<PathBuf> = ctx.input(|i| {
            i.raw
                .dropped_files
                .iter()
                .filter_map(|f| f.path.clone())
                .collect()
        });
        if !dropped.is_empty() {
            self.start_scan(Kind::Custom, dropped);
        }
    }

    fn active_pillar_live_ok(&self, pillar: Pillar) -> bool {
        if self.config.is_paused() {
            return false;
        }
        match pillar {
            Pillar::Passwords => self.config.credential_guard,
            Pillar::Scripts => self.config.exploit_guard && self.config.realtime,
            Pillar::WindowsLock => self.config.usb_guard,
            Pillar::Ransomware => self.config.ransomware_guard && self.config.live_monitor,
            Pillar::NetworkUpdates => self.config.network_monitor,
        }
    }

    fn pillar_secured(&self, pillar: Pillar) -> bool {
        let (ok, total) = self.audit.pillar_counts(pillar);
        total > 0 && ok == total && self.active_pillar_live_ok(pillar)
    }

    fn render_sidebar(&mut self, ctx: &egui::Context, p: d::Palette) {
        let alert_count = self.findings.len();
        egui::SidePanel::left("sidebar")
            .resizable(false)
            .exact_width(168.)
            .frame(
                egui::Frame::new()
                    .fill(p.panel)
                    .inner_margin(egui::Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 4.;
                if d::nav(ui, Icon::Home, "Overview", self.page == Page::Overview, 0) {
                    self.page = Page::Overview;
                }
                if d::nav(ui, Icon::Shield, "Shields", self.page == Page::Shields, 0) {
                    self.page = Page::Shields;
                    if !self.startup_loaded {
                        self.refresh_startup_and_extensions();
                    }
                }
                if d::nav(
                    ui,
                    Icon::Scan,
                    "Scan",
                    self.page == Page::Scan,
                    alert_count,
                ) {
                    self.page = Page::Scan;
                }
                if d::nav(
                    ui,
                    Icon::Settings,
                    "Settings",
                    self.page == Page::Settings,
                    0,
                ) {
                    self.page = Page::Settings;
                }

                ui.with_layout(egui::Layout::bottom_up(Align::LEFT), |ui| {
                    ui.add_space(4.);
                    let live_txt = if self.config.is_paused() {
                        "Paused"
                    } else if self.monitor_live {
                        "Live guard on"
                    } else {
                        "Guard offline"
                    };
                    ui.horizontal(|ui| {
                        d::status_dot(ui, self.monitor_live && !self.config.is_paused());
                        ui.label(RichText::new(live_txt).size(12.).color(p.muted));
                    });
                    ui.label(RichText::new("Serra Beta 1.0").size(11.5).color(p.muted));
                });

                let rect = ui.max_rect();
                ui.painter().vline(
                    rect.right() + 12.,
                    egui::Rangef::new(rect.top() - 16., rect.bottom() + 16.),
                    egui::Stroke::new(1.0_f32, p.border),
                );
            });
    }

    fn render_notice_bar(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        if self.notice.is_empty() {
            return;
        }
        let (bg, fg) = if self.failed {
            (p.warning_bg, p.warning)
        } else {
            (p.safe_bg, p.safe)
        };
        egui::Frame::new()
            .fill(bg)
            .corner_radius(10)
            .inner_margin(egui::Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.notice).size(13.).color(fg));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Dismiss", false).clicked() {
                            self.notice.clear();
                        }
                    });
                });
            });
        ui.add_space(10.);
    }

    fn render_overview(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let open_fixes = self.audit.open_fixable_ids();
        let secured_pillars = Pillar::ALL
            .iter()
            .filter(|&&pl| self.pillar_secured(pl))
            .count();
        let all_good =
            secured_pillars == Pillar::ALL.len() && !self.config.is_paused() && self.findings.is_empty();

        // Hero status card
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    let headline = if self.config.is_paused() {
                        "Protection is paused"
                    } else if !self.findings.is_empty() {
                        "Alerts need your review"
                    } else if all_good {
                        "Your PC is locked down"
                    } else {
                        "A few Windows holes are still open"
                    };
                    ui.label(RichText::new(headline).font(d::bold(21.)).color(p.text));
                    ui.add_space(2.);
                    let sub = if let Some(paused) = self.config.pause_label() {
                        paused
                    } else if self.audit.total_count() == 0 {
                        "Checking your Windows security settings...".into()
                    } else {
                        format!(
                            "{secured_pillars} of 5 shields fully secured · {} of {} Windows locks active",
                            self.audit.secured_count(),
                            self.audit.total_count()
                        )
                    };
                    d::note(ui, sub);
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    d::status_pill(
                        ui,
                        if all_good {
                            "Protected"
                        } else if self.config.is_paused() {
                            "Paused"
                        } else {
                            "Needs attention"
                        },
                        all_good,
                    );
                });
            });

            ui.add_space(14.);
            ui.horizontal_wrapped(|ui| {
                if !open_fixes.is_empty()
                    && self.job.is_none()
                    && d::primary(ui, &format!("Lock Down All ({})", open_fixes.len())).clicked()
                {
                    self.run_hardening_batch(open_fixes);
                }
                if self.job.is_none() {
                    let btn = if all_good {
                        d::primary(ui, "Quick Scan")
                    } else {
                        d::subtle_button(ui, "Quick Scan")
                    };
                    if btn.clicked() {
                        self.start_scan(Kind::Quick, Vec::new());
                    }
                }
                if self.config.is_paused() {
                    if d::subtle_button(ui, "Resume Protection").clicked() {
                        self.config.paused_until = 0;
                        self.save_config();
                        self.set_notice("All live shields resumed.", false);
                    }
                } else if d::subtle_button(ui, "Pause for 1 Hour").clicked() {
                    self.config.paused_until = store::now() + 3600;
                    self.save_config();
                    self.set_notice("Live protection paused for 1 hour.", false);
                }
                if d::ghost_button(ui, "Re-check PC", false).clicked() {
                    self.trigger_audit();
                    self.refresh();
                }
            });
        });

        ui.add_space(14.);
        ui.label(RichText::new("5 Core Windows Shields").font(d::bold(15.)).color(p.text));
        ui.add_space(6.);

        for pillar in Pillar::ALL {
            let (ok, total) = self.audit.pillar_counts(pillar);
            let live_ok = self.active_pillar_live_ok(pillar);
            let fully_ok = total > 0 && ok == total && live_ok;
            let open_for_pillar: Vec<CheckId> = self
                .audit
                .checks
                .iter()
                .filter(|c| {
                    c.pillar == pillar
                        && !c.secured
                        && c.can_fix
                        && !(c.id == CheckId::RemoteDesktopOff && self.audit.is_remote_session)
                })
                .map(|c| c.id)
                .collect();

            d::card(ui).inner_margin(egui::Margin::symmetric(14, 10)).show(ui, |ui| {
                d::stretch(ui);
                let text_max = (ui.available_width() - 165.).max(220.);
                ui.horizontal(|ui| {
                    d::status_dot(ui, fully_ok);
                    ui.add_space(4.);
                    ui.vertical(|ui| {
                        ui.set_max_width(text_max);
                        ui.label(RichText::new(pillar.title()).font(d::bold(14.)).color(p.text));
                        d::note(ui, pillar.summary());
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Open", false).clicked() {
                            self.pillar = pillar;
                            self.page = Page::Shields;
                            if !self.startup_loaded {
                                self.refresh_startup_and_extensions();
                            }
                        }
                        if !open_for_pillar.is_empty() && self.job.is_none() {
                            if d::subtle_button(ui, &format!("Fix ({})", open_for_pillar.len()))
                                .clicked()
                            {
                                self.run_hardening_batch(open_for_pillar);
                            }
                        } else {
                            let badge = if fully_ok {
                                "Secured".to_string()
                            } else if !live_ok {
                                "Guard off".to_string()
                            } else {
                                format!("{ok}/{total}")
                            };
                            d::status_pill(ui, &badge, fully_ok);
                        }
                    });
                });
            });
            ui.add_space(5.);
        }
    }

    fn render_check_rows(&mut self, ui: &mut egui::Ui, p: d::Palette, pillar: Pillar) {
        let checks: Vec<_> = self
            .audit
            .checks
            .iter()
            .filter(|c| c.pillar == pillar)
            .cloned()
            .collect();
        if checks.is_empty() {
            d::note(ui, "Loading checks...");
            return;
        }
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            for (idx, chk) in checks.iter().enumerate() {
                if idx > 0 {
                    ui.separator();
                    ui.add_space(4.);
                }
                let text_max = (ui.available_width() - 160.).max(220.);
                ui.horizontal(|ui| {
                    d::status_dot(ui, chk.secured);
                    ui.add_space(4.);
                    ui.vertical(|ui| {
                        ui.set_max_width(text_max);
                        ui.label(RichText::new(&chk.title).font(d::bold(14.)).color(p.text));
                        d::note(ui, &chk.detail);
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if !chk.secured && chk.can_fix {
                            let label = if chk.needs_admin && !self.audit.is_admin {
                                "Fix (Admin)"
                            } else {
                                "Fix"
                            };
                            if ui
                                .add_enabled(self.job.is_none(), d::primary_button(label))
                                .clicked()
                            {
                                self.run_hardening_fix(chk.id);
                            }
                        } else if chk.secured {
                            if chk.can_revert
                                && d::ghost_button(ui, "Revert", false).clicked()
                                && self.job.is_none()
                            {
                                self.run_hardening_revert(chk.id);
                            }
                            d::status_pill(ui, "Secured", true);
                        } else {
                            d::status_pill(ui, "Review below", false);
                        }
                    });
                });
                ui.add_space(4.);
            }
        });
    }

    fn render_shields(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        ui.horizontal_wrapped(|ui| {
            for pl in Pillar::ALL {
                if d::segment(ui, pl.short_tab(), self.pillar == pl) {
                    self.pillar = pl;
                    if !self.startup_loaded {
                        self.refresh_startup_and_extensions();
                    }
                }
            }
        });
        ui.add_space(12.);

        // Pillar header
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                d::heading(ui, self.pillar.title());
                d::note(ui, self.pillar.summary());
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                let open: Vec<CheckId> = self
                    .audit
                    .checks
                    .iter()
                    .filter(|c| {
                        c.pillar == self.pillar
                            && !c.secured
                            && c.can_fix
                            && !(c.id == CheckId::RemoteDesktopOff && self.audit.is_remote_session)
                    })
                    .map(|c| c.id)
                    .collect();
                if !open.is_empty()
                    && self.job.is_none()
                    && d::primary(ui, &format!("Lock Down All ({})", open.len())).clicked()
                {
                    self.run_hardening_batch(open);
                }
            });
        });
        ui.add_space(10.);

        // Core Windows hardening checks for this pillar
        self.render_check_rows(ui, p, self.pillar);
        ui.add_space(10.);

        match self.pillar {
            Pillar::Passwords => self.render_passwords_extra(ui, p),
            Pillar::Scripts => self.render_scripts_extra(ui, p),
            Pillar::WindowsLock => self.render_windows_lock_extra(ui, p),
            Pillar::Ransomware => self.render_ransomware_extra(ui, p),
            Pillar::NetworkUpdates => self.render_network_updates_extra(ui, p),
        }
    }

    fn render_passwords_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let mut guard = self.config.credential_guard;
            if ui
                .checkbox(
                    &mut guard,
                    RichText::new("Live Password-Stealer Blocker").font(d::bold(14.)),
                )
                .changed()
            {
                self.config.credential_guard = guard;
                self.save_config();
            }
            d::note(
                ui,
                "Automatically stops known password-dumping and browser-stealing tools the moment they launch.",
            );
            if !self.audit.browser_profiles.is_empty() || !self.audit.wallet_folders.is_empty() {
                ui.add_space(6.);
                let mut guarded = self.audit.browser_profiles.clone();
                guarded.extend(self.audit.wallet_folders.clone());
                d::note(ui, format!("Protected apps found on this PC: {}", guarded.join(", ")));
            }
        });

        ui.add_space(10.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!("Browser Add-ons ({})", self.extensions.len()))
                        .font(d::bold(14.5))
                        .color(p.text),
                );
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::ghost_button(ui, "Refresh", false).clicked() {
                        self.refresh_startup_and_extensions();
                        self.trigger_audit();
                    }
                });
            });
            d::note(
                ui,
                "Add-ons with wide access can read your logins or web pages. Remove anything you do not recognize.",
            );
            ui.add_space(6.);
            if self.extensions.is_empty() {
                d::note(ui, "No browser add-ons found.");
            } else {
                let mut remove_idx = None;
                for (i, ext) in self.extensions.iter().take(20).enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        d::status_dot(ui, ext.risky_permissions.is_empty());
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("{} ({})", ext.name, ext.browser))
                                    .font(d::bold(13.5)),
                            );
                            if ext.risky_permissions.is_empty() {
                                d::note(ui, "Standard permissions");
                            } else {
                                ui.label(
                                    RichText::new(ext.risky_permissions.join(" · "))
                                        .size(12.5)
                                        .color(p.warning),
                                );
                            }
                        });
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if d::ghost_button(ui, "Remove", true).clicked() {
                                remove_idx = Some(i);
                            }
                        });
                    });
                }
                if let Some(i) = remove_idx {
                    let ext = self.extensions[i].clone();
                    match startup::remove_extension(&ext) {
                        Ok(msg) => {
                            self.set_notice(msg, false);
                            self.refresh_startup_and_extensions();
                            self.trigger_audit();
                        }
                        Err(e) => self.set_notice(e.to_string(), true),
                    }
                }
            }
        });
    }

    fn render_scripts_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        // Real-time download guard toggle
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let mut rt = self.config.realtime;
            if ui
                .checkbox(
                    &mut rt,
                    RichText::new("Real-time Download & File Guard").font(d::bold(14.)),
                )
                .changed()
            {
                self.config.realtime = rt;
                self.config.downloads = rt;
                self.save_config();
            }
            d::note(
                ui,
                "Scans every new download automatically and catches fake disguised installers before they run.",
            );
        });

        ui.add_space(10.);

        // Simplified Exploit Guard (Off / Standard / Strict)
        let mode = if !self.config.exploit_guard {
            0
        } else if self.config.exploit_guard_whitelist_mode {
            2
        } else {
            1
        };

        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("App Terminal & PowerShell Lock (Exploit Guard)")
                            .font(d::bold(14.5))
                            .color(p.text),
                    );
                    d::note(
                        ui,
                        format!(
                            "{} apps protected · {} running · {} blocked",
                            self.config.exploit_guard_apps.len(),
                            self.exploit_running.len(),
                            self.exploit_events.len()
                        ),
                    );
                });
            });
            ui.add_space(8.);
            ui.horizontal(|ui| {
                if d::segment(ui, "Off", mode == 0) {
                    self.config.exploit_guard = false;
                    self.config.exploit_guard_whitelist_mode = false;
                    self.config.exploit_guard_strict_drop = false;
                    self.save_config();
                }
                if d::segment(ui, "Standard", mode == 1) {
                    self.config.exploit_guard = true;
                    self.config.exploit_guard_whitelist_mode = false;
                    self.config.exploit_guard_strict_drop = true;
                    self.save_config();
                }
                if d::segment(ui, "Strict", mode == 2) {
                    self.config.exploit_guard = true;
                    self.config.exploit_guard_whitelist_mode = true;
                    self.config.exploit_guard_strict_drop = true;
                    self.save_config();
                }
            });
            ui.add_space(6.);
            let rule_text = match mode {
                0 => "Off: Listed apps are allowed to open Terminal and PowerShell.",
                1 => "Standard: Listed apps are blocked from opening Terminal, PowerShell, Command Prompt, and hidden scripts.",
                _ => "Strict: Listed apps are blocked from Terminal and PowerShell, and games can only launch approved helpers.",
            };
            d::note(ui, rule_text);

            ui.add_space(8.);
            ui.collapsing(
                RichText::new(format!(
                    "Manage protected apps ({})",
                    self.config.exploit_guard_apps.len()
                ))
                .font(d::bold(13.)),
                |ui| {
                    ui.horizontal(|ui| {
                        ui.add(
                            egui::TextEdit::singleline(&mut self.exploit_input)
                                .hint_text("App name (e.g. GTA5.exe)")
                                .desired_width(200.),
                        );
                        if d::subtle_button(ui, "Add").clicked() {
                            if let Some(norm) =
                                exploit_guard::normalize_exe_name(&self.exploit_input)
                            {
                                if !self
                                    .config
                                    .exploit_guard_apps
                                    .iter()
                                    .any(|a| a.eq_ignore_ascii_case(&norm))
                                {
                                    self.config.exploit_guard_apps.push(norm);
                                    self.save_config();
                                }
                                self.exploit_input.clear();
                            }
                        }
                        if d::subtle_button(ui, "Browse").clicked() {
                            if let Some(path) =
                                rfd::FileDialog::new().add_filter("Programs", &["exe"]).pick_file()
                            {
                                if let Some(norm) =
                                    exploit_guard::normalize_exe_name(&path.display().to_string())
                                {
                                    if !self
                                        .config
                                        .exploit_guard_apps
                                        .iter()
                                        .any(|a| a.eq_ignore_ascii_case(&norm))
                                    {
                                        self.config.exploit_guard_apps.push(norm);
                                        self.save_config();
                                    }
                                }
                            }
                        }
                    });
                    ui.add_space(6.);
                    let mut remove_idx = None;
                    for (i, app_name) in self.config.exploit_guard_apps.iter().enumerate() {
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(app_name).font(d::bold(13.)));
                            let badge = if mode == 0 {
                                "Terminal & PowerShell: Allowed"
                            } else if mode == 2 && !exploit_guard::is_browser_app(app_name) {
                                "Terminal & PowerShell: Blocked (Helpers only)"
                            } else {
                                "Terminal & PowerShell: Blocked"
                            };
                            ui.label(
                                RichText::new(badge)
                                    .size(12.)
                                    .color(if mode == 0 { p.muted } else { p.accent }),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::ghost_button(ui, "Allow / Remove", false).clicked() {
                                    remove_idx = Some(i);
                                }
                            });
                        });
                    }
                    if let Some(i) = remove_idx {
                        self.config.exploit_guard_apps.remove(i);
                        self.save_config();
                    }
                },
            );

            if mode == 2 {
                ui.collapsing(
                    RichText::new(format!(
                        "Approved game helpers ({})",
                        self.config.exploit_guard_allowed_children.len()
                    ))
                    .font(d::bold(13.)),
                    |ui| {
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.exploit_allow_input)
                                    .hint_text("Helper (e.g. EasyAntiCheat.exe)")
                                    .desired_width(220.),
                            );
                            if d::subtle_button(ui, "Allow").clicked() {
                                if let Some(norm) =
                                    exploit_guard::normalize_exe_name(&self.exploit_allow_input)
                                {
                                    if !self
                                        .config
                                        .exploit_guard_allowed_children
                                        .iter()
                                        .any(|a| a.eq_ignore_ascii_case(&norm))
                                    {
                                        self.config.exploit_guard_allowed_children.push(norm);
                                        self.save_config();
                                    }
                                    self.exploit_allow_input.clear();
                                }
                            }
                        });
                    },
                );
            }
        });
    }

    fn render_windows_lock_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let mut usb = self.config.usb_guard;
            if ui
                .checkbox(
                    &mut usb,
                    RichText::new("Scan USB & External Drives Automatically").font(d::bold(14.)),
                )
                .changed()
            {
                self.config.usb_guard = usb;
                self.save_config();
            }
            d::note(
                ui,
                "Checks newly plugged-in flash drives and external drives for threats automatically.",
            );
            ui.add_space(8.);
            let acct_msg = if self.audit.is_admin {
                "Serra Beta is currently running with Administrator rights, so system locks apply immediately."
            } else {
                "Tip: Keeping Windows admin approval set to Always Ask protects your PC even when you sign in on an admin account."
            };
            ui.label(RichText::new(acct_msg).size(12.5).color(p.muted));
        });
    }

    fn render_ransomware_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let mut rg = self.config.ransomware_guard;
            if ui
                .checkbox(
                    &mut rg,
                    RichText::new("Live Personal Folder Burst Shield").font(d::bold(14.)),
                )
                .changed()
            {
                self.config.ransomware_guard = rg;
                self.config.live_monitor = true;
                self.save_config();
            }
            d::note(
                ui,
                "Watches your Desktop, Documents, and Pictures folders for sudden mass file changes.",
            );
        });

        ui.add_space(10.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.label(
                    RichText::new(format!(
                        "Windows Startup & Scheduled Tasks ({})",
                        self.startup_items.len()
                    ))
                    .font(d::bold(14.5))
                    .color(p.text),
                );
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::ghost_button(ui, "Refresh", false).clicked() {
                        self.refresh_startup_and_extensions();
                    }
                });
            });
            d::note(
                ui,
                "Programs and hidden background tasks that start automatically when Windows turns on.",
            );
            ui.add_space(6.);
            if self.startup_items.is_empty() {
                d::note(ui, "No startup items or custom scheduled tasks found.");
            } else {
                let mut disable_idx = None;
                for (i, item) in self.startup_items.iter().take(25).enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(
                                RichText::new(format!("{} · {}", item.name, item.source))
                                    .font(d::bold(13.5)),
                            );
                            let short = if item.command.len() > 78 {
                                format!("{}...", &item.command[..78])
                            } else {
                                item.command.clone()
                            };
                            d::note(ui, short);
                        });
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if !item.name.eq_ignore_ascii_case("SerraMonitor")
                                && d::ghost_button(ui, "Disable", true).clicked()
                            {
                                disable_idx = Some(i);
                            }
                        });
                    });
                }
                if let Some(i) = disable_idx {
                    let item = self.startup_items[i].clone();
                    match startup::disable_startup_item(&item) {
                        Ok(msg) => {
                            self.set_notice(msg, false);
                            self.refresh_startup_and_extensions();
                        }
                        Err(e) => self.set_notice(e.to_string(), true),
                    }
                }
            }
        });
    }

    fn render_network_updates_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        // Outdated Apps card
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Outdated Desktop Apps")
                            .font(d::bold(14.5))
                            .color(p.text),
                    );
                    let sub = if self.apps_busy {
                        "Checking installed apps for security updates...".into()
                    } else if !self.apps_checked {
                        "Check your installed browsers and apps for missing security updates."
                            .into()
                    } else if self.outdated_apps.is_empty() {
                        "All checked apps are up to date.".into()
                    } else {
                        format!("{} app(s) have updates waiting.", self.outdated_apps.len())
                    };
                    d::note(ui, sub);
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if !self.outdated_apps.is_empty()
                        && self.job.is_none()
                        && d::primary(ui, "Update All").clicked()
                    {
                        self.run_background_task("Updating outdated apps...", hardening::update_all_apps);
                    }
                    if !self.apps_busy && d::subtle_button(ui, "Check Updates").clicked() {
                        self.trigger_apps_check();
                    }
                });
            });
            if !self.outdated_apps.is_empty() {
                ui.add_space(6.);
                let mut update_id = None;
                for (i, app) in self.outdated_apps.iter().take(12).enumerate() {
                    if i > 0 {
                        ui.separator();
                    }
                    ui.horizontal(|ui| {
                        ui.vertical(|ui| {
                            ui.label(RichText::new(&app.name).font(d::bold(13.5)));
                            d::note(ui, format!("{} -> {}", app.current, app.available));
                        });
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if self.job.is_none() && d::subtle_button(ui, "Update").clicked() {
                                update_id = Some(app.id.clone());
                            }
                        });
                    });
                }
                if let Some(id) = update_id {
                    self.run_background_task(format!("Updating {id}..."), move || {
                        hardening::update_single_app(&id)
                    });
                }
            }
        });

        ui.add_space(10.);

        // Ad & Tracker Blocker + Network Watch
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.label(
                RichText::new("Ad, Tracker & Bad-Server Shield")
                    .font(d::bold(14.5))
                    .color(p.text),
            );
            d::note(
                ui,
                format!(
                    "{} active connections watched · {} ads/trackers blocked",
                    self.net.connections.len(),
                    self.adblock_snap.blocked
                ),
            );
            ui.add_space(8.);
            let cur = self.config.adblock_mode;
            ui.horizontal(|ui| {
                if d::segment(ui, "Off", cur == AdBlockMode::Off) {
                    self.config.adblock_mode = AdBlockMode::Off;
                    self.save_config();
                    self.run_background_task("Turning off ad blocker DNS...", || {
                        adblock::apply_windows_dns(AdBlockMode::Off, "")
                    });
                }
                if d::segment(ui, "AdGuard DNS", cur == AdBlockMode::AdGuardDns) {
                    self.config.adblock_mode = AdBlockMode::AdGuardDns;
                    self.save_config();
                    self.run_background_task("Switching to AdGuard DNS...", || {
                        adblock::apply_windows_dns(AdBlockMode::AdGuardDns, "")
                    });
                }
                if d::segment(ui, "Local Blocker", cur == AdBlockMode::LocalBlocker) {
                    self.config.adblock_mode = AdBlockMode::LocalBlocker;
                    self.save_config();
                    self.set_notice("Local blocker enabled in background guard.", false);
                }
            });
            ui.add_space(6.);
            let mut nm = self.config.network_monitor;
            if ui
                .checkbox(
                    &mut nm,
                    RichText::new("Flag apps talking to known malicious servers").size(13.5),
                )
                .changed()
            {
                self.config.network_monitor = nm;
                self.save_config();
            }
            if !self.net.connections.is_empty() {
                ui.add_space(4.);
                ui.collapsing(
                    RichText::new(format!(
                        "Live internet connections ({})",
                        self.net.connections.len()
                    ))
                    .font(d::bold(13.)),
                    |ui| {
                        let mut block_ip_target = None;
                        for conn in self.net.connections.iter().take(15) {
                            ui.horizontal(|ui| {
                                d::status_dot(ui, !conn.suspicious);
                                ui.label(
                                    RichText::new(format!(
                                        "{} -> {}:{}",
                                        conn.app, conn.remote_ip, conn.remote_port
                                    ))
                                    .size(12.5),
                                );
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if d::ghost_button(ui, "Block", true).clicked() {
                                        block_ip_target = Some(conn.remote_ip.clone());
                                    }
                                });
                            });
                        }
                        if let Some(ip) = block_ip_target {
                            self.run_background_task(format!("Blocking {ip}..."), move || {
                                network::block_ip(&ip)
                            });
                        }
                    },
                );
            }
        });
    }

    fn render_scan_and_alerts(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        // Minimalist scan bar
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal_wrapped(|ui| {
                if self.job.is_none() {
                    if d::primary(ui, "Quick Scan").clicked() {
                        self.start_scan(Kind::Quick, Vec::new());
                    }
                    if d::subtle_button(ui, "Full Scan").clicked() {
                        self.start_scan(Kind::Complete, Vec::new());
                    }
                    if d::subtle_button(ui, "Scan File").clicked() {
                        if let Some(file) = rfd::FileDialog::new().pick_file() {
                            self.start_scan(Kind::Custom, vec![file]);
                        }
                    }
                    if d::subtle_button(ui, "Scan Folder").clicked() {
                        if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                            self.start_scan(Kind::Custom, vec![folder]);
                        }
                    }
                    if d::subtle_button(ui, "VirusTotal Check").clicked() {
                        if let Some(files) = rfd::FileDialog::new().pick_files() {
                            self.start_vt_scan(files);
                        }
                    }
                } else {
                    ui.spinner();
                    ui.label(
                        RichText::new(self.job.as_deref().unwrap_or("Working..."))
                            .font(d::bold(14.)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::subtle_button(ui, "Stop").clicked() {
                            self.cancel.store(true, Ordering::Release);
                        }
                    });
                }
            });

            if let Some((rep, path)) = &self.progress {
                ui.add_space(6.);
                d::note(
                    ui,
                    format!(
                        "Checked {} files · {} alerts · {}",
                        rep.scanned,
                        rep.detected,
                        store::shorten_path(path)
                    ),
                );
            } else if let Some(active) = &self.bg_scan {
                ui.add_space(6.);
                d::note(
                    ui,
                    format!(
                        "Background {} running ({} files checked)...",
                        active.kind, active.scanned
                    ),
                );
            } else if let Some(last) = &self.last_scan {
                ui.add_space(6.);
                d::note(
                    ui,
                    format!(
                        "Last {}: {} files checked · {} alerts · {}",
                        last.kind,
                        last.scanned,
                        last.detected,
                        when(last.ended)
                    ),
                );
            } else {
                ui.add_space(6.);
                d::note(ui, "Tip: Drag and drop any file or folder here to scan it right away.");
            }
        });

        ui.add_space(12.);
        ui.horizontal(|ui| {
            if d::segment(
                ui,
                &format!("Alerts ({})", self.findings.len()),
                self.scan_tab == ScanTab::Alerts,
            ) {
                self.scan_tab = ScanTab::Alerts;
            }
            if d::segment(
                ui,
                &format!("Quarantine ({})", self.vault.len()),
                self.scan_tab == ScanTab::Quarantine,
            ) {
                self.scan_tab = ScanTab::Quarantine;
            }
            if d::segment(
                ui,
                &format!("Allowed ({})", self.config.allowlist.len()),
                self.scan_tab == ScanTab::Allowed,
            ) {
                self.scan_tab = ScanTab::Allowed;
            }
        });
        ui.add_space(10.);

        match self.scan_tab {
            ScanTab::Alerts => self.render_alerts_list(ui, p),
            ScanTab::Quarantine => self.render_quarantine_list(ui, p),
            ScanTab::Allowed => self.render_allowed_list(ui, p),
        }
    }

    fn render_alerts_list(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        if self.findings.is_empty() {
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                ui.label(RichText::new("No active alerts").font(d::bold(14.5)).color(p.safe));
                d::note(ui, "Your scans and live shields have nothing waiting for review.");
            });
            return;
        }
        let mut action: Option<(usize, &str)> = None;
        for (i, f) in self.findings.iter().enumerate() {
            d::card(ui).inner_margin(13).show(ui, |ui| {
                d::stretch(ui);
                let dangerous = f.confirmed || f.vt.as_ref().is_some_and(|v| v.malicious > 0);
                ui.horizontal(|ui| {
                    d::status_dot(ui, !dangerous);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&f.name).font(d::bold(14.)).color(p.text));
                        d::note(
                            ui,
                            format!(
                                "{} · {} · {}",
                                f.origin,
                                store::shorten_path(&f.path),
                                when(f.at)
                            ),
                        );
                        if !f.detail.is_empty() {
                            d::note(ui, &f.detail);
                        }
                    });
                });
                ui.add_space(6.);
                ui.horizontal_wrapped(|ui| {
                    if f.path.is_file() && d::primary(ui, "Quarantine").clicked() {
                        action = Some((i, "quarantine"));
                    }
                    if f.path.is_file() && d::subtle_button(ui, "VirusTotal").clicked() {
                        action = Some((i, "vt"));
                    }
                    if d::subtle_button(ui, "Trust").clicked() {
                        action = Some((i, "trust"));
                    }
                    if f.vt.is_some() && d::ghost_button(ui, "Threat Details", false).clicked() {
                        action = Some((i, "details"));
                    }
                    if d::ghost_button(ui, "Dismiss", false).clicked() {
                        action = Some((i, "dismiss"));
                    }
                });
            });
            ui.add_space(6.);
        }

        if let Some((i, act)) = action {
            let f = self.findings[i].clone();
            match act {
                "quarantine" => match vault::isolate(&self.root, &f) {
                    Ok(()) => {
                        let _ = f.remove(&self.root);
                        self.set_notice("Moved threat to Quarantine.", false);
                        self.refresh();
                    }
                    Err(e) => self.set_notice(e.to_string(), true),
                },
                "vt" => self.start_vt_scan(vec![f.path]),
                "trust" => {
                    if !self.config.allowlist.contains(&f.path) {
                        self.config.allowlist.push(f.path.clone());
                        self.save_config();
                    }
                    let _ = f.remove(&self.root);
                    self.set_notice("Added to Allowed list.", false);
                    self.refresh();
                }
                "details" => self.detail_popup = Some(f),
                "dismiss" => {
                    let _ = f.remove(&self.root);
                    self.refresh();
                }
                _ => {}
            }
        }
    }

    fn render_quarantine_list(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        if self.vault.is_empty() {
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                ui.label(RichText::new("Quarantine is empty").font(d::bold(14.5)).color(p.text));
                d::note(ui, "Blocked files are locked safely here so they can never run.");
            });
            return;
        }
        let mut action: Option<(usize, bool)> = None;
        for (i, entry) in self.vault.iter().enumerate() {
            d::card(ui).inner_margin(13).show(ui, |ui| {
                d::stretch(ui);
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&entry.finding.name).font(d::bold(14.)));
                        d::note(ui, store::shorten_path(&entry.finding.path));
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Delete Forever", true).clicked() {
                            action = Some((i, false));
                        }
                        if d::subtle_button(ui, "Restore").clicked() {
                            action = Some((i, true));
                        }
                    });
                });
            });
            ui.add_space(6.);
        }
        if let Some((i, restore)) = action {
            let entry = self.vault[i].clone();
            match vault::resolve(&self.root, &entry, restore) {
                Ok(()) => {
                    self.set_notice(
                        if restore {
                            "Restored file from Quarantine."
                        } else {
                            "Permanently deleted quarantined file."
                        },
                        false,
                    );
                    self.refresh();
                }
                Err(e) => self.set_notice(e.to_string(), true),
            }
        }
    }

    fn render_allowed_list(&mut self, ui: &mut egui::Ui, _p: d::Palette) {
        if self.config.allowlist.is_empty() {
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                d::note(ui, "No files or folders are excluded right now.");
            });
            return;
        }
        let mut remove_idx = None;
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            for (i, path) in self.config.allowlist.iter().enumerate() {
                if i > 0 {
                    ui.separator();
                }
                ui.horizontal(|ui| {
                    ui.label(store::shorten_path(path));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Remove", true).clicked() {
                            remove_idx = Some(i);
                        }
                    });
                });
            }
        });
        if let Some(i) = remove_idx {
            self.config.allowlist.remove(i);
            self.save_config();
        }
    }

    fn render_settings(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: d::Palette) {
        d::heading(ui, "Settings");
        ui.add_space(10.);

        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.label(RichText::new("Appearance").font(d::bold(14.)).color(p.text));
            ui.add_space(4.);
            ui.horizontal(|ui| {
                if d::segment(ui, "Dark", self.config.appearance == Appearance::Dark) {
                    self.config.appearance = Appearance::Dark;
                    d::apply(ctx, Appearance::Dark);
                    self.save_config();
                }
                if d::segment(ui, "Light", self.config.appearance == Appearance::Light) {
                    self.config.appearance = Appearance::Light;
                    d::apply(ctx, Appearance::Light);
                    self.save_config();
                }
            });

            ui.add_space(12.);
            ui.label(RichText::new("Start with Windows").font(d::bold(14.)).color(p.text));
            ui.add_space(4.);
            ui.horizontal_wrapped(|ui| {
                for (label, mode) in [
                    ("Background", Startup::Background),
                    ("Dashboard", Startup::Dashboard),
                    ("Minimized", Startup::Minimized),
                    ("Off", Startup::Off),
                ] {
                    if d::segment(ui, label, self.config.startup == mode) {
                        self.config.startup = mode;
                        self.save_config();
                    }
                }
            });
        });

        ui.add_space(10.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Threat Definitions")
                            .font(d::bold(14.))
                            .color(p.text),
                    );
                    d::note(
                        ui,
                        format!(
                            "{} rules · {} signatures · Last checked {}",
                            self.update.rules,
                            self.update.hashes,
                            when(self.update.checked)
                        ),
                    );
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if self.job.is_none() && d::subtle_button(ui, "Update Now").clicked() {
                        let root = self.root.clone();
                        self.run_background_task("Updating threat definitions...", move || {
                            let u = definitions::update(&root)?;
                            Ok(format!(
                                "Updated threat definitions ({} rules, {} signatures).",
                                u.rules, u.hashes
                            ))
                        });
                    }
                });
            });
            let mut auto = self.config.auto;
            if ui
                .checkbox(&mut auto, "Keep threat definitions updated automatically")
                .changed()
            {
                self.config.auto = auto;
                self.save_config();
            }
        });

        ui.add_space(10.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.label(
                RichText::new("VirusTotal API Key (Optional)")
                    .font(d::bold(14.))
                    .color(p.text),
            );
            d::note(
                ui,
                "Lets you double-check suspicious files against 70+ security engines.",
            );
            ui.add_space(6.);
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.vt_key_draft)
                        .password(true)
                        .hint_text("Paste your VirusTotal key")
                        .desired_width(300.),
                );
                if d::subtle_button(ui, "Save Key").clicked() {
                    self.config.virustotal_key = self.vt_key_draft.trim().to_owned();
                    self.save_config();
                    self.set_notice("Saved VirusTotal key.", false);
                }
            });
        });

        ui.add_space(10.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new("Windows Right-Click Menu")
                            .font(d::bold(14.))
                            .color(p.text),
                    );
                    d::note(ui, "Scan or VirusTotal-check any file right from File Explorer.");
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::subtle_button(ui, "Repair Menu").clicked() {
                        match context::install_menu() {
                            Ok(()) => self.set_notice("Windows right-click menu updated.", false),
                            Err(e) => self.set_notice(e.to_string(), true),
                        }
                    }
                });
            });
        });
    }

    fn render_popups(&mut self, ctx: &egui::Context, p: d::Palette) {
        // VirusTotal file picker popup
        let mut launch_vt: Option<Vec<PathBuf>> = None;
        let mut close_picker = false;
        if let Some(picker) = &mut self.vt_picker {
            egui::Window::new("Select files for VirusTotal")
                .collapsible(false)
                .resizable(false)
                .anchor(egui::Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    d::note(
                        ui,
                        format!(
                            "Free VirusTotal allows up to {} files per minute. Pick which files to check:",
                            picker.limit
                        ),
                    );
                    ui.add_space(6.);
                    let count = picker.selected.iter().filter(|&&b| b).count();
                    egui::ScrollArea::vertical().max_height(240.).show(ui, |ui| {
                        for (file, sel) in picker.files.iter().zip(picker.selected.iter_mut()) {
                            let enabled = *sel || count < picker.limit;
                            ui.add_enabled(
                                enabled,
                                egui::Checkbox::new(sel, store::shorten_path(file)),
                            );
                        }
                    });
                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        if d::primary(ui, &format!("Scan Selected ({count})")).clicked() {
                            let chosen: Vec<PathBuf> = picker
                                .files
                                .iter()
                                .zip(picker.selected.iter())
                                .filter_map(|(f, &s)| s.then_some(f.clone()))
                                .collect();
                            launch_vt = Some(chosen);
                            close_picker = true;
                        }
                        if d::ghost_button(ui, "Cancel", false).clicked() {
                            close_picker = true;
                        }
                    });
                });
        }
        if close_picker {
            self.vt_picker = None;
        }
        if let Some(files) = launch_vt {
            if !files.is_empty() {
                self.run_vt_selected(files);
            }
        }

        // VirusTotal detailed threat results popup
        let mut close_vt = false;
        if let Some(summary) = self.vt_popup.clone() {
            egui::Window::new("VirusTotal Results")
                .collapsible(false)
                .resizable(true)
                .default_width(540.)
                .anchor(egui::Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} threats · {} clean · {} unknown",
                            summary.threats, summary.clean, summary.unknown
                        ))
                        .font(d::bold(14.5)),
                    );
                    if !summary.notice.is_empty() {
                        d::note(ui, &summary.notice);
                    }
                    ui.add_space(8.);
                    egui::ScrollArea::vertical().max_height(340.).show(ui, |ui| {
                        for item in &summary.items {
                            d::card(ui).inner_margin(10).show(ui, |ui| {
                                d::stretch(ui);
                                ui.label(
                                    RichText::new(file_name(&item.path)).font(d::bold(13.5)),
                                );
                                match &item.outcome {
                                    context::VtFileOutcome::Flagged { report, .. }
                                    | context::VtFileOutcome::Suspicious { report, .. } => {
                                        render_vt_report(ui, report, p);
                                    }
                                    context::VtFileOutcome::Clean { total } => {
                                        ui.label(
                                            RichText::new(format!(
                                                "Clean across {total} security engines"
                                            ))
                                            .color(p.safe),
                                        );
                                    }
                                    context::VtFileOutcome::Unknown => {
                                        d::note(ui, "Not seen by VirusTotal yet.");
                                    }
                                    context::VtFileOutcome::Skipped(why) => {
                                        d::note(ui, format!("Skipped: {why}"));
                                    }
                                }
                            });
                            ui.add_space(6.);
                        }
                    });
                    ui.add_space(8.);
                    if d::primary(ui, "Close").clicked() {
                        close_vt = true;
                    }
                });
        }
        if close_vt {
            self.vt_popup = None;
        }

        // Finding detail popup
        let mut close_detail = false;
        if let Some(finding) = self.detail_popup.clone() {
            egui::Window::new("Threat Details")
                .collapsible(false)
                .resizable(true)
                .default_width(480.)
                .anchor(egui::Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(RichText::new(&finding.name).font(d::bold(15.)));
                    d::note(ui, store::shorten_path(&finding.path));
                    if let Some(vt) = &finding.vt {
                        ui.add_space(8.);
                        render_vt_report(ui, vt, p);
                    }
                    ui.add_space(10.);
                    if d::primary(ui, "Close").clicked() {
                        close_detail = true;
                    }
                });
        }
        if close_detail {
            self.detail_popup = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        if self.minimize_once {
            self.minimize_once = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        self.corners.apply(ctx.pixels_per_point());
        self.pump_messages();
        self.check_ui_requests();
        self.handle_dropped_files(ctx);

        if self.poll.elapsed() >= Duration::from_secs(3) {
            self.refresh();
            self.poll = Instant::now();
        }
        ctx.request_repaint_after(Duration::from_millis(
            if self.job.is_some() || self.audit_busy || self.apps_busy {
                120
            } else {
                900
            },
        ));

        let p = d::Palette::from_visuals(&ctx.style().visuals);
        d::title_bar(ctx, p);
        self.render_sidebar(ctx, p);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.background)
                    .inner_margin(egui::Margin::symmetric(24, 20)),
            )
            .show(ctx, |ui| {
                self.render_notice_bar(ui, p);
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.page {
                        Page::Overview => self.render_overview(ui, p),
                        Page::Shields => self.render_shields(ui, p),
                        Page::Scan => self.render_scan_and_alerts(ui, p),
                        Page::Settings => self.render_settings(ctx, ui, p),
                    });
            });

        self.render_popups(ctx, p);
        d::window_outline(ctx, p);
    }
}

fn render_vt_report(ui: &mut egui::Ui, vt: &VtReport, p: d::Palette) {
    ui.label(
        RichText::new(format!(
            "{} malicious · {} suspicious out of {} engines",
            vt.malicious, vt.suspicious, vt.total
        ))
        .font(d::bold(13.))
        .color(if vt.malicious > 0 { p.accent } else { p.warning }),
    );
    if !vt.threat_label.is_empty() {
        d::note(ui, format!("Threat type: {}", vt.threat_label));
    }
    if !vt.families.is_empty() {
        d::note(ui, format!("Family: {}", vt.families.join(", ")));
    }
    if !vt.detections.is_empty() {
        ui.add_space(4.);
        for hit in vt.detections.iter().take(12) {
            ui.label(
                RichText::new(format!("{} -> {}", hit.engine, hit.result))
                    .size(12.)
                    .color(p.muted),
            );
        }
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .unwrap_or_else(|| path.display().to_string())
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
