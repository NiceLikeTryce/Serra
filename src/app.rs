use crate::{
    adblock::{self, AdBlockMode},
    context,
    definitions::{self, Update},
    design as d,
    engine::{self, Kind},
    exploit_guard,
    hardening::{self, AuditReport, CheckId, OutdatedApp, Pillar},
    link_check,
    monitor, network, platform, startup,
    store::{self, Appearance, Config, Finding, Health, Report, Startup, VtReport},
    updater,
    vault::{self, Entry},
};
use anyhow::Result;
use eframe::egui::{self, Align, RichText, TextureHandle};
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Home,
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
    StartupLoaded(
        Vec<startup::StartupItem>,
        Vec<startup::DisabledStartupItem>,
        Vec<startup::BrowserExtension>,
    ),
    AppsChecked(Result<Vec<OutdatedApp>>),
    Progress(Report, PathBuf),
    Scanned(Result<Report>),
    VtScanned(Result<context::VtScanSummary>),
    LinkChecked(Result<link_check::LinkCheckResult>),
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
    logo: Option<TextureHandle>,
    logo_small: Option<TextureHandle>,
    root: PathBuf,
    config: Config,
    health: Health,
    monitor_live: bool,
    update: Update,
    page: Page,
    pillar: Pillar,
    scan_tab: ScanTab,

    audit: AuditReport,
    audit_busy: bool,
    outdated_apps: Vec<OutdatedApp>,
    apps_checked: bool,
    apps_busy: bool,

    last_scan: Option<Report>,
    findings: Vec<Finding>,
    vault: Vec<Entry>,
    net: network::NetSnapshot,
    adblock_snap: adblock::AdBlockSnapshot,
    startup_items: Vec<startup::StartupItem>,
    disabled_startup: Vec<startup::DisabledStartupItem>,
    extensions: Vec<startup::BrowserExtension>,
    link_input: String,
    link_busy: bool,
    link_result: Option<link_check::LinkCheckResult>,
    exploit_running: HashSet<String>,
    exploit_events: Vec<exploit_guard::ExploitEvent>,
    exploit_input: String,
    exploit_allow_input: String,
    game_mode_app: Option<String>,
    quiet_hours_now: bool,
    game_mode_input: String,
    startup_loaded: bool,

    notice: String,
    failed: bool,
    vt_key_draft: String,
    poll: Instant,
    req_poll: Instant,
    mtimes: HashMap<&'static str, Option<SystemTime>>,
    tx: Sender<Message>,
    rx: Receiver<Message>,
    job: Option<String>,
    progress: Option<(Report, PathBuf)>,
    bg_scan: Option<engine::ActiveScan>,
    vt_picker: Option<VtPicker>,
    vt_popup: Option<context::VtScanSummary>,
    detail_popup: Option<Finding>,
    expanded_paths: HashSet<String>,
    cancel: Arc<AtomicBool>,
}

impl App {
    pub fn new(root: PathBuf, config: Config, notice: String, minimized: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        let vt_key_draft = config.virustotal_key.clone();
        let mut app = Self {
            minimize_once: minimized,
            corners: platform::WindowCorners::default(),
            logo: None,
            logo_small: None,
            root,
            config,
            health: Health::default(),
            monitor_live: false,
            update: Update::default(),
            page: Page::Home,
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
            disabled_startup: Vec::new(),
            extensions: Vec::new(),
            link_input: String::new(),
            link_busy: false,
            link_result: None,
            exploit_running: HashSet::new(),
            exploit_events: Vec::new(),
            exploit_input: String::new(),
            exploit_allow_input: String::new(),
            game_mode_app: None,
            quiet_hours_now: false,
            game_mode_input: String::new(),
            startup_loaded: false,
            notice,
            failed: false,
            vt_key_draft,
            poll: Instant::now() - Duration::from_secs(10),
            req_poll: Instant::now() - Duration::from_secs(10),
            mtimes: HashMap::new(),
            tx,
            rx,
            job: None,
            progress: None,
            bg_scan: None,
            vt_picker: None,
            vt_popup: None,
            detail_popup: None,
            expanded_paths: HashSet::new(),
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

    fn mtime_changed(&mut self, key: &'static str, path: &Path) -> bool {
        let cur = store::mtime(path);
        match self.mtimes.get(key) {
            Some(prev) if *prev == cur => false,
            _ => {
                self.mtimes.insert(key, cur);
                true
            }
        }
    }

    fn refresh(&mut self) {
        self.monitor_live =
            platform::Instance::present(&platform::Instance::monitor_name(&self.root));
        let monitor_path = self.root.join("monitor.json");
        if self.mtime_changed("monitor", &monitor_path) {
            self.health = store::read(&monitor_path).unwrap_or_default();
        }
        let update_path = self.root.join("update.json");
        if self.mtime_changed("update", &update_path) {
            self.update = store::read(&update_path).unwrap_or_default();
        }
        let last_path = self.root.join("last.json");
        if self.mtime_changed("last", &last_path) {
            self.last_scan = store::read(&last_path).ok();
        }
        let findings_dir = self.root.join("findings");
        if self.mtime_changed("findings", &findings_dir) {
            self.findings = store::items(&findings_dir);
            self.findings.sort_by_key(|a| std::cmp::Reverse(a.at));
        }
        let vault_dir = self.root.join("vault");
        if self.mtime_changed("vault", &vault_dir) {
            self.vault = store::items(&vault_dir);
            self.vault.sort_by_key(|a| std::cmp::Reverse(a.finding.at));
        }
        let net_path = self.root.join("net_state.json");
        if self.mtime_changed("net", &net_path) {
            self.net = network::load_snapshot(&self.root);
        }
        let adblock_path = self.root.join("adblock_status.json");
        if self.mtime_changed("adblock", &adblock_path) {
            self.adblock_snap = adblock::load_snapshot(&self.root);
        }
        let active_path = self.root.join("active_scan.json");
        if self.mtime_changed("active_scan", &active_path) || self.bg_scan.is_some() {
            self.bg_scan = engine::load_active_scan(&self.root);
        }
        let exploit_path = self.root.join("exploit_events.json");
        if self.mtime_changed("exploit_events", &exploit_path) {
            self.exploit_events = exploit_guard::load_events(&self.root);
        }

        // Reuse background monitor's Game Mode & Quiet Hours when live; only snapshot processes when needed
        let need_exploit_badges = self.page == Page::Shields && self.pillar == Pillar::Scripts;
        if !self.monitor_live || need_exploit_badges {
            let procs = monitor::running_process_names();
            self.game_mode_app = monitor::detect_game_or_stream_with_custom(
                &procs,
                &self.config.custom_game_mode_apps,
            );
            self.quiet_hours_now = monitor::in_quiet_hours_now(&self.config);
            if need_exploit_badges {
                self.exploit_running =
                    exploit_guard::running_protected_names(&procs, &self.config.exploit_guard_apps);
            }
        } else {
            self.game_mode_app = self.health.game_mode_app.clone();
            self.quiet_hours_now =
                self.health.quiet_hours_active || monitor::in_quiet_hours_now(&self.config);
        }
    }

    fn allow_blocked_app(&mut self, child_name: &str) {
        if let Some(norm) = exploit_guard::normalize_exe_name(child_name) {
            if !self
                .config
                .exploit_guard_allowed_children
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&norm))
            {
                self.config.exploit_guard_allowed_children.push(norm.clone());
                self.save_config();
            }
            self.exploit_events
                .retain(|e| !e.child_name.eq_ignore_ascii_case(&norm));
            let _ = store::save(&self.root.join("exploit_events.json"), &self.exploit_events);
            self.set_notice(format!("Allowed {norm}."), false);
        }
    }

    fn refresh_startup_and_extensions(&mut self) {
        self.startup_loaded = true;
        let tx = self.tx.clone();
        let root = self.root.clone();
        thread::spawn(move || {
            let items = startup::list_startup_items();
            let disabled = startup::list_disabled_items(&root);
            let exts = startup::list_browser_extensions();
            let _ = tx.send(Message::StartupLoaded(items, disabled, exts));
        });
    }

    fn start_link_check(&mut self) {
        let raw = self.link_input.trim().to_owned();
        if raw.is_empty() || self.link_busy {
            return;
        }
        self.link_busy = true;
        self.link_result = None;
        let root = self.root.clone();
        let vt_key = self.config.virustotal_key.clone();
        let tx = self.tx.clone();
        thread::spawn(move || {
            let res = link_check::check_link(&root, &raw, &vt_key);
            let _ = tx.send(Message::LinkChecked(res));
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
            || self.config.block_shells
            || self.config.block_shells_in_games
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
                "Add your free VirusTotal key in Settings to check files online.",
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
        self.job = Some("Applying protection...".into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::HardeningDone(hardening::apply_fix(id)));
        });
    }

    fn run_hardening_revert(&mut self, id: CheckId) {
        if self.job.is_some() {
            return;
        }
        self.job = Some("Restoring default...".into());
        let tx = self.tx.clone();
        thread::spawn(move || {
            let _ = tx.send(Message::HardeningDone(hardening::revert_fix(id)));
        });
    }

    fn run_hardening_batch(&mut self, ids: Vec<CheckId>) {
        if self.job.is_some() || ids.is_empty() {
            return;
        }
        self.job = Some("Locking down Windows...".into());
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
                Message::StartupLoaded(items, disabled, exts) => {
                    self.startup_items = items;
                    self.disabled_startup = disabled;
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
                                        "Found {} alert(s) across {} files.",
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
                        Ok(summary) => self.vt_popup = Some(summary),
                        Err(e) => self.set_notice(format!("VirusTotal error: {e}"), true),
                    }
                }
                Message::LinkChecked(res) => {
                    self.link_busy = false;
                    match res {
                        Ok(result) => self.link_result = Some(result),
                        Err(e) => self.set_notice(e.to_string(), true),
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

    fn check_ui_requests(&mut self, interval: Duration) {
        if self.req_poll.elapsed() < interval {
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

    fn render_header(&mut self, ctx: &egui::Context, p: d::Palette) {
        let active_idx = match self.page {
            Page::Home => 0,
            Page::Shields => 1,
            Page::Scan => 2,
            Page::Settings => 3,
        };
        if let Some(clicked) = d::unified_header(
            ctx,
            p,
            self.logo_small.as_ref(),
            active_idx,
            self.findings.len(),
        ) {
            match clicked {
                0 => self.page = Page::Home,
                1 => {
                    self.page = Page::Shields;
                    if !self.startup_loaded {
                        self.refresh_startup_and_extensions();
                    }
                }
                2 => self.page = Page::Scan,
                _ => self.page = Page::Settings,
            }
        }
    }

    fn render_footer(&mut self, ctx: &egui::Context, p: d::Palette) {
        egui::TopBottomPanel::bottom("footer")
            .exact_height(36.)
            .show_separator_line(false)
            .frame(
                egui::Frame::new()
                    .fill(p.footer_bg)
                    .inner_margin(egui::Margin {
                        left: 24,
                        right: 24,
                        top: 0,
                        bottom: 0,
                    }),
            )
            .show(ctx, |ui| {
                let panel_rect = ui.max_rect();
                ui.painter().hline(
                    (panel_rect.left() - 24.)..=(panel_rect.right() + 24.),
                    panel_rect.top() + 0.5,
                    egui::Stroke::new(1.0_f32, p.hairline),
                );
                ui.horizontal_centered(|ui| {
                    let active = self.monitor_live && !self.config.is_paused();
                    d::status_dot(ui, active);
                    let status_label = if self.config.is_paused() {
                        "Guard paused · Click to resume".to_owned()
                    } else if self.monitor_live {
                        let rce_on = self.config.block_shells || self.health.shell_block_active;
                        if let Some(app_name) = &self.game_mode_app {
                            if rce_on {
                                format!("Live guard on · RCE Guard on ({app_name})")
                            } else {
                                format!("Live guard on · Game mode ({app_name})")
                            }
                        } else if rce_on {
                            "Live guard on · RCE Guard on".to_owned()
                        } else if self.quiet_hours_now {
                            "Live guard on · Quiet hours".to_owned()
                        } else {
                            "Live guard on".to_owned()
                        }
                    } else {
                        "Guard offline".to_owned()
                    };
                    if ui
                        .add(
                            egui::Label::new(
                                RichText::new(status_label)
                                    .size(12.)
                                    .color(p.secondary_text),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                    {
                        if self.config.is_paused() {
                            self.config.paused_until = 0;
                            self.save_config();
                            self.set_notice("Live guard resumed.", false);
                        } else {
                            self.config.paused_until = store::now() + 3600;
                            self.save_config();
                            self.set_notice("Live guard paused for 1 hour.", false);
                        }
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let ver = format!("v{}", updater::CURRENT_VERSION);
                        if ui
                            .add(
                                egui::Label::new(
                                    RichText::new(ver).monospace().size(12.).color(p.muted),
                                )
                                .sense(egui::Sense::click()),
                            )
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("Click to check for Serra updates")
                            .clicked()
                        {
                            self.start_app_update();
                        }
                    });
                });
            });
    }

    fn start_app_update(&mut self) {
        if self.job.is_some() {
            return;
        }
        self.run_background_task("Checking for Serra updates...", move || {
            match updater::check_and_update()? {
                updater::AppUpdateOutcome::UpToDate(v) => {
                    Ok(format!("Serra is already up to date ({v})."))
                }
                updater::AppUpdateOutcome::Installing(v) => {
                    Ok(format!("Update ready! Restarting into Serra {v}..."))
                }
                updater::AppUpdateOutcome::OpenedPage(version) => {
                    Ok(format!(
                        "Serra {version} is available! Opened the download page."
                    ))
                }
            }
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
            .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
            .inner_margin(egui::Margin::symmetric(14, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&self.notice).size(12.5).color(fg));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Dismiss", false).clicked() {
                            self.notice.clear();
                        }
                    });
                });
            });
        ui.add_space(16.);
    }

    fn render_home(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let open_fixes = self.audit.open_fixable_ids();
        let secured_pillars = Pillar::ALL
            .iter()
            .filter(|&&pl| self.pillar_secured(pl))
            .count();
        let all_good = secured_pillars == Pillar::ALL.len()
            && !self.config.is_paused()
            && self.findings.is_empty();

        // Stitch Option 2: Airy editorial status header
        ui.add_space(10.);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                let (eyebrow, eyebrow_ok, headline) = if self.config.is_paused() {
                    ("GUARD PAUSED", false, "Guard is paused")
                } else if !self.findings.is_empty() {
                    ("ALERTS WAITING", false, "Alerts waiting")
                } else if all_good {
                    ("SYSTEM QUIET", true, "Protected")
                } else {
                    ("ATTENTION NEEDED", false, "Action needed")
                };

                ui.horizontal(|ui| {
                    let dot_color = if eyebrow_ok { p.safe } else { p.warning };
                    let (dot_r, _) =
                        ui.allocate_exact_size(egui::vec2(8., 12.), egui::Sense::hover());
                    ui.painter().circle_filled(dot_r.center(), 3.6, dot_color);
                    ui.label(
                        RichText::new(eyebrow)
                            .font(d::bold(11.5))
                            .extra_letter_spacing(0.8)
                            .color(dot_color),
                    );
                });

                ui.add_space(2.);
                ui.label(RichText::new(headline).font(d::bold(32.)).color(p.text));
                ui.add_space(4.);

                let sub = if let Some(paused) = self.config.pause_label() {
                    paused
                } else if self.audit.total_count() == 0 {
                    "Checking Windows protections...".into()
                } else {
                    format!(
                        "{secured_pillars} of 5 shields locked · {} of {} checks secured",
                        self.audit.secured_count(),
                        self.audit.total_count()
                    )
                };
                ui.label(RichText::new(sub).size(13.5).color(p.secondary_text));

                ui.add_space(2.);
                let rce_on = self.config.block_shells || self.health.shell_block_active;
                let mode_text = if let Some(app_name) = &self.game_mode_app {
                    if rce_on {
                        format!("RCE Guard on ({app_name})")
                    } else {
                        format!("Game mode on ({app_name})")
                    }
                } else if rce_on {
                    "RCE Guard on".to_owned()
                } else if self.quiet_hours_now {
                    "Quiet hours on".to_owned()
                } else if self.config.block_shells_in_games {
                    "RCE Guard ready for games".to_owned()
                } else {
                    "Game mode off".to_owned()
                };
                let checked = self.health.live_checked;
                let blocked = self.health.live_blocked;
                let today_line = if blocked == 0 {
                    format!("Today: all quiet · checked {checked} files · {mode_text}")
                } else {
                    format!("Today: checked {checked} files · {blocked} blocked · {mode_text}")
                };
                ui.label(RichText::new(today_line).size(12.).color(p.muted));
            });

            ui.with_layout(egui::Layout::right_to_left(Align::BOTTOM), |ui| {
                ui.add_space(0.);
                if self.job.is_none() {
                    if self.config.is_paused() {
                        if d::primary(ui, "Resume").clicked() {
                            self.config.paused_until = 0;
                            self.save_config();
                            self.set_notice("Live guard resumed.", false);
                        }
                        if d::subtle_button(ui, "Quick Scan").clicked() {
                            self.start_scan(Kind::Quick, Vec::new());
                        }
                    } else if !open_fixes.is_empty() {
                        if d::primary(ui, &format!("Fix All ({})", open_fixes.len())).clicked() {
                            self.run_hardening_batch(open_fixes);
                        }
                        if d::subtle_button(ui, "Quick Scan").clicked() {
                            self.start_scan(Kind::Quick, Vec::new());
                        }
                    } else if !self.findings.is_empty() {
                        if d::primary(ui, &format!("Review Alerts ({})", self.findings.len()))
                            .clicked()
                        {
                            self.page = Page::Scan;
                            self.scan_tab = ScanTab::Alerts;
                        }
                        if d::subtle_button(ui, "Quick Scan").clicked() {
                            self.start_scan(Kind::Quick, Vec::new());
                        }
                    } else if d::primary_scan(ui, "Quick Scan").clicked() {
                        self.start_scan(Kind::Quick, Vec::new());
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        d::note(ui, self.job.as_deref().unwrap_or("Working..."));
                    });
                }
            });
        });

        ui.add_space(22.);
        if let Some(ev) = self.exploit_events.first().cloned() {
            let mut do_allow = false;
            let mut do_dismiss = false;
            egui::Frame::new()
                .fill(p.warning_bg)
                .stroke(egui::Stroke::new(1.0_f32, p.warning.gamma_multiply(0.35)))
                .corner_radius(10)
                .inner_margin(egui::Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new(format!(
                                "Blocked {} (started by {})",
                                ev.child_name, ev.parent_name
                            ))
                            .size(12.5)
                            .color(p.warning),
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if d::ghost_button(ui, "Dismiss", false).clicked() {
                                do_dismiss = true;
                            }
                            if d::subtle_button(ui, "Allow").clicked() {
                                do_allow = true;
                            }
                        });
                    });
                });
            if do_allow {
                self.allow_blocked_app(&ev.child_name);
            } else if do_dismiss {
                self.exploit_events.remove(0);
                let _ = store::save(&self.root.join("exploit_events.json"), &self.exploit_events);
            }
            ui.add_space(14.);
        }

        // Stitch Option 2: Unified rounded-12px protection shields container with sleek full-width rows
        let mut open_pillar: Option<Pillar> = None;
        let mut fix_batch: Option<Vec<CheckId>> = None;

        d::card_frame(p)
            .inner_margin(egui::Margin::same(0))
            .show(ui, |ui| {
                ui.spacing_mut().item_spacing.y = 0.0;
                let total_pillars = Pillar::ALL.len();
                for (idx, pillar) in Pillar::ALL.into_iter().enumerate() {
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
                                && !(c.id == CheckId::RemoteDesktopOff
                                    && self.audit.is_remote_session)
                        })
                        .map(|c| c.id)
                        .collect();

                    let row_h = 58.0;
                    let row_w = ui.available_width();
                    let (row_rect, row_resp) =
                        ui.allocate_exact_size(egui::vec2(row_w, row_h), egui::Sense::click());
                    let hovered = row_resp.hovered();

                    // Paint subtle hover surface clipped neatly to card corners on first/last row
                    if hovered {
                        let cr = if idx == 0 {
                            egui::CornerRadius {
                                nw: 11,
                                ne: 11,
                                sw: 0,
                                se: 0,
                            }
                        } else if idx + 1 == total_pillars {
                            egui::CornerRadius {
                                nw: 0,
                                ne: 0,
                                sw: 11,
                                se: 11,
                            }
                        } else {
                            egui::CornerRadius::ZERO
                        };
                        ui.painter()
                            .rect_filled(row_rect.shrink(1.0), cr, p.surface_mid);
                    }

                    // Internal 1px subtle divider between rows
                    if idx > 0 {
                        ui.painter().hline(
                            (row_rect.left() + 1.)..=(row_rect.right() - 1.),
                            row_rect.top() + 0.5,
                            egui::Stroke::new(1.0_f32, p.hairline),
                        );
                    }

                    // Left icon
                    let icon_center = egui::pos2(row_rect.left() + 26., row_rect.center().y);
                    d::draw_pillar_icon(
                        ui.painter(),
                        icon_center,
                        idx,
                        if hovered { p.text } else { p.secondary_text },
                    );

                    // Title + one-line description
                    let text_left = row_rect.left() + 50.;
                    let right_reserve = if !open_for_pillar.is_empty() && self.job.is_none() {
                        126.
                    } else {
                        108.
                    };
                    let desc_max_w = (row_rect.right() - right_reserve - text_left).max(160.);

                    ui.painter().text(
                        egui::pos2(text_left, row_rect.center().y - 9.5),
                        egui::Align2::LEFT_CENTER,
                        pillar.title(),
                        d::bold(14.),
                        p.text,
                    );
                    let mut desc_job = egui::text::LayoutJob::single_section(
                        pillar.summary().to_owned(),
                        egui::TextFormat {
                            font_id: egui::FontId::proportional(12.),
                            color: p.muted,
                            ..Default::default()
                        },
                    );
                    desc_job.wrap.max_width = desc_max_w;
                    desc_job.wrap.max_rows = 1;
                    desc_job.wrap.break_anywhere = false;
                    let desc_galley = ui.painter().layout_job(desc_job);
                    ui.painter().galley(
                        egui::pos2(text_left, row_rect.center().y + 2.5),
                        desc_galley,
                        p.muted,
                    );

                    // Right side: inline Fix button (if needed) or Stitch emerald dot + Locked + chevron
                    let mut fix_clicked = false;
                    if !open_for_pillar.is_empty() && self.job.is_none() {
                        let btn_rect = egui::Rect::from_center_size(
                            egui::pos2(row_rect.right() - 62., row_rect.center().y),
                            egui::vec2(64., 26.),
                        );
                        let mut child = ui.new_child(
                            egui::UiBuilder::new()
                                .max_rect(btn_rect)
                                .layout(egui::Layout::centered_and_justified(
                                    egui::Direction::LeftToRight,
                                )),
                        );
                        if d::subtle_button(&mut child, &format!("Fix ({})", open_for_pillar.len()))
                            .clicked()
                        {
                            fix_batch = Some(open_for_pillar);
                            fix_clicked = true;
                        }
                    } else {
                        let status_text = if fully_ok {
                            "Locked".to_owned()
                        } else if !live_ok {
                            "Paused".to_owned()
                        } else {
                            format!("{ok}/{total}")
                        };
                        let status_color = if fully_ok { p.safe } else { p.warning };
                        let g = ui.painter().layout_no_wrap(
                            status_text,
                            d::bold(12.),
                            status_color,
                        );
                        let text_x = row_rect.right() - 36. - g.size().x;
                        ui.painter().circle_filled(
                            egui::pos2(text_x - 8., row_rect.center().y),
                            3.0,
                            status_color,
                        );
                        ui.painter().galley(
                            egui::pos2(text_x, (row_rect.center().y - g.size().y * 0.5).round()),
                            g,
                            status_color,
                        );
                    }

                    // Right chevron
                    d::draw_chevron_right(
                        ui.painter(),
                        egui::pos2(row_rect.right() - 18., row_rect.center().y),
                        if hovered { p.secondary_text } else { p.muted },
                    );

                    if row_resp
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .clicked()
                        && !fix_clicked
                    {
                        open_pillar = Some(pillar);
                    }
                }
            });

        if let Some(batch) = fix_batch {
            self.run_hardening_batch(batch);
        } else if let Some(pillar) = open_pillar {
            self.pillar = pillar;
            self.page = Page::Shields;
            if !self.startup_loaded {
                self.refresh_startup_and_extensions();
            }
        }
    }

    fn render_shields(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let open_all: Vec<CheckId> = self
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

        ui.add_space(6.);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new(self.pillar.title())
                        .font(d::bold(24.))
                        .color(p.text),
                );
                ui.label(
                    RichText::new(self.pillar.summary())
                        .size(13.)
                        .color(p.secondary_text),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if !open_all.is_empty()
                    && self.job.is_none()
                    && d::primary(ui, &format!("Fix All ({})", open_all.len())).clicked()
                {
                    self.run_hardening_batch(open_all);
                }
            });
        });

        ui.add_space(12.);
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

        ui.add_space(14.);

        // Stitch rounded-12px card for all security checks in this pillar
        let checks: Vec<_> = self
            .audit
            .checks
            .iter()
            .filter(|c| c.pillar == self.pillar)
            .cloned()
            .collect();
        if !checks.is_empty() {
            d::card_frame(p)
                .inner_margin(egui::Margin::symmetric(16, 4))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    for (idx, chk) in checks.iter().enumerate() {
                        if idx > 0 {
                            d::hairline(ui, p);
                        }
                        ui.add_space(10.);
                        let text_max = (ui.available_width() - 165.).max(220.);
                        ui.horizontal(|ui| {
                            d::status_dot(ui, chk.secured);
                            ui.add_space(6.);
                            ui.vertical(|ui| {
                                ui.set_max_width(text_max);
                                ui.label(
                                    RichText::new(&chk.title).font(d::bold(13.5)).color(p.text),
                                );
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
                                        .add_enabled_ui(self.job.is_none(), |ui| {
                                            d::primary(ui, label)
                                        })
                                        .inner
                                        .clicked()
                                    {
                                        self.run_hardening_fix(chk.id);
                                    }
                                } else if chk.secured {
                                    if chk.can_revert
                                        && d::ghost_button(ui, "Undo", false).clicked()
                                        && self.job.is_none()
                                    {
                                        self.run_hardening_revert(chk.id);
                                    }
                                    d::status_pill(ui, "Locked", true);
                                } else {
                                    d::status_pill(ui, "Review", false);
                                }
                            });
                        });
                        ui.add_space(10.);
                    }
                });
        }

        ui.add_space(14.);
        if self.pillar == Pillar::Ransomware {
            self.render_ransomware_extra(ui, p);
        } else {
            d::card_frame(p)
                .inner_margin(egui::Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    match self.pillar {
                        Pillar::Passwords => self.render_passwords_extra(ui, p),
                        Pillar::Scripts => self.render_scripts_extra(ui, p),
                        Pillar::WindowsLock => self.render_windows_lock_extra(ui, p),
                        Pillar::NetworkUpdates => self.render_network_updates_extra(ui, p),
                        Pillar::Ransomware => {}
                    }
                });
        }
    }

    fn render_passwords_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let mut guard = self.config.credential_guard;
        if ui
            .checkbox(
                &mut guard,
                RichText::new("Stop password-stealing tools on launch").font(d::bold(13.5)),
            )
            .changed()
        {
            self.config.credential_guard = guard;
            self.save_config();
        }
        if !self.audit.browser_profiles.is_empty() || !self.audit.wallet_folders.is_empty() {
            let mut guarded = self.audit.browser_profiles.clone();
            guarded.extend(self.audit.wallet_folders.clone());
            d::note(ui, format!("Protected browsers & wallets: {}", guarded.join(", ")));
        }

        ui.add_space(10.);
        ui.collapsing(
            RichText::new(format!("Browser add-ons ({})", self.extensions.len()))
                .font(d::bold(13.5)),
            |ui| {
                if self.extensions.is_empty() {
                    d::note(ui, "No browser add-ons found.");
                } else {
                    let mut remove_idx = None;
                    for (i, ext) in self.extensions.iter().take(20).enumerate() {
                        if i > 0 {
                            d::hairline(ui, p);
                        }
                        ui.add_space(4.);
                        ui.horizontal(|ui| {
                            d::status_dot(ui, ext.risky_permissions.is_empty());
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new(format!("{} ({})", ext.name, ext.browser))
                                        .font(d::bold(13.)),
                                );
                                if !ext.risky_permissions.is_empty() {
                                    ui.label(
                                        RichText::new(ext.risky_permissions.join(" · "))
                                            .size(12.)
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
                        ui.add_space(4.);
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
            },
        );
    }

    fn render_scripts_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let rce_on = self.config.block_shells || self.health.shell_block_active;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Command Prompt & PowerShell Blocker (RCE Guard)")
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    if rce_on {
                        d::status_pill(ui, "Active", true);
                    } else if self.config.block_shells_in_games {
                        d::status_pill(ui, "Auto in Games", true);
                    }
                });
                let sub = if self.config.block_shells {
                    "Blocking Command Prompt, PowerShell, and script popups everywhere."
                } else if self.health.shell_block_active {
                    "Game detected: blocking Command Prompt, PowerShell, and scripts automatically."
                } else if self.config.block_shells_in_games {
                    "Automatically turns on whenever a game is running to block remote commands."
                } else {
                    "Off. Turn on in Settings to block Command Prompt and PowerShell popups."
                };
                d::note(ui, sub);
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if d::subtle_button(ui, "Settings").clicked() {
                    self.page = Page::Settings;
                }
            });
        });

        ui.add_space(10.);
        ui.collapsing(
            RichText::new(format!(
                "Advanced app rules ({} apps · {} blocked)",
                self.config.exploit_guard_apps.len(),
                self.exploit_events.len()
            ))
            .font(d::bold(12.5))
            .color(p.secondary_text),
            |ui| {
                ui.add_space(4.);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.exploit_input)
                            .hint_text("Add app (e.g. GTA5.exe)")
                            .desired_width(200.),
                    );
                    if d::subtle_button(ui, "Add").clicked() {
                        if let Some(norm) = exploit_guard::normalize_exe_name(&self.exploit_input) {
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
                ui.horizontal_wrapped(|ui| {
                    for (i, app_name) in self.config.exploit_guard_apps.iter().enumerate() {
                        if d::subtle_button(ui, &format!("{app_name} ×")).clicked() {
                            remove_idx = Some(i);
                        }
                    }
                });
                if let Some(i) = remove_idx {
                    self.config.exploit_guard_apps.remove(i);
                    self.save_config();
                }

                ui.add_space(8.);
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.exploit_allow_input)
                            .hint_text("Allow game helper (e.g. EasyAntiCheat.exe)")
                            .desired_width(240.),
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

                if !self.exploit_events.is_empty() {
                    ui.add_space(8.);
                    let mut to_allow: Option<String> = None;
                    let mut clear_all = false;
                    d::note(ui, format!("Recent blocks ({}):", self.exploit_events.len()));
                    for ev in self.exploit_events.iter().take(6) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "{} (from {})",
                                    ev.child_name, ev.parent_name
                                ))
                                .size(12.5),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::subtle_button(ui, "Allow").clicked() {
                                    to_allow = Some(ev.child_name.clone());
                                }
                            });
                        });
                    }
                    if d::ghost_button(ui, "Clear list", false).clicked() {
                        clear_all = true;
                    }
                    if let Some(name) = to_allow {
                        self.allow_blocked_app(&name);
                    } else if clear_all {
                        self.exploit_events.clear();
                        let _ = exploit_guard::clear_events(&self.root);
                    }
                }
            },
        );
    }

    fn render_windows_lock_extra(&mut self, ui: &mut egui::Ui, _p: d::Palette) {
        let acct_msg = if self.audit.is_admin {
            "Running with Administrator rights. System locks apply immediately."
        } else {
            "System locks will ask Windows for permission once when you click Fix."
        };
        d::note(ui, acct_msg);
    }

    fn render_ransomware_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                let mut rg = self.config.ransomware_guard;
                if ui
                    .checkbox(
                        &mut rg,
                        RichText::new("Watch personal folders for sudden mass file changes")
                            .font(d::bold(13.5)),
                    )
                    .changed()
                {
                    self.config.ransomware_guard = rg;
                    self.config.live_monitor = true;
                    self.save_config();
                }
                d::note(ui, "Guards Desktop, Documents, and Pictures in real time.");
            });

        ui.add_space(12.);
        let heavy_count = self
            .startup_items
            .iter()
            .filter(|i| i.impact() == startup::BootImpact::Heavy)
            .count();

        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Startup Speed Booster")
                                .font(d::bold(14.))
                                .color(p.text),
                        );
                        let summary = if heavy_count > 0 {
                            format!(
                                "{heavy_count} heavy app{} slowing down Windows startup · {} total",
                                if heavy_count == 1 { "" } else { "s" },
                                self.startup_items.len()
                            )
                        } else {
                            format!(
                                "No heavy boot-slowing apps active · {} total startup items",
                                self.startup_items.len()
                            )
                        };
                        d::note(ui, summary);
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if heavy_count > 0
                            && self.job.is_none()
                            && d::primary(ui, &format!("Boost Startup ({heavy_count})")).clicked()
                        {
                            let items = self.startup_items.clone();
                            let (done, failed) = startup::boost_heavy_startup(&self.root, &items);
                            if done > 0 {
                                let suffix = if failed > 0 {
                                    format!(" ({failed} needed Admin permission)")
                                } else {
                                    String::new()
                                };
                                self.set_notice(
                                    format!(
                                        "Boosted startup! Turned off {done} heavy app{}.{suffix}",
                                        if done == 1 { "" } else { "s" }
                                    ),
                                    false,
                                );
                            } else {
                                self.set_notice(
                                    "Could not turn off heavy apps (try running Serra as Admin).",
                                    true,
                                );
                            }
                            self.refresh_startup_and_extensions();
                        }
                    });
                });

                ui.add_space(8.);
                ui.collapsing(
                    RichText::new(format!(
                        "Active startup apps & tasks ({})",
                        self.startup_items.len()
                    ))
                    .font(d::bold(13.)),
                    |ui| {
                        if self.startup_items.is_empty() {
                            d::note(ui, "No startup items or custom scheduled tasks found.");
                        } else {
                            let mut disable_idx = None;
                            for (i, item) in self.startup_items.iter().take(30).enumerate() {
                                if i > 0 {
                                    d::hairline(ui, p);
                                }
                                ui.add_space(5.);
                                let impact = item.impact();
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(&item.name)
                                                    .font(d::bold(13.))
                                                    .color(p.text),
                                            );
                                            let (pill_bg, pill_fg) = match impact {
                                                startup::BootImpact::Heavy => (p.tint, p.accent),
                                                startup::BootImpact::Medium => {
                                                    (p.warning_bg, p.warning)
                                                }
                                                startup::BootImpact::Light => {
                                                    (p.hover, p.secondary_text)
                                                }
                                                startup::BootImpact::Essential => {
                                                    (p.safe_bg, p.safe)
                                                }
                                            };
                                            egui::Frame::new()
                                                .fill(pill_bg)
                                                .corner_radius(6)
                                                .inner_margin(egui::Margin::symmetric(6, 1))
                                                .show(ui, |ui| {
                                                    ui.label(
                                                        RichText::new(item.impact_label())
                                                            .font(d::bold(10.5))
                                                            .color(pill_fg),
                                                    );
                                                });
                                            ui.label(
                                                RichText::new(&item.source)
                                                    .size(11.5)
                                                    .color(p.muted),
                                            );
                                        });
                                        let short = if item.command.len() > 68 {
                                            format!("{}...", &item.command[..68])
                                        } else {
                                            item.command.clone()
                                        };
                                        d::note(ui, short);
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(Align::Center),
                                        |ui| {
                                            if impact != startup::BootImpact::Essential
                                                && d::subtle_button(ui, "Turn Off").clicked()
                                            {
                                                disable_idx = Some(i);
                                            }
                                        },
                                    );
                                });
                                ui.add_space(5.);
                            }
                            if let Some(i) = disable_idx {
                                let item = self.startup_items[i].clone();
                                match startup::disable_with_backup(&self.root, &item) {
                                    Ok(msg) => {
                                        self.set_notice(msg, false);
                                        self.refresh_startup_and_extensions();
                                    }
                                    Err(e) => self.set_notice(e.to_string(), true),
                                }
                            }
                        }
                    },
                );

                if !self.disabled_startup.is_empty() {
                    ui.add_space(6.);
                    ui.collapsing(
                        RichText::new(format!(
                            "Turned off by Serra ({} · click Restore to undo)",
                            self.disabled_startup.len()
                        ))
                        .font(d::bold(12.5))
                        .color(p.secondary_text),
                        |ui| {
                            let mut restore_idx = None;
                            for (i, item) in self.disabled_startup.iter().enumerate() {
                                if i > 0 {
                                    d::hairline(ui, p);
                                }
                                ui.add_space(4.);
                                ui.horizontal(|ui| {
                                    ui.vertical(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "{} · {}",
                                                item.name, item.source
                                            ))
                                            .font(d::bold(12.5)),
                                        );
                                        let short = if item.command.len() > 68 {
                                            format!("{}...", &item.command[..68])
                                        } else {
                                            item.command.clone()
                                        };
                                        d::note(ui, short);
                                    });
                                    ui.with_layout(
                                        egui::Layout::right_to_left(Align::Center),
                                        |ui| {
                                            if d::subtle_button(ui, "Restore").clicked() {
                                                restore_idx = Some(i);
                                            }
                                        },
                                    );
                                });
                                ui.add_space(4.);
                            }
                            if let Some(i) = restore_idx {
                                let item = self.disabled_startup[i].clone();
                                match startup::restore_disabled_item(&self.root, &item) {
                                    Ok(msg) => {
                                        self.set_notice(msg, false);
                                        self.refresh_startup_and_extensions();
                                    }
                                    Err(e) => self.set_notice(e.to_string(), true),
                                }
                            }
                        },
                    );
                }
            });
    }

    fn render_network_updates_extra(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        // Outdated Apps row
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Outdated Desktop Apps")
                        .font(d::bold(13.5))
                        .color(p.text),
                );
                let sub = if self.apps_busy {
                    "Checking installed apps...".into()
                } else if !self.apps_checked {
                    "Check installed apps and browsers for missing updates.".into()
                } else if self.outdated_apps.is_empty() {
                    "All checked apps are up to date.".into()
                } else {
                    format!("{} app(s) have updates ready.", self.outdated_apps.len())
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
            for app in self.outdated_apps.iter().take(10) {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&app.name).font(d::bold(12.5)));
                    d::note(ui, format!("{} -> {}", app.current, app.available));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if self.job.is_none() && d::ghost_button(ui, "Update", false).clicked() {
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

        ui.add_space(10.);
        d::hairline(ui, p);
        ui.add_space(10.);

        // Ad & tracker blocker row
        let cur = self.config.adblock_mode;
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("Ad & Tracker Blocker")
                        .font(d::bold(13.5))
                        .color(p.text),
                );
                d::note(
                    ui,
                    format!(
                        "{} connections watched · {} ads blocked",
                        self.net.connections.len(),
                        self.adblock_snap.blocked
                    ),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if d::segment(ui, "Local", cur == AdBlockMode::LocalBlocker) {
                    self.config.adblock_mode = AdBlockMode::LocalBlocker;
                    self.save_config();
                    self.set_notice("Local blocker enabled.", false);
                }
                if d::segment(ui, "AdGuard", cur == AdBlockMode::AdGuardDns) {
                    self.config.adblock_mode = AdBlockMode::AdGuardDns;
                    self.save_config();
                    self.run_background_task("Switching to AdGuard DNS...", || {
                        adblock::apply_windows_dns(AdBlockMode::AdGuardDns, "")
                    });
                }
                if d::segment(ui, "Off", cur == AdBlockMode::Off) {
                    self.config.adblock_mode = AdBlockMode::Off;
                    self.save_config();
                    self.run_background_task("Turning off ad blocker DNS...", || {
                        adblock::apply_windows_dns(AdBlockMode::Off, "")
                    });
                }
            });
        });

        ui.add_space(8.);
        let mut nm = self.config.network_monitor;
        if ui
            .checkbox(
                &mut nm,
                RichText::new("Flag apps talking to known malicious servers").size(13.),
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
                    "Live connections ({})",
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
            if !self.exploit_events.is_empty() {
                ui.add_space(8.);
                let mut to_allow: Option<String> = None;
                let mut clear_all = false;
                ui.collapsing(
                    RichText::new(format!("Recent blocks ({})", self.exploit_events.len()))
                        .font(d::bold(13.)),
                    |ui| {
                        for ev in self.exploit_events.iter().take(8) {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "{} (from {})",
                                        ev.child_name, ev.parent_name
                                    ))
                                    .size(12.5),
                                );
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if d::subtle_button(ui, "Allow").clicked() {
                                        to_allow = Some(ev.child_name.clone());
                                    }
                                });
                            });
                        }
                        if d::ghost_button(ui, "Clear list", false).clicked() {
                            clear_all = true;
                        }
                    },
                );
                if let Some(name) = to_allow {
                    self.allow_blocked_app(&name);
                } else if clear_all {
                    self.exploit_events.clear();
                    let _ = exploit_guard::clear_events(&self.root);
                }
            }
        }
    }

    fn render_scan(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        ui.add_space(6.);
        ui.label(RichText::new("Scan").font(d::bold(24.)).color(p.text));
        if let Some((rep, path)) = &self.progress {
            ui.label(
                RichText::new(format!(
                    "Checked {} files · {} alerts · {}",
                    rep.scanned,
                    rep.detected,
                    store::shorten_path(path)
                ))
                .size(13.)
                .color(p.secondary_text),
            );
        } else if let Some(active) = &self.bg_scan {
            ui.label(
                RichText::new(format!(
                    "Background {} running ({} files checked)...",
                    active.kind, active.scanned
                ))
                .size(13.)
                .color(p.secondary_text),
            );
        } else if let Some(last) = &self.last_scan {
            ui.label(
                RichText::new(format!(
                    "Last {}: {} files · {} alerts · {}",
                    last.kind,
                    last.scanned,
                    last.detected,
                    when(last.ended)
                ))
                .size(13.)
                .color(p.secondary_text),
            );
        } else {
            ui.label(
                RichText::new("Drop any file or folder onto Serra to scan it right away.")
                    .size(13.)
                    .color(p.secondary_text),
            );
        }

        ui.add_space(14.);
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal_wrapped(|ui| {
                    if self.job.is_none() {
                        if d::primary_scan(ui, "Quick Scan").clicked() {
                            self.start_scan(Kind::Quick, Vec::new());
                        }
                        if d::subtle_button(ui, "Full Scan").clicked() {
                            self.start_scan(Kind::Complete, Vec::new());
                        }
                        if d::subtle_button(ui, "File").clicked() {
                            if let Some(file) = rfd::FileDialog::new().pick_file() {
                                self.start_scan(Kind::Custom, vec![file]);
                            }
                        }
                        if d::subtle_button(ui, "Folder").clicked() {
                            if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                                self.start_scan(Kind::Custom, vec![folder]);
                            }
                        }
                        if d::subtle_button(ui, "VirusTotal").clicked() {
                            if let Some(files) = rfd::FileDialog::new().pick_files() {
                                self.start_vt_scan(files);
                            }
                        }
                    } else {
                        ui.spinner();
                        ui.label(
                            RichText::new(self.job.as_deref().unwrap_or("Working..."))
                                .font(d::bold(13.5)),
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if d::subtle_button(ui, "Stop").clicked() {
                                self.cancel.store(true, Ordering::Release);
                            }
                        });
                    }
                });
            });

        ui.add_space(12.);
        // Safe Link Checker card
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.label(
                    RichText::new("Safe Link Checker")
                        .font(d::bold(13.5))
                        .color(p.text),
                );
                d::note(
                    ui,
                    "Paste any link from Discord, email, or a website to check it before clicking.",
                );
                ui.add_space(6.);
                let mut trigger_check = false;
                ui.horizontal(|ui| {
                    let has_clear = self.link_result.is_some() || !self.link_input.is_empty();
                    let right_reserve = if has_clear { 172. } else { 112. };
                    let input_w = (ui.available_width() - right_reserve).max(220.);
                    let resp = ui.add(
                        egui::TextEdit::singleline(&mut self.link_input)
                            .hint_text("https://example.com/...")
                            .desired_width(input_w),
                    );
                    if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        trigger_check = true;
                    }
                    if self.link_busy {
                        ui.spinner();
                        d::note(ui, "Checking...");
                    } else {
                        if d::subtle_button(ui, "Check Link").clicked() {
                            trigger_check = true;
                        }
                        if (self.link_result.is_some() || !self.link_input.is_empty())
                            && d::ghost_button(ui, "Clear", false).clicked()
                        {
                            self.link_input.clear();
                            self.link_result = None;
                        }
                    }
                });
                if trigger_check {
                    self.start_link_check();
                }

                if let Some(res) = &self.link_result {
                    ui.add_space(8.);
                    let (bg, fg) = match res.verdict {
                        link_check::LinkVerdict::Safe => (p.safe_bg, p.safe),
                        link_check::LinkVerdict::Caution => (p.warning_bg, p.warning),
                        link_check::LinkVerdict::Dangerous => (p.tint, p.accent),
                    };
                    egui::Frame::new()
                        .fill(bg)
                        .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.35)))
                        .corner_radius(8)
                        .inner_margin(egui::Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&res.headline).font(d::bold(13.)).color(fg));
                                ui.label(
                                    RichText::new(format!("({})", res.host))
                                        .size(11.5)
                                        .color(p.secondary_text),
                                );
                            });
                            for reason in &res.reasons {
                                ui.label(
                                    RichText::new(format!("· {reason}"))
                                        .size(12.)
                                        .color(p.text),
                                );
                            }
                            if let Some(vt) = &res.vt_summary {
                                ui.label(RichText::new(vt).size(11.5).color(p.muted));
                            }
                        });
                }
            });

        ui.add_space(12.);
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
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
                ui.add_space(8.);
                d::hairline(ui, p);

                match self.scan_tab {
                    ScanTab::Alerts => self.render_alerts_list(ui, p),
                    ScanTab::Quarantine => self.render_quarantine_list(ui, p),
                    ScanTab::Allowed => self.render_allowed_list(ui, p),
                }
            });
    }

    fn toggle_expanded_path(&mut self, key: String) {
        if !self.expanded_paths.remove(&key) {
            self.expanded_paths.insert(key);
        }
    }

    fn render_alerts_list(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        if self.findings.is_empty() {
            ui.add_space(16.);
            ui.label(RichText::new("All clear").font(d::bold(14.)).color(p.safe));
            d::note(ui, "No alerts waiting for review.");
            return;
        }
        let mut action: Option<(usize, &str)> = None;
        let mut toggle_key: Option<String> = None;
        let mut copy_path: Option<String> = None;
        for (i, f) in self.findings.iter().enumerate() {
            let key = format!("alert:{i}:{}", f.path.display());
            let expanded = self.expanded_paths.contains(&key);
            ui.add_space(10.);
            let dangerous = f.confirmed || f.vt.as_ref().is_some_and(|v| v.malicious > 0);
            ui.horizontal(|ui| {
                d::status_dot(ui, !dangerous);
                ui.add_space(4.);
                ui.vertical(|ui| {
                    let name_resp = ui
                        .add(
                            egui::Label::new(RichText::new(&f.name).font(d::bold(13.5)).color(p.text))
                                .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if expanded {
                            "Click to hide full path"
                        } else {
                            "Click to show full path"
                        });
                    let arrow = if expanded { "▾" } else { "▸" };
                    let meta_resp = ui
                        .add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{arrow} {} · {} · {}",
                                    f.origin,
                                    store::shorten_path(&f.path),
                                    when(f.at)
                                ))
                                .size(12.)
                                .color(p.muted),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if expanded {
                            "Click to hide full path"
                        } else {
                            "Click to show full path"
                        });
                    if name_resp.clicked() || meta_resp.clicked() {
                        toggle_key = Some(key.clone());
                    }
                    if expanded {
                        if let Some(copied) = render_expanded_path_box(ui, p, &f.path) {
                            copy_path = Some(copied);
                        }
                    }
                    if !f.detail.is_empty() {
                        d::note(ui, &f.detail);
                    }
                });
            });
            ui.add_space(4.);
            ui.horizontal_wrapped(|ui| {
                ui.add_space(16.);
                if f.path.is_file() && d::primary(ui, "Quarantine").clicked() {
                    action = Some((i, "quarantine"));
                }
                if f.path.is_file() && d::subtle_button(ui, "VirusTotal").clicked() {
                    action = Some((i, "vt"));
                }
                if d::subtle_button(ui, "Trust").clicked() {
                    action = Some((i, "trust"));
                }
                if f.vt.is_some() && d::ghost_button(ui, "Details", false).clicked() {
                    action = Some((i, "details"));
                }
                if d::ghost_button(ui, "Dismiss", false).clicked() {
                    action = Some((i, "dismiss"));
                }
            });
            ui.add_space(10.);
            d::hairline(ui, p);
        }

        if let Some(key) = toggle_key {
            self.toggle_expanded_path(key);
        }
        if let Some(full) = copy_path {
            ui.ctx().copy_text(full);
            self.set_notice("Copied full file path.", false);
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
            ui.add_space(16.);
            d::note(ui, "Quarantine is empty.");
            return;
        }
        let mut action: Option<(usize, bool)> = None;
        let mut toggle_key: Option<String> = None;
        let mut copy_path: Option<String> = None;
        for (i, entry) in self.vault.iter().enumerate() {
            let key = format!("quarantine:{i}:{}", entry.finding.path.display());
            let expanded = self.expanded_paths.contains(&key);
            ui.add_space(10.);
            ui.horizontal(|ui| {
                ui.vertical(|ui| {
                    let name_resp = ui
                        .add(
                            egui::Label::new(
                                RichText::new(&entry.finding.name)
                                    .font(d::bold(13.5))
                                    .color(p.text),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if expanded {
                            "Click to hide full path"
                        } else {
                            "Click to show full path"
                        });
                    let arrow = if expanded { "▾" } else { "▸" };
                    let path_resp = ui
                        .add(
                            egui::Label::new(
                                RichText::new(format!(
                                    "{arrow} {}",
                                    store::shorten_path(&entry.finding.path)
                                ))
                                .size(12.)
                                .color(p.muted),
                            )
                            .sense(egui::Sense::click()),
                        )
                        .on_hover_cursor(egui::CursorIcon::PointingHand)
                        .on_hover_text(if expanded {
                            "Click to hide full path"
                        } else {
                            "Click to show full path"
                        });
                    if name_resp.clicked() || path_resp.clicked() {
                        toggle_key = Some(key.clone());
                    }
                });
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::ghost_button(ui, "Delete", true).clicked() {
                        action = Some((i, false));
                    }
                    if d::subtle_button(ui, "Restore").clicked() {
                        action = Some((i, true));
                    }
                });
            });
            if expanded {
                if let Some(copied) = render_expanded_path_box(ui, p, &entry.finding.path) {
                    copy_path = Some(copied);
                }
            }
            ui.add_space(10.);
            d::hairline(ui, p);
        }
        if let Some(key) = toggle_key {
            self.toggle_expanded_path(key);
        }
        if let Some(full) = copy_path {
            ui.ctx().copy_text(full);
            self.set_notice("Copied full file path.", false);
        }
        if let Some((i, restore)) = action {
            let entry = self.vault[i].clone();
            match vault::resolve(&self.root, &entry, restore) {
                Ok(()) => {
                    self.set_notice(
                        if restore {
                            "Restored file from Quarantine."
                        } else {
                            "Deleted quarantined file permanently."
                        },
                        false,
                    );
                    self.refresh();
                }
                Err(e) => self.set_notice(e.to_string(), true),
            }
        }
    }

    fn render_allowed_list(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        if self.config.allowlist.is_empty() {
            ui.add_space(16.);
            d::note(ui, "No files or folders are excluded.");
            return;
        }
        let mut remove_idx = None;
        let mut toggle_key: Option<String> = None;
        let mut copy_path: Option<String> = None;
        for (i, path) in self.config.allowlist.iter().enumerate() {
            let key = format!("allowed:{i}:{}", path.display());
            let expanded = self.expanded_paths.contains(&key);
            ui.add_space(8.);
            ui.horizontal(|ui| {
                let arrow = if expanded { "▾" } else { "▸" };
                let path_resp = ui
                    .add(
                        egui::Label::new(
                            RichText::new(format!("{arrow} {}", store::shorten_path(path)))
                                .color(p.text),
                        )
                        .sense(egui::Sense::click()),
                    )
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text(if expanded {
                        "Click to hide full path"
                    } else {
                        "Click to show full path"
                    });
                if path_resp.clicked() {
                    toggle_key = Some(key.clone());
                }
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::ghost_button(ui, "Remove", true).clicked() {
                        remove_idx = Some(i);
                    }
                });
            });
            if expanded {
                if let Some(copied) = render_expanded_path_box(ui, p, path) {
                    copy_path = Some(copied);
                }
            }
            ui.add_space(8.);
            d::hairline(ui, p);
        }
        if let Some(key) = toggle_key {
            self.toggle_expanded_path(key);
        }
        if let Some(full) = copy_path {
            ui.ctx().copy_text(full);
            self.set_notice("Copied full file path.", false);
        }
        if let Some(i) = remove_idx {
            self.config.allowlist.remove(i);
            self.save_config();
        }
    }

    fn render_settings(&mut self, ctx: &egui::Context, ui: &mut egui::Ui, p: d::Palette) {
        ui.add_space(6.);
        ui.label(RichText::new("Settings").font(d::bold(24.)).color(p.text));
        ui.label(
            RichText::new("Simple switches for RCE protection, everyday basics, and updates.")
                .size(13.)
                .color(p.secondary_text),
        );
        ui.add_space(14.);

        // Card 1: Clear & Obvious Command Prompt / PowerShell RCE Blocker
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Block Command Prompt & PowerShell (RCE Guard)")
                                    .font(d::bold(14.))
                                    .color(p.text),
                            );
                            if self.config.block_shells {
                                d::status_pill(ui, "On", true);
                            } else if self.health.shell_block_active {
                                d::status_pill(ui, "Active in Game", true);
                            }
                        });
                        d::note(
                            ui,
                            "Blocks Command Prompt, PowerShell, stealth system tools, multi-step game chains, remote network or temp drops, silent startup implants, and hijack ports.",
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::segment(ui, "On", self.config.block_shells) {
                            self.config.block_shells = true;
                            self.config.exploit_guard = true;
                            self.config.exploit_guard_strict_drop = true;
                            self.config.exploit_guard_whitelist_mode = true;
                            self.save_config();
                            self.set_notice(
                                "Command Prompt & PowerShell Blocker turned on.",
                                false,
                            );
                        }
                        if d::segment(ui, "Off", !self.config.block_shells) {
                            self.config.block_shells = false;
                            self.save_config();
                            self.set_notice(
                                if self.config.block_shells_in_games {
                                    "Manual blocker off (still turns on automatically during games)."
                                } else {
                                    "Command Prompt & PowerShell Blocker turned off."
                                },
                                false,
                            );
                        }
                    });
                });

                ui.add_space(10.);
                d::hairline(ui, p);
                ui.add_space(8.);

                let mut auto_game = self.config.block_shells_in_games;
                if ui
                    .checkbox(
                        &mut auto_game,
                        RichText::new("Turn on automatically whenever a game is playing")
                            .font(d::bold(13.)),
                    )
                    .changed()
                {
                    self.config.block_shells_in_games = auto_game;
                    if auto_game {
                        self.config.exploit_guard = true;
                    }
                    self.save_config();
                }
            });

        ui.add_space(12.);

        // Card 2: Everyday Basics (4 simple rows)
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                ui.horizontal(|ui| {
                    ui.label(RichText::new("Theme").font(d::bold(13.5)).color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::segment(ui, "Light", self.config.appearance == Appearance::Light) {
                            self.config.appearance = Appearance::Light;
                            d::apply(ctx, Appearance::Light);
                            self.save_config();
                        }
                        if d::segment(ui, "Dark", self.config.appearance == Appearance::Dark) {
                            self.config.appearance = Appearance::Dark;
                            d::apply(ctx, Appearance::Dark);
                            self.save_config();
                        }
                    });
                });

                ui.add_space(10.);
                d::hairline(ui, p);
                ui.add_space(10.);

                let start_on = self.config.startup != Startup::Off;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Start with Windows")
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::segment(ui, "On", start_on) {
                            self.config.startup = Startup::Background;
                            self.save_config();
                        }
                        if d::segment(ui, "Off", !start_on) {
                            self.config.startup = Startup::Off;
                            self.save_config();
                        }
                    });
                });

                ui.add_space(10.);
                d::hairline(ui, p);
                ui.add_space(10.);

                let auto_checks = self.config.downloads && self.config.usb_guard;
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new("Auto-check downloads & USB drives")
                                .font(d::bold(13.5))
                                .color(p.text),
                        );
                        let total_checked =
                            self.health.downloads_checked + self.health.usb_checked;
                        if total_checked > 0 {
                            d::note(
                                ui,
                                format!(
                                    "Checked {} download{} and {} USB drive{} silently.",
                                    self.health.downloads_checked,
                                    if self.health.downloads_checked == 1 { "" } else { "s" },
                                    self.health.usb_checked,
                                    if self.health.usb_checked == 1 { "" } else { "s" }
                                ),
                            );
                        }
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::segment(ui, "On", auto_checks) {
                            self.config.downloads = true;
                            self.config.realtime = true;
                            self.config.usb_guard = true;
                            self.save_config();
                        }
                        if d::segment(ui, "Off", !auto_checks) {
                            self.config.downloads = false;
                            self.config.usb_guard = false;
                            self.save_config();
                        }
                    });
                });

                ui.add_space(10.);
                d::hairline(ui, p);
                ui.add_space(10.);

                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Quiet Hours")
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::segment(ui, "On", self.config.quiet_hours_enabled) {
                            self.config.quiet_hours_enabled = true;
                            self.quiet_hours_now = monitor::in_quiet_hours_now(&self.config);
                            self.save_config();
                        }
                        if d::segment(ui, "Off", !self.config.quiet_hours_enabled) {
                            self.config.quiet_hours_enabled = false;
                            self.quiet_hours_now = false;
                            self.save_config();
                        }
                    });
                });
                if self.config.quiet_hours_enabled {
                    ui.add_space(8.);
                    ui.horizontal(|ui| {
                        d::note(ui, "Mute popups & scheduled scans:");
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            let mut end_h = self.config.quiet_hours_end;
                            let mut start_h = self.config.quiet_hours_start;
                            let mut changed = false;
                            if d::ghost_button(ui, "+", false).clicked() {
                                end_h = (end_h + 1) % 24;
                                changed = true;
                            }
                            ui.label(
                                RichText::new(format_hour_12(end_h))
                                    .font(d::bold(12.5))
                                    .color(p.text),
                            );
                            if d::ghost_button(ui, "-", false).clicked() {
                                end_h = (end_h + 23) % 24;
                                changed = true;
                            }
                            d::note(ui, "to");
                            if d::ghost_button(ui, "+", false).clicked() {
                                start_h = (start_h + 1) % 24;
                                changed = true;
                            }
                            ui.label(
                                RichText::new(format_hour_12(start_h))
                                    .font(d::bold(12.5))
                                    .color(p.text),
                            );
                            if d::ghost_button(ui, "-", false).clicked() {
                                start_h = (start_h + 23) % 24;
                                changed = true;
                            }
                            if changed {
                                self.config.quiet_hours_start = start_h;
                                self.config.quiet_hours_end = end_h;
                                self.quiet_hours_now = monitor::in_quiet_hours_now(&self.config);
                                self.save_config();
                            }
                        });
                    });
                }
            });

        ui.add_space(12.);

        // Card 3: Updates (Compact 1-row card)
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(
                            RichText::new(format!("Serra v{}", updater::CURRENT_VERSION))
                                .font(d::bold(13.5))
                                .color(p.text),
                        );
                        d::note(
                            ui,
                            format!(
                                "{} rules · last checked {}",
                                self.update.rules,
                                when(self.update.checked)
                            ),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if self.job.is_none() {
                            if d::subtle_button(ui, "Update Serra").clicked() {
                                self.start_app_update();
                            }
                            if d::subtle_button(ui, "Update Rules").clicked() {
                                let root = self.root.clone();
                                self.run_background_task(
                                    "Updating threat definitions...",
                                    move || {
                                        let u = definitions::update(&root)?;
                                        Ok(format!(
                                            "Updated threat rules ({} rules, {} signatures).",
                                            u.rules, u.hashes
                                        ))
                                    },
                                );
                            }
                        }
                    });
                });
            });

        ui.add_space(12.);

        // Card 4: Collapsed Advanced drawer (keeps Settings clean and clutter-free!)
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.collapsing(
                    RichText::new("Advanced options")
                        .font(d::bold(13.5))
                        .color(p.secondary_text),
                    |ui| {
                        ui.add_space(8.);

                        // Custom game list
                        ui.label(
                            RichText::new("Extra Games (Auto RCE Guard & Game Mode)")
                                .font(d::bold(13.))
                                .color(p.text),
                        );
                        d::note(
                            ui,
                            "Major and fullscreen games are detected automatically. Add any extra game below.",
                        );
                        ui.add_space(6.);
                        let mut add_game = false;
                        ui.horizontal(|ui| {
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.game_mode_input)
                                    .hint_text("e.g. tekken8.exe")
                                    .desired_width(220.),
                            );
                            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                                add_game = true;
                            }
                            if d::subtle_button(ui, "Add Game").clicked() {
                                add_game = true;
                            }
                        });
                        if add_game {
                            if let Some(norm) =
                                exploit_guard::normalize_exe_name(&self.game_mode_input)
                            {
                                if !self
                                    .config
                                    .custom_game_mode_apps
                                    .iter()
                                    .any(|x| x.eq_ignore_ascii_case(&norm))
                                {
                                    self.config.custom_game_mode_apps.push(norm.clone());
                                    self.save_config();
                                    self.set_notice(format!("Added {norm}."), false);
                                }
                                self.game_mode_input.clear();
                            }
                        }
                        if !self.config.custom_game_mode_apps.is_empty() {
                            ui.add_space(6.);
                            let mut remove_game: Option<usize> = None;
                            ui.horizontal_wrapped(|ui| {
                                for (i, app_name) in
                                    self.config.custom_game_mode_apps.iter().enumerate()
                                {
                                    if d::subtle_button(ui, &format!("{app_name} ×")).clicked() {
                                        remove_game = Some(i);
                                    }
                                }
                            });
                            if let Some(i) = remove_game {
                                let removed = self.config.custom_game_mode_apps.remove(i);
                                self.save_config();
                                self.set_notice(format!("Removed {removed}."), false);
                            }
                        }

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        let mut auto = self.config.auto;
                        if ui
                            .checkbox(
                                &mut auto,
                                RichText::new("Update threat rules automatically in background")
                                    .font(d::bold(13.)),
                            )
                            .changed()
                        {
                            self.config.auto = auto;
                            self.save_config();
                        }

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        ui.label(
                            RichText::new("VirusTotal API Key (Optional)")
                                .font(d::bold(13.))
                                .color(p.text),
                        );
                        ui.add_space(4.);
                        ui.horizontal(|ui| {
                            ui.add(
                                egui::TextEdit::singleline(&mut self.vt_key_draft)
                                    .password(true)
                                    .hint_text("Paste your VirusTotal key")
                                    .desired_width(280.),
                            );
                            if d::subtle_button(ui, "Save").clicked() {
                                self.config.virustotal_key = self.vt_key_draft.trim().to_owned();
                                self.save_config();
                                self.set_notice("Saved VirusTotal key.", false);
                            }
                        });

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Windows Right-Click Scan Menu")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::subtle_button(ui, "Repair Menu").clicked() {
                                    match context::install_menu() {
                                        Ok(()) => self.set_notice(
                                            "Windows right-click menu updated.",
                                            false,
                                        ),
                                        Err(e) => self.set_notice(e.to_string(), true),
                                    }
                                }
                            });
                        });

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        ui.horizontal(|ui| {
                            ui.vertical(|ui| {
                                ui.label(
                                    RichText::new("Anti-Cheat-Safe Game Memory Lock")
                                        .font(d::bold(13.))
                                        .color(p.text),
                                );
                                d::note(
                                    ui,
                                    "Turns on Windows memory protections (DEP, ASLR, SEHOP) for your games.",
                                );
                            });
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if self.job.is_none() {
                                    if d::ghost_button(ui, "Reset", false).clicked() {
                                        let mut apps = self.config.exploit_guard_apps.clone();
                                        apps.extend(self.config.custom_game_mode_apps.clone());
                                        self.run_background_task(
                                            "Resetting game memory locks...",
                                            move || {
                                                let n = exploit_guard::reset_windows_hardening(&apps)?;
                                                Ok(format!("Reset Windows memory locks for {n} apps."))
                                            },
                                        );
                                    }
                                    if d::subtle_button(ui, "Harden Games").clicked() {
                                        let mut apps = self.config.exploit_guard_apps.clone();
                                        apps.extend(self.config.custom_game_mode_apps.clone());
                                        self.run_background_task(
                                            "Applying anti-cheat-safe memory locks...",
                                            move || {
                                                let n = exploit_guard::apply_windows_hardening(&apps)?;
                                                Ok(format!(
                                                    "Applied anti-cheat-safe memory protection to {n} games & apps."
                                                ))
                                            },
                                        );
                                    }
                                }
                            });
                        });
                    },
                );
            });
    }

    fn render_popups(&mut self, ctx: &egui::Context, p: d::Palette) {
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
                            "Free VirusTotal allows up to {} files per minute:",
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
                        if d::primary(ui, &format!("Scan ({count})")).clicked() {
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

        let mut close_vt = false;
        if let Some(summary) = self.vt_popup.clone() {
            egui::Window::new("VirusTotal Results")
                .collapsible(false)
                .resizable(true)
                .default_width(520.)
                .anchor(egui::Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(
                        RichText::new(format!(
                            "{} threats · {} clean · {} unknown",
                            summary.threats, summary.clean, summary.unknown
                        ))
                        .font(d::bold(14.)),
                    );
                    if !summary.notice.is_empty() {
                        d::note(ui, &summary.notice);
                    }
                    ui.add_space(8.);
                    egui::ScrollArea::vertical().max_height(320.).show(ui, |ui| {
                        for (idx, item) in summary.items.iter().enumerate() {
                            if idx > 0 {
                                d::hairline(ui, p);
                            }
                            ui.add_space(6.);
                            ui.label(RichText::new(file_name(&item.path)).font(d::bold(13.5)));
                            match &item.outcome {
                                context::VtFileOutcome::Flagged { report, .. }
                                | context::VtFileOutcome::Suspicious { report, .. } => {
                                    render_vt_report(ui, report, p);
                                }
                                context::VtFileOutcome::Clean { total } => {
                                    ui.label(
                                        RichText::new(format!("Clean across {total} engines"))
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

        let mut close_detail = false;
        if let Some(finding) = self.detail_popup.clone() {
            egui::Window::new("Threat Details")
                .collapsible(false)
                .resizable(true)
                .default_width(480.)
                .anchor(egui::Align2::CENTER_CENTER, [0., 0.])
                .show(ctx, |ui| {
                    ui.label(RichText::new(&finding.name).font(d::bold(14.5)));
                    ui.add(
                        egui::Label::new(
                            RichText::new(finding.path.display().to_string())
                                .monospace()
                                .size(11.5)
                                .color(p.muted),
                        )
                        .wrap(),
                    );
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
        if self.logo.is_none() {
            self.logo = d::load_logo_texture(ctx);
        }
        if self.logo_small.is_none() {
            self.logo_small = d::load_logo_small_texture(ctx);
        }
        if self.minimize_once {
            self.minimize_once = false;
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        }
        self.corners.apply(ctx.pixels_per_point());
        self.pump_messages();
        let minimized = ctx.input(|i| i.viewport().minimized.unwrap_or(false));
        let focused = ctx.input(|i| i.viewport().focused.unwrap_or(true));
        let busy = self.job.is_some()
            || self.audit_busy
            || self.apps_busy
            || self.link_busy
            || self.bg_scan.is_some();

        let req_interval = if minimized && !busy {
            Duration::from_secs(2)
        } else {
            Duration::from_millis(600)
        };
        self.check_ui_requests(req_interval);
        self.handle_dropped_files(ctx);

        let poll_interval = if busy {
            Duration::from_secs(2)
        } else if !focused {
            Duration::from_secs(5)
        } else {
            Duration::from_secs(3)
        };
        if !(minimized && !busy) && self.poll.elapsed() >= poll_interval {
            self.refresh();
            self.poll = Instant::now();
        }
        ctx.request_repaint_after(if busy {
            Duration::from_millis(120)
        } else if minimized {
            Duration::from_secs(5)
        } else if !focused {
            Duration::from_millis(2500)
        } else {
            Duration::from_millis(1500)
        });

        let p = d::Palette::from_visuals(&ctx.style().visuals);
        self.render_header(ctx, p);
        self.render_footer(ctx, p);

        egui::CentralPanel::default()
            .frame(
                egui::Frame::new()
                    .fill(p.background)
                    .inner_margin(egui::Margin::symmetric(32, 16)),
            )
            .show(ctx, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let avail = ui.available_width();
                        let col_w = avail.min(760.);
                        let pad = ((avail - col_w) * 0.5).max(0.);
                        ui.horizontal(|ui| {
                            if pad > 0. {
                                ui.add_space(pad);
                            }
                            ui.vertical(|ui| {
                                ui.set_width(col_w);
                                self.render_notice_bar(ui, p);
                                match self.page {
                                    Page::Home => self.render_home(ui, p),
                                    Page::Shields => self.render_shields(ui, p),
                                    Page::Scan => self.render_scan(ui, p),
                                    Page::Settings => self.render_settings(ctx, ui, p),
                                }
                            });
                        });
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

fn render_expanded_path_box(ui: &mut egui::Ui, p: d::Palette, path: &Path) -> Option<String> {
    let full = path.display().to_string();
    let mut copied = None;
    ui.add_space(4.);
    egui::Frame::new()
        .fill(p.surface)
        .stroke(egui::Stroke::new(1_f32, p.hairline))
        .corner_radius(6.)
        .inner_margin(egui::Margin::symmetric(10, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if d::ghost_button(ui, "Copy", false).clicked() {
                        copied = Some(full.clone());
                    }
                    ui.with_layout(egui::Layout::left_to_right(Align::Center), |ui| {
                        ui.add(
                            egui::Label::new(
                                RichText::new(&full)
                                    .monospace()
                                    .size(11.5)
                                    .color(p.text),
                            )
                            .wrap(),
                        );
                    });
                });
            });
        });
    copied
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .and_then(|s| s.to_str())
        .map(str::to_owned)
        .unwrap_or_else(|| path.display().to_string())
}

fn format_hour_12(hour: u8) -> String {
    let h = hour % 24;
    let (display, suffix) = match h {
        0 => (12, "AM"),
        1..=11 => (h, "AM"),
        12 => (12, "PM"),
        _ => (h - 12, "PM"),
    };
    format!("{display}:00 {suffix}")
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
