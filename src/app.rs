use crate::{
    adblock::{self, AdBlockMode},
    context,
    definitions::{self, Update},
    design as d,
    engine::{self, Kind},
    exploit_guard,
    hardening::{self, AuditReport, CheckId, OutdatedApp},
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
    Settings,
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
    show_link_checker: bool,
    show_safety_locks: bool,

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
    exploit_events: Vec<exploit_guard::ExploitEvent>,
    game_mode_app: Option<String>,
    quiet_hours_now: bool,
    game_mode_input: String,
    startup_loaded: bool,

    notice: String,
    notice_at: Option<Instant>,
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
        let notice_at = if notice.is_empty() {
            None
        } else {
            Some(Instant::now())
        };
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
            show_link_checker: false,
            show_safety_locks: false,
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
            exploit_events: Vec::new(),
            game_mode_app: None,
            quiet_hours_now: false,
            game_mode_input: String::new(),
            startup_loaded: false,
            notice,
            notice_at,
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
        self.notice_at = if self.notice.is_empty() {
            None
        } else {
            Some(Instant::now())
        };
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
        let settings_path = self.root.join("settings.json");
        if self.mtime_changed("settings", &settings_path) {
            if let Ok(fresh) = store::Config::load(&self.root) {
                self.config = fresh;
            }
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

        // Reuse background monitor's Game Mode & Quiet Hours when live
        if !self.monitor_live {
            let procs = monitor::running_process_names();
            self.game_mode_app = monitor::detect_game_or_stream_with_custom(
                &procs,
                &self.config.custom_game_mode_apps,
            );
            self.quiet_hours_now = monitor::in_quiet_hours_now(&self.config);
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
        self.page = Page::Home;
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

    fn render_header(&mut self, ctx: &egui::Context, p: d::Palette) {
        let active_idx = match self.page {
            Page::Home => 0,
            Page::Settings => 1,
        };
        if let Some(clicked) = d::unified_header(
            ctx,
            p,
            self.logo_small.as_ref(),
            active_idx,
            self.findings.len(),
        ) {
            self.page = if clicked == 0 {
                Page::Home
            } else {
                Page::Settings
            };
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
        let root = self.root.clone();
        self.run_background_task("Checking for updates...", move || {
            let rules_msg = match definitions::update(&root) {
                Ok(u) => Some(format!("{} rules up to date", u.rules)),
                Err(_) => None,
            };
            match updater::check_and_update()? {
                updater::AppUpdateOutcome::UpToDate(v) => {
                    if let Some(r) = rules_msg {
                        Ok(format!("All up to date! Serra {v} · {r}."))
                    } else {
                        Ok(format!("Serra is already up to date ({v})."))
                    }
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

    fn render_notice_toast(&mut self, ctx: &egui::Context, p: d::Palette) {
        if self.notice.is_empty() {
            return;
        }
        // Auto-dismiss green confirmation notices after 5 seconds so they never linger
        if !self.failed {
            if let Some(at) = self.notice_at {
                let elapsed = at.elapsed();
                if elapsed >= Duration::from_secs(5) {
                    self.notice.clear();
                    self.notice_at = None;
                    return;
                }
                ctx.request_repaint_after(Duration::from_secs(5) - elapsed);
            }
        }
        let (bg, fg) = if self.failed {
            (p.warning_bg, p.warning)
        } else {
            (p.safe_bg, p.safe)
        };
        let mut dismiss = false;
        egui::Area::new(egui::Id::new("serra_notice_toast"))
            .order(egui::Order::Foreground)
            .anchor(egui::Align2::CENTER_BOTTOM, egui::vec2(0., -46.))
            .interactable(true)
            .show(ctx, |ui| {
                egui::Frame::new()
                    .fill(bg)
                    .corner_radius(12)
                    .stroke(egui::Stroke::new(1.0_f32, fg.gamma_multiply(0.45)))
                    .shadow(egui::epaint::Shadow {
                        offset: [0, 6],
                        blur: 16,
                        spread: 0,
                        color: egui::Color32::from_black_alpha(110),
                    })
                    .inner_margin(egui::Margin::symmetric(16, 10))
                    .show(ui, |ui| {
                        ui.set_max_width(680.);
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 12.;
                            ui.label(RichText::new(&self.notice).size(12.5).color(fg));
                            if d::ghost_button(ui, "Dismiss", false).clicked() {
                                dismiss = true;
                            }
                        });
                    });
            });
        if dismiss {
            self.notice.clear();
            self.notice_at = None;
        }
    }

    fn render_home(&mut self, ui: &mut egui::Ui, p: d::Palette) {
        let open_fixes = self.audit.open_fixable_ids();
        let all_locked = self.audit.total_count() > 0 && open_fixes.is_empty();
        let all_good = all_locked
            && !self.config.is_paused()
            && self.config.realtime
            && self.findings.is_empty();

        // Editorial status hero
        ui.add_space(10.);
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                let (eyebrow, eyebrow_ok, headline) = if self.config.is_paused() {
                    ("GUARD PAUSED", false, "Guard is paused")
                } else if !self.findings.is_empty() {
                    ("ALERTS WAITING", false, "Alerts waiting")
                } else if all_good {
                    ("ALL CLEAR", true, "Protected")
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

                let rce_on = self.config.block_shells || self.health.shell_block_active;
                let status_line = if let Some(paused) = self.config.pause_label() {
                    paused
                } else if !open_fixes.is_empty() {
                    format!(
                        "{} safety lock{} ready to fix",
                        open_fixes.len(),
                        if open_fixes.len() == 1 { "" } else { "s" }
                    )
                } else if let Some(app_name) = &self.game_mode_app {
                    if rce_on {
                        format!("Live guard on · RCE Guard active ({app_name})")
                    } else {
                        format!("Live guard on · Game mode ({app_name})")
                    }
                } else if rce_on {
                    "Live guard on · RCE Guard active".into()
                } else if self.quiet_hours_now {
                    "Live guard on · Quiet hours on".into()
                } else if self.config.block_shells_in_games {
                    "Live guard on · RCE Guard ready for games".into()
                } else {
                    "Live guard on · Everything looks calm".into()
                };
                ui.label(RichText::new(status_line).size(13.5).color(p.secondary_text));
            });

            ui.with_layout(egui::Layout::right_to_left(Align::BOTTOM), |ui| {
                if self.job.is_none() {
                    // Compact dropdown menu right beside the main Scan button (no extra button row!)
                    ui.scope(|ui| {
                        ui.style_mut().spacing.button_padding = egui::vec2(14., 8.);
                        ui.style_mut().spacing.interact_size = egui::vec2(38., 38.);
                        let menu_resp = ui
                            .menu_button(" ", |ui| {
                                ui.set_min_width(164.);
                                if (!open_fixes.is_empty() || self.config.is_paused())
                                    && ui.button("Quick Scan").clicked()
                                {
                                    self.start_scan(Kind::Quick, Vec::new());
                                    ui.close_menu();
                                }
                                if ui.button("Full Scan").clicked() {
                                    self.start_scan(Kind::Complete, Vec::new());
                                    ui.close_menu();
                                }
                                if ui.button("Pick a File...").clicked() {
                                    if let Some(file) = rfd::FileDialog::new().pick_file() {
                                        self.start_scan(Kind::Custom, vec![file]);
                                    }
                                    ui.close_menu();
                                }
                                if ui.button("Pick a Folder...").clicked() {
                                    if let Some(folder) = rfd::FileDialog::new().pick_folder() {
                                        self.start_scan(Kind::Custom, vec![folder]);
                                    }
                                    ui.close_menu();
                                }
                                ui.separator();
                                let link_lbl = if self.show_link_checker {
                                    "Hide Link Checker"
                                } else {
                                    "Check a Link"
                                };
                                if ui.button(link_lbl).clicked() {
                                    self.show_link_checker = !self.show_link_checker;
                                    ui.close_menu();
                                }
                            })
                            .response;
                        d::draw_chevron_down(ui.painter(), menu_resp.rect.center(), p.text);
                        menu_resp
                            .on_hover_cursor(egui::CursorIcon::PointingHand)
                            .on_hover_text("More scan options & Link Checker");
                    });

                    if self.config.is_paused() {
                        if d::primary(ui, "Resume").clicked() {
                            self.config.paused_until = 0;
                            self.save_config();
                            self.set_notice("Live guard resumed.", false);
                        }
                    } else if !open_fixes.is_empty() {
                        if d::primary(ui, &format!("Fix All ({})", open_fixes.len())).clicked() {
                            self.run_hardening_batch(open_fixes.clone());
                        }
                    } else if d::primary_scan(ui, "Quick Scan").clicked() {
                        self.start_scan(Kind::Quick, Vec::new());
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        d::note(ui, self.job.as_deref().unwrap_or("Working..."));
                        if self.progress.is_some() && d::subtle_button(ui, "Stop").clicked() {
                            self.cancel.store(true, Ordering::Release);
                        }
                    });
                }
            });
        });

        // Inline progress or Safe Link Checker card (ONLY shown when active!)
        if self.progress.is_some()
            || self.bg_scan.is_some()
            || self.show_link_checker
            || self.link_result.is_some()
        {
            ui.add_space(16.);
            d::card_frame(p)
                .inner_margin(egui::Margin::symmetric(16, 12))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if let Some((rep, path)) = &self.progress {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(
                                RichText::new(format!(
                                    "Checked {} files · {} alerts · {}",
                                    rep.scanned,
                                    rep.detected,
                                    store::shorten_path(path)
                                ))
                                .size(12.5)
                                .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::subtle_button(ui, "Stop").clicked() {
                                    self.cancel.store(true, Ordering::Release);
                                }
                            });
                        });
                    } else if let Some(active) = &self.bg_scan {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            d::note(
                                ui,
                                format!("Background scan running ({} files checked)...", active.scanned),
                            );
                        });
                    }

                    if self.show_link_checker || self.link_result.is_some() {
                        if self.progress.is_some() || self.bg_scan.is_some() {
                            ui.add_space(10.);
                            d::hairline(ui, p);
                            ui.add_space(10.);
                        }
                        let mut trigger_check = false;
                        ui.horizontal(|ui| {
                            let has_clear =
                                self.link_result.is_some() || !self.link_input.is_empty();
                            let right_reserve = if has_clear { 172. } else { 112. };
                            let input_w = (ui.available_width() - right_reserve).max(220.);
                            let resp = ui.add(
                                egui::TextEdit::singleline(&mut self.link_input)
                                    .hint_text("Paste any link to check before clicking...")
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
                                if has_clear && d::ghost_button(ui, "Clear", false).clicked() {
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
                                    ui.set_min_width(ui.available_width());
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&res.headline)
                                                .font(d::bold(13.))
                                                .color(fg),
                                        );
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
                    }
                });
        }

        ui.add_space(18.);

        // Three simple protection rows with sliding toggle switches
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 14))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());

                // Row 1: Live Guard
                let mut live_on = self.config.realtime && !self.config.is_paused();
                ui.horizontal(|ui| {
                    d::status_dot(ui, live_on);
                    ui.add_space(4.);
                    ui.label(RichText::new("Live Guard").font(d::bold(14.)).color(p.text));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::toggle(ui, &mut live_on) {
                            if live_on {
                                self.config.paused_until = 0;
                                self.config.realtime = true;
                                self.config.downloads = true;
                                self.config.usb_guard = true;
                                self.config.live_monitor = true;
                                self.config.ransomware_guard = true;
                            } else {
                                self.config.realtime = false;
                                self.config.downloads = false;
                                self.config.usb_guard = false;
                            }
                            self.save_config();
                        }
                    });
                });
                ui.add_space(2.);
                d::note(
                    ui,
                    "Quietly watches new downloads, USB drives, and your personal folders.",
                );

                ui.add_space(12.);
                d::hairline(ui, p);
                ui.add_space(12.);

                // Row 2: Game RCE Guard
                let rce_active = self.config.block_shells || self.health.shell_block_active;
                let mut rce_on = self.config.block_shells;
                ui.horizontal(|ui| {
                    d::status_dot(ui, rce_active || self.config.block_shells_in_games);
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("Game RCE Guard")
                            .font(d::bold(14.))
                            .color(p.text),
                    );
                    if self.config.block_shells {
                        d::status_pill(ui, "Always On", true);
                    } else if self.health.shell_block_active {
                        d::status_pill(ui, "Active in Game", true);
                    } else if self.config.block_shells_in_games {
                        d::status_pill(ui, "Auto in Games", true);
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::toggle(ui, &mut rce_on) {
                            self.config.block_shells = rce_on;
                            if rce_on {
                                self.config.exploit_guard = true;
                                self.set_notice("Game RCE Guard locked on everywhere.", false);
                            }
                            self.save_config();
                        }
                    });
                });
                ui.add_space(2.);
                d::note(
                    ui,
                    "Blocks Command Prompt, PowerShell, sneaky drops, and game hijack attacks.",
                );

                ui.add_space(12.);
                d::hairline(ui, p);
                ui.add_space(12.);

                // Row 3: PC Safety Locks (expandable only if user wants to peek)
                ui.horizontal(|ui| {
                    d::status_dot(ui, all_locked);
                    ui.add_space(4.);
                    ui.label(
                        RichText::new("PC Safety Locks")
                            .font(d::bold(14.))
                            .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let toggle_lbl = if self.show_safety_locks { "Hide" } else { "Details" };
                        if d::ghost_button(ui, toggle_lbl, false).clicked() {
                            self.show_safety_locks = !self.show_safety_locks;
                        }
                        if !open_fixes.is_empty() && self.job.is_none() {
                            if d::subtle_button(ui, &format!("Fix ({})", open_fixes.len()))
                                .clicked()
                            {
                                self.run_hardening_batch(open_fixes.clone());
                            }
                        } else if all_locked {
                            d::status_pill(ui, "Locked", true);
                        }
                    });
                });
                ui.add_space(2.);
                let locks_note = if self.audit.total_count() == 0 {
                    "Checking Windows safety locks...".into()
                } else {
                    format!(
                        "{} of {} Windows safety locks secured.",
                        self.audit.secured_count(),
                        self.audit.total_count()
                    )
                };
                d::note(ui, locks_note);

                if self.show_safety_locks && !self.audit.checks.is_empty() {
                    ui.add_space(10.);
                    d::hairline(ui, p);
                    let checks = self.audit.checks.clone();
                    let mut fix_id: Option<CheckId> = None;
                    let mut revert_id: Option<CheckId> = None;
                    for (idx, chk) in checks.iter().enumerate() {
                        if idx > 0 {
                            d::hairline(ui, p);
                        }
                        ui.add_space(8.);
                        ui.horizontal(|ui| {
                            d::status_dot(ui, chk.secured);
                            ui.add_space(4.);
                            ui.label(RichText::new(&chk.title).font(d::bold(13.)).color(p.text));
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if !chk.secured && chk.can_fix && self.job.is_none() {
                                    if d::subtle_button(ui, "Fix").clicked() {
                                        fix_id = Some(chk.id);
                                    }
                                } else if chk.secured {
                                    if chk.can_revert
                                        && self.job.is_none()
                                        && d::ghost_button(ui, "Undo", false).clicked()
                                    {
                                        revert_id = Some(chk.id);
                                    }
                                    d::status_pill(ui, "Locked", true);
                                } else {
                                    d::status_pill(ui, "Review", false);
                                }
                            });
                        });
                        d::note(ui, &chk.detail);
                        ui.add_space(8.);
                    }
                    if let Some(id) = fix_id {
                        self.run_hardening_fix(id);
                    } else if let Some(id) = revert_id {
                        self.run_hardening_revert(id);
                    }
                }
            });

        // Conditional Attention Card: ONLY appears when alerts, quarantine, or RCE blocks exist
        let has_attention = !self.findings.is_empty()
            || !self.vault.is_empty()
            || !self.exploit_events.is_empty();
        if has_attention {
            ui.add_space(12.);
            d::card_frame(p)
                .inner_margin(egui::Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    if !self.exploit_events.is_empty() {
                        let mut to_allow: Option<String> = None;
                        let mut dismiss_idx: Option<usize> = None;
                        let mut clear_all = false;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!(
                                    "Recent RCE Guard Blocks ({})",
                                    self.exploit_events.len()
                                ))
                                .font(d::bold(13.5))
                                .color(p.warning),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::ghost_button(ui, "Clear all", false).clicked() {
                                    clear_all = true;
                                }
                            });
                        });
                        ui.add_space(6.);
                        for (i, ev) in self.exploit_events.iter().take(5).enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new(format!(
                                        "Blocked {} (started by {})",
                                        ev.child_name, ev.parent_name
                                    ))
                                    .size(12.5)
                                    .color(p.text),
                                );
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if d::ghost_button(ui, "Dismiss", false).clicked() {
                                        dismiss_idx = Some(i);
                                    }
                                    if d::subtle_button(ui, "Allow").clicked() {
                                        to_allow = Some(ev.child_name.clone());
                                    }
                                });
                            });
                        }
                        if let Some(name) = to_allow {
                            self.allow_blocked_app(&name);
                        } else if clear_all {
                            self.exploit_events.clear();
                            let _ = exploit_guard::clear_events(&self.root);
                        } else if let Some(i) = dismiss_idx {
                            self.exploit_events.remove(i);
                            let _ = store::save(
                                &self.root.join("exploit_events.json"),
                                &self.exploit_events,
                            );
                        }
                        if !self.findings.is_empty() || !self.vault.is_empty() {
                            ui.add_space(10.);
                            d::hairline(ui, p);
                            ui.add_space(10.);
                        }
                    }

                    if !self.findings.is_empty() {
                        ui.label(
                            RichText::new(format!("Alerts ({})", self.findings.len()))
                                .font(d::bold(14.))
                                .color(p.text),
                        );
                        self.render_alerts_list(ui, p);
                        if !self.vault.is_empty() {
                            ui.add_space(10.);
                            d::hairline(ui, p);
                            ui.add_space(10.);
                        }
                    }

                    if !self.vault.is_empty() {
                        ui.label(
                            RichText::new(format!("Quarantine ({})", self.vault.len()))
                                .font(d::bold(14.))
                                .color(p.text),
                        );
                        self.render_quarantine_list(ui, p);
                    }
                });
        }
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
                    let arrow = if expanded { "-" } else { "+" };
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
                    let arrow = if expanded { "-" } else { "+" };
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
                let arrow = if expanded { "-" } else { "+" };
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
            RichText::new("Just the essentials, with extra tools tucked neatly below.")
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
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        let mut rce_on = self.config.block_shells;
                        if d::toggle(ui, &mut rce_on) {
                            self.config.block_shells = rce_on;
                            if rce_on {
                                self.config.exploit_guard = true;
                                self.config.exploit_guard_strict_drop = true;
                                self.config.exploit_guard_whitelist_mode = true;
                                self.set_notice(
                                    "Command Prompt & PowerShell Blocker turned on.",
                                    false,
                                );
                            } else {
                                self.set_notice(
                                    if self.config.block_shells_in_games {
                                        "Manual blocker off (still turns on automatically during games)."
                                    } else {
                                        "Command Prompt & PowerShell Blocker turned off."
                                    },
                                    false,
                                );
                            }
                            self.save_config();
                        }
                    });
                });
                ui.add_space(4.);
                d::note(
                    ui,
                    "Blocks Command Prompt, PowerShell, stealth system tools, multi-step game chains, remote network or temp drops, silent startup implants, and hijack ports.",
                );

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

        // Card 2: Everyday Basics (3 clean rows)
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

                let mut start_on = self.config.startup != Startup::Off;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Start with Windows")
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::toggle(ui, &mut start_on) {
                            self.config.startup = if start_on {
                                Startup::Background
                            } else {
                                Startup::Off
                            };
                            self.save_config();
                        }
                    });
                });

                ui.add_space(10.);
                d::hairline(ui, p);
                ui.add_space(10.);

                let mut auto_checks = self.config.downloads && self.config.usb_guard;
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new("Auto-check downloads & USB drives")
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::toggle(ui, &mut auto_checks) {
                            self.config.downloads = auto_checks;
                            self.config.usb_guard = auto_checks;
                            if auto_checks {
                                self.config.realtime = true;
                            }
                            self.save_config();
                        }
                    });
                });
            });

        ui.add_space(12.);

        // Card 3: One combined Update button (updates both Serra & threat rules in 1 click!)
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Serra v{}", updater::CURRENT_VERSION))
                            .font(d::bold(13.5))
                            .color(p.text),
                    );
                    d::note(ui, format!("· {} threat rules", self.update.rules));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if self.job.is_none()
                            && d::subtle_button(ui, "Check for Updates").clicked()
                        {
                            self.start_app_update();
                        }
                    });
                });
            });

        ui.add_space(12.);

        // Card 4: Collapsed More tools & options (keeps Settings spotless and single-screen!)
        d::card_frame(p)
            .inner_margin(egui::Margin::symmetric(16, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.collapsing(
                    RichText::new("More tools & options")
                        .font(d::bold(13.5))
                        .color(p.secondary_text),
                    |ui| {
                        if !self.startup_loaded {
                            self.refresh_startup_and_extensions();
                        }
                        ui.add_space(8.);

                        // Quiet Hours
                        let mut qh_on = self.config.quiet_hours_enabled;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Quiet Hours")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::toggle(ui, &mut qh_on) {
                                    self.config.quiet_hours_enabled = qh_on;
                                    self.quiet_hours_now = if qh_on {
                                        monitor::in_quiet_hours_now(&self.config)
                                    } else {
                                        false
                                    };
                                    self.save_config();
                                }
                            });
                        });
                        if self.config.quiet_hours_enabled {
                            ui.add_space(6.);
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
                                        self.quiet_hours_now =
                                            monitor::in_quiet_hours_now(&self.config);
                                        self.save_config();
                                    }
                                });
                            });
                        }

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        // Startup Speed Booster
                        let heavy_count = self
                            .startup_items
                            .iter()
                            .filter(|i| i.impact() == startup::BootImpact::Heavy)
                            .count();
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Startup Speed Booster")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if heavy_count > 0
                                    && self.job.is_none()
                                    && d::subtle_button(
                                        ui,
                                        &format!("Boost Startup ({heavy_count})"),
                                    )
                                    .clicked()
                                {
                                    let items = self.startup_items.clone();
                                    let (done, _) =
                                        startup::boost_heavy_startup(&self.root, &items);
                                    if done > 0 {
                                        self.set_notice(
                                            format!(
                                                "Boosted startup! Turned off {done} heavy app{}.",
                                                if done == 1 { "" } else { "s" }
                                            ),
                                            false,
                                        );
                                    } else {
                                        self.set_notice(
                                            "Could not turn off heavy apps (run as Admin if needed).",
                                            true,
                                        );
                                    }
                                    self.refresh_startup_and_extensions();
                                }
                            });
                        });
                        d::note(
                            ui,
                            if heavy_count > 0 {
                                format!(
                                    "{heavy_count} heavy app{} slowing boot · {} total startup items",
                                    if heavy_count == 1 { "" } else { "s" },
                                    self.startup_items.len()
                                )
                            } else {
                                format!(
                                    "Boot looks fast · {} startup items active",
                                    self.startup_items.len()
                                )
                            },
                        );
                        if !self.disabled_startup.is_empty() {
                            ui.add_space(4.);
                            ui.collapsing(
                                RichText::new(format!(
                                    "Restore disabled startup apps ({})",
                                    self.disabled_startup.len()
                                ))
                                .size(12.5)
                                .color(p.secondary_text),
                                |ui| {
                                    let mut restore_idx = None;
                                    for (i, item) in self.disabled_startup.iter().enumerate() {
                                        ui.horizontal(|ui| {
                                            ui.label(RichText::new(&item.name).size(12.5));
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if d::subtle_button(ui, "Restore").clicked() {
                                                        restore_idx = Some(i);
                                                    }
                                                },
                                            );
                                        });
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

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        // Ad & Tracker Blocker
                        let cur_ab = self.config.adblock_mode;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Ad & Tracker Blocker")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if d::segment(ui, "Local", cur_ab == AdBlockMode::LocalBlocker) {
                                    self.config.adblock_mode = AdBlockMode::LocalBlocker;
                                    self.save_config();
                                    self.set_notice("Local ad blocker enabled.", false);
                                }
                                if d::segment(ui, "AdGuard", cur_ab == AdBlockMode::AdGuardDns) {
                                    self.config.adblock_mode = AdBlockMode::AdGuardDns;
                                    self.save_config();
                                    self.run_background_task("Switching to AdGuard DNS...", || {
                                        adblock::apply_windows_dns(AdBlockMode::AdGuardDns, "")
                                    });
                                }
                                if d::segment(ui, "Off", cur_ab == AdBlockMode::Off) {
                                    self.config.adblock_mode = AdBlockMode::Off;
                                    self.save_config();
                                    self.run_background_task(
                                        "Turning off ad blocker DNS...",
                                        || adblock::apply_windows_dns(AdBlockMode::Off, ""),
                                    );
                                }
                            });
                        });
                        d::note(
                            ui,
                            format!(
                                "{} connections watched · {} ads blocked",
                                self.net.connections.len(),
                                self.adblock_snap.blocked
                            ),
                        );

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        // Outdated Desktop Apps
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Outdated Desktop Apps")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if !self.outdated_apps.is_empty()
                                    && self.job.is_none()
                                    && d::subtle_button(ui, "Update All").clicked()
                                {
                                    self.run_background_task(
                                        "Updating outdated apps...",
                                        hardening::update_all_apps,
                                    );
                                }
                                if !self.apps_busy && d::subtle_button(ui, "Check Apps").clicked()
                                {
                                    self.trigger_apps_check();
                                }
                            });
                        });
                        let apps_sub = if self.apps_busy {
                            "Checking installed apps...".into()
                        } else if !self.apps_checked {
                            "Check installed desktop apps for missing security updates.".into()
                        } else if self.outdated_apps.is_empty() {
                            "All checked apps are up to date.".into()
                        } else {
                            format!("{} app(s) have updates ready.", self.outdated_apps.len())
                        };
                        d::note(ui, apps_sub);

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        // Extra Games & Memory Lock
                        ui.label(
                            RichText::new("Extra Games (Auto RCE Guard)")
                                .font(d::bold(13.))
                                .color(p.text),
                        );
                        d::note(
                            ui,
                            "Major and fullscreen games are automatic. Add any extra game below.",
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
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new("Anti-Cheat-Safe Game Memory Lock")
                                    .font(d::bold(13.))
                                    .color(p.text),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if self.job.is_none() {
                                    if d::ghost_button(ui, "Reset", false).clicked() {
                                        let mut apps = self.config.exploit_guard_apps.clone();
                                        apps.extend(self.config.custom_game_mode_apps.clone());
                                        self.run_background_task(
                                            "Resetting game memory locks...",
                                            move || {
                                                let n = exploit_guard::reset_windows_hardening(
                                                    &apps,
                                                )?;
                                                Ok(format!(
                                                    "Reset Windows memory locks for {n} apps."
                                                ))
                                            },
                                        );
                                    }
                                    if d::subtle_button(ui, "Harden Games").clicked() {
                                        let mut apps = self.config.exploit_guard_apps.clone();
                                        apps.extend(self.config.custom_game_mode_apps.clone());
                                        self.run_background_task(
                                            "Applying anti-cheat-safe memory locks...",
                                            move || {
                                                let n = exploit_guard::apply_windows_hardening(
                                                    &apps,
                                                )?;
                                                Ok(format!(
                                                    "Applied anti-cheat-safe memory protection to {n} games & apps."
                                                ))
                                            },
                                        );
                                    }
                                }
                            });
                        });
                        d::note(
                            ui,
                            "Turns on Windows memory protections (DEP, ASLR, SEHOP) for your games.",
                        );

                        ui.add_space(10.);
                        d::hairline(ui, p);
                        ui.add_space(10.);

                        // Allowed Files & Browser Add-ons
                        ui.collapsing(
                            RichText::new(format!(
                                "Allowed files & folders ({})",
                                self.config.allowlist.len()
                            ))
                            .font(d::bold(13.))
                            .color(p.text),
                            |ui| {
                                self.render_allowed_list(ui, p);
                            },
                        );
                        if !self.extensions.is_empty() {
                            ui.add_space(6.);
                            ui.collapsing(
                                RichText::new(format!(
                                    "Browser add-ons ({})",
                                    self.extensions.len()
                                ))
                                .font(d::bold(13.))
                                .color(p.text),
                                |ui| {
                                    let mut remove_idx = None;
                                    for (i, ext) in self.extensions.iter().take(20).enumerate() {
                                        ui.horizontal(|ui| {
                                            d::status_dot(ui, ext.risky_permissions.is_empty());
                                            ui.label(
                                                RichText::new(format!(
                                                    "{} ({})",
                                                    ext.name, ext.browser
                                                ))
                                                .size(12.5),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if d::ghost_button(ui, "Remove", true)
                                                        .clicked()
                                                    {
                                                        remove_idx = Some(i);
                                                    }
                                                },
                                            );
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
                                },
                            );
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
                                    .desired_width(240.),
                            );
                            if d::subtle_button(ui, "Save").clicked() {
                                self.config.virustotal_key = self.vt_key_draft.trim().to_owned();
                                self.save_config();
                                self.set_notice("Saved VirusTotal key.", false);
                            }
                            if !self.config.virustotal_key.trim().is_empty()
                                && self.job.is_none()
                                && d::subtle_button(ui, "Scan File").clicked()
                            {
                                if let Some(files) = rfd::FileDialog::new().pick_files() {
                                    self.start_vt_scan(files);
                                }
                            }
                        });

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
                                match self.page {
                                    Page::Home => self.render_home(ui, p),
                                    Page::Settings => self.render_settings(ctx, ui, p),
                                }
                            });
                        });
                    });
            });

        self.render_notice_toast(ctx, p);
        self.render_popups(ctx, p);
        if ctx.input(|i| !i.raw.hovered_files.is_empty()) {
            let screen = ctx.screen_rect();
            let painter = ctx.layer_painter(egui::LayerId::new(
                egui::Order::Foreground,
                egui::Id::new("drop_scan_overlay"),
            ));
            painter.rect_filled(screen, 16., egui::Color32::from_black_alpha(185));
            let box_rect = screen.shrink(28.);
            painter.rect_filled(box_rect, 14., p.tint.gamma_multiply(0.9));
            painter.rect_stroke(
                box_rect,
                14.,
                egui::Stroke::new(2.0_f32, p.accent),
                egui::StrokeKind::Inside,
            );
            painter.text(
                egui::pos2(box_rect.center().x, box_rect.center().y - 12.),
                egui::Align2::CENTER_CENTER,
                "Drop to scan",
                d::bold(26.),
                p.text,
            );
            painter.text(
                egui::pos2(box_rect.center().x, box_rect.center().y + 18.),
                egui::Align2::CENTER_CENTER,
                "Release any file or folder to check it right away",
                egui::FontId::proportional(13.5),
                p.secondary_text,
            );
        }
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
