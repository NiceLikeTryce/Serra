use crate::{
    adblock::{self, AdBlockMode, AdBlockState},
    context,
    definitions::{self, Update},
    design::{self as d, Icon},
    engine::{self, Kind},
    exploit_guard, monitor, network, platform, startup,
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
    ExploitGuard,
}
#[derive(Clone, Copy, PartialEq)]
enum FindingsTab {
    Review,
    Quarantine,
    Whitelist,
}
enum Message {
    Progress(Report, PathBuf),
    Scanned(Result<Report>),
    HealthChecked(Result<(bool, String)>),
    FindingsScanned(Result<FindingsScanSummary>),
    VtScanned(Result<context::VtScanSummary>),
    BlocklistChecked(Result<bool>),
    BlocklistUpdated(Result<String>),
    Done(Result<String>),
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum BlocklistButtonState {
    Idle,
    Checking,
    UpdateAvailable,
    Updating,
    NoUpdates,
}
#[derive(Clone)]
enum ScannedSource {
    Review(Finding),
    Vault(Entry),
}
#[derive(Clone)]
struct FindingsScanItem {
    path: PathBuf,
    file_digest: Option<String>,
    threats: Vec<Finding>,
    files_checked: u64,
    source: ScannedSource,
    selected: bool,
}
struct FindingsScanSummary {
    items: Vec<FindingsScanItem>,
    files_checked: u64,
    threats_found: u64,
    skipped: u64,
    cancelled: bool,
    expanded: bool,
    layout_epoch: u64,
}
#[derive(Clone, Copy)]
enum FindingsPopupAction {
    Whitelist,
    Restore,
    Quarantine,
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
    blocked_ips: Vec<String>,
    blocked_ips_loaded: bool,
    adblock: Arc<AdBlockState>,
    adblock_snap: adblock::AdBlockSnapshot,
    adblock_input: String,
    adblock_btn: BlocklistButtonState,
    review_selected: std::collections::HashSet<String>,
    health_check: Option<(bool, String)>,
    startup_items: Vec<startup::StartupItem>,
    extensions: Vec<startup::BrowserExtension>,
    startup_loaded: bool,
    exploit_events: Vec<exploit_guard::ExploitEvent>,
    exploit_running: std::collections::HashSet<String>,
    exploit_input: String,
    exploit_allow_input: String,
    exploit_status: String,
    exploit_loaded: bool,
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
    vt_popup: Option<context::VtScanSummary>,
    detail_popup: Option<Finding>,
    scan_popup: Option<FindingsScanSummary>,
    cancel: Arc<AtomicBool>,
    confirm: Option<Confirm>,
    exit: bool,
}
fn finding_verdict(f: &Finding) -> (&'static str, bool) {
    if f.confirmed || f.vt.as_ref().is_some_and(|v| v.malicious > 0) {
        ("Dangerous", true)
    } else if f.vt.as_ref().is_some_and(|v| v.suspicious > 0)
        || f.detail.to_ascii_lowercase().contains("suspicious")
        || f.name.to_ascii_lowercase().contains("rapid")
    {
        ("Suspicious", true)
    } else {
        ("Likely safe", false)
    }
}
fn finding_title(name: &str) -> &str {
    if name == "Rapid bulk file changes detected" {
        "Rapid changes detected"
    } else {
        name
    }
}
fn is_directory_finding(f: &Finding) -> bool {
    f.path.is_dir() || f.digest.starts_with("burst-")
}
fn finding_directory(f: &Finding) -> PathBuf {
    if is_directory_finding(f) {
        f.path.clone()
    } else {
        f.path
            .parent()
            .map(|p| p.to_path_buf())
            .unwrap_or_else(|| f.path.clone())
    }
}
fn fit_path_for_width(ui: &egui::Ui, path: &std::path::Path, max_width: f32) -> String {
    let raw = path.display().to_string();
    let full = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let font = egui::TextStyle::Body.resolve(ui.style());
    let full_width = ui.fonts(|f| {
        f.layout_no_wrap(full.to_owned(), font, egui::Color32::WHITE)
            .size()
            .x
    });
    if full_width <= max_width.max(0.) {
        full.to_owned()
    } else {
        store::shorten_path(path)
    }
}
fn fit_detail_for_width(
    ui: &egui::Ui,
    detail: &str,
    path: &std::path::Path,
    max_width: f32,
) -> String {
    let font = egui::FontId::proportional(13.);
    let full_width = ui.fonts(|f| {
        f.layout_no_wrap(detail.to_owned(), font, egui::Color32::WHITE)
            .size()
            .x
    });
    if full_width <= max_width.max(0.) {
        detail.to_owned()
    } else {
        let full_path = path.display().to_string();
        let short_path = store::shorten_path(path);
        detail.replace(&full_path, &short_path)
    }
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
fn render_vt_details(
    ui: &mut egui::Ui,
    ctx: &egui::Context,
    vt: &store::VtReport,
    digest: &str,
    scroll_id: impl std::hash::Hash,
    max_engines_height: f32,
) {
    let palette = d::Palette::from_visuals(ui.visuals());
    let warn_color = ui.visuals().warn_fg_color;
    let is_mal = vt.is_flagged();
    let badge_color = if is_mal { palette.accent } else { warn_color };

    ui.horizontal_wrapped(|ui| {
        let stats_text = if vt.suspicious > 0 {
            format!(
                "{} malicious · {} suspicious · {} clean ({} engines)",
                vt.malicious,
                vt.suspicious,
                vt.undetected + vt.harmless,
                vt.total
            )
        } else {
            format!(
                "{} malicious · {} clean ({} engines)",
                vt.malicious,
                vt.undetected + vt.harmless,
                vt.total
            )
        };
        ui.label(RichText::new(stats_text).font(d::bold(13.)).color(badge_color));
    });

    if !vt.threat_label.is_empty() {
        ui.horizontal_wrapped(|ui| {
            d::note(ui, "Threat label:");
            ui.label(RichText::new(&vt.threat_label).font(d::bold(13.)));
        });
    }
    if !vt.categories.is_empty() || !vt.families.is_empty() {
        let mut bits = Vec::new();
        if !vt.categories.is_empty() {
            bits.push(format!("Categories: {}", vt.categories.join(", ")));
        }
        if !vt.families.is_empty() {
            bits.push(format!("Families: {}", vt.families.join(", ")));
        }
        d::note(ui, bits.join(" · "));
    }
    let mut meta = Vec::new();
    if !vt.file_type.is_empty() {
        meta.push(format!("Type: {}", vt.file_type));
    }
    if !vt.meaningful_name.is_empty() {
        meta.push(format!("Known name: {}", vt.meaningful_name));
    }
    if vt.reputation != 0 {
        meta.push(format!("Community score: {}", vt.reputation));
    }
    if vt.last_analysis_date > 0 {
        meta.push(format!("Analyzed: {}", when(vt.last_analysis_date)));
    }
    if !meta.is_empty() {
        d::note(ui, meta.join(" · "));
    }

    if !vt.detections.is_empty() {
        ui.add_space(4.);
        ui.label(
            RichText::new(format!(
                "Flagged by {} security engine{}",
                vt.detections.len(),
                if vt.detections.len() == 1 { "" } else { "s" }
            ))
            .font(d::bold(12.5)),
        );
        egui::Frame::NONE
            .fill(palette.panel)
            .stroke(egui::Stroke::new(1.0_f32, palette.border))
            .corner_radius(8)
            .inner_margin(egui::Margin::symmetric(10, 8))
            .show(ui, |ui| {
                d::stretch(ui);
                egui::ScrollArea::vertical()
                    .id_salt(scroll_id)
                    .max_height(max_engines_height)
                    .show(ui, |ui| {
                        for (i, hit) in vt.detections.iter().enumerate() {
                            if i > 0 {
                                ui.separator();
                            }
                            let hit_color = if hit.category == "malicious" {
                                palette.accent
                            } else {
                                warn_color
                            };
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(&hit.engine).font(d::bold(12.5)));
                                ui.with_layout(
                                    egui::Layout::right_to_left(Align::Center),
                                    |ui| {
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(&hit.result)
                                                    .size(12.5)
                                                    .color(hit_color),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(format!(
                                            "{} ({}): {}",
                                            hit.engine, hit.category, hit.result
                                        ));
                                    },
                                );
                            });
                        }
                    });
            });
    }

    if !digest.is_empty() && digest.len() == 64 {
        ui.add_space(4.);
        ui.horizontal(|ui| {
            let short_hash = format!("SHA-256: {}...{}", &digest[..12], &digest[digest.len() - 8..]);
            ui.label(RichText::new(short_hash).size(11.5).color(palette.muted))
                .on_hover_text(digest);
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                if d::subtle_button(ui, "Open on VirusTotal")
                    .on_hover_text(format!("https://www.virustotal.com/gui/file/{digest}"))
                    .clicked()
                {
                    ctx.open_url(egui::OpenUrl::new_tab(format!(
                        "https://www.virustotal.com/gui/file/{digest}"
                    )));
                }
            });
        });
    }
}
impl App {
    pub fn new(root: PathBuf, config: Config, notice: String, minimize_once: bool) -> Self {
        let (tx, rx) = mpsc::channel();
        let adblock = AdBlockState::new(
            &root,
            &config.adblock_custom_block,
            &config.adblock_custom_allow,
            config.adblock_adguard_upstream,
        );
        let watch_running =
            platform::Instance::present(&platform::Instance::monitor_name(&root));
        match config.adblock_mode {
            AdBlockMode::LocalBlocker if !watch_running => {
                if let Ok(ip) = adblock.start() {
                    thread::spawn(move || {
                        let _ = adblock::apply_windows_dns(AdBlockMode::LocalBlocker, &ip);
                    });
                }
            }
            AdBlockMode::AdGuardDns => {
                thread::spawn(|| {
                    let _ = adblock::apply_windows_dns(AdBlockMode::AdGuardDns, "");
                });
            }
            _ => {}
        }
        let mut s = Self {
            minimize_once,
            selected: Default::default(),
            corners: platform::WindowCorners::default(),
            root,
            config,
            health: Health::default(),
            monitor_live: watch_running,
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
            blocked_ips: vec![],
            blocked_ips_loaded: false,
            adblock,
            adblock_snap: adblock::AdBlockSnapshot::default(),
            adblock_input: String::new(),
            adblock_btn: BlocklistButtonState::Idle,
            review_selected: Default::default(),
            health_check: None,
            startup_items: vec![],
            extensions: vec![],
            startup_loaded: false,
            exploit_events: vec![],
            exploit_running: Default::default(),
            exploit_input: String::new(),
            exploit_allow_input: String::new(),
            exploit_status: String::new(),
            exploit_loaded: false,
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
            vt_popup: None,
            detail_popup: None,
            scan_popup: None,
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
        self.review_selected
            .retain(|id| self.findings.iter().any(|f| f.id() == *id));
        self.vault = store::items(&self.root.join("vault"));
        self.selected
            .retain(|key| self.vault.iter().any(|entry| &entry.key == key));
        self.vault.sort_by_key(|v| std::cmp::Reverse(v.finding.at));
        self.last = store::items::<Report>(&self.root.join("history"))
            .into_iter()
            .max_by_key(|r| r.ended);
        self.net = network::load_snapshot(&self.root);
        self.adblock_snap = adblock::load_snapshot(&self.root);
        self.poll = Instant::now()
    }
    fn effective_adblock(&self) -> adblock::AdBlockSnapshot {
        if self.monitor_live && self.adblock_snap.running {
            self.adblock_snap.clone()
        } else {
            self.adblock.snapshot()
        }
    }
    fn set_pause(&mut self, until: u64) {
        self.config.paused_until = until;
        self.persist();
        self.notice = if until == 0 {
            "Protection resumed.".into()
        } else if until == u64::MAX {
            "Game Mode on until you resume.".into()
        } else {
            let mins = until.saturating_sub(store::now()).div_ceil(60);
            format!("Game Mode on for {mins} minutes.")
        };
        self.failed = false;
    }
    fn health_check_now(&mut self, ctx: &egui::Context) {
        if self.job.is_some() {
            return;
        }
        self.notice.clear();
        self.health_check = None;
        self.job = Some("Health Check".into());
        self.progress = Some((Report::default(), PathBuf::new()));
        self.cancel = Arc::new(AtomicBool::new(false));
        let (root, cancel, tx, ctx) = (
            self.root.clone(),
            self.cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
        let needs_defs = self.update.rules == 0
            || store::now().saturating_sub(self.update.checked) > 86_400;
        let realtime_on = self.config.realtime && !self.config.is_paused();
        thread::spawn(move || {
            let res = (|| -> Result<(bool, String)> {
                if needs_defs {
                    let _ = definitions::update(&root);
                }
                let report = engine::scan(&root, Kind::Quick, vec![], &cancel, |r, p| {
                    let _ = tx.send(Message::Progress(r.clone(), p.into()));
                    ctx.request_repaint();
                })?;
                let review_count = store::items::<Finding>(&root.join("findings")).len();
                let all_good = realtime_on && report.detected == 0 && review_count == 0;
                let msg = if all_good {
                    format!("All good · checked {} files, no threats found.", report.scanned)
                } else if report.detected > 0 || review_count > 0 {
                    format!(
                        "Needs attention · {} item(s) waiting in Findings.",
                        review_count.max(report.detected as usize)
                    )
                } else {
                    "Needs attention · real-time protection is paused.".into()
                };
                Ok((all_good, msg))
            })();
            let _ = tx.send(Message::HealthChecked(res));
            ctx.request_repaint();
        });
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
        if let Some(label) = self.config.pause_label() {
            return (
                "Game Mode active",
                format!("{label} · background scans and popups are silenced."),
            );
        }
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
                || self.config.adblock_mode == AdBlockMode::LocalBlocker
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
            let _ = tx.send(Message::VtScanned(r));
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
                if self.config.is_paused() {
                    if d::primary(ui, "Resume protection").clicked() {
                        self.set_pause(0);
                    }
                } else if ui
                    .add_enabled(
                        self.job.is_none() && self.bg_scan.is_none(),
                        d::primary_button("Health Check"),
                    )
                    .clicked()
                {
                    self.health_check_now(ctx);
                }
                if ui
                    .add_enabled(
                        self.job.is_none() && self.bg_scan.is_none(),
                        egui::Button::new("Quick scan"),
                    )
                    .clicked()
                {
                    self.scan(ctx, Kind::Quick);
                }
                if ui.button("Custom scan").clicked() {
                    self.kind = Kind::Custom;
                    self.page = Page::Scan;
                }
                d::note(ui, "Tip: drop any file or folder here to scan");
            });
            if let Some((ok, summary)) = &self.health_check {
                ui.add_space(4.);
                let color = if *ok {
                    palette.accent
                } else {
                    palette.warning
                };
                ui.label(RichText::new(summary).font(d::bold(13.5)).color(color));
            }
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let mut dirty = false;
            ui.horizontal_wrapped(|ui| {
                dirty |= ui
                    .checkbox(&mut self.config.realtime, "Real-time")
                    .changed();
                dirty |= ui
                    .checkbox(&mut self.config.network_monitor, "Network")
                    .changed();
                ui.separator();
                ui.label(RichText::new("Ad Blocker:").font(d::bold(13.)));
                let mode = self.config.adblock_mode;
                if d::segment(ui, "Off", mode == AdBlockMode::Off) && mode != AdBlockMode::Off {
                    self.set_adblock_mode(AdBlockMode::Off);
                }
                if d::segment(ui, "AdGuard", mode == AdBlockMode::AdGuardDns)
                    && mode != AdBlockMode::AdGuardDns
                {
                    self.set_adblock_mode(AdBlockMode::AdGuardDns);
                }
                if d::segment(ui, "Local", mode == AdBlockMode::LocalBlocker)
                    && mode != AdBlockMode::LocalBlocker
                {
                    self.set_adblock_mode(AdBlockMode::LocalBlocker);
                }
                ui.separator();
                ui.label(RichText::new("Game Mode:").font(d::bold(13.)))
                    .on_hover_text("Silences background scans and popups while gaming");
                if self.config.is_paused() {
                    if ui
                        .small_button("Resume scans")
                        .on_hover_text("Turn background scans and popups back on now")
                        .clicked()
                    {
                        self.set_pause(0);
                    }
                } else {
                    if ui
                        .small_button("Pause 15 min")
                        .on_hover_text("Pause background scans and popups for 15 minutes")
                        .clicked()
                    {
                        self.set_pause(store::now() + 15 * 60);
                    }
                    if ui
                        .small_button("Pause 1 hr")
                        .on_hover_text("Pause background scans and popups for 1 hour")
                        .clicked()
                    {
                        self.set_pause(store::now() + 60 * 60);
                    }
                    if ui
                        .small_button("Pause until resumed")
                        .on_hover_text("Pause background scans and popups until you click Resume")
                        .clicked()
                    {
                        self.set_pause(u64::MAX);
                    }
                }
            });
            if dirty {
                self.persist();
            }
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
                "Network & Blocking",
                self.protection_tab == ProtectionTab::Network,
            ) {
                self.net = network::load_snapshot(&self.root);
                self.blocked_ips = network::list_blocked_ips();
                self.blocked_ips_loaded = true;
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
            if d::segment(
                ui,
                "Exploit Guard",
                self.protection_tab == ProtectionTab::ExploitGuard,
            ) {
                self.exploit_loaded = false;
                self.protection_tab = ProtectionTab::ExploitGuard;
            }
        });
        ui.add_space(4.);
        match self.protection_tab {
            ProtectionTab::Realtime => self.protection_realtime(ui),
            ProtectionTab::Network => self.protection_network(ui),
            ProtectionTab::Startup => self.protection_startup(ui),
            ProtectionTab::ExploitGuard => self.protection_exploit_guard(ui),
        }
    }
    fn refresh_exploit_guard(&mut self) {
        self.exploit_events = exploit_guard::load_events(&self.root);
        let procs = monitor::running_process_names();
        self.exploit_running =
            exploit_guard::running_protected_names(&procs, &self.config.exploit_guard_apps);
        self.exploit_loaded = true;
    }
    fn protection_exploit_guard(&mut self, ui: &mut egui::Ui) {
        if !self.exploit_loaded {
            self.refresh_exploit_guard();
        }
        let palette = d::Palette::from_visuals(ui.visuals());
        let mut dirty = false;

        // 1. Simple Status & Mode Card
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            ui.horizontal(|ui| {
                let (icon_rect, _) =
                    ui.allocate_exact_size(egui::vec2(26., 26.), egui::Sense::hover());
                let active_color = if self.config.exploit_guard {
                    palette.accent
                } else {
                    palette.muted
                };
                d::glyph(
                    ui.painter(),
                    icon_rect.center(),
                    22.,
                    Icon::Shield,
                    active_color,
                );
                ui.vertical(|ui| {
                    ui.label(
                        RichText::new(if !self.config.exploit_guard {
                            "Exploit Guard: Off"
                        } else if self.config.exploit_guard_whitelist_mode {
                            "Exploit Guard: Strict Mode"
                        } else {
                            "Exploit Guard: Standard Mode"
                        })
                        .font(d::bold(15.5)),
                    );
                    d::note(
                        ui,
                        format!(
                            "{} programs protected · {} running now · {} blocked",
                            self.config.exploit_guard_apps.len(),
                            self.exploit_running.len(),
                            self.exploit_events.len()
                        ),
                    );
                });
            });

            ui.add_space(6.);
            let is_off = !self.config.exploit_guard;
            let is_strict = self.config.exploit_guard && self.config.exploit_guard_whitelist_mode;
            let is_standard = self.config.exploit_guard && !is_strict;
            ui.horizontal(|ui| {
                if d::segment(ui, "Off", is_off) && !is_off {
                    self.config.exploit_guard = false;
                    self.config.exploit_guard_whitelist_mode = false;
                    dirty = true;
                }
                if d::segment(ui, "Standard", is_standard) && !is_standard {
                    self.config.exploit_guard = true;
                    self.config.exploit_guard_strict_drop = true;
                    self.config.exploit_guard_whitelist_mode = false;
                    dirty = true;
                }
                if d::segment(ui, "Strict", is_strict) && !is_strict {
                    self.config.exploit_guard = true;
                    self.config.exploit_guard_strict_drop = true;
                    self.config.exploit_guard_whitelist_mode = true;
                    dirty = true;
                }
            });

            ui.add_space(6.);
            if is_off {
                d::note(
                    ui,
                    "All programs can open Terminal, PowerShell, and scripts normally.",
                );
            } else if is_strict {
                d::note(
                    ui,
                    "Blocked for listed apps: Terminal, PowerShell, Command Prompt, scripts, and system tools.",
                );
                d::note(
                    ui,
                    "Strict rule: Listed games can ONLY open Approved Helpers below. Any app not in the list can still use Terminal and PowerShell normally.",
                );
            } else {
                d::note(
                    ui,
                    "Blocked for listed apps: Terminal, PowerShell, Command Prompt, scripts, and system tools (games are also blocked from running Temp/Downloads files).",
                );
                d::note(
                    ui,
                    "Allowed: Normal launchers, anti-cheat, and any program NOT in the list below can still use Terminal and PowerShell normally.",
                );
            }
        });

        ui.add_space(6.);

        // 2. Protected Programs List (clear per-app permission badges)
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(
                ui,
                &format!(
                    "Protected programs ({})",
                    self.config.exploit_guard_apps.len()
                ),
            );
            d::note(
                ui,
                "Apps in this list are blocked from opening Terminal or PowerShell. Remove an app here if you want it to be allowed.",
            );
            ui.add_space(4.);
            ui.horizontal(|ui| {
                let resp = ui.add(
                    egui::TextEdit::singleline(&mut self.exploit_input)
                        .hint_text("Type app name (e.g. GTA5.exe)")
                        .desired_width(220.),
                );
                let enter = resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.button("Add").clicked() || enter) && !self.exploit_input.trim().is_empty() {
                    if let Some(norm) = exploit_guard::normalize_exe_name(&self.exploit_input) {
                        if !self
                            .config
                            .exploit_guard_apps
                            .iter()
                            .any(|a| a.eq_ignore_ascii_case(&norm))
                        {
                            self.config.exploit_guard_apps.push(norm);
                            dirty = true;
                        }
                        self.exploit_input.clear();
                        self.exploit_loaded = false;
                    }
                }
                if ui.button("Browse").clicked() {
                    if let Some(file) = rfd::FileDialog::new()
                        .add_filter("Programs", &["exe"])
                        .pick_file()
                    {
                        if let Some(norm) =
                            exploit_guard::normalize_exe_name(&file.to_string_lossy())
                        {
                            if !self
                                .config
                                .exploit_guard_apps
                                .iter()
                                .any(|a| a.eq_ignore_ascii_case(&norm))
                            {
                                self.config.exploit_guard_apps.push(norm);
                                dirty = true;
                                self.exploit_loaded = false;
                            }
                        }
                    }
                }
            });
            ui.add_space(4.);
            let mut remove_idx = None;
            for (i, app_name) in self.config.exploit_guard_apps.iter().enumerate() {
                let running = self
                    .exploit_running
                    .contains(&app_name.to_ascii_lowercase());
                let browser = exploit_guard::is_browser_app(app_name);
                if i > 0 {
                    ui.separator();
                }
                ui.horizontal(|ui| {
                    ui.label(RichText::new(app_name).font(d::bold(13.)));
                    if running {
                        ui.label(RichText::new("● Running").size(12.).color(palette.accent));
                    }
                    let (badge, badge_color) = if !self.config.exploit_guard {
                        ("Terminal & PowerShell: Allowed (Off)", palette.muted)
                    } else if browser {
                        ("Terminal & PowerShell: Blocked", ui.visuals().warn_fg_color)
                    } else if self.config.exploit_guard_whitelist_mode {
                        (
                            "Terminal & PowerShell: Blocked (Helpers only)",
                            ui.visuals().error_fg_color,
                        )
                    } else {
                        (
                            "Terminal, PowerShell & Temp: Blocked",
                            ui.visuals().warn_fg_color,
                        )
                    };
                    ui.label(RichText::new(badge).size(12.).color(badge_color));
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if ui.small_button("Allow / Remove").clicked() {
                            remove_idx = Some(i);
                        }
                    });
                });
            }
            if let Some(i) = remove_idx {
                self.config.exploit_guard_apps.remove(i);
                dirty = true;
                self.exploit_loaded = false;
            }
        });

        // 3. Approved Game Helpers (only shown when Strict mode is active)
        if self.config.exploit_guard && self.config.exploit_guard_whitelist_mode {
            ui.add_space(6.);
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                egui::CollapsingHeader::new(
                    RichText::new(format!(
                        "Approved game helpers ({})",
                        self.config.exploit_guard_allowed_children.len()
                    ))
                    .font(d::bold(15.)),
                )
                .id_salt("exploit_guard_allowed_v1")
                .default_open(false)
                .show(ui, |ui| {
                    d::note(
                        ui,
                        "In Strict mode, protected games are allowed to open ONLY these helpers (launchers & anti-cheat).",
                    );
                    ui.add_space(4.);
                    ui.horizontal(|ui| {
                        let resp = ui.add(
                            egui::TextEdit::singleline(&mut self.exploit_allow_input)
                                .hint_text("Add helper (e.g. BEService_x64.exe)")
                                .desired_width(220.),
                        );
                        let enter =
                            resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                        if (ui.button("Add").clicked() || enter)
                            && !self.exploit_allow_input.trim().is_empty()
                        {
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
                                    dirty = true;
                                }
                                self.exploit_allow_input.clear();
                            }
                        }
                    });
                    ui.add_space(4.);
                    let mut remove_allow_idx = None;
                    for (i, helper) in self
                        .config
                        .exploit_guard_allowed_children
                        .iter()
                        .enumerate()
                    {
                        if i > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(helper).font(d::bold(13.)));
                            ui.label(RichText::new("Allowed").size(12.).color(palette.accent));
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                if ui.small_button("Remove").clicked() {
                                    remove_allow_idx = Some(i);
                                }
                            });
                        });
                    }
                    if let Some(i) = remove_allow_idx {
                        self.config.exploit_guard_allowed_children.remove(i);
                        dirty = true;
                    }
                });
            });
        }

        ui.add_space(6.);

        // 4. Blocked Attempts & Advanced (collapsed by default)
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            egui::CollapsingHeader::new(
                RichText::new(format!(
                    "Blocked attempts ({})",
                    self.exploit_events.len()
                ))
                .font(d::bold(15.)),
            )
            .id_salt("exploit_guard_events_v1")
            .default_open(false)
            .show(ui, |ui| {
                if self.exploit_events.is_empty() {
                    d::note(ui, "No blocked attempts yet.");
                } else {
                    if ui.small_button("Clear log").clicked() {
                        let _ = exploit_guard::clear_events(&self.root);
                        self.exploit_events.clear();
                    }
                    ui.add_space(4.);
                    for (i, ev) in self.exploit_events.iter().enumerate() {
                        if i > 0 {
                            ui.separator();
                        }
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format!("{} → {}", ev.parent_name, ev.child_name))
                                    .font(d::bold(13.)),
                            );
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(if ev.terminated {
                                        "Stopped"
                                    } else {
                                        "Detected"
                                    })
                                    .size(12.)
                                    .color(palette.accent),
                                );
                                d::note(ui, when(ev.at));
                            });
                        });
                        d::note(ui, &ev.reason);
                    }
                }
            });
            ui.add_space(4.);
            egui::CollapsingHeader::new("Advanced options")
                .id_salt("exploit_guard_advanced_v1")
                .default_open(false)
                .show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.button("Apply Windows memory hardening").clicked() {
                            match exploit_guard::apply_windows_hardening(
                                &self.config.exploit_guard_apps,
                            ) {
                                Ok(n) => {
                                    self.exploit_status = format!(
                                        "Applied Windows memory protection to {n} apps."
                                    );
                                }
                                Err(e) => {
                                    self.exploit_status = e.to_string();
                                }
                            }
                        }
                        if ui.button("Reset hardening").clicked() {
                            match exploit_guard::reset_windows_hardening(
                                &self.config.exploit_guard_apps,
                            ) {
                                Ok(n) => {
                                    self.exploit_status = format!(
                                        "Reset Windows memory protection on {n} apps."
                                    );
                                }
                                Err(e) => {
                                    self.exploit_status = e.to_string();
                                }
                            }
                        }
                        if ui.button("Restore default lists").clicked() {
                            self.config.exploit_guard_apps =
                                exploit_guard::default_protected_apps();
                            self.config.exploit_guard_allowed_children =
                                exploit_guard::default_allowed_children();
                            dirty = true;
                            self.exploit_loaded = false;
                        }
                    });
                    if !self.exploit_status.is_empty() {
                        ui.add_space(3.);
                        d::note(ui, &self.exploit_status);
                    }
                });
        });

        if dirty {
            self.persist();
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
            .id_salt("watched_folders_v2")
            .default_open(false)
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
            .id_salt("allowlist_section_v2")
            .default_open(false)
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
        if !self.blocked_ips_loaded {
            self.blocked_ips = network::list_blocked_ips();
            self.blocked_ips_loaded = true;
        }
        let mode = self.config.adblock_mode;
        let mut net_dirty = false;

        // 1. Controls card (Ad & tracker blocking + connection monitor)
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "System-wide ad and tracker blocking");
            ui.add_space(4.);
            ui.horizontal(|ui| {
                if d::segment(ui, "Off", mode == AdBlockMode::Off) && mode != AdBlockMode::Off {
                    self.set_adblock_mode(AdBlockMode::Off);
                }
                if d::segment(ui, "AdGuard DNS", mode == AdBlockMode::AdGuardDns)
                    && mode != AdBlockMode::AdGuardDns
                {
                    self.set_adblock_mode(AdBlockMode::AdGuardDns);
                }
                if d::segment(ui, "Local Blocker", mode == AdBlockMode::LocalBlocker)
                    && mode != AdBlockMode::LocalBlocker
                {
                    self.set_adblock_mode(AdBlockMode::LocalBlocker);
                }
            });
            if self.config.adblock_mode == AdBlockMode::LocalBlocker {
                ui.add_space(4.);
                let mut up = self.config.adblock_adguard_upstream;
                if ui.checkbox(&mut up, "Use AdGuard DNS upstream").changed() {
                    self.config.adblock_adguard_upstream = up;
                    self.adblock
                        .use_adguard_upstream
                        .store(up, Ordering::Relaxed);
                    self.persist();
                }
            }
            let snap = self.effective_adblock();
            let blocked = snap.blocked;
            let rules = snap.rules;
            let status = match self.config.adblock_mode {
                AdBlockMode::Off => "Automatic Windows DNS".to_string(),
                AdBlockMode::AdGuardDns => format!(
                    "AdGuard DNS ({} / {})",
                    adblock::ADGUARD_PRIMARY,
                    adblock::ADGUARD_SECONDARY
                ),
                AdBlockMode::LocalBlocker => {
                    if snap.running {
                        snap.status
                    } else {
                        "Starting in background...".to_string()
                    }
                }
            };
            ui.add_space(2.);
            d::note(
                ui,
                format!("{status} · {rules} rules · {blocked} blocked this session"),
            );
            ui.add_space(4.);
            let busy = matches!(
                self.adblock_btn,
                BlocklistButtonState::Checking | BlocklistButtonState::Updating
            );
            let label = match self.adblock_btn {
                BlocklistButtonState::Idle => "Check for blocklist updates",
                BlocklistButtonState::Checking => "Checking for blocklist updates...",
                BlocklistButtonState::UpdateAvailable => "Update blocklist",
                BlocklistButtonState::Updating => "Updating blocklist...",
                BlocklistButtonState::NoUpdates => "Check for updates again",
            };
            ui.horizontal(|ui| {
                if ui.add_enabled(!busy, egui::Button::new(label)).clicked() {
                    let root = self.root.clone();
                    let tx = self.tx.clone();
                    if self.adblock_btn == BlocklistButtonState::UpdateAvailable {
                        self.adblock_btn = BlocklistButtonState::Updating;
                        let state = Arc::clone(&self.adblock);
                        let cb = self.config.adblock_custom_block.clone();
                        let ca = self.config.adblock_custom_allow.clone();
                        thread::spawn(move || {
                            let res = adblock::update_blocklist(&root).map(|count| {
                                state.reload_rules(&root, &cb, &ca);
                                format!("Updated community ad blocklist ({count} domains).")
                            });
                            let _ = tx.send(Message::BlocklistUpdated(res));
                        });
                    } else {
                        self.adblock_btn = BlocklistButtonState::Checking;
                        thread::spawn(move || {
                            let res = adblock::check_blocklist_updates(&root);
                            let _ = tx.send(Message::BlocklistChecked(res));
                        });
                    }
                }
                if self.adblock_btn == BlocklistButtonState::NoUpdates {
                    d::note(ui, "No updates found");
                }
            });
            ui.add_space(4.);
            ui.separator();
            ui.add_space(2.);
            ui.horizontal(|ui| {
                net_dirty |= ui
                    .checkbox(
                        &mut self.config.network_monitor,
                        "Monitor outgoing app connections",
                    )
                    .changed();
                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.net = network::load_snapshot(&self.root);
                        self.blocked_ips = network::list_blocked_ips();
                        self.blocked_ips_loaded = true;
                    }
                });
            });
        });
        if net_dirty {
            self.persist();
        }

        // 2. Unified Block & Allow Lists card (all collapsible, default collapsed)
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            d::heading(ui, "Block & allow lists");
            ui.horizontal(|ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut self.adblock_input)
                        .hint_text("example.com")
                        .desired_width(220.),
                );
                if ui.button("Block").clicked() {
                    if let Some(d_clean) = adblock::normalize_domain(&self.adblock_input) {
                        if !self.config.adblock_custom_block.contains(&d_clean) {
                            self.config.adblock_custom_block.push(d_clean);
                        }
                        self.adblock_input.clear();
                        self.adblock.reload_rules(
                            &self.root,
                            &self.config.adblock_custom_block,
                            &self.config.adblock_custom_allow,
                        );
                        self.persist();
                    }
                }
                if ui.button("Allow").clicked() {
                    if let Some(d_clean) = adblock::normalize_domain(&self.adblock_input) {
                        if !self.config.adblock_custom_allow.contains(&d_clean) {
                            self.config.adblock_custom_allow.push(d_clean);
                        }
                        self.adblock_input.clear();
                        self.adblock.reload_rules(
                            &self.root,
                            &self.config.adblock_custom_block,
                            &self.config.adblock_custom_allow,
                        );
                        self.persist();
                    }
                }
            });
            ui.add_space(4.);

            // Blocked websites (collapsed by default)
            let blocked_sites_count = self.config.adblock_custom_block.len();
            egui::CollapsingHeader::new(format!("Blocked websites ({blocked_sites_count})"))
                .id_salt("net_blocked_websites")
                .default_open(false)
                .show(ui, |ui| {
                    if self.config.adblock_custom_block.is_empty() {
                        d::note(ui, "No custom blocked websites.");
                    } else {
                        let mut remove_idx = None;
                        for (i, item) in self.config.adblock_custom_block.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(item);
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Remove").clicked() {
                                        remove_idx = Some(i);
                                    }
                                });
                            });
                        }
                        if let Some(i) = remove_idx {
                            self.config.adblock_custom_block.remove(i);
                            self.adblock.reload_rules(
                                &self.root,
                                &self.config.adblock_custom_block,
                                &self.config.adblock_custom_allow,
                            );
                            self.persist();
                        }
                    }
                });

            // Allowed websites (collapsed by default)
            let allowed_sites_count = self.config.adblock_custom_allow.len();
            egui::CollapsingHeader::new(format!("Allowed websites ({allowed_sites_count})"))
                .id_salt("net_allowed_websites")
                .default_open(false)
                .show(ui, |ui| {
                    if self.config.adblock_custom_allow.is_empty() {
                        d::note(ui, "No custom allowed websites.");
                    } else {
                        let mut remove_idx = None;
                        for (i, item) in self.config.adblock_custom_allow.iter().enumerate() {
                            ui.horizontal(|ui| {
                                ui.label(item);
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Remove").clicked() {
                                        remove_idx = Some(i);
                                    }
                                });
                            });
                        }
                        if let Some(i) = remove_idx {
                            self.config.adblock_custom_allow.remove(i);
                            self.adblock.reload_rules(
                                &self.root,
                                &self.config.adblock_custom_block,
                                &self.config.adblock_custom_allow,
                            );
                            self.persist();
                        }
                    }
                });

            // Blocked IPs (collapsed by default)
            let blocked_ip_count = self.blocked_ips.len();
            egui::CollapsingHeader::new(format!("Blocked IPs ({blocked_ip_count})"))
                .id_salt("net_blocked_ips")
                .default_open(false)
                .show(ui, |ui| {
                    if self.blocked_ips.is_empty() {
                        d::note(ui, "No IPs are currently blocked.");
                    } else {
                        let mut unblock_target: Option<String> = None;
                        for ip in &self.blocked_ips {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new(ip).font(d::bold(13.)));
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Unblock").clicked() {
                                        unblock_target = Some(ip.clone());
                                    }
                                });
                            });
                        }
                        if let Some(ip) = unblock_target {
                            let res = network::unblock_ip(&ip);
                            self.feedback(res);
                            self.blocked_ips = network::list_blocked_ips();
                        }
                    }
                });

            // Recently blocked domains (collapsed by default)
            let recent = self.effective_adblock().recent;
            egui::CollapsingHeader::new(format!("Recently blocked ({})", recent.len()))
                .id_salt("net_recently_blocked")
                .default_open(false)
                .show(ui, |ui| {
                    if recent.is_empty() {
                        d::note(ui, "No domains blocked yet in this session.");
                    } else {
                        let mut allow_domain = None;
                        for ev in recent {
                            ui.horizontal(|ui| {
                                ui.label(&ev.domain);
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if ui.small_button("Allow").clicked() {
                                        allow_domain = Some(ev.domain.clone());
                                    }
                                    d::note(ui, when(ev.at));
                                });
                            });
                        }
                        if let Some(dom) = allow_domain {
                            if !self.config.adblock_custom_allow.contains(&dom) {
                                self.config.adblock_custom_allow.push(dom);
                                self.adblock.reload_rules(
                                    &self.root,
                                    &self.config.adblock_custom_block,
                                    &self.config.adblock_custom_allow,
                                );
                                self.persist();
                            }
                        }
                    }
                });
        });

        // 3. Active connections card (collapsible, collapsed by default)
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let conn_count = self.net.connections.len();
            egui::CollapsingHeader::new(
                RichText::new(format!("Active connections ({conn_count})")).font(d::bold(15.)),
            )
            .id_salt("net_active_connections")
            .default_open(false)
            .show(ui, |ui| {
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
                                self.blocked_ips = network::list_blocked_ips();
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
        });
    }
    fn set_adblock_mode(&mut self, mode: AdBlockMode) {
        match mode {
            AdBlockMode::LocalBlocker => {
                if self.monitor_live {
                    self.adblock.stop();
                    self.config.adblock_mode = AdBlockMode::LocalBlocker;
                    self.persist();
                    self.feedback(Ok(
                        "Local Blocker enabled in background (stays on when window closes)."
                            .into(),
                    ));
                    return;
                }
                let local_ip = match self.adblock.start() {
                    Ok(ip) => ip,
                    Err(err) => {
                        self.feedback(Err(err));
                        return;
                    }
                };
                match adblock::apply_windows_dns(AdBlockMode::LocalBlocker, &local_ip) {
                    Ok(msg) => {
                        self.config.adblock_mode = AdBlockMode::LocalBlocker;
                        self.persist();
                        self.feedback(Ok(msg));
                    }
                    Err(err) => {
                        self.adblock.stop();
                        self.feedback(Err(err));
                    }
                }
            }
            AdBlockMode::AdGuardDns => {
                self.adblock.stop();
                match adblock::apply_windows_dns(AdBlockMode::AdGuardDns, "") {
                    Ok(msg) => {
                        self.config.adblock_mode = AdBlockMode::AdGuardDns;
                        self.persist();
                        self.feedback(Ok(msg));
                    }
                    Err(err) => self.feedback(Err(err)),
                }
            }
            AdBlockMode::Off => {
                self.adblock.stop();
                match adblock::apply_windows_dns(AdBlockMode::Off, "") {
                    Ok(msg) => {
                        self.config.adblock_mode = AdBlockMode::Off;
                        self.persist();
                        self.feedback(Ok(msg));
                    }
                    Err(err) => self.feedback(Err(err)),
                }
            }
        }
    }
    fn protection_startup(&mut self, ui: &mut egui::Ui) {
        if !self.startup_loaded {
            self.startup_items = startup::list_startup_items();
            self.extensions = startup::list_browser_extensions();
            self.startup_loaded = true;
        }
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let count = self.startup_items.len();
            egui::CollapsingHeader::new(
                RichText::new(format!("Startup programs ({count})")).font(d::bold(15.)),
            )
            .id_salt("startup_programs_section")
            .default_open(false)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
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
        });
        ui.add_space(6.);
        d::card(ui).show(ui, |ui| {
            d::stretch(ui);
            let ext_count = self.extensions.len();
            egui::CollapsingHeader::new(
                RichText::new(format!("Browser extensions ({ext_count})")).font(d::bold(15.)),
            )
            .id_salt("browser_extensions_section")
            .default_open(false)
            .show(ui, |ui| {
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
        });
    }
    fn remove_finding(&mut self, finding: &Finding) {
        let result = finding.remove(&self.root).map(|()| "Finding removed.".into());
        self.refresh();
        self.feedback(result);
    }
    fn clear_findings(&mut self) {
        let items: Vec<_> = self.findings.clone();
        let mut errors = 0usize;
        for f in &items {
            if f.remove(&self.root).is_err() {
                errors += 1;
            }
        }
        self.refresh();
        if errors > 0 {
            self.feedback(Err(anyhow::anyhow!(
                "Could not remove {errors} finding(s)."
            )));
        } else {
            self.feedback(Ok("Cleared all findings.".into()));
        }
    }
    fn whitelist_directory(&mut self, dir: PathBuf) {
        if !store::path_allowed(&self.config.allowlist, &dir) {
            self.config.allowlist.push(dir.clone());
        }
        let matching: Vec<_> = self
            .findings
            .iter()
            .filter(|f| store::path_matches_entry(&f.path, &dir))
            .cloned()
            .collect();
        for f in &matching {
            let _ = f.remove(&self.root);
        }
        self.persist();
        self.refresh();
        if !self.failed {
            self.notice = format!("Whitelisted {}.", store::shorten_path(&dir));
        }
    }
    fn remove_whitelist_entry(&mut self, index: usize) {
        if index < self.config.allowlist.len() {
            let removed = self.config.allowlist.remove(index);
            self.persist();
            if !self.failed {
                self.notice = format!("Removed {} from whitelist.", store::shorten_path(&removed));
            }
        }
    }
    fn scan_all_findings(&mut self, ctx: &egui::Context) {
        if self.job.is_some() {
            return;
        }
        if self.findings.is_empty() && self.vault.is_empty() {
            self.feedback(Ok("No findings or quarantined files to scan.".into()));
            return;
        }
        if self.update.rules == 0 {
            self.page = Page::Settings;
            self.failed = true;
            self.notice = "Download threat definitions before starting a scan.".into();
            return;
        }
        self.notice.clear();
        self.scan_popup = None;
        self.job = Some("Scanning findings".into());
        self.progress = Some((
            Report {
                kind: "Scanning findings".into(),
                ..Default::default()
            },
            PathBuf::new(),
        ));
        self.cancel = Arc::new(AtomicBool::new(false));
        let review_items = self.findings.clone();
        let vault_items = self.vault.clone();
        let (root, cancel, tx, ctx) = (
            self.root.clone(),
            self.cancel.clone(),
            self.tx.clone(),
            ctx.clone(),
        );
        thread::spawn(move || {
            let outcome = (|| -> Result<FindingsScanSummary> {
                let engine = engine::Engine::open(&root)?;
                let mut report = Report {
                    kind: "Scanning findings".into(),
                    at: store::now(),
                    ..Default::default()
                };
                let mut items = Vec::new();
                let mut last_send = Instant::now() - Duration::from_secs(1);

                for f in review_items {
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                        break;
                    }
                    let mut threats = Vec::new();
                    let mut file_digest = None;
                    let mut checked_here = 0u64;

                    if f.path.is_file() {
                        if last_send.elapsed() >= Duration::from_millis(80) {
                            let _ = tx.send(Message::Progress(report.clone(), f.path.clone()));
                            ctx.request_repaint();
                            last_send = Instant::now();
                        }
                        match engine.file_with_digest(&f.path, "Findings scan", &cancel) {
                            Ok((hit, digest, limited)) => {
                                checked_here += 1;
                                report.scanned += 1;
                                if limited {
                                    report.limited += 1;
                                }
                                file_digest = Some(digest);
                                if let Some(h) = hit {
                                    report.detected += 1;
                                    threats.push(h);
                                }
                            }
                            Err(_) if cancel.load(Ordering::Relaxed) => {
                                report.cancelled = true;
                                break;
                            }
                            Err(_) => {
                                report.skipped += 1;
                            }
                        }
                    } else if f.path.is_dir() {
                        let walker = walkdir::WalkDir::new(&f.path)
                            .follow_root_links(false)
                            .follow_links(false)
                            .into_iter()
                            .filter_entry(|e| {
                                !e.path().starts_with(&root)
                                    && std::fs::symlink_metadata(e.path())
                                        .is_ok_and(|m| !platform::reparse(&m))
                            });
                        for entry in walker {
                            if cancel.load(Ordering::Relaxed) {
                                report.cancelled = true;
                                break;
                            }
                            let Ok(entry) = entry else {
                                report.skipped += 1;
                                continue;
                            };
                            if !entry.file_type().is_file() {
                                continue;
                            }
                            if last_send.elapsed() >= Duration::from_millis(80) {
                                let _ = tx.send(Message::Progress(
                                    report.clone(),
                                    entry.path().to_path_buf(),
                                ));
                                ctx.request_repaint();
                                last_send = Instant::now();
                            }
                            match engine.file_with_digest(entry.path(), "Findings scan", &cancel) {
                                Ok((hit, _, limited)) => {
                                    checked_here += 1;
                                    report.scanned += 1;
                                    if limited {
                                        report.limited += 1;
                                    }
                                    if let Some(h) = hit {
                                        report.detected += 1;
                                        threats.push(h);
                                    }
                                }
                                Err(_) if cancel.load(Ordering::Relaxed) => {
                                    report.cancelled = true;
                                    break;
                                }
                                Err(_) => {
                                    report.skipped += 1;
                                }
                            }
                        }
                    } else {
                        report.skipped += 1;
                    }

                    items.push(FindingsScanItem {
                        path: f.path.clone(),
                        file_digest,
                        threats,
                        files_checked: checked_here,
                        source: ScannedSource::Review(f),
                        selected: true,
                    });
                    if report.cancelled {
                        break;
                    }
                }

                for e in vault_items {
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                        break;
                    }
                    if last_send.elapsed() >= Duration::from_millis(80) {
                        let _ = tx.send(Message::Progress(report.clone(), e.finding.path.clone()));
                        ctx.request_repaint();
                        last_send = Instant::now();
                    }
                    let mut threats = Vec::new();
                    let mut checked_here = 0u64;
                    match vault::read_decrypted(&root, &e, engine::CONTENT) {
                        Ok((raw, digest)) => {
                            match engine.scan_bytes(
                                &e.finding.path,
                                raw.as_deref(),
                                &digest,
                                "Findings scan",
                                &cancel,
                            ) {
                                Ok(hit) => {
                                    checked_here += 1;
                                    report.scanned += 1;
                                    if let Some(h) = hit {
                                        report.detected += 1;
                                        threats.push(h);
                                    }
                                }
                                Err(_) if cancel.load(Ordering::Relaxed) => {
                                    report.cancelled = true;
                                    break;
                                }
                                Err(_) => {
                                    report.skipped += 1;
                                }
                            }
                        }
                        Err(_) => {
                            report.skipped += 1;
                        }
                    }
                    items.push(FindingsScanItem {
                        path: e.finding.path.clone(),
                        file_digest: Some(e.finding.digest.clone()),
                        threats,
                        files_checked: checked_here,
                        source: ScannedSource::Vault(e),
                        selected: true,
                    });
                }

                Ok(FindingsScanSummary {
                    items,
                    files_checked: report.scanned,
                    threats_found: report.detected,
                    skipped: report.skipped,
                    cancelled: report.cancelled,
                    expanded: false,
                    layout_epoch: 0,
                })
            })();
            let _ = tx.send(Message::FindingsScanned(outcome));
            ctx.request_repaint();
        });
    }
    fn apply_findings_popup_action(
        &mut self,
        ctx: &egui::Context,
        action: FindingsPopupAction,
        items: Vec<FindingsScanItem>,
    ) {
        let chosen: Vec<_> = items.into_iter().filter(|i| i.selected).collect();
        if chosen.is_empty() {
            return;
        }
        match action {
            FindingsPopupAction::Whitelist => {
                let mut added_dirs: Vec<PathBuf> = Vec::new();
                let mut vault_to_restore: Vec<Entry> = Vec::new();
                for item in &chosen {
                    let dir = match &item.source {
                        ScannedSource::Review(f) => finding_directory(f),
                        ScannedSource::Vault(e) => {
                            vault_to_restore.push(e.clone());
                            e.finding
                                .path
                                .parent()
                                .map(|p| p.to_path_buf())
                                .unwrap_or_else(|| e.finding.path.clone())
                        }
                    };
                    if !store::path_allowed(&self.config.allowlist, &dir) {
                        self.config.allowlist.push(dir.clone());
                    }
                    added_dirs.push(dir);
                }
                let matching: Vec<_> = self
                    .findings
                    .iter()
                    .filter(|f| {
                        added_dirs
                            .iter()
                            .any(|dir| store::path_matches_entry(&f.path, dir))
                    })
                    .cloned()
                    .collect();
                for f in &matching {
                    let _ = f.remove(&self.root);
                }
                self.persist();
                self.refresh();
                if vault_to_restore.is_empty() {
                    if !self.failed {
                        self.notice =
                            format!("Whitelisted {} selected item(s).", chosen.len());
                    }
                } else {
                    let root = self.root.clone();
                    let total = chosen.len();
                    self.task(ctx, "Whitelisting", move || {
                        let mut restored = 0usize;
                        let mut errors = Vec::new();
                        for e in vault_to_restore {
                            match vault::resolve(&root, &e, true) {
                                Ok(()) => restored += 1,
                                Err(err) => {
                                    errors.push(format!("{}: {err}", e.finding.path.display()))
                                }
                            }
                        }
                        if let Some(first) = errors.first() {
                            anyhow::bail!(
                                "Whitelisted {total} item(s); restored {restored}, {} failed. {first}",
                                errors.len()
                            );
                        }
                        Ok(format!(
                            "Whitelisted {total} item(s) and restored {restored} quarantined file(s)."
                        ))
                    });
                }
            }
            FindingsPopupAction::Restore => {
                let mut review_cleared = 0usize;
                let mut vault_to_restore: Vec<Entry> = Vec::new();
                for item in chosen {
                    match item.source {
                        ScannedSource::Review(f) => {
                            if f.remove(&self.root).is_ok() {
                                review_cleared += 1;
                            }
                        }
                        ScannedSource::Vault(e) => vault_to_restore.push(e),
                    }
                }
                self.refresh();
                if vault_to_restore.is_empty() {
                    self.feedback(Ok(format!(
                        "Kept and cleared {review_cleared} finding(s)."
                    )));
                } else {
                    let root = self.root.clone();
                    self.task(ctx, "Restoring", move || {
                        let mut restored = 0usize;
                        let mut errors = Vec::new();
                        for e in vault_to_restore {
                            match vault::resolve(&root, &e, true) {
                                Ok(()) => restored += 1,
                                Err(err) => {
                                    errors.push(format!("{}: {err}", e.finding.path.display()))
                                }
                            }
                        }
                        if let Some(first) = errors.first() {
                            anyhow::bail!(
                                "Restored {restored} file(s); {} failed. {first}",
                                errors.len()
                            );
                        }
                        if review_cleared > 0 {
                            Ok(format!(
                                "Restored {restored} quarantined file(s) and cleared {review_cleared} finding(s)."
                            ))
                        } else {
                            Ok(format!("Restored {restored} file(s)."))
                        }
                    });
                }
            }
            FindingsPopupAction::Quarantine => {
                let root = self.root.clone();
                self.task(ctx, "Quarantining", move || {
                    let mut quarantined = 0usize;
                    let mut already_in_vault = 0usize;
                    let mut skipped_dirs = 0usize;
                    let mut errors = Vec::new();
                    for item in chosen {
                        match item.source {
                            ScannedSource::Vault(_) => {
                                already_in_vault += 1;
                            }
                            ScannedSource::Review(f) => {
                                if !item.threats.is_empty() {
                                    let mut all_ok = true;
                                    for hit in item.threats {
                                        match vault::isolate(&root, &hit) {
                                            Ok(()) => quarantined += 1,
                                            Err(err) => {
                                                all_ok = false;
                                                errors.push(format!(
                                                    "{}: {err}",
                                                    hit.path.display()
                                                ));
                                            }
                                        }
                                    }
                                    if all_ok {
                                        let _ = f.remove(&root);
                                    }
                                } else if f.path.is_file() {
                                    let mut hit = f.clone();
                                    if let Some(digest) = item.file_digest {
                                        hit.digest = digest;
                                    }
                                    match vault::isolate(&root, &hit) {
                                        Ok(()) => {
                                            let _ = f.remove(&root);
                                            quarantined += 1;
                                        }
                                        Err(err) => {
                                            errors.push(format!("{}: {err}", f.path.display()));
                                        }
                                    }
                                } else {
                                    skipped_dirs += 1;
                                }
                            }
                        }
                    }
                    if let Some(first) = errors.first() {
                        anyhow::bail!(
                            "Quarantined {quarantined} file(s); {} failed. {first}",
                            errors.len()
                        );
                    }
                    let mut parts = Vec::new();
                    if quarantined > 0 {
                        parts.push(format!("Quarantined {quarantined} file(s)"));
                    }
                    if already_in_vault > 0 {
                        parts.push(format!("kept {already_in_vault} in quarantine"));
                    }
                    if skipped_dirs > 0 {
                        parts.push(format!(
                            "skipped {skipped_dirs} clean folder(s) with no threats"
                        ));
                    }
                    if parts.is_empty() {
                        Ok("No files to quarantine.".into())
                    } else {
                        Ok(format!("{}.", parts.join(", ")))
                    }
                });
            }
        }
    }
    fn findings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut start_scan_all = false;
        ui.horizontal(|ui| {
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
                if d::segment(
                    ui,
                    &format!("Whitelist ({})", self.config.allowlist.len()),
                    self.findings_tab == FindingsTab::Whitelist,
                ) {
                    self.findings_tab = FindingsTab::Whitelist;
                }
            });
            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                let can_scan =
                    self.job.is_none() && (!self.findings.is_empty() || !self.vault.is_empty());
                ui.add_enabled_ui(can_scan, |ui| {
                    if d::primary(ui, "Scan all")
                        .on_hover_text("Scan all findings and quarantined files for viruses")
                        .clicked()
                    {
                        start_scan_all = true;
                    }
                });
            });
        });
        if start_scan_all {
            self.scan_all_findings(ctx);
        }
        if self.job.as_deref() == Some("Scanning findings") {
            ui.add_space(4.);
            d::card(ui).show(ui, |ui| {
                d::stretch(ui);
                ui.horizontal(|ui| {
                    ui.spinner();
                    let checked = self
                        .progress
                        .as_ref()
                        .map(|(r, _)| r.scanned)
                        .unwrap_or(0);
                    let found = self
                        .progress
                        .as_ref()
                        .map(|(r, _)| r.detected)
                        .unwrap_or(0);
                    ui.label(
                        RichText::new(format!(
                            "Scanning for viruses · {checked} files checked · {found} threat(s)"
                        ))
                        .font(d::bold(13.5)),
                    );
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if d::ghost_button(ui, "Cancel", true).clicked() {
                            self.cancel.store(true, Ordering::Relaxed);
                        }
                    });
                });
                if let Some((_, p)) = &self.progress {
                    if !p.as_os_str().is_empty() {
                        let shown = fit_path_for_width(ui, p, ui.available_width());
                        d::note(ui, shown);
                    }
                }
            });
        }
        ui.add_space(4.);
        match self.findings_tab {
            FindingsTab::Review => {
                let mut remove_one: Option<Finding> = None;
                let mut whitelist_dir: Option<PathBuf> = None;
                let mut clear_all = false;
                let mut dismiss_selected = false;
                let mut quarantine_selected = false;
                let palette = d::Palette::from_visuals(ui.visuals());
                d::card(ui).show(ui, |ui| {
                    d::stretch(ui);
                    if self.findings.is_empty() {
                        d::note(ui, "No files awaiting review.");
                        return;
                    }
                    ui.horizontal_wrapped(|ui| {
                        let all_selected = !self.findings.is_empty()
                            && self
                                .findings
                                .iter()
                                .all(|f| self.review_selected.contains(&f.id()));
                        let mut toggle_all = all_selected;
                        if ui.checkbox(&mut toggle_all, "Select all").changed() {
                            if toggle_all {
                                for f in &self.findings {
                                    self.review_selected.insert(f.id());
                                }
                            } else {
                                self.review_selected.clear();
                            }
                        }
                        let sel_count = self.review_selected.len();
                        if sel_count > 0 {
                            ui.add_enabled_ui(self.job.is_none(), |ui| {
                                if d::subtle_button(
                                    ui,
                                    &format!("Quarantine selected ({sel_count})"),
                                )
                                .clicked()
                                {
                                    quarantine_selected = true;
                                }
                            });
                            if d::ghost_button(ui, &format!("Dismiss selected ({sel_count})"), true)
                                .clicked()
                            {
                                dismiss_selected = true;
                            }
                        }
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if self.findings.len() > 1
                                && d::ghost_button(ui, "Remove all", true)
                                    .on_hover_text("Clear all findings from this list")
                                    .clicked()
                            {
                                clear_all = true;
                            }
                        });
                    });
                    ui.separator();
                    for (idx, f) in self.findings.iter().take(100).enumerate() {
                        if idx > 0 {
                            ui.separator();
                        }
                        let dir = finding_directory(f);
                        let is_dir = is_directory_finding(f);
                        let full_path = f.path.display().to_string();
                        let (verdict_text, is_threat) = finding_verdict(f);
                        let verdict_color = match verdict_text {
                            "Dangerous" => ui.visuals().error_fg_color,
                            "Suspicious" => ui.visuals().warn_fg_color,
                            _ => palette.accent,
                        };
                        let fid = f.id();
                        ui.push_id(&fid, |ui| {
                            ui.horizontal(|ui| {
                                let mut checked = self.review_selected.contains(&fid);
                                if ui.checkbox(&mut checked, "").changed() {
                                    if checked {
                                        self.review_selected.insert(fid.clone());
                                    } else {
                                        self.review_selected.remove(&fid);
                                    }
                                }
                                ui.label(
                                    RichText::new(verdict_text)
                                        .font(d::bold(12.))
                                        .color(verdict_color),
                                );
                                ui.label(RichText::new(finding_title(&f.name)).font(d::bold(14.)));
                                ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                    if d::ghost_button(ui, "Dismiss", true)
                                        .on_hover_text("Remove from findings")
                                        .clicked()
                                    {
                                        remove_one = Some(f.clone());
                                    }
                                    if (f.vt.is_some() || !f.detail.is_empty())
                                        && d::subtle_button(ui, "Details")
                                            .on_hover_text("View detailed threat results")
                                            .clicked()
                                    {
                                        self.detail_popup = Some(f.clone());
                                    }
                                    if is_threat && !is_dir {
                                        ui.add_enabled_ui(self.job.is_none(), |ui| {
                                            if d::primary(ui, "Quarantine").clicked() {
                                                self.confirm = Some(Confirm::Isolate(f.clone()));
                                            }
                                        });
                                    } else if d::primary(ui, "Allow")
                                        .on_hover_text(format!("Whitelist {}", dir.display()))
                                        .clicked()
                                    {
                                        whitelist_dir = Some(dir.clone());
                                    }
                                    if is_threat && d::subtle_button(ui, "Allow")
                                        .on_hover_text(format!("Whitelist {}", dir.display()))
                                        .clicked()
                                    {
                                        whitelist_dir = Some(dir.clone());
                                    }
                                });
                            });
                            let shown_path =
                                fit_path_for_width(ui, &f.path, ui.available_width());
                            ui.add(egui::Label::new(&shown_path).truncate())
                                .on_hover_text(&full_path);
                            d::note(ui, format!("{} · {}", f.origin, when(f.at)));
                        });
                    }
                });
                if clear_all {
                    self.review_selected.clear();
                    self.clear_findings();
                } else if dismiss_selected {
                    let picks: Vec<Finding> = self
                        .findings
                        .iter()
                        .filter(|f| self.review_selected.contains(&f.id()))
                        .cloned()
                        .collect();
                    for f in &picks {
                        let _ = std::fs::remove_file(
                            self.root.join("findings").join(format!("{}.json", f.id())),
                        );
                    }
                    self.review_selected.clear();
                    self.feedback(Ok(format!("Dismissed {} item(s).", picks.len())));
                    self.refresh();
                } else if quarantine_selected {
                    let picks: Vec<Finding> = self
                        .findings
                        .iter()
                        .filter(|f| self.review_selected.contains(&f.id()) && !is_directory_finding(f))
                        .cloned()
                        .collect();
                    let root = self.root.clone();
                    self.review_selected.clear();
                    self.task(ctx, "Quarantining", move || {
                        let mut ok = 0usize;
                        for f in &picks {
                            if vault::isolate(&root, f).is_ok() {
                                ok += 1;
                            }
                        }
                        Ok(format!("Quarantined {ok} file(s)."))
                    });
                } else if let Some(dir) = whitelist_dir {
                    self.whitelist_directory(dir);
                } else if let Some(f) = remove_one {
                    self.remove_finding(&f);
                }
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
                                    .on_hover_text(finding_title(&e.finding.name))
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
                        let full_path = e.finding.path.display().to_string();
                        let shown_path =
                            fit_path_for_width(ui, &e.finding.path, ui.available_width());
                        ui.add(egui::Label::new(shown_path).truncate())
                            .on_hover_text(full_path);
                    }
                });
            }
            FindingsTab::Whitelist => {
                let mut add_folder: Option<PathBuf> = None;
                let mut remove_idx: Option<usize> = None;
                d::card(ui).show(ui, |ui| {
                    d::stretch(ui);
                    ui.horizontal(|ui| {
                        d::note(
                            ui,
                            "Whitelisted directories are skipped by scans and live monitoring.",
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            if d::subtle_button(ui, "+ Add folder").clicked() {
                                add_folder = rfd::FileDialog::new().pick_folder();
                            }
                        });
                    });
                    if self.config.allowlist.is_empty() {
                        ui.add_space(4.);
                        d::note(ui, "No whitelisted directories yet.");
                    } else {
                        for (i, p) in self.config.allowlist.iter().enumerate() {
                            ui.separator();
                            let full_path = p.display().to_string();
                            ui.push_id(("whitelist_row", i), |ui| {
                                ui.horizontal(|ui| {
                                    ui.with_layout(
                                        egui::Layout::right_to_left(Align::Center),
                                        |ui| {
                                            if d::ghost_button(ui, "Remove", true)
                                                .on_hover_text("Remove from whitelist")
                                                .clicked()
                                            {
                                                remove_idx = Some(i);
                                            }
                                            ui.with_layout(
                                                egui::Layout::left_to_right(Align::Center),
                                                |ui| {
                                                    let shown_path = fit_path_for_width(
                                                        ui,
                                                        p,
                                                        ui.available_width(),
                                                    );
                                                    ui.add(
                                                        egui::Label::new(shown_path).truncate(),
                                                    )
                                                    .on_hover_text(full_path);
                                                },
                                            );
                                        },
                                    );
                                });
                            });
                        }
                    }
                });
                if let Some(folder) = add_folder {
                    self.whitelist_directory(folder);
                } else if let Some(i) = remove_idx {
                    self.remove_whitelist_entry(i);
                }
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
                Message::HealthChecked(r) => {
                    self.job = None;
                    self.progress = None;
                    match r {
                        Ok((ok, summary)) => {
                            self.health_check = Some((ok, summary.clone()));
                            self.feedback(Ok(summary));
                        }
                        Err(e) => self.feedback(Err(e)),
                    }
                    self.refresh();
                }
                Message::FindingsScanned(r) => {
                    self.job = None;
                    self.progress = None;
                    match r {
                        Ok(summary) => {
                            self.scan_popup = Some(summary);
                        }
                        Err(e) => self.feedback(Err(e)),
                    }
                    self.refresh();
                }
                Message::VtScanned(r) => {
                    self.job = None;
                    self.progress = None;
                    match r {
                        Ok(summary) => {
                            self.failed = false;
                            self.notice = summary.notice.clone();
                            self.vt_popup = Some(summary);
                        }
                        Err(e) => self.feedback(Err(e)),
                    }
                    self.refresh();
                }
                Message::BlocklistChecked(r) => match r {
                    Ok(true) => {
                        self.adblock_btn = BlocklistButtonState::UpdateAvailable;
                    }
                    Ok(false) => {
                        self.adblock_btn = BlocklistButtonState::NoUpdates;
                    }
                    Err(e) => {
                        self.adblock_btn = BlocklistButtonState::Idle;
                        self.feedback(Err(e));
                    }
                },
                Message::BlocklistUpdated(r) => {
                    match r {
                        Ok(msg) => {
                            self.adblock_btn = BlocklistButtonState::NoUpdates;
                            self.feedback(Ok(msg));
                        }
                        Err(e) => {
                            self.adblock_btn = BlocklistButtonState::UpdateAvailable;
                            self.feedback(Err(e));
                        }
                    }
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
        let (hovering_files, dropped_files) =
            ctx.input(|i| (!i.raw.hovered_files.is_empty(), i.raw.dropped_files.clone()));
        if !dropped_files.is_empty() {
            let paths: Vec<PathBuf> = dropped_files
                .into_iter()
                .filter_map(|f| f.path)
                .collect();
            if !paths.is_empty() {
                self.targets = paths;
                self.scan(ctx, Kind::Custom);
            }
        }
        if hovering_files {
            egui::Area::new(egui::Id::new("serra_drop_overlay"))
                .order(egui::Order::Foreground)
                .anchor(egui::Align2::CENTER_CENTER, egui::vec2(0., 0.))
                .show(ctx, |ui| {
                    egui::Frame::NONE
                        .fill(palette.panel)
                        .stroke(egui::Stroke::new(2., palette.accent))
                        .corner_radius(14)
                        .inner_margin(egui::Margin::symmetric(28, 20))
                        .show(ui, |ui| {
                            ui.label(
                                RichText::new("Drop files or folders to scan")
                                    .font(d::bold(18.))
                                    .color(palette.accent),
                            );
                        });
                });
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
                        if self.page != Page::Findings {
                            ui.set_max_width(ui.available_width().min(960.));
                        }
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
                            Page::Findings => self.findings(ui, ctx),
                            Page::Settings => self.settings(ui, ctx),
                        }
                    });
            });
        d::window_outline(ctx, palette);
        if self.scan_popup.is_some() {
            let mut close_popup = false;
            let mut chosen_action: Option<FindingsPopupAction> = None;
            let mut toggle_expand = false;
            let screen = ctx.screen_rect();
            let backdrop_fill = if ctx.style().visuals.dark_mode {
                egui::Color32::from_black_alpha(150)
            } else {
                egui::Color32::from_black_alpha(85)
            };
            egui::Area::new(egui::Id::new("findings_scan_backdrop"))
                .order(egui::Order::Middle)
                .fixed_pos(screen.min)
                .show(ctx, |ui| {
                    let (rect, _) = ui.allocate_exact_size(screen.size(), egui::Sense::click());
                    ui.painter().rect_filled(rect, 0., backdrop_fill);
                });
            let (expanded, layout_epoch) = {
                let s = self.scan_popup.as_ref().unwrap();
                (s.expanded, s.layout_epoch)
            };
            let max_w = (screen.width() - 32.).max(440.);
            let max_h = (screen.height() - 64.).max(300.);
            let target_size = if expanded {
                egui::vec2((screen.width() - 48.).max(540.), (screen.height() - 88.).max(390.))
            } else {
                egui::vec2(540.0_f32.min(max_w), 390.0_f32.min(max_h))
            };
            let default_pos = egui::pos2(
                (screen.center().x - target_size.x * 0.5).max(screen.left() + 16.),
                (screen.center().y - target_size.y * 0.5).max(screen.top() + 32.),
            );
            egui::Window::new("Scan results")
                .id(egui::Id::new(("findings_scan_result_win", layout_epoch)))
                .order(egui::Order::Foreground)
                .title_bar(false)
                .collapsible(false)
                .resizable(true)
                .default_pos(default_pos)
                .default_size(target_size)
                .min_size(egui::vec2(420., 280.))
                .max_size(egui::vec2(max_w, max_h))
                .frame(
                    egui::Frame::window(&ctx.style())
                        .inner_margin(18)
                        .corner_radius(14),
                )
                .show(ctx, |ui| {
                    let summary = self.scan_popup.as_mut().unwrap();
                    ui.horizontal(|ui| {
                        d::heading(
                            ui,
                            if summary.cancelled {
                                "Scan cancelled"
                            } else {
                                "Scan complete"
                            },
                        );
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            let label = if summary.expanded {
                                "Compact"
                            } else {
                                "Expand"
                            };
                            if d::ghost_button(ui, label, false)
                                .on_hover_text(if summary.expanded {
                                    "Return popup to compact size"
                                } else {
                                    "Expand popup to show full file directories"
                                })
                                .clicked()
                            {
                                toggle_expand = true;
                            }
                        });
                    });
                    let status_line = if summary.threats_found == 0 {
                        format!(
                            "{} file(s) checked · No viruses found{}",
                            summary.files_checked,
                            if summary.skipped > 0 {
                                format!(" · {} skipped", summary.skipped)
                            } else {
                                String::new()
                            }
                        )
                    } else {
                        format!(
                            "{} file(s) checked · {} threat(s) found{}",
                            summary.files_checked,
                            summary.threats_found,
                            if summary.skipped > 0 {
                                format!(" · {} skipped", summary.skipped)
                            } else {
                                String::new()
                            }
                        )
                    };
                    if summary.threats_found > 0 {
                        ui.colored_label(ui.visuals().warn_fg_color, status_line);
                    } else {
                        d::note(ui, status_line);
                    }
                    ui.add_space(4.);
                    if summary.items.len() > 1 {
                        let selected_count = summary.items.iter().filter(|i| i.selected).count();
                        let mut all = selected_count == summary.items.len();
                        ui.horizontal(|ui| {
                            if ui.checkbox(&mut all, "Select all").changed() {
                                for item in &mut summary.items {
                                    item.selected = all;
                                }
                            }
                            ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                                d::note(
                                    ui,
                                    format!("{selected_count} of {} selected", summary.items.len()),
                                );
                            });
                        });
                        ui.separator();
                    }
                    let list_height = (ui.available_height() - 52.).max(120.);
                    egui::ScrollArea::vertical()
                        .id_salt("findings_scan_popup_scroll")
                        .max_height(list_height)
                        .auto_shrink([false, false])
                        .show(ui, |ui| {
                            for (idx, item) in summary.items.iter_mut().enumerate() {
                                if idx > 0 {
                                    ui.separator();
                                }
                                let full_path = if item.files_checked > 1 {
                                    format!(
                                        "{} ({} files checked)",
                                        item.path.display(),
                                        item.files_checked
                                    )
                                } else {
                                    item.path.display().to_string()
                                };
                                let in_vault = matches!(item.source, ScannedSource::Vault(_));
                                let threat_count = item.threats.len();
                                let status = if threat_count > 0 {
                                    if threat_count == 1 {
                                        "Threat detected".to_owned()
                                    } else {
                                        format!("{threat_count} threats")
                                    }
                                } else if in_vault {
                                    "Clean · Quarantined".to_owned()
                                } else {
                                    "Clean".to_owned()
                                };
                                ui.push_id(("scan_popup_item", idx), |ui| {
                                    ui.horizontal(|ui| {
                                        ui.with_layout(
                                            egui::Layout::right_to_left(Align::Center),
                                            |ui| {
                                                if threat_count > 0 {
                                                    if let Some(first_threat) = item.threats.first() {
                                                        if (first_threat.vt.is_some()
                                                            || !first_threat.detail.is_empty())
                                                            && d::subtle_button(ui, "Details")
                                                                .on_hover_text(
                                                                    "View detailed threat results",
                                                                )
                                                                .clicked()
                                                            {
                                                                self.detail_popup =
                                                                    Some(first_threat.clone());
                                                            }
                                                    }
                                                    ui.label(
                                                        RichText::new(&status)
                                                            .font(d::bold(12.))
                                                            .color(palette.accent),
                                                    );
                                                } else {
                                                    d::note(ui, &status);
                                                }
                                                ui.with_layout(
                                                    egui::Layout::left_to_right(Align::Center),
                                                    |ui| {
                                                        ui.checkbox(&mut item.selected, "");
                                                        let shown = fit_path_for_width(
                                                            ui,
                                                            &item.path,
                                                            ui.available_width(),
                                                        );
                                                        ui.add(
                                                            egui::Label::new(shown).truncate(),
                                                        )
                                                        .on_hover_text(&full_path);
                                                    },
                                                );
                                            },
                                        );
                                    });
                                });
                            }
                        });
                    ui.add_space(6.);
                    ui.separator();
                    ui.add_space(4.);
                    let any_selected = summary.items.iter().any(|i| i.selected);
                    ui.horizontal(|ui| {
                        if d::ghost_button(ui, "Close", false).clicked() {
                            close_popup = true;
                        }
                        ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                            ui.add_enabled_ui(any_selected && self.job.is_none(), |ui| {
                                if d::primary(ui, "Quarantine")
                                    .on_hover_text(
                                        "Move selected files or detected threats to Quarantine",
                                    )
                                    .clicked()
                                {
                                    chosen_action = Some(FindingsPopupAction::Quarantine);
                                }
                                if d::subtle_button(ui, "Restore")
                                    .on_hover_text(
                                        "Restore quarantined files and clear selected review items",
                                    )
                                    .clicked()
                                {
                                    chosen_action = Some(FindingsPopupAction::Restore);
                                }
                                if d::subtle_button(ui, "Whitelist")
                                    .on_hover_text(
                                        "Whitelist selected folders and restore any quarantined items",
                                    )
                                    .clicked()
                                {
                                    chosen_action = Some(FindingsPopupAction::Whitelist);
                                }
                            });
                        });
                    });
                });
            if close_popup {
                self.scan_popup = None;
            } else if toggle_expand {
                if let Some(summary) = self.scan_popup.as_mut() {
                    summary.expanded = !summary.expanded;
                    summary.layout_epoch = summary.layout_epoch.wrapping_add(1);
                }
            } else if let Some(action) = chosen_action {
                if let Some(summary) = self.scan_popup.take() {
                    self.apply_findings_popup_action(ctx, action, summary.items);
                }
            }
        }
        if self.vt_popup.is_some() {
            let mut close_vt = false;
            let mut open_findings = false;
            let mut quarantine_finding: Option<Finding> = None;
            egui::Modal::new(egui::Id::new("vt_results_modal")).show(ctx, |ui| {
                let palette = d::Palette::from_visuals(ui.visuals());
                let summary = self.vt_popup.as_ref().unwrap();
                let modal_w = (ctx.screen_rect().width() - 80.).clamp(460., 640.);
                let scroll_h = (ctx.screen_rect().height() - 230.).clamp(180., 460.);
                ui.set_min_width(modal_w);
                ui.set_max_width(modal_w);

                let heading_text = if summary.threats > 0 {
                    format!(
                        "VirusTotal results · {} threat{} found",
                        summary.threats,
                        if summary.threats == 1 { "" } else { "s" }
                    )
                } else {
                    "VirusTotal scan results".to_owned()
                };
                d::heading(ui, &heading_text);
                let mut counts = Vec::new();
                if summary.threats > 0 {
                    counts.push(format!("{} threats", summary.threats));
                }
                if summary.clean > 0 {
                    counts.push(format!("{} clean", summary.clean));
                }
                if summary.unknown > 0 {
                    counts.push(format!("{} not in database", summary.unknown));
                }
                if summary.skipped > 0 {
                    counts.push(format!("{} skipped", summary.skipped));
                }
                if summary.cancelled {
                    counts.push("Cancelled".into());
                }
                d::note(ui, counts.join(" · "));
                if summary.hit_rate_limit {
                    ui.label(
                        RichText::new(
                            "VirusTotal allows 4 scans per minute. Wait 1 minute to scan more files.",
                        )
                        .size(12.5)
                        .color(ui.visuals().warn_fg_color),
                    );
                }
                ui.add_space(6.);
                ui.separator();
                ui.add_space(6.);

                egui::ScrollArea::vertical()
                    .id_salt("vt_results_scroll")
                    .max_height(scroll_h)
                    .show(ui, |ui| {
                        d::stretch(ui);
                        for (idx, item) in summary.items.iter().enumerate() {
                            if idx > 0 {
                                ui.add_space(8.);
                            }
                            let filename = item
                                .path
                                .file_name()
                                .and_then(|s| s.to_str())
                                .unwrap_or("File");
                            let full_path = item.path.display().to_string();
                            d::card(ui).show(ui, |ui| {
                                d::stretch(ui);
                                match &item.outcome {
                                    context::VtFileOutcome::Flagged { report, finding }
                                    | context::VtFileOutcome::Suspicious { report, finding } => {
                                        let is_flagged = report.is_flagged();
                                        let badge = if is_flagged {
                                            format!("{}/{} flagged", report.malicious, report.total)
                                        } else {
                                            format!(
                                                "{}/{} suspicious",
                                                report.suspicious, report.total
                                            )
                                        };
                                        let badge_color = if is_flagged {
                                            palette.accent
                                        } else {
                                            ui.visuals().warn_fg_color
                                        };
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(filename).font(d::bold(14.5)),
                                            );
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.add_enabled_ui(self.job.is_none(), |ui| {
                                                        if d::subtle_button(ui, "Quarantine")
                                                            .clicked()
                                                        {
                                                            quarantine_finding =
                                                                Some(finding.clone());
                                                        }
                                                    });
                                                    ui.label(
                                                        RichText::new(badge)
                                                            .font(d::bold(13.))
                                                            .color(badge_color),
                                                    );
                                                },
                                            );
                                        });
                                        let shown_path = fit_path_for_width(
                                            ui,
                                            &item.path,
                                            ui.available_width(),
                                        );
                                        ui.add(
                                            egui::Label::new(
                                                RichText::new(shown_path)
                                                    .size(12.)
                                                    .color(palette.muted),
                                            )
                                            .truncate(),
                                        )
                                        .on_hover_text(&full_path);
                                        ui.add_space(4.);
                                        render_vt_details(
                                            ui,
                                            ctx,
                                            report,
                                            &item.digest,
                                            ("vt_engines", idx),
                                            200.,
                                        );
                                    }
                                    context::VtFileOutcome::Clean { total } => {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(filename).font(d::bold(13.5)),
                                            )
                                            .on_hover_text(&full_path);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if !item.digest.is_empty()
                                                        && d::subtle_button(ui, "Report")
                                                            .on_hover_text("Open on VirusTotal")
                                                            .clicked()
                                                    {
                                                        ctx.open_url(egui::OpenUrl::new_tab(
                                                            format!(
                                                                "https://www.virustotal.com/gui/file/{}",
                                                                item.digest
                                                            ),
                                                        ));
                                                    }
                                                    let clean_color = if ui.visuals().dark_mode {
                                                        egui::Color32::from_rgb(92, 208, 134)
                                                    } else {
                                                        egui::Color32::from_rgb(26, 138, 72)
                                                    };
                                                    ui.label(
                                                        RichText::new(format!(
                                                            "Clean (0/{total} engines)"
                                                        ))
                                                        .font(d::bold(12.5))
                                                        .color(clean_color),
                                                    );
                                                },
                                            );
                                        });
                                    }
                                    context::VtFileOutcome::Unknown => {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(filename).font(d::bold(13.5)),
                                            )
                                            .on_hover_text(&full_path);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    d::note(
                                                        ui,
                                                        "Not in VirusTotal database (not uploaded)",
                                                    );
                                                },
                                            );
                                        });
                                    }
                                    context::VtFileOutcome::Skipped(reason) => {
                                        ui.horizontal(|ui| {
                                            ui.label(
                                                RichText::new(filename).font(d::bold(13.5)),
                                            )
                                            .on_hover_text(&full_path);
                                            ui.with_layout(
                                                egui::Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    ui.label(
                                                        RichText::new(reason)
                                                            .size(12.5)
                                                            .color(ui.visuals().warn_fg_color),
                                                    );
                                                },
                                            );
                                        });
                                    }
                                }
                            });
                        }
                    });

                ui.add_space(6.);
                ui.separator();
                ui.add_space(4.);
                ui.horizontal(|ui| {
                    if d::ghost_button(ui, "Close", false).clicked() {
                        close_vt = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if summary.threats > 0 {
                            if d::primary(ui, "View in Findings").clicked() {
                                open_findings = true;
                            }
                        } else if d::primary(ui, "Done").clicked() {
                            close_vt = true;
                        }
                    });
                });
            });
            if let Some(f) = quarantine_finding {
                self.confirm = Some(Confirm::Isolate(f));
            } else if open_findings {
                self.vt_popup = None;
                self.page = Page::Findings;
                self.findings_tab = FindingsTab::Review;
            } else if close_vt {
                self.vt_popup = None;
            }
        }
        if self.detail_popup.is_some() {
            let mut close_detail = false;
            let mut quarantine_detail: Option<Finding> = None;
            egui::Modal::new(egui::Id::new("threat_detail_modal")).show(ctx, |ui| {
                let palette = d::Palette::from_visuals(ui.visuals());
                let f = self.detail_popup.as_ref().unwrap();
                let modal_w = (ctx.screen_rect().width() - 80.).clamp(440., 580.);
                ui.set_min_width(modal_w);
                ui.set_max_width(modal_w);

                d::heading(ui, finding_title(&f.name));
                let full_path = f.path.display().to_string();
                let shown_path = fit_path_for_width(ui, &f.path, modal_w - 20.);
                ui.add(
                    egui::Label::new(
                        RichText::new(shown_path).size(12.5).color(palette.muted),
                    )
                    .truncate(),
                )
                .on_hover_text(&full_path);
                d::note(
                    ui,
                    format!(
                        "{} · {}{}",
                        f.origin,
                        when(f.at),
                        if f.confirmed { " · Confirmed" } else { "" }
                    ),
                );
                ui.add_space(6.);
                ui.separator();
                ui.add_space(6.);

                if let Some(vt) = &f.vt {
                    render_vt_details(ui, ctx, vt, &f.digest, "finding_vt_engines", 240.);
                } else if !f.detail.is_empty() {
                    ui.label(RichText::new(&f.detail).size(13.));
                }

                ui.add_space(8.);
                ui.separator();
                ui.add_space(4.);
                let is_dir = is_directory_finding(f);
                ui.horizontal(|ui| {
                    if d::ghost_button(ui, "Close", false).clicked() {
                        close_detail = true;
                    }
                    ui.with_layout(egui::Layout::right_to_left(Align::Center), |ui| {
                        if !is_dir {
                            ui.add_enabled_ui(self.job.is_none(), |ui| {
                                if d::primary(ui, "Quarantine").clicked() {
                                    quarantine_detail = Some(f.clone());
                                }
                            });
                        }
                    });
                });
            });
            if let Some(f) = quarantine_detail {
                self.detail_popup = None;
                self.confirm = Some(Confirm::Isolate(f));
            } else if close_detail {
                self.detail_popup = None;
            }
        }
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

impl Drop for App {
    fn drop(&mut self) {
        if self.adblock.running.load(Ordering::Relaxed) {
            self.adblock.stop();
            if self.config.adblock_mode == AdBlockMode::LocalBlocker {
                let fallback = if self.config.adblock_adguard_upstream {
                    AdBlockMode::AdGuardDns
                } else {
                    AdBlockMode::Off
                };
                let _ = adblock::apply_windows_dns(fallback, "");
            }
        }
    }
}
