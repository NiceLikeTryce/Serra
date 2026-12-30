use crate::{
    adblock::{self, AdBlockMode, AdBlockSnapshot, AdBlockState},
    definitions::{self, Update},
    engine::{Engine, SharedEngine},
    platform,
    store::{self, Config, ConfigCache, Health, ScanSchedule, UpdateSchedule},
    vault,
};
use anyhow::Result;
use notify::{Event, EventKind, RecursiveMode, Watcher};
use std::{
    collections::{HashMap, HashSet},
    fs,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};

enum Job {
    Path(PathBuf),
    Sweep(Vec<PathBuf>, SystemTime),
}
fn update_due(cfg: &Config, state: &Update, has_defs: bool, now_secs: u64) -> bool {
    if !cfg.auto {
        return false;
    }
    if !has_defs && state.error.is_empty() {
        return true;
    }
    if !state.error.is_empty() {
        return now_secs.saturating_sub(state.checked) >= 900;
    }
    match cfg.update_schedule {
        UpdateSchedule::Interval => {
            now_secs.saturating_sub(state.checked) >= cfg.update_hours.max(1) * 3600
        }
        UpdateSchedule::DailyTime => {
            let now_local = chrono::Local::now();
            if let Some(naive) = now_local
                .date_naive()
                .and_hms_opt(cfg.update_hour.min(23), cfg.update_minute.min(59), 0)
            {
                if let Some(target) = naive.and_local_timezone(chrono::Local).earliest() {
                    let target_ts = target.timestamp().max(0) as u64;
                    return now_secs >= target_ts && state.checked < target_ts;
                }
            }
            false
        }
    }
}
fn scan_due(cfg: &Config, last_scan: u64, now_secs: u64) -> bool {
    use chrono::Datelike;
    if cfg.scan_schedule == ScanSchedule::Off {
        return false;
    }
    let now_local = chrono::Local::now();
    if cfg.scan_schedule == ScanSchedule::Weekly {
        let wd = now_local.weekday().num_days_from_sunday();
        if wd != cfg.scan_weekday.min(6) {
            return false;
        }
    }
    if let Some(naive) = now_local
        .date_naive()
        .and_hms_opt(cfg.scan_hour.min(23), cfg.scan_minute.min(59), 0)
    {
        if let Some(target) = naive.and_local_timezone(chrono::Local).earliest() {
            let target_ts = target.timestamp().max(0) as u64;
            return now_secs >= target_ts && last_scan < target_ts;
        }
    }
    false
}
fn marked(p: &Path) -> bool {
    use std::io::Read;
    let mut stream = p.as_os_str().to_owned();
    stream.push(":Zone.Identifier");
    let Ok(f) = fs::File::open(stream) else {
        return false;
    };
    let mut text = String::new();
    f.take(8192).read_to_string(&mut text).is_ok()
        && text
            .lines()
            .any(|l| matches!(l.trim(), "ZoneId=3" | "ZoneId=4"))
}
fn partial(p: &Path) -> bool {
    p.extension().and_then(|x| x.to_str()).is_some_and(|x| {
        ["crdownload", "part", "opdownload"]
            .iter()
            .any(|e| x.eq_ignore_ascii_case(e))
    })
}
#[derive(Default)]
struct Counters {
    scans: AtomicU64,
    limited: AtomicU64,
    skipped: AtomicU64,
    recovered: AtomicU64,
    downloads_checked: AtomicU64,
    usb_checked: AtomicU64,
}
fn allowed(path: &Path, root: &Path, folders: &[PathBuf]) -> bool {
    !path.starts_with(root)
        && folders.iter().any(|p| path.starts_with(p))
        && !path
            .ancestors()
            .any(|p| fs::symlink_metadata(p).is_ok_and(|m| platform::reparse(&m)))
}
struct ScanCtx<'a> {
    engine: &'a Engine,
    scanner: &'a boreal::Scanner,
    read_buf: &'a mut [u8],
    clean_cache: &'a mut HashMap<(PathBuf, u64, SystemTime), ()>,
    root: &'a Path,
    counters: &'a Counters,
    stop: &'a AtomicBool,
}

fn check(ctx: &mut ScanCtx<'_>, path: &Path) {
    if !path.is_file() {
        return;
    }
    let cache_key = fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok().map(|mt| (path.to_path_buf(), m.len(), mt)));
    if let Some(key) = cache_key.as_ref() {
        if ctx.clean_cache.contains_key(key) {
            return;
        }
    }
    let mut result = ctx
        .engine
        .file_with_scanner(ctx.scanner, ctx.read_buf, path, "Real-time", ctx.stop);
    for delay in [250, 700, 1600] {
        if result.is_ok() || !path.exists() || ctx.stop.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(Duration::from_millis(delay));
        result = ctx
            .engine
            .file_with_scanner(ctx.scanner, ctx.read_buf, path, "Real-time", ctx.stop);
    }
    match result {
        Ok((hit, _, limited)) => {
            ctx.counters.scans.fetch_add(1, Ordering::Relaxed);
            if platform::download_folders()
                .iter()
                .any(|d| path.starts_with(d))
            {
                ctx.counters.downloads_checked.fetch_add(1, Ordering::Relaxed);
            }
            if limited {
                ctx.counters.limited.fetch_add(1, Ordering::Relaxed);
            }
            if let Some(mut f) = hit {
                if f.confirmed && vault::user_restored(ctx.root, &f) {
                    return;
                }
                let first = !ctx
                    .root
                    .join("findings")
                    .join(format!("{}.json", f.id()))
                    .exists();
                if f.save(ctx.root).is_err() {
                    ctx.counters.skipped.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                let mut isolated = false;
                if f.confirmed {
                    if let Err(e) = vault::isolate(ctx.root, &f) {
                        f.detail = e.to_string();
                        let _ = f.save(ctx.root);
                    } else {
                        isolated = true
                    }
                }
                if first {
                    crate::tray::alert(isolated);
                }
            } else if !limited {
                if let Some(key) = cache_key {
                    if ctx.clean_cache.len() > 8192 {
                        ctx.clean_cache.clear();
                    }
                    ctx.clean_cache.insert(key, ());
                }
            }
        }
        Err(_) => {
            if path.exists() && !ctx.stop.load(Ordering::Relaxed) {
                ctx.counters.skipped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
}

struct WorkerArgs {
    root: PathBuf,
    rx: mpsc::Receiver<Job>,
    c: Arc<Counters>,
    stop: Arc<AtomicBool>,
    sweeping: Arc<AtomicBool>,
    errors: mpsc::Sender<String>,
    shared_engine: Arc<SharedEngine>,
    volumes: fn() -> Vec<PathBuf>,
}

fn scan_worker(args: WorkerArgs) {
    let WorkerArgs {
        root,
        rx,
        c,
        stop,
        sweeping,
        errors,
        shared_engine,
        volumes,
    } = args;
    let mut cfg_cache = ConfigCache::default();
    let mut clean_cache: HashMap<(PathBuf, u64, SystemTime), ()> = HashMap::new();
    let mut last_defs: Option<SystemTime> = None;
    let mut read_buf = vec![0u8; 128 * 1024];
    loop {
        let job = match rx.recv_timeout(Duration::from_secs(5)) {
            Ok(v) => v,
            Err(RecvTimeoutError::Disconnected) => return,
            Err(_) => continue,
        };
        let sweep = matches!(job, Job::Sweep(..));
        let outcome = (|| -> Result<()> {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            let cfg = cfg_cache.load(&root)?;
            if !cfg.realtime {
                return Ok(());
            }
            let defs_mtime = store::mtime(&root.join("definitions.json"));
            if defs_mtime != last_defs {
                clean_cache.clear();
                last_defs = defs_mtime;
            }
            let engine = shared_engine.get(&root)?;
            let scanner = engine.clone_scanner();
            let _ = errors.send(String::new());
            let mut scope = cfg.folders.clone();
            if cfg.downloads {
                scope.extend(volumes());
            }
            let since = match &job {
                Job::Sweep(_, t) => Some(*t),
                _ => None,
            };
            let paths = match job {
                Job::Path(p) => vec![p],
                Job::Sweep(p, _) => p,
            };
            let mut ctx = ScanCtx {
                engine: &engine,
                scanner: &scanner,
                read_buf: &mut read_buf,
                clean_cache: &mut clean_cache,
                root: &root,
                counters: &c,
                stop: &stop,
            };
            for path in paths {
                if !allowed(&path, &root, &scope) || cfg.is_allowed(&path) {
                    continue;
                }
                if path.is_dir() {
                    let walker = walkdir::WalkDir::new(&path)
                        .follow_root_links(false)
                        .follow_links(false)
                        .into_iter()
                        .filter_entry(|e| {
                            !e.path().starts_with(&root)
                                && !cfg.is_allowed(e.path())
                                && fs::symlink_metadata(e.path())
                                    .is_ok_and(|m| !platform::reparse(&m))
                        });
                    for e in walker {
                        if stop.load(Ordering::Relaxed) {
                            return Ok(());
                        }
                        match e {
                            Ok(e)
                                if e.file_type().is_file()
                                    && since.is_none_or(|t| {
                                        e.metadata()
                                            .ok()
                                            .and_then(|m| m.modified().ok().zip(m.created().ok()))
                                            .is_none_or(|(m, c)| m.max(c) >= t)
                                            || cfg.folders.iter().any(|p| e.path().starts_with(p))
                                            || marked(e.path())
                                    }) =>
                            {
                                check(&mut ctx, e.path())
                            }
                            Err(_) => {
                                c.skipped.fetch_add(1, Ordering::Relaxed);
                            }
                            _ => (),
                        }
                    }
                } else {
                    check(&mut ctx, &path)
                }
            }
            if sweep {
                c.recovered.fetch_add(1, Ordering::Relaxed);
            }
            Ok(())
        })();
        if let Err(e) = outcome {
            let _ = errors.send(e.to_string());
            c.skipped.fetch_add(1, Ordering::Relaxed);
        }
        if sweep {
            sweeping.store(false, Ordering::Release);
        }
    }
}
pub fn run(root: &Path) -> Result<()> {
    run_with_volumes(root, platform::download_folders)
}
pub(crate) fn run_with_volumes(root: &Path, volumes: fn() -> Vec<PathBuf>) -> Result<()> {
    let name = platform::Instance::monitor_name(root);
    let Some(_instance) = platform::Instance::lock(&name)? else {
        return Ok(());
    };
    if !cfg!(test) {
        crate::tray::start();
    }
    let (event_tx, events) = mpsc::sync_channel(2048);
    let overflow = Arc::new(AtomicBool::new(false));
    let dropped = overflow.clone();
    let mut watcher =
        notify::recommended_watcher(move |event: notify::Result<Event>| match event {
            Ok(e) if !e.need_rescan() => {
                if matches!(e.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                    use notify::event::{ModifyKind, RenameMode};
                    let new_name = matches!(
                        e.kind,
                        EventKind::Create(_)
                            | EventKind::Modify(ModifyKind::Name(
                                RenameMode::To | RenameMode::Both | RenameMode::Any
                            ))
                    );
                    for path in e.paths {
                        if event_tx.try_send((path, new_name)).is_err() {
                            dropped.store(true, Ordering::Release);
                            break;
                        }
                    }
                }
            }
            _ => dropped.store(true, Ordering::Release),
        })?;
    let (jobs, rx) = mpsc::sync_channel::<Job>(256);
    let (error_tx, errors) = mpsc::channel();
    let c = Arc::new(Counters::default());
    let stop = Arc::new(AtomicBool::new(false));
    let live_stop = Arc::new(AtomicBool::new(false));
    let live_counters = Arc::new(crate::monitor::LiveCounters::default());
    let net_counters = Arc::new(crate::network::NetCounters::default());
    let shared_engine = Arc::new(SharedEngine::default());
    let sweeping = Arc::new(AtomicBool::new(false));
    {
        let args = WorkerArgs {
            root: root.to_owned(),
            rx,
            c: c.clone(),
            stop: stop.clone(),
            sweeping: sweeping.clone(),
            errors: error_tx,
            shared_engine: shared_engine.clone(),
            volumes,
        };
        thread::spawn(move || scan_worker(args));
    }
    {
        let (root, live_stop, live_counters, shared) = (
            root.to_owned(),
            live_stop.clone(),
            live_counters.clone(),
            shared_engine.clone(),
        );
        thread::spawn(move || crate::monitor::run(root, live_stop, live_counters, shared));
    }
    {
        let (root, net_stop, net_counters) =
            (root.to_owned(), live_stop.clone(), net_counters.clone());
        thread::spawn(move || crate::network::run(root, net_stop, net_counters));
    }
    let mut cfg_cache = ConfigCache::default();
    let mut watched = HashSet::new();
    let mut pending = HashMap::new();
    let mut next = Instant::now();
    let updating = Arc::new(AtomicBool::new(false));
    let mut ready = false;
    let mut previous = Health::default();
    let mut last_error = String::new();
    let mut folders = Vec::new();
    let mut allowlist: Vec<PathBuf> = Vec::new();
    let mut live_enabled = true;
    let mut cfg_ransomware_guard = true;
    let mut paused = false;
    let mut seen_usb: HashSet<PathBuf> = platform::removable_drives().into_iter().collect();
    let mut last_sched_scan: u64 = store::read(&root.join("scheduled_scan.json")).unwrap_or(0);
    let mut burst_start = Instant::now();
    let mut burst_paths: HashSet<PathBuf> = HashSet::new();
    let mut last_burst_alert: Option<Instant> = None;
    let init_cfg = cfg_cache.load(root).unwrap_or_else(|_| Config::initial());
    let adblock_state = AdBlockState::new_lazy(init_cfg.adblock_adguard_upstream);
    let adblock_updating = Arc::new(AtomicBool::new(false));
    let mut adblock_rules_loaded = false;
    let mut last_adblock_rules: Option<(Vec<String>, Vec<String>, Option<SystemTime>)> = None;
    let mut last_adblock_snap: Option<AdBlockSnapshot> = None;
    let mut last_adblock_mode = AdBlockMode::Off;
    let mut last_update_mtime: Option<SystemTime> = None;
    let mut cached_update = Update::default();
    let started = SystemTime::now();
    let mut sweep_start = started;
    loop {
        if Instant::now() >= next {
            let cfg = cfg_cache.load(root)?;
            paused = cfg.is_paused();
            live_enabled = cfg.live_monitor && !paused;
            cfg_ransomware_guard = cfg.ransomware_guard && !paused;
            allowlist = cfg.allowlist.clone();
            if !cfg.auto
                && !cfg.realtime
                && !cfg.live_monitor
                && !cfg.network_monitor
                && !cfg.usb_guard
                && !cfg.block_shells
                && cfg.adblock_mode != AdBlockMode::LocalBlocker
                && cfg.scan_schedule == ScanSchedule::Off
            {
                stop.store(true, Ordering::Release);
                live_stop.store(true, Ordering::Release);
                break;
            }
            stop.store(!cfg.realtime || paused, Ordering::Release);
            adblock_state
                .use_adguard_upstream
                .store(cfg.adblock_adguard_upstream, Ordering::Relaxed);
            if cfg.adblock_mode == AdBlockMode::LocalBlocker {
                let current_hosts_mtime = store::mtime(&adblock::blocklist_file(root));
                let rules_sig = (
                    cfg.adblock_custom_block.clone(),
                    cfg.adblock_custom_allow.clone(),
                    current_hosts_mtime,
                );
                if !adblock_rules_loaded || last_adblock_rules.as_ref() != Some(&rules_sig) {
                    adblock_state.reload_rules(
                        root,
                        &cfg.adblock_custom_block,
                        &cfg.adblock_custom_allow,
                    );
                    last_adblock_rules = Some(rules_sig);
                    adblock_rules_loaded = true;
                }
                if !adblock_state.running.load(Ordering::Relaxed) {
                    if let Ok(ip) = adblock_state.start() {
                        if last_adblock_mode != AdBlockMode::LocalBlocker {
                            let _ = adblock::apply_windows_dns(AdBlockMode::LocalBlocker, &ip);
                        }
                    }
                }
                if adblock::blocklist_update_due(root)
                    && !adblock_updating.swap(true, Ordering::AcqRel)
                {
                    let r = root.to_owned();
                    let busy = adblock_updating.clone();
                    let st = adblock_state.clone();
                    let cb = cfg.adblock_custom_block.clone();
                    let ca = cfg.adblock_custom_allow.clone();
                    thread::spawn(move || {
                        if adblock::update_blocklist(&r).is_ok() {
                            st.reload_rules(&r, &cb, &ca);
                        }
                        busy.store(false, Ordering::Release);
                    });
                }
            } else {
                if adblock_state.running.load(Ordering::Relaxed) {
                    adblock_state.stop();
                }
                if adblock_rules_loaded {
                    adblock_state.clear_rules();
                    adblock_rules_loaded = false;
                    last_adblock_rules = None;
                }
            }
            last_adblock_mode = cfg.adblock_mode;
            adblock_state.save_snapshot(root, &mut last_adblock_snap);
            if cfg.usb_guard && !paused {
                let current_usb: HashSet<PathBuf> =
                    platform::removable_drives().into_iter().collect();
                for drive in current_usb.difference(&seen_usb) {
                    c.usb_checked.fetch_add(1, Ordering::Relaxed);
                    let d = drive.clone();
                    thread::spawn(move || {
                        if let Ok(exe) = std::env::current_exe() {
                            use std::os::windows::process::CommandExt;
                            let _ = std::process::Command::new(exe)
                                .arg("--scan")
                                .arg(&d)
                                .creation_flags(0x08000000)
                                .status();
                        }
                    });
                }
                seen_usb = current_usb;
            }
            let quiet_now = live_counters.is_quiet();
            if !paused && !quiet_now && scan_due(&cfg, last_sched_scan, store::now()) {
                last_sched_scan = store::now();
                let _ = store::save(&root.join("scheduled_scan.json"), &last_sched_scan);
                let flag = if cfg.scan_schedule_kind.eq_ignore_ascii_case("Complete") {
                    "--scheduled-complete"
                } else {
                    "--scheduled-quick"
                };
                thread::spawn(move || {
                    if let Ok(exe) = std::env::current_exe() {
                        use std::os::windows::process::CommandExt;
                        let _ = std::process::Command::new(exe)
                            .arg(flag)
                            .creation_flags(0x08000000)
                            .status();
                    }
                });
            }
            folders = cfg.folders.clone();
            let mut wanted: HashSet<PathBuf> = if cfg.realtime {
                cfg.folders.iter().cloned().collect()
            } else {
                HashSet::new()
            };
            if cfg.realtime && cfg.downloads {
                for volume in volumes() {
                    wanted.retain(|p| !p.starts_with(&volume));
                    wanted.insert(volume);
                }
            }
            if cfg.ransomware_guard && !paused {
                for personal in platform::personal_folders() {
                    if !wanted.iter().any(|w| personal.starts_with(w)) {
                        wanted.insert(personal);
                    }
                }
            }
            for p in watched.difference(&wanted).cloned().collect::<Vec<_>>() {
                let _ = watcher.unwatch(&p);
                watched.remove(&p);
            }
            let mut failures = Vec::new();
            for p in wanted.difference(&watched).cloned().collect::<Vec<_>>() {
                if p.is_dir() && watcher.watch(&p, RecursiveMode::Recursive).is_ok() {
                    watched.insert(p);
                } else {
                    failures.push(p);
                }
            }
            let update_path = root.join("update.json");
            let cur_update_mtime = store::mtime(&update_path);
            if cur_update_mtime != last_update_mtime {
                cached_update = store::read(&update_path).unwrap_or_default();
                last_update_mtime = cur_update_mtime;
            }
            let state = &cached_update;
            let has = root.join("definitions.json").is_file();
            if has && !ready {
                ready = true;
                if c.skipped.load(Ordering::Relaxed) > 0 {
                    overflow.store(true, Ordering::Release);
                }
            }
            if !has {
                ready = false;
            }
            if update_due(&cfg, state, has, store::now())
                && !updating.swap(true, Ordering::AcqRel)
            {
                let (r, busy) = (root.to_owned(), updating.clone());
                thread::spawn(move || {
                    let _ = definitions::update(&r);
                    busy.store(false, Ordering::Release);
                });
            }
            if let Some(e) = errors.try_iter().last() {
                last_error = e
            }
            let detail = if !failures.is_empty() {
                format!("Unavailable folder: {}", failures[0].display())
            } else if !ready {
                "Waiting for definitions".into()
            } else {
                last_error.clone()
            };
            let mut health = Health {
                pid: std::process::id(),
                time: previous.time,
                watched: watched.len(),
                asked: wanted.len(),
                scans: c.scans.load(Ordering::Relaxed),
                limited: c.limited.load(Ordering::Relaxed),
                skipped: c.skipped.load(Ordering::Relaxed),
                recovered: c.recovered.load(Ordering::Relaxed),
                detail,
                rules: state.rules,
                hashes: state.hashes,
                release: state.release.clone(),
                live_checked: live_counters.checked.load(Ordering::Relaxed),
                live_blocked: live_counters.blocked.load(Ordering::Relaxed),
                net_active: net_counters.active.load(Ordering::Relaxed),
                net_flagged: net_counters.flagged.load(Ordering::Relaxed),
                downloads_checked: c.downloads_checked.load(Ordering::Relaxed),
                usb_checked: c.usb_checked.load(Ordering::Relaxed),
                game_mode_app: live_counters.game_mode_app(),
                quiet_hours_active: live_counters.quiet_hours.load(Ordering::Relaxed),
                shell_block_active: live_counters.shell_block_active.load(Ordering::Relaxed),
            };
            if health != previous {
                health.time = store::now();
                store::save_ephemeral(&root.join("monitor.json"), &health)?;
                previous = health;
            }
            next = Instant::now() + Duration::from_secs(3);
        }
        let first = events.recv_timeout(Duration::from_millis(200)).ok();
        for (p, new_name) in first.into_iter().chain(events.try_iter().take(256)) {
            if paused {
                continue;
            }
            if !p.starts_with(root) && !store::path_allowed(&allowlist, &p) {
                if live_enabled || cfg_ransomware_guard {
                    if burst_start.elapsed() > Duration::from_secs(3) {
                        burst_start = Instant::now();
                        burst_paths.clear();
                    }
                    burst_paths.insert(p.clone());
                    if burst_paths.len() >= 45
                        && last_burst_alert.is_none_or(|t| t.elapsed() > Duration::from_secs(60))
                    {
                        last_burst_alert = Some(Instant::now());
                        let sample = p.parent().unwrap_or(&p).to_owned();
                        let finding = crate::store::Finding {
                            path: sample.clone(),
                            digest: format!("burst-{}", store::now()),
                            name: "Rapid changes detected".into(),
                            confirmed: false,
                            at: store::now(),
                            origin: "Ransomware Shield".into(),
                            detail: format!(
                                "{} files modified rapidly in {}",
                                burst_paths.len(),
                                sample.display()
                            ),
                            vt: None,
                        };
                        let _ = finding.save(root);
                        crate::tray::alert(false);
                    }
                }
                if pending.len() >= 4096 && !pending.contains_key(&p) {
                    overflow.store(true, Ordering::Release);
                    break;
                }
                let entry = pending.entry(p).or_insert((Instant::now(), false));
                entry.0 = Instant::now();
                entry.1 |= new_name;
            }
        }
        if !ready || stop.load(Ordering::Relaxed) {
            if !pending.is_empty() && !ready {
                overflow.store(true, Ordering::Release);
            }
            pending.clear();
            continue;
        }
        if !sweeping.load(Ordering::Acquire) && overflow.swap(false, Ordering::AcqRel) {
            sweeping.store(true, Ordering::Release);
            if jobs
                .try_send(Job::Sweep(watched.iter().cloned().collect(), sweep_start))
                .is_err()
            {
                sweeping.store(false, Ordering::Release);
                overflow.store(true, Ordering::Release);
            } else {
                sweep_start = SystemTime::now() - Duration::from_secs(3);
            }
        }
        let due: Vec<_> = pending
            .iter()
            .filter(|(p, (t, _))| {
                t.elapsed() >= Duration::from_millis(if partial(p) { 15000 } else { 650 })
            })
            .take(32)
            .map(|(p, _)| p.clone())
            .collect();
        for p in due {
            let new_name = pending[&p].1;
            let in_folder = folders.iter().any(|dir| p.starts_with(dir));
            let Ok(meta) = fs::symlink_metadata(&p) else {
                pending.remove(&p);
                continue;
            };
            let recent = meta.created().is_ok_and(|t| t >= started);
            if !new_name && (meta.is_dir() || (!in_folder && !recent && !marked(&p))) {
                pending.remove(&p);
                continue;
            }
            if meta.is_file() {
                // Do not hash a half-written download. A sharing violation means a
                // writer still has this name open; keep it queued until it closes.
                use std::os::windows::fs::OpenOptionsExt;
                use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_DELETE, FILE_SHARE_READ};
                if fs::OpenOptions::new()
                    .read(true)
                    .share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
                    .open(&p)
                    .is_err_and(|e| matches!(e.raw_os_error(), Some(32 | 33)))
                {
                    if let Some(entry) = pending.get_mut(&p) {
                        entry.0 = Instant::now();
                    }
                    continue;
                }
            }
            if jobs.try_send(Job::Path(p.clone())).is_err() {
                break;
            }
            pending.remove(&p);
        }
    }
    if adblock_state.running.load(Ordering::Relaxed) {
        adblock_state.stop();
        if let Ok(cfg) = Config::load(root) {
            if cfg.adblock_mode == AdBlockMode::LocalBlocker {
                let fallback = if cfg.adblock_adguard_upstream {
                    AdBlockMode::AdGuardDns
                } else {
                    AdBlockMode::Off
                };
                let _ = adblock::apply_windows_dns(fallback, "");
            }
        }
    }
    let _ = fs::remove_file(root.join("adblock_status.json"));
    let _ = fs::remove_file(root.join("monitor.json"));
    crate::tray::close();
    Ok(())
}
