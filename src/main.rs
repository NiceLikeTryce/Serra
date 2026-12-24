#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]
mod adblock;
mod app;
mod context;
mod definitions;
mod design;
mod engine;
mod exploit_guard;
mod hardening;
mod link_check;
mod monitor;
mod network;
mod platform;
mod startup;
mod store;
mod tray;
mod updater;
mod vault;
mod watch;
use anyhow::Result;
use std::{path::PathBuf, sync::atomic::AtomicBool};
fn start() -> Result<()> {
    let root = platform::data()?;
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let minimized = args.len() == 1 && args[0] == "--minimized";
    if let Some(action) = args.first() {
        match action.to_str() {
            Some("--watch") => return watch::run(&root),
            Some("--install-menu") => {
                context::install_menu()?;
                return Ok(());
            }
            Some("--context-scan") => {
                let raw: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
                if let Some(batch) = context::collect_batch(&root, "scan", &raw) {
                    context::send_ui_request(&root, "custom", batch)?;
                }
                return Ok(());
            }
            Some("--context-vt") => {
                let raw: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
                if let Some(batch) = context::collect_batch(&root, "vt", &raw) {
                    context::send_ui_request(&root, "virustotal", batch)?;
                }
                return Ok(());
            }
            Some("--context-delete") => {
                let raw: Vec<PathBuf> = args[1..].iter().map(PathBuf::from).collect();
                if let Some(batch) = context::collect_batch(&root, "delete", &raw) {
                    context::run_delete(batch)?;
                }
                return Ok(());
            }
            Some("--harden") => {
                if let Some(raw) = args.get(1).and_then(|s| s.to_str()) {
                    for part in raw.split(',') {
                        if let Some(id) = hardening::CheckId::from_cli_key(part) {
                            hardening::apply_fix_direct(id)?;
                        }
                    }
                }
                return Ok(());
            }
            Some("--unharden") => {
                if let Some(raw) = args.get(1).and_then(|s| s.to_str()) {
                    for part in raw.split(',') {
                        if let Some(id) = hardening::CheckId::from_cli_key(part) {
                            hardening::revert_fix_direct(id)?;
                        }
                    }
                }
                return Ok(());
            }
            Some("--update") => {
                definitions::update(&root)?;
                return Ok(());
            }
            Some("--quick" | "--complete" | "--scan" | "--scheduled-quick" | "--scheduled-complete") => {
                let kind = match action.to_str() {
                    Some("--quick" | "--scheduled-quick") => engine::Kind::Quick,
                    Some("--complete" | "--scheduled-complete") => engine::Kind::Complete,
                    _ => engine::Kind::Custom,
                };
                engine::scan(
                    &root,
                    kind,
                    args[1..].iter().map(PathBuf::from).collect(),
                    &AtomicBool::new(false),
                    |_, _| {},
                )?;
                return Ok(());
            }
            Some("--minimized") if minimized => (),
            _ => anyhow::bail!("Unknown command"),
        }
    }
    let preview_mode = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()))
        .is_some_and(|n| n.contains("preview"));
    let mutex_name = if preview_mode {
        "DashboardPreview"
    } else {
        "Dashboard"
    };
    let Some(_single) = platform::Instance::lock(mutex_name)? else {
        if minimized {
            return Ok(());
        }
        use windows_sys::Win32::UI::WindowsAndMessaging::*;
        let title: Vec<_> = "Serra\0".encode_utf16().collect();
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
        return Ok(());
    };
    if !preview_mode {
        let _ = context::install_menu();
    }
    let cfg = store::Config::load(&root)?;
    if !root.join("settings.json").exists() {
        cfg.save(&root)?
    }
    let mut notice = String::new();
    if !preview_mode {
        if let Err(e) = platform::autostart(&cfg).and_then(|_| {
            if cfg.realtime
                || cfg.auto
                || cfg.live_monitor
                || cfg.network_monitor
                || cfg.usb_guard
                || cfg.scan_schedule != store::ScanSchedule::Off
            {
                platform::launch_watch()
            } else {
                Ok(())
            }
        }) {
            notice = format!("Background setup needs attention: {e}")
        }
    }
    let img = image::load_from_memory(include_bytes!("../assets/serra.png"))?.to_rgba8();
    let (width, height) = img.dimensions();
    let icon = eframe::egui::IconData {
        width,
        height,
        rgba: img.into_raw(),
    };
    let opts = eframe::NativeOptions {
        multisampling: 4,
        viewport: eframe::egui::ViewportBuilder::default()
            .with_title("Serra")
            .with_decorations(false)
            .with_drag_and_drop(true)
            .with_icon(icon)
            .with_inner_size([880., 630.])
            .with_min_inner_size([740., 540.]),
        ..Default::default()
    };
    eframe::run_native(
        "Serra",
        opts,
        Box::new(move |cc| {
            design::install(&cc.egui_ctx);
            design::apply(&cc.egui_ctx, cfg.appearance);
            Ok(Box::new(app::App::new(root, cfg, notice, minimized)))
        }),
    )
    .map_err(|e| anyhow::anyhow!("{e}"))
}
fn main() {
    if let Err(e) = start() {
        if std::env::args_os().len() == 1 {
            rfd::MessageDialog::new()
                .set_title("Serra")
                .set_description(format!("{e:#}"))
                .show();
        } else {
            eprintln!("{e:#}");
        }
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::ensure;
    use sha2::{Digest, Sha256};
    use std::{fs, io::Write, time::Duration};
    fn sandbox() -> Result<tempfile::TempDir> {
        let path = platform::data()?.join("test-work");
        fs::create_dir_all(&path)?;
        Ok(tempfile::tempdir_in(path)?)
    }
    fn setup() -> Result<tempfile::TempDir> {
        let dir = sandbox()?;
        let r="rule SerraSynthetic { strings: $a = \"serra unit pattern v1\" condition: $a }";
        let b = definitions::Bundle {
            profile: 0,
            checksum: String::new(),
            release: "test".into(),
            digest: String::new(),
            hash_revision: String::new(),
            rules: r.into(),
            hashes: Default::default(),
            extra_hashes: Vec::new(),
            bad_ips: Vec::new(),
            count: 1,
        };
        b.install(&dir.path().join("definitions.json"))?;
        Ok(dir)
    }
    #[test]
    fn vault_selection_restore_and_destroy() -> Result<()> {
        let root = setup()?;
        let files = sandbox()?;
        let scan = engine::Engine::open(root.path())?;
        let mut entries = Vec::new();
        for name in ["keep", "restore", "destroy"] {
            let path = files.path().join(name);
            fs::write(&path, engine::FIXTURE)?;
            let f = scan
                .file(&path, "Test", &AtomicBool::new(false))?
                .0
                .unwrap();
            vault::isolate(root.path(), &f)?;
            entries.push(store::read::<vault::Entry>(
                &root.path().join("vault").join(format!("{}.json", f.id())),
            )?);
        }
        let dest = &entries[1].finding.path;
        fs::write(dest, b"existing file")?;
        assert!(vault::resolve(root.path(), &entries[1], true).is_err());
        assert_eq!(fs::read(dest)?, b"existing file");
        fs::remove_file(dest)?;
        vault::resolve(root.path(), &entries[1], true)?;
        assert_eq!(fs::read(dest)?, engine::FIXTURE);
        assert!(vault::user_restored(root.path(), &entries[1].finding));
        vault::resolve(root.path(), &entries[2], false)?;
        assert!(!entries[2].finding.path.exists());
        let remaining = store::items::<vault::Entry>(&root.path().join("vault"));
        assert_eq!(remaining.len(), 1);
        assert_eq!(remaining[0].key, entries[0].key);
        vault::resolve(root.path(), &remaining[0], true)?;
        assert!(store::items::<vault::Entry>(&root.path().join("vault")).is_empty());
        Ok(())
    }
    #[test]
    fn startup_modes_and_migration() {
        use store::Startup::*;
        let c: store::Config =
            serde_json::from_str(r#"{"realtime":true,"auto":true,"folders":[]}"#).unwrap();
        assert_eq!(c.startup, Background);
        assert_eq!(c.appearance, store::Appearance::Light);
        assert_eq!(Background.arguments(true), Some(" --watch"));
        assert_eq!(Off.arguments(true), None);
        assert_eq!(Background.arguments(false), None);
        assert_eq!(Dashboard.arguments(false), Some(""));
        assert_eq!(Minimized.arguments(true), Some(" --minimized"));
    }
    #[test]
    fn files_archives_vault_and_replacement() -> Result<()> {
        let data = setup()?;
        let folder = sandbox()?;
        let p = folder.path().join("sample with spaces.txt");
        fs::write(&p, engine::FIXTURE)?;
        let off = AtomicBool::new(false);
        let scanner = engine::Engine::open(data.path())?;
        let finding = scanner.file(&p, "Test", &off)?.0.unwrap();
        assert!(finding.confirmed);
        fs::write(&p, b"different data")?;
        assert!(vault::isolate(data.path(), &finding).is_err());
        assert!(p.exists());
        fs::write(&p, engine::FIXTURE)?;
        vault::isolate(data.path(), &finding)?;
        assert!(!p.exists());
        let e: Vec<vault::Entry> = store::items(&data.path().join("vault"));
        let restored = folder.path().join("restored.txt");
        vault::restore_copy(data.path(), &e[0], &restored)?;
        assert_eq!(fs::read(&restored)?, engine::FIXTURE);
        assert!(vault::restore_copy(data.path(), &e[0], &restored).is_err());
        let archive = folder.path().join("container.zip");
        let mut zip = zip::ZipWriter::new(fs::File::create(&archive)?);
        zip.start_file("example.txt", zip::write::FileOptions::default())?;
        zip.write_all(engine::FIXTURE)?;
        zip.finish()?;
        assert!(scanner.file(&archive, "test", &off)?.0.unwrap().confirmed);
        fs::write(&p, b"prefix serra unit pattern v1 suffix")?;
        assert!(!scanner.file(&p, "test", &off)?.0.unwrap().confirmed);
        fs::write(&p, b"ordinary file")?;
        assert!(scanner.file(&p, "test", &off)?.0.is_none());
        let report = engine::scan(
            data.path(),
            engine::Kind::Custom,
            vec![folder.path().to_path_buf(), p],
            &off,
            |_, _| {},
        )?;
        assert_eq!(report.detected, 2);
        assert_eq!(report.scanned, 3);
        Ok(())
    }
    #[test]
    fn cancel_and_no_scanner_without_definitions() -> Result<()> {
        let data = setup()?;
        let empty = sandbox()?;
        assert!(engine::Engine::open(empty.path()).is_err());
        let p = empty.path().join("ok");
        fs::write(&p, b"ok")?;
        let result = engine::scan(
            data.path(),
            engine::Kind::Custom,
            vec![p],
            &AtomicBool::new(true),
            |_, _| {},
        )?;
        assert!(result.cancelled);
        assert!(!platform::drives().is_empty());
        assert!(!platform::quick().is_empty());
        Ok(())
    }
    #[test]
    fn independent_indicators_and_coverage_limits() -> Result<()> {
        let data = setup()?;
        let folder = sandbox()?;
        let file = folder.path().join("fixture.txt");
        let single = b"benign hash-only example";
        let both = b"harmless serra unit pattern v1 example";
        let mut bundle = definitions::load(data.path())?;
        for sample in [single.as_slice(), both.as_slice()] {
            bundle.hashes.insert(
                format!("{:x}", Sha256::digest(sample)),
                "fixture indicator".into(),
            );
        }
        bundle.install(&data.path().join("definitions.json"))?;
        let engine = engine::Engine::open(data.path())?;
        let off = AtomicBool::new(false);
        fs::write(&file, single)?;
        assert!(!engine.file(&file, "Test", &off)?.0.unwrap().confirmed);
        fs::write(&file, both)?;
        assert!(engine.file(&file, "Test", &off)?.0.unwrap().confirmed);
        fs::File::create(&file)?.set_len(32 * 1024 * 1024 + 1)?;
        let (hit, partial) = engine.file(&file, "Test", &off)?;
        assert!(partial && hit.is_none());
        for kind in [engine::Kind::Quick, engine::Kind::Complete] {
            let report =
                engine::scan(data.path(), kind, vec![], &AtomicBool::new(true), |_, _| {})?;
            assert!(report.cancelled);
            assert_eq!(report.scanned, 0);
        }
        let config_path = data.path().join("definitions.json");
        let mut tampered = definitions::load(data.path())?;
        tampered.rules.push(' ');
        store::save(&config_path, &tampered)?;
        assert!(definitions::load(data.path()).is_err());
        Ok(())
    }
    #[test]
    #[ignore = "downloads the current public definitions"]
    fn automatic_check_after_switching_from_manual() -> Result<()> {
        let dir = sandbox()?;
        let files = sandbox()?;
        let root = dir.path().to_owned();
        let mut cfg = store::Config {
            startup: Default::default(),
            appearance: Default::default(),
            auto: false,
            realtime: true,
            folders: vec![files.path().to_owned()],
            downloads: false,
            live_monitor: false,
            network_monitor: false,
            usb_guard: false,
            allowlist: Vec::new(),
            scan_schedule: Default::default(),
            scan_schedule_kind: "Quick".into(),
            scan_hour: 2,
            scan_minute: 0,
            scan_weekday: 0,
            virustotal_key: String::new(),
            update_schedule: Default::default(),
            update_hours: 1,
            update_hour: 9,
            update_minute: 0,
            ..store::Config::initial()
        };
        cfg.save(&root)?;
        let r = root.clone();
        let worker = std::thread::spawn(move || watch::run(&r));
        std::thread::sleep(Duration::from_secs(4));
        let stayed_manual = !root.join("definitions.json").exists();
        cfg.auto = true;
        cfg.save(&root)?;
        let until = std::time::Instant::now() + Duration::from_secs(110);
        while !root.join("update.json").exists() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(200));
        }
        cfg.auto = false;
        cfg.realtime = false;
        cfg.save(&root)?;
        worker.join().unwrap()?;
        assert!(stayed_manual);
        let result: definitions::Update = store::read(&root.join("update.json"))?;
        ensure!(
            result.error.is_empty(),
            "Automatic updater: {}",
            result.error
        );
        assert_eq!(result.rules, definitions::load(&root)?.count);
        Ok(())
    }
    #[test]
    fn completed_download_outside_watched_folders() -> Result<()> {
        use std::sync::OnceLock;
        static VOLUME: OnceLock<PathBuf> = OnceLock::new();
        let data = setup()?;
        let volume = sandbox()?;
        let elsewhere = volume.path().join("Save As destination");
        fs::create_dir(&elsewhere)?;
        VOLUME.set(volume.path().to_owned()).unwrap();
        let root = data.path().to_owned();
        let mut cfg = store::Config {
            startup: Default::default(),
            appearance: Default::default(),
            auto: false,
            realtime: true,
            downloads: true,
            live_monitor: false,
            network_monitor: false,
            usb_guard: false,
            allowlist: Vec::new(),
            scan_schedule: Default::default(),
            scan_schedule_kind: "Quick".into(),
            scan_hour: 2,
            scan_minute: 0,
            scan_weekday: 0,
            virustotal_key: String::new(),
            update_schedule: Default::default(),
            update_hours: 1,
            update_hour: 9,
            update_minute: 0,
            folders: vec![],
            ..store::Config::initial()
        };
        cfg.save(&root)?;
        let r = root.clone();
        let bg = std::thread::spawn(move || {
            watch::run_with_volumes(&r, || vec![VOLUME.get().unwrap().clone()])
        });
        let start = std::time::Instant::now();
        while !root.join("monitor.json").exists() && start.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100));
        }
        let part = elsewhere.join("sample.crdownload");
        let done = elsewhere.join("sample.unknown");
        fs::write(&part, engine::FIXTURE)?;
        std::thread::sleep(Duration::from_millis(1000));
        let incomplete_untouched = part.exists();
        fs::rename(&part, &done)?;
        while done.exists() && start.elapsed() < Duration::from_secs(18) {
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!done.exists());
        let held = store::items::<vault::Entry>(&root.join("vault"));
        vault::resolve(&root, &held[0], true)?;
        std::thread::sleep(Duration::from_millis(1800));
        assert_eq!(fs::read(&done)?, engine::FIXTURE);
        let replacement = elsewhere.join("replacement.crdownload");
        fs::write(&replacement, engine::FIXTURE)?;
        fs::remove_file(&done)?;
        fs::rename(replacement, &done)?;
        let until = std::time::Instant::now() + Duration::from_secs(8);
        while done.exists() && std::time::Instant::now() < until {
            std::thread::sleep(Duration::from_millis(100));
        }
        cfg.realtime = false;
        cfg.save(&root)?;
        bg.join().unwrap()?;
        assert!(incomplete_untouched);
        assert!(!done.exists());
        let entries = store::items::<vault::Entry>(&root.join("vault"));
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].finding.path, done);
        Ok(())
    }
    #[test]
    fn background_watch_quarantines_after_write() -> Result<()> {
        let data = setup()?;
        let folder = sandbox()?;
        let root = data.path().to_owned();
        let mut cfg = store::Config {
            startup: Default::default(),
            appearance: Default::default(),
            auto: false,
            realtime: true,
            folders: vec![folder.path().to_owned()],
            downloads: false,
            live_monitor: false,
            network_monitor: false,
            usb_guard: false,
            allowlist: Vec::new(),
            scan_schedule: Default::default(),
            scan_schedule_kind: "Quick".into(),
            scan_hour: 2,
            scan_minute: 0,
            scan_weekday: 0,
            virustotal_key: String::new(),
            update_schedule: Default::default(),
            update_hours: 1,
            update_hour: 9,
            update_minute: 0,
            ..store::Config::initial()
        };
        cfg.save(&root)?;
        let r = root.clone();
        let bg = std::thread::spawn(move || watch::run(&r));
        let path = folder.path().join("harmless.txt");
        let bound = std::time::Instant::now();
        while !root.join("monitor.json").is_file() && bound.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(100))
        }
        fs::write(&path, engine::FIXTURE)?;
        while path.exists() && bound.elapsed() < Duration::from_secs(15) {
            std::thread::sleep(Duration::from_millis(150))
        }
        cfg.realtime = false;
        cfg.save(&root)?;
        bg.join().unwrap()?;
        ensure!(!path.exists(), "monitor did not isolate fixture");
        let v = store::items::<vault::Entry>(&root.join("vault"));
        assert_eq!(v.len(), 1);
        assert_eq!(
            v[0].finding.digest,
            format!("{:x}", Sha256::digest(engine::FIXTURE))
        );
        Ok(())
    }
}
