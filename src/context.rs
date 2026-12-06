use crate::{
    engine, platform,
    store::{self, Config, Finding, Report, VtReport},
};
use anyhow::Result;
use rfd::{MessageButtons, MessageDialog, MessageDialogResult, MessageLevel};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
    ptr,
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    Storage::FileSystem::{MoveFileExW, MOVEFILE_DELAY_UNTIL_REBOOT},
    System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER, KEY_WRITE,
        REG_OPTION_NON_VOLATILE, REG_SZ,
    },
};

const VT_LIMIT_PER_MIN: usize = 4;
const VT_WINDOW_SECS: u64 = 62;

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn reg_set_str(subkey: &str, name: Option<&str>, value: &str) -> bool {
    let subkey_w = wide(subkey);
    let val_w = wide(value);
    let name_w = name.map(wide);
    unsafe {
        let mut key: HKEY = ptr::null_mut();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut key,
            ptr::null_mut(),
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let name_ptr = name_w.as_ref().map_or(ptr::null(), |v| v.as_ptr());
        let ok = RegSetValueExW(
            key,
            name_ptr,
            0,
            REG_SZ,
            val_w.as_ptr().cast(),
            (val_w.len() * 2) as u32,
        ) == ERROR_SUCCESS;
        RegCloseKey(key);
        ok
    }
}

pub fn install_menu() -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe_str = exe.display().to_string();
    let ico = exe
        .parent()
        .map(|d| d.join("Serra-Wing.ico"))
        .filter(|p| p.is_file())
        .map(|p| p.display().to_string())
        .unwrap_or_else(|| format!("{exe_str},0"));

    for scope in [r"Software\Classes\*\shell", r"Software\Classes\Directory\shell"] {
        let root_key = format!(r"{scope}\SerraAntiVirus");
        reg_set_str(&root_key, Some("MUIVerb"), "Serra AntiVirus");
        reg_set_str(&root_key, Some("Icon"), &ico);
        reg_set_str(&root_key, Some("SubCommands"), "");
        reg_set_str(&root_key, Some("MultiSelectModel"), "Player");

        let sub = format!(r"{root_key}\shell");

        // 1. Scan selected files
        let scan_key = format!(r"{sub}\01_Scan");
        reg_set_str(&scan_key, Some("MUIVerb"), "Scan selected files");
        reg_set_str(&scan_key, Some("Icon"), &ico);
        reg_set_str(
            &format!(r"{scan_key}\command"),
            None,
            &format!("\"{exe_str}\" --context-scan \"%1\""),
        );

        // 2. Scan files with VirusTotal
        let vt_key = format!(r"{sub}\02_VirusTotal");
        reg_set_str(&vt_key, Some("MUIVerb"), "Scan files with VirusTotal");
        reg_set_str(&vt_key, Some("Icon"), &ico);
        reg_set_str(
            &format!(r"{vt_key}\command"),
            None,
            &format!("\"{exe_str}\" --context-vt \"%1\""),
        );

        // 3. Delete with Serra
        let del_key = format!(r"{sub}\03_Delete");
        reg_set_str(&del_key, Some("MUIVerb"), "Delete with Serra");
        reg_set_str(&del_key, Some("Icon"), "shell32.dll,-240");
        reg_set_str(
            &format!(r"{del_key}\command"),
            None,
            &format!("\"{exe_str}\" --context-delete \"%1\""),
        );
    }
    Ok(())
}

/// Batches simultaneous Explorer right-click invocations for multi-selected files.
pub fn collect_batch(root: &Path, tag: &str, args: &[PathBuf]) -> Option<Vec<PathBuf>> {
    let queue_dir = root.join("context_queue");
    let _ = fs::create_dir_all(&queue_dir);
    let qfile = queue_dir.join(format!("{tag}.txt"));

    // Serialize appending paths via a short file-append lock
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&qfile) {
        for p in args {
            let _ = writeln!(f, "{}", p.display());
        }
        let _ = f.flush();
    }

    // Only one leader instance waits and processes the full multi-select batch
    let Ok(Some(_leader)) = platform::Instance::lock(&format!("ContextBatch.{tag}")) else {
        return None;
    };
    thread::sleep(Duration::from_millis(380));
    let mut paths = Vec::new();
    if let Ok(text) = fs::read_to_string(&qfile) {
        for line in text.lines() {
            let trimmed = line.trim();
            if !trimmed.is_empty() {
                let p = PathBuf::from(trimmed);
                if !paths.contains(&p) {
                    paths.push(p);
                }
            }
        }
    }
    let _ = fs::remove_file(&qfile);
    if paths.is_empty() {
        paths = args.to_vec();
    }
    Some(paths)
}

fn load_vt_timestamps(root: &Path, now: u64) -> Vec<u64> {
    let mut list: Vec<u64> = store::read(&root.join("vt_rate.json")).unwrap_or_default();
    list.retain(|&ts| now.saturating_sub(ts) < VT_WINDOW_SECS);
    list
}

fn save_vt_timestamps(root: &Path, list: &[u64]) {
    let _ = store::save(&root.join("vt_rate.json"), &list);
}

#[derive(Clone, Serialize, Deserialize)]
pub struct UiScanRequest {
    pub kind: String,
    pub paths: Vec<PathBuf>,
}

pub fn send_ui_request(root: &Path, kind: &str, paths: Vec<PathBuf>) -> Result<()> {
    let req = UiScanRequest {
        kind: kind.to_owned(),
        paths,
    };
    store::save(&root.join("ui_request.json"), &req)?;
    if let Ok(exe) = std::env::current_exe() {
        let _ = Command::new(exe).creation_flags(0x08000000).spawn();
    }
    Ok(())
}

pub fn take_ui_request(root: &Path) -> Option<UiScanRequest> {
    let p = root.join("ui_request.json");
    if !p.is_file() {
        return None;
    }
    let req = store::read(&p).ok();
    let _ = fs::remove_file(&p);
    req
}

pub fn vt_remaining(root: &Path) -> usize {
    let list = load_vt_timestamps(root, store::now());
    VT_LIMIT_PER_MIN.saturating_sub(list.len())
}

/// Shared 4-per-minute VirusTotal token check + record across all Serra scans.
pub fn take_vt_token(root: &Path) -> bool {
    let now = store::now();
    let mut list = load_vt_timestamps(root, now);
    if list.len() >= VT_LIMIT_PER_MIN {
        return false;
    }
    list.push(now);
    save_vt_timestamps(root, &list);
    true
}

fn show_info(title: &str, body: &str, level: MessageLevel) {
    MessageDialog::new()
        .set_title(title)
        .set_level(level)
        .set_description(body)
        .show();
}

pub fn run_scan(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    let cancel = AtomicBool::new(false);
    match engine::scan(root, engine::Kind::Custom, paths, &cancel, |_, _| {}) {
        Ok(report) => {
            let level = if report.detected > 0 {
                MessageLevel::Warning
            } else {
                MessageLevel::Info
            };
            let msg = if report.detected > 0 {
                format!(
                    "Scan complete!\n\nFiles checked: {}\nThreats found: {}\nSkipped: {}\n\nOpen Serra → Findings to review or quarantine detected files.",
                    report.scanned, report.detected, report.skipped
                )
            } else {
                format!(
                    "Scan complete — no threats found.\n\nFiles checked: {}\nSkipped: {}",
                    report.scanned, report.skipped
                )
            };
            show_info("Serra AntiVirus — Scan Results", &msg, level);
        }
        Err(e) => {
            show_info(
                "Serra AntiVirus",
                &format!("Could not complete scan:\n{e}"),
                MessageLevel::Error,
            );
        }
    }
    Ok(())
}

pub fn expand_files(paths: &[PathBuf]) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for p in paths {
        if p.is_file() {
            if !files.contains(p) {
                files.push(p.clone());
            }
        } else if p.is_dir() {
            for e in walkdir::WalkDir::new(p)
                .follow_links(false)
                .into_iter()
                .flatten()
            {
                if e.file_type().is_file() {
                    let fp = e.into_path();
                    if !files.contains(&fp) {
                        files.push(fp);
                    }
                }
            }
        }
    }
    files
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 128 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[derive(Clone)]
pub enum VtFileOutcome {
    Flagged { report: VtReport, finding: Finding },
    Suspicious { report: VtReport, finding: Finding },
    Clean { total: u64 },
    Unknown,
    Skipped(String),
}

#[derive(Clone)]
pub struct VtScanItem {
    pub path: PathBuf,
    pub digest: String,
    pub outcome: VtFileOutcome,
}

#[derive(Clone)]
pub struct VtScanSummary {
    pub items: Vec<VtScanItem>,
    pub threats: u64,
    pub clean: u64,
    pub unknown: u64,
    pub skipped: u64,
    pub cancelled: bool,
    pub hit_rate_limit: bool,
    pub notice: String,
}

enum VtResult {
    Flagged(VtReport),
    Suspicious(VtReport),
    Clean { total: u64 },
    Unknown,
    RateLimited,
    Error(String),
}

fn query_vt_once(api_key: &str, digest: &str) -> VtResult {
    let Ok(mut cmd) = platform::system("curl.exe") else {
        return VtResult::Error("Network tool unavailable.".into());
    };
    let url = format!("https://www.virustotal.com/api/v3/files/{digest}");
    let header = format!("x-apikey: {api_key}");
    let out = match cmd
        .args([
            "--disable",
            "--silent",
            "--proto",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "--write-out",
            "\n%{http_code}",
            "--header",
            &header,
            &url,
        ])
        .output()
    {
        Ok(o) => o,
        Err(e) => return VtResult::Error(e.to_string()),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let (body, code) = match text.rsplit_once('\n') {
        Some((b, c)) => (b, c.trim()),
        None => (text.as_ref(), ""),
    };
    match code {
        "404" => VtResult::Unknown,
        "429" => VtResult::RateLimited,
        "401" | "403" => VtResult::Error("Invalid VirusTotal API key.".into()),
        "200" => {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(body) else {
                return VtResult::Error("Unexpected VirusTotal response.".into());
            };
            let Some(report) = VtReport::parse_json(&v) else {
                return VtResult::Error("Unexpected VirusTotal response.".into());
            };
            if report.is_flagged() {
                VtResult::Flagged(report)
            } else if report.is_suspicious() {
                VtResult::Suspicious(report)
            } else {
                VtResult::Clean {
                    total: report.total,
                }
            }
        }
        other => VtResult::Error(format!("VirusTotal returned status {other}.")),
    }
}

pub fn run_virustotal_selected(
    root: &Path,
    files: &[PathBuf],
    cancel: &AtomicBool,
    mut progress: impl FnMut(&Report, &Path),
) -> Result<VtScanSummary> {
    let cfg = Config::load(root).unwrap_or_else(|_| Config::initial());
    let key = cfg.virustotal_key.trim().to_owned();
    anyhow::ensure!(
        !key.is_empty(),
        "No VirusTotal key saved. Open Settings to paste your free VirusTotal key."
    );
    let mut report = Report {
        kind: "VirusTotal scan".into(),
        at: store::now(),
        total: files.len() as u64,
        ..Default::default()
    };
    let mut lines = Vec::new();
    let mut items = Vec::new();
    let mut clean = 0u64;
    let mut unknown = 0u64;
    let mut hit_429 = false;

    for file in files {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            break;
        }
        progress(&report, file);
        let name = file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("File");
        if !take_vt_token(root) {
            hit_429 = true;
            report.skipped += 1;
            let msg = "Skipped (4-per-minute limit reached)".to_owned();
            lines.push(format!("{name}: {msg}"));
            items.push(VtScanItem {
                path: file.clone(),
                digest: String::new(),
                outcome: VtFileOutcome::Skipped(msg),
            });
            break;
        }
        let digest = match sha256_file(file) {
            Ok(d) => d,
            Err(_) => {
                report.skipped += 1;
                let msg = "Could not read file".to_owned();
                lines.push(format!("{name}: {msg}"));
                items.push(VtScanItem {
                    path: file.clone(),
                    digest: String::new(),
                    outcome: VtFileOutcome::Skipped(msg),
                });
                continue;
            }
        };
        match query_vt_once(&key, &digest) {
            VtResult::Flagged(vt) => {
                report.scanned += 1;
                report.detected += 1;
                let label_suffix = if vt.threat_label.is_empty() {
                    String::new()
                } else {
                    format!(" ({})", vt.threat_label)
                };
                lines.push(format!(
                    "{name}: THREAT ({}/{} engines){label_suffix}",
                    vt.malicious, vt.total
                ));
                let finding = Finding {
                    path: file.clone(),
                    digest: digest.clone(),
                    name: vt.headline(),
                    confirmed: vt.malicious >= 3,
                    at: store::now(),
                    origin: "VirusTotal scan".into(),
                    detail: vt.short_detail(),
                    vt: Some(vt.clone()),
                };
                let _ = finding.save(root);
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Flagged {
                        report: vt,
                        finding,
                    },
                });
            }
            VtResult::Suspicious(vt) => {
                report.scanned += 1;
                report.detected += 1;
                lines.push(format!(
                    "{name}: Suspicious ({}/{} engines)",
                    vt.suspicious, vt.total
                ));
                let finding = Finding {
                    path: file.clone(),
                    digest: digest.clone(),
                    name: vt.headline(),
                    confirmed: false,
                    at: store::now(),
                    origin: "VirusTotal scan".into(),
                    detail: vt.short_detail(),
                    vt: Some(vt.clone()),
                };
                let _ = finding.save(root);
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Suspicious {
                        report: vt,
                        finding,
                    },
                });
            }
            VtResult::Clean { total } => {
                report.scanned += 1;
                clean += 1;
                lines.push(format!("{name}: Clean (0/{total} engines)"));
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Clean { total },
                });
            }
            VtResult::Unknown => {
                report.scanned += 1;
                unknown += 1;
                lines.push(format!("{name}: Not in VirusTotal database"));
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Unknown,
                });
            }
            VtResult::RateLimited => {
                hit_429 = true;
                report.skipped += 1;
                let msg = "Rate limit reached, wait 1 minute".to_owned();
                lines.push(format!("{name}: {msg}"));
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Skipped(msg),
                });
                break;
            }
            VtResult::Error(err) => {
                report.skipped += 1;
                lines.push(format!("{name}: {err}"));
                items.push(VtScanItem {
                    path: file.clone(),
                    digest,
                    outcome: VtFileOutcome::Skipped(err),
                });
            }
        }
        progress(&report, file);
    }
    report.ended = store::now();
    let _ = store::save(
        &root.join("history").join(format!(
            "{}-{}.json",
            report.at,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        )),
        &report,
    );
    let mut notice = format!(
        "VirusTotal scan {}: {}",
        if report.cancelled {
            "cancelled"
        } else {
            "complete"
        },
        lines.join(" · ")
    );
    if hit_429 {
        notice.push_str(" (VirusTotal allows 4 scans per minute; wait 1 minute for more.)");
    }
    Ok(VtScanSummary {
        items,
        threats: report.detected,
        clean,
        unknown,
        skipped: report.skipped,
        cancelled: report.cancelled,
        hit_rate_limit: hit_429,
        notice,
    })
}

pub fn run_virustotal(root: &Path, paths: Vec<PathBuf>) -> Result<()> {
    let cfg = Config::load(root).unwrap_or_else(|_| Config::initial());
    let key = cfg.virustotal_key.trim().to_owned();
    if key.is_empty() {
        show_info(
            "Serra AntiVirus — VirusTotal",
            "No VirusTotal key is saved yet.\n\nOpen Serra → Settings and paste your free VirusTotal key first.",
            MessageLevel::Warning,
        );
        return Ok(());
    }

    let files = expand_files(&paths);
    if files.is_empty() {
        show_info(
            "Serra AntiVirus — VirusTotal",
            "No files were found to scan.",
            MessageLevel::Info,
        );
        return Ok(());
    }

    let now = store::now();
    let mut timestamps = load_vt_timestamps(root, now);
    let remaining = VT_LIMIT_PER_MIN.saturating_sub(timestamps.len());

    if remaining == 0 {
        show_info(
            "Serra AntiVirus — VirusTotal Limit Reached",
            "You have already used all 4 VirusTotal scans allowed per minute.\n\nPlease wait 1 minute and try again for more VirusTotal scans.",
            MessageLevel::Warning,
        );
        return Ok(());
    }

    let mut limit_notice = false;
    if files.len() > remaining {
        limit_notice = true;
        let skipped = files.len() - remaining;
        show_info(
            "Serra AntiVirus — 4 Files Per Minute Limit",
            &format!(
                "VirusTotal's free plan allows up to 4 scans per minute ({remaining} available right now).\n\nSerra will scan the first {remaining} file(s) now. Please wait 1 minute if you'd like to scan the remaining {skipped} file(s)."
            ),
            MessageLevel::Warning,
        );
    }

    let mut lines = Vec::new();
    let mut any_threat = false;
    let mut hit_429 = false;

    for file in files.iter().take(remaining) {
        let name = file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("File");
        let digest = match sha256_file(file) {
            Ok(d) => d,
            Err(_) => {
                lines.push(format!("• {name}: Could not read file"));
                continue;
            }
        };
        timestamps.push(store::now());
        save_vt_timestamps(root, &timestamps);

        match query_vt_once(&key, &digest) {
            VtResult::Flagged(vt) => {
                any_threat = true;
                let details = vt.plain_report(&digest);
                lines.push(format!(
                    "• {name}: THREAT ({}/{} antivirus engines flagged it)\n{details}",
                    vt.malicious, vt.total
                ));
                let finding = Finding {
                    path: file.clone(),
                    digest,
                    name: vt.headline(),
                    confirmed: vt.malicious >= 3,
                    at: store::now(),
                    origin: "VirusTotal right-click scan".into(),
                    detail: vt.short_detail(),
                    vt: Some(vt),
                };
                let _ = finding.save(root);
            }
            VtResult::Suspicious(vt) => {
                any_threat = true;
                let details = vt.plain_report(&digest);
                lines.push(format!(
                    "• {name}: Suspicious ({}/{} engines marked suspicious)\n{details}",
                    vt.suspicious, vt.total
                ));
                let finding = Finding {
                    path: file.clone(),
                    digest,
                    name: vt.headline(),
                    confirmed: false,
                    at: store::now(),
                    origin: "VirusTotal right-click scan".into(),
                    detail: vt.short_detail(),
                    vt: Some(vt),
                };
                let _ = finding.save(root);
            }
            VtResult::Clean { total } => {
                lines.push(format!("• {name}: Clean (0/{total} engines)"));
            }
            VtResult::Unknown => {
                lines.push(format!(
                    "• {name}: Not found on VirusTotal (file was not uploaded)"
                ));
            }
            VtResult::RateLimited => {
                hit_429 = true;
                lines.push(format!(
                    "• {name}: Stopped — VirusTotal 4-per-minute limit reached"
                ));
                break;
            }
            VtResult::Error(err) => {
                lines.push(format!("• {name}: {err}"));
            }
        }
    }

    let mut summary = lines.join("\n");
    if any_threat {
        summary.push_str("\n\nFlagged files were added to Serra → Findings for review.");
    }
    if hit_429 {
        summary.push_str(
            "\n\nReminder: VirusTotal allows 4 scans per minute. Please wait 1 minute for more scans.",
        );
    } else if limit_notice {
        summary.push_str("\n\nWait 1 minute before scanning the remaining files.");
    }

    show_info(
        "Serra AntiVirus — VirusTotal Results",
        &summary,
        if any_threat || hit_429 {
            MessageLevel::Warning
        } else {
            MessageLevel::Info
        },
    );
    Ok(())
}

#[allow(clippy::permissions_set_readonly_false)]
fn force_delete_path(path: &Path) -> Result<bool> {
    if path.is_file() {
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            if perms.readonly() {
                perms.set_readonly(false);
                let _ = fs::set_permissions(path, perms);
            }
        }
        if fs::remove_file(path).is_ok() {
            return Ok(true);
        }
    } else if path.is_dir() {
        for e in walkdir::WalkDir::new(path).into_iter().flatten() {
            if let Ok(meta) = e.metadata() {
                let mut perms = meta.permissions();
                if perms.readonly() {
                    perms.set_readonly(false);
                    let _ = fs::set_permissions(e.path(), perms);
                }
            }
        }
        if fs::remove_dir_all(path).is_ok() {
            return Ok(true);
        }
    }
    // Locked by Windows/another app -> schedule permanent deletion on next restart
    let w = wide(&path.display().to_string());
    let scheduled = unsafe { MoveFileExW(w.as_ptr(), ptr::null(), MOVEFILE_DELAY_UNTIL_REBOOT) != 0 };
    if scheduled {
        Ok(false) // scheduled for reboot
    } else {
        anyhow::bail!("Could not delete {}", path.display())
    }
}

pub fn run_delete(paths: Vec<PathBuf>) -> Result<()> {
    if paths.is_empty() {
        return Ok(());
    }
    let preview: String = paths
        .iter()
        .take(8)
        .map(|p| format!("• {}", p.display()))
        .collect::<Vec<_>>()
        .join("\n");
    let extra = if paths.len() > 8 {
        format!("\n...and {} more item(s).", paths.len() - 8)
    } else {
        String::new()
    };
    let confirm = MessageDialog::new()
        .set_title("Delete with Serra")
        .set_level(MessageLevel::Warning)
        .set_buttons(MessageButtons::YesNo)
        .set_description(format!(
            "Permanently delete {} item(s)? This skips the Recycle Bin and cannot be undone.\n\n{}{}",
            paths.len(),
            preview,
            extra
        ))
        .show();
    if confirm != MessageDialogResult::Yes {
        return Ok(());
    }

    let mut deleted = 0usize;
    let mut on_reboot = 0usize;
    let mut failed = 0usize;
    for p in &paths {
        match force_delete_path(p) {
            Ok(true) => deleted += 1,
            Ok(false) => on_reboot += 1,
            Err(_) => failed += 1,
        }
    }

    let mut msg = format!("Deleted: {deleted} item(s).");
    if on_reboot > 0 {
        msg.push_str(&format!(
            "\nScheduled for removal on next restart (currently in use): {on_reboot} item(s)."
        ));
    }
    if failed > 0 {
        msg.push_str(&format!(
            "\nCould not remove (protected or permission denied): {failed} item(s)."
        ));
    }
    show_info(
        "Delete with Serra",
        &msg,
        if failed > 0 {
            MessageLevel::Warning
        } else {
            MessageLevel::Info
        },
    );
    Ok(())
}
