use crate::{
    definitions, platform,
    store::{self, Finding, Report},
};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    fs::{self, File},
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
    time::{Duration, Instant, SystemTime},
};
pub const CONTENT: usize = 32 * 1024 * 1024;
const EXPANDED: usize = 48 * 1024 * 1024;
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
pub const FIXTURE: &[u8] = b"Serra harmless detection fixture v1\n";
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Quick,
    Complete,
    Custom,
}
impl Kind {
    pub fn title(self) -> &'static str {
        match self {
            Self::Quick => "Quick scan",
            Self::Complete => "Complete scan",
            Self::Custom => "Custom scan",
        }
    }
}
pub struct Engine {
    root: PathBuf,
    rules: boreal::Scanner,
    hashes: BTreeMap<String, String>,
    extra_hashes: HashSet<String>,
    test_hash: String,
    allowlist: Vec<PathBuf>,
    vt_key: String,
    vt_cache: Mutex<HashMap<String, Option<Hit>>>,
    vt_timestamps: Mutex<VecDeque<Instant>>,
}
#[derive(Clone)]
struct Hit {
    label: String,
    confirmed: bool,
}
struct Budget {
    bytes: usize,
    entries: usize,
    limited: bool,
}
fn parse_virustotal_stats(bytes: &[u8]) -> Option<Hit> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let stats = &v["data"]["attributes"]["last_analysis_stats"];
    let malicious = stats["malicious"].as_u64().unwrap_or(0);
    let suspicious = stats["suspicious"].as_u64().unwrap_or(0);
    let undetected = stats["undetected"].as_u64().unwrap_or(0);
    let harmless = stats["harmless"].as_u64().unwrap_or(0);
    let total = malicious + suspicious + undetected + harmless;
    if malicious >= 1 {
        Some(Hit {
            label: format!("VirusTotal: {malicious}/{total} engines flagged"),
            confirmed: malicious >= 3,
        })
    } else if suspicious >= 2 {
        Some(Hit {
            label: format!("VirusTotal: {suspicious}/{total} engines suspicious"),
            confirmed: false,
        })
    } else {
        None
    }
}
impl Engine {
    pub fn open(root: &Path) -> Result<Self> {
        let b = definitions::load(root)?;
        let cfg = store::Config::load(root).unwrap_or_else(|_| store::Config::initial());
        let vt_key = cfg.virustotal_key.trim().to_owned();
        Ok(Self {
            root: root.to_path_buf(),
            rules: definitions::compile(&b.rules)?,
            hashes: b.hashes,
            extra_hashes: b.extra_hashes.into_iter().collect(),
            test_hash: format!("{:x}", Sha256::digest(FIXTURE)),
            allowlist: cfg.allowlist,
            vt_key,
            vt_cache: Mutex::new(HashMap::new()),
            vt_timestamps: Mutex::new(VecDeque::new()),
        })
    }
    pub fn is_allowed(&self, path: &Path) -> bool {
        store::path_allowed(&self.allowlist, path)
    }
    fn virustotal(&self, digest: &str, cancel: &AtomicBool) -> Option<Hit> {
        if self.vt_key.is_empty() || cancel.load(Ordering::Relaxed) {
            return None;
        }
        if let Ok(cache) = self.vt_cache.lock() {
            if let Some(cached) = cache.get(digest) {
                return cached.clone();
            }
        }
        if let Ok(mut times) = self.vt_timestamps.lock() {
            let now = Instant::now();
            while times
                .front()
                .is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(61))
            {
                times.pop_front();
            }
            if times.len() >= 4 || !crate::context::take_vt_token(&self.root) {
                return None;
            }
            times.push_back(now);
        }
        let Ok(mut cmd) = platform::system("curl.exe") else {
            return None;
        };
        let url = format!("https://www.virustotal.com/api/v3/files/{digest}");
        let header = format!("x-apikey: {}", self.vt_key);
        let out = cmd
            .args([
                "--disable",
                "--silent",
                "--fail",
                "--proto",
                "=https",
                "--connect-timeout",
                "6",
                "--max-time",
                "12",
                "--header",
                &header,
                &url,
            ])
            .output()
            .ok();
        let hit = out
            .filter(|o| o.status.success())
            .and_then(|o| parse_virustotal_stats(&o.stdout));
        if let Ok(mut cache) = self.vt_cache.lock() {
            if cache.len() > 4096 {
                cache.clear();
            }
            cache.insert(digest.to_owned(), hit.clone());
        }
        hit
    }
    fn known(&self, digest: &str) -> Option<Hit> {
        let name = if digest == self.test_hash {
            "Serra harmless test".into()
        } else if digest == EICAR {
            "EICAR antivirus test".into()
        } else if let Some(label) = self.hashes.get(digest) {
            label.clone()
        } else if self.extra_hashes.contains(digest) {
            "Known malware hash feed".into()
        } else {
            return None;
        };
        Some(Hit {
            label: name,
            confirmed: digest == self.test_hash || digest == EICAR,
        })
    }
    fn content(
        &self,
        bytes: &[u8],
        digest: &str,
        depth: usize,
        b: &mut Budget,
        cancel: &AtomicBool,
    ) -> Result<Option<Hit>> {
        if cancel.load(Ordering::Relaxed) {
            bail!("Cancelled")
        }
        let known = self.known(digest);
        if known.as_ref().is_some_and(|h| h.confirmed) {
            return Ok(known);
        }
        let result = self.rules.scan_mem(bytes);
        let matched = match result {
            Ok(r) => r,
            Err((_, partial)) => {
                b.limited = true;
                partial
            }
        };
        let mut matches = matched.rules.iter().filter(|r| r.matched);
        let rule_hit = if let Some(first) = matches.next() {
            let vendor = first.name.split('_').next();
            let independent = matches.any(|r| r.name.split('_').next() != vendor);
            Some(Hit {
                label: first.name.replace('_', " "),
                confirmed: independent || known.is_some(),
            })
        } else {
            known
        };
        if !bytes.starts_with(b"PK\x03\x04") {
            return Ok(rule_hit);
        }
        if depth >= 2 {
            b.limited = true;
            return Ok(rule_hit);
        }
        let Ok(mut zip) = zip::ZipArchive::new(Cursor::new(bytes)) else {
            b.limited = true;
            return Ok(rule_hit);
        };
        let mut candidate = rule_hit;
        for i in 0..zip.len() {
            if cancel.load(Ordering::Relaxed) {
                bail!("Cancelled")
            }
            if b.entries == 0 || b.bytes == 0 {
                b.limited = true;
                break;
            }
            b.entries -= 1;
            let Ok(mut f) = zip.by_index(i) else {
                b.limited = true;
                continue;
            };
            if f.is_dir() {
                continue;
            }
            let max = b.bytes.min(CONTENT);
            if f.size() > max as u64 {
                b.limited = true;
                continue;
            }
            let mut raw = Vec::with_capacity(f.size().min(65536) as usize);
            let read = f.by_ref().take(max as u64 + 1).read_to_end(&mut raw);
            b.bytes = b.bytes.saturating_sub(raw.len());
            if read.is_err() || raw.len() > max {
                b.limited = true;
                continue;
            }
            let name = f
                .name()
                .chars()
                .filter(|c| !c.is_control())
                .take(80)
                .collect::<String>();
            drop(f);
            let digest = format!("{:x}", Sha256::digest(&raw));
            let hit = self.content(&raw, &digest, depth + 1, b, cancel)?;
            if let Some(mut h) = hit {
                h.label = format!("{} in {}", h.label, name);
                if h.confirmed {
                    return Ok(Some(h));
                }
                candidate = Some(h);
            }
        }
        Ok(candidate)
    }
    pub fn scan_bytes(
        &self,
        path: &Path,
        bytes: Option<&[u8]>,
        digest: &str,
        origin: &str,
        cancel: &AtomicBool,
    ) -> Result<Option<Finding>> {
        let mut budget = Budget {
            bytes: EXPANDED,
            entries: 128,
            limited: bytes.is_none(),
        };
        let mut hit = if let Some(raw) = bytes {
            self.content(raw, digest, 0, &mut budget, cancel)?
        } else {
            self.known(digest)
        };
        if !hit.as_ref().is_some_and(|h| h.confirmed) {
            if let Some(mut vt) = self.virustotal(digest, cancel) {
                if hit.is_some() {
                    vt.confirmed = true;
                }
                hit = Some(vt);
            }
        }
        Ok(hit.map(|h| Finding {
            path: path.to_owned(),
            digest: digest.to_owned(),
            name: h.label,
            confirmed: h.confirmed,
            at: store::now(),
            origin: origin.into(),
            detail: String::new(),
        }))
    }
    pub fn file(
        &self,
        path: &Path,
        origin: &str,
        cancel: &AtomicBool,
    ) -> Result<(Option<Finding>, bool)> {
        if self.is_allowed(path) {
            return Ok((None, false));
        }
        let (hit, _, limited) = self.file_with_digest(path, origin, cancel)?;
        Ok((hit, limited))
    }
    pub fn file_with_digest(
        &self,
        path: &Path,
        origin: &str,
        cancel: &AtomicBool,
    ) -> Result<(Option<Finding>, String, bool)> {
        let before = store::regular(path)?;
        let mut file = File::open(path)?;
        let mut hash = Sha256::new();
        let mut small = before.len() <= CONTENT as u64;
        let mut raw = Vec::with_capacity(if small {
            before.len().min(65536) as usize
        } else {
            0
        });
        let mut buf = vec![0; 128 * 1024];
        let mut total = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("Cancelled")
            }
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            hash.update(&buf[..n]);
            total += n as u64;
            if small {
                if total > CONTENT as u64 {
                    small = false;
                    raw = Vec::new();
                } else {
                    raw.extend_from_slice(&buf[..n]);
                }
            }
        }
        let end = file.metadata()?;
        ensure!(
            total == before.len()
                && end.len() == total
                && before.modified().ok() == end.modified().ok(),
            "File changed while being scanned"
        );
        let digest = format!("{:x}", hash.finalize());
        let mut budget = Budget {
            bytes: EXPANDED,
            entries: 128,
            limited: !small,
        };
        let mut hit = if small {
            self.content(&raw, &digest, 0, &mut budget, cancel)?
        } else {
            self.known(&digest)
        };
        if !hit.as_ref().is_some_and(|h| h.confirmed) {
            if let Some(mut vt) = self.virustotal(&digest, cancel) {
                if hit.is_some() {
                    vt.confirmed = true;
                }
                hit = Some(vt);
            }
        }
        Ok((
            hit.map(|h| Finding {
                path: path.to_owned(),
                digest: digest.clone(),
                name: h.label,
                confirmed: h.confirmed,
                at: store::now(),
                origin: origin.into(),
                detail: String::new(),
            }),
            digest,
            budget.limited,
        ))
    }
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ActiveScan {
    pub pid: u32,
    pub kind: String,
    pub scanned: u64,
    pub skipped: u64,
    pub detected: u64,
    pub total: u64,
    pub current: String,
    pub updated: u64,
}

pub fn load_active_scan(root: &Path) -> Option<ActiveScan> {
    let scan: ActiveScan = store::read(&root.join("active_scan.json")).ok()?;
    if store::now().saturating_sub(scan.updated) <= 10 {
        Some(scan)
    } else {
        None
    }
}

pub fn scan(
    root: &Path,
    kind: Kind,
    custom: Vec<PathBuf>,
    cancel: &AtomicBool,
    mut progress: impl FnMut(&Report, &Path),
) -> Result<Report> {
    let _lock = platform::Instance::lock("Scan")?
        .ok_or_else(|| anyhow::anyhow!("Another on-demand scan is running"))?;
    let engine = Engine::open(root)?;
    let cfg = store::Config::load(root).unwrap_or_else(|_| store::Config::initial());
    let mut base_roots = match kind {
        Kind::Quick => platform::quick(),
        Kind::Complete => platform::drives(),
        Kind::Custom => custom,
    };
    ensure!(!base_roots.is_empty(), "Choose a file or folder first");
    base_roots.sort();
    base_roots.dedup();

    let mut ordered_roots: Vec<(PathBuf, bool)> = Vec::new();
    let covered = |candidate: &Path, list: &[PathBuf]| list.iter().any(|r| candidate.starts_with(r));
    if kind != Kind::Custom {
        for dl in platform::download_folders() {
            if covered(&dl, &base_roots) {
                ordered_roots.push((dl, true));
            }
        }
        for watched in &cfg.folders {
            if watched.is_dir()
                && covered(watched, &base_roots)
                && !ordered_roots.iter().any(|(p, _)| p == watched)
            {
                ordered_roots.push((watched.clone(), true));
            }
        }
    }
    for r in base_roots {
        if !ordered_roots.iter().any(|(p, _)| p == &r) {
            ordered_roots.push((r, kind == Kind::Custom));
        }
    }

    let mut report = Report {
        kind: kind.title().into(),
        at: store::now(),
        ..Default::default()
    };
    let mut last = Instant::now() - Duration::from_secs(1);

    let active_path = root.join("active_scan.json");
    let write_active = |r: &Report, p: &Path| {
        let state = ActiveScan {
            pid: std::process::id(),
            kind: r.kind.clone(),
            scanned: r.scanned,
            skipped: r.skipped,
            detected: r.detected,
            total: r.total,
            current: p.display().to_string(),
            updated: store::now(),
        };
        let _ = store::save(&active_path, &state);
    };

    // Quick pre-count so the progress bar can display an accurate percentage.
    {
        let mut counted_files: HashSet<PathBuf> = HashSet::new();
        let mut count_last = Instant::now() - Duration::from_secs(1);
        'count: for (path, _) in &ordered_roots {
            if engine.is_allowed(path) {
                continue;
            }
            for item in walkdir::WalkDir::new(path)
                .follow_links(false)
                .follow_root_links(false)
                .into_iter()
                .filter_entry(|e| {
                    !e.path().starts_with(root)
                        && !engine.is_allowed(e.path())
                        && fs::symlink_metadata(e.path())
                            .map(|m| !platform::reparse(&m))
                            .unwrap_or(true)
                })
            {
                if cancel.load(Ordering::Relaxed) {
                    report.cancelled = true;
                    break 'count;
                }
                if let Ok(e) = item {
                    if e.file_type().is_file() && counted_files.insert(e.into_path()) {
                        if count_last.elapsed() >= Duration::from_millis(200) {
                            progress(&report, Path::new("Counting files…"));
                            write_active(&report, Path::new("Counting files…"));
                            count_last = Instant::now();
                        }
                    }
                }
            }
        }
        report.total = counted_files.len() as u64;
        if !report.cancelled && report.total > 0 {
            progress(&report, Path::new("Starting scan…"));
            write_active(&report, Path::new("Starting scan…"));
        }
    }

    let mut scanned_files: HashSet<PathBuf> = HashSet::new();
    let mut last_active = Instant::now() - Duration::from_secs(1);

    let mut scan_one = |p: &Path, report: &mut Report| -> Result<bool> {
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
            return Ok(false);
        }
        if engine.is_allowed(p) || !scanned_files.insert(p.to_path_buf()) {
            return Ok(true);
        }
        if last.elapsed() >= Duration::from_millis(200) {
            progress(report, p);
            last = Instant::now();
        }
        if last_active.elapsed() >= Duration::from_millis(500) {
            write_active(report, p);
            last_active = Instant::now();
        }
        match engine.file(p, kind.title(), cancel) {
            Ok((hit, limited)) => {
                report.scanned += 1;
                report.limited += u64::from(limited);
                report.total = report.total.max(report.scanned + report.skipped);
                if let Some(h) = hit {
                    report.detected += 1;
                    h.save(root)?;
                }
            }
            Err(_) if cancel.load(Ordering::Relaxed) => {
                report.cancelled = true;
                return Ok(false);
            }
            Err(_) => {
                report.skipped += 1;
                report.total = report.total.max(report.scanned + report.skipped);
            }
        }
        Ok(true)
    };

    'all: for (path, newest_first) in ordered_roots {
        if report.cancelled {
            break 'all;
        }
        if engine.is_allowed(&path) {
            continue;
        }
        let entries = walkdir::WalkDir::new(&path)
            .follow_links(false)
            .follow_root_links(false)
            .into_iter()
            .filter_entry(|e| {
                !e.path().starts_with(root)
                    && !engine.is_allowed(e.path())
                    && fs::symlink_metadata(e.path())
                        .map(|m| !platform::reparse(&m))
                        .unwrap_or(true)
            });
        if newest_first {
            let mut batch: Vec<(SystemTime, PathBuf)> = Vec::new();
            for item in entries {
                if cancel.load(Ordering::Relaxed) {
                    report.cancelled = true;
                    break 'all;
                }
                let e = match item {
                    Ok(e) => e,
                    Err(_) => {
                        report.skipped += 1;
                        continue;
                    }
                };
                if !e.file_type().is_file() {
                    continue;
                }
                let mtime = e
                    .metadata()
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .unwrap_or(SystemTime::UNIX_EPOCH);
                batch.push((mtime, e.into_path()));
            }
            batch.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, file_path) in batch {
                if !scan_one(&file_path, &mut report)? {
                    break 'all;
                }
            }
        } else {
            for item in entries {
                if cancel.load(Ordering::Relaxed) {
                    report.cancelled = true;
                    break 'all;
                }
                let e = match item {
                    Ok(e) => e,
                    Err(_) => {
                        report.skipped += 1;
                        continue;
                    }
                };
                if !e.file_type().is_file() {
                    continue;
                }
                if !scan_one(e.path(), &mut report)? {
                    break 'all;
                }
            }
        }
    }
    let _ = fs::remove_file(&active_path);
    report.ended = store::now();
    store::save(
        &root.join("history").join(format!(
            "{}-{}.json",
            report.at,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_nanos()
        )),
        &report,
    )?;
    Ok(report)
}
