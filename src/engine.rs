use crate::{
    definitions, platform,
    store::{self, Finding, Report, VtReport},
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
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc, Arc, Mutex,
    },
    thread,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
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

#[derive(Default)]
pub struct SharedEngine {
    inner: Mutex<Option<(SystemTime, Arc<Engine>)>>,
}

impl SharedEngine {
    pub fn get(&self, root: &Path) -> Result<Arc<Engine>> {
        let defs_mtime = fs::metadata(root.join("definitions.json"))?.modified()?;
        {
            let guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((ver, eng)) = guard.as_ref() {
                if *ver == defs_mtime {
                    return Ok(Arc::clone(eng));
                }
            }
        }
        let fresh = Arc::new(Engine::open(root)?);
        let mut guard = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((defs_mtime, Arc::clone(&fresh)));
        Ok(fresh)
    }
}

const MAX_CLEAN_CACHE: usize = 60_000;

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct CleanFileCache {
    pub defs_stamp: u64,
    pub entries: HashMap<String, [u64; 3]>,
}

fn time_stamp_secs(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs()
}

fn file_sig(meta: &fs::Metadata) -> Option<[u64; 3]> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some([meta.len(), d.as_secs(), u64::from(d.subsec_nanos())])
}

fn cache_key(path: &Path) -> String {
    path.to_string_lossy().to_ascii_lowercase()
}

impl CleanFileCache {
    pub fn load(root: &Path, defs_stamp: u64) -> Self {
        if defs_stamp == 0 {
            return Self::default();
        }
        let path = root.join("scan_cache.json");
        match store::read::<Self>(&path) {
            Ok(c) if c.defs_stamp == defs_stamp => c,
            _ => Self {
                defs_stamp,
                entries: HashMap::new(),
            },
        }
    }

    pub fn is_clean(&self, path: &Path, sig: [u64; 3]) -> bool {
        self.entries.get(&cache_key(path)).copied() == Some(sig)
    }

    pub fn insert(&mut self, path: &Path, sig: [u64; 3]) {
        if self.entries.len() >= MAX_CLEAN_CACHE {
            let remove_n = self.entries.len() / 4;
            let keys: Vec<String> = self.entries.keys().take(remove_n).cloned().collect();
            for k in keys {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(cache_key(path), sig);
    }

    pub fn save(&self, root: &Path) {
        if self.defs_stamp != 0 {
            let _ = store::save_ephemeral(&root.join("scan_cache.json"), self);
        }
    }
}
#[derive(Clone)]
struct Hit {
    label: String,
    confirmed: bool,
    detail: String,
    vt: Option<VtReport>,
}
struct Budget {
    bytes: usize,
    entries: usize,
    limited: bool,
}
fn parse_virustotal_stats(bytes: &[u8]) -> Option<Hit> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let report = VtReport::parse_json(&v)?;
    if !report.is_threat() {
        return None;
    }
    let confirmed = report.malicious >= 3;
    let label = report.headline();
    let detail = report.short_detail();
    Some(Hit {
        label,
        confirmed,
        detail,
        vt: Some(report),
    })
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
        if let Ok(self_exe) = std::env::current_exe() {
            if path
                .to_string_lossy()
                .eq_ignore_ascii_case(&self_exe.to_string_lossy())
            {
                return true;
            }
        }
        store::path_allowed(&self.allowlist, path)
    }
    pub fn clone_scanner(&self) -> boreal::Scanner {
        self.rules.clone()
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
            detail: String::new(),
            vt: None,
        })
    }
    fn content(
        &self,
        scanner: &boreal::Scanner,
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
        let result = scanner.scan_mem(bytes);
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
                detail: String::new(),
                vt: None,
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
            let hit = self.content(scanner, &raw, &digest, depth + 1, b, cancel)?;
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
            self.content(&self.rules, raw, digest, 0, &mut budget, cancel)?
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
            detail: h.detail,
            vt: h.vt,
        }))
    }
    #[cfg(test)]
    pub fn file(
        &self,
        path: &Path,
        origin: &str,
        cancel: &AtomicBool,
    ) -> Result<(Option<Finding>, bool)> {
        if self.is_allowed(path) {
            return Ok((None, false));
        }
        let mut buf = vec![0u8; 128 * 1024];
        let (hit, _, limited) =
            self.file_with_scanner(&self.rules, &mut buf, path, origin, cancel)?;
        Ok((hit, limited))
    }
    pub fn file_with_scanner(
        &self,
        scanner: &boreal::Scanner,
        buf: &mut [u8],
        path: &Path,
        origin: &str,
        cancel: &AtomicBool,
    ) -> Result<(Option<Finding>, String, bool)> {
        let before = store::regular(path)?;
        if before.len() == 0 {
            return Ok((
                None,
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855".into(),
                false,
            ));
        }
        let mut file = File::open(path)?;
        let mut hash = Sha256::new();
        let mut small = before.len() <= CONTENT as u64;
        let mut raw = Vec::with_capacity(if small {
            before.len().min(65536) as usize
        } else {
            0
        });
        let mut total = 0u64;
        loop {
            if cancel.load(Ordering::Relaxed) {
                bail!("Cancelled")
            }
            let n = file.read(buf)?;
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
            self.content(scanner, &raw, &digest, 0, &mut budget, cancel)?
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
                detail: h.detail,
                vt: h.vt,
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
        let _ = store::save_ephemeral(&active_path, &state);
    };

    // Single-pass file discovery (avoids walking every folder twice)
    let mut work_list: Vec<PathBuf> = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();
    {
        let mut discover_last = Instant::now() - Duration::from_secs(1);
        'discover: for (path, newest_first) in &ordered_roots {
            if engine.is_allowed(path) {
                continue;
            }
            let walker = walkdir::WalkDir::new(path)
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
            if *newest_first {
                let mut batch: Vec<(SystemTime, PathBuf)> = Vec::new();
                for item in walker {
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                        break 'discover;
                    }
                    match item {
                        Ok(e) if e.file_type().is_file() => {
                            let p = e.into_path();
                            if seen_paths.insert(p.clone()) {
                                let mt = fs::metadata(&p)
                                    .and_then(|m| m.modified())
                                    .unwrap_or(SystemTime::UNIX_EPOCH);
                                batch.push((mt, p));
                            }
                        }
                        Err(_) => report.skipped += 1,
                        _ => {}
                    }
                    if discover_last.elapsed() >= Duration::from_millis(200) {
                        report.total = (work_list.len() + batch.len()) as u64;
                        progress(&report, Path::new("Finding files…"));
                        write_active(&report, Path::new("Finding files…"));
                        discover_last = Instant::now();
                    }
                }
                batch.sort_by_key(|a| std::cmp::Reverse(a.0));
                work_list.extend(batch.into_iter().map(|(_, p)| p));
            } else {
                for item in walker {
                    if cancel.load(Ordering::Relaxed) {
                        report.cancelled = true;
                        break 'discover;
                    }
                    match item {
                        Ok(e) if e.file_type().is_file() => {
                            let p = e.into_path();
                            if seen_paths.insert(p.clone()) {
                                work_list.push(p);
                            }
                        }
                        Err(_) => report.skipped += 1,
                        _ => {}
                    }
                    if discover_last.elapsed() >= Duration::from_millis(200) {
                        report.total = work_list.len() as u64;
                        progress(&report, Path::new("Finding files…"));
                        write_active(&report, Path::new("Finding files…"));
                        discover_last = Instant::now();
                    }
                }
            }
        }
        report.total = work_list.len() as u64 + report.skipped;
        if !report.cancelled && report.total > 0 {
            progress(&report, Path::new("Starting scan…"));
            write_active(&report, Path::new("Starting scan…"));
        }
    }

    let use_cache = kind != Kind::Custom;
    let defs_stamp = store::mtime(&root.join("definitions.json"))
        .map(time_stamp_secs)
        .unwrap_or(0);
    let clean_cache = Mutex::new(if use_cache {
        CleanFileCache::load(root, defs_stamp)
    } else {
        CleanFileCache::default()
    });
    let cache_dirty = AtomicBool::new(false);

    if !report.cancelled && !work_list.is_empty() {
        let worker_count = thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 6)
            .min(work_list.len());
        let next_idx = AtomicU64::new(0);
        let total_work = work_list.len();
        let origin = kind.title();
        enum ScanEvent {
            Scanned {
                path: PathBuf,
                limited: bool,
                finding: Option<Box<Finding>>,
            },
            Skipped(PathBuf),
        }
        let (ev_tx, ev_rx) = mpsc::sync_channel::<ScanEvent>(256);

        thread::scope(|s| {
            for _ in 0..worker_count {
                let tx = ev_tx.clone();
                let engine_ref = &engine;
                let work_ref = &work_list;
                let idx_ref = &next_idx;
                let cache_ref = &clean_cache;
                let dirty_ref = &cache_dirty;
                s.spawn(move || {
                    let scanner = engine_ref.clone_scanner();
                    let mut read_buf = vec![0u8; 128 * 1024];
                    loop {
                        if cancel.load(Ordering::Relaxed) {
                            break;
                        }
                        let i = idx_ref.fetch_add(1, Ordering::Relaxed) as usize;
                        if i >= total_work {
                            break;
                        }
                        let path = &work_ref[i];
                        if engine_ref.is_allowed(path) {
                            let _ = tx.send(ScanEvent::Scanned {
                                path: path.clone(),
                                limited: false,
                                finding: None,
                            });
                            continue;
                        }
                        let sig = if use_cache {
                            store::regular(path).ok().and_then(|m| file_sig(&m))
                        } else {
                            None
                        };
                        if let Some(sig) = sig {
                            if cache_ref
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .is_clean(path, sig)
                            {
                                let _ = tx.send(ScanEvent::Scanned {
                                    path: path.clone(),
                                    limited: false,
                                    finding: None,
                                });
                                continue;
                            }
                        }
                        match engine_ref
                            .file_with_scanner(&scanner, &mut read_buf, path, origin, cancel)
                        {
                            Ok((finding, _, limited)) => {
                                if finding.is_none() && !limited {
                                    if let Some(sig) = sig {
                                        cache_ref
                                            .lock()
                                            .unwrap_or_else(|e| e.into_inner())
                                            .insert(path, sig);
                                        dirty_ref.store(true, Ordering::Relaxed);
                                    }
                                }
                                let _ = tx.send(ScanEvent::Scanned {
                                    path: path.clone(),
                                    limited,
                                    finding: finding.map(Box::new),
                                });
                            }
                            Err(_) if cancel.load(Ordering::Relaxed) => break,
                            Err(_) => {
                                let _ = tx.send(ScanEvent::Skipped(path.clone()));
                            }
                        }
                    }
                });
            }
            drop(ev_tx);

            let mut last_ui = Instant::now() - Duration::from_secs(1);
            let mut last_active = Instant::now() - Duration::from_secs(1);
            for ev in ev_rx {
                let p = match ev {
                    ScanEvent::Scanned {
                        path,
                        limited,
                        finding,
                    } => {
                        report.scanned += 1;
                        report.limited += u64::from(limited);
                        if let Some(h) = finding {
                            report.detected += 1;
                            let _ = h.save(root);
                        }
                        path
                    }
                    ScanEvent::Skipped(path) => {
                        report.skipped += 1;
                        path
                    }
                };
                report.total = report.total.max(report.scanned + report.skipped);
                if last_ui.elapsed() >= Duration::from_millis(160) {
                    progress(&report, &p);
                    last_ui = Instant::now();
                }
                if last_active.elapsed() >= Duration::from_millis(500) {
                    write_active(&report, &p);
                    last_active = Instant::now();
                }
            }
        });
        if cancel.load(Ordering::Relaxed) {
            report.cancelled = true;
        }
    }

    if use_cache && cache_dirty.load(Ordering::Relaxed) {
        clean_cache
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .save(root);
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_file_cache_validates_signature_and_definitions_stamp() {
        let dir = tempfile::tempdir().unwrap();
        let sample = dir.path().join("clean.bin");
        fs::write(&sample, b"hello").unwrap();
        let sig = file_sig(&fs::metadata(&sample).unwrap()).unwrap();

        let mut cache = CleanFileCache::load(dir.path(), 100);
        assert!(!cache.is_clean(&sample, sig));
        cache.insert(&sample, sig);
        assert!(cache.is_clean(&sample, sig));
        cache.save(dir.path());

        let reloaded = CleanFileCache::load(dir.path(), 100);
        assert!(reloaded.is_clean(&sample, sig));

        let modified_sig = [sig[0] + 1, sig[1], sig[2]];
        assert!(!reloaded.is_clean(&sample, modified_sig));

        let invalidated = CleanFileCache::load(dir.path(), 101);
        assert!(!invalidated.is_clean(&sample, sig));
    }
}
