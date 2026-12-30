use anyhow::{ensure, Context, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn read<T: DeserializeOwned>(p: &Path) -> Result<T> {
    let b = fs::read(p).with_context(|| format!("Read {}", p.display()))?;
    let body = b.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&b);
    Ok(serde_json::from_slice(body)?)
}
pub fn save<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    let dir = p.parent().context("Missing parent folder")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, v)?;
    tmp.flush()?;
    tmp.as_file().sync_all()?;
    tmp.persist(p)?;
    Ok(())
}
pub fn save_ephemeral<T: Serialize>(p: &Path, v: &T) -> Result<()> {
    let dir = p.parent().context("Missing parent folder")?;
    fs::create_dir_all(dir)?;
    let mut tmp = tempfile::NamedTempFile::new_in(dir)?;
    serde_json::to_writer(&mut tmp, v)?;
    tmp.flush()?;
    tmp.persist(p)?;
    Ok(())
}
pub fn mtime(p: &Path) -> Option<SystemTime> {
    fs::metadata(p).and_then(|m| m.modified()).ok()
}
#[derive(Default)]
pub struct ConfigCache {
    mtime: Option<SystemTime>,
    cached: Option<Config>,
}
impl ConfigCache {
    pub fn load(&mut self, root: &Path) -> Result<Config> {
        let path = root.join("settings.json");
        let cur_mtime = mtime(&path);
        if let Some(cfg) = &self.cached {
            if self.mtime == cur_mtime {
                return Ok(cfg.clone());
            }
        }
        let cfg = Config::load(root)?;
        self.mtime = cur_mtime;
        self.cached = Some(cfg.clone());
        Ok(cfg)
    }
}
#[derive(Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default)]
    pub appearance: Appearance,
    #[serde(default)]
    pub startup: Startup,
    #[serde(default = "default_downloads")]
    pub downloads: bool,
    #[serde(default = "default_downloads")]
    pub live_monitor: bool,
    #[serde(default = "default_downloads")]
    pub network_monitor: bool,
    #[serde(default = "default_downloads")]
    pub usb_guard: bool,
    #[serde(default = "default_downloads")]
    pub credential_guard: bool,
    #[serde(default = "default_downloads")]
    pub ransomware_guard: bool,
    #[serde(default)]
    pub block_shells: bool,
    #[serde(default = "default_downloads")]
    pub block_shells_in_games: bool,
    #[serde(default = "default_downloads")]
    pub exploit_guard: bool,
    #[serde(default = "default_downloads")]
    pub exploit_guard_strict_drop: bool,
    #[serde(default = "default_downloads")]
    pub exploit_guard_whitelist_mode: bool,
    #[serde(default = "crate::exploit_guard::default_protected_apps")]
    pub exploit_guard_apps: Vec<String>,
    #[serde(default = "crate::exploit_guard::default_allowed_children")]
    pub exploit_guard_allowed_children: Vec<String>,
    #[serde(default)]
    pub allowlist: Vec<PathBuf>,
    #[serde(default)]
    pub scan_schedule: ScanSchedule,
    #[serde(default = "default_scan_kind")]
    pub scan_schedule_kind: String,
    #[serde(default = "default_scan_hour")]
    pub scan_hour: u32,
    #[serde(default)]
    pub scan_minute: u32,
    #[serde(default)]
    pub scan_weekday: u32,
    #[serde(default)]
    pub virustotal_key: String,
    #[serde(default)]
    pub update_schedule: UpdateSchedule,
    #[serde(default = "default_update_hours")]
    pub update_hours: u64,
    #[serde(default = "default_update_hour")]
    pub update_hour: u32,
    #[serde(default)]
    pub update_minute: u32,
    #[serde(default)]
    pub adblock_mode: crate::adblock::AdBlockMode,
    #[serde(default = "default_downloads")]
    pub adblock_adguard_upstream: bool,
    #[serde(default)]
    pub adblock_custom_block: Vec<String>,
    #[serde(default)]
    pub adblock_custom_allow: Vec<String>,
    #[serde(default)]
    pub custom_game_mode_apps: Vec<String>,
    #[serde(default)]
    pub quiet_hours_enabled: bool,
    #[serde(default = "default_quiet_start")]
    pub quiet_hours_start: u8,
    #[serde(default = "default_quiet_end")]
    pub quiet_hours_end: u8,
    #[serde(default)]
    pub paused_until: u64,
    pub auto: bool,
    pub realtime: bool,
    pub folders: Vec<PathBuf>,
}
#[derive(Clone, Copy, Serialize, Deserialize, Default, PartialEq, Debug)]
pub enum UpdateSchedule {
    #[default]
    Interval,
    DailyTime,
}
#[derive(Clone, Copy, Serialize, Deserialize, Default, PartialEq, Debug)]
pub enum ScanSchedule {
    #[default]
    Off,
    Daily,
    Weekly,
}
#[derive(Clone, Copy, Default, Debug, PartialEq, Serialize, Deserialize)]
pub enum Appearance {
    #[default]
    Light,
    Dark,
}
#[derive(Clone, Copy, Serialize, Deserialize, Default, PartialEq, Debug)]
pub enum Startup {
    Off,
    #[default]
    Background,
    Dashboard,
    Minimized,
}
impl Startup {
    pub fn arguments(self, monitor: bool) -> Option<&'static str> {
        match self {
            Self::Off => None,
            Self::Background if !monitor => None,
            Self::Background => Some(" --watch"),
            Self::Dashboard => Some(""),
            Self::Minimized => Some(" --minimized"),
        }
    }
}
fn default_downloads() -> bool {
    true
}
fn default_update_hours() -> u64 {
    1
}
fn default_update_hour() -> u32 {
    9
}
fn default_scan_kind() -> String {
    "Quick".into()
}
fn default_scan_hour() -> u32 {
    2
}
fn default_quiet_start() -> u8 {
    22
}
fn default_quiet_end() -> u8 {
    8
}
impl Config {
    pub fn is_paused(&self) -> bool {
        self.paused_until > now()
    }
    pub fn pause_label(&self) -> Option<String> {
        let cur = now();
        if self.paused_until <= cur {
            return None;
        }
        if self.paused_until == u64::MAX {
            return Some("Paused until resumed".into());
        }
        let mins = self.paused_until.saturating_sub(cur).div_ceil(60).max(1);
        Some(format!("Game Mode · {mins} min left"))
    }
    pub fn initial() -> Self {
        Self {
            appearance: Appearance::Light,
            startup: Startup::Background,
            downloads: true,
            live_monitor: true,
            network_monitor: true,
            usb_guard: true,
            credential_guard: true,
            ransomware_guard: true,
            block_shells: false,
            block_shells_in_games: true,
            exploit_guard: true,
            exploit_guard_strict_drop: true,
            exploit_guard_whitelist_mode: true,
            exploit_guard_apps: crate::exploit_guard::default_protected_apps(),
            exploit_guard_allowed_children: crate::exploit_guard::default_allowed_children(),
            allowlist: Vec::new(),
            scan_schedule: ScanSchedule::Off,
            scan_schedule_kind: default_scan_kind(),
            scan_hour: 2,
            scan_minute: 0,
            scan_weekday: 0,
            virustotal_key: String::new(),
            update_schedule: UpdateSchedule::Interval,
            update_hours: 1,
            update_hour: 9,
            update_minute: 0,
            adblock_mode: crate::adblock::AdBlockMode::Off,
            adblock_adguard_upstream: true,
            adblock_custom_block: Vec::new(),
            adblock_custom_allow: Vec::new(),
            custom_game_mode_apps: Vec::new(),
            quiet_hours_enabled: false,
            quiet_hours_start: default_quiet_start(),
            quiet_hours_end: default_quiet_end(),
            paused_until: 0,
            auto: true,
            realtime: true,
            folders: crate::platform::ingress(),
        }
    }
    pub fn is_allowed(&self, path: &Path) -> bool {
        path_allowed(&self.allowlist, path)
    }
    pub fn load(root: &Path) -> Result<Self> {
        let p = root.join("settings.json");
        if !p.exists() {
            return Ok(Self::initial());
        }
        read(&p)
    }
    pub fn save(&self, root: &Path) -> Result<()> {
        save(&root.join("settings.json"), self)
    }
}
#[derive(Default, Clone, PartialEq, Serialize, Deserialize)]
pub struct Health {
    pub pid: u32,
    pub time: u64,
    pub watched: usize,
    pub asked: usize,
    pub scans: u64,
    pub limited: u64,
    pub skipped: u64,
    pub recovered: u64,
    pub detail: String,
    pub rules: usize,
    pub hashes: usize,
    pub release: String,
    #[serde(default)]
    pub live_checked: u64,
    #[serde(default)]
    pub live_blocked: u64,
    #[serde(default)]
    pub net_active: u64,
    #[serde(default)]
    pub net_flagged: u64,
    #[serde(default)]
    pub downloads_checked: u64,
    #[serde(default)]
    pub usb_checked: u64,
    #[serde(default)]
    pub game_mode_app: Option<String>,
    #[serde(default)]
    pub quiet_hours_active: bool,
    #[serde(default)]
    pub shell_block_active: bool,
}
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub kind: String,
    pub at: u64,
    pub ended: u64,
    pub scanned: u64,
    pub detected: u64,
    pub skipped: u64,
    pub limited: u64,
    #[serde(default)]
    pub total: u64,
    pub cancelled: bool,
}
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VtEngineHit {
    pub engine: String,
    pub category: String,
    pub result: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(default)]
pub struct VtReport {
    pub malicious: u64,
    pub suspicious: u64,
    pub undetected: u64,
    pub harmless: u64,
    pub total: u64,
    pub threat_label: String,
    pub categories: Vec<String>,
    pub families: Vec<String>,
    pub file_type: String,
    pub meaningful_name: String,
    pub reputation: i64,
    pub last_analysis_date: u64,
    pub detections: Vec<VtEngineHit>,
}

fn vt_engine_priority(engine: &str) -> usize {
    const TOP: &[&str] = &[
        "Microsoft",
        "Malwarebytes",
        "BitDefender",
        "Kaspersky",
        "ESET-NOD32",
        "Sophos",
        "CrowdStrike",
        "SentinelOne",
        "Avast",
        "AVG",
        "Symantec",
        "McAfee",
        "TrendMicro",
        "F-Secure",
        "Fortinet",
        "Google",
        "ClamAV",
    ];
    TOP.iter()
        .position(|name| name.eq_ignore_ascii_case(engine))
        .unwrap_or(TOP.len())
}

impl VtReport {
    pub fn parse_json(v: &serde_json::Value) -> Option<Self> {
        let attrs = v.get("data")?.get("attributes")?;
        let stats = attrs.get("last_analysis_stats")?;
        let malicious = stats["malicious"].as_u64().unwrap_or(0);
        let suspicious = stats["suspicious"].as_u64().unwrap_or(0);
        let undetected = stats["undetected"].as_u64().unwrap_or(0);
        let harmless = stats["harmless"].as_u64().unwrap_or(0);
        let total = malicious + suspicious + undetected + harmless;

        let ptc = attrs.get("popular_threat_classification");
        let threat_label = ptc
            .and_then(|c| c.get("suggested_threat_label"))
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let categories = ptc
            .and_then(|c| c.get("popular_threat_category"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("value").and_then(|s| s.as_str()))
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .take(6)
                    .collect()
            })
            .unwrap_or_default();
        let families = ptc
            .and_then(|c| c.get("popular_threat_name"))
            .and_then(|a| a.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|item| item.get("value").and_then(|s| s.as_str()))
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .take(6)
                    .collect()
            })
            .unwrap_or_default();
        let file_type = attrs
            .get("type_description")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let meaningful_name = attrs
            .get("meaningful_name")
            .and_then(|s| s.as_str())
            .unwrap_or("")
            .trim()
            .to_owned();
        let reputation = attrs
            .get("reputation")
            .and_then(|n| n.as_i64())
            .unwrap_or(0);
        let last_analysis_date = attrs
            .get("last_analysis_date")
            .and_then(|n| n.as_u64())
            .unwrap_or(0);

        let mut detections = Vec::new();
        if let Some(results) = attrs
            .get("last_analysis_results")
            .and_then(|r| r.as_object())
        {
            for (engine_key, info) in results {
                let category = info
                    .get("category")
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                if category != "malicious" && category != "suspicious" {
                    continue;
                }
                let engine = info
                    .get("engine_name")
                    .and_then(|s| s.as_str())
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or(engine_key)
                    .trim()
                    .to_owned();
                let result = info
                    .get("result")
                    .and_then(|s| s.as_str())
                    .unwrap_or("")
                    .trim()
                    .to_owned();
                detections.push(VtEngineHit {
                    engine,
                    category: category.to_owned(),
                    result: if result.is_empty() {
                        category.to_owned()
                    } else {
                        result
                    },
                });
            }
        }
        detections.sort_by(|a, b| {
            let a_mal = a.category != "malicious";
            let b_mal = b.category != "malicious";
            a_mal
                .cmp(&b_mal)
                .then_with(|| vt_engine_priority(&a.engine).cmp(&vt_engine_priority(&b.engine)))
                .then_with(|| a.engine.to_lowercase().cmp(&b.engine.to_lowercase()))
        });

        Some(Self {
            malicious,
            suspicious,
            undetected,
            harmless,
            total,
            threat_label,
            categories,
            families,
            file_type,
            meaningful_name,
            reputation,
            last_analysis_date,
            detections,
        })
    }

    pub fn is_flagged(&self) -> bool {
        self.malicious >= 1
    }

    pub fn is_suspicious(&self) -> bool {
        self.malicious == 0 && self.suspicious >= 2
    }

    pub fn is_threat(&self) -> bool {
        self.is_flagged() || self.is_suspicious()
    }

    pub fn headline(&self) -> String {
        let base = if self.is_flagged() {
            format!("VirusTotal: {}/{} engines flagged", self.malicious, self.total)
        } else {
            format!(
                "VirusTotal: {}/{} engines suspicious",
                self.suspicious, self.total
            )
        };
        if self.threat_label.is_empty() {
            base
        } else {
            format!("{base} ({})", self.threat_label)
        }
    }

    pub fn short_detail(&self) -> String {
        let mut parts = Vec::new();
        if !self.threat_label.is_empty() {
            parts.push(format!("Threat: {}", self.threat_label));
        }
        if !self.categories.is_empty() {
            parts.push(format!("Type: {}", self.categories.join(", ")));
        }
        if !self.detections.is_empty() {
            let preview: Vec<String> = self
                .detections
                .iter()
                .take(3)
                .map(|d| format!("{}: {}", d.engine, d.result))
                .collect();
            let extra = self.detections.len().saturating_sub(3);
            if extra > 0 {
                parts.push(format!("{} (+{extra} more)", preview.join(" · ")));
            } else {
                parts.push(preview.join(" · "));
            }
        }
        if parts.is_empty() {
            format!(
                "{} malicious, {} suspicious out of {} engines",
                self.malicious, self.suspicious, self.total
            )
        } else {
            parts.join(" · ")
        }
    }

    pub fn plain_report(&self, digest: &str) -> String {
        let mut lines = Vec::new();
        if !self.threat_label.is_empty() {
            lines.push(format!("   Threat label: {}", self.threat_label));
        }
        if !self.categories.is_empty() {
            lines.push(format!("   Categories: {}", self.categories.join(", ")));
        }
        if !self.families.is_empty() {
            lines.push(format!("   Families: {}", self.families.join(", ")));
        }
        let mut meta = Vec::new();
        if !self.file_type.is_empty() {
            meta.push(format!("File type: {}", self.file_type));
        }
        if !self.meaningful_name.is_empty() {
            meta.push(format!("Seen as: {}", self.meaningful_name));
        }
        if self.reputation != 0 {
            meta.push(format!("Reputation: {}", self.reputation));
        }
        if !meta.is_empty() {
            lines.push(format!("   {}", meta.join(" | ")));
        }
        if !self.detections.is_empty() {
            lines.push("   Detections:".into());
            for hit in self.detections.iter().take(8) {
                lines.push(format!("     - {}: {}", hit.engine, hit.result));
            }
            if self.detections.len() > 8 {
                lines.push(format!(
                    "     ... and {} more engine(s)",
                    self.detections.len() - 8
                ));
            }
        }
        if !digest.is_empty() {
            lines.push(format!(
                "   Report: https://www.virustotal.com/gui/file/{digest}"
            ));
        }
        lines.join("\n")
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: PathBuf,
    pub digest: String,
    pub name: String,
    pub confirmed: bool,
    pub at: u64,
    pub origin: String,
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vt: Option<VtReport>,
}
impl Finding {
    pub fn id(&self) -> String {
        use sha2::{Digest, Sha256};
        use std::os::windows::ffi::OsStrExt;
        let mut h = Sha256::new();
        for c in self.path.as_os_str().encode_wide() {
            h.update(c.to_le_bytes())
        }
        h.update(self.digest.as_bytes());
        format!("{:x}", h.finalize())
    }
    pub fn save(&self, root: &Path) -> Result<()> {
        save(
            &root.join("findings").join(format!("{}.json", self.id())),
            self,
        )
    }
    pub fn remove(&self, root: &Path) -> Result<()> {
        let p = root.join("findings").join(format!("{}.json", self.id()));
        if p.exists() {
            fs::remove_file(p)?;
        }
        Ok(())
    }
}
fn normalized_path_parts(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    Path::new(trimmed)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Prefix(p) => {
                Some(p.as_os_str().to_string_lossy().to_ascii_lowercase())
            }
            std::path::Component::RootDir => None,
            std::path::Component::Normal(s) => Some(s.to_string_lossy().to_ascii_lowercase()),
            std::path::Component::CurDir => None,
            std::path::Component::ParentDir => Some("..".into()),
        })
        .collect()
}
pub fn path_matches_entry(path: &Path, entry: &Path) -> bool {
    let e = normalized_path_parts(entry);
    if e.is_empty() {
        return false;
    }
    let p = normalized_path_parts(path);
    p.len() >= e.len() && p[..e.len()] == e[..]
}
pub fn path_allowed(allowlist: &[PathBuf], path: &Path) -> bool {
    allowlist.iter().any(|entry| path_matches_entry(path, entry))
}
pub fn shorten_path(path: &Path) -> String {
    use std::path::Component;
    let raw = path.to_string_lossy();
    let cleaned = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    let mut prefix = String::new();
    let mut has_root = false;
    let mut parts: Vec<String> = Vec::new();
    for comp in Path::new(cleaned).components() {
        match comp {
            Component::Prefix(p) => prefix = p.as_os_str().to_string_lossy().into_owned(),
            Component::RootDir => has_root = true,
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::CurDir => parts.push(".".into()),
            Component::ParentDir => parts.push("..".into()),
        }
    }
    if parts.len() <= 4 {
        return cleaned.to_owned();
    }
    let sep = if has_root || !prefix.is_empty() {
        "\\"
    } else {
        "/"
    };
    let head = if has_root {
        format!("{prefix}{sep}{}", parts[..2].join(sep))
    } else if !prefix.is_empty() {
        format!("{prefix}{}", parts[..2].join(sep))
    } else {
        parts[..2].join(sep)
    };
    let tail = parts[parts.len() - 2..].join(sep);
    format!("{head}{sep}...{sep}{tail}")
}
pub fn items<T: DeserializeOwned>(dir: &Path) -> Vec<T> {
    fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.path().extension().is_some_and(|v| v == "json"))
        .filter_map(|e| read(&e.path()).ok())
        .collect()
}
pub fn regular(p: &Path) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(p)?;
    ensure!(
        m.is_file() && !crate::platform::reparse(&m),
        "Not a regular local file"
    );
    Ok(m)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shorten_path_keeps_short_paths() {
        assert_eq!(
            shorten_path(Path::new(r"C:\Users\Admin\Downloads")),
            r"C:\Users\Admin\Downloads"
        );
        assert_eq!(
            shorten_path(Path::new(r"C:\Users\Admin\Downloads\file.exe")),
            r"C:\Users\Admin\Downloads\file.exe"
        );
    }

    #[test]
    fn shorten_path_middle_ellipsis_first_two_and_last_two() {
        assert_eq!(
            shorten_path(Path::new(
                r"C:\Users\Administrator\AppData\Local\Programs\MyApp\Cache"
            )),
            r"C:\Users\Administrator\...\MyApp\Cache"
        );
        assert_eq!(
            shorten_path(Path::new(
                r"G:\G Cortana\Projects\halo2-decompiled\build\game\obj"
            )),
            r"G:\G Cortana\Projects\...\game\obj"
        );
        assert_eq!(
            shorten_path(Path::new(r"\\?\C:\A\B\C\D\E")),
            r"C:\A\B\...\D\E"
        );
    }

    #[test]
    fn path_matching_is_case_insensitive_and_component_safe() {
        let allow = vec![PathBuf::from(r"G:\G Cortana\Projects\Serra")];
        assert!(path_allowed(&allow, Path::new(r"g:\g cortana\projects\serra")));
        assert!(path_allowed(
            &allow,
            Path::new(r"G:\G Cortana\Projects\Serra\target\release\serra.exe")
        ));
        assert!(path_allowed(
            &allow,
            Path::new(r"\\?\G:\G Cortana\Projects\Serra\src")
        ));
        assert!(!path_allowed(
            &allow,
            Path::new(r"G:\G Cortana\Projects\Serra2\src")
        ));
    }

    #[test]
    fn parses_detailed_virustotal_threat_report_and_legacy_findings() {
        let json = serde_json::json!({
            "data": {
                "attributes": {
                    "type_description": "Win32 EXE",
                    "meaningful_name": "setup.exe",
                    "reputation": -42,
                    "last_analysis_date": 1730000000u64,
                    "last_analysis_stats": {
                        "malicious": 3,
                        "suspicious": 1,
                        "undetected": 66,
                        "harmless": 2
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.redline/stealer",
                        "popular_threat_category": [
                            {"value": "trojan", "count": 20},
                            {"value": "stealer", "count": 9}
                        ],
                        "popular_threat_name": [
                            {"value": "redline", "count": 12}
                        ]
                    },
                    "last_analysis_results": {
                        "ZetaAV": {"engine_name": "ZetaAV", "category": "malicious", "result": "Malware.Generic"},
                        "SuspiciousAV": {"engine_name": "SuspiciousAV", "category": "suspicious", "result": "Suspicious.Heuristic"},
                        "Microsoft": {"engine_name": "Microsoft", "category": "malicious", "result": "Trojan:Win32/Wacatac.B!ml"},
                        "BitDefender": {"engine_name": "BitDefender", "category": "malicious", "result": "Trojan.GenericKD.123"},
                        "CleanAV": {"engine_name": "CleanAV", "category": "undetected", "result": null}
                    }
                }
            }
        });
        let report = VtReport::parse_json(&json).unwrap();
        assert!(report.is_flagged());
        assert_eq!(report.total, 72);
        assert_eq!(report.threat_label, "trojan.redline/stealer");
        assert_eq!(report.categories, vec!["trojan", "stealer"]);
        assert_eq!(report.families, vec!["redline"]);
        assert_eq!(report.detections.len(), 4);
        assert_eq!(report.detections[0].engine, "Microsoft");
        assert_eq!(report.detections[1].engine, "BitDefender");
        assert_eq!(report.detections[2].engine, "ZetaAV");
        assert_eq!(report.detections[3].engine, "SuspiciousAV");
        assert!(report.headline().contains("3/72 engines flagged"));
        assert!(report.headline().contains("trojan.redline/stealer"));
        assert!(report.short_detail().contains("Microsoft: Trojan:Win32/Wacatac.B!ml"));
        assert!(report.plain_report("abc").contains("https://www.virustotal.com/gui/file/abc"));

        let legacy = r#"{"path":"C:\\test.exe","digest":"abc","name":"Test","confirmed":true,"at":1,"origin":"Quick scan","detail":""}"#;
        let parsed: Finding = serde_json::from_str(legacy).unwrap();
        assert!(parsed.vt.is_none());
    }

    #[test]
    fn pause_mode_handles_timed_and_indefinite_pauses() {
        let mut cfg = Config::initial();
        assert!(!cfg.is_paused());
        assert!(cfg.pause_label().is_none());

        cfg.paused_until = now() + 900;
        assert!(cfg.is_paused());
        assert!(cfg.pause_label().unwrap().contains("Game Mode"));

        cfg.paused_until = u64::MAX;
        assert!(cfg.is_paused());
        assert_eq!(cfg.pause_label().as_deref(), Some("Paused until resumed"));
    }
}
