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
    Ok(serde_json::from_slice(&b)?)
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
impl Config {
    pub fn initial() -> Self {
        Self {
            appearance: Appearance::Light,
            startup: Startup::Background,
            downloads: true,
            live_monitor: true,
            network_monitor: true,
            usb_guard: true,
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
            auto: true,
            realtime: true,
            folders: crate::platform::ingress(),
        }
    }
    pub fn is_allowed(&self, path: &Path) -> bool {
        self.allowlist.iter().any(|entry| path.starts_with(entry))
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
#[derive(Clone, Serialize, Deserialize)]
pub struct Finding {
    pub path: PathBuf,
    pub digest: String,
    pub name: String,
    pub confirmed: bool,
    pub at: u64,
    pub origin: String,
    pub detail: String,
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
