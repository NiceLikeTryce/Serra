use crate::{monitor, platform, store};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    os::windows::process::CommandExt,
    path::{Path, PathBuf},
    process::Command,
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum BootImpact {
    Heavy,
    Medium,
    Light,
    Essential,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DisabledStartupItem {
    pub name: String,
    pub command: String,
    pub source: String,
    pub original_folder_path: Option<PathBuf>,
    pub backup_folder_path: Option<PathBuf>,
    pub registry_key: Option<String>,
    pub task_name: Option<String>,
}

#[derive(Clone)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub source: String, // "User Registry", "System Registry", "Startup folder", or "Scheduled task"
    pub folder_path: Option<PathBuf>,
    pub registry_key: Option<String>,
    pub task_name: Option<String>,
}

const ESSENTIAL_HINTS: &[&str] = &[
    "serramonitor",
    "serra",
    "securityhealth",
    "windows defender",
    "msascuil",
    "rtkaudu",
    "realtek",
    "nvbackend",
    "nvcontainer",
    "igfx",
    "ctfmon",
    "vanguard",
    "vgtray",
];

const HEAVY_HINTS: &[&str] = &[
    "steam",
    "epicgames",
    "epic games",
    "eadesktop",
    "origin",
    "ubisoft",
    "upc.exe",
    "battle.net",
    "riotclient",
    "riot client",
    "discord",
    "spotify",
    "slack",
    "teams",
    "msteams",
    "zoom",
    "skype",
    "adobe",
    "creative cloud",
    "onedrive",
    "dropbox",
    "overwolf",
    "razer",
    "synapse",
    "icue",
    "corsair",
    "lghub",
    "logitech",
    "steelseries",
    "armoury",
    "wallpaper",
    "obs64",
    "itunes",
    "curseforge",
    "blitz",
    "medal",
    "opera",
    "chrome",
    "msedge",
    "edgeautolaunch",
    "brave",
    "gog galaxy",
    "geforce experience",
    "nvidia app",
];

const MEDIUM_HINTS: &[&str] = &[
    "update",
    "updater",
    "helper",
    "tray",
    "powertoys",
    "sharex",
    "autohotkey",
    "windhawk",
    "afterburner",
    "rtss",
    "voicemeeter",
    "mozilla",
    "googleupdate",
    "java",
];

impl StartupItem {
    pub fn impact(&self) -> BootImpact {
        let hay = format!(
            "{} {}",
            self.name.to_ascii_lowercase(),
            self.command.to_ascii_lowercase()
        );
        if ESSENTIAL_HINTS.iter().any(|k| hay.contains(k)) {
            return BootImpact::Essential;
        }
        if HEAVY_HINTS.iter().any(|k| hay.contains(k)) {
            return BootImpact::Heavy;
        }
        if MEDIUM_HINTS.iter().any(|k| hay.contains(k)) {
            return BootImpact::Medium;
        }
        BootImpact::Light
    }

    pub fn impact_label(&self) -> &'static str {
        match self.impact() {
            BootImpact::Heavy => "Heavy",
            BootImpact::Medium => "Medium",
            BootImpact::Light => "Light",
            BootImpact::Essential => "Keep",
        }
    }
}

#[derive(Clone)]
pub struct BrowserExtension {
    pub browser: String,
    pub id: String,
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub risky_permissions: Vec<String>,
}

pub fn list_scheduled_tasks() -> Vec<StartupItem> {
    let Ok(out) = Command::new("schtasks.exe")
        .args(["/Query", "/FO", "CSV", "/V", "/NH"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut tasks = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for line in text.lines() {
        let cols = parse_csv_line(line);
        if cols.len() < 9 {
            continue;
        }
        let task_name = cols[1].trim();
        let status = cols[3].trim();
        let action = cols[8].trim();
        if task_name.is_empty()
            || task_name.starts_with(r"\Microsoft\")
            || status.eq_ignore_ascii_case("Disabled")
            || action.is_empty()
            || action.eq_ignore_ascii_case("N/A")
        {
            continue;
        }
        if !seen.insert(task_name.to_ascii_lowercase()) {
            continue;
        }
        let short = task_name.trim_start_matches('\\').to_owned();
        tasks.push(StartupItem {
            name: short,
            command: action.to_owned(),
            source: "Scheduled task".into(),
            folder_path: None,
            registry_key: None,
            task_name: Some(task_name.to_owned()),
        });
    }
    tasks.sort_by_key(|a| a.name.to_lowercase());
    tasks
}

fn parse_csv_line(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                if in_quotes && chars.peek() == Some(&'"') {
                    cur.push('"');
                    chars.next();
                } else {
                    in_quotes = !in_quotes;
                }
            }
            ',' if !in_quotes => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(c),
        }
    }
    out.push(cur);
    out
}

pub fn list_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    for (name, command) in monitor::startup_entries() {
        items.push(StartupItem {
            name,
            command,
            source: "User Registry".into(),
            folder_path: None,
            registry_key: Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into()),
            task_name: None,
        });
    }
    for (name, command) in monitor::system_startup_entries() {
        items.push(StartupItem {
            name,
            command,
            source: "System Registry".into(),
            folder_path: None,
            registry_key: Some(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run".into()),
            task_name: None,
        });
    }
    if let Some(dir) = platform::startup_folder() {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_file() {
                    let name = path
                        .file_name()
                        .and_then(|s| s.to_str())
                        .unwrap_or("Unknown")
                        .to_owned();
                    if name.eq_ignore_ascii_case("desktop.ini") {
                        continue;
                    }
                    items.push(StartupItem {
                        name,
                        command: path.display().to_string(),
                        source: "Startup folder".into(),
                        folder_path: Some(path),
                        registry_key: None,
                        task_name: None,
                    });
                }
            }
        }
    }
    items.extend(list_scheduled_tasks());
    items.sort_by(|a, b| {
        a.impact()
            .cmp(&b.impact())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    items
}

fn disabled_store_path(root: &Path) -> PathBuf {
    root.join("disabled_startup.json")
}

pub fn list_disabled_items(root: &Path) -> Vec<DisabledStartupItem> {
    store::read(&disabled_store_path(root)).unwrap_or_default()
}

fn save_disabled_items(root: &Path, items: &[DisabledStartupItem]) -> Result<()> {
    store::save(&disabled_store_path(root), &items)
}

pub fn disable_with_backup(root: &Path, item: &StartupItem) -> Result<String> {
    ensure!(
        item.impact() != BootImpact::Essential,
        "{} is an essential Windows or Serra item and should stay on.",
        item.name
    );
    let mut backup = DisabledStartupItem {
        name: item.name.clone(),
        command: item.command.clone(),
        source: item.source.clone(),
        original_folder_path: item.folder_path.clone(),
        backup_folder_path: None,
        registry_key: item.registry_key.clone(),
        task_name: item.task_name.clone(),
    };

    let msg = if let Some(path) = &item.folder_path {
        let backup_dir = root.join("startup_backup");
        fs::create_dir_all(&backup_dir)?;
        let fname = path
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| item.name.clone());
        let dest = backup_dir.join(format!("{}_{fname}", store::now()));
        fs::rename(path, &dest).or_else(|_| {
            fs::copy(path, &dest)?;
            fs::remove_file(path)
        })?;
        backup.backup_folder_path = Some(dest);
        format!("Turned off {} at startup (backed up for easy restore).", item.name)
    } else if let Some(task) = &item.task_name {
        let out = Command::new("schtasks.exe")
            .args(["/Change", "/TN", task, "/DISABLE"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        ensure!(
            out.status.success(),
            "Could not turn off scheduled task {} (Admin may be required).",
            item.name
        );
        format!("Turned off scheduled task {} at startup.", item.name)
    } else {
        let key = item
            .registry_key
            .as_deref()
            .unwrap_or(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run");
        let out = platform::system("reg.exe")?
            .args(["delete", key, "/v", &item.name, "/f"])
            .output()?;
        ensure!(
            out.status.success(),
            "Could not turn off {} at startup (Admin may be required).",
            item.name
        );
        format!("Turned off {} at startup (you can restore it anytime).", item.name)
    };

    let mut list = list_disabled_items(root);
    list.retain(|x| !(x.name.eq_ignore_ascii_case(&backup.name) && x.source == backup.source));
    list.insert(0, backup);
    let _ = save_disabled_items(root, &list);
    Ok(msg)
}

pub fn restore_disabled_item(root: &Path, backup: &DisabledStartupItem) -> Result<String> {
    if let (Some(orig), Some(saved)) = (&backup.original_folder_path, &backup.backup_folder_path) {
        if saved.exists() {
            if let Some(parent) = orig.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::rename(saved, orig).or_else(|_| {
                fs::copy(saved, orig)?;
                fs::remove_file(saved)
            })?;
        }
    } else if let Some(task) = &backup.task_name {
        let out = Command::new("schtasks.exe")
            .args(["/Change", "/TN", task, "/ENABLE"])
            .creation_flags(CREATE_NO_WINDOW)
            .output()?;
        ensure!(
            out.status.success(),
            "Could not restore scheduled task {} (Admin may be required).",
            backup.name
        );
    } else {
        let key = backup
            .registry_key
            .as_deref()
            .unwrap_or(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run");
        let out = platform::system("reg.exe")?
            .args([
                "add",
                key,
                "/v",
                &backup.name,
                "/t",
                "REG_SZ",
                "/d",
                &backup.command,
                "/f",
            ])
            .output()?;
        ensure!(
            out.status.success(),
            "Could not restore {} (Admin may be required).",
            backup.name
        );
    }

    let mut list = list_disabled_items(root);
    list.retain(|x| !(x.name.eq_ignore_ascii_case(&backup.name) && x.source == backup.source));
    let _ = save_disabled_items(root, &list);
    Ok(format!("Restored {} to Windows startup.", backup.name))
}

pub fn boost_heavy_startup(root: &Path, items: &[StartupItem]) -> (usize, usize) {
    let mut done = 0usize;
    let mut failed = 0usize;
    for item in items.iter().filter(|i| i.impact() == BootImpact::Heavy) {
        match disable_with_backup(root, item) {
            Ok(_) => done += 1,
            Err(_) => failed += 1,
        }
    }
    (done, failed)
}

fn resolve_ext_name(ver_dir: &Path, raw: &str) -> String {
    if let Some(key) = raw.strip_prefix("__MSG_").and_then(|s| s.strip_suffix("__")) {
        for loc in ["en", "en_US", "en_GB"] {
            let msg_file = ver_dir.join("_locales").join(loc).join("messages.json");
            if let Ok(bytes) = fs::read(msg_file) {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                    if let Some(obj) = v.as_object() {
                        for (k, val) in obj {
                            if k.eq_ignore_ascii_case(key) {
                                if let Some(msg) = val["message"].as_str() {
                                    if !msg.trim().is_empty() {
                                        return msg.trim().to_owned();
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    raw.to_owned()
}

fn is_risky_perm(p: &str) -> Option<&'static str> {
    match p {
        "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*" => Some("Reads all websites"),
        "cookies" => Some("Reads login cookies"),
        "webRequest" | "webRequestBlocking" => Some("Inspects web traffic"),
        "nativeMessaging" => Some("Runs desktop programs"),
        "debugger" => Some("Controls browser pages"),
        "proxy" => Some("Redirects internet traffic"),
        "clipboardRead" => Some("Reads clipboard"),
        "management" => Some("Manages other extensions"),
        _ => None,
    }
}

pub fn list_browser_extensions() -> Vec<BrowserExtension> {
    let mut out = Vec::new();
    if let Some(local) = std::env::var_os("LOCALAPPDATA") {
        let local = PathBuf::from(local);
        let browsers = [
            ("Chrome", local.join(r"Google\Chrome\User Data\Default\Extensions")),
            ("Edge", local.join(r"Microsoft\Edge\User Data\Default\Extensions")),
            (
                "Brave",
                local.join(r"BraveSoftware\Brave-Browser\User Data\Default\Extensions"),
            ),
        ];
        for (browser, root) in browsers {
            let Ok(ids) = fs::read_dir(&root) else {
                continue;
            };
            for id_entry in ids.flatten() {
                let id_dir = id_entry.path();
                if !id_dir.is_dir() {
                    continue;
                }
                let id = id_entry.file_name().to_string_lossy().into_owned();
                let Ok(versions) = fs::read_dir(&id_dir) else {
                    continue;
                };
                let mut ver_dirs: Vec<PathBuf> = versions
                    .flatten()
                    .map(|e| e.path())
                    .filter(|p| p.is_dir())
                    .collect();
                ver_dirs.sort();
                let Some(ver_dir) = ver_dirs.pop() else {
                    continue;
                };
                let Ok(bytes) = fs::read(ver_dir.join("manifest.json")) else {
                    continue;
                };
                let Ok(manifest) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                    continue;
                };
                let raw_name = manifest["name"].as_str().unwrap_or(&id);
                let name = resolve_ext_name(&ver_dir, raw_name);
                let version = manifest["version"].as_str().unwrap_or("").to_owned();
                let mut risky = Vec::new();
                for field in ["permissions", "host_permissions"] {
                    if let Some(arr) = manifest[field].as_array() {
                        for p in arr.iter().filter_map(|x| x.as_str()) {
                            if let Some(label) = is_risky_perm(p) {
                                if !risky.contains(&label.to_owned()) {
                                    risky.push(label.to_owned());
                                }
                            }
                        }
                    }
                }
                out.push(BrowserExtension {
                    browser: browser.into(),
                    id,
                    name,
                    version,
                    path: id_dir,
                    risky_permissions: risky,
                });
            }
        }
    }

    // Also inspect Firefox extensions.json in user profiles
    if let Some(roaming) = std::env::var_os("APPDATA") {
        let profiles_dir = PathBuf::from(roaming).join(r"Mozilla\Firefox\Profiles");
        if let Ok(profiles) = fs::read_dir(profiles_dir) {
            for prof in profiles.flatten() {
                let ext_json = prof.path().join("extensions.json");
                let Ok(bytes) = fs::read(&ext_json) else {
                    continue;
                };
                let Ok(val) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                    continue;
                };
                let Some(addons) = val["addons"].as_array() else {
                    continue;
                };
                for addon in addons {
                    if addon["type"].as_str() != Some("extension") {
                        continue;
                    }
                    if addon["location"].as_str() == Some("app-builtin") {
                        continue;
                    }
                    let id = addon["id"].as_str().unwrap_or("").to_owned();
                    let name = addon["defaultLocale"]["name"]
                        .as_str()
                        .unwrap_or(&id)
                        .to_owned();
                    let version = addon["version"].as_str().unwrap_or("").to_owned();
                    let path = addon["path"]
                        .as_str()
                        .map(PathBuf::from)
                        .unwrap_or_default();
                    let mut risky = Vec::new();
                    for field in ["permissions", "origins"] {
                        if let Some(arr) = addon["userPermissions"][field].as_array() {
                            for p in arr.iter().filter_map(|x| x.as_str()) {
                                if let Some(label) = is_risky_perm(p) {
                                    if !risky.contains(&label.to_owned()) {
                                        risky.push(label.to_owned());
                                    }
                                }
                            }
                        }
                    }
                    if !name.is_empty() {
                        out.push(BrowserExtension {
                            browser: "Firefox".into(),
                            id,
                            name,
                            version,
                            path,
                            risky_permissions: risky,
                        });
                    }
                }
            }
        }
    }

    out.sort_by(|a, b| {
        b.risky_permissions
            .len()
            .cmp(&a.risky_permissions.len())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

pub fn remove_extension(ext: &BrowserExtension) -> Result<String> {
    if ext.path.is_dir() {
        fs::remove_dir_all(&ext.path)?;
        return Ok(format!("Removed {} from {}.", ext.name, ext.browser));
    }
    if ext.path.is_file() {
        fs::remove_file(&ext.path)?;
        return Ok(format!("Removed {} from {}.", ext.name, ext.browser));
    }
    ensure!(false, "Extension file or folder not found.");
    unreachable!()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(name: &str, cmd: &str) -> StartupItem {
        StartupItem {
            name: name.into(),
            command: cmd.into(),
            source: "User Registry".into(),
            folder_path: None,
            registry_key: Some(r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run".into()),
            task_name: None,
        }
    }

    #[test]
    fn classifies_heavy_and_essential_startup_apps_cleanly() {
        assert_eq!(mk("Discord", r"C:\Discord\Update.exe").impact(), BootImpact::Heavy);
        assert_eq!(mk("Steam", r"C:\Steam\steam.exe -silent").impact(), BootImpact::Heavy);
        assert_eq!(mk("SerraMonitor", r"G:\Serra.exe --watch").impact(), BootImpact::Essential);
        assert_eq!(mk("SecurityHealth", r"C:\Windows\SecurityHealthSystray.exe").impact(), BootImpact::Essential);
        assert_eq!(mk("MyLittleHelper", r"C:\Tools\helper.exe").impact(), BootImpact::Medium);
        assert_eq!(mk("TinyClock", r"C:\Tools\clock.exe").impact(), BootImpact::Light);
        assert!(BootImpact::Heavy < BootImpact::Medium);
        assert!(BootImpact::Medium < BootImpact::Light);
        assert!(BootImpact::Light < BootImpact::Essential);
    }
}
