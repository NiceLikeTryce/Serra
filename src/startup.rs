use crate::{monitor, platform};
use anyhow::{ensure, Result};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Clone)]
pub struct StartupItem {
    pub name: String,
    pub command: String,
    pub source: String, // "Registry" or "Startup folder"
    pub folder_path: Option<PathBuf>,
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

pub fn list_startup_items() -> Vec<StartupItem> {
    let mut items = Vec::new();
    for (name, command) in monitor::startup_entries() {
        items.push(StartupItem {
            name,
            command,
            source: "Windows Registry".into(),
            folder_path: None,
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
                    });
                }
            }
        }
    }
    items.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
    items
}

pub fn disable_startup_item(item: &StartupItem) -> Result<String> {
    if let Some(path) = &item.folder_path {
        fs::remove_file(path)?;
        return Ok(format!("Removed {} from Startup folder.", item.name));
    }
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    let out = platform::system("reg.exe")?
        .args(["delete", key, "/v", &item.name, "/f"])
        .output()?;
    ensure!(
        out.status.success(),
        "Could not remove startup entry {}.",
        item.name
    );
    Ok(format!("Disabled Windows startup entry {}.", item.name))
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
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return out;
    };
    let local = PathBuf::from(local);
    let browsers = [
        ("Chrome", local.join(r"Google\Chrome\User Data\Default\Extensions")),
        ("Edge", local.join(r"Microsoft\Edge\User Data\Default\Extensions")),
        ("Brave", local.join(r"BraveSoftware\Brave-Browser\User Data\Default\Extensions")),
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
    out.sort_by(|a, b| {
        b.risky_permissions
            .len()
            .cmp(&a.risky_permissions.len())
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    out
}

pub fn remove_extension(ext: &BrowserExtension) -> Result<String> {
    ensure!(ext.path.is_dir(), "Extension folder not found.");
    fs::remove_dir_all(&ext.path)?;
    Ok(format!("Removed {} from {}.", ext.name, ext.browser))
}
