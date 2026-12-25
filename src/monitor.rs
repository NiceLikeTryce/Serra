use crate::{
    engine::Engine,
    store::{self, Config, Finding},
    tray, vault,
};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    ffi::OsString,
    fs,
    mem,
    os::windows::ffi::OsStringExt,
    path::{Path, PathBuf},
    ptr,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_SUCCESS, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Registry::{
            RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER,
            HKEY_LOCAL_MACHINE, KEY_READ,
        },
        Threading::{
            OpenProcess, QueryFullProcessImageNameW, TerminateProcess,
            PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_TERMINATE,
        },
    },
};

#[derive(Default)]
pub struct LiveCounters {
    pub checked: AtomicU64,
    pub blocked: AtomicU64,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

pub(crate) fn process_image(pid: u32) -> Option<PathBuf> {
    unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if h.is_null() {
            return None;
        }
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0;
        CloseHandle(h);
        if !ok || len == 0 {
            return None;
        }
        Some(PathBuf::from(OsString::from_wide(&buf[..len as usize])))
    }
}

struct ProcInfo {
    pid: u32,
    ppid: u32,
    name: String,
    path: Option<PathBuf>,
}

fn exe_name_from_wide(buf: &[u16]) -> String {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..len])
}

const GAME_AND_STREAM_APPS: &[(&str, &str)] = &[
    ("obs64.exe", "OBS Studio"),
    ("obs32.exe", "OBS Studio"),
    ("streamlabs obs.exe", "Streamlabs"),
    ("league of legends.exe", "League of Legends"),
    ("valorant.exe", "VALORANT"),
    ("valorant-win64-shipping.exe", "VALORANT"),
    ("cs2.exe", "Counter-Strike 2"),
    ("wowclassic.exe", "World of Warcraft"),
    ("wow.exe", "World of Warcraft"),
    ("dota2.exe", "Dota 2"),
    ("overwatch.exe", "Overwatch"),
    ("r5apex.exe", "Apex Legends"),
    ("fortniteclient-win64-shipping.exe", "Fortnite"),
    ("rocketleague.exe", "Rocket League"),
    ("eldenring.exe", "Elden Ring"),
    ("gta5.exe", "GTA V"),
    ("cod.exe", "Call of Duty"),
    ("iw4mp.exe", "Call of Duty"),
    ("iw4x.exe", "Call of Duty"),
    ("minecraft.windows.exe", "Minecraft"),
];

pub(crate) fn detect_game_or_stream(procs: &HashMap<u32, String>) -> Option<&'static str> {
    for name in procs.values() {
        let lower = name.to_ascii_lowercase();
        for &(exe, label) in GAME_AND_STREAM_APPS {
            if lower == exe {
                return Some(label);
            }
        }
    }
    None
}

pub(crate) fn detect_game_or_stream_with_custom(
    procs: &HashMap<u32, String>,
    custom: &[String],
) -> Option<String> {
    if let Some(builtin) = detect_game_or_stream(procs) {
        return Some(builtin.to_owned());
    }
    if custom.is_empty() {
        return None;
    }
    for name in procs.values() {
        let lower = name.to_ascii_lowercase();
        let stem = lower.strip_suffix(".exe").unwrap_or(&lower);
        for entry in custom {
            let want = entry.trim().to_ascii_lowercase();
            if want.is_empty() {
                continue;
            }
            let want_stem = want.strip_suffix(".exe").unwrap_or(&want);
            if lower == want || stem == want_stem {
                let display = entry
                    .trim()
                    .strip_suffix(".exe")
                    .or_else(|| entry.trim().strip_suffix(".EXE"))
                    .unwrap_or(entry.trim());
                return Some(display.to_owned());
            }
        }
    }
    None
}

pub fn in_quiet_hours_at(enabled: bool, start_hour: u8, end_hour: u8, current_hour: u8) -> bool {
    if !enabled {
        return false;
    }
    let s = start_hour % 24;
    let e = end_hour % 24;
    let h = current_hour % 24;
    if s == e {
        return false;
    }
    if s < e {
        h >= s && h < e
    } else {
        h >= s || h < e
    }
}

pub fn in_quiet_hours_now(cfg: &Config) -> bool {
    use chrono::Timelike;
    let hour = chrono::Local::now().hour() as u8;
    in_quiet_hours_at(
        cfg.quiet_hours_enabled,
        cfg.quiet_hours_start,
        cfg.quiet_hours_end,
        hour,
    )
}

pub fn active_game_or_stream_mode(cfg: &Config) -> Option<String> {
    let procs = running_process_names();
    detect_game_or_stream_with_custom(&procs, &cfg.custom_game_mode_apps)
}

pub fn active_quiet_status(cfg: &Config) -> Option<String> {
    if let Some(app) = active_game_or_stream_mode(cfg) {
        return Some(format!("Game mode ({app})"));
    }
    if in_quiet_hours_now(cfg) {
        return Some("Quiet hours".into());
    }
    None
}

pub(crate) fn running_process_names() -> HashMap<u32, String> {
    let mut map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return map;
        }
        let mut entry: PROCESSENTRY32W = mem::zeroed();
        entry.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID > 4 {
                    map.insert(entry.th32ProcessID, exe_name_from_wide(&entry.szExeFile));
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    map
}

fn running_processes(protected_apps: &[String]) -> Vec<ProcInfo> {
    let mut out = Vec::new();
    let self_pid = std::process::id();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = mem::zeroed();
        entry.dwSize = mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                if pid > 4 && pid != self_pid {
                    let name = exe_name_from_wide(&entry.szExeFile);
                    // Anti-cheat safe: never open a handle to a protected game process.
                    let is_protected = protected_apps
                        .iter()
                        .any(|app| app.eq_ignore_ascii_case(&name));
                    let path = if is_protected {
                        None
                    } else {
                        process_image(pid)
                    };
                    out.push(ProcInfo {
                        pid,
                        ppid: entry.th32ParentProcessID,
                        name,
                        path,
                    });
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

fn terminate_pid(pid: u32) -> bool {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if h.is_null() {
            return false;
        }
        let ok = TerminateProcess(h, 1) != 0;
        CloseHandle(h);
        ok
    }
}

fn read_run_key(hive: HKEY) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let subkey = wide(r"Software\Microsoft\Windows\CurrentVersion\Run");
    unsafe {
        let mut key: HKEY = ptr::null_mut();
        if RegOpenKeyExW(hive, subkey.as_ptr(), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return map;
        }
        let mut index = 0u32;
        let mut name_buf = vec![0u16; 512];
        let mut data_buf = vec![0u8; 4096];
        loop {
            let mut name_len = name_buf.len() as u32;
            let mut data_len = data_buf.len() as u32;
            let mut kind = 0u32;
            let rc = RegEnumValueW(
                key,
                index,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null_mut(),
                &mut kind,
                data_buf.as_mut_ptr(),
                &mut data_len,
            );
            if rc != ERROR_SUCCESS {
                break;
            }
            index += 1;
            let name = String::from_utf16_lossy(&name_buf[..name_len as usize]);
            if kind == 1 || kind == 2 {
                let words: Vec<u16> = data_buf[..data_len as usize]
                    .as_chunks::<2>().0.iter()
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
                    .take_while(|&w| w != 0)
                    .collect();
                let val = String::from_utf16_lossy(&words);
                map.insert(name, val);
            }
        }
        RegCloseKey(key);
    }
    map
}

pub(crate) fn startup_entries() -> BTreeMap<String, String> {
    read_run_key(HKEY_CURRENT_USER)
}

pub(crate) fn system_startup_entries() -> BTreeMap<String, String> {
    read_run_key(HKEY_LOCAL_MACHINE)
}

fn double_extension(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    let parts: Vec<&str> = lower.split('.').collect();
    if parts.len() < 3 {
        return false;
    }
    let last = *parts.last().unwrap_or(&"");
    let prev = parts[parts.len() - 2];
    let exec = matches!(
        last,
        "exe" | "scr" | "pif" | "com" | "bat" | "cmd" | "vbs" | "js" | "hta" | "ps1"
    );
    let decoy = matches!(
        prev,
        "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "txt" | "jpg" | "jpeg"
            | "png" | "gif" | "mp3" | "mp4" | "zip" | "rar"
    );
    exec && decoy
}

fn extract_exe_path(command: &str) -> Option<PathBuf> {
    let trimmed = command.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        let candidate = PathBuf::from(&rest[..end]);
        return candidate.is_file().then_some(candidate);
    }
    let first = trimmed.split_whitespace().next()?;
    let candidate = PathBuf::from(first);
    candidate.is_file().then_some(candidate)
}

fn is_system_or_program_dir(path: &Path) -> bool {
    let s = path.to_string_lossy().to_ascii_lowercase();
    s.starts_with(r"c:\windows\")
        || s.starts_with(r"c:\program files\")
        || s.starts_with(r"c:\program files (x86)\")
}

fn save_and_alert(root: &Path, mut finding: Finding, pid: Option<u32>, counters: &LiveCounters) {
    if finding.confirmed && vault::user_restored(root, &finding) {
        return;
    }
    let first = !root
        .join("findings")
        .join(format!("{}.json", finding.id()))
        .exists();
    if finding.save(root).is_err() {
        return;
    }
    let mut isolated = false;
    if finding.confirmed {
        if let Some(pid) = pid {
            if terminate_pid(pid) {
                thread::sleep(Duration::from_millis(250));
            }
        }
        if let Err(e) = vault::isolate(root, &finding) {
            finding.detail = e.to_string();
            let _ = finding.save(root);
        } else {
            isolated = true;
            counters.blocked.fetch_add(1, Ordering::Relaxed);
        }
    }
    if first {
        tray::alert(isolated);
    }
}

pub fn run(root: PathBuf, stop: Arc<AtomicBool>, counters: Arc<LiveCounters>) {
    let self_exe = std::env::current_exe().ok();
    let initial_cfg = Config::load(&root).unwrap_or_else(|_| Config::initial());
    let mut seen_pids: HashSet<u32> = running_processes(&initial_cfg.exploit_guard_apps)
        .into_iter()
        .map(|p| p.pid)
        .collect();
    let mut seen_startup = startup_entries();
    let mut clean_cache: HashMap<(PathBuf, u64, SystemTime), ()> = HashMap::new();
    let mut engine: Option<Engine> = None;
    let mut def_ver: Option<SystemTime> = None;
    let mut last_use = Instant::now();
    let mut tick: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let Ok(cfg) = Config::load(&root) else {
            thread::sleep(Duration::from_secs(2));
            continue;
        };
        let sleep_ms = if cfg.exploit_guard { 800 } else { 2000 };
        thread::sleep(Duration::from_millis(sleep_ms));
        if stop.load(Ordering::Relaxed) {
            break;
        }
        if !cfg.live_monitor && !cfg.exploit_guard {
            if last_use.elapsed() > Duration::from_secs(60) {
                engine = None;
            }
            continue;
        }
        let current_procs = running_processes(&cfg.exploit_guard_apps);
        let pid_names: HashMap<u32, String> = current_procs
            .iter()
            .map(|p| (p.pid, p.name.clone()))
            .collect();
        let active_pids: HashSet<u32> = pid_names.keys().copied().collect();
        seen_pids.retain(|p| active_pids.contains(p));
        let in_game_mode =
            detect_game_or_stream_with_custom(&pid_names, &cfg.custom_game_mode_apps).is_some();
        let in_quiet_hours = in_quiet_hours_now(&cfg);
        tray::set_silent(in_game_mode || in_quiet_hours);

        let new_procs: Vec<ProcInfo> = current_procs
            .into_iter()
            .filter(|p| seen_pids.insert(p.pid))
            .collect();

        // Credential & Info-Stealer Guard: immediately stop known password/browser-dumping tools
        if cfg.credential_guard {
            for proc_info in &new_procs {
                if crate::hardening::is_known_stealer_tool(&proc_info.name) {
                    let terminated = terminate_pid(proc_info.pid);
                    if terminated {
                        counters.blocked.fetch_add(1, Ordering::Relaxed);
                    }
                    let digest = format!(
                        "{:x}",
                        Sha256::digest(
                            format!("stealer:{}:{}", proc_info.name, store::now()).as_bytes()
                        )
                    );
                    let finding = Finding {
                        path: proc_info
                            .path
                            .clone()
                            .unwrap_or_else(|| PathBuf::from(&proc_info.name)),
                        digest,
                        name: format!("Blocked password-stealing tool: {}", proc_info.name),
                        confirmed: false,
                        at: store::now(),
                        origin: "Password Shield".into(),
                        detail: if terminated {
                            format!(
                                "Serra stopped {} before it could read saved logins or passwords.",
                                proc_info.name
                            )
                        } else {
                            format!(
                                "Detected password-stealing tool {} running on this PC.",
                                proc_info.name
                            )
                        },
                        vt: None,
                    };
                    let _ = finding.save(&root);
                    tray::alert(terminated);
                }
            }
        }

        // Anti-cheat-safe Exploit Guard: stop protected games/apps from spawning shells or temp payloads
        if cfg.exploit_guard {
            for proc_info in &new_procs {
                if let Some(parent_name) = pid_names.get(&proc_info.ppid) {
                    if let Some(verdict) = crate::exploit_guard::evaluate_spawn(
                        parent_name,
                        &proc_info.name,
                        proc_info.path.as_deref(),
                        &cfg.exploit_guard_apps,
                        cfg.exploit_guard_strict_drop,
                        cfg.exploit_guard_whitelist_mode,
                        &cfg.exploit_guard_allowed_children,
                    ) {
                        let terminated = terminate_pid(proc_info.pid);
                        if terminated {
                            counters.blocked.fetch_add(1, Ordering::Relaxed);
                        }
                        let child_path_str = proc_info
                            .path
                            .as_ref()
                            .map(|p| p.display().to_string())
                            .unwrap_or_else(|| proc_info.name.clone());
                        crate::exploit_guard::record_event(
                            &root,
                            crate::exploit_guard::ExploitEvent {
                                at: store::now(),
                                parent_name: verdict.parent_name.clone(),
                                parent_pid: proc_info.ppid,
                                child_name: proc_info.name.clone(),
                                child_path: child_path_str.clone(),
                                reason: verdict.reason.clone(),
                                terminated,
                            },
                        );
                        let digest = format!(
                            "{:x}",
                            Sha256::digest(
                                format!(
                                    "exploit:{}:{}:{}",
                                    verdict.parent_name,
                                    proc_info.name,
                                    store::now()
                                )
                                .as_bytes()
                            )
                        );
                        let finding = Finding {
                            path: proc_info
                                .path
                                .clone()
                                .unwrap_or_else(|| PathBuf::from(&proc_info.name)),
                            digest,
                            name: format!(
                                "Exploit Guard blocked {} → {}",
                                verdict.parent_name, proc_info.name
                            ),
                            confirmed: false,
                            at: store::now(),
                            origin: "Exploit Guard".into(),
                            detail: verdict.reason,
                            vt: None,
                        };
                        let _ = finding.save(&root);
                        tray::alert(terminated);
                    }
                }
            }
        }

        if !cfg.live_monitor || in_game_mode {
            continue;
        }

        tick = tick.wrapping_add(1);
        let check_startup = tick.is_multiple_of(5);
        let mut new_startups = Vec::new();
        if check_startup {
            let now_startup = startup_entries();
            for (name, cmd) in now_startup {
                if name.eq_ignore_ascii_case("SerraMonitor") {
                    seen_startup.insert(name, cmd);
                    continue;
                }
                if seen_startup.get(&name).map(String::as_str) != Some(cmd.as_str()) {
                    seen_startup.insert(name.clone(), cmd.clone());
                    new_startups.push((name, cmd));
                }
            }
        }

        if new_procs.is_empty() && new_startups.is_empty() {
            if last_use.elapsed() > Duration::from_secs(60) {
                engine = None;
            }
            continue;
        }

        // Load or refresh engine only when there is a new process or startup item to inspect
        if let Ok(v) = fs::metadata(root.join("definitions.json")).and_then(|m| m.modified()) {
            if engine.is_none() || def_ver != Some(v) {
                if let Ok(e) = Engine::open(&root) {
                    engine = Some(e);
                    def_ver = Some(v);
                }
            }
        }

        for proc_info in new_procs {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            let pid = proc_info.pid;
            let Some(exe_path) = proc_info.path else {
                continue;
            };
            if exe_path.starts_with(&root)
                || self_exe.as_ref().is_some_and(|s| s == &exe_path)
                || cfg.is_allowed(&exe_path)
            {
                continue;
            }
            let Ok(meta) = fs::metadata(&exe_path) else {
                continue;
            };
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            let cache_key = (exe_path.clone(), meta.len(), mtime);
            if clean_cache.contains_key(&cache_key) {
                continue;
            }
            last_use = Instant::now();
            counters.checked.fetch_add(1, Ordering::Relaxed);

            let mut finding = None;
            if let Some(eng) = engine.as_ref() {
                if let Ok((hit, _)) = eng.file(&exe_path, "Live monitor", &stop) {
                    finding = hit;
                }
            }
            if finding.is_none() && double_extension(&exe_path) {
                let digest = format!(
                    "{:x}",
                    Sha256::digest(exe_path.to_string_lossy().as_bytes())
                );
                finding = Some(Finding {
                    path: exe_path.clone(),
                    digest,
                    name: "Suspicious disguised executable name".into(),
                    confirmed: false,
                    at: store::now(),
                    origin: "Live monitor".into(),
                    detail: "Disguised double-extension file launched.".into(),
                    vt: None,
                });
            }
            if let Some(f) = finding {
                save_and_alert(&root, f, Some(pid), &counters);
            } else {
                if clean_cache.len() > 4096 {
                    clean_cache.clear();
                }
                clean_cache.insert(cache_key, ());
            }
        }

        for (name, cmd) in new_startups {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            last_use = Instant::now();
            if let Some(target) = extract_exe_path(&cmd) {
                if self_exe.as_ref().is_some_and(|s| s == &target) {
                    continue;
                }
                let mut finding = None;
                if let Some(eng) = engine.as_ref() {
                    if let Ok((hit, _)) = eng.file(&target, "Startup guard", &stop) {
                        finding = hit;
                    }
                }
                if finding.is_none() && !is_system_or_program_dir(&target) {
                    let digest = format!(
                        "{:x}",
                        Sha256::digest(format!("startup:{name}:{cmd}").as_bytes())
                    );
                    finding = Some(Finding {
                        path: target,
                        digest,
                        name: format!("New Windows startup program: {name}"),
                        confirmed: false,
                        at: store::now(),
                        origin: "Startup guard".into(),
                        detail: format!("Added to Windows startup: {cmd}"),
                        vt: None,
                    });
                }
                if let Some(f) = finding {
                    save_and_alert(&root, f, None, &counters);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn detects_disguised_double_extensions() {
        assert!(double_extension(Path::new("invoice.pdf.exe")));
        assert!(double_extension(Path::new("photo.JPG.scr")));
        assert!(!double_extension(Path::new("Serra.exe")));
        assert!(!double_extension(Path::new("report.pdf")));
    }

    #[test]
    fn detects_game_and_stream_mode() {
        let mut procs = HashMap::new();
        procs.insert(100, "explorer.exe".into());
        assert_eq!(detect_game_or_stream(&procs), None);
        procs.insert(200, "League of Legends.exe".into());
        assert_eq!(detect_game_or_stream(&procs), Some("League of Legends"));
        procs.clear();
        procs.insert(300, "obs64.exe".into());
        assert_eq!(detect_game_or_stream(&procs), Some("OBS Studio"));

        let mut custom_procs = HashMap::new();
        custom_procs.insert(400, "Tekken8.exe".into());
        let custom = vec!["tekken8.exe".into()];
        assert_eq!(
            detect_game_or_stream_with_custom(&custom_procs, &custom).as_deref(),
            Some("tekken8")
        );
    }

    #[test]
    fn quiet_hours_handles_overnight_and_daytime_ranges() {
        assert!(!in_quiet_hours_at(false, 22, 8, 23));
        assert!(in_quiet_hours_at(true, 22, 8, 22));
        assert!(in_quiet_hours_at(true, 22, 8, 2));
        assert!(!in_quiet_hours_at(true, 22, 8, 8));
        assert!(!in_quiet_hours_at(true, 22, 8, 15));
        assert!(in_quiet_hours_at(true, 13, 17, 14));
        assert!(!in_quiet_hours_at(true, 13, 17, 18));
    }
}
