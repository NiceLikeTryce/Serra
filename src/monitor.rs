use crate::{
    engine::SharedEngine,
    store::{self, Config, ConfigCache, Finding},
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
        Arc, Mutex,
    },
    thread,
    time::{Duration, SystemTime},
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
    UI::Shell::{SHQueryUserNotificationState, QUNS_RUNNING_D3D_FULL_SCREEN},
};

#[derive(Default)]
pub struct LiveCounters {
    pub checked: AtomicU64,
    pub blocked: AtomicU64,
    pub quiet_hours: AtomicBool,
    pub shell_block_active: AtomicBool,
    pub game_mode: Mutex<Option<String>>,
}

impl LiveCounters {
    pub fn game_mode_app(&self) -> Option<String> {
        self.game_mode
            .lock()
            .ok()
            .and_then(|g| g.clone())
    }

    pub fn is_quiet(&self) -> bool {
        self.quiet_hours.load(Ordering::Relaxed)
            || self
                .game_mode
                .lock()
                .ok()
                .is_some_and(|g| g.is_some())
    }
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

const STREAM_APPS: &[(&str, &str)] = &[
    ("obs64.exe", "OBS Studio"),
    ("obs32.exe", "OBS Studio"),
    ("streamlabs obs.exe", "Streamlabs"),
];

const GAME_APPS: &[(&str, &str)] = &[
    ("league of legends.exe", "League of Legends"),
    ("valorant.exe", "VALORANT"),
    ("valorant-win64-shipping.exe", "VALORANT"),
    ("cs2.exe", "Counter-Strike 2"),
    ("csgo.exe", "Counter-Strike"),
    ("cstrike_win64.exe", "Counter-Strike"),
    ("cstrike.exe", "Counter-Strike"),
    ("tf_win64.exe", "Team Fortress 2"),
    ("tf.exe", "Team Fortress 2"),
    ("hl2.exe", "Source Game"),
    ("wowclassic.exe", "World of Warcraft"),
    ("wow.exe", "World of Warcraft"),
    ("wow-64.exe", "World of Warcraft"),
    ("dota2.exe", "Dota 2"),
    ("overwatch.exe", "Overwatch"),
    ("r5apex.exe", "Apex Legends"),
    ("fortniteclient-win64-shipping.exe", "Fortnite"),
    ("rocketleague.exe", "Rocket League"),
    ("eldenring.exe", "Elden Ring"),
    ("deadlock.exe", "Deadlock"),
    ("gta5.exe", "GTA V"),
    ("gta5_be.exe", "GTA V"),
    ("gta5_enhanced.exe", "GTA V"),
    ("cod.exe", "Call of Duty"),
    ("iw3mp.exe", "Call of Duty"),
    ("iw3sp.exe", "Call of Duty"),
    ("iw4mp.exe", "Call of Duty"),
    ("iw4sp.exe", "Call of Duty"),
    ("iw4x.exe", "Call of Duty"),
    ("iw4x (mm).exe", "Call of Duty"),
    ("iw5mp.exe", "Call of Duty"),
    ("t6mp.exe", "Call of Duty"),
    ("t6zm.exe", "Call of Duty"),
    ("blackops3.exe", "Call of Duty"),
    ("plutonium-bootstrapper-win32.exe", "Call of Duty"),
    ("darksoulsremastered.exe", "Dark Souls"),
    ("darksoulsii.exe", "Dark Souls II"),
    ("darksoulsiii.exe", "Dark Souls III"),
    ("gmod.exe", "Garry's Mod"),
    ("left4dead2.exe", "Left 4 Dead 2"),
    ("rustclient.exe", "Rust"),
    ("fivem.exe", "FiveM"),
    ("escapefromtarkov.exe", "Escape from Tarkov"),
    ("robloxplayerbeta.exe", "Roblox"),
    ("lethal company.exe", "Lethal Company"),
    ("terraria.exe", "Terraria"),
    ("dayz_x64.exe", "DayZ"),
    ("helldivers2.exe", "Helldivers 2"),
    ("palworld-win64-shipping.exe", "Palworld"),
    ("bg3.exe", "Baldur's Gate 3"),
    ("bg3_dx11.exe", "Baldur's Gate 3"),
    ("minecraft.windows.exe", "Minecraft"),
    ("javaw.exe", "Minecraft"),
];

fn is_d3d_fullscreen_game() -> bool {
    unsafe {
        let mut state: i32 = 0;
        if SHQueryUserNotificationState(&mut state) == 0 {
            state == QUNS_RUNNING_D3D_FULL_SCREEN
        } else {
            false
        }
    }
}

pub(crate) fn detect_game_only(
    procs: &HashMap<u32, String>,
    custom: &[String],
    protected: &[String],
) -> Option<String> {
    for name in procs.values() {
        let lower = name.to_ascii_lowercase();
        for &(exe, label) in GAME_APPS {
            if lower == exe {
                return Some(label.to_owned());
            }
        }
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
    for name in procs.values() {
        let lower = name.to_ascii_lowercase();
        if crate::exploit_guard::is_browser_app(&lower)
            || lower == "discord.exe"
            || lower == "leagueclient.exe"
        {
            continue;
        }
        if protected.iter().any(|p| p.eq_ignore_ascii_case(&lower)) {
            let display = name
                .strip_suffix(".exe")
                .or_else(|| name.strip_suffix(".EXE"))
                .unwrap_or(name);
            return Some(display.to_owned());
        }
    }
    None
}

pub(crate) fn detect_game_or_stream(procs: &HashMap<u32, String>) -> Option<&'static str> {
    for name in procs.values() {
        let lower = name.to_ascii_lowercase();
        for &(exe, label) in GAME_APPS.iter().chain(STREAM_APPS.iter()) {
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

pub(crate) fn shell_block_should_activate(
    paused: bool,
    block_shells: bool,
    block_shells_in_games: bool,
    game_running: bool,
) -> bool {
    !paused && (block_shells || (block_shells_in_games && game_running))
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

fn running_process_entries() -> Vec<(u32, u32, String)> {
    let mut out = Vec::with_capacity(256);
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
                    out.push((pid, entry.th32ParentProcessID, name));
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

/// Walks up to 6 parent hops to detect indirect multi-hop RCE chains
/// (e.g. `game.exe -> helper.exe -> payload.exe`), stopping at OS shell roots.
fn find_protected_ancestor(
    start_ppid: u32,
    pid_names: &HashMap<u32, String>,
    pid_parents: &HashMap<u32, u32>,
    pid_game_dirs: &HashSet<u32>,
    protected_apps: &[String],
) -> Option<(String, bool)> {
    const STOP_ROOTS: &[&str] = &[
        "explorer.exe",
        "services.exe",
        "svchost.exe",
        "wininit.exe",
        "winlogon.exe",
        "userinit.exe",
        "steam.exe",
        "serra.exe",
    ];
    let mut cur = start_ppid;
    let mut visited = HashSet::new();
    for _ in 0..6 {
        if cur <= 4 || !visited.insert(cur) {
            break;
        }
        let Some(name) = pid_names.get(&cur) else {
            break;
        };
        let lower = name.to_ascii_lowercase();
        if STOP_ROOTS.contains(&lower.as_str()) {
            break;
        }
        let in_game_dir = pid_game_dirs.contains(&cur);
        if in_game_dir
            || protected_apps
                .iter()
                .any(|a| a.eq_ignore_ascii_case(&lower))
        {
            return Some((name.clone(), in_game_dir));
        }
        cur = *pid_parents.get(&cur).unwrap_or(&0);
    }
    None
}

fn is_game_launcher(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "riot client.exe"
            | "riotclientservices.exe"
            | "riotclientux.exe"
            | "riotclientuxrender.exe"
            | "riotclientcrashhandler.exe"
            | "leagueclient.exe"
            | "leagueclientux.exe"
            | "leagueclientuxrender.exe"
            | "leaguecrashhandler.exe"
            | "leaguecrashhandler64.exe"
            | "vgc.exe"
            | "vgtray.exe"
            | "battle.net.exe"
            | "agent.exe"
            | "epicgameslauncher.exe"
            | "epicwebhelper.exe"
            | "steam.exe"
            | "steamwebhelper.exe"
            | "rockstar-games-launcher.exe"
            | "socialclubhelper.exe"
            | "launcherpatcher.exe"
    )
}

fn is_safe_temp_launcher(parent_name: &str) -> bool {
    let lower = parent_name.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "explorer.exe"
            | "msiexec.exe"
            | "serra.exe"
            | "steam.exe"
            | "epicgameslauncher.exe"
            | "battle.net.exe"
            | "riotclientservices.exe"
    ) || crate::exploit_guard::is_browser_app(&lower)
}

pub fn run(
    root: PathBuf,
    stop: Arc<AtomicBool>,
    counters: Arc<LiveCounters>,
    shared_engine: Arc<SharedEngine>,
) {
    let self_exe = std::env::current_exe().ok();
    let mut cfg_cache = ConfigCache::default();
    let mut seen_pids: HashSet<u32> = running_process_entries()
        .into_iter()
        .map(|(pid, _, _)| pid)
        .collect();
    let mut pid_game_dirs: HashSet<u32> = HashSet::new();
    let mut seen_startup = startup_entries();
    let mut clean_cache: HashMap<(PathBuf, u64, SystemTime), ()> = HashMap::new();
    let mut read_buf = vec![0u8; 128 * 1024];
    let mut tick: u64 = 0;

    while !stop.load(Ordering::Relaxed) {
        let Ok(cfg) = cfg_cache.load(&root) else {
            thread::sleep(Duration::from_secs(2));
            continue;
        };
        let fast_shell_watch = counters.shell_block_active.load(Ordering::Relaxed) || cfg.block_shells;
        let sleep_ms = if fast_shell_watch {
            400
        } else if cfg.exploit_guard || cfg.block_shells_in_games {
            1000
        } else {
            2500
        };
        thread::sleep(Duration::from_millis(sleep_ms));
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let in_quiet_hours = in_quiet_hours_now(&cfg);
        counters
            .quiet_hours
            .store(in_quiet_hours, Ordering::Relaxed);

        if !cfg.live_monitor
            && !cfg.exploit_guard
            && !cfg.credential_guard
            && !cfg.block_shells
            && !cfg.block_shells_in_games
        {
            if let Ok(mut g) = counters.game_mode.lock() {
                *g = None;
            }
            counters.shell_block_active.store(false, Ordering::Relaxed);
            tray::set_silent(in_quiet_hours);
            continue;
        }

        // Fast snapshot: only PID, PPID, and exe name (no OpenProcess per process!)
        let entries = running_process_entries();
        let mut pid_names: HashMap<u32, String> = HashMap::with_capacity(entries.len());
        let mut pid_parents: HashMap<u32, u32> = HashMap::with_capacity(entries.len());
        for (pid, ppid, name) in &entries {
            pid_names.insert(*pid, name.clone());
            pid_parents.insert(*pid, *ppid);
        }
        seen_pids.retain(|p| pid_names.contains_key(p));
        pid_game_dirs.retain(|p| pid_names.contains_key(p));

        // Only query full image path for brand-new PIDs (cuts OpenProcess calls by ~1000x!)
        let new_procs: Vec<ProcInfo> = entries
            .into_iter()
            .filter(|(pid, _, _)| seen_pids.insert(*pid))
            .map(|(pid, ppid, name)| {
                // Anti-cheat safe: never open a handle to a protected game process.
                let is_protected = cfg
                    .exploit_guard_apps
                    .iter()
                    .any(|app| app.eq_ignore_ascii_case(&name));
                let path = if is_protected {
                    None
                } else {
                    process_image(pid)
                };
                if path
                    .as_deref()
                    .is_some_and(crate::exploit_guard::is_game_install_path)
                {
                    pid_game_dirs.insert(pid);
                }
                ProcInfo {
                    pid,
                    ppid,
                    name,
                    path,
                }
            })
            .collect();

        let running_game = detect_game_only(
            &pid_names,
            &cfg.custom_game_mode_apps,
            &cfg.exploit_guard_apps,
        )
        .or_else(|| {
            pid_game_dirs.iter().find_map(|pid| {
                let n = pid_names.get(pid)?;
                if is_game_launcher(n) {
                    return None;
                }
                Some(
                    n.strip_suffix(".exe")
                        .or_else(|| n.strip_suffix(".EXE"))
                        .unwrap_or(n)
                        .to_owned(),
                )
            })
        })
        .or_else(|| is_d3d_fullscreen_game().then(|| "Fullscreen Game".to_owned()));
        let game_mode_app = running_game
            .clone()
            .or_else(|| detect_game_or_stream_with_custom(&pid_names, &cfg.custom_game_mode_apps));
        let in_game_mode = game_mode_app.is_some();
        if let Ok(mut g) = counters.game_mode.lock() {
            if *g != game_mode_app {
                *g = game_mode_app;
            }
        }
        let shell_block_active = shell_block_should_activate(
            cfg.is_paused(),
            cfg.block_shells,
            cfg.block_shells_in_games,
            running_game.is_some(),
        );
        counters
            .shell_block_active
            .store(shell_block_active, Ordering::Relaxed);
        tray::set_silent(in_game_mode || in_quiet_hours);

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

        // Multi-Layer RCE Guard (active when switched On or automatically during any game):
        // 1) Command shells & stealth LOLBin executors (cmd, powershell, mshta, certutil, wmic...)
        // 2) Remote UNC network share executions (\\attacker\share\payload.exe)
        // 3) Unexpected Temp / Public / Recycle.Bin payload drops launched during gameplay
        let mut blocked_pids: HashSet<u32> = HashSet::new();
        if shell_block_active {
            for proc_info in &new_procs {
                let parent_name = pid_names
                    .get(&proc_info.ppid)
                    .map(String::as_str)
                    .unwrap_or("Unknown app");
                // Never block Serra's own helper commands
                if parent_name.eq_ignore_ascii_case("serra.exe") {
                    continue;
                }
                let is_shell = crate::exploit_guard::is_command_shell(&proc_info.name);
                let is_unc = proc_info
                    .path
                    .as_deref()
                    .is_some_and(crate::exploit_guard::is_unc_network_path);
                let is_game_temp_drop = running_game.is_some()
                    && proc_info
                        .path
                        .as_deref()
                        .is_some_and(crate::exploit_guard::is_high_risk_drop_path)
                    && !is_safe_temp_launcher(parent_name)
                    && !crate::exploit_guard::is_approved_game_helper(
                        &proc_info.name,
                        &cfg.exploit_guard_allowed_children,
                    )
                    && !proc_info
                        .path
                        .as_deref()
                        .is_some_and(|p| cfg.is_allowed(p));

                if !is_shell && !is_unc && !is_game_temp_drop {
                    continue;
                }

                let terminated = terminate_pid(proc_info.pid);
                if terminated {
                    counters.blocked.fetch_add(1, Ordering::Relaxed);
                }
                blocked_pids.insert(proc_info.pid);
                let reason = if is_unc {
                    format!(
                        "Blocked remote network file launch {} (started by {}) to prevent SMB/network RCE.",
                        proc_info.name, parent_name
                    )
                } else if is_game_temp_drop {
                    format!(
                        "Blocked temporary/public folder drop {} (started by {}) while playing {}.",
                        proc_info.name,
                        parent_name,
                        running_game.as_deref().unwrap_or("a game")
                    )
                } else if let Some(game) = running_game.as_deref() {
                    format!(
                        "Blocked {} (started by {}) while playing {} to prevent remote command execution.",
                        proc_info.name, parent_name, game
                    )
                } else {
                    format!(
                        "Blocked {} (started by {}) while RCE Guard is turned on.",
                        proc_info.name, parent_name
                    )
                };
                let child_path_str = proc_info
                    .path
                    .as_ref()
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| proc_info.name.clone());
                crate::exploit_guard::record_event(
                    &root,
                    crate::exploit_guard::ExploitEvent {
                        at: store::now(),
                        parent_name: parent_name.to_owned(),
                        parent_pid: proc_info.ppid,
                        child_name: proc_info.name.clone(),
                        child_path: child_path_str,
                        reason: reason.clone(),
                        terminated,
                    },
                );
                let digest = format!(
                    "{:x}",
                    Sha256::digest(
                        format!("rce:{}:{}:{}", parent_name, proc_info.name, store::now())
                            .as_bytes()
                    )
                );
                let finding = Finding {
                    path: proc_info
                        .path
                        .clone()
                        .unwrap_or_else(|| PathBuf::from(&proc_info.name)),
                    digest,
                    name: format!("RCE Guard blocked {}", proc_info.name),
                    confirmed: false,
                    at: store::now(),
                    origin: "RCE Guard".into(),
                    detail: reason,
                    vt: None,
                };
                let _ = finding.save(&root);
                tray::alert(terminated);
            }
        }

        // Anti-cheat-safe Multi-Hop Exploit Guard: catches direct AND indirect chains
        // (e.g. game -> helper -> LOLBin / temp drop / unapproved program) up to 6 parent hops.
        if cfg.exploit_guard {
            for proc_info in &new_procs {
                if blocked_pids.contains(&proc_info.pid) {
                    continue;
                }
                if let Some((ancestor_name, ancestor_is_game_dir)) = find_protected_ancestor(
                    proc_info.ppid,
                    &pid_names,
                    &pid_parents,
                    &pid_game_dirs,
                    &cfg.exploit_guard_apps,
                ) {
                    if let Some(verdict) = crate::exploit_guard::evaluate_spawn_with_ancestor(
                        &crate::exploit_guard::SpawnCheck {
                            ancestor_name: &ancestor_name,
                            ancestor_is_game_dir,
                            child_name: &proc_info.name,
                            child_path: proc_info.path.as_deref(),
                            protected_apps: &cfg.exploit_guard_apps,
                            strict_drop: cfg.exploit_guard_strict_drop,
                            whitelist_mode: cfg.exploit_guard_whitelist_mode,
                            allowed_children: &cfg.exploit_guard_allowed_children,
                        },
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
                                "RCE Guard blocked {} → {}",
                                verdict.parent_name, proc_info.name
                            ),
                            confirmed: false,
                            at: store::now(),
                            origin: "RCE Guard".into(),
                            detail: verdict.reason,
                            vt: None,
                        };
                        let _ = finding.save(&root);
                        tray::alert(terminated);
                    }
                }
            }
        }

        // Silent Startup Persistence Guard: runs EVEN WHILE GAMING so an exploit cannot
        // quietly plant a program into Windows startup during a match.
        tick = tick.wrapping_add(1);
        let check_startup = tick.is_multiple_of(8);
        let mut new_startups = Vec::new();
        if check_startup && (cfg.live_monitor || shell_block_active) {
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

        if !cfg.live_monitor || (in_game_mode && new_startups.is_empty()) {
            continue;
        }

        // Filter out already-known clean processes BEFORE touching the shared rule engine
        let mut to_scan_procs: Vec<(u32, PathBuf, (PathBuf, u64, SystemTime))> = Vec::new();
        if !in_game_mode {
            for proc_info in new_procs {
                if blocked_pids.contains(&proc_info.pid) {
                    continue;
                }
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
                to_scan_procs.push((proc_info.pid, exe_path, cache_key));
            }
        }

        if to_scan_procs.is_empty() && new_startups.is_empty() {
            continue;
        }

        // Reuse the single shared compiled engine only when an uncached app or startup item needs checking
        let shared = shared_engine.get(&root).ok();
        let scanner = shared.as_ref().map(|e| e.clone_scanner());

        for (pid, exe_path, cache_key) in to_scan_procs {
            if stop.load(Ordering::Relaxed) {
                break;
            }
            counters.checked.fetch_add(1, Ordering::Relaxed);

            let mut finding = None;
            if let (Some(eng), Some(sc)) = (shared.as_ref(), scanner.as_ref()) {
                if let Ok((hit, _, _)) =
                    eng.file_with_scanner(sc, &mut read_buf, &exe_path, "Live monitor", &stop)
                {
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
            if let Some(target) = extract_exe_path(&cmd) {
                if self_exe.as_ref().is_some_and(|s| s == &target) {
                    continue;
                }
                let mut finding = None;
                if let (Some(eng), Some(sc)) = (shared.as_ref(), scanner.as_ref()) {
                    if let Ok((hit, _, _)) =
                        eng.file_with_scanner(sc, &mut read_buf, &target, "Startup guard", &stop)
                    {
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

    #[test]
    fn shell_blocker_auto_enables_during_games_and_respects_switch() {
        assert!(!shell_block_should_activate(false, false, true, false));
        assert!(shell_block_should_activate(false, false, true, true));
        assert!(shell_block_should_activate(false, true, false, false));
        assert!(!shell_block_should_activate(false, false, false, true));
        assert!(!shell_block_should_activate(true, true, true, true));

        let mut procs = HashMap::new();
        procs.insert(10, "obs64.exe".into());
        procs.insert(11, "chrome.exe".into());
        assert_eq!(detect_game_only(&procs, &[], &[]), None);
        procs.insert(12, "WowClassic.exe".into());
        assert_eq!(
            detect_game_only(&procs, &[], &[]).as_deref(),
            Some("World of Warcraft")
        );

        // Multi-hop ancestor test: game -> helper -> payload
        let mut pid_names = HashMap::new();
        pid_names.insert(100, "explorer.exe".into());
        pid_names.insert(200, "BlackOps3.exe".into());
        pid_names.insert(300, "crash_helper.exe".into());
        let mut pid_parents = HashMap::new();
        pid_parents.insert(200, 100);
        pid_parents.insert(300, 200);
        let apps = crate::exploit_guard::default_protected_apps();
        let found = find_protected_ancestor(300, &pid_names, &pid_parents, &HashSet::new(), &apps);
        assert_eq!(found, Some(("BlackOps3.exe".into(), false)));
    }
}
