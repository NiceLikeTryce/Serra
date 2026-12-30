use crate::{
    definitions, monitor, platform,
    store::{self, ConfigCache, Finding},
    tray,
};
use anyhow::{ensure, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    fs,
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, SystemTime},
};
use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL,
    },
    Networking::WinSock::AF_INET,
};

#[derive(Default)]
pub struct NetCounters {
    pub active: AtomicU64,
    pub flagged: AtomicU64,
}

#[derive(Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct NetConnection {
    pub pid: u32,
    pub app: String,
    pub path: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub suspicious: bool,
    pub reason: String,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct NetSnapshot {
    pub updated: u64,
    pub connections: Vec<NetConnection>,
    pub flagged_total: u64,
}

#[derive(Clone, Copy)]
struct IpRule {
    network: u32,
    mask: u32,
}

impl IpRule {
    fn parse(s: &str) -> Option<Self> {
        let token = s.split(';').next()?.trim();
        if let Some((ip_str, prefix_str)) = token.split_once('/') {
            let ip: Ipv4Addr = ip_str.trim().parse().ok()?;
            let bits: u32 = prefix_str.trim().parse().ok()?;
            if bits > 32 {
                return None;
            }
            let mask = if bits == 0 {
                0
            } else {
                u32::MAX.checked_shl(32 - bits).unwrap_or(0)
            };
            Some(Self {
                network: u32::from(ip) & mask,
                mask,
            })
        } else {
            let ip: Ipv4Addr = token.parse().ok()?;
            Some(Self {
                network: u32::from(ip),
                mask: u32::MAX,
            })
        }
    }
    fn matches(self, ip: Ipv4Addr) -> bool {
        (u32::from(ip) & self.mask) == self.network
    }
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast())
}

fn active_tcp_ipv4() -> Vec<(u32, Ipv4Addr, u16)> {
    let mut out = Vec::new();
    let mut size = 0u32;
    unsafe {
        let rc = GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != ERROR_INSUFFICIENT_BUFFER || size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize + 1024];
        let mut cap = buf.len() as u32;
        if GetExtendedTcpTable(
            buf.as_mut_ptr().cast(),
            &mut cap,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        ) != NO_ERROR
        {
            return out;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let count = table.dwNumEntries as usize;
        let rows_ptr = table.table.as_ptr();
        let max_rows = (buf.len().saturating_sub(4)) / std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
        for i in 0..count.min(max_rows) {
            let row = &*rows_ptr.add(i);
            // State 5 = ESTABLISHED, 3 = SYN_SENT
            if row.dwState != 5 && row.dwState != 3 {
                continue;
            }
            let ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let port = u16::from_be((row.dwRemotePort & 0xFFFF) as u16);
            if is_public_ipv4(ip) && port > 0 && row.dwOwningPid > 4 {
                out.push((row.dwOwningPid, ip, port));
            }
        }
    }
    out
}

pub fn load_snapshot(root: &Path) -> NetSnapshot {
    store::read(&root.join("net_state.json")).unwrap_or_default()
}

pub fn block_ip(ip: &str) -> Result<String> {
    let parsed: Ipv4Addr = ip.trim().parse()?;
    let rule_name = format!("Serra Block IP {parsed}");
    let out = platform::system("netsh.exe")?
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("remoteip={parsed}"),
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Could not add firewall rule (administrator permission may be required)."
    );
    Ok(format!("Blocked outgoing traffic to {parsed}."))
}

pub fn unblock_ip(ip: &str) -> Result<String> {
    let parsed: Ipv4Addr = ip.trim().parse()?;
    let rule_name = format!("Serra Block IP {parsed}");
    let out = platform::system("netsh.exe")?
        .args([
            "advfirewall",
            "firewall",
            "delete",
            "rule",
            &format!("name={rule_name}"),
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Could not remove firewall rule (administrator permission may be required)."
    );
    Ok(format!("Unblocked outgoing traffic to {parsed}."))
}

pub fn list_blocked_ips() -> Vec<String> {
    let Ok(mut cmd) = platform::system("netsh.exe") else {
        return Vec::new();
    };
    let Ok(out) = cmd
        .args(["advfirewall", "firewall", "show", "rule", "name=all", "dir=out"])
        .output()
    else {
        return Vec::new();
    };
    if !out.status.success() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let mut ips: Vec<String> = Vec::new();
    for line in text.lines() {
        if let Some((_, rhs)) = line.split_once(':') {
            let trimmed = rhs.trim();
            if let Some(ip) = trimmed.strip_prefix("Serra Block IP ") {
                let ip = ip.trim();
                if ip.parse::<Ipv4Addr>().is_ok() && !ips.iter().any(|x| x == ip) {
                    ips.push(ip.to_string());
                }
            }
        }
    }
    ips.sort();
    ips
}

pub fn block_app(path: &Path) -> Result<String> {
    ensure!(path.is_file(), "Program file not found.");
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("program");
    let rule_name = format!("Serra Block App {name}");
    let out = platform::system("netsh.exe")?
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_name}"),
            "dir=out",
            "action=block",
            &format!("program={}", path.display()),
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Could not block app in Windows Firewall (administrator permission may be required)."
    );
    Ok(format!("Blocked {name} from accessing the internet."))
}

pub fn run(root: PathBuf, stop: Arc<AtomicBool>, counters: Arc<NetCounters>) {
    let mut rules: Vec<IpRule> = Vec::new();
    let mut def_ver: Option<SystemTime> = None;
    let mut alerted: HashSet<(u32, String)> = HashSet::new();
    let mut cfg_cache = ConfigCache::default();
    let mut pid_paths: HashMap<u32, Option<PathBuf>> = HashMap::new();
    let mut last_saved: Option<(Vec<NetConnection>, u64)> = None;

    while !stop.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_secs(4));
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Ok(cfg) = cfg_cache.load(&root) else {
            continue;
        };
        if !cfg.network_monitor || cfg.is_paused() {
            continue;
        }
        if let Ok(v) = fs::metadata(root.join("definitions.json")).and_then(|m| m.modified()) {
            if def_ver != Some(v) {
                rules = definitions::load_bad_ips(&root)
                    .iter()
                    .filter_map(|s| IpRule::parse(s))
                    .collect();
                def_ver = Some(v);
            }
        }

        let raw = active_tcp_ipv4();
        let active_pids: HashSet<u32> = raw.iter().map(|(pid, _, _)| *pid).collect();
        pid_paths.retain(|pid, _| active_pids.contains(pid));

        let mut seen = HashSet::new();
        let mut list = Vec::new();
        for (pid, ip, port) in raw {
            let ip_str = ip.to_string();
            if !seen.insert((pid, ip_str.clone(), port)) {
                continue;
            }
            let path = pid_paths
                .entry(pid)
                .or_insert_with(|| monitor::process_image(pid))
                .clone();
            if let Some(p) = path.as_ref() {
                if cfg.is_allowed(p) {
                    continue;
                }
            }
            let app = path
                .as_ref()
                .and_then(|p| p.file_name())
                .and_then(|s| s.to_str())
                .unwrap_or("Unknown app")
                .to_owned();
            let path_str = path
                .as_ref()
                .map(|p| p.display().to_string())
                .unwrap_or_default();
            let is_game_proc = path
                .as_deref()
                .is_some_and(crate::exploit_guard::is_game_install_path)
                || (!crate::exploit_guard::is_browser_app(&app)
                    && !app.eq_ignore_ascii_case("discord.exe")
                    && cfg
                        .exploit_guard_apps
                        .iter()
                        .any(|a| a.eq_ignore_ascii_case(&app)));
            let bad_ip_hit = rules.iter().any(|r| r.matches(ip));
            let rce_port_reason = if is_game_proc && (cfg.block_shells || cfg.block_shells_in_games || cfg.exploit_guard) {
                crate::exploit_guard::rce_risk_port_reason(port)
            } else {
                None
            };
            let suspicious = bad_ip_hit || rce_port_reason.is_some();
            let reason = if let Some(port_why) = rce_port_reason {
                port_why.into()
            } else if bad_ip_hit {
                "Known malicious server address".into()
            } else {
                String::new()
            };
            if suspicious && alerted.insert((pid, ip_str.clone())) {
                counters.flagged.fetch_add(1, Ordering::Relaxed);
                let auto_blocked = if rce_port_reason.is_some() {
                    block_ip(&ip_str).is_ok()
                } else {
                    false
                };
                let finding_path = path.unwrap_or_else(|| PathBuf::from(&app));
                let digest = format!(
                    "{:x}",
                    Sha256::digest(format!("net:{}:{}:{}", app, ip_str, port).as_bytes())
                );
                let finding = Finding {
                    path: finding_path,
                    digest,
                    name: if rce_port_reason.is_some() {
                        format!("RCE Guard flagged {app} -> {ip_str}:{port}")
                    } else {
                        format!("Malicious network connection to {ip_str}:{port}")
                    },
                    confirmed: false,
                    at: store::now(),
                    origin: if rce_port_reason.is_some() {
                        "RCE Guard".into()
                    } else {
                        "Network monitor".into()
                    },
                    detail: if auto_blocked {
                        format!("{app} tried to connect to {ip_str}:{port} ({reason}). Serra blocked this address in Windows Firewall.")
                    } else {
                        format!("{app} connected to {ip_str}:{port} ({reason}).")
                    },
                    vt: None,
                };
                let _ = finding.save(&root);
                tray::alert(auto_blocked);
            }
            list.push(NetConnection {
                pid,
                app,
                path: path_str,
                remote_ip: ip_str,
                remote_port: port,
                suspicious,
                reason,
            });
        }
        list.sort_by(|a, b| {
            b.suspicious
                .cmp(&a.suspicious)
                .then_with(|| a.app.cmp(&b.app))
        });
        list.truncate(120);
        let flagged_total = counters.flagged.load(Ordering::Relaxed);
        counters.active.store(list.len() as u64, Ordering::Relaxed);
        let state_key = (list, flagged_total);
        if last_saved.as_ref() != Some(&state_key) {
            let snap = NetSnapshot {
                updated: store::now(),
                connections: state_key.0.clone(),
                flagged_total,
            };
            let _ = store::save_ephemeral(&root.join("net_state.json"), &snap);
            last_saved = Some(state_key);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn matches_exact_ip_and_cidr_blocklist() {
        let exact = IpRule::parse("50.16.16.211").unwrap();
        assert!(exact.matches(Ipv4Addr::new(50, 16, 16, 211)));
        assert!(!exact.matches(Ipv4Addr::new(50, 16, 16, 212)));
        let cidr = IpRule::parse("1.10.16.0/20 ; SBL256894").unwrap();
        assert!(cidr.matches(Ipv4Addr::new(1, 10, 20, 5)));
        assert!(!cidr.matches(Ipv4Addr::new(1, 10, 32, 1)));
    }
}
