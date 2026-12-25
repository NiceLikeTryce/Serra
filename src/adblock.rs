use crate::{platform, store};
use anyhow::{ensure, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashSet, VecDeque},
    fs,
    net::UdpSocket,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    thread,
    time::Duration,
};
use windows_sys::Win32::UI::Shell::ShellExecuteW;

pub const ADGUARD_PRIMARY: &str = "94.140.14.14";
pub const ADGUARD_SECONDARY: &str = "94.140.15.15";
pub const CLOUDFLARE_PRIMARY: &str = "1.1.1.1";
const BLOCKLIST_URL: &str =
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts";
const MAX_RECENT: usize = 40;

const BUILTIN_BLOCKED: &[&str] = &[
    "doubleclick.net",
    "googlesyndication.com",
    "googleadservices.com",
    "adservice.google.com",
    "pagead2.googlesyndication.com",
    "google-analytics.com",
    "googletagmanager.com",
    "googletagservices.com",
    "adsystem.com",
    "amazon-adsystem.com",
    "adnxs.com",
    "adsrvr.org",
    "rubiconproject.com",
    "pubmatic.com",
    "openx.net",
    "criteo.com",
    "criteo.net",
    "taboola.com",
    "outbrain.com",
    "scorecardresearch.com",
    "quantserve.com",
    "moatads.com",
    "serving-sys.com",
    "casalemedia.com",
    "advertising.com",
    "adroll.com",
    "bingads.microsoft.com",
    "ads.yahoo.com",
    "analytics.yahoo.com",
    "ads.twitter.com",
    "ads-api.twitter.com",
    "ads.tiktok.com",
    "analytics.tiktok.com",
    "ads.reddit.com",
    "events.redditmedia.com",
    "pixel.facebook.com",
    "an.facebook.com",
    "ads.linkedin.com",
    "px.ads.linkedin.com",
    "ads.pinterest.com",
    "telemetry.microsoft.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "hotjar.com",
    "mixpanel.com",
    "segment.io",
    "amplitude.com",
    "branch.io",
    "appsflyer.com",
    "adjust.com",
    "flurry.com",
    "crashlytics.com",
    "app-measurement.com",
    "popads.net",
    "popcash.net",
    "propellerads.com",
    "revcontent.com",
    "mgid.com",
    "zemanta.com",
    "bidswitch.net",
    "smartadserver.com",
    "indexww.com",
    "sharethrough.com",
    "triplelift.com",
    "spotxchange.com",
    "teads.tv",
    "yieldmo.com",
    "media.net",
    "33across.com",
    "lijit.com",
    "undertone.com",
    "zedo.com",
    "exoclick.com",
    "juicyads.com",
    "trafficjunky.net",
];

#[derive(Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq, Debug)]
pub enum AdBlockMode {
    #[default]
    Off,
    LocalBlocker,
    AdGuardDns,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BlockedEvent {
    pub at: u64,
    pub domain: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(default)]
pub struct AdBlockSnapshot {
    pub running: bool,
    pub blocked: u64,
    pub allowed: u64,
    pub rules: usize,
    pub status: String,
    pub recent: Vec<BlockedEvent>,
}

#[derive(Clone, Default)]
pub struct BlockRules {
    blocked: HashSet<String>,
    allowed: HashSet<String>,
}

impl BlockRules {
    pub fn load(root: &Path, custom_block: &[String], custom_allow: &[String]) -> Self {
        let mut blocked: HashSet<String> = BUILTIN_BLOCKED
            .iter()
            .map(|d| d.to_ascii_lowercase())
            .collect();
        if let Ok(text) = fs::read_to_string(root.join("adblock_hosts.txt")) {
            parse_hosts_into(&text, &mut blocked);
        }
        for d in custom_block {
            if let Some(clean) = normalize_domain(d) {
                blocked.insert(clean);
            }
        }
        let mut allowed = HashSet::new();
        for d in custom_allow {
            if let Some(clean) = normalize_domain(d) {
                allowed.insert(clean);
            }
        }
        Self { blocked, allowed }
    }

    pub fn len(&self) -> usize {
        self.blocked.len()
    }

    pub fn is_blocked(&self, domain: &str) -> bool {
        let Some(clean) = normalize_domain(domain) else {
            return false;
        };
        if matches_domain_or_parent(&clean, &self.allowed) {
            return false;
        }
        matches_domain_or_parent(&clean, &self.blocked)
    }
}

pub fn normalize_domain(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty()
        || trimmed == "localhost"
        || trimmed == "localhost.localdomain"
        || trimmed.contains(char::is_whitespace)
        || !trimmed.contains('.')
    {
        return None;
    }
    Some(trimmed)
}

fn matches_domain_or_parent(domain: &str, set: &HashSet<String>) -> bool {
    let mut cur = domain;
    loop {
        if set.contains(cur) {
            return true;
        }
        let Some((_, rest)) = cur.split_once('.') else {
            return false;
        };
        cur = rest;
    }
}

pub fn parse_hosts_into(text: &str, out: &mut HashSet<String>) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(first) = parts.next() else {
            continue;
        };
        let candidate = if matches!(first, "0.0.0.0" | "127.0.0.1" | "::" | "::1") {
            parts.next()
        } else {
            Some(first)
        };
        if let Some(domain) = candidate.and_then(normalize_domain) {
            out.insert(domain);
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct DnsQuery {
    pub domain: String,
    pub qtype: u16,
    pub question_end: usize,
}

pub fn parse_dns_query(packet: &[u8]) -> Option<DnsQuery> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let mut pos = 12usize;
    let mut labels = Vec::new();
    while pos < packet.len() {
        let len = packet[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 != 0 || pos + len > packet.len() {
            return None;
        }
        let label = std::str::from_utf8(&packet[pos..pos + len]).ok()?;
        labels.push(label);
        pos += len;
    }
    if labels.is_empty() || pos + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let question_end = pos + 4;
    Some(DnsQuery {
        domain: labels.join(".").to_ascii_lowercase(),
        qtype,
        question_end,
    })
}

pub fn build_blocked_response(query_packet: &[u8], query: &DnsQuery) -> Vec<u8> {
    let mut resp = Vec::with_capacity(query.question_end + 28);
    resp.extend_from_slice(&query_packet[0..2]); // ID
    let rd = query_packet[2] & 0x01;
    let is_a_or_aaaa = matches!(query.qtype, 1 | 28);
    resp.push(0x81 | rd); // QR=1, RD copied
    resp.push(if is_a_or_aaaa { 0x80 } else { 0x83 }); // RA=1, NOERROR or NXDOMAIN
    resp.extend_from_slice(&1u16.to_be_bytes()); // QDCOUNT = 1
    resp.extend_from_slice(&(if is_a_or_aaaa { 1u16 } else { 0u16 }).to_be_bytes()); // ANCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // NSCOUNT
    resp.extend_from_slice(&0u16.to_be_bytes()); // ARCOUNT
    resp.extend_from_slice(&query_packet[12..query.question_end]); // Question

    if query.qtype == 1 {
        // A record -> 0.0.0.0
        resp.extend_from_slice(&[0xC0, 0x0C]); // Name pointer to offset 12
        resp.extend_from_slice(&1u16.to_be_bytes()); // TYPE A
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        resp.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH 4
        resp.extend_from_slice(&[0, 0, 0, 0]);
    } else if query.qtype == 28 {
        // AAAA record -> ::
        resp.extend_from_slice(&[0xC0, 0x0C]);
        resp.extend_from_slice(&28u16.to_be_bytes()); // TYPE AAAA
        resp.extend_from_slice(&1u16.to_be_bytes()); // CLASS IN
        resp.extend_from_slice(&60u32.to_be_bytes()); // TTL 60s
        resp.extend_from_slice(&16u16.to_be_bytes()); // RDLENGTH 16
        resp.extend_from_slice(&[0u8; 16]);
    }
    resp
}

pub struct AdBlockState {
    pub running: AtomicBool,
    pub blocked_count: AtomicU64,
    pub allowed_count: AtomicU64,
    pub use_adguard_upstream: AtomicBool,
    pub rules: RwLock<BlockRules>,
    pub recent: Mutex<VecDeque<BlockedEvent>>,
    pub status: Mutex<String>,
    stop: AtomicBool,
}

impl AdBlockState {
    pub fn new_lazy(adguard_up: bool) -> Arc<Self> {
        Arc::new(Self {
            running: AtomicBool::new(false),
            blocked_count: AtomicU64::new(0),
            allowed_count: AtomicU64::new(0),
            use_adguard_upstream: AtomicBool::new(adguard_up),
            rules: RwLock::new(BlockRules::default()),
            recent: Mutex::new(VecDeque::with_capacity(MAX_RECENT)),
            status: Mutex::new("Stopped".to_string()),
            stop: AtomicBool::new(false),
        })
    }

    pub fn reload_rules(&self, root: &Path, custom_block: &[String], custom_allow: &[String]) {
        let next = BlockRules::load(root, custom_block, custom_allow);
        if let Ok(mut guard) = self.rules.write() {
            *guard = next;
        }
    }

    pub fn clear_rules(&self) {
        if let Ok(mut guard) = self.rules.write() {
            if !guard.blocked.is_empty() || !guard.allowed.is_empty() {
                *guard = BlockRules::default();
            }
        }
    }

    pub fn rule_count(&self) -> usize {
        self.rules.read().map(|r| r.len()).unwrap_or(0)
    }

    pub fn recent_blocked(&self) -> Vec<BlockedEvent> {
        self.recent
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn status_text(&self) -> String {
        self.status
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default()
    }

    pub fn snapshot(&self) -> AdBlockSnapshot {
        AdBlockSnapshot {
            running: self.running.load(Ordering::Relaxed),
            blocked: self.blocked_count.load(Ordering::Relaxed),
            allowed: self.allowed_count.load(Ordering::Relaxed),
            rules: self.rule_count(),
            status: self.status_text(),
            recent: self.recent_blocked(),
        }
    }

    pub fn save_snapshot(&self, root: &Path, last: &mut Option<AdBlockSnapshot>) {
        let snap = self.snapshot();
        if last.as_ref() != Some(&snap) {
            let _ = store::save_ephemeral(&root.join("adblock_status.json"), &snap);
            *last = Some(snap);
        }
    }

    pub fn start(self: &Arc<Self>) -> Result<String> {
        if self.running.load(Ordering::Relaxed) {
            return Ok(self
                .status
                .lock()
                .ok()
                .and_then(|s| s.strip_prefix("Running locally on ").map(|v| v.trim_end_matches(":53").to_string()))
                .unwrap_or_else(|| "127.0.0.1".to_string()));
        }
        const CANDIDATES: &[&str] = &[
            "127.0.0.1",
            "127.0.0.53",
            "127.0.53.1",
            "127.0.53.2",
            "127.0.53.3",
        ];
        let mut bound = None;
        let mut last_err = None;
        for ip in CANDIDATES {
            match UdpSocket::bind(format!("{ip}:53")) {
                Ok(sock) => {
                    bound = Some((*ip, sock));
                    break;
                }
                Err(err) => last_err = Some(err),
            }
        }
        let Some((bind_ip, socket)) = bound else {
            return Err(anyhow::anyhow!(
                "Could not start local DNS blocker on port 53: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "port unavailable".to_string())
            ));
        };
        socket.set_read_timeout(Some(Duration::from_millis(250)))?;
        self.stop.store(false, Ordering::Relaxed);
        self.running.store(true, Ordering::Relaxed);
        if let Ok(mut s) = self.status.lock() {
            *s = format!("Running locally on {bind_ip}:53");
        }
        let state = Arc::clone(self);
        thread::spawn(move || {
            let (fwd_tx, fwd_rx) = std::sync::mpsc::sync_channel::<(Vec<u8>, std::net::SocketAddr)>(128);
            let fwd_rx = Arc::new(Mutex::new(fwd_rx));
            for _ in 0..4 {
                let rx = Arc::clone(&fwd_rx);
                let st = Arc::clone(&state);
                let reply_sock = socket.try_clone().ok();
                thread::spawn(move || {
                    let upstream_sock = UdpSocket::bind("0.0.0.0:0").ok();
                    if let Some(s) = &upstream_sock {
                        let _ = s.set_read_timeout(Some(Duration::from_millis(1600)));
                    }
                    let mut out = [0u8; 4096];
                    loop {
                        let item = {
                            let Ok(guard) = rx.lock() else { break };
                            guard.recv().ok()
                        };
                        let Some((pkt, peer)) = item else { break };
                        let upstream = if st.use_adguard_upstream.load(Ordering::Relaxed) {
                            format!("{ADGUARD_PRIMARY}:53")
                        } else {
                            format!("{CLOUDFLARE_PRIMARY}:53")
                        };
                        let reply = upstream_sock
                            .as_ref()
                            .and_then(|s| forward_dns_on(s, &pkt, &upstream, &mut out))
                            .or_else(|| {
                                upstream_sock.as_ref().and_then(|s| {
                                    forward_dns_on(
                                        s,
                                        &pkt,
                                        &format!("{CLOUDFLARE_PRIMARY}:53"),
                                        &mut out,
                                    )
                                })
                            });
                        if let (Some(rep), Some(rs)) = (reply, reply_sock.as_ref()) {
                            let _ = rs.send_to(&rep, peer);
                        }
                    }
                });
            }
            let mut buf = [0u8; 2048];
            while !state.stop.load(Ordering::Relaxed) {
                let Ok((len, peer)) = socket.recv_from(&mut buf) else {
                    continue;
                };
                let packet = &buf[..len];
                if let Some(query) = parse_dns_query(packet) {
                    let blocked = state
                        .rules
                        .read()
                        .map(|r| r.is_blocked(&query.domain))
                        .unwrap_or(false);
                    if blocked {
                        state.blocked_count.fetch_add(1, Ordering::Relaxed);
                        if let Ok(mut rec) = state.recent.lock() {
                            rec.push_front(BlockedEvent {
                                at: store::now(),
                                domain: query.domain.clone(),
                            });
                            while rec.len() > MAX_RECENT {
                                rec.pop_back();
                            }
                        }
                        let resp = build_blocked_response(packet, &query);
                        let _ = socket.send_to(&resp, peer);
                        continue;
                    }
                }
                state.allowed_count.fetch_add(1, Ordering::Relaxed);
                let _ = fwd_tx.try_send((packet.to_vec(), peer));
            }
            drop(fwd_tx);
            state.running.store(false, Ordering::Relaxed);
            if let Ok(mut s) = state.status.lock() {
                *s = "Stopped".to_string();
            }
        });
        Ok(bind_ip.to_string())
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

fn forward_dns_on(sock: &UdpSocket, packet: &[u8], upstream: &str, out: &mut [u8]) -> Option<Vec<u8>> {
    sock.send_to(packet, upstream).ok()?;
    let (n, _) = sock.recv_from(out).ok()?;
    Some(out[..n].to_vec())
}

fn blocklist_meta_file(root: &Path) -> PathBuf {
    root.join("adblock_hosts.meta")
}

fn fetch_remote_signature() -> Result<(String, Option<u64>)> {
    let out = platform::system("curl.exe")?
        .args(["-fsSLI", "--max-time", "15", BLOCKLIST_URL])
        .output()
        .context("Failed to check for ad blocklist updates")?;
    ensure!(
        out.status.success(),
        "Could not check for blocklist updates. Check your internet connection."
    );
    let headers = String::from_utf8_lossy(&out.stdout);
    let mut etag = String::new();
    let mut last_mod = String::new();
    let mut len: Option<u64> = None;
    for line in headers.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            match key.as_str() {
                "etag" => etag = val,
                "last-modified" => last_mod = val,
                "content-length" => len = val.parse::<u64>().ok(),
                _ => {}
            }
        }
    }
    let sig = format!("etag={etag}\nlast-modified={last_mod}\ncontent-length={}", len.unwrap_or(0));
    Ok((sig, len))
}

pub fn check_blocklist_updates(root: &Path) -> Result<bool> {
    let target = blocklist_file(root);
    if !target.exists() {
        return Ok(true);
    }
    let (remote_sig, remote_len) = fetch_remote_signature()?;
    let meta_path = blocklist_meta_file(root);
    if let Ok(saved_sig) = fs::read_to_string(&meta_path) {
        return Ok(saved_sig.trim() != remote_sig.trim());
    }
    if let (Some(rlen), Ok(meta)) = (remote_len, fs::metadata(&target)) {
        if rlen > 0 && meta.len() == rlen {
            let _ = fs::write(&meta_path, &remote_sig);
            return Ok(false);
        }
    }
    Ok(true)
}

pub fn update_blocklist(root: &Path) -> Result<usize> {
    let target = root.join("adblock_hosts.txt");
    let tmp = root.join("adblock_hosts.tmp");
    let out = platform::system("curl.exe")?
        .args(["-fsSL", "--max-time", "25", "-o"])
        .arg(&tmp)
        .arg(BLOCKLIST_URL)
        .output()
        .context("Failed to download community ad blocklist")?;
    ensure!(
        out.status.success() && tmp.exists(),
        "Could not download ad blocklist. Check your internet connection."
    );
    let text = fs::read_to_string(&tmp)?;
    let mut parsed = HashSet::new();
    parse_hosts_into(&text, &mut parsed);
    ensure!(
        parsed.len() >= 1000,
        "Downloaded blocklist looked incomplete."
    );
    fs::rename(&tmp, &target)?;
    if let Ok((sig, _)) = fetch_remote_signature() {
        let _ = fs::write(blocklist_meta_file(root), sig);
    }
    Ok(parsed.len())
}

pub fn blocklist_file(root: &Path) -> PathBuf {
    root.join("adblock_hosts.txt")
}

pub fn load_snapshot(root: &Path) -> AdBlockSnapshot {
    store::read(&root.join("adblock_status.json")).unwrap_or_default()
}

pub fn blocklist_update_due(root: &Path) -> bool {
    let path = blocklist_file(root);
    let Ok(modified) = fs::metadata(&path).and_then(|m| m.modified()) else {
        return true;
    };
    let age = std::time::SystemTime::now()
        .duration_since(modified)
        .unwrap_or_default();
    age >= Duration::from_secs(7 * 86_400)
}

pub fn apply_windows_dns(mode: AdBlockMode, local_ip: &str) -> Result<String> {
    let local_script = format!(
        "Get-NetAdapter | Where-Object {{$_.Status -eq 'Up'}} | ForEach-Object {{ Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('{local_ip}') }}; ipconfig /flushdns | Out-Null"
    );
    let script = match mode {
        AdBlockMode::Off => {
            "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }; ipconfig /flushdns | Out-Null"
        }
        AdBlockMode::AdGuardDns => {
            "Get-NetAdapter | Where-Object {$_.Status -eq 'Up'} | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ('94.140.14.14','94.140.15.15') }; ipconfig /flushdns | Out-Null"
        }
        AdBlockMode::LocalBlocker => local_script.as_str(),
    };
    let out = platform::system("WindowsPowerShell\\v1.0\\powershell.exe")?
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()?;
    if !out.status.success() {
        run_elevated_powershell(script)?;
    }
    Ok(match mode {
        AdBlockMode::Off => "Restored Windows to automatic DNS.".to_string(),
        AdBlockMode::AdGuardDns => "Switched Windows DNS to AdGuard DNS.".to_string(),
        AdBlockMode::LocalBlocker => {
            "Switched Windows DNS to Serra's local ad blocker.".to_string()
        }
    })
}

fn run_elevated_powershell(script: &str) -> Result<()> {
    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let ps_path = std::env::var("SystemRoot")
        .map(|r| format!("{r}\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\0"))
        .unwrap_or_else(|_| "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe\0".to_string());
    let file: Vec<u16> = ps_path.encode_utf16().collect();
    let params_str = format!(
        "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command \"{script}\"\0"
    );
    let params: Vec<u16> = params_str.encode_utf16().collect();
    let res = unsafe {
        ShellExecuteW(
            std::ptr::null_mut(),
            verb.as_ptr(),
            file.as_ptr(),
            params.as_ptr(),
            std::ptr::null(),
            0,
        )
    };
    ensure!(
        res as isize > 32,
        "Administrator permission was canceled or denied."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_parser_and_subdomain_matching_respect_allowlist() {
        let sample = "# comment\n0.0.0.0 ads.example.com\n127.0.0.1 tracker.test\n0.0.0.0 localhost\n";
        let mut set = HashSet::new();
        parse_hosts_into(sample, &mut set);
        assert!(set.contains("ads.example.com"));
        assert!(set.contains("tracker.test"));
        assert!(!set.contains("localhost"));

        let rules = BlockRules {
            blocked: set,
            allowed: HashSet::from(["safe.ads.example.com".to_string()]),
        };
        assert!(rules.is_blocked("sub.ads.example.com"));
        assert!(!rules.is_blocked("safe.ads.example.com"));
        assert!(!rules.is_blocked("example.com"));
    }

    #[test]
    fn dns_query_parser_and_blocked_response_work() {
        // Minimal DNS query for "ads.example.com" type A (1) class IN (1)
        let mut pkt = vec![
            0x12, 0x34, // ID
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        pkt.extend_from_slice(&[3, b'a', b'd', b's', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3, b'c', b'o', b'm', 0]);
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let q = parse_dns_query(&pkt).expect("valid query");
        assert_eq!(q.domain, "ads.example.com");
        assert_eq!(q.qtype, 1);

        let resp = build_blocked_response(&pkt, &q);
        assert_eq!(&resp[0..2], &[0x12, 0x34]);
        assert_eq!(resp[2] & 0x80, 0x80); // QR=1
        assert_eq!(&resp[6..8], &[0x00, 0x01]); // ANCOUNT=1
        assert_eq!(&resp[resp.len() - 4..], &[0, 0, 0, 0]); // 0.0.0.0
    }
}
