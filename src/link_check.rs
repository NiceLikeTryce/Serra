use crate::{adblock, definitions, platform};
use anyhow::{ensure, Result};
use base64::Engine as _;
use std::{
    collections::HashSet,
    fs,
    net::{IpAddr, ToSocketAddrs},
    path::Path,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkVerdict {
    Safe,
    Caution,
    Dangerous,
}

#[derive(Clone, Debug)]
pub struct LinkCheckResult {
    pub host: String,
    pub verdict: LinkVerdict,
    pub headline: String,
    pub reasons: Vec<String>,
    pub vt_summary: Option<String>,
}

const DANGEROUS_SCHEMES: &[&str] = &[
    "javascript:",
    "data:",
    "vbscript:",
    "file:",
    "ms-msdt:",
    "search-ms:",
    "ms-appinstaller:",
    "mhtml:",
];

const EXECUTABLE_EXTS: &[&str] = &[
    ".exe", ".msi", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".jse", ".hta", ".lnk", ".iso",
    ".img", ".jar", ".com", ".pif", ".reg", ".wsf",
];

const HIGH_ABUSE_TLDS: &[&str] = &[
    ".tk", ".ml", ".ga", ".cf", ".gq", ".zip", ".mov", ".top", ".click", ".work", ".xyz", ".ru",
    ".su", ".pw", ".buzz", ".quest",
];

const OFFICIAL_BRANDS: &[(&str, &[&str])] = &[
    ("discord", &["discord.com", "discord.gg", "discordapp.com", "discordapp.net"]),
    ("steam", &["steampowered.com", "steamcommunity.com", "steamstatic.com", "s.team"]),
    ("paypal", &["paypal.com", "paypal.me"]),
    ("microsoft", &["microsoft.com", "live.com", "office.com", "xbox.com", "msn.com"]),
    ("google", &["google.com", "youtube.com", "gmail.com", "googleapis.com", "youtu.be"]),
    ("roblox", &["roblox.com", "rbxcdn.com"]),
    ("coinbase", &["coinbase.com"]),
    ("battle", &["battle.net", "blizzard.com"]),
    ("riot", &["riotgames.com", "leagueoflegends.com", "playvalorant.com"]),
];

const SCAM_BAIT_WORDS: &[&str] = &[
    "free-nitro",
    "freenitro",
    "nitro-gift",
    "steam-gift",
    "free-robux",
    "verify-account",
    "account-suspended",
    "wallet-connect",
    "claim-airdrop",
    "login-verify",
    "security-alert",
    "gift-claim",
];

fn host_matches_domain(host: &str, domain: &str) -> bool {
    host == domain || host.ends_with(&format!(".{domain}"))
}

fn load_blocked_domains(root: &Path) -> HashSet<String> {
    let mut set = HashSet::new();
    let path = adblock::blocklist_file(root);
    if let Ok(text) = fs::read_to_string(path) {
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let mut parts = l.split_whitespace();
            if let (Some(_ip), Some(dom)) = (parts.next(), parts.next()) {
                set.insert(dom.to_ascii_lowercase());
            }
        }
    }
    set
}

fn host_in_blocklist(host: &str, blocked: &HashSet<String>) -> bool {
    if blocked.is_empty() {
        return false;
    }
    let mut current = host;
    loop {
        if blocked.contains(current) {
            return true;
        }
        let Some((_, rest)) = current.split_once('.') else {
            break;
        };
        if !rest.contains('.') {
            break;
        }
        current = rest;
    }
    false
}

fn query_virustotal_url(url: &str, api_key: &str) -> Option<(u64, u64, u64)> {
    let key = api_key.trim();
    if key.is_empty() {
        return None;
    }
    let id = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(url.as_bytes());
    let endpoint = format!("https://www.virustotal.com/api/v3/urls/{id}");
    let out = platform::system("curl.exe")
        .ok()?
        .args([
            "--disable",
            "--silent",
            "--fail",
            "--proto",
            "=https",
            "--connect-timeout",
            "8",
            "--max-time",
            "15",
            "-H",
            &format!("x-apikey: {key}"),
            &endpoint,
        ])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&out.stdout).ok()?;
    let stats = &json["data"]["attributes"]["last_analysis_stats"];
    let mal = stats["malicious"].as_u64().unwrap_or(0);
    let susp = stats["suspicious"].as_u64().unwrap_or(0);
    let harmless = stats["harmless"].as_u64().unwrap_or(0);
    let undetected = stats["undetected"].as_u64().unwrap_or(0);
    let total = mal + susp + harmless + undetected;
    if total == 0 {
        return None;
    }
    Some((mal, susp, total))
}

pub fn check_link(root: &Path, raw_input: &str, vt_key: &str) -> Result<LinkCheckResult> {
    let raw = raw_input.trim();
    ensure!(!raw.is_empty(), "Paste a link first to check it.");

    let lower_raw = raw.to_ascii_lowercase();
    for scheme in DANGEROUS_SCHEMES {
        if lower_raw.starts_with(scheme) {
            return Ok(LinkCheckResult {
                host: scheme.trim_end_matches(':').to_owned(),
                verdict: LinkVerdict::Dangerous,
                headline: "Dangerous link type".into(),
                reasons: vec![format!(
                    "Uses a dangerous link type ({scheme}) that can run code or open local system tools."
                )],
                vt_summary: None,
            });
        }
    }

    let normalized = if lower_raw.starts_with("http://") || lower_raw.starts_with("https://") {
        raw.to_owned()
    } else {
        format!("https://{raw}")
    };

    let (is_http, after_scheme) = if let Some(rest) = normalized.strip_prefix("https://") {
        (false, rest)
    } else if let Some(rest) = normalized.strip_prefix("http://") {
        (true, rest)
    } else if let Some(rest) = normalized
        .get(..8)
        .filter(|s| s.eq_ignore_ascii_case("https://"))
        .map(|_| &normalized[8..])
    {
        (false, rest)
    } else if let Some(rest) = normalized
        .get(..7)
        .filter(|s| s.eq_ignore_ascii_case("http://"))
        .map(|_| &normalized[7..])
    {
        (true, rest)
    } else {
        (false, normalized.as_str())
    };

    let (authority, path_and_query) = match after_scheme.find(['/', '?', '#']) {
        Some(idx) => (&after_scheme[..idx], &after_scheme[idx..]),
        None => (after_scheme, ""),
    };
    ensure!(!authority.is_empty(), "That does not look like a valid link.");

    let mut danger_score = 0u32;
    let mut caution_score = 0u32;
    let mut reasons: Vec<String> = Vec::new();

    let host_port = if let Some((_user, real_host)) = authority.rsplit_once('@') {
        danger_score += 3;
        reasons.push(
            "Hides its real destination behind an '@' symbol (classic phishing trick).".into(),
        );
        real_host
    } else {
        authority
    };

    let host = if host_port.starts_with('[') {
        host_port
            .trim_start_matches('[')
            .split(']')
            .next()
            .unwrap_or(host_port)
            .to_ascii_lowercase()
    } else {
        host_port
            .split(':')
            .next()
            .unwrap_or(host_port)
            .trim_end_matches('.')
            .to_ascii_lowercase()
    };
    ensure!(
        !host.is_empty() && !host.contains(' '),
        "Could not read a valid website name from that link."
    );

    if host.split('.').any(|part| part.starts_with("xn--")) {
        caution_score += 2;
        reasons.push("Uses disguised international characters (possible lookalike domain).".into());
    }

    let is_ip = host.parse::<IpAddr>().is_ok();
    if is_ip {
        caution_score += 2;
        reasons.push("Points straight to a raw IP address instead of a real website name.".into());
    }

    let path_clean = path_and_query
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    if let Some(ext) = EXECUTABLE_EXTS.iter().find(|e| path_clean.ends_with(*e)) {
        caution_score += 2;
        reasons.push(format!(
            "Points directly to a runnable {ext} file download. Only run files you fully trust."
        ));
    }

    let lower_full = normalized.to_ascii_lowercase();
    let has_bait = SCAM_BAIT_WORDS.iter().any(|w| lower_full.contains(w));
    let mut impersonated_brand: Option<&str> = None;
    for (brand, official_domains) in OFFICIAL_BRANDS {
        let is_official = official_domains
            .iter()
            .any(|d| host_matches_domain(&host, d));
        if !is_official && host.contains(brand) {
            impersonated_brand = Some(brand);
            break;
        }
    }
    if let Some(brand) = impersonated_brand {
        if has_bait || HIGH_ABUSE_TLDS.iter().any(|t| host.ends_with(t)) || host.contains('-') {
            danger_score += 3;
            reasons.push(format!(
                "Looks like a fake '{brand}' lookalike site ({host}), not the official website."
            ));
        } else {
            caution_score += 2;
            reasons.push(format!(
                "Mentions '{brand}' in the address ({host}), but is not an official {brand} site."
            ));
        }
    } else if has_bait {
        caution_score += 2;
        reasons.push("Contains common giveaway or fake-login scam wording.".into());
    }

    if HIGH_ABUSE_TLDS.iter().any(|t| host.ends_with(t)) && (caution_score > 0 || danger_score > 0) {
        caution_score += 1;
        reasons.push("Hosted on a web ending frequently abused by scam links.".into());
    }

    if is_http {
        caution_score += 1;
        reasons.push("Uses an unencrypted connection (http instead of https).".into());
    }

    // Check Serra's local ad/tracker/malware domain blocklist
    let blocked_domains = load_blocked_domains(root);
    if host_in_blocklist(&host, &blocked_domains) {
        caution_score += 2;
        reasons.push("Listed in Serra's ad, tracker, and bad-domain blocklist.".into());
    }

    // Check resolved IPs against Serra's threat feed bad_ips
    if let Ok(bundle) = definitions::load(root) {
        if !bundle.bad_ips.is_empty() {
            let bad_set: HashSet<&str> = bundle.bad_ips.iter().map(String::as_str).collect();
            let mut matched_ip = None;
            if is_ip {
                if bad_set.contains(host.as_str()) {
                    matched_ip = Some(host.clone());
                }
            } else if let Ok(addrs) = (host.as_str(), 443).to_socket_addrs() {
                for a in addrs {
                    let ip_s = a.ip().to_string();
                    if bad_set.contains(ip_s.as_str()) {
                        matched_ip = Some(ip_s);
                        break;
                    }
                }
            }
            if let Some(bad) = matched_ip {
                danger_score += 4;
                reasons.push(format!(
                    "Points to a known malicious server ({bad}) in Serra's threat database."
                ));
            }
        }
    }

    // Bonus live VirusTotal check if user configured an API key
    let mut vt_summary = None;
    if let Some((mal, susp, total)) = query_virustotal_url(&normalized, vt_key) {
        if mal > 0 {
            danger_score += 4;
            reasons.push(format!(
                "VirusTotal flagged this link: {mal} of {total} security engines called it malicious."
            ));
        } else if susp > 0 {
            caution_score += 2;
            reasons.push(format!(
                "VirusTotal marked this link suspicious ({susp} of {total} engines)."
            ));
        }
        vt_summary = Some(format!(
            "VirusTotal: {mal} malicious · {susp} suspicious out of {total} engines"
        ));
    }

    let (verdict, headline) = if danger_score > 0 {
        (LinkVerdict::Dangerous, "Dangerous: do not open".into())
    } else if caution_score > 0 {
        (LinkVerdict::Caution, "Use caution before clicking".into())
    } else {
        reasons.push("No phishing tricks, bad domains, or known threat servers found.".into());
        (LinkVerdict::Safe, "Looks safe".into())
    };

    Ok(LinkCheckResult {
        host,
        verdict,
        headline,
        reasons,
        vt_summary,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_phishing_tricks_and_allows_clean_links() {
        let tmp = tempfile::tempdir().unwrap();
        let ok = check_link(tmp.path(), "https://github.com/NiceLikeTryce/Serra", "").unwrap();
        assert_eq!(ok.verdict, LinkVerdict::Safe);

        let spoof = check_link(tmp.path(), "https://paypal.com@evil.example/login", "").unwrap();
        assert_eq!(spoof.verdict, LinkVerdict::Dangerous);

        let js = check_link(tmp.path(), "javascript:alert(1)", "").unwrap();
        assert_eq!(js.verdict, LinkVerdict::Dangerous);

        let bait = check_link(tmp.path(), "https://discord-nitro-gift.xyz/claim", "").unwrap();
        assert_eq!(bait.verdict, LinkVerdict::Dangerous);

        let exe = check_link(tmp.path(), "https://example.com/setup.exe", "").unwrap();
        assert_eq!(exe.verdict, LinkVerdict::Caution);
    }
}
