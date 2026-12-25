use crate::{platform, store};
use anyhow::{bail, ensure, Context, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Cursor, Read},
    path::Path,
    time::Duration,
};
const RELEASE: &str = "https://api.github.com/repos/YARAHQ/yara-forge/releases/latest";
const HASHES: &str =
    "https://api.github.com/repos/Neo23x0/signature-base/contents/iocs/hash-iocs.txt";
const EXTRA_HASH_FEEDS: &[&str] = &[
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt",
    "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-ab.txt",
];
const BAD_IP_FEEDS: &[&str] = &[
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "https://www.spamhaus.org/drop/drop.txt",
    "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
];
const VENDORS: &[&str] = &[
    "ESET",
    "Trellix ARC",
    "AvastTI",
    "WithSecureLabs",
    "GCTI",
    "Volexity",
    "SEKOIA",
    "HarfangLab",
    "Microsoft",
    "Check Point",
    "BlackBerry",
    "NCSC",
    "Telekom Security",
];
const PROFILE: u32 = 6;
#[derive(Serialize, Deserialize)]
pub struct Bundle {
    #[serde(default)]
    pub profile: u32,
    #[serde(default)]
    pub checksum: String,
    pub release: String,
    pub digest: String,
    pub hash_revision: String,
    pub rules: String,
    pub hashes: BTreeMap<String, String>,
    #[serde(default)]
    pub extra_hashes: Vec<String>,
    #[serde(default)]
    pub bad_ips: Vec<String>,
    pub count: usize,
}
impl Bundle {
    fn checksum(&self) -> String {
        let mut h = Sha256::new();
        if self.profile != 0 {
            h.update(self.profile.to_le_bytes());
        }
        for field in [
            &self.release,
            &self.digest,
            &self.hash_revision,
            &self.rules,
        ] {
            h.update((field.len() as u64).to_le_bytes());
            h.update(field.as_bytes());
        }
        h.update((self.count as u64).to_le_bytes());
        for (hash, label) in &self.hashes {
            h.update(hash.as_bytes());
            h.update((label.len() as u64).to_le_bytes());
            h.update(label.as_bytes());
        }
        if !self.extra_hashes.is_empty() {
            h.update((self.extra_hashes.len() as u64).to_le_bytes());
            for hash in &self.extra_hashes {
                h.update(hash.as_bytes());
            }
        }
        if !self.bad_ips.is_empty() {
            h.update((self.bad_ips.len() as u64).to_le_bytes());
            for ip in &self.bad_ips {
                h.update(ip.as_bytes());
            }
        }
        format!("{:x}", h.finalize())
    }
    pub fn install(mut self, path: &Path) -> Result<()> {
        self.checksum = self.checksum();
        if let Some(root) = path.parent() {
            let _ = store::save_ephemeral(&root.join("bad_ips.json"), &self.bad_ips);
        }
        store::save(path, &self)
    }
}
#[derive(Serialize, Deserialize, Default, Clone)]
#[serde(default)]
pub struct Update {
    pub checked: u64,
    pub release: String,
    pub rules: usize,
    pub hashes: usize,
    pub error: String,
}
pub fn compile(source: &str) -> Result<boreal::Scanner> {
    let mut c = boreal::Compiler::new();
    c.set_params(boreal::compiler::CompilerParams::default().disable_includes(true));
    c.add_rules_str(source)
        .map_err(|e| anyhow::anyhow!("Rule compilation failed: {e}"))?;
    let mut s = c.finalize();
    s.set_scan_params(
        boreal::scanner::ScanParams::default().timeout_duration(Some(Duration::from_secs(3))),
    );
    Ok(s)
}
fn fetch(url: &str, limit: usize) -> Result<Vec<u8>> {
    let o = platform::system("curl.exe")?
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "4",
            "--proto",
            "=https",
            "--proto-redir",
            "=https",
            "--connect-timeout",
            "12",
            "--max-time",
            "90",
            "--max-filesize",
            &limit.to_string(),
            "--user-agent",
            "Serra/0.1 local-definition-updater",
            url,
        ])
        .output()?;
    ensure!(
        o.status.success(),
        "Update download failed: {}",
        String::from_utf8_lossy(&o.stderr).trim()
    );
    ensure!(o.stdout.len() <= limit, "Feed size limit reached");
    Ok(o.stdout)
}
fn rules_from_zip(bytes: &[u8]) -> Result<String> {
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes))?;
    let mut entry = archive.by_name("packages/full/yara-rules-full.yar")?;
    ensure!(entry.size() < 48 * 1024 * 1024, "Rule pack is too large");
    let mut text = String::new();
    entry
        .by_ref()
        .take(48 * 1024 * 1024)
        .read_to_string(&mut text)?;
    let text = text.replace("\r\n", "\n");
    const HEADER: &str = "import \"pe\"\nimport \"hash\"\nimport \"dotnet\"\nimport \"elf\"\nimport \"math\"\nimport \"time\"\nimport \"string\"\n";
    let mut rules = String::from(HEADER);
    let mut seen = std::collections::BTreeSet::new();
    let mut rule_names = std::collections::HashSet::new();
    const SEP: &str = "/*\n * YARA Rule Set\n";
    for section in text.split(SEP).skip(1) {
        let name = section
            .lines()
            .next()
            .unwrap_or("")
            .trim_start_matches(" * Repository Name: ");
        let section_rules: Vec<String> = section
            .lines()
            .filter_map(|l| {
                let rest = l
                    .strip_prefix("rule ")
                    .or_else(|| l.strip_prefix("private rule "))
                    .or_else(|| l.strip_prefix("global rule "))?;
                let ident = rest
                    .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                    .next()?;
                (!ident.is_empty()).then(|| ident.to_owned())
            })
            .collect();
        if section_rules.is_empty() || !seen.insert(name) {
            continue;
        }
        if section_rules.iter().any(|r| rule_names.contains(r)) {
            continue;
        }
        let mut candidate = String::with_capacity(HEADER.len() + SEP.len() + section.len() + 1);
        candidate.push_str(HEADER);
        candidate.push_str(SEP);
        candidate.push_str(section);
        candidate.push('\n');
        if compile(&candidate).is_ok() {
            for r in section_rules {
                rule_names.insert(r);
            }
            rules.push_str(SEP);
            rules.push_str(section);
            rules.push('\n');
        }
    }
    ensure!(rule_names.len() >= 500, "Too few valid rules in feed");
    Ok(rules)
}
fn fetch_extra_hashes(existing: &BTreeMap<String, String>) -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for url in EXTRA_HASH_FEEDS {
        let Ok(bytes) = fetch(url, 12 * 1024 * 1024) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for line in text.lines() {
            let h = line.trim();
            if h.len() == 64 && h.bytes().all(|c| c.is_ascii_hexdigit()) {
                let lower = h.to_ascii_lowercase();
                if !existing.contains_key(&lower) {
                    out.insert(lower);
                }
            }
        }
    }
    out.into_iter().collect()
}
fn fetch_bad_ips() -> Vec<String> {
    let mut out = std::collections::BTreeSet::new();
    for url in BAD_IP_FEEDS {
        let Ok(bytes) = fetch(url, 4 * 1024 * 1024) else {
            continue;
        };
        let Ok(text) = std::str::from_utf8(&bytes) else {
            continue;
        };
        for line in text.lines() {
            let trimmed = line.split(';').next().unwrap_or("").trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            if trimmed.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                out.insert(trimmed.to_owned());
            }
        }
    }
    out.into_iter().collect()
}
fn update_inner(root: &Path) -> Result<Update> {
    use base64::Engine as _;
    let info: serde_json::Value = serde_json::from_slice(&fetch(RELEASE, 2 * 1024 * 1024)?)?;
    let release = info["tag_name"]
        .as_str()
        .context("Missing public release")?;
    ensure!(
        release.len() == 8 && release.bytes().all(|b| b.is_ascii_digit()),
        "Unexpected rule version"
    );
    let asset = info["assets"]
        .as_array()
        .context("No release assets")?
        .iter()
        .find(|a| a["name"] == "yara-forge-rules-full.zip")
        .context("Full rules unavailable")?;
    let digest = asset["digest"]
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("Missing release SHA-256")?;
    let hashfile: serde_json::Value = serde_json::from_slice(&fetch(HASHES, 3 * 1024 * 1024)?)?;
    let rev = hashfile["sha"]
        .as_str()
        .context("Missing hash feed revision")?;
    let path = root.join("definitions.json");
    let old = load(root).ok();
    if let Some(b) = old.as_ref() {
        ensure!(
            release >= b.release.as_str(),
            "Rejected an older rules release"
        );
        if b.profile == PROFILE
            && b.release == release
            && b.digest == digest
            && b.hash_revision == rev
        {
            return Ok(Update {
                checked: store::now(),
                release: b.release.clone(),
                rules: b.count,
                hashes: b.hashes.len() + b.extra_hashes.len(),
                error: String::new(),
            });
        }
    }
    let rules = if let Some(b) =
        old.filter(|b| b.profile == PROFILE && b.release == release && b.digest == digest)
    {
        b.rules
    } else {
        let bytes=fetch(&format!("https://github.com/YARAHQ/yara-forge/releases/download/{release}/yara-forge-rules-full.zip"),24*1024*1024)?;
        ensure!(
            format!("{:x}", Sha256::digest(&bytes)) == digest,
            "Release checksum mismatch"
        );
        rules_from_zip(&bytes)?
    };
    let encoded = hashfile["content"]
        .as_str()
        .context("No hash content")?
        .split_whitespace()
        .collect::<String>();
    let src = base64::engine::general_purpose::STANDARD.decode(encoded)?;
    let mut h = sha1::Sha1::new();
    h.update(format!("blob {}\0", src.len()));
    h.update(&src);
    ensure!(
        format!("{:x}", h.finalize()) == rev,
        "Hash list revision mismatch"
    );
    let hashes: BTreeMap<_, _> = std::str::from_utf8(&src)?
        .lines()
        .filter_map(|l| {
            let (hash, label) = l.trim().split_once(';')?;
            (hash.len() == 64 && hash.bytes().all(|c| c.is_ascii_hexdigit())).then(|| {
                (
                    hash.to_ascii_lowercase(),
                    label.trim().chars().take(150).collect::<String>(),
                )
            })
        })
        .collect();
    ensure!(hashes.len() > 100, "Incomplete SHA-256 feed");
    let extra_hashes = fetch_extra_hashes(&hashes);
    let bad_ips = fetch_bad_ips();
    let count = compile(&rules)?.rules().count();
    ensure!(count >= 75, "Incomplete behavioral signature feed");
    let result = Update {
        checked: store::now(),
        release: release.into(),
        rules: count,
        hashes: hashes.len() + extra_hashes.len(),
        error: String::new(),
    };
    Bundle {
        profile: PROFILE,
        checksum: String::new(),
        release: release.into(),
        digest: digest.into(),
        hash_revision: rev.into(),
        rules,
        hashes,
        extra_hashes,
        bad_ips,
        count,
    }
    .install(&path)?;
    Ok(result)
}
pub fn update(root: &Path) -> Result<Update> {
    let Some(_lock) = platform::Instance::lock("Definitions")? else {
        bail!("An update check is already running")
    };
    let status = root.join("update.json");
    match update_inner(root) {
        Ok(r) => {
            store::save(&status, &r)?;
            Ok(r)
        }
        Err(e) => {
            let mut last: Update = store::read(&status).unwrap_or_default();
            last.checked = store::now();
            last.error = e.to_string();
            store::save(&status, &last)?;
            Err(e)
        }
    }
}
pub fn load(root: &Path) -> Result<Bundle> {
    let p = root.join("definitions.json");
    ensure!(
        fs::metadata(&p)
            .map(|m| m.len() < 96 * 1024 * 1024)
            .unwrap_or(false),
        "Download definitions before scanning"
    );
    let b: Bundle = store::read(&p)?;
    ensure!(
        b.checksum == b.checksum(),
        "Local definition cache failed verification. Check for updates."
    );
    Ok(b)
}

pub fn load_bad_ips(root: &Path) -> Vec<String> {
    let defs_path = root.join("definitions.json");
    let cache_path = root.join("bad_ips.json");
    let defs_mtime = store::mtime(&defs_path);
    let cache_mtime = store::mtime(&cache_path);
    if let (Some(cm), Some(dm)) = (cache_mtime, defs_mtime) {
        if cm >= dm {
            if let Ok(ips) = store::read::<Vec<String>>(&cache_path) {
                return ips;
            }
        }
    } else if defs_mtime.is_none() {
        return Vec::new();
    }
    if let Ok(bundle) = load(root) {
        let _ = store::save_ephemeral(&cache_path, &bundle.bad_ips);
        return bundle.bad_ips;
    }
    Vec::new()
}
