use crate::platform;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::{fs, os::windows::process::CommandExt, path::Path, process::Command};

const LATEST_RELEASE_API: &str = "https://api.github.com/repos/NiceLikeTryce/Serra/releases/latest";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

pub const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

pub enum AppUpdateOutcome {
    UpToDate(String),
    Installing(String),
    OpenedPage(String),
}

pub fn parse_semver(tag: &str) -> Option<(u32, u32, u32)> {
    let trimmed = tag.trim().trim_start_matches(['v', 'V']);
    let mut parts = trimmed.split('.');
    let major = parts.next()?.parse::<u32>().ok()?;
    let minor = parts.next().unwrap_or("0").parse::<u32>().ok()?;
    let patch_raw = parts.next().unwrap_or("0");
    let patch_digits: String = patch_raw
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    let patch = if patch_digits.is_empty() {
        0
    } else {
        patch_digits.parse::<u32>().ok()?
    };
    Some((major, minor, patch))
}

pub fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver(current), parse_semver(latest)) {
        (Some(cur), Some(new)) => new > cur,
        _ => false,
    }
}

fn fetch_https(url: &str, limit: usize) -> Result<Vec<u8>> {
    ensure!(
        url.starts_with("https://"),
        "Refused non-HTTPS update URL"
    );
    let out = platform::system("curl.exe")?
        .args([
            "--disable",
            "--silent",
            "--show-error",
            "--fail",
            "--location",
            "--max-redirs",
            "5",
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
            &format!("Serra/{CURRENT_VERSION} app-updater"),
            url,
        ])
        .output()
        .context("Could not run Windows curl to check updates")?;
    ensure!(
        out.status.success(),
        "Could not reach GitHub for updates: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    ensure!(out.stdout.len() <= limit, "Downloaded update is too large");
    Ok(out.stdout)
}

pub fn check_and_update() -> Result<AppUpdateOutcome> {
    let body = fetch_https(LATEST_RELEASE_API, 512 * 1024)?;
    let info: serde_json::Value =
        serde_json::from_slice(&body).context("Could not read GitHub release response")?;
    let latest_tag = info["tag_name"]
        .as_str()
        .context("Missing release version on GitHub")?
        .trim()
        .to_owned();
    let html_url = info["html_url"]
        .as_str()
        .unwrap_or("https://github.com/NiceLikeTryce/Serra/releases/latest")
        .to_owned();

    if !is_newer_version(CURRENT_VERSION, &latest_tag) {
        return Ok(AppUpdateOutcome::UpToDate(format!("v{CURRENT_VERSION}")));
    }

    let asset = info["assets"].as_array().and_then(|arr| {
        arr.iter().find(|a| {
            a["name"]
                .as_str()
                .is_some_and(|n| n.eq_ignore_ascii_case("Serra.exe"))
        })
    });

    let Some(asset) = asset else {
        if html_url.starts_with("https://github.com/NiceLikeTryce/Serra/") {
            let _ = Command::new("explorer.exe").arg(&html_url).spawn();
        }
        return Ok(AppUpdateOutcome::OpenedPage(latest_tag));
    };

    let dl_url = asset["browser_download_url"]
        .as_str()
        .context("Missing download link for Serra.exe")?;
    ensure!(
        dl_url.starts_with("https://github.com/NiceLikeTryce/Serra/releases/download/"),
        "Unexpected update download location"
    );

    let bytes = fetch_https(dl_url, 48 * 1024 * 1024)?;
    ensure!(
        bytes.len() >= 1_000_000 && bytes.starts_with(b"MZ"),
        "Downloaded file is not a valid Serra Windows app"
    );
    if let Some(expected) = asset["digest"]
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
    {
        let actual = format!("{:x}", Sha256::digest(&bytes));
        ensure!(
            actual.eq_ignore_ascii_case(expected),
            "Update download checksum did not match"
        );
    }

    let current_exe = std::env::current_exe().context("Could not find running Serra path")?;
    let exe_dir = current_exe
        .parent()
        .context("Could not locate Serra folder")?;
    let staged = exe_dir.join("Serra.update.tmp");
    fs::write(&staged, &bytes).context("Could not save downloaded Serra update")?;

    launch_swapper(&staged, &current_exe)?;
    Ok(AppUpdateOutcome::Installing(latest_tag))
}

fn launch_swapper(staged: &Path, target: &Path) -> Result<()> {
    let mirror = target.parent().and_then(|dir| {
        if dir
            .file_name()
            .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("dist"))
        {
            dir.parent().map(|root| root.join("Serra.exe"))
        } else {
            let dist = dir.join("dist").join("Serra.exe");
            dist.exists().then_some(dist)
        }
    });

    let script_path = std::env::temp_dir().join("serra_apply_update.cmd");
    let mut script = String::from("@echo off\r\n");
    script.push_str("timeout /t 2 /nobreak >nul\r\n");
    script.push_str("taskkill /f /im Serra.exe >nul 2>&1\r\n");
    script.push_str("timeout /t 1 /nobreak >nul\r\n");
    script.push_str(&format!(
        "move /y \"{}\" \"{}\" >nul\r\n",
        staged.display(),
        target.display()
    ));
    if let Some(m) = mirror {
        script.push_str(&format!(
            "copy /y \"{}\" \"{}\" >nul 2>&1\r\n",
            target.display(),
            m.display()
        ));
    }
    script.push_str(&format!("start \"\" \"{}\"\r\n", target.display()));
    script.push_str("del \"%~f0\" >nul 2>&1\r\n");

    fs::write(&script_path, script).context("Could not prepare update installer")?;
    let spawn = Command::new("cmd.exe")
        .args(["/C", &script_path.to_string_lossy()])
        .creation_flags(CREATE_NO_WINDOW)
        .spawn();
    if let Err(e) = spawn {
        let _ = fs::remove_file(staged);
        bail!("Could not start update installer: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn semver_comparison_handles_multi_digit_patch_versions() {
        assert!(is_newer_version("1.1.9", "v1.1.10"));
        assert!(is_newer_version("1.1.10", "v1.1.11"));
        assert!(is_newer_version("1.1.11", "v1.2.0"));
        assert!(!is_newer_version("1.1.11", "v1.1.11"));
        assert!(!is_newer_version("1.1.11", "v1.1.9"));
        assert!(!is_newer_version("1.1.11", "not-a-version"));
    }
}
