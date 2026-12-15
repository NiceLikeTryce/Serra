use crate::{platform, startup};
use anyhow::{bail, ensure, Result};
use serde::{Deserialize, Serialize};
use std::{
    os::windows::process::CommandExt,
    path::PathBuf,
    process::Command,
    ptr,
};
use windows_sys::Win32::{
    Foundation::ERROR_SUCCESS,
    System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, REG_DWORD, REG_SZ,
    },
    UI::WindowsAndMessaging::{GetSystemMetrics, SM_REMOTESESSION},
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Pillar {
    Passwords,
    Scripts,
    WindowsLock,
    Ransomware,
    NetworkUpdates,
}

impl Pillar {
    pub const ALL: [Self; 5] = [
        Self::Passwords,
        Self::Scripts,
        Self::WindowsLock,
        Self::Ransomware,
        Self::NetworkUpdates,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Self::Passwords => "Passwords & Browsers",
            Self::Scripts => "Scripts & Fake Downloads",
            Self::WindowsLock => "Windows & Admin Guard",
            Self::Ransomware => "Ransomware & Startup",
            Self::NetworkUpdates => "Network & App Updates",
        }
    }

    pub fn short_tab(self) -> &'static str {
        match self {
            Self::Passwords => "Passwords",
            Self::Scripts => "Scripts & Apps",
            Self::WindowsLock => "Windows Lock",
            Self::Ransomware => "Ransomware",
            Self::NetworkUpdates => "Network & Updates",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::Passwords => "Locks Windows password memory and checks risky browser add-ons.",
            Self::Scripts => "Blocks hidden Terminal/PowerShell launches, script files, and fake endings.",
            Self::WindowsLock => "Enforces strict admin prompts, SmartScreen, and USB auto-run blocks.",
            Self::Ransomware => "Guards personal folders and watches hidden Windows startup spots.",
            Self::NetworkUpdates => "Keeps Firewall on, closes remote doors, and checks outdated apps.",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum CheckId {
    // Pillar 1: Passwords & Browsers
    LsaProtection,
    WdigestOff,
    SafeBrowserExtensions,
    // Pillar 2: Scripts & Fake Downloads
    HideExtensionsOff,
    ScriptHostOff,
    PowerShellRestricted,
    // Pillar 3: Windows & Admin Guard
    UacStrict,
    SmartScreenOn,
    UsbAutorunOff,
    // Pillar 4: Ransomware & Startup
    ControlledFolderAccess,
    // Pillar 5: Network & App Updates
    FirewallOn,
    RemoteAssistanceOff,
    RemoteDesktopOff,
    Smb1Off,
}

impl CheckId {
    pub fn cli_key(self) -> &'static str {
        match self {
            Self::LsaProtection => "lsa",
            Self::WdigestOff => "wdigest",
            Self::SafeBrowserExtensions => "extensions",
            Self::HideExtensionsOff => "file_ext",
            Self::ScriptHostOff => "wsh",
            Self::PowerShellRestricted => "ps_policy",
            Self::UacStrict => "uac",
            Self::SmartScreenOn => "smartscreen",
            Self::UsbAutorunOff => "autorun",
            Self::ControlledFolderAccess => "cfa",
            Self::FirewallOn => "firewall",
            Self::RemoteAssistanceOff => "remote_assist",
            Self::RemoteDesktopOff => "rdp",
            Self::Smb1Off => "smb1",
        }
    }

    pub fn from_cli_key(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "lsa" => Some(Self::LsaProtection),
            "wdigest" => Some(Self::WdigestOff),
            "extensions" => Some(Self::SafeBrowserExtensions),
            "file_ext" => Some(Self::HideExtensionsOff),
            "wsh" => Some(Self::ScriptHostOff),
            "ps_policy" => Some(Self::PowerShellRestricted),
            "uac" => Some(Self::UacStrict),
            "smartscreen" => Some(Self::SmartScreenOn),
            "autorun" => Some(Self::UsbAutorunOff),
            "cfa" => Some(Self::ControlledFolderAccess),
            "firewall" => Some(Self::FirewallOn),
            "remote_assist" => Some(Self::RemoteAssistanceOff),
            "rdp" => Some(Self::RemoteDesktopOff),
            "smb1" => Some(Self::Smb1Off),
            _ => None,
        }
    }

    pub fn needs_admin(self) -> bool {
        matches!(
            self,
            Self::LsaProtection
                | Self::WdigestOff
                | Self::UacStrict
                | Self::SmartScreenOn
                | Self::ControlledFolderAccess
                | Self::FirewallOn
                | Self::RemoteAssistanceOff
                | Self::RemoteDesktopOff
                | Self::Smb1Off
        )
    }

    pub fn can_auto_fix(self) -> bool {
        !matches!(self, Self::SafeBrowserExtensions)
    }
}

#[derive(Clone, Debug)]
pub struct SecurityCheck {
    pub id: CheckId,
    pub pillar: Pillar,
    pub title: String,
    pub detail: String,
    pub secured: bool,
    pub needs_admin: bool,
    pub can_fix: bool,
    pub can_revert: bool,
}

#[derive(Clone, Debug, Default)]
pub struct OutdatedApp {
    pub name: String,
    pub id: String,
    pub current: String,
    pub available: String,
}

#[derive(Clone, Debug, Default)]
pub struct AuditReport {
    pub checks: Vec<SecurityCheck>,
    pub is_admin: bool,
    pub is_remote_session: bool,
    pub browser_profiles: Vec<String>,
    pub wallet_folders: Vec<String>,
}

impl AuditReport {
    pub fn secured_count(&self) -> usize {
        self.checks.iter().filter(|c| c.secured).count()
    }

    pub fn total_count(&self) -> usize {
        self.checks.len()
    }

    pub fn pillar_counts(&self, pillar: Pillar) -> (usize, usize) {
        let mut ok = 0;
        let mut total = 0;
        for c in self.checks.iter().filter(|c| c.pillar == pillar) {
            total += 1;
            if c.secured {
                ok += 1;
            }
        }
        (ok, total)
    }

    pub fn open_fixable_ids(&self) -> Vec<CheckId> {
        self.checks
            .iter()
            .filter(|c| {
                !c.secured
                    && c.can_fix
                    // Never auto-lock Remote Desktop while the user is connected over RDP
                    && !(c.id == CheckId::RemoteDesktopOff && self.is_remote_session)
            })
            .map(|c| c.id)
            .collect()
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn reg_read_dword(root: HKEY, subkey: &str, value_name: &str) -> Option<u32> {
    unsafe {
        let mut key: HKEY = ptr::null_mut();
        let sub = wide(subkey);
        if RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return None;
        }
        let val_w = wide(value_name);
        let mut kind = 0u32;
        let mut data = 0u32;
        let mut size = std::mem::size_of::<u32>() as u32;
        let rc = RegQueryValueExW(
            key,
            val_w.as_ptr(),
            ptr::null(),
            &mut kind,
            (&mut data as *mut u32).cast(),
            &mut size,
        );
        RegCloseKey(key);
        if rc == ERROR_SUCCESS && kind == REG_DWORD {
            Some(data)
        } else {
            None
        }
    }
}

fn reg_read_string(root: HKEY, subkey: &str, value_name: &str) -> Option<String> {
    unsafe {
        let mut key: HKEY = ptr::null_mut();
        let sub = wide(subkey);
        if RegOpenKeyExW(root, sub.as_ptr(), 0, KEY_READ, &mut key) != ERROR_SUCCESS {
            return None;
        }
        let val_w = wide(value_name);
        let mut kind = 0u32;
        let mut buf = vec![0u8; 1024];
        let mut size = buf.len() as u32;
        let rc = RegQueryValueExW(
            key,
            val_w.as_ptr(),
            ptr::null(),
            &mut kind,
            buf.as_mut_ptr(),
            &mut size,
        );
        RegCloseKey(key);
        if rc == ERROR_SUCCESS && kind == REG_SZ && size >= 2 {
            let words: Vec<u16> = buf[..size as usize]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .take_while(|&w| w != 0)
                .collect();
            Some(String::from_utf16_lossy(&words))
        } else {
            None
        }
    }
}

fn reg_set_dword(hive_key: &str, value_name: &str, data: u32) -> Result<()> {
    let out = platform::system("reg.exe")?
        .args([
            "add",
            hive_key,
            "/v",
            value_name,
            "/t",
            "REG_DWORD",
            "/d",
            &data.to_string(),
            "/f",
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Windows blocked updating {value_name} (Administrator permission may be required)."
    );
    Ok(())
}

fn reg_set_string(hive_key: &str, value_name: &str, data: &str) -> Result<()> {
    let out = platform::system("reg.exe")?
        .args([
            "add", hive_key, "/v", value_name, "/t", "REG_SZ", "/d", data, "/f",
        ])
        .output()?;
    ensure!(
        out.status.success(),
        "Windows blocked updating {value_name} (Administrator permission may be required)."
    );
    Ok(())
}

fn reg_delete_value(hive_key: &str, value_name: &str) -> Result<()> {
    let _ = platform::system("reg.exe")?
        .args(["delete", hive_key, "/v", value_name, "/f"])
        .output()?;
    Ok(())
}

pub fn is_elevated() -> bool {
    // Check via `net session` or opening SCManager? Fastest zero-spawn check: try opening HKLM SAM or check `fltmc`?
    // Actually `open_process_token` + `TokenElevation` is clean and native!
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elev: TOKEN_ELEVATION = std::mem::zeroed();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            (&mut elev as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        ) != 0;
        CloseHandle(token);
        ok && elev.TokenIsElevated != 0
    }
}

pub fn is_remote_session() -> bool {
    unsafe { GetSystemMetrics(SM_REMOTESESSION) != 0 }
}

fn detect_browser_profiles() -> Vec<String> {
    let mut found = Vec::new();
    let local = std::env::var_os("LOCALAPPDATA").map(PathBuf::from);
    let roaming = std::env::var_os("APPDATA").map(PathBuf::from);
    if let Some(ref l) = local {
        let checks = [
            ("Google Chrome", r"Google\Chrome\User Data"),
            ("Microsoft Edge", r"Microsoft\Edge\User Data"),
            ("Brave", r"BraveSoftware\Brave-Browser\User Data"),
            ("Vivaldi", r"Vivaldi\User Data"),
            ("SilentFox", r"SilentFox"),
        ];
        for (label, rel) in checks {
            if l.join(rel).is_dir() {
                found.push(label.to_string());
            }
        }
    }
    if let Some(ref r) = roaming {
        let checks = [
            ("Firefox", r"Mozilla\Firefox\Profiles"),
            ("Opera", r"Opera Software\Opera Stable"),
            ("SilentFox", r"SilentFox"),
        ];
        for (label, rel) in checks {
            if r.join(rel).is_dir() && !found.iter().any(|x| x == label) {
                found.push(label.to_string());
            }
        }
    }
    found
}

fn detect_wallet_folders() -> Vec<String> {
    let mut found = Vec::new();
    let Some(roaming) = std::env::var_os("APPDATA").map(PathBuf::from) else {
        return found;
    };
    let checks = [
        ("Exodus", "Exodus"),
        ("Electrum", "Electrum"),
        ("Atomic", "atomic"),
        ("Coinomi", "Coinomi"),
        ("Ledger Live", "Ledger Live"),
    ];
    for (label, rel) in checks {
        if roaming.join(rel).is_dir() {
            found.push(label.to_string());
        }
    }
    found
}

fn firewall_all_profiles_on() -> bool {
    let profiles = [
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\DomainProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\StandardProfile",
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
    ];
    profiles
        .iter()
        .all(|k| reg_read_dword(HKEY_LOCAL_MACHINE, k, "EnableFirewall").unwrap_or(0) == 1)
}

fn powershell_policy_safe() -> bool {
    let cu = reg_read_string(
        HKEY_CURRENT_USER,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        "ExecutionPolicy",
    );
    let lm = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
        "ExecutionPolicy",
    );
    let effective = cu.or(lm).unwrap_or_else(|| "Restricted".to_string());
    matches!(
        effective.to_ascii_lowercase().as_str(),
        "restricted" | "allsigned" | "remotesigned"
    )
}

fn controlled_folder_access_enabled() -> bool {
    // Check Defender CFA registry value cleanly without spawning slow PowerShell on every audit
    if let Some(v) = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows Defender\Windows Defender Exploit Guard\Controlled Folder Access",
        "EnableControlledFolderAccess",
    ) {
        return v == 1;
    }
    false
}

fn smb1_disabled() -> bool {
    // If mrxsmb10 service doesn't exist or Start == 4 (Disabled), SMB1 client is off.
    let client_off = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\mrxsmb10",
        "Start",
    )
    .is_none_or(|v| v == 4);
    let server_off = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
        "SMB1",
    )
    .is_none_or(|v| v == 0);
    client_off && server_off
}

/// Runs a complete, fast, non-blocking audit across all 5 desktop Windows 10/11 security pillars.
pub fn run_audit() -> AuditReport {
    let elevated = is_elevated();
    let remote = is_remote_session();
    let browsers = detect_browser_profiles();
    let wallets = detect_wallet_folders();
    let extensions = startup::list_browser_extensions();
    let risky_ext_count = extensions
        .iter()
        .filter(|e| !e.risky_permissions.is_empty())
        .count();

    let mut checks = Vec::with_capacity(14);

    // --- Pillar 1: Passwords & Browsers ---
    let lsa_on = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Lsa",
        "RunAsPPL",
    )
    .is_some_and(|v| v == 1 || v == 2);
    checks.push(SecurityCheck {
        id: CheckId::LsaProtection,
        pillar: Pillar::Passwords,
        title: "Lock Windows password memory".into(),
        detail: if lsa_on {
            "Protected. Password dumpers cannot read your Windows sign-in memory.".into()
        } else {
            "Off. Turning this on stops password-stealing tools from peeking into Windows memory."
                .into()
        },
        secured: lsa_on,
        needs_admin: true,
        can_fix: true,
        can_revert: true,
    });

    let wdigest_off = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
        "UseLogonCredential",
    )
    .is_none_or(|v| v == 0);
    checks.push(SecurityCheck {
        id: CheckId::WdigestOff,
        pillar: Pillar::Passwords,
        title: "Block plain-text password caching".into(),
        detail: if wdigest_off {
            "Protected. Windows is not storing readable passwords in memory.".into()
        } else {
            "Exposed. Old Windows caching is turned on and should be turned off.".into()
        },
        secured: wdigest_off,
        needs_admin: true,
        can_fix: true,
        can_revert: false,
    });

    checks.push(SecurityCheck {
        id: CheckId::SafeBrowserExtensions,
        pillar: Pillar::Passwords,
        title: "Browser add-on safety check".into(),
        detail: if risky_ext_count == 0 {
            "Clean. No browser add-ons with high-risk login or traffic permissions found.".into()
        } else {
            format!(
                "{risky_ext_count} browser add-on(s) can read websites or logins. Review them below."
            )
        },
        secured: risky_ext_count == 0,
        needs_admin: false,
        can_fix: false,
        can_revert: false,
    });

    // --- Pillar 2: Scripts & Fake Downloads ---
    let show_ext = reg_read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
        "HideFileExt",
    )
    .is_some_and(|v| v == 0);
    checks.push(SecurityCheck {
        id: CheckId::HideExtensionsOff,
        pillar: Pillar::Scripts,
        title: "Show real file endings".into(),
        detail: if show_ext {
            "On. Fake downloads like photo.jpg.exe cannot hide their real ending.".into()
        } else {
            "Hidden. Windows is hiding file endings, making disguised malware easy to click.".into()
        },
        secured: show_ext,
        needs_admin: false,
        can_fix: true,
        can_revert: true,
    });

    let wsh_off = reg_read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows Script Host\Settings",
        "Enabled",
    )
    .is_some_and(|v| v == 0);
    checks.push(SecurityCheck {
        id: CheckId::ScriptHostOff,
        pillar: Pillar::Scripts,
        title: "Block one-click script files".into(),
        detail: if wsh_off {
            "Blocked. Clicking a downloaded .vbs or .js script cannot quietly run malware.".into()
        } else {
            "Allowed. Downloaded script files can run silently with a single click.".into()
        },
        secured: wsh_off,
        needs_admin: false,
        can_fix: true,
        can_revert: true,
    });

    let ps_safe = powershell_policy_safe();
    checks.push(SecurityCheck {
        id: CheckId::PowerShellRestricted,
        pillar: Pillar::Scripts,
        title: "Block unsigned downloaded PowerShell scripts".into(),
        detail: if ps_safe {
            "Protected. Downloaded unsigned PowerShell scripts are blocked from running.".into()
        } else {
            "Open. PowerShell allows downloaded scripts to run without a trusted signature.".into()
        },
        secured: ps_safe,
        needs_admin: false,
        can_fix: true,
        can_revert: true,
    });

    // --- Pillar 3: Windows & Admin Guard ---
    let lua = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "EnableLUA",
    )
    .unwrap_or(1);
    let consent = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "ConsentPromptBehaviorAdmin",
    )
    .unwrap_or(5);
    let secure_desk = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
        "PromptOnSecureDesktop",
    )
    .unwrap_or(1);
    let uac_strict = lua == 1 && consent == 2 && secure_desk == 1;
    checks.push(SecurityCheck {
        id: CheckId::UacStrict,
        pillar: Pillar::WindowsLock,
        title: "Always ask before admin changes".into(),
        detail: if uac_strict {
            "Maximum protection. Windows pauses and asks you before any app makes system changes."
                .into()
        } else {
            "Relaxed. Programs can change some Windows settings without asking you first.".into()
        },
        secured: uac_strict,
        needs_admin: true,
        can_fix: true,
        can_revert: true,
    });

    let ss_val = reg_read_string(
        HKEY_LOCAL_MACHINE,
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
        "SmartScreenEnabled",
    )
    .unwrap_or_else(|| "Warn".to_string());
    let ss_on = !ss_val.eq_ignore_ascii_case("Off");
    checks.push(SecurityCheck {
        id: CheckId::SmartScreenOn,
        pillar: Pillar::WindowsLock,
        title: "Windows SmartScreen download guard".into(),
        detail: if ss_on {
            "On. Windows warns you before opening unrecognized downloaded apps.".into()
        } else {
            "Off. Unknown downloaded programs will open without a reputation check.".into()
        },
        secured: ss_on,
        needs_admin: true,
        can_fix: true,
        can_revert: false,
    });

    let autorun_off = reg_read_dword(
        HKEY_CURRENT_USER,
        r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
        "NoDriveTypeAutoRun",
    )
    .is_some_and(|v| v == 0xFF);
    checks.push(SecurityCheck {
        id: CheckId::UsbAutorunOff,
        pillar: Pillar::WindowsLock,
        title: "Block USB automatic launches".into(),
        detail: if autorun_off {
            "Blocked. Plugging in a USB drive cannot automatically launch hidden programs.".into()
        } else {
            "Not locked down. Turning this on stops automatic drive launches.".into()
        },
        secured: autorun_off,
        needs_admin: false,
        can_fix: true,
        can_revert: true,
    });

    // --- Pillar 4: Ransomware & Startup ---
    let cfa_on = controlled_folder_access_enabled();
    checks.push(SecurityCheck {
        id: CheckId::ControlledFolderAccess,
        pillar: Pillar::Ransomware,
        title: "Windows Ransomware Folder Lock".into(),
        detail: if cfa_on {
            "On. Windows blocks untrusted apps from editing your Documents, Pictures, and Desktop."
                .into()
        } else {
            "Off. Any running app can quietly modify or encrypt your personal folders.".into()
        },
        secured: cfa_on,
        needs_admin: true,
        can_fix: true,
        can_revert: true,
    });

    // --- Pillar 5: Network & App Updates ---
    let fw_on = firewall_all_profiles_on();
    checks.push(SecurityCheck {
        id: CheckId::FirewallOn,
        pillar: Pillar::NetworkUpdates,
        title: "Windows Firewall on all networks".into(),
        detail: if fw_on {
            "On across Home, Work, and Public networks.".into()
        } else {
            "Partially off. One or more network profiles have Windows Firewall disabled.".into()
        },
        secured: fw_on,
        needs_admin: true,
        can_fix: true,
        can_revert: false,
    });

    let ra_off = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Remote Assistance",
        "fAllowToGetHelp",
    )
    .is_none_or(|v| v == 0);
    checks.push(SecurityCheck {
        id: CheckId::RemoteAssistanceOff,
        pillar: Pillar::NetworkUpdates,
        title: "Close Remote Assistance door".into(),
        detail: if ra_off {
            "Closed. Remote Assistance invites are turned off.".into()
        } else {
            "Open. Turn this off unless someone is actively helping you remotely.".into()
        },
        secured: ra_off,
        needs_admin: true,
        can_fix: true,
        can_revert: true,
    });

    let rdp_off = reg_read_dword(
        HKEY_LOCAL_MACHINE,
        r"SYSTEM\CurrentControlSet\Control\Terminal Server",
        "fDenyTSConnections",
    )
    .is_none_or(|v| v != 0);
    checks.push(SecurityCheck {
        id: CheckId::RemoteDesktopOff,
        pillar: Pillar::NetworkUpdates,
        title: "Close Remote Desktop door".into(),
        detail: if rdp_off {
            "Closed. Remote Desktop access to this PC is blocked.".into()
        } else if remote {
            "Open (you are currently connected remotely, so Serra left it alone).".into()
        } else {
            "Open. Remote Desktop is a top target for attackers and should stay closed.".into()
        },
        secured: rdp_off,
        needs_admin: true,
        can_fix: !remote,
        can_revert: true,
    });

    let smb1_off = smb1_disabled();
    checks.push(SecurityCheck {
        id: CheckId::Smb1Off,
        pillar: Pillar::NetworkUpdates,
        title: "Block outdated SMBv1 file sharing".into(),
        detail: if smb1_off {
            "Blocked. The old WannaCry network sharing door is closed.".into()
        } else {
            "Open. Old insecure Windows file sharing is still enabled.".into()
        },
        secured: smb1_off,
        needs_admin: true,
        can_fix: true,
        can_revert: false,
    });

    AuditReport {
        checks,
        is_admin: elevated,
        is_remote_session: remote,
        browser_profiles: browsers,
        wallet_folders: wallets,
    }
}

/// Applies a single security hardening fix directly (assumes required permissions).
pub fn apply_fix_direct(id: CheckId) -> Result<String> {
    match id {
        CheckId::LsaProtection => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                "RunAsPPL",
                1,
            )?;
            Ok("Locked Windows password memory (takes full effect after next restart).".into())
        }
        CheckId::WdigestOff => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest",
                "UseLogonCredential",
                0,
            )?;
            Ok("Disabled plain-text password caching.".into())
        }
        CheckId::SafeBrowserExtensions => {
            bail!("Remove individual risky browser add-ons from the list below.")
        }
        CheckId::HideExtensionsOff => {
            reg_set_dword(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "HideFileExt",
                0,
            )?;
            Ok("Real file endings are now shown in File Explorer.".into())
        }
        CheckId::ScriptHostOff => {
            reg_set_dword(
                r"HKCU\Software\Microsoft\Windows Script Host\Settings",
                "Enabled",
                0,
            )?;
            Ok("Blocked one-click Windows script files (.vbs, .js, .wsf).".into())
        }
        CheckId::PowerShellRestricted => {
            reg_set_string(
                r"HKCU\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
                "ExecutionPolicy",
                "RemoteSigned",
            )?;
            Ok("Blocked unsigned downloaded PowerShell scripts.".into())
        }
        CheckId::UacStrict => {
            let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            reg_set_dword(key, "EnableLUA", 1)?;
            reg_set_dword(key, "ConsentPromptBehaviorAdmin", 2)?;
            reg_set_dword(key, "PromptOnSecureDesktop", 1)?;
            Ok("Set Windows to always ask on a secure screen before admin changes.".into())
        }
        CheckId::SmartScreenOn => {
            reg_set_string(
                r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
                "SmartScreenEnabled",
                "RequireAdmin",
            )?;
            let _ = reg_set_dword(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\AppHost",
                "EnableWebContentEvaluation",
                1,
            );
            Ok("Enabled Windows SmartScreen download protection.".into())
        }
        CheckId::UsbAutorunOff => {
            reg_set_dword(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                "NoDriveTypeAutoRun",
                255,
            )?;
            Ok("Blocked automatic USB drive launches.".into())
        }
        CheckId::ControlledFolderAccess => {
            let status = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Set-MpPreference -EnableControlledFolderAccess Enabled",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()?;
            ensure!(
                status.success(),
                "Could not enable Windows Ransomware Folder Lock (Defender may be managed or need Administrator)."
            );
            Ok("Enabled Windows Ransomware Folder Lock.".into())
        }
        CheckId::FirewallOn => {
            let out = platform::system("netsh.exe")?
                .args(["advfirewall", "set", "allprofiles", "state", "on"])
                .output()?;
            ensure!(
                out.status.success(),
                "Could not enable Windows Firewall on all profiles."
            );
            Ok("Enabled Windows Firewall across all network profiles.".into())
        }
        CheckId::RemoteAssistanceOff => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance",
                "fAllowToGetHelp",
                0,
            )?;
            Ok("Closed Windows Remote Assistance.".into())
        }
        CheckId::RemoteDesktopOff => {
            ensure!(
                !is_remote_session(),
                "Skipping Remote Desktop lock because you are currently using a remote session."
            );
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
                1,
            )?;
            Ok("Closed Windows Remote Desktop.".into())
        }
        CheckId::Smb1Off => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters",
                "SMB1",
                0,
            )?;
            let _ = reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10",
                "Start",
                4,
            );
            Ok("Disabled outdated SMBv1 file sharing.".into())
        }
    }
}

/// Safely reverts a hardening change back to standard Windows defaults.
pub fn revert_fix_direct(id: CheckId) -> Result<String> {
    match id {
        CheckId::LsaProtection => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa",
                "RunAsPPL",
                0,
            )?;
            Ok("Reverted Windows password memory lock.".into())
        }
        CheckId::HideExtensionsOff => {
            reg_set_dword(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced",
                "HideFileExt",
                1,
            )?;
            Ok("Reverted File Explorer file endings setting.".into())
        }
        CheckId::ScriptHostOff => {
            reg_delete_value(
                r"HKCU\Software\Microsoft\Windows Script Host\Settings",
                "Enabled",
            )?;
            Ok("Re-enabled Windows Script Host.".into())
        }
        CheckId::PowerShellRestricted => {
            reg_delete_value(
                r"HKCU\SOFTWARE\Microsoft\PowerShell\1\ShellIds\Microsoft.PowerShell",
                "ExecutionPolicy",
            )?;
            Ok("Restored default PowerShell script setting.".into())
        }
        CheckId::UacStrict => {
            let key = r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
            reg_set_dword(key, "ConsentPromptBehaviorAdmin", 5)?;
            reg_set_dword(key, "PromptOnSecureDesktop", 1)?;
            Ok("Restored standard Windows admin approval prompt.".into())
        }
        CheckId::UsbAutorunOff => {
            reg_delete_value(
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer",
                "NoDriveTypeAutoRun",
            )?;
            Ok("Restored default USB AutoRun setting.".into())
        }
        CheckId::ControlledFolderAccess => {
            let status = Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-ExecutionPolicy",
                    "Bypass",
                    "-Command",
                    "Set-MpPreference -EnableControlledFolderAccess Disabled",
                ])
                .creation_flags(CREATE_NO_WINDOW)
                .status()?;
            ensure!(
                status.success(),
                "Could not turn off Windows Ransomware Folder Lock."
            );
            Ok("Turned off Windows Ransomware Folder Lock.".into())
        }
        CheckId::RemoteAssistanceOff => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance",
                "fAllowToGetHelp",
                1,
            )?;
            Ok("Re-enabled Windows Remote Assistance.".into())
        }
        CheckId::RemoteDesktopOff => {
            reg_set_dword(
                r"HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server",
                "fDenyTSConnections",
                0,
            )?;
            Ok("Re-enabled Windows Remote Desktop.".into())
        }
        _ => bail!("This protection should stay turned on for safety."),
    }
}

/// Launches the current Serra Beta executable elevated via Windows UAC to apply admin-level fixes.
fn run_elevated_cli(arg: &str) -> Result<()> {
    let exe = std::env::current_exe()?;
    let exe_escaped = exe.display().to_string().replace('\'', "''");
    let arg_escaped = arg.replace('\'', "''");
    let script = format!(
        "$p = Start-Process -FilePath '{exe_escaped}' -ArgumentList '{arg_escaped}' -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
    );
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    ensure!(
        out.status.success(),
        "Administrator approval was cancelled or failed."
    );
    Ok(())
}

/// Applies one hardening check, automatically elevating through Windows UAC if required.
pub fn apply_fix(id: CheckId) -> Result<String> {
    if id.needs_admin() && !is_elevated() {
        run_elevated_cli(&format!("--harden {}", id.cli_key()))?;
        return Ok("Applied protection with Administrator approval.".into());
    }
    apply_fix_direct(id)
}

/// Reverts one hardening check, automatically elevating through Windows UAC if required.
pub fn revert_fix(id: CheckId) -> Result<String> {
    if id.needs_admin() && !is_elevated() {
        run_elevated_cli(&format!("--unharden {}", id.cli_key()))?;
        return Ok("Reverted setting with Administrator approval.".into());
    }
    revert_fix_direct(id)
}

/// Applies a batch of hardening fixes (user-level directly + admin-level in one single UAC prompt).
pub fn apply_fixes(ids: &[CheckId]) -> Result<String> {
    if ids.is_empty() {
        return Ok("Everything is already locked down.".into());
    }
    let mut done = 0usize;
    let mut admin_keys = Vec::new();
    for &id in ids {
        if !id.can_auto_fix() {
            continue;
        }
        if id.needs_admin() && !is_elevated() {
            admin_keys.push(id.cli_key());
        } else if apply_fix_direct(id).is_ok() {
            done += 1;
        }
    }
    if !admin_keys.is_empty() {
        let joined = admin_keys.join(",");
        run_elevated_cli(&format!("--harden {joined}"))?;
        done += admin_keys.len();
    }
    Ok(format!("Secured {done} Windows protection(s)."))
}

/// Checks for outdated desktop applications using Windows built-in `winget`.
pub fn check_outdated_apps() -> Result<Vec<OutdatedApp>> {
    let out = Command::new("winget.exe")
        .args([
            "upgrade",
            "--accept-source-agreements",
            "--disable-interactivity",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let out = match out {
        Ok(o) => o,
        Err(_) => bail!("Windows App Installer (winget) is not installed on this PC."),
    };
    let text = String::from_utf8_lossy(&out.stdout);
    Ok(parse_winget_upgrades(&text))
}

pub fn update_single_app(id: &str) -> Result<String> {
    let clean = id.trim();
    ensure!(!clean.is_empty(), "Missing app identifier.");
    let out = Command::new("winget.exe")
        .args([
            "upgrade",
            "--id",
            clean,
            "--exact",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    ensure!(
        out.status.success(),
        "Could not update {clean} automatically."
    );
    Ok(format!("Updated {clean}."))
}

pub fn update_all_apps() -> Result<String> {
    let out = Command::new("winget.exe")
        .args([
            "upgrade",
            "--all",
            "--silent",
            "--accept-package-agreements",
            "--accept-source-agreements",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    ensure!(
        out.status.success(),
        "Some apps could not update automatically (close open browsers and try again)."
    );
    Ok("Finished updating outdated apps.".into())
}

/// Parses standard fixed-width `winget upgrade` table output into structured entries.
pub fn parse_winget_upgrades(output: &str) -> Vec<OutdatedApp> {
    let lines: Vec<&str> = output.lines().collect();
    let mut sep_idx = None;
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim();
        if trimmed.len() >= 20 && trimmed.chars().all(|c| c == '-') {
            sep_idx = Some(i);
            break;
        }
    }
    let Some(sep) = sep_idx else {
        return Vec::new();
    };
    let mut apps = Vec::new();
    for line in &lines[(sep + 1)..] {
        let t = line.trim();
        if t.is_empty()
            || t.contains("upgrades available")
            || t.contains("upgrade available")
            || t.starts_with("The following")
        {
            continue;
        }
        let cols: Vec<&str> = t.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        // Last column is usually source ("winget"), or version if source is omitted
        let has_source = cols
            .last()
            .is_some_and(|s| s.eq_ignore_ascii_case("winget") || s.eq_ignore_ascii_case("msstore"));
        let end = if has_source {
            cols.len() - 1
        } else {
            cols.len()
        };
        if end < 4 {
            continue;
        }
        let available = cols[end - 1].to_string();
        let current = cols[end - 2].to_string();
        let id = cols[end - 3].to_string();
        let name = cols[..(end - 3)].join(" ");
        if !id.contains('.') && !id.chars().all(|c| c.is_ascii_alphanumeric()) {
            continue;
        }
        if !name.is_empty() {
            apps.push(OutdatedApp {
                name,
                id,
                current,
                available,
            });
        }
    }
    apps
}

/// Known credential-dumping and shadow-copy-destroying executables watched by Serra Beta's
/// live Credential & Ransomware Shield.
pub const DANGEROUS_TOOL_NAMES: &[&str] = &[
    "mimikatz.exe",
    "lazagne.exe",
    "nanodump.exe",
    "pypykatz.exe",
    "rubeus.exe",
    "sharpchrome.exe",
    "sharpdpapi.exe",
    "hackbrowserdata.exe",
    "webbrowserpassview.exe",
    "chromepass.exe",
];

pub fn is_known_stealer_tool(exe_name: &str) -> bool {
    let lower = exe_name.to_ascii_lowercase();
    DANGEROUS_TOOL_NAMES.iter().any(|&t| t == lower)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_winget_upgrade_table() {
        let sample = "\
Name                  Id                         Version    Available  Source
-----------------------------------------------------------------------------
Google Chrome         Google.Chrome              130.0.1    131.0.2    winget
7-Zip 24.08 (x64)     7zip.7zip                  24.08      24.09      winget
2 upgrades available.
";
        let apps = parse_winget_upgrades(sample);
        assert_eq!(apps.len(), 2);
        assert_eq!(apps[0].name, "Google Chrome");
        assert_eq!(apps[0].id, "Google.Chrome");
        assert_eq!(apps[0].current, "130.0.1");
        assert_eq!(apps[0].available, "131.0.2");
        assert_eq!(apps[1].id, "7zip.7zip");
    }

    #[test]
    fn cli_key_roundtrips_for_all_checks() {
        let all = [
            CheckId::LsaProtection,
            CheckId::WdigestOff,
            CheckId::SafeBrowserExtensions,
            CheckId::HideExtensionsOff,
            CheckId::ScriptHostOff,
            CheckId::PowerShellRestricted,
            CheckId::UacStrict,
            CheckId::SmartScreenOn,
            CheckId::UsbAutorunOff,
            CheckId::ControlledFolderAccess,
            CheckId::FirewallOn,
            CheckId::RemoteAssistanceOff,
            CheckId::RemoteDesktopOff,
            CheckId::Smb1Off,
        ];
        for id in all {
            assert_eq!(CheckId::from_cli_key(id.cli_key()), Some(id));
        }
    }

    #[test]
    fn detects_known_credential_stealer_tools() {
        assert!(is_known_stealer_tool("mimikatz.exe"));
        assert!(is_known_stealer_tool("LaZagne.EXE"));
        assert!(is_known_stealer_tool("HackBrowserData.exe"));
        assert!(!is_known_stealer_tool("chrome.exe"));
        assert!(!is_known_stealer_tool("Serra.exe"));
    }
}
