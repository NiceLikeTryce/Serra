use anyhow::{bail, ensure, Result};
use std::{
    ffi::OsString,
    fs, io,
    os::windows::{ffi::OsStringExt, fs::MetadataExt, process::CommandExt},
    path::PathBuf,
    process::Command,
    ptr,
};
use windows_sys::{
    core::GUID,
    Win32::{
        Foundation::{CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE},
        Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives},
        System::{
            Com::CoTaskMemFree, SystemInformation::GetSystemDirectoryW, Threading::CreateMutexW,
        },
        UI::Shell::*,
    },
};

pub fn known(id: &GUID) -> Result<PathBuf> {
    unsafe {
        let mut out = ptr::null_mut();
        let hr = SHGetKnownFolderPath(id, 0, ptr::null_mut(), &mut out);
        ensure!(hr >= 0, "Windows folder unavailable ({hr:#x})");
        let mut n = 0;
        while *out.add(n) != 0 {
            n += 1;
        }
        let path = OsString::from_wide(std::slice::from_raw_parts(out, n));
        CoTaskMemFree(out.cast());
        Ok(path.into())
    }
}
pub fn data() -> Result<PathBuf> {
    let p = known(&FOLDERID_LocalAppData)?.join("Serra");
    fs::create_dir_all(&p)?;
    Ok(p)
}
pub fn ingress() -> Vec<PathBuf> {
    [&FOLDERID_Downloads, &FOLDERID_Desktop, &FOLDERID_Startup]
        .into_iter()
        .filter_map(|id| known(id).ok())
        .chain(Some(std::env::temp_dir()))
        .filter(|p| p.is_dir())
        .collect()
}
pub fn quick() -> Vec<PathBuf> {
    let mut p = ingress();
    if let Ok(x) = known(&FOLDERID_CommonStartup) {
        if x.is_dir() {
            p.push(x)
        }
    }
    p
}
pub fn drives() -> Vec<PathBuf> {
    local_drives(false)
}
pub fn download_drives() -> Vec<PathBuf> {
    local_drives(true)
}
pub fn download_folders() -> Vec<PathBuf> {
    known(&FOLDERID_Downloads)
        .ok()
        .into_iter()
        .filter(|p| p.is_dir())
        .collect()
}
pub fn startup_folder() -> Option<PathBuf> {
    known(&FOLDERID_Startup).ok().filter(|p| p.is_dir())
}
pub fn personal_folders() -> Vec<PathBuf> {
    [&FOLDERID_Documents, &FOLDERID_Pictures, &FOLDERID_Desktop]
        .into_iter()
        .filter_map(|id| known(id).ok())
        .filter(|p| p.is_dir())
        .collect()
}
pub fn removable_drives() -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let s = format!("{}:\\", char::from(b'A' + i));
            let u = wide(&s);
            let t = unsafe { GetDriveTypeW(u.as_ptr()) };
            let p = PathBuf::from(s);
            (t == 2 && p.is_dir()).then_some(p)
        })
        .collect()
}
fn local_drives(removable: bool) -> Vec<PathBuf> {
    let mask = unsafe { GetLogicalDrives() };
    (0..26)
        .filter(|i| mask & (1 << i) != 0)
        .filter_map(|i| {
            let s = format!("{}:\\", char::from(b'A' + i));
            let u = wide(&s);
            let t = unsafe { GetDriveTypeW(u.as_ptr()) };
            let p = PathBuf::from(s);
            (t == 3 || (removable && t == 2 && p.is_dir())).then_some(p)
        })
        .collect()
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
pub fn system(tool: &str) -> Result<Command> {
    let mut buf = [0u16; 1024];
    let n = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    ensure!(
        n > 0 && n < buf.len(),
        "Windows system directory unavailable"
    );
    let root = PathBuf::from(OsString::from_wide(&buf[..n]));
    let mut c = Command::new(root.join(tool));
    c.creation_flags(0x08000000);
    Ok(c)
}
pub fn reparse(m: &fs::Metadata) -> bool {
    m.file_attributes() & 0x400 != 0
}
pub fn autostart(cfg: &crate::store::Config) -> Result<()> {
    let mut c = system("reg.exe")?;
    let key = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run";
    if let Some(args) = cfg.startup.arguments(
        cfg.auto
            || cfg.realtime
            || cfg.live_monitor
            || cfg.network_monitor
            || cfg.usb_guard
            || cfg.scan_schedule != crate::store::ScanSchedule::Off,
    ) {
        let exe = std::env::current_exe()?;
        c.args(["add", key, "/v", "SerraMonitor", "/t", "REG_SZ", "/d"])
            .arg(format!("\"{}\"{}", exe.display(), args))
            .arg("/f");
    } else {
        if !system("reg.exe")?
            .args(["query", key, "/v", "SerraMonitor"])
            .output()?
            .status
            .success()
        {
            return Ok(());
        }
        c.args(["delete", key, "/v", "SerraMonitor", "/f"]);
    }
    let r = c.output()?;
    ensure!(
        r.status.success(),
        "Windows could not change sign-in protection"
    );
    Ok(())
}
pub fn launch_watch() -> Result<()> {
    Command::new(std::env::current_exe()?)
        .arg("--watch")
        .creation_flags(0x08000000)
        .spawn()?;
    Ok(())
}
pub struct Instance(HANDLE);
impl Instance {
    pub fn monitor_name(root: &std::path::Path) -> String {
        use sha2::{Digest, Sha256};
        format!(
            "Monitor.{:x}",
            Sha256::digest(root.to_string_lossy().as_bytes())
        )
    }
    pub fn present(name: &str) -> bool {
        use windows_sys::Win32::System::Threading::{OpenMutexW, SYNCHRONIZATION_SYNCHRONIZE};
        unsafe {
            let h = OpenMutexW(
                SYNCHRONIZATION_SYNCHRONIZE,
                0,
                wide(&format!("Local\\Serra.{name}.v1")).as_ptr(),
            );
            if h.is_null() {
                return false;
            }
            CloseHandle(h);
            true
        }
    }
    pub fn lock(name: &str) -> Result<Option<Self>> {
        unsafe {
            let h = CreateMutexW(
                ptr::null(),
                0,
                wide(&format!("Local\\Serra.{name}.v1")).as_ptr(),
            );
            if h.is_null() {
                bail!(io::Error::last_os_error())
            }
            if GetLastError() == ERROR_ALREADY_EXISTS {
                CloseHandle(h);
                Ok(None)
            } else {
                Ok(Some(Self(h)))
            }
        }
    }
}
impl Drop for Instance {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

#[derive(Default)]
pub struct WindowCorners {
    hit_test_scale: Option<usize>,
    icon_applied: bool,
    last: Option<(i32, i32, i32, bool)>,
}
impl WindowCorners {
    pub fn apply(&mut self, scale: f32) {
        use windows_sys::Win32::{
            Foundation::RECT,
            Graphics::Gdi::*,
            System::LibraryLoader::GetModuleHandleW,
            UI::{Shell::SetWindowSubclass, WindowsAndMessaging::*},
        };
        unsafe {
            let window = FindWindowW(ptr::null(), wide("Serra").as_ptr());
            let mut owner = 0;
            if window.is_null()
                || GetWindowThreadProcessId(window, &mut owner) == 0
                || owner != std::process::id()
                || IsIconic(window) != 0
            {
                return;
            }
            if !self.icon_applied {
                let instance = GetModuleHandleW(ptr::null());
                let res_id = ptr::without_provenance::<u16>(1);
                let sm_w = GetSystemMetrics(SM_CXSMICON).max(16);
                let sm_h = GetSystemMetrics(SM_CYSMICON).max(16);
                let lg_w = GetSystemMetrics(SM_CXICON).max(32);
                let lg_h = GetSystemMetrics(SM_CYICON).max(32);
                let small = LoadImageW(instance, res_id, IMAGE_ICON, sm_w, sm_h, LR_DEFAULTCOLOR);
                let big = LoadImageW(instance, res_id, IMAGE_ICON, lg_w, lg_h, LR_DEFAULTCOLOR);
                if !small.is_null() {
                    SendMessageW(window, WM_SETICON, ICON_SMALL as usize, small as isize);
                }
                if !big.is_null() {
                    SendMessageW(window, WM_SETICON, ICON_BIG as usize, big as isize);
                }
                self.icon_applied = true;
            }
            let scale_bits = scale.to_bits() as usize;
            if self.hit_test_scale != Some(scale_bits)
                && SetWindowSubclass(window, Some(frame_hit_test), 1, scale_bits) != 0
            {
                self.hit_test_scale = Some(scale_bits);
            }
            let mut r: RECT = std::mem::zeroed();
            if GetWindowRect(window, &mut r) == 0 {
                return;
            }
            let (w, h) = (r.right - r.left, r.bottom - r.top);
            let diam = (32. * scale).round() as i32;
            let maximized = IsZoomed(window) != 0;
            let shape = (w, h, diam, maximized);
            if self.last == Some(shape) {
                return;
            }
            let region = if maximized {
                ptr::null_mut()
            } else {
                let r = CreateRoundRectRgn(0, 0, w + 1, h + 1, diam, diam);
                if r.is_null() {
                    return;
                }
                r
            };
            // Windows takes ownership of the region only on success.
            if SetWindowRgn(window, region, 1) != 0 {
                self.last = Some(shape)
            } else if !region.is_null() {
                DeleteObject(region);
            }
        }
    }
}

unsafe extern "system" fn frame_hit_test(
    window: windows_sys::Win32::Foundation::HWND,
    message: u32,
    wparam: usize,
    lparam: isize,
    id: usize,
    scale_bits: usize,
) -> isize {
    use windows_sys::Win32::{
        Foundation::{POINT, RECT},
        Graphics::Gdi::ScreenToClient,
        UI::{
            Shell::{DefSubclassProc, RemoveWindowSubclass},
            WindowsAndMessaging::*,
        },
    };
    if message == WM_NCHITTEST {
        let mut point = POINT {
            x: lparam as i16 as i32,
            y: (lparam >> 16) as i16 as i32,
        };
        let mut rect: RECT = std::mem::zeroed();
        if ScreenToClient(window, &mut point) != 0 && GetClientRect(window, &mut rect) != 0 {
            let scale = f32::from_bits(scale_bits as u32);
            let pixels = |n: f32| (n * scale).round() as i32;
            if IsZoomed(window) == 0 {
                let grip = pixels(5.);
                let right = point.x >= rect.right - grip;
                let top = point.y < grip;
                let bottom = point.y >= rect.bottom - grip;
                let edge = match (point.x < grip, right, top, bottom) {
                    (true, _, true, _) => HTTOPLEFT,
                    (_, true, true, _) => HTTOPRIGHT,
                    (true, _, _, true) => HTBOTTOMLEFT,
                    (_, true, _, true) => HTBOTTOMRIGHT,
                    (true, _, _, _) => HTLEFT,
                    (_, true, _, _) => HTRIGHT,
                    (_, _, true, _) => HTTOP,
                    (_, _, _, true) => HTBOTTOM,
                    _ => HTCLIENT,
                };
                if edge != HTCLIENT {
                    return edge as isize;
                }
            }
            if point.y < pixels(crate::design::TITLE_HEIGHT)
                && point.x < rect.right - pixels(crate::design::TITLE_CONTROLS)
            {
                let (nav_l, nav_r) = crate::design::nav_pill_bounds();
                let in_nav = nav_r > nav_l
                    && point.x >= pixels(nav_l)
                    && point.x <= pixels(nav_r)
                    && point.y >= pixels(8.)
                    && point.y <= pixels(crate::design::TITLE_HEIGHT - 8.);
                if !in_nav {
                    return HTCAPTION as isize;
                }
            }
            return HTCLIENT as isize;
        }
    }
    if message == WM_NCDESTROY {
        RemoveWindowSubclass(window, Some(frame_hit_test), id);
    }
    DefSubclassProc(window, message, wparam, lparam)
}
