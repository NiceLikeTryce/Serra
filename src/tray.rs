use std::{
    mem,
    os::windows::process::CommandExt,
    process::Command,
    ptr,
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    thread,
};
use windows_sys::Win32::{
    Foundation::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

static WINDOW: AtomicUsize = AtomicUsize::new(0);
static SILENT: AtomicBool = AtomicBool::new(false);

pub fn set_silent(on: bool) {
    SILENT.store(on, Ordering::Relaxed);
}
const INTERACT: u32 = WM_APP + 1;
const ALERT: u32 = WM_APP + 2;
const SCAN_DONE: u32 = WM_APP + 3;
const MENU_OPEN: usize = 1001;
const MENU_QUICK_SCAN: usize = 1002;
const MENU_TOGGLE_RCE: usize = 1003;
const MENU_TOGGLE_PAUSE: usize = 1004;
const MENU_QUIT: usize = 1005;
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}
fn text<const N: usize>(s: &str) -> [u16; N] {
    let mut b = [0; N];
    for (c, v) in b.iter_mut().take(N - 1).zip(s.encode_utf16()) {
        *c = v
    }
    b
}
unsafe fn entry(h: HWND) -> NOTIFYICONDATAW {
    let mut n: NOTIFYICONDATAW = mem::zeroed();
    n.cbSize = mem::size_of_val(&n) as u32;
    n.hWnd = h;
    n.uID = 1;
    n
}
unsafe fn load_tray_icon() -> HICON {
    let instance = GetModuleHandleW(ptr::null());
    let resource_id = ptr::without_provenance::<u16>(1);
    let w = GetSystemMetrics(SM_CXSMICON).max(16);
    let h = GetSystemMetrics(SM_CYSMICON).max(16);
    let icon = LoadImageW(instance, resource_id, IMAGE_ICON, w, h, LR_DEFAULTCOLOR) as HICON;
    if !icon.is_null() {
        return icon;
    }
    let fallback = LoadIconW(instance, resource_id);
    if !fallback.is_null() {
        return fallback;
    }
    LoadIconW(ptr::null_mut(), IDI_APPLICATION)
}
unsafe fn add(h: HWND) {
    let mut n = entry(h);
    n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
    n.uCallbackMessage = INTERACT;
    n.hIcon = load_tray_icon();
    n.szTip = text("Serra · Open dashboard");
    Shell_NotifyIconW(NIM_ADD, &n);
}
unsafe fn show_menu(h: HWND) {
    let menu = CreatePopupMenu();
    if menu.is_null() {
        return;
    }
    let cfg = crate::platform::data()
        .ok()
        .and_then(|r| crate::store::Config::load(&r).ok())
        .unwrap_or_else(crate::store::Config::initial);
    let rce_flags = MF_STRING | if cfg.block_shells { MF_CHECKED } else { 0 };
    let pause_label = if cfg.is_paused() {
        "Resume Guard"
    } else {
        "Pause Guard (1 Hour)"
    };
    let _ = AppendMenuW(menu, MF_STRING, MENU_OPEN, wide("Open Serra").as_ptr());
    let _ = AppendMenuW(menu, MF_STRING, MENU_QUICK_SCAN, wide("Quick Scan").as_ptr());
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    let _ = AppendMenuW(
        menu,
        rce_flags,
        MENU_TOGGLE_RCE,
        wide("Block Command Prompt & PowerShell (RCE Guard)").as_ptr(),
    );
    let _ = AppendMenuW(menu, MF_STRING, MENU_TOGGLE_PAUSE, wide(pause_label).as_ptr());
    let _ = AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
    let _ = AppendMenuW(menu, MF_STRING, MENU_QUIT, wide("Quit").as_ptr());
    let mut pt: POINT = mem::zeroed();
    GetCursorPos(&mut pt);
    SetForegroundWindow(h);
    let cmd = TrackPopupMenuEx(
        menu,
        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
        pt.x,
        pt.y,
        h,
        ptr::null(),
    ) as usize;
    DestroyMenu(menu);
    PostMessageW(h, WM_NULL, 0, 0);
    match cmd {
        MENU_OPEN => {
            if let Ok(p) = std::env::current_exe() {
                let _ = Command::new(p).creation_flags(0x08000000).spawn();
            }
        }
        MENU_QUICK_SCAN => {
            if let Ok(root) = crate::platform::data() {
                let _ = crate::context::send_ui_request(&root, "quick", Vec::new());
            }
        }
        MENU_TOGGLE_RCE => {
            if let Ok(root) = crate::platform::data() {
                if let Ok(mut c) = crate::store::Config::load(&root) {
                    c.block_shells = !c.block_shells;
                    if c.block_shells {
                        c.exploit_guard = true;
                    }
                    let _ = c.save(&root);
                }
            }
        }
        MENU_TOGGLE_PAUSE => {
            if let Ok(root) = crate::platform::data() {
                if let Ok(mut c) = crate::store::Config::load(&root) {
                    if c.is_paused() {
                        c.paused_until = 0;
                    } else {
                        c.paused_until = crate::store::now() + 3600;
                    }
                    let _ = c.save(&root);
                }
            }
        }
        MENU_QUIT => {
            let dashboard = FindWindowW(ptr::null(), wide("Serra").as_ptr());
            if !dashboard.is_null() {
                PostMessageW(dashboard, WM_CLOSE, 0, 0);
            }
            Shell_NotifyIconW(NIM_DELETE, &entry(h));
            DestroyWindow(h);
            std::process::exit(0);
        }
        _ => {}
    }
}
unsafe extern "system" fn procedure(h: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        INTERACT if matches!(l as u32, WM_LBUTTONUP | NIN_BALLOONUSERCLICK) => {
            if let Ok(p) = std::env::current_exe() {
                let _ = Command::new(p).creation_flags(0x08000000).spawn();
            }
            0
        }
        INTERACT if matches!(l as u32, WM_RBUTTONUP | WM_CONTEXTMENU) => {
            show_menu(h);
            0
        }
        SCAN_DONE => {
            let mut n = entry(h);
            n.uFlags = NIF_INFO;
            n.dwInfoFlags = if w != 0 { NIIF_INFO } else { NIIF_WARNING };
            n.szInfoTitle = text("Serra");
            n.szInfo = text(if w != 0 {
                "Quick scan complete. Open Serra to view the report."
            } else {
                "Could not start quick scan (another scan may already be running)."
            });
            Shell_NotifyIconW(NIM_MODIFY, &n);
            0
        }
        ALERT => {
            let mut n = entry(h);
            n.uFlags = NIF_INFO;
            n.dwInfoFlags = NIIF_WARNING;
            n.szInfoTitle = text("Serra");
            n.szInfo = text(if w != 0 {
                "A threat was blocked and quarantined. Open Serra for details."
            } else {
                "A security alert needs review. Open Serra for details."
            });
            Shell_NotifyIconW(NIM_MODIFY, &n);
            0
        }
        WM_CLOSE => {
            Shell_NotifyIconW(NIM_DELETE, &entry(h));
            DestroyWindow(h);
            0
        }
        WM_DESTROY => {
            WINDOW.store(0, Ordering::Release);
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(h, msg, w, l),
    }
}
pub fn start() {
    thread::spawn(|| unsafe {
        let name = wide("Serra.TrayWindow.1");
        let instance = GetModuleHandleW(ptr::null());
        let class = WNDCLASSW {
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            lpszClassName: name.as_ptr(),
            ..mem::zeroed()
        };
        if RegisterClassW(&class) == 0 {
            return;
        }
        let h = CreateWindowExW(
            0,
            name.as_ptr(),
            name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        );
        if h.is_null() {
            return;
        }
        WINDOW.store(h as usize, Ordering::Release);
        add(h);
        let created = RegisterWindowMessageW(wide("TaskbarCreated").as_ptr());
        let mut msg: MSG = mem::zeroed();
        while GetMessageW(&mut msg, ptr::null_mut(), 0, 0) > 0 {
            if msg.message == created {
                add(h);
            }
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}
pub fn alert(isolated: bool) {
    if SILENT.load(Ordering::Relaxed) {
        return;
    }
    let h = WINDOW.load(Ordering::Acquire) as HWND;
    if !h.is_null() {
        unsafe {
            PostMessageW(h, ALERT, usize::from(isolated), 0);
        }
    }
}
pub fn close() {
    let h = WINDOW.load(Ordering::Acquire) as HWND;
    if !h.is_null() {
        unsafe {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
}
