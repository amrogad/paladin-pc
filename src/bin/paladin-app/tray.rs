use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;

use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};
use windows_sys::Win32::Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWA_CLOAK};
use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, IsWindowVisible, SetForegroundWindow, ShowWindow, ShowWindowAsync, SW_HIDE, SW_SHOWNORMAL};

thread_local! {
    /// The icon by the clock. It lives on the window's thread, where the tray's own messages arrive,
    /// so Quit can remove it before the process ends.
    static ICON: std::cell::RefCell<Option<TrayIcon>> = const { std::cell::RefCell::new(None) };
}

/// The tray icon's own window, which notifications are sent through.
static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);

/// Windows shows Paladin's name and icon on its notifications from this ID, and a click on one opens Paladin
/// through the paladin: link. Both live in the account's own registry, set each time the window starts.
const APP_ID: &str = "amrogad.Paladin";

pub fn register_notifications() -> std::io::Result<()> {
    use winreg::{enums::HKEY_CURRENT_USER, RegKey};
    let icon = std::env::var_os("LOCALAPPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir).join("Paladin").join("icon.png");
    let png = include_bytes!("../../../assets/icon.png");
    if std::fs::read(&icon).ok().as_deref() != Some(&png[..]) {
        std::fs::create_dir_all(icon.parent().unwrap_or(&icon))?;
        std::fs::write(&icon, png)?;
    }
    let (classes, _) = RegKey::predef(HKEY_CURRENT_USER).create_subkey(r"Software\Classes")?;
    let (id, _) = classes.create_subkey(format!(r"AppUserModelId\{APP_ID}"))?;
    id.set_value("DisplayName", &"Paladin")?;
    id.set_value("IconUri", &icon.display().to_string())?;
    let (link, _) = classes.create_subkey("paladin")?;
    link.set_value("", &"URL:Paladin")?;
    link.set_value("URL Protocol", &"")?;
    // The link only ever opens the window: nothing from it is passed on.
    let (open, _) = link.create_subkey(r"shell\open\command")?;
    open.set_value("", &format!("\"{}\" --open", std::env::current_exe()?.display()))?;
    Ok(())
}

/// Shows a notification: the first line of `text` as its title, the rest below it. Clicking it opens Paladin.
pub fn notify(text: &str) -> bool {
    toast(text).is_ok() || balloon(text)
}

fn toast(text: &str) -> windows::core::Result<()> {
    use windows::core::HSTRING;
    use windows::Data::Xml::Dom::XmlDocument;
    use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
    let esc = |s: &str| s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;");
    let (title, body) = text.split_once('\n').unwrap_or((text, ""));
    let body = if body.trim().is_empty() { String::new() } else { format!("<text>{}</text>", esc(body.trim())) };
    let xml = format!(
        r#"<toast launch="paladin:open" activationType="protocol"><visual><binding template="ToastGeneric"><text>{}</text>{body}</binding></visual></toast>"#,
        esc(title.trim())
    );
    let doc = XmlDocument::new()?;
    doc.LoadXml(&HSTRING::from(xml))?;
    let toast = ToastNotification::CreateToastNotification(&doc)?;
    ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?.Show(&toast)
}

/// The tray's own balloon, for when Windows' notifications can't be reached. The tray library numbers its
/// icons itself, so the first few numbers are tried until Windows takes one.
fn balloon(text: &str) -> bool {
    use windows_sys::Win32::UI::Shell::{Shell_NotifyIconW, NIF_INFO, NIIF_NONE, NIM_MODIFY, NOTIFYICONDATAW};
    let hwnd = TRAY_HWND.load(Ordering::Relaxed);
    if hwnd == 0 {
        return false;
    }
    let (title, body) = text.split_once('\n').unwrap_or((text, ""));
    let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
    nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
    nid.hWnd = hwnd as HWND;
    nid.uFlags = NIF_INFO;
    nid.dwInfoFlags = NIIF_NONE;
    for (dst, src) in nid.szInfoTitle.iter_mut().zip(title.trim().encode_utf16().take(63)) {
        *dst = src;
    }
    for (dst, src) in nid.szInfo.iter_mut().zip(if body.trim().is_empty() { title } else { body }.trim().encode_utf16().take(255)) {
        *dst = src;
    }
    (1..=16).any(|id| {
        nid.uID = id;
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &nid) != 0 }
    })
}

pub struct Tray {
    hwnd: isize,
    quitting: Arc<AtomicBool>,
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

fn show_window(hwnd: isize) {
    // Called from the tray's own message handling, so it talks to Windows directly: a hidden egui window
    // doesn't run its frame loop, so it can't act on a request to show itself.
    cloak(hwnd, false);
    unsafe {
        ShowWindow(hwnd as HWND, SW_SHOWNORMAL);
        SetForegroundWindow(hwnd as HWND);
    }
}

/// When Paladin's window is already running (maybe hidden by the clock), brings it up and returns true.
pub fn show_running(show: bool) -> bool {
    unsafe {
        // Held for the life of the process; Windows frees it on exit.
        CreateMutexW(std::ptr::null(), 0, wide("Local\\PaladinWindow").as_ptr());
        if GetLastError() != ERROR_ALREADY_EXISTS {
            return false;
        }
        let hwnd = FindWindowW(std::ptr::null(), wide("Paladin").as_ptr());
        if show && !hwnd.is_null() {
            show_window(hwnd as isize);
        }
        true
    }
}

impl Tray {
    pub fn new(cc: &eframe::CreationContext) -> Option<Tray> {
        let hwnd = match cc.window_handle().ok()?.as_raw() {
            RawWindowHandle::Win32(h) => h.hwnd.get(),
            _ => return None,
        };
        let open = MenuItem::new("Open Paladin", true, None);
        let quit = MenuItem::new("Quit (protection stays on)", true, None);
        let menu = Menu::new();
        menu.append(&open).ok()?;
        menu.append(&quit).ok()?;
        let icon = Icon::from_rgba(include_bytes!("../../../assets/icon64.rgba").to_vec(), 64, 64).ok()?;
        let tray = TrayIconBuilder::new()
            .with_icon(icon)
            .with_tooltip("Paladin")
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .build()
            .ok()?;
        let quitting = Arc::new(AtomicBool::new(false));
        let repaint = cc.egui_ctx.clone();
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
                show_window(hwnd);
                repaint.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
                repaint.request_repaint();
            }
        }));
        let (open_id, quit_id, flag, ctx) = (open.id().clone(), quit.id().clone(), quitting.clone(), cc.egui_ctx.clone());
        MenuEvent::set_event_handler(Some(move |e: MenuEvent| {
            if e.id == open_id {
                show_window(hwnd);
                ctx.send_viewport_cmd(eframe::egui::ViewportCommand::Visible(true));
                ctx.request_repaint();
            } else if e.id == quit_id {
                // A hidden window doesn't run its frames, so asking it to close would mean showing it first,
                // which flashed it on screen. The window holds nothing to save, so the process just ends.
                flag.store(true, Ordering::Relaxed);
                ICON.with(|i| i.borrow_mut().take());
                std::process::exit(0);
            }
        }));
        TRAY_HWND.store(tray.window_handle() as isize, Ordering::Relaxed);
        ICON.with(|i| *i.borrow_mut() = Some(tray));
        Some(Tray { hwnd, quitting })
    }

    pub fn hide(&self) {
        hide_hwnd(self.hwnd);
    }

    pub fn quitting(&self) -> bool {
        self.quitting.load(Ordering::Relaxed)
    }
}

pub fn hide_hwnd(hwnd: isize) {
    unsafe {
        ShowWindow(hwnd as HWND, SW_HIDE);
    }
}

pub fn hwnd_of(w: &impl HasWindowHandle) -> Option<isize> {
    match w.window_handle().ok()?.as_raw() {
        RawWindowHandle::Win32(w) => Some(w.hwnd.get()),
        _ => None,
    }
}

/// eframe shows the window after its first frame whatever it was asked, so at sign-in it starts cloaked
/// (Windows doesn't draw it), and once eframe has shown it, it's hidden and uncloaked: nothing flashes.
pub fn start_hidden(hwnd: isize) {
    cloak(hwnd, true);
    // From another thread, and without waiting on the window's own thread, which can be held up drawing.
    std::thread::spawn(move || {
        let visible = || unsafe { IsWindowVisible(hwnd as HWND) } != 0;
        let wait = |want: bool| {
            for _ in 0..400 {
                if visible() == want {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            false
        };
        wait(true);
        unsafe { ShowWindowAsync(hwnd as HWND, SW_HIDE) };
        if wait(false) {
            cloak(hwnd, false);
        }
    });
}

fn cloak(hwnd: isize, on: bool) {
    let v: i32 = on as i32;
    unsafe {
        DwmSetWindowAttribute(hwnd as HWND, DWMWA_CLOAK as u32, &v as *const i32 as *const _, 4);
    }
}

/// Hides the window this frame belongs to at sign-in, then makes it a normal window again for when it's opened.
pub fn hide_frame(frame: &eframe::Frame) {
    if let Some(h) = hwnd_of(frame) {
        hide_hwnd(h);
    }
}
