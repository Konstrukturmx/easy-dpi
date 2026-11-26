//! Tray icon with Open / Start-Stop / Quit. Events are forwarded to a channel and wake
//! whichever loop is running (the Win32 tray loop, or eframe while the window is open).

use crossbeam_channel::Receiver;
use easy_dpi::icon;
use parking_lot::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Cmd {
    Open,
    Toggle,
    Quit,
}

static EGUI_CTX: Mutex<Option<eframe::egui::Context>> = Mutex::new(None);
static MAIN_THREAD: AtomicU32 = AtomicU32::new(0);
static QUIT: AtomicBool = AtomicBool::new(false);

/// Asks the app to quit from any thread (used by `--exit-after`).
pub fn request_quit() {
    QUIT.store(true, Ordering::Relaxed);
    wake();
}

pub fn quit_requested() -> bool {
    QUIT.load(Ordering::Relaxed)
}
pub const WM_WAKE: u32 = windows::Win32::UI::WindowsAndMessaging::WM_APP + 1;

/// Called by eframe while the window exists, so tray clicks repaint it.
pub fn set_egui_ctx(ctx: Option<eframe::egui::Context>) {
    *EGUI_CTX.lock() = ctx;
}

pub fn remember_main_thread() {
    MAIN_THREAD.store(unsafe { windows::Win32::System::Threading::GetCurrentThreadId() }, Ordering::Relaxed);
}

/// Wakes the window (if open) and the main thread's message loop.
pub fn wake() {
    if let Some(ctx) = EGUI_CTX.lock().as_ref() {
        ctx.request_repaint();
    }
    let tid = MAIN_THREAD.load(Ordering::Relaxed);
    if tid != 0 {
        use windows::Win32::Foundation::{LPARAM, WPARAM};
        let _ = unsafe { windows::Win32::UI::WindowsAndMessaging::PostThreadMessageW(tid, WM_WAKE, WPARAM(0), LPARAM(0)) };
    }
}

fn icon_for(running: bool) -> Option<Icon> {
    Icon::from_rgba(icon::rgba(32, running), 32, 32).ok()
}

pub struct Tray {
    icon: TrayIcon,
    toggle: MenuItem,
    pub rx: Receiver<Cmd>,
}

impl Tray {
    pub fn new() -> Result<Self, String> {
        let (tx, rx) = crossbeam_channel::unbounded();
        let open = MenuItem::new("Open", true, None);
        let toggle = MenuItem::new("Start", true, None);
        let quit = MenuItem::new("Quit", true, None);
        let menu = Menu::new();
        menu.append_items(&[&open, &toggle, &PredefinedMenuItem::separator(), &quit]).map_err(|e| e.to_string())?;

        let (open_id, toggle_id, quit_id) = (open.id().clone(), toggle.id().clone(), quit.id().clone());
        let mtx = tx.clone();
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
            let cmd = if e.id == open_id {
                Cmd::Open
            } else if e.id == toggle_id {
                Cmd::Toggle
            } else if e.id == quit_id {
                Cmd::Quit
            } else {
                return;
            };
            let _ = mtx.send(cmd);
            wake();
        })));
        let ttx = tx.clone();
        TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
            let open = matches!(
                e,
                TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. }
                    | TrayIconEvent::DoubleClick { button: MouseButton::Left, .. }
            );
            if open {
                let _ = ttx.send(Cmd::Open);
                wake();
            }
        }));

        let mut b = TrayIconBuilder::new().with_menu(Box::new(menu)).with_menu_on_left_click(false).with_tooltip("easy-dpi: stopped");
        if let Some(i) = icon_for(false) {
            b = b.with_icon(i);
        }
        let icon = b.build().map_err(|e| e.to_string())?;
        Ok(Self { icon, toggle, rx })
    }

    pub fn update(&self, running: bool) {
        self.toggle.set_text(if running { "Stop" } else { "Start" });
        let _ = self.icon.set_icon(icon_for(running));
        let _ = self.icon.set_tooltip(Some(if running { "easy-dpi: running" } else { "easy-dpi: stopped" }));
    }
}
