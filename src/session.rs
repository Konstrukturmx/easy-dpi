//! Cleanup when Windows ends the session (shut down, restart, sign out).
//!
//! Windows only tells top-level windows that the session is ending, and kills the process soon
//! after, so the engine's normal Stop never runs. Without this, the hosts-file DNS pins would
//! stay behind across reboots. A hidden window on its own thread hears `WM_ENDSESSION` and
//! removes the pins (a few milliseconds of work) before Windows ends the process.

use easy_dpi::engine::hostsfile;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, MSG, RegisterClassW, TranslateMessage, WINDOW_EX_STYLE,
    WM_ENDSESSION, WM_QUERYENDSESSION, WNDCLASSW, WS_OVERLAPPED,
};
use windows::core::w;

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    match msg {
        WM_QUERYENDSESSION => LRESULT(1), // never block shutdown
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                let _ = hostsfile::remove();
            }
            LRESULT(0)
        }
        _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
    }
}

/// Starts the watcher thread. Failures are silent: the next launch cleans up anyway.
pub fn watch_session_end() {
    let _ = std::thread::Builder::new().name("session-end".into()).spawn(|| unsafe {
        let Ok(module) = GetModuleHandleW(None) else { return };
        let class = WNDCLASSW { lpfnWndProc: Some(wndproc), hInstance: module.into(), lpszClassName: w!("easy-dpi-session"), ..Default::default() };
        if RegisterClassW(&class) == 0 {
            return;
        }
        // A real (never shown) top-level window: message-only windows don't get WM_ENDSESSION.
        let Ok(_hwnd) = CreateWindowExW(
            WINDOW_EX_STYLE(0),
            w!("easy-dpi-session"),
            w!("easy-dpi"),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            None,
            None,
            Some(module.into()),
            None,
        ) else {
            return;
        };
        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    });
}
