//! One instance per user session. A second launch asks the first one to show its window.

use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::System::Threading::{
    CreateEventW, CreateMutexW, EVENT_MODIFY_STATE, INFINITE, OpenEventW, SetEvent, WaitForSingleObject,
};
use windows::core::w;

pub struct Instance {
    _mutex: HANDLE,
    show_event: HANDLE,
}

/// `None` if another instance already runs in this session.
pub fn acquire() -> Option<Instance> {
    unsafe {
        let mutex = CreateMutexW(None, false, w!("Local\\easy-dpi-instance")).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(mutex);
            return None;
        }
        let show_event = CreateEventW(None, false, false, w!("Local\\easy-dpi-show")).ok()?;
        Some(Instance { _mutex: mutex, show_event })
    }
}

/// Like [`acquire`], but keeps trying for up to `wait` (after an update the old version is
/// still shutting down when the new one starts).
pub fn acquire_waiting(wait: std::time::Duration) -> Option<Instance> {
    let until = std::time::Instant::now() + wait;
    loop {
        if let Some(i) = acquire() {
            return Some(i);
        }
        if std::time::Instant::now() >= until {
            return None;
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    }
}

/// Tells the running instance to open its window.
pub fn signal_existing() {
    unsafe {
        if let Ok(h) = OpenEventW(EVENT_MODIFY_STATE, false, w!("Local\\easy-dpi-show")) {
            let _ = SetEvent(h);
            let _ = CloseHandle(h);
        }
    }
}

impl Instance {
    /// Calls `on_show` (on a background thread) whenever another launch asks to show the window.
    pub fn listen(&self, on_show: impl Fn() + Send + 'static) {
        let raw = self.show_event.0 as usize; // HANDLE isn't Send; the event lives as long as the process
        std::thread::Builder::new()
            .name("show-listener".into())
            .spawn(move || {
                loop {
                    unsafe { WaitForSingleObject(HANDLE(raw as *mut _), INFINITE) };
                    on_show();
                }
            })
            .expect("spawn show listener");
    }
}
