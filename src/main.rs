#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod controller;
mod gui;
mod instance;
mod session;
mod tray;

use controller::Controller;
use easy_dpi::config::Config;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tray::{Cmd, Tray};
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, MSG, TranslateMessage};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x.eq_ignore_ascii_case(a));

    // After an update the previous version is still exiting; wait for it instead of
    // handing over to it (it's about to quit).
    let wait = if has("--after-update") { Duration::from_secs(30) } else { Duration::ZERO };
    let Some(instance) = instance::acquire_waiting(wait) else {
        // Already running: bring its window up instead of starting a second engine.
        instance::signal_existing();
        return;
    };
    tray::remember_main_thread();
    session::watch_session_end();
    remove_stale_download();

    let first_run = !Config::exists();
    let mut ctl = Controller::new();
    // At logon the taskbar may not exist yet, so retry for up to ~30 s.
    let mut tray = Tray::new();
    for _ in 0..30 {
        if tray.is_ok() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        tray = Tray::new();
    }
    let tray = match tray {
        Ok(t) => t,
        Err(e) => {
            message_box(&format!("easy-dpi could not create its tray icon: {e}"));
            return;
        }
    };

    let show_requested = Arc::new(AtomicBool::new(false));
    {
        let flag = show_requested.clone();
        instance.listen(move || {
            flag.store(true, Ordering::Relaxed);
            tray::wake();
        });
    }

    ctl.log(format!(
        "easy-dpi {} launched (args: {:?}); log: {}",
        env!("CARGO_PKG_VERSION"),
        args,
        controller::log_path().map(|p| p.display().to_string()).unwrap_or_default()
    ));
    if let Some(i) = ctl.installs.first() {
        ctl.log(format!(
            "target app: {} {} at {}",
            i.channel,
            i.version.map(|v| v.to_string()).unwrap_or_else(|| "?".into()),
            i.root.display()
        ));
    }
    // --exit-after N: quit by itself after N seconds (unattended test runs)
    let exit_after = args.iter().position(|a| a == "--exit-after").and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<u64>().ok());
    if let Some(secs) = exit_after {
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(secs));
            tray::request_quit();
        });
    }
    let headless_test = has("--self-test") || has("--auto-fix") || has("--check-update") || has("--verify-startup");
    // Start automatically on launch (default), or restore the last state if that's turned off.
    if ctl.cfg.start_on_launch || ctl.cfg.was_running || has("--start") || has("--self-test") || has("--auto-fix") {
        ctl.start();
    }
    tray.update(ctl.running());

    // --self-test / --auto-fix / --check-update: run once headless, log, then quit (unattended verification).
    if has("--self-test") {
        ctl.self_test_now();
        tray::request_quit();
    }
    if has("--auto-fix") {
        ctl.auto_fix_blocking();
        tray::request_quit();
    }
    if has("--check-update") {
        ctl.check_update_blocking();
        tray::request_quit();
    }
    if has("--verify-startup") {
        ctl.verify_startup_task();
        tray::request_quit();
    }
    #[cfg(debug_assertions)]
    if let Some(file) = args.iter().position(|a| a == "--update-from-file").and_then(|i| args.get(i + 1)) {
        ctl.stage_local_update(std::path::Path::new(file));
    }
    if !headless_test {
        ctl.start_updater();
    }

    // Starts in the tray. The window opens on first run, on an error, with --show, or from the tray.
    let mut open_window = has("--show") || (!has(easy_dpi::startup::MINIMIZED_ARG) && (first_run || ctl.error.is_some()));

    loop {
        if open_window && !tray::quit_requested() {
            open_window = false;
            gui::run(&mut ctl, &tray);
            tray.update(ctl.running());
        }
        if ctl.quit || tray::quit_requested() {
            break;
        }
        // Idle here with 0% CPU until a tray click, a menu choice, a "show" request or a
        // background job's wake-up.
        let mut msg = MSG::default();
        let r = unsafe { GetMessageW(&mut msg, None, 0, 0) };
        if r.0 <= 0 {
            break;
        }
        unsafe {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        while let Ok(cmd) = tray.rx.try_recv() {
            match cmd {
                Cmd::Open => open_window = true,
                Cmd::Toggle => {
                    ctl.toggle();
                    tray.update(ctl.running());
                    if ctl.error.is_some() {
                        open_window = true;
                    }
                }
                Cmd::Quit => ctl.quit = true,
            }
        }
        if show_requested.swap(false, Ordering::Relaxed) {
            open_window = true;
        }
        if tray::quit_requested() {
            ctl.quit = true;
        }
        // Background jobs (doctor, system DNS) keep going while the window is closed.
        ctl.pump();
        if ctl.update_due() {
            ctl.install_update();
        }
        if ctl.quit {
            break;
        }
        ctl.drain_logs();
    }
    // Keep `was_running` as it is, so the next launch restores the engine state.
    ctl.stop(false);
    ctl.log("exit");
    std::thread::sleep(Duration::from_millis(100)); // let the logger flush
}

/// Removes a downloaded update that was never swapped in (e.g. the app was closed first).
/// `easy-dpi.exe.old` stays for a manual rollback until the next update replaces it.
fn remove_stale_download() {
    if let Ok(p) = easy_dpi::updater::Paths::current() {
        let _ = std::fs::remove_file(&p.new);
    }
}

fn message_box(text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    use windows::core::{HSTRING, w};
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("easy-dpi"), MB_OK | MB_ICONERROR) };
}
