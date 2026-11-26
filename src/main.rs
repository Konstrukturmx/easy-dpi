#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod controller;
mod gui;
mod instance;
mod tray;

use controller::Controller;
use easy_dpi::config::Config;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use tray::{Cmd, Tray};
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, MSG, TranslateMessage};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |a: &str| args.iter().any(|x| x.eq_ignore_ascii_case(a));

    let Some(instance) = instance::acquire() else {
        // Already running: bring its window up instead of starting a second engine.
        instance::signal_existing();
        return;
    };
    tray::remember_main_thread();

    let first_run = !Config::exists();
    let mut ctl = Controller::new();
    // At logon the taskbar may not exist yet, so retry for up to ~30 s.
    let mut tray = Tray::new();
    for _ in 0..30 {
        if tray.is_ok() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(1));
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
    // --exit-after N: quit by itself after N seconds (unattended test runs)
    let exit_after = args.iter().position(|a| a == "--exit-after").and_then(|i| args.get(i + 1)).and_then(|v| v.parse::<u64>().ok());
    if let Some(secs) = exit_after {
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(secs));
            tray::request_quit();
        });
    }
    // Start automatically on launch (default), or restore the last state if that's turned off.
    if ctl.cfg.start_on_launch || ctl.cfg.was_running || has("--start") || has("--self-test") || has("--auto-fix") {
        ctl.start();
    }
    tray.update(ctl.running());

    // --self-test / --auto-fix: run once headless, log, then quit (unattended verification).
    if has("--self-test") {
        ctl.self_test_now();
        tray::request_quit();
    }
    if has("--auto-fix") {
        ctl.auto_fix_blocking();
        tray::request_quit();
    }

    // Starts in the tray. The window opens on first run, on an error, with --show, or from the tray.
    let mut open_window = has("--show") || (!has(easy_dpi::startup::MINIMIZED_ARG) && (first_run || ctl.error.is_some()));

    loop {
        if open_window {
            open_window = false;
            gui::run(&mut ctl, &tray);
            tray.update(ctl.running());
        }
        if ctl.quit {
            break;
        }
        // Idle here with 0% CPU until a tray click, a menu choice or a "show" request.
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
        if ctl.quit {
            break;
        }
        ctl.drain_logs();
    }
    // Keep `was_running` as it is, so the next launch restores the engine state.
    ctl.stop(false);
    ctl.log("exit");
    std::thread::sleep(std::time::Duration::from_millis(100)); // let the logger flush
}

fn message_box(text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    use windows::core::{HSTRING, w};
    unsafe { MessageBoxW(None, &HSTRING::from(text), w!("easy-dpi"), MB_OK | MB_ICONERROR) };
}
