#![cfg_attr(windows, windows_subsystem = "windows")]

pub mod config;
pub mod probe;
pub mod stats;

#[cfg(windows)]
mod autostart;
#[cfg(windows)]
mod chart;
#[cfg(windows)]
mod dialog;
#[cfg(windows)]
mod icons;
#[cfg(windows)]
mod supervisor;
#[cfg(windows)]
mod theme;
#[cfg(windows)]
mod tray;
#[cfg(windows)]
mod ui;
#[cfg(windows)]
mod win32_util;

#[cfg(windows)]
fn main() {
    use crate::ui::{MAIN_WINDOW_CLASS, SHOW_MAIN_MSG_NAME};
    use crate::win32_util::{to_wide, OwnedHandle};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{
        GetLastError, ERROR_ALREADY_EXISTS, LPARAM, WPARAM,
    };
    use windows::Win32::System::Com::{
        CoInitializeEx, CoUninitialize, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE,
    };
    use windows::Win32::System::Threading::CreateMutexW;
    use windows::Win32::UI::HiDpi::{
        SetProcessDpiAwarenessContext, DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2,
    };
    use windows::Win32::UI::WindowsAndMessaging::{
        FindWindowW, PostMessageW, RegisterWindowMessageW,
    };

    // Enable crisp Per-Monitor V2 HiDPI awareness on Windows 10/11 before creating any windows.
    unsafe {
        let _ = SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    }

    // Single-instance guard: if already running, bring the existing main window to foreground.
    let mutex_name = to_wide(r"Local\LanFS_GUI_SingleInstance");
    let _instance_guard = unsafe {
        match CreateMutexW(None, false, PCWSTR(mutex_name.as_ptr())) {
            Ok(h) => {
                let guard = OwnedHandle(h);
                if GetLastError() == ERROR_ALREADY_EXISTS {
                    let cls_w = to_wide(MAIN_WINDOW_CLASS);
                    if let Ok(existing) = FindWindowW(PCWSTR(cls_w.as_ptr()), PCWSTR::null()) {
                        let show_msg =
                            RegisterWindowMessageW(PCWSTR(to_wide(SHOW_MAIN_MSG_NAME).as_ptr()));
                        if show_msg != 0 {
                            let _ = PostMessageW(Some(existing), show_msg, WPARAM(0), LPARAM(0));
                        }
                    }
                    std::process::exit(0);
                }
                Some(guard)
            }
            Err(_) => None,
        }
    };

    // Initialize apartment-threaded COM for native `IFileOpenDialog` folder picker.
    let com_ok = unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).is_ok()
    };

    let start_minimized = std::env::args().any(|a| a.eq_ignore_ascii_case("--minimized"));
    let exit_code = ui::run_gui(start_minimized);

    if com_ok {
        unsafe {
            CoUninitialize();
        }
    }
    std::process::exit(exit_code);
}

#[cfg(not(windows))]
fn main() {
    eprintln!("lanfs-gui must be compiled and run on Windows (x86_64-pc-windows-msvc).");
    std::process::exit(1);
}
