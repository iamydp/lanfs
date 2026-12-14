#![cfg(windows)]

use crate::autostart;
use crate::config::{ClientConfig, ThemeMode};
use crate::stats::MountState;
use crate::win32_util::{to_wide, OwnedMenu};
use std::collections::HashMap;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, POINT, WPARAM};
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, GetCursorPos, PostMessageW, SetForegroundWindow, SetMenuDefaultItem,
    TrackPopupMenu, HICON, MF_CHECKED, MF_POPUP, MF_SEPARATOR, MF_STRING, MF_UNCHECKED,
    TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, WM_NULL,
};

pub const WM_APP_TRAY: u32 = 0x8000 + 20;
pub const TRAY_ICON_ID: u32 = 1;

pub const IDM_TRAY_OPEN: usize = 40001;
pub const IDM_TRAY_MOUNT_ALL: usize = 40002;
pub const IDM_TRAY_UNMOUNT_ALL: usize = 40003;
pub const IDM_TRAY_AUTOSTART: usize = 40004;
pub const IDM_TRAY_EXIT: usize = 40005;
pub const IDM_TRAY_THEME_SYSTEM: usize = 40010;
pub const IDM_TRAY_THEME_LIGHT: usize = 40011;
pub const IDM_TRAY_THEME_DARK: usize = 40012;
pub const IDM_TRAY_MOUNT_BASE: usize = 41000;

pub struct TrayController {
    hwnd: HWND,
    added: bool,
}

impl TrayController {
    pub fn new(hwnd: HWND) -> Self {
        Self { hwnd, added: false }
    }

    fn make_nid(&self, icon: HICON, tooltip: &str) -> NOTIFYICONDATAW {
        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_APP_TRAY,
            hIcon: icon,
            ..Default::default()
        };
        let wide = to_wide(tooltip);
        let max_chars = nid.szTip.len().saturating_sub(1);
        let copy_len = wide.len().saturating_sub(1).min(max_chars);
        nid.szTip[..copy_len].copy_from_slice(&wide[..copy_len]);
        nid.szTip[copy_len] = 0;
        nid
    }

    pub fn add(&mut self, icon: HICON, tooltip: &str) {
        let nid = self.make_nid(icon, tooltip);
        unsafe {
            if Shell_NotifyIconW(NIM_ADD, &nid).as_bool() {
                self.added = true;
            }
        }
    }

    pub fn update(&mut self, icon: HICON, tooltip: &str) {
        let nid = self.make_nid(icon, tooltip);
        unsafe {
            if self.added {
                if !Shell_NotifyIconW(NIM_MODIFY, &nid).as_bool() {
                    // Re-add if explorer restarted and dropped our icon.
                    self.added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
                }
            } else {
                self.added = Shell_NotifyIconW(NIM_ADD, &nid).as_bool();
            }
        }
    }

    pub fn remove(&mut self) {
        if !self.added {
            return;
        }
        let nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: TRAY_ICON_ID,
            ..Default::default()
        };
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
        self.added = false;
    }

}

/// Displays the tray context menu using pre-snapshotted state so NO mutexes or `RefCell`
/// borrows are held across `TrackPopupMenu`'s nested modal message loop.
pub fn show_context_menu(
    hwnd: HWND,
    cfg: &ClientConfig,
    states: &HashMap<String, MountState>,
) {
    unsafe {
        let Ok(hmenu_raw) = CreatePopupMenu() else {
            return;
        };
        let menu = OwnedMenu(hmenu_raw);

        append_str(menu.0, IDM_TRAY_OPEN, "打开主界面", MF_STRING);
        let _ = SetMenuDefaultItem(menu.0, IDM_TRAY_OPEN as u32, 0);
        let _ = AppendMenuW(menu.0, MF_SEPARATOR, 0, PCWSTR::null());

        // Per-mount quick toggle items
        for (idx, m) in cfg.mounts.iter().enumerate().take(24) {
            let state = states.get(&m.id).copied().unwrap_or(MountState::Stopped);
            let label = format!("{} {} ({})", m.mount, m.name, state.label_zh());
            let flags = MF_STRING
                | if state.is_running() {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                };
            append_str(menu.0, IDM_TRAY_MOUNT_BASE + idx, &label, flags);
        }
        if !cfg.mounts.is_empty() {
            let _ = AppendMenuW(menu.0, MF_SEPARATOR, 0, PCWSTR::null());
        }

        append_str(menu.0, IDM_TRAY_MOUNT_ALL, "全部挂载", MF_STRING);
        append_str(menu.0, IDM_TRAY_UNMOUNT_ALL, "全部卸载", MF_STRING);
        let _ = AppendMenuW(menu.0, MF_SEPARATOR, 0, PCWSTR::null());

        // Appearance / Theme quick submenu (owned by `menu` once attached via MF_POPUP)
        if let Ok(theme_sub) = CreatePopupMenu() {
            append_str(
                theme_sub,
                IDM_TRAY_THEME_SYSTEM,
                ThemeMode::System.label_zh(),
                MF_STRING
                    | if cfg.theme_mode == ThemeMode::System {
                        MF_CHECKED
                    } else {
                        MF_UNCHECKED
                    },
            );
            append_str(
                theme_sub,
                IDM_TRAY_THEME_LIGHT,
                ThemeMode::Light.label_zh(),
                MF_STRING
                    | if cfg.theme_mode == ThemeMode::Light {
                        MF_CHECKED
                    } else {
                        MF_UNCHECKED
                    },
            );
            append_str(
                theme_sub,
                IDM_TRAY_THEME_DARK,
                ThemeMode::Dark.label_zh(),
                MF_STRING
                    | if cfg.theme_mode == ThemeMode::Dark {
                        MF_CHECKED
                    } else {
                        MF_UNCHECKED
                    },
            );
            let sub_title = to_wide("外观主题");
            let _ = AppendMenuW(
                menu.0,
                MF_POPUP,
                theme_sub.0 as usize,
                PCWSTR(sub_title.as_ptr()),
            );
        }

        let auto_flags = MF_STRING
            | if autostart::is_autostart_enabled() {
                MF_CHECKED
            } else {
                MF_UNCHECKED
            };
        append_str(menu.0, IDM_TRAY_AUTOSTART, "开机自动启动", auto_flags);
        append_str(menu.0, IDM_TRAY_EXIT, "退出", MF_STRING);

        let mut pt = POINT::default();
        let _ = GetCursorPos(&mut pt);
        let _ = SetForegroundWindow(hwnd);
        let _ = TrackPopupMenu(
            menu.0,
            TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
            pt.x,
            pt.y,
            Some(0),
            hwnd,
            None,
        );
        let _ = PostMessageW(Some(hwnd), WM_NULL, WPARAM(0), LPARAM(0));
    }
}

unsafe fn append_str(
    hmenu: windows::Win32::UI::WindowsAndMessaging::HMENU,
    id: usize,
    text: &str,
    flags: windows::Win32::UI::WindowsAndMessaging::MENU_ITEM_FLAGS,
) {
    let wide = to_wide(text);
    let _ = AppendMenuW(hmenu, flags, id, PCWSTR(wide.as_ptr()));
}

impl Drop for TrayController {
    fn drop(&mut self) {
        self.remove();
    }
}
