#![cfg(windows)]

use std::ffi::OsStr;
use std::os::windows::ffi::OsStrExt;
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::Graphics::Dwm::{DwmSetWindowAttribute, DWMWINDOWATTRIBUTE};
use windows::Win32::Graphics::Gdi::{
    DeleteDC, DeleteObject, HBITMAP, HBRUSH, HDC, HFONT, HGDIOBJ, HPEN,
};
use windows::Win32::Storage::FileSystem::GetLogicalDrives;
use windows::Win32::System::Com::{
    CoCreateInstance, CoTaskMemFree, CLSCTX_INPROC_SERVER,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::System::Registry::{
    RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD,
};
use windows::Win32::System::SystemInformation::GetLocalTime;
use windows::Win32::UI::Shell::{
    FileOpenDialog, IFileOpenDialog, ShellExecuteW, FOS_FORCEFILESYSTEM, FOS_PICKFOLDERS,
    SIGDN_FILESYSPATH,
};
use windows::Win32::UI::WindowsAndMessaging::{
    DestroyIcon, DestroyMenu, GetWindowTextLengthW, GetWindowTextW, MessageBoxW, SetWindowTextW,
    HICON, HMENU, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, MB_YESNO,
    MESSAGEBOX_STYLE, SW_SHOWNORMAL,
};

const CF_UNICODETEXT_U32: u32 = 13;

/// Encodes a Rust `&str` into a NUL-terminated UTF-16 `Vec<u16>`.
pub fn to_wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

/// Converts a NUL-terminated (or slice-bounded) UTF-16 buffer into a Rust `String`.
pub fn wide_to_string(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// Scales a 96-DPI logical pixel count to the window's current DPI.
#[inline]
pub fn scale(px: i32, dpi: u32) -> i32 {
    (((px as i64 * dpi as i64) + 48) / 96) as i32
}

pub fn get_window_text(hwnd: HWND) -> String {
    unsafe {
        let len = GetWindowTextLengthW(hwnd);
        if len <= 0 {
            return String::new();
        }
        let mut buf = vec![0u16; (len as usize) + 1];
        let copied = GetWindowTextW(hwnd, &mut buf);
        if copied <= 0 {
            return String::new();
        }
        let slice_len = (copied as usize).min(buf.len());
        wide_to_string(&buf[..slice_len])
    }
}

pub fn set_window_text(hwnd: HWND, text: &str) {
    let wide = to_wide(text);
    unsafe {
        let _ = SetWindowTextW(hwnd, PCWSTR(wide.as_ptr()));
    }
}

pub fn msgbox(hwnd: HWND, title: &str, text: &str, style: MESSAGEBOX_STYLE) -> i32 {
    let t = to_wide(title);
    let m = to_wide(text);
    unsafe { MessageBoxW(Some(hwnd), PCWSTR(m.as_ptr()), PCWSTR(t.as_ptr()), style).0 }
}

pub fn msgbox_info(hwnd: HWND, title: &str, text: &str) {
    msgbox(hwnd, title, text, MB_OK | MB_ICONINFORMATION);
}

pub fn msgbox_warn(hwnd: HWND, title: &str, text: &str) {
    msgbox(hwnd, title, text, MB_OK | MB_ICONWARNING);
}

pub fn msgbox_err(hwnd: HWND, title: &str, text: &str) {
    msgbox(hwnd, title, text, MB_OK | MB_ICONERROR);
}

pub fn msgbox_confirm(hwnd: HWND, title: &str, text: &str) -> bool {
    const IDYES_VAL: i32 = 6;
    msgbox(hwnd, title, text, MB_YESNO | MB_ICONWARNING) == IDYES_VAL
}

/// Formats current local wall-clock time as `HH:MM:SS` via Win32 `GetLocalTime`.
pub fn local_time_hms() -> String {
    let st = unsafe { GetLocalTime() };
    format!("{:02}:{:02}:{:02}", st.wHour, st.wMinute, st.wSecond)
}

/// Queries Windows system dark mode preference from
/// `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\AppsUseLightTheme`.
/// Returns `true` when `AppsUseLightTheme == 0` (Dark Mode), or `false` if `1` or absent (Light).
pub fn is_windows_system_dark() -> bool {
    let subkey_w = to_wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let val_w = to_wide("AppsUseLightTheme");
    let mut data: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_DWORD,
            None,
            Some((&mut data as *mut u32).cast()),
            Some(&mut size),
        )
    };
    rc.0 == 0 && data == 0
}

/// Applies or removes native Windows 10/11 dark title bar (`DWMWA_USE_IMMUTABLE_DARK_MODE = 20`).
pub fn apply_dwm_dark_mode(hwnd: HWND, dark: bool) {
    let val: i32 = if dark { 1 } else { 0 };
    unsafe {
        // DWMWA_USE_IMMUTABLE_DARK_MODE = 20 (Win11 & Win10 20H1+), fallback 19 for older Win10.
        if DwmSetWindowAttribute(
            hwnd,
            DWMWINDOWATTRIBUTE(20),
            (&val as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
        )
        .is_err()
        {
            let _ = DwmSetWindowAttribute(
                hwnd,
                DWMWINDOWATTRIBUTE(19),
                (&val as *const i32).cast(),
                std::mem::size_of::<i32>() as u32,
            );
        }
    }
}

/// Applies `SetWindowTheme` cleanly to a child control (e.g. `""` for classic themeable checkboxes
/// or `"DarkMode_Explorer"` for dark scrollbars/dropdowns).
pub fn set_control_theme(hwnd: HWND, sub_app: Option<&str>, sub_id: Option<&str>) {
    use windows::Win32::UI::Controls::SetWindowTheme;
    let app_w = sub_app.map(to_wide);
    let id_w = sub_id.map(to_wide);
    unsafe {
        let _ = SetWindowTheme(
            hwnd,
            app_w.as_ref().map(|v| PCWSTR(v.as_ptr())).unwrap_or(PCWSTR::null()),
            id_w.as_ref().map(|v| PCWSTR(v.as_ptr())).unwrap_or(PCWSTR::null()),
        );
    }
}

/// Lists drive letters `D:`..`Z:` alongside whether the OS reports them currently in use.
pub fn enumerate_drive_letters() -> Vec<(String, bool)> {
    let mask = unsafe { GetLogicalDrives() };
    let mut out = Vec::with_capacity(23);
    for idx in 3u32..26u32 {
        let ch = (b'A' + idx as u8) as char;
        let in_use = (mask & (1u32 << idx)) != 0;
        out.push((format!("{ch}:"), in_use));
    }
    out
}

/// Opens a mounted drive or directory in Windows Explorer.
pub fn open_in_explorer(hwnd: HWND, mount_or_path: &str) -> Result<(), String> {
    let target = if mount_or_path.len() == 2 && mount_or_path.ends_with(':') {
        format!("{mount_or_path}\\")
    } else {
        mount_or_path.to_string()
    };
    let verb = to_wide("open");
    let file = to_wide(&target);
    let rc = unsafe {
        ShellExecuteW(
            Some(hwnd),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc.0 as isize) <= 32 {
        Err(format!("无法打开资源管理器 ({target})，错误码={}", rc.0 as isize))
    } else {
        Ok(())
    }
}

/// Opens a file (such as `config.json`) with the default system editor.
pub fn open_file_with_shell(hwnd: HWND, path: &str) -> Result<(), String> {
    let verb = to_wide("open");
    let file = to_wide(path);
    let rc = unsafe {
        ShellExecuteW(
            Some(hwnd),
            PCWSTR(verb.as_ptr()),
            PCWSTR(file.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (rc.0 as isize) <= 32 {
        // Fallback to notepad.exe if `.json` has no shell association.
        let notepad = to_wide("notepad.exe");
        let rc2 = unsafe {
            ShellExecuteW(
                Some(hwnd),
                PCWSTR(verb.as_ptr()),
                PCWSTR(notepad.as_ptr()),
                PCWSTR(file.as_ptr()),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            )
        };
        if (rc2.0 as isize) <= 32 {
            return Err(format!("无法打开文件: {path}"));
        }
    }
    Ok(())
}

/// Opens a native Windows folder selection dialog via COM `IFileOpenDialog`.
pub fn pick_folder(hwnd: HWND, title: &str) -> Option<String> {
    unsafe {
        let dialog: IFileOpenDialog =
            CoCreateInstance(&FileOpenDialog, None, CLSCTX_INPROC_SERVER).ok()?;
        let opts = dialog.GetOptions().ok()?;
        let _ = dialog.SetOptions(opts | FOS_PICKFOLDERS | FOS_FORCEFILESYSTEM);
        let title_w = to_wide(title);
        let _ = dialog.SetTitle(PCWSTR(title_w.as_ptr()));
        if dialog.Show(Some(hwnd)).is_err() {
            return None;
        }
        let item = dialog.GetResult().ok()?;
        let pwstr: PWSTR = item.GetDisplayName(SIGDN_FILESYSPATH).ok()?;
        let out = pwstr.to_string().ok();
        CoTaskMemFree(Some(pwstr.0.cast()));
        out
    }
}

/// Copies UTF-8 text to the Windows clipboard as `CF_UNICODETEXT`.
pub fn copy_text_to_clipboard(hwnd: HWND, text: &str) -> Result<(), String> {
    let wide = to_wide(text);
    let byte_len = wide.len().saturating_mul(2);
    unsafe {
        OpenClipboard(Some(hwnd)).map_err(|e| format!("打开剪贴板失败: {e}"))?;
        let _ = EmptyClipboard();
        let hmem: HGLOBAL = match GlobalAlloc(GMEM_MOVEABLE, byte_len) {
            Ok(h) => h,
            Err(e) => {
                let _ = CloseClipboard();
                return Err(format!("分配剪贴板内存失败: {e}"));
            }
        };
        let ptr = GlobalLock(hmem);
        if ptr.is_null() {
            let _ = GlobalFree(Some(hmem));
            let _ = CloseClipboard();
            return Err("锁定剪贴板内存失败".to_string());
        }
        std::ptr::copy_nonoverlapping(wide.as_ptr().cast::<u8>(), ptr.cast::<u8>(), byte_len);
        let _ = GlobalUnlock(hmem);
        if SetClipboardData(CF_UNICODETEXT_U32, Some(HANDLE(hmem.0))).is_err() {
            let _ = GlobalFree(Some(hmem));
            let _ = CloseClipboard();
            return Err("写入剪贴板数据失败".to_string());
        }
        let _ = CloseClipboard();
    }
    Ok(())
}

// ============================================================================
// RAII Win32 Resource Guards (guarantee zero GDI / Kernel handle leaks)
// ============================================================================

pub struct OwnedHandle(pub HANDLE);

// SAFETY: Win32 kernel HANDLEs are process-global opaque handles safe to transfer across threads.
unsafe impl Send for OwnedHandle {}
unsafe impl Sync for OwnedHandle {}

impl OwnedHandle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

pub struct OwnedBrush(pub HBRUSH);

impl Drop for OwnedBrush {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0 .0));
            }
        }
    }
}

pub struct OwnedPen(pub HPEN);

impl Drop for OwnedPen {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0 .0));
            }
        }
    }
}

pub struct OwnedFont(pub HFONT);

impl Drop for OwnedFont {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0 .0));
            }
        }
    }
}

pub struct OwnedBitmap(pub HBITMAP);

impl Drop for OwnedBitmap {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteObject(HGDIOBJ(self.0 .0));
            }
        }
    }
}

pub struct OwnedMemDc(pub HDC);

impl Drop for OwnedMemDc {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DeleteDC(self.0);
            }
        }
    }
}

pub struct OwnedIcon(pub HICON);

impl Drop for OwnedIcon {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DestroyIcon(self.0);
            }
        }
    }
}

pub struct OwnedMenu(pub HMENU);

impl Drop for OwnedMenu {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = DestroyMenu(self.0);
            }
        }
    }
}
