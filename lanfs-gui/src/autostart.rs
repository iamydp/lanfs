#![cfg(windows)]

use crate::win32_util::{to_wide, wide_to_string};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS};
use windows::Win32::System::Registry::{
    RegCloseKey, RegDeleteValueW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY,
    HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_SZ, RRF_RT_REG_SZ,
};

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const VALUE_NAME: &str = "LanFS";

struct OwnedRegKey(HKEY);

impl Drop for OwnedRegKey {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = RegCloseKey(self.0);
            }
        }
    }
}

/// Returns the formatted autostart command value (`"<exe_path>" --minimized`).
pub fn desired_autostart_command() -> Result<String, String> {
    let exe = std::env::current_exe().map_err(|e| format!("无法获取当前程序路径: {e}"))?;
    let exe_str = exe
        .to_str()
        .ok_or_else(|| "当前程序路径包含无效 UTF-8".to_string())?;
    Ok(format!("\"{exe_str}\" --minimized"))
}

/// Reads the current `HKCU\...\Run\LanFS` value if present.
pub fn read_autostart_value() -> Option<String> {
    let subkey_w = to_wide(RUN_SUBKEY);
    let val_w = to_wide(VALUE_NAME);
    let mut buf = [0u16; 1024];
    let mut byte_len = (buf.len() * 2) as u32;
    let rc = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            PCWSTR(val_w.as_ptr()),
            RRF_RT_REG_SZ,
            None,
            Some(buf.as_mut_ptr().cast()),
            Some(&mut byte_len),
        )
    };
    if rc != ERROR_SUCCESS || byte_len < 2 {
        return None;
    }
    let u16_len = ((byte_len as usize) / 2).min(buf.len());
    let s = wide_to_string(&buf[..u16_len]);
    if s.trim().is_empty() {
        None
    } else {
        Some(s)
    }
}

pub fn is_autostart_enabled() -> bool {
    read_autostart_value().is_some()
}

/// Enables or disables `HKCU\Software\Microsoft\Windows\CurrentVersion\Run\LanFS`.
pub fn set_autostart(enabled: bool) -> Result<String, String> {
    let subkey_w = to_wide(RUN_SUBKEY);
    let val_w = to_wide(VALUE_NAME);
    let mut raw_key = HKEY::default();
    let rc = unsafe {
        RegOpenKeyExW(
            HKEY_CURRENT_USER,
            PCWSTR(subkey_w.as_ptr()),
            Some(0),
            KEY_QUERY_VALUE | KEY_SET_VALUE,
            &mut raw_key,
        )
    };
    if rc != ERROR_SUCCESS {
        return Err(format!("打开自启动注册表项失败 (code={})", rc.0));
    }
    let key = OwnedRegKey(raw_key);

    if enabled {
        let cmd = desired_autostart_command()?;
        let data_w = to_wide(&cmd);
        let bytes = unsafe {
            std::slice::from_raw_parts(data_w.as_ptr().cast::<u8>(), data_w.len() * 2)
        };
        let rc_set = unsafe {
            RegSetValueExW(
                key.0,
                PCWSTR(val_w.as_ptr()),
                Some(0),
                REG_SZ,
                Some(bytes),
            )
        };
        if rc_set != ERROR_SUCCESS {
            return Err(format!("写入自启动注册表项失败 (code={})", rc_set.0));
        }
        Ok(cmd)
    } else {
        let rc_del = unsafe { RegDeleteValueW(key.0, PCWSTR(val_w.as_ptr())) };
        if rc_del != ERROR_SUCCESS && rc_del != ERROR_FILE_NOT_FOUND {
            return Err(format!("移除自启动注册表项失败 (code={})", rc_del.0));
        }
        Ok(String::new())
    }
}
