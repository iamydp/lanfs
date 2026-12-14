#![cfg(windows)]

use crate::config::{
    normalize_drive_letter, CacheMode, MountDefaults, MountProfile, NetworkProfile, TransportMode,
    WriteMode,
};
use crate::probe::{probe_server_targets_with_options, ProbeOptions, ProbedTargets};
use crate::theme::{
    draw_xp_button, draw_xp_groupbox, draw_xp_header_banner, fill_solid, subclass_themed_checkbox,
    subclass_themed_edit, ThemeResources,
};
use crate::win32_util::{
    apply_dwm_dark_mode, enumerate_drive_letters, get_window_text, msgbox_confirm, msgbox_warn,
    pick_folder, scale, set_control_theme, set_window_text, to_wide,
};
use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, GetMonitorInfoW, InvalidateRect, MonitorFromWindow, SetBkColor,
    SetBkMode, SetTextColor, HDC, HGDIOBJ, MONITORINFO, MONITOR_DEFAULTTONEAREST, PAINTSTRUCT,
    TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, EM_SETPASSWORDCHAR};
use windows::Win32::UI::HiDpi::AdjustWindowRectExForDpi;
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled, SetFocus};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowLongPtrW, GetWindowRect, IsDialogMessageW, LoadCursorW, PostMessageW,
    RegisterClassExW, SendMessageW, SetForegroundWindow, SetWindowLongPtrW, ShowWindow,
    TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX, BS_OWNERDRAW, CBS_DROPDOWN,
    CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL, CREATESTRUCTW,
    CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_NUMBER, ES_PASSWORD, GWLP_USERDATA, HMENU,
    IDC_ARROW, MSG, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_DRAWITEM, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WNDCLASSEXW, WS_CAPTION,
    WS_CHILD, WS_EX_CLIENTEDGE, WS_EX_DLGMODALFRAME, WS_POPUP, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
    WS_VSCROLL,
};
const SS_LEFT_STYLE: WINDOW_STYLE = WINDOW_STYLE(0);

const DIALOG_CLASS: &str = "LanFS_MountDialogClass";
const WM_APP_PROBE_DONE: u32 = 0x8000 + 60;

const IDC_NAME: i32 = 2001;
const IDC_HOST: i32 = 2002;
const IDC_PORT: i32 = 2003;
const IDC_TARGET: i32 = 2004;
const IDC_BTN_PROBE: i32 = 2005;
const IDC_PROBE_STATUS: i32 = 2006;
const IDC_DRIVE: i32 = 2007;
const IDC_TOKEN: i32 = 2008;
const IDC_SHOW_TOKEN: i32 = 2009;
const IDC_AUTO_MOUNT: i32 = 2010;
const IDC_CACHE_MODE: i32 = 2011;
const IDC_RAM_MB: i32 = 2012;
const IDC_DISK_MB: i32 = 2013;
const IDC_CACHE_DIR: i32 = 2014;
const IDC_BTN_BROWSE: i32 = 2015;
const IDC_TIMEOUT_MS: i32 = 2016;
const IDC_DATA_CONNS: i32 = 2017;
const IDC_DIR_PACK_KB: i32 = 2018;
const IDC_FILE_INFO_MS: i32 = 2019;
const IDC_WRITE_MODE: i32 = 2020;
const IDC_NET_PROFILE: i32 = 2021;
const IDC_TRANSPORT: i32 = 2022;
const IDC_TLS_FINGERPRINT: i32 = 2023;
const IDC_TLS_INSECURE: i32 = 2024;
const IDC_BTN_OK: i32 = 1;
const IDC_BTN_CANCEL: i32 = 2;

const CBN_SELCHANGE_U16: u16 = 1;
const EN_CHANGE_U16: u16 = 0x0300;
const BST_CHECKED_U32: usize = 1;
const BST_UNCHECKED_U32: usize = 0;

static REGISTER_ONCE: Once = Once::new();

#[derive(Default)]
struct DialogControls {
    ed_name: HWND,
    ed_host: HWND,
    ed_port: HWND,
    cb_net_profile: HWND,
    cb_transport: HWND,
    ed_tls_fp: HWND,
    chk_tls_insecure: HWND,
    cb_target: HWND,
    btn_probe: HWND,
    lbl_probe_status: HWND,
    cb_drive: HWND,
    ed_token: HWND,
    chk_show_token: HWND,
    chk_auto_mount: HWND,
    cb_cache_mode: HWND,
    ed_ram_mb: HWND,
    ed_disk_mb: HWND,
    ed_cache_dir: HWND,
    btn_browse: HWND,
    ed_timeout_ms: HWND,
    ed_data_conns: HWND,
    ed_dir_pack_kb: HWND,
    ed_file_info_ms: HWND,
    cb_write_mode: HWND,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ProbeConnKey {
    server: String,
    transport: TransportMode,
    tls_fingerprint: String,
    tls_insecure: bool,
    token: String,
}

type ProbeResultSlot = Arc<Mutex<Option<(u64, ProbeConnKey, Result<ProbedTargets, String>)>>>;

struct DialogState {
    theme: Rc<ThemeResources>,
    is_edit: bool,
    initial: MountProfile,
    lanfs_win_exe: Result<std::path::PathBuf, String>,
    drive_letters: Vec<String>,
    probed_names: RefCell<Vec<String>>,
    controls: RefCell<DialogControls>,
    alive: Arc<AtomicBool>,
    probe_gen: Cell<u64>,
    probe_in_flight: Cell<bool>,
    probe_slot: ProbeResultSlot,
    timeout_customized: Cell<bool>,
    conns_customized: Cell<bool>,
    cache_customized: Cell<bool>,
    programmatic_update: Cell<bool>,
    done: Cell<bool>,
    result: RefCell<Option<MountProfile>>,
}

/// Stack-allocated create param valid for the duration of synchronous `CreateWindowExW`.
/// `WM_NCCREATE` clones the `Rc` into `GWLP_USERDATA`, eliminating any double-free or leak
/// on `CreateWindowExW` failure.
struct DialogCreateParam {
    state: Rc<DialogState>,
}

/// Displays a modal Windows XP-styled dialog for adding or editing a mount profile.
/// Owns its own `ThemeResources` (zero lifetime borrow of parent `AppState`).
/// Returns `Some(MountProfile)` on OK, or `None` on Cancel/Close.
pub fn show_mount_dialog(
    parent: HWND,
    initial: Option<&MountProfile>,
    defaults: &MountDefaults,
    lanfs_win_exe: Result<std::path::PathBuf, String>,
    dpi: u32,
    is_dark: bool,
) -> Option<MountProfile> {
    let is_edit = initial.is_some();
    let drives = enumerate_drive_letters();
    let drive_letters: Vec<String> = drives.iter().map(|(d, _)| d.clone()).collect();
    let mut profile = initial
        .cloned()
        .unwrap_or_else(|| MountProfile::from_defaults(defaults));
    // G1: Enforce canonical TLS invariant before populating dialog controls.
    profile.tls_fingerprint = profile.tls_fingerprint.trim().to_string();
    if profile.transport == TransportMode::Tcp || !profile.tls_fingerprint.is_empty() {
        profile.tls_insecure = false;
    }
    if !is_edit {
        let preferred = ["W:", "Y:", "Z:", "V:", "U:", "T:", "X:"];
        let picked = preferred
            .iter()
            .copied()
            .find(|p| drives.iter().any(|(d, used)| d == p && !*used))
            .map(str::to_string)
            .or_else(|| {
                drives
                    .iter()
                    .rev()
                    .find(|(_, used)| !*used)
                    .map(|(d, _)| d.clone())
            });
        if let Some(free) = picked {
            profile.mount = free;
        }
    }

    let hinst = unsafe {
        let hmod = GetModuleHandleW(None).ok()?;
        HINSTANCE(hmod.0)
    };
    register_dialog_class(hinst);

    let dlg_style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE;
    let dlg_ex_style = WS_EX_DLGMODALFRAME;

    let mut desired_rc = RECT {
        left: 0,
        top: 0,
        right: scale(596, dpi),
        bottom: scale(582, dpi),
    };
    unsafe {
        let _ = AdjustWindowRectExForDpi(&mut desired_rc, dlg_style, false, dlg_ex_style, dpi);
    }
    let ideal_w = (desired_rc.right - desired_rc.left).max(scale(560, dpi));
    let ideal_h = (desired_rc.bottom - desired_rc.top).max(scale(560, dpi));

    let work_rc = unsafe {
        let hmon = MonitorFromWindow(parent, MONITOR_DEFAULTTONEAREST);
        let mut mi = MONITORINFO {
            cbSize: std::mem::size_of::<MONITORINFO>() as u32,
            ..Default::default()
        };
        if GetMonitorInfoW(hmon, &mut mi).as_bool() {
            mi.rcWork
        } else {
            RECT {
                left: 0,
                top: 0,
                right: 1280,
                bottom: 720,
            }
        }
    };
    let work_w = (work_rc.right - work_rc.left).max(scale(440, dpi));
    let work_h = (work_rc.bottom - work_rc.top).max(scale(440, dpi));
    let margin = scale(16, dpi);
    let dlg_w = ideal_w.min((work_w - margin).max(scale(420, dpi)));
    let dlg_h = ideal_h.min((work_h - margin).max(scale(420, dpi)));

    // Center over parent window and clamp strictly inside the monitor work area (G8).
    let mut prc = RECT::default();
    let (cx, cy) = unsafe {
        if GetWindowRect(parent, &mut prc).is_ok() {
            (
                prc.left + ((prc.right - prc.left - dlg_w) / 2),
                prc.top + ((prc.bottom - prc.top - dlg_h) / 2),
            )
        } else {
            (
                work_rc.left + (work_w - dlg_w) / 2,
                work_rc.top + (work_h - dlg_h) / 2,
            )
        }
    };
    let pos_x = cx.clamp(work_rc.left, (work_rc.right - dlg_w).max(work_rc.left));
    let pos_y = cy.clamp(work_rc.top, (work_rc.bottom - dlg_h).max(work_rc.top));

    let state = Rc::new(DialogState {
        theme: Rc::new(ThemeResources::new(dpi, is_dark)),
        is_edit,
        initial: profile,
        lanfs_win_exe,
        drive_letters,
        probed_names: RefCell::new(Vec::new()),
        controls: RefCell::new(DialogControls::default()),
        alive: Arc::new(AtomicBool::new(true)),
        probe_gen: Cell::new(0),
        probe_in_flight: Cell::new(false),
        probe_slot: Arc::new(Mutex::new(None)),
        timeout_customized: Cell::new(is_edit),
        conns_customized: Cell::new(is_edit),
        cache_customized: Cell::new(is_edit),
        programmatic_update: Cell::new(false),
        done: Cell::new(false),
        result: RefCell::new(None),
    });

    let mut create_param = DialogCreateParam {
        state: Rc::clone(&state),
    };

    let title_str = if is_edit {
        "编辑挂载 - LanFS"
    } else {
        "新增挂载 - LanFS"
    };
    let cls_w = to_wide(DIALOG_CLASS);
    let title_w = to_wide(title_str);

    let hwnd = unsafe {
        CreateWindowExW(
            dlg_ex_style,
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            dlg_style,
            pos_x,
            pos_y,
            dlg_w,
            dlg_h,
            Some(parent),
            None,
            Some(hinst),
            Some((&mut create_param as *mut DialogCreateParam).cast()),
        )
    };

    let Ok(hwnd) = hwnd else {
        return None;
    };

    unsafe {
        let _ = EnableWindow(parent, false);
        let _ = ShowWindow(hwnd, SW_SHOW);
        let _ = SetForegroundWindow(hwnd);
    }

    // Modal Win32 message loop supporting Tab / Enter / Esc via `IsDialogMessageW`
    let mut msg = MSG::default();
    unsafe {
        while !state.done.get() {
            let ret = GetMessageW(&mut msg, None, 0, 0);
            if ret.0 <= 0 {
                if ret.0 == 0 {
                    windows::Win32::UI::WindowsAndMessaging::PostQuitMessage(msg.wParam.0 as i32);
                }
                break;
            }
            if !IsDialogMessageW(hwnd, &msg).as_bool() {
                let _ = TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    let final_result = state.result.borrow_mut().take();

    state.alive.store(false, Ordering::SeqCst);
    unsafe {
        let _ = EnableWindow(parent, true);
        let _ = DestroyWindow(hwnd);
        let _ = SetForegroundWindow(parent);
    }

    final_result
}

fn register_dialog_class(hinst: HINSTANCE) {
    REGISTER_ONCE.call_once(|| unsafe {
        let cls_w = to_wide(DIALOG_CLASS);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(dialog_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: PCWSTR(cls_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc);
    });
}

unsafe extern "system" fn dialog_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(|| dialog_wnd_proc_inner(hwnd, msg, wparam, lparam));
    match res {
        Ok(lr) => lr,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn dialog_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        if !cs.lpCreateParams.is_null() {
            let param = &*(cs.lpCreateParams as *const DialogCreateParam);
            let raw = Rc::into_raw(Rc::clone(&param.state));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const DialogState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _owned = Rc::from_raw(ptr);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    // Clone Rc for the duration of this WndProc call so reentrant WM_NCDESTROY cannot UAF.
    Rc::increment_strong_count(ptr);
    let state = Rc::from_raw(ptr);

    match msg {
        WM_CREATE => {
            apply_dwm_dark_mode(hwnd, state.theme.is_dark());
            build_dialog_controls(hwnd, &state);
            LRESULT(0)
        }
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            paint_dialog_surface(hwnd, hdc, &state);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        WM_CTLCOLOREDIT | WM_CTLCOLORLISTBOX => {
            let hdc = HDC(wparam.0 as *mut std::ffi::c_void);
            let p = state.theme.palette();
            SetTextColor(hdc, p.text);
            SetBkColor(hdc, p.input_bg);
            LRESULT(state.theme.brush_input_handle().0 as isize)
        }
        WM_CTLCOLORSTATIC | WM_CTLCOLORBTN => {
            let hdc = HDC(wparam.0 as *mut std::ffi::c_void);
            let ctl = HWND(lparam.0 as *mut std::ffi::c_void);
            let p = state.theme.palette();
            let c = state.controls.borrow();
            let is_edit_ctl = ctl == c.ed_tls_fp
                || ctl == c.ed_ram_mb
                || ctl == c.ed_disk_mb
                || ctl == c.ed_cache_dir
                || ctl == c.ed_dir_pack_kb
                || ctl == c.ed_timeout_ms
                || ctl == c.ed_data_conns
                || ctl == c.ed_file_info_ms
                || ctl == c.ed_name
                || ctl == c.ed_host
                || ctl == c.ed_port
                || ctl == c.ed_token;
            if is_edit_ctl && !IsWindowEnabled(ctl).as_bool() {
                SetTextColor(hdc, p.input_disabled_text);
                SetBkColor(hdc, p.input_disabled_bg);
                LRESULT(state.theme.brush_input_disabled_handle().0 as isize)
            } else {
                SetBkMode(hdc, TRANSPARENT);
                if ctl == c.lbl_probe_status {
                    SetTextColor(hdc, p.text_muted);
                } else if !IsWindowEnabled(ctl).as_bool() {
                    SetTextColor(hdc, p.input_disabled_text);
                } else {
                    SetTextColor(hdc, p.text);
                }
                SetBkColor(hdc, p.sheet_bg);
                LRESULT(state.theme.brush_sheet_handle().0 as isize)
            }
        }
        WM_DRAWITEM => {
            let dis = &*(lparam.0 as *const DRAWITEMSTRUCT);
            let id = dis.CtlID as i32;
            let (label, primary) = match id {
                IDC_BTN_PROBE => ("探测目标", true),
                IDC_BTN_BROWSE => ("浏览...", false),
                IDC_BTN_OK => ("确定", true),
                IDC_BTN_CANCEL => ("取消", false),
                _ => ("", false),
            };
            if !label.is_empty() {
                draw_xp_button(dis, &state.theme, label, primary);
                return LRESULT(1);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as i32;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u16;
            match id {
                IDC_BTN_PROBE => start_probe_async(hwnd, &state),
                IDC_BTN_BROWSE => {
                    if let Some(dir) = pick_folder(hwnd, "选择 LanFS 本地磁盘缓存目录") {
                        let ed = state.controls.borrow().ed_cache_dir;
                        set_window_text(ed, &dir);
                    }
                }
                IDC_SHOW_TOKEN => {
                    let (chk, ed) = {
                        let c = state.controls.borrow();
                        (c.chk_show_token, c.ed_token)
                    };
                    let checked =
                        SendMessageW(chk, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                            as usize
                            == BST_CHECKED_U32;
                    let mask_char = if checked { 0usize } else { '●' as usize };
                    let _ = SendMessageW(
                        ed,
                        EM_SETPASSWORDCHAR,
                        Some(WPARAM(mask_char)),
                        Some(LPARAM(0)),
                    );
                    let _ = InvalidateRect(Some(ed), None, true);
                }
                IDC_CACHE_MODE if code == CBN_SELCHANGE_U16 => {
                    if !state.programmatic_update.get() {
                        state.cache_customized.set(true);
                    }
                    sync_cache_controls_enabled(&state);
                }
                IDC_TIMEOUT_MS if code == EN_CHANGE_U16 => {
                    if !state.programmatic_update.get() {
                        state.timeout_customized.set(true);
                    }
                }
                IDC_DATA_CONNS if code == EN_CHANGE_U16 => {
                    if !state.programmatic_update.get() {
                        state.conns_customized.set(true);
                    }
                }
                IDC_NET_PROFILE if code == CBN_SELCHANGE_U16 => {
                    apply_network_profile_preset(&state);
                }
                IDC_TRANSPORT if code == CBN_SELCHANGE_U16 => {
                    apply_transport_change(&state);
                    invalidate_inflight_probe(&state);
                }
                IDC_TLS_FINGERPRINT if code == EN_CHANGE_U16 => {
                    if !state.programmatic_update.get() {
                        sync_transport_controls_enabled(&state);
                        invalidate_inflight_probe(&state);
                    }
                }
                IDC_TLS_INSECURE => {
                    sync_transport_controls_enabled(&state);
                    invalidate_inflight_probe(&state);
                }
                IDC_HOST | IDC_PORT | IDC_TOKEN if code == EN_CHANGE_U16 => {
                    invalidate_inflight_probe(&state);
                }
                IDC_BTN_OK => {
                    if let Some(profile) = collect_and_validate(hwnd, &state) {
                        *state.result.borrow_mut() = Some(profile);
                        state.done.set(true);
                    }
                }
                IDC_BTN_CANCEL => {
                    state.done.set(true);
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_APP_PROBE_DONE => {
            let taken = state.probe_slot.lock().take();
            if let Some((gen, key, result)) = taken {
                let cur_key = current_probe_conn_key(&state);
                if gen == state.probe_gen.get() && cur_key.as_ref() == Some(&key) {
                    state.probe_in_flight.set(false);
                    apply_probe_result(&state, result);
                }
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            state.done.set(true);
            LRESULT(0)
        }
        WM_DESTROY => LRESULT(0),
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

struct DialogLayout {
    hdr_rc: RECT,
    sheet_rc: RECT,
    g1_rc: RECT,
    g2_rc: RECT,
    g1_y0: i32,
    g2_y0: i32,
    step: i32,
    row_h: i32,
    probe_gap: i32,
    status_gap: i32,
    btn_y: i32,
    btn_h: i32,
}

impl DialogLayout {
    fn compute(rc: &RECT, dpi: u32) -> Self {
        let s = |v: i32| scale(v, dpi);
        let hdr_h = s(42);
        let pad = s(12);
        let bot_h = s(42);

        let hdr_rc = RECT {
            left: 0,
            top: 0,
            right: rc.right,
            bottom: hdr_h,
        };
        let sheet_rc = RECT {
            left: pad,
            top: hdr_h + s(8),
            right: rc.right - pad,
            bottom: (rc.bottom - bot_h).max(hdr_h + s(200)),
        };

        let g_pad_x = s(8);
        let g_top_pad = s(20);
        let g_bot_pad = s(10);
        let g_gap = s(8);
        let avail = (sheet_rc.bottom - sheet_rc.top - s(14)).max(s(320));
        let step = ((avail - s(132)) / 12).clamp(s(22), s(28));
        let row_h = (step - s(5)).clamp(s(18), s(23));
        let probe_gap = row_h + s(2);
        let status_gap = (step - s(9)).max(s(15));

        let g1_top = sheet_rc.top + s(6);
        let g1_y0 = g1_top + g_top_pad;
        let g1_y_last = g1_y0 + 5 * step + probe_gap + status_gap + step;
        let g1_rc = RECT {
            left: sheet_rc.left + g_pad_x,
            top: g1_top,
            right: sheet_rc.right - g_pad_x,
            bottom: g1_y_last + row_h + g_bot_pad,
        };

        let g2_top = g1_rc.bottom + g_gap;
        let g2_y0 = g2_top + g_top_pad;
        let g2_rc = RECT {
            left: sheet_rc.left + g_pad_x,
            top: g2_top,
            right: sheet_rc.right - g_pad_x,
            bottom: (sheet_rc.bottom - s(7)).max(g2_y0 + 5 * step + row_h + g_bot_pad),
        };

        let btn_h = s(27);
        let btn_y = sheet_rc.bottom + ((rc.bottom - sheet_rc.bottom - btn_h) / 2).max(s(5));

        Self {
            hdr_rc,
            sheet_rc,
            g1_rc,
            g2_rc,
            g1_y0,
            g2_y0,
            step,
            row_h,
            probe_gap,
            status_gap,
            btn_y,
            btn_h,
        }
    }
}

unsafe fn paint_dialog_surface(hwnd: HWND, hdc: HDC, state: &DialogState) {
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let p = state.theme.palette();
    let lay = DialogLayout::compute(&rc, state.theme.dpi);

    fill_solid(hdc, &rc, p.bg);

    let title = if state.is_edit {
        "编辑挂载"
    } else {
        "新增挂载"
    };
    draw_xp_header_banner(hdc, &lay.hdr_rc, &state.theme, title, "", "", COLORREF(0));

    fill_solid(hdc, &lay.sheet_rc, p.sheet_bg);
    draw_xp_groupbox(hdc, &lay.g1_rc, &state.theme, "连接与目标", p.sheet_bg);
    draw_xp_groupbox(hdc, &lay.g2_rc, &state.theme, "性能与缓存", p.sheet_bg);
}

unsafe fn create_ctl(
    parent: HWND,
    class: &str,
    text: &str,
    ex_style: WINDOW_EX_STYLE,
    style: WINDOW_STYLE,
    x: i32,
    y: i32,
    w: i32,
    h: i32,
    id: i32,
    font: HGDIOBJ,
) -> HWND {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let hwnd = CreateWindowExW(
        ex_style,
        PCWSTR(cls_w.as_ptr()),
        PCWSTR(txt_w.as_ptr()),
        WS_CHILD | WS_VISIBLE | style,
        x,
        y,
        w,
        h,
        Some(parent),
        Some(HMENU(id as isize as *mut std::ffi::c_void)),
        None,
        None,
    )
    .unwrap_or_default();
    let _ = SendMessageW(
        hwnd,
        WM_SETFONT,
        Some(WPARAM(font.0 as usize)),
        Some(LPARAM(1)),
    );
    hwnd
}

unsafe fn build_dialog_controls(hwnd: HWND, state: &DialogState) {
    state.programmatic_update.set(true);
    let dpi = state.theme.dpi;
    let s = |v: i32| scale(v, dpi);
    let font = HGDIOBJ(state.theme.font_normal.0 .0);
    let font_sm = HGDIOBJ(state.theme.font_small.0 .0);

    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let lay = DialogLayout::compute(&rc, dpi);
    let left_x = s(28);
    let lbl_w = s(102);
    let ctl_x = left_x + lbl_w + s(6);
    let right_edge = rc.right - s(28);
    let full_w = right_edge - ctl_x;
    let row_h = lay.row_h;
    let step = lay.step;
    let lbl_y_off = ((row_h - s(16)) / 2).max(1);
    let chk_y_off = ((row_h - s(20)) / 2).max(0);
    let mut y = lay.g1_y0;

    let p = &state.initial;
    let (host, port) = p.split_host_port();

    create_ctl(hwnd, "STATIC", "名称:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let ed_name = create_ctl(hwnd, "EDIT", &p.name, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, full_w, row_h, IDC_NAME, font);
    y += step;

    create_ctl(hwnd, "STATIC", "服务端地址:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let port_lbl_w = s(42);
    let port_ed_w = s(76);
    let host_w = full_w - port_lbl_w - port_ed_w - s(14);
    let ed_host = create_ctl(hwnd, "EDIT", &host, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, host_w, row_h, IDC_HOST, font);
    create_ctl(hwnd, "STATIC", "端口:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, ctl_x + host_w + s(10), y + lbl_y_off, port_lbl_w, s(18), 0, font);
    let ed_port = create_ctl(hwnd, "EDIT", &port.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE((ES_AUTOHSCROLL | ES_NUMBER) as u32) | WS_TABSTOP, right_edge - port_ed_w, y, port_ed_w, row_h, IDC_PORT, font);
    y += step;

    create_ctl(hwnd, "STATIC", "网络环境:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let cb_net_profile = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w,
        s(120),
        IDC_NET_PROFILE,
        font,
    );
    for np in NetworkProfile::ALL {
        let lw = to_wide(np.label_zh());
        let _ = SendMessageW(cb_net_profile, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let _ = SendMessageW(
        cb_net_profile,
        CB_SETCURSEL,
        Some(WPARAM(p.network_profile.to_combo_idx())),
        Some(LPARAM(0)),
    );
    y += step;

    create_ctl(hwnd, "STATIC", "传输协议:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let cb_transport = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w,
        s(120),
        IDC_TRANSPORT,
        font,
    );
    for tr in TransportMode::ALL {
        let lw = to_wide(tr.label_zh());
        let _ = SendMessageW(cb_transport, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let _ = SendMessageW(
        cb_transport,
        CB_SETCURSEL,
        Some(WPARAM(p.transport.to_combo_idx())),
        Some(LPARAM(0)),
    );
    y += step;

    create_ctl(hwnd, "STATIC", "证书指纹:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let skip_w = s(86);
    let ed_tls_fp = create_ctl(
        hwnd,
        "EDIT",
        &p.tls_fingerprint,
        WS_EX_CLIENTEDGE,
        WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w - skip_w - s(8),
        row_h,
        IDC_TLS_FINGERPRINT,
        font,
    );
    let chk_tls_insecure = create_ctl(
        hwnd,
        "BUTTON",
        "跳过校验",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        right_edge - skip_w,
        y + chk_y_off,
        skip_w,
        s(20),
        IDC_TLS_INSECURE,
        font,
    );
    let _ = SendMessageW(
        chk_tls_insecure,
        BM_SETCHECK,
        Some(WPARAM(if p.tls_insecure { BST_CHECKED_U32 } else { BST_UNCHECKED_U32 })),
        Some(LPARAM(0)),
    );
    y += step;

    create_ctl(hwnd, "STATIC", "目标目录:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let probe_btn_w = s(96);
    let cb_target_w = full_w - probe_btn_w - s(8);
    let cb_target = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWN as u32) | WS_VSCROLL | WS_TABSTOP,
        ctl_x,
        y,
        cb_target_w,
        s(160),
        IDC_TARGET,
        font,
    );
    if !p.target.is_empty() {
        let tw = to_wide(&p.target);
        let _ = SendMessageW(cb_target, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(tw.as_ptr() as isize)));
        set_window_text(cb_target, &p.target);
    }
    let btn_probe = create_ctl(
        hwnd,
        "BUTTON",
        "探测目标",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP,
        right_edge - probe_btn_w,
        y,
        probe_btn_w,
        row_h,
        IDC_BTN_PROBE,
        font,
    );
    y += lay.probe_gap;

    let lbl_probe_status = create_ctl(
        hwnd,
        "STATIC",
        "点击「探测目标」自动获取共享目录",
        WINDOW_EX_STYLE(0),
        SS_LEFT_STYLE,
        ctl_x,
        y,
        full_w,
        s(16),
        IDC_PROBE_STATUS,
        font_sm,
    );
    y += lay.status_gap;

    create_ctl(hwnd, "STATIC", "本地盘符:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let cb_drive = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_VSCROLL | WS_TABSTOP,
        ctl_x,
        y,
        s(146),
        s(200),
        IDC_DRIVE,
        font,
    );
    let drives = enumerate_drive_letters();
    let cur_drv = normalize_drive_letter(&p.mount);
    let mut sel_drive_idx = 0usize;
    for (idx, (drv, in_use)) in drives.iter().enumerate() {
        let label = if *in_use && *drv != cur_drv {
            format!("{drv} (已占用)")
        } else {
            drv.clone()
        };
        let lw = to_wide(&label);
        let _ = SendMessageW(cb_drive, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
        if *drv == cur_drv {
            sel_drive_idx = idx;
        }
    }
    let _ = SendMessageW(cb_drive, CB_SETCURSEL, Some(WPARAM(sel_drive_idx)), Some(LPARAM(0)));

    let chk_auto_mount = create_ctl(
        hwnd,
        "BUTTON",
        "启动时自动挂载",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        ctl_x + s(160),
        y + chk_y_off,
        full_w - s(160),
        s(20),
        IDC_AUTO_MOUNT,
        font,
    );
    let _ = SendMessageW(
        chk_auto_mount,
        BM_SETCHECK,
        Some(WPARAM(if p.auto_mount { BST_CHECKED_U32 } else { BST_UNCHECKED_U32 })),
        Some(LPARAM(0)),
    );
    y += step;

    create_ctl(hwnd, "STATIC", "访问令牌:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let show_w = s(58);
    let ed_token = create_ctl(
        hwnd,
        "EDIT",
        &p.token,
        WS_EX_CLIENTEDGE,
        WINDOW_STYLE((ES_AUTOHSCROLL | ES_PASSWORD) as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w - show_w - s(8),
        row_h,
        IDC_TOKEN,
        font,
    );
    let chk_show_token = create_ctl(
        hwnd,
        "BUTTON",
        "显示",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        right_edge - show_w,
        y + chk_y_off,
        show_w,
        s(20),
        IDC_SHOW_TOKEN,
        font,
    );

    // Group 2: 性能与缓存
    y = lay.g2_y0;
    create_ctl(hwnd, "STATIC", "缓存模式:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let cb_cache_mode = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w,
        s(120),
        IDC_CACHE_MODE,
        font,
    );
    for m in CacheMode::ALL {
        let lw = to_wide(m.label_zh());
        let _ = SendMessageW(cb_cache_mode, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let _ = SendMessageW(
        cb_cache_mode,
        CB_SETCURSEL,
        Some(WPARAM(p.cache_mode.to_combo_idx())),
        Some(LPARAM(0)),
    );
    y += step;

    let half_gap = s(14);
    let half_lbl = s(96);
    let half_ed = (full_w - half_lbl - half_gap) / 2;
    create_ctl(hwnd, "STATIC", "内存上限 (MB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let ed_ram_mb = create_ctl(hwnd, "EDIT", &p.ram_cache_mb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_RAM_MB, font);
    let col2_lbl_x = ctl_x + half_ed + half_gap;
    create_ctl(hwnd, "STATIC", "磁盘上限 (MB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + lbl_y_off, half_lbl, s(18), 0, font);
    let ed_disk_mb = create_ctl(hwnd, "EDIT", &p.disk_cache_mb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_DISK_MB, font);
    y += step;

    create_ctl(hwnd, "STATIC", "缓存目录:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let browse_w = s(72);
    let ed_cache_dir = create_ctl(hwnd, "EDIT", &p.cache_dir, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, full_w - browse_w - s(6), row_h, IDC_CACHE_DIR, font);
    let btn_browse = create_ctl(hwnd, "BUTTON", "浏览...", WINDOW_EX_STYLE(0), WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP, right_edge - browse_w, y, browse_w, row_h, IDC_BTN_BROWSE, font);
    y += step;

    create_ctl(hwnd, "STATIC", "请求超时 (ms):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let ed_timeout_ms = create_ctl(hwnd, "EDIT", &p.timeout_ms.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_TIMEOUT_MS, font);
    create_ctl(hwnd, "STATIC", "并发连接数:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + lbl_y_off, half_lbl, s(18), 0, font);
    let ed_data_conns = create_ctl(hwnd, "EDIT", &p.data_conns.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_DATA_CONNS, font);
    y += step;

    create_ctl(hwnd, "STATIC", "小文件预取 (KB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let ed_dir_pack_kb = create_ctl(hwnd, "EDIT", &p.dir_pack_max_kb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_DIR_PACK_KB, font);
    create_ctl(hwnd, "STATIC", "属性缓存 (ms):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + lbl_y_off, half_lbl, s(18), 0, font);
    let ed_file_info_ms = create_ctl(hwnd, "EDIT", &p.file_info_timeout_ms.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_FILE_INFO_MS, font);
    y += step;

    create_ctl(hwnd, "STATIC", "写入模式:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + lbl_y_off, lbl_w, s(18), 0, font);
    let cb_write_mode = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP,
        ctl_x,
        y,
        full_w,
        s(120),
        IDC_WRITE_MODE,
        font,
    );
    for wm in [WriteMode::SyncClose, WriteMode::WriteThrough] {
        let lw = to_wide(wm.label_zh());
        let _ = SendMessageW(cb_write_mode, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let _ = SendMessageW(
        cb_write_mode,
        CB_SETCURSEL,
        Some(WPARAM(if p.write_mode == WriteMode::WriteThrough { 1 } else { 0 })),
        Some(LPARAM(0)),
    );

    let btn_w = s(92);
    let btn_h = lay.btn_h;
    let btn_y = lay.btn_y;
    let _btn_cancel = create_ctl(
        hwnd,
        "BUTTON",
        "取消",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP,
        rc.right - s(14) - btn_w,
        btn_y,
        btn_w,
        btn_h,
        IDC_BTN_CANCEL,
        font,
    );
    let _btn_ok = create_ctl(
        hwnd,
        "BUTTON",
        "确定",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP,
        rc.right - s(14) - btn_w * 2 - s(10),
        btn_y,
        btn_w,
        btn_h,
        IDC_BTN_OK,
        font,
    );

    for ed in [
        ed_name,
        ed_host,
        ed_port,
        ed_tls_fp,
        ed_token,
        ed_ram_mb,
        ed_disk_mb,
        ed_cache_dir,
        ed_timeout_ms,
        ed_data_conns,
        ed_dir_pack_kb,
        ed_file_info_ms,
    ] {
        subclass_themed_edit(ed, Rc::clone(&state.theme));
    }
    for chk in [chk_auto_mount, chk_show_token, chk_tls_insecure] {
        subclass_themed_checkbox(chk, Rc::clone(&state.theme));
    }

    *state.controls.borrow_mut() = DialogControls {
        ed_name,
        ed_host,
        ed_port,
        cb_net_profile,
        cb_transport,
        ed_tls_fp,
        chk_tls_insecure,
        cb_target,
        btn_probe,
        lbl_probe_status,
        cb_drive,
        ed_token,
        chk_show_token,
        chk_auto_mount,
        cb_cache_mode,
        ed_ram_mb,
        ed_disk_mb,
        ed_cache_dir,
        btn_browse,
        ed_timeout_ms,
        ed_data_conns,
        ed_dir_pack_kb,
        ed_file_info_ms,
        cb_write_mode,
    };

    set_control_theme(chk_auto_mount, Some(""), Some(""));
    set_control_theme(chk_show_token, Some(""), Some(""));
    set_control_theme(chk_tls_insecure, Some(""), Some(""));
    if state.theme.is_dark() {
        for cb in [
            cb_net_profile,
            cb_transport,
            cb_target,
            cb_drive,
            cb_cache_mode,
            cb_write_mode,
        ] {
            set_control_theme(cb, Some("DarkMode_CFD"), None);
        }
    }

    sync_cache_controls_enabled(state);
    sync_transport_controls_enabled(state);
    state.programmatic_update.set(false);
    let _ = SetFocus(Some(ed_name));
}

/// G1: Canonical TLS control state — when `ed_tls_fp` is non-empty, `chk_tls_insecure` is
/// forced unchecked & disabled; only when fingerprint is empty can `tls_insecure` be toggled.
unsafe fn sync_transport_controls_enabled(state: &DialogState) {
    let (cb_tr, ed_fp, chk_ins) = {
        let c = state.controls.borrow();
        (c.cb_transport, c.ed_tls_fp, c.chk_tls_insecure)
    };
    let sel = SendMessageW(cb_tr, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
    let is_quic = TransportMode::from_combo_idx(sel) == TransportMode::Quic;
    let has_fp = !get_window_text(ed_fp).trim().is_empty();
    if has_fp {
        let _ = SendMessageW(
            chk_ins,
            BM_SETCHECK,
            Some(WPARAM(BST_UNCHECKED_U32)),
            Some(LPARAM(0)),
        );
    }
    let skip_checked = !has_fp
        && SendMessageW(chk_ins, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0 as usize
            == BST_CHECKED_U32;
    let _ = EnableWindow(chk_ins, is_quic && !has_fp);
    let _ = EnableWindow(ed_fp, is_quic && !skip_checked);
}

unsafe fn set_text_programmatic(state: &DialogState, hwnd: HWND, text: &str) {
    let prev = state.programmatic_update.replace(true);
    set_window_text(hwnd, text);
    state.programmatic_update.set(prev);
}

unsafe fn apply_network_profile_preset(state: &DialogState) {
    // G6: Never clobber saved values in Edit mode; in Add mode only switch exact opposite-preset defaults.
    if state.is_edit {
        return;
    }
    let (cb_np, cb_tr, cb_cache, ed_to, ed_conns) = {
        let c = state.controls.borrow();
        (
            c.cb_net_profile,
            c.cb_transport,
            c.cb_cache_mode,
            c.ed_timeout_ms,
            c.ed_data_conns,
        )
    };
    let np = NetworkProfile::from_combo_idx(
        SendMessageW(cb_np, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
    );
    let tr = TransportMode::from_combo_idx(
        SendMessageW(cb_tr, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
    );
    let cur_to = get_window_text(ed_to).trim().parse::<u64>().unwrap_or(3000);
    let cur_conns = get_window_text(ed_conns).trim().parse::<usize>().unwrap_or(6);
    let cur_cache = CacheMode::from_combo_idx(
        SendMessageW(cb_cache, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
    );

    match np {
        NetworkProfile::Wan => {
            if !state.timeout_customized.get() && cur_to == 3000 {
                set_text_programmatic(state, ed_to, "12000");
            }
            if !state.conns_customized.get() && cur_conns == 6 {
                set_text_programmatic(state, ed_conns, "4");
            }
            if !state.cache_customized.get() && cur_cache == CacheMode::None {
                let prev = state.programmatic_update.replace(true);
                let _ = SendMessageW(
                    cb_cache,
                    CB_SETCURSEL,
                    Some(WPARAM(CacheMode::Ram.to_combo_idx())),
                    Some(LPARAM(0)),
                );
                sync_cache_controls_enabled(state);
                state.programmatic_update.set(prev);
            }
        }
        NetworkProfile::Lan => {
            if tr == TransportMode::Tcp {
                if !state.timeout_customized.get() && cur_to == 12_000 {
                    set_text_programmatic(state, ed_to, "3000");
                }
                if !state.conns_customized.get() && cur_conns == 4 {
                    set_text_programmatic(state, ed_conns, "6");
                }
            }
        }
    }
}

unsafe fn apply_transport_change(state: &DialogState) {
    sync_transport_controls_enabled(state);
    if state.is_edit {
        return;
    }
    let (cb_np, cb_tr, cb_cache, ed_to, ed_conns) = {
        let c = state.controls.borrow();
        (
            c.cb_net_profile,
            c.cb_transport,
            c.cb_cache_mode,
            c.ed_timeout_ms,
            c.ed_data_conns,
        )
    };
    let np = NetworkProfile::from_combo_idx(
        SendMessageW(cb_np, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
    );
    let tr = TransportMode::from_combo_idx(
        SendMessageW(cb_tr, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
    );
    let cur_to = get_window_text(ed_to).trim().parse::<u64>().unwrap_or(3000);
    let cur_conns = get_window_text(ed_conns).trim().parse::<usize>().unwrap_or(6);
    if tr == TransportMode::Quic {
        if !state.timeout_customized.get() && cur_to == 3000 {
            set_text_programmatic(state, ed_to, "12000");
        }
        if !state.conns_customized.get() && cur_conns == 6 {
            set_text_programmatic(state, ed_conns, "4");
        }
        let cur_cache = CacheMode::from_combo_idx(
            SendMessageW(cb_cache, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
        );
        if !state.cache_customized.get() && cur_cache == CacheMode::None {
            let prev = state.programmatic_update.replace(true);
            let _ = SendMessageW(
                cb_cache,
                CB_SETCURSEL,
                Some(WPARAM(CacheMode::Ram.to_combo_idx())),
                Some(LPARAM(0)),
            );
            sync_cache_controls_enabled(state);
            state.programmatic_update.set(prev);
        }
    } else if np == NetworkProfile::Lan {
        if !state.timeout_customized.get() && cur_to == 12_000 {
            set_text_programmatic(state, ed_to, "3000");
        }
        if !state.conns_customized.get() && cur_conns == 4 {
            set_text_programmatic(state, ed_conns, "6");
        }
    }
}

unsafe fn current_probe_conn_key(state: &DialogState) -> Option<ProbeConnKey> {
    let (host, port_s, token, tr_sel, tls_fp, tls_ins) = {
        let c = state.controls.borrow();
        (
            get_window_text(c.ed_host).trim().to_string(),
            get_window_text(c.ed_port).trim().to_string(),
            get_window_text(c.ed_token),
            SendMessageW(c.cb_transport, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_tls_fp).trim().to_string(),
            SendMessageW(c.chk_tls_insecure, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                as usize
                == BST_CHECKED_U32,
        )
    };
    if host.is_empty() {
        return None;
    }
    let port_num = port_s.parse::<u16>().ok().filter(|&p| p > 0)?;
    let server = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port_num}")
    } else {
        format!("{host}:{port_num}")
    };
    let transport = TransportMode::from_combo_idx(tr_sel);
    let eff_fp = if transport == TransportMode::Quic {
        tls_fp
    } else {
        String::new()
    };
    let eff_insecure = transport == TransportMode::Quic && eff_fp.is_empty() && tls_ins;
    Some(ProbeConnKey {
        server,
        transport,
        tls_fingerprint: eff_fp,
        tls_insecure: eff_insecure,
        token,
    })
}

unsafe fn invalidate_inflight_probe(state: &DialogState) {
    if state.programmatic_update.get() {
        return;
    }
    let next_gen = state.probe_gen.get().wrapping_add(1);
    state.probe_gen.set(next_gen);
    *state.probe_slot.lock() = None;
    if state.probe_in_flight.replace(false) {
        let (btn_probe, lbl_status) = {
            let c = state.controls.borrow();
            (c.btn_probe, c.lbl_probe_status)
        };
        let _ = EnableWindow(btn_probe, true);
        set_window_text(lbl_status, "参数已变更，请重新点击「探测目标」");
    }
}

unsafe fn sync_cache_controls_enabled(state: &DialogState) {
    let (cb_mode, ed_ram, ed_disk, ed_dir, btn_browse, ed_pack) = {
        let c = state.controls.borrow();
        (
            c.cb_cache_mode,
            c.ed_ram_mb,
            c.ed_disk_mb,
            c.ed_cache_dir,
            c.btn_browse,
            c.ed_dir_pack_kb,
        )
    };
    let sel = SendMessageW(cb_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
    let mode = CacheMode::from_combo_idx(sel);
    let has_ram = mode != CacheMode::None;
    let is_hybrid = mode == CacheMode::Hybrid;
    if has_ram {
        if get_window_text(ed_ram).trim() == "0" {
            set_window_text(ed_ram, "256");
        }
        if get_window_text(ed_pack).trim() == "0" {
            set_window_text(ed_pack, "32");
        }
    }
    let _ = EnableWindow(ed_ram, has_ram);
    let _ = EnableWindow(ed_pack, has_ram);
    let _ = EnableWindow(ed_disk, is_hybrid);
    let _ = EnableWindow(ed_dir, is_hybrid);
    let _ = EnableWindow(btn_browse, is_hybrid);
}

unsafe fn start_probe_async(hwnd: HWND, state: &DialogState) {
    let (host, port, timeout_s, btn_probe, lbl_status) = {
        let c = state.controls.borrow();
        (
            get_window_text(c.ed_host).trim().to_string(),
            get_window_text(c.ed_port).trim().to_string(),
            get_window_text(c.ed_timeout_ms).trim().to_string(),
            c.btn_probe,
            c.lbl_probe_status,
        )
    };
    if host.is_empty() {
        msgbox_warn(hwnd, "提示", "请先填写服务端 IP 或主机名");
        return;
    }
    match port.parse::<u16>() {
        Ok(p) if p > 0 => {}
        _ => {
            msgbox_warn(hwnd, "提示", "请输入有效的端口号（1–65535）");
            return;
        }
    }
    let Some(key) = current_probe_conn_key(state) else {
        msgbox_warn(hwnd, "提示", "请先填写有效的服务端地址与端口");
        return;
    };

    let probe_timeout = timeout_s.parse::<u64>().unwrap_or(3000).clamp(2000, 12_000);
    let probe_opts = ProbeOptions {
        transport: key.transport,
        tls_fingerprint: key.tls_fingerprint.clone(),
        tls_insecure: key.tls_insecure,
        lanfs_win_exe: state.lanfs_win_exe.clone(),
    };

    let gen = state.probe_gen.get().wrapping_add(1);
    state.probe_gen.set(gen);
    state.probe_in_flight.set(true);

    let _ = EnableWindow(btn_probe, false);
    let proto_tag = if key.transport == TransportMode::Quic {
        "QUIC"
    } else {
        "TCP"
    };
    set_window_text(
        lbl_status,
        &format!("正在通过 {proto_tag} 探测 {} ...", key.server),
    );

    let alive = state.alive.clone();
    let slot = state.probe_slot.clone();
    let hwnd_raw = hwnd.0 as isize;
    std::thread::spawn(move || {
        let result =
            probe_server_targets_with_options(&key.server, &key.token, probe_timeout, &probe_opts);
        if alive.load(Ordering::Acquire) {
            *slot.lock() = Some((gen, key, result));
            let _ = PostMessageW(
                Some(HWND(hwnd_raw as *mut std::ffi::c_void)),
                WM_APP_PROBE_DONE,
                WPARAM(0),
                LPARAM(0),
            );
        }
    });
}

unsafe fn apply_probe_result(state: &DialogState, res: Result<ProbedTargets, String>) {
    let (cb_target, btn_probe, lbl_status) = {
        let c = state.controls.borrow();
        (c.cb_target, c.btn_probe, c.lbl_probe_status)
    };
    let _ = EnableWindow(btn_probe, true);

    match res {
        Ok(probed) => {
            // G3: Preserve previously selected target by BARE target name (stripping `[只读]` / description).
            let cur_sel = SendMessageW(cb_target, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
            let current_bare = if cur_sel >= 0 {
                state
                    .probed_names
                    .borrow()
                    .get(cur_sel as usize)
                    .cloned()
                    .unwrap_or_else(|| extract_target_name(&get_window_text(cb_target)))
            } else {
                extract_target_name(&get_window_text(cb_target))
            };
            let _ = SendMessageW(cb_target, CB_RESETCONTENT, Some(WPARAM(0)), Some(LPARAM(0)));
            let mut names = Vec::with_capacity(probed.targets.len());
            let mut select_idx: Option<usize> = None;

            for (idx, t) in probed.targets.iter().enumerate() {
                let ro_tag = if t.read_only { " [只读]" } else { "" };
                let label = if t.description.is_empty() {
                    format!("{}{}", t.name, ro_tag)
                } else {
                    format!("{}{} - {}", t.name, ro_tag, t.description)
                };
                let lw = to_wide(&label);
                let _ = SendMessageW(
                    cb_target,
                    CB_ADDSTRING,
                    Some(WPARAM(0)),
                    Some(LPARAM(lw.as_ptr() as isize)),
                );
                if (!current_bare.is_empty() && t.name == current_bare)
                    || (current_bare.is_empty() && t.name == probed.default_target)
                {
                    select_idx = Some(idx);
                }
                names.push(t.name.clone());
            }

            let count = names.len();
            *state.probed_names.borrow_mut() = names;

            if let Some(idx) = select_idx {
                let _ = SendMessageW(cb_target, CB_SETCURSEL, Some(WPARAM(idx)), Some(LPARAM(0)));
            } else if count > 0 {
                let _ = SendMessageW(cb_target, CB_SETCURSEL, Some(WPARAM(0)), Some(LPARAM(0)));
            }

            let def = if probed.default_target.is_empty() {
                "无"
            } else {
                &probed.default_target
            };
            set_window_text(
                lbl_status,
                &format!("已获取 {count} 个共享目标（默认: {def}）"),
            );
        }
        Err(e) => {
            set_window_text(lbl_status, &format!("探测失败：{e}"));
        }
    }
}

unsafe fn collect_and_validate(hwnd: HWND, state: &DialogState) -> Option<MountProfile> {
    let (
        name,
        host,
        port_s,
        net_profile_sel,
        transport_sel,
        tls_fingerprint,
        tls_insecure,
        target_sel,
        target_text,
        drive_sel,
        token,
        auto_mount,
        cache_sel,
        ram_s,
        disk_s,
        cache_dir,
        timeout_s,
        conns_s,
        dir_pack_s,
        file_info_s,
        write_sel,
    ) = {
        let c = state.controls.borrow();
        (
            get_window_text(c.ed_name).trim().to_string(),
            get_window_text(c.ed_host).trim().to_string(),
            get_window_text(c.ed_port).trim().to_string(),
            SendMessageW(c.cb_net_profile, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            SendMessageW(c.cb_transport, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_tls_fp).trim().to_string(),
            SendMessageW(c.chk_tls_insecure, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                as usize
                == BST_CHECKED_U32,
            SendMessageW(c.cb_target, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.cb_target).trim().to_string(),
            SendMessageW(c.cb_drive, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_token),
            SendMessageW(c.chk_auto_mount, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                as usize
                == BST_CHECKED_U32,
            SendMessageW(c.cb_cache_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_ram_mb).trim().to_string(),
            get_window_text(c.ed_disk_mb).trim().to_string(),
            get_window_text(c.ed_cache_dir).trim().to_string(),
            get_window_text(c.ed_timeout_ms).trim().to_string(),
            get_window_text(c.ed_data_conns).trim().to_string(),
            get_window_text(c.ed_dir_pack_kb).trim().to_string(),
            get_window_text(c.ed_file_info_ms).trim().to_string(),
            SendMessageW(c.cb_write_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
        )
    };

    let network_profile = NetworkProfile::from_combo_idx(net_profile_sel);
    let transport = TransportMode::from_combo_idx(transport_sel);

    let port: u16 = match port_s.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            msgbox_warn(hwnd, "参数校验失败", "端口号必须为 1–65535 之间的有效整数");
            return None;
        }
    };
    // G1: Enforce canonical TLS rule — non-empty fingerprint ALWAYS clears `tls_insecure`.
    let eff_fp = if transport == TransportMode::Quic {
        tls_fingerprint
    } else {
        String::new()
    };
    let eff_insecure = transport == TransportMode::Quic && eff_fp.is_empty() && tls_insecure;

    let clean_host = host.trim_matches(|ch| ch == '[' || ch == ']');
    let ip_part = clean_host.split_once('%').map(|(ip, _)| ip).unwrap_or(clean_host);
    // G5: Advisory confirmation (MB_YESNO) instead of a hard block so CA-issued IP SAN certs work.
    if transport == TransportMode::Quic
        && eff_fp.is_empty()
        && !eff_insecure
        && ip_part.parse::<std::net::IpAddr>().is_ok()
    {
        let proceed = msgbox_confirm(
            hwnd,
            "QUIC 证书校验提示",
            "未填写 SHA-256 证书指纹，系统将使用默认根证书校验该 IP。\n\n• 若服务端使用自签名证书：请点「否」返回，填入服务端日志中的 SHA-256 指纹（或仅在测试时勾选「跳过校验」）。\n• 若服务端已配置受信任 CA 签发的 IP 证书：请点「是」继续保存。",
        );
        if !proceed {
            return None;
        }
    }

    let server = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };

    let target = if target_sel >= 0 {
        let probed = state.probed_names.borrow();
        if let Some(clean_name) = probed.get(target_sel as usize) {
            clean_name.clone()
        } else {
            extract_target_name(&target_text)
        }
    } else {
        extract_target_name(&target_text)
    };

    let mount = if drive_sel >= 0 {
        state
            .drive_letters
            .get(drive_sel as usize)
            .cloned()
            .unwrap_or_else(|| "X:".to_string())
    } else {
        "X:".to_string()
    };

    let cache_mode = CacheMode::from_combo_idx(cache_sel);
    let write_mode = if write_sel == 1 {
        WriteMode::WriteThrough
    } else {
        WriteMode::SyncClose
    };

    let mut profile = MountProfile {
        id: state.initial.id.clone(),
        name,
        server,
        target,
        mount,
        token,
        auto_mount,
        network_profile,
        transport,
        tls_fingerprint: eff_fp,
        tls_insecure: eff_insecure,
        timeout_ms: timeout_s.parse::<u64>().unwrap_or(3000),
        data_conns: conns_s.parse::<usize>().unwrap_or(6),
        cache_mode,
        ram_cache_mb: if cache_mode == CacheMode::None {
            0
        } else {
            ram_s.parse::<usize>().unwrap_or(256)
        },
        cache_dir,
        disk_cache_mb: if cache_mode == CacheMode::Hybrid {
            disk_s.parse::<u64>().unwrap_or(0)
        } else {
            0
        },
        dir_pack_max_kb: if cache_mode == CacheMode::None {
            0
        } else {
            dir_pack_s.parse::<u32>().unwrap_or(32)
        },
        file_info_timeout_ms: file_info_s.parse::<u32>().unwrap_or(1000),
        write_mode,
    };

    if let Err(e) = profile.validate() {
        msgbox_warn(hwnd, "参数校验失败", &e);
        return None;
    }
    profile.sanitize();
    Some(profile)
}

fn extract_target_name(raw: &str) -> String {
    let trimmed = raw.trim();
    let head = trimmed.split_once(" - ").map(|(h, _)| h).unwrap_or(trimmed);
    let head = head.split_once(" [").map(|(h, _)| h).unwrap_or(head);
    let head = head.split_once(' ').map(|(h, _)| h).unwrap_or(head);
    head.trim().to_string()
}
