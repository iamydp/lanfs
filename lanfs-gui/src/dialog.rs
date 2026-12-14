#![cfg(windows)]

use crate::config::{
    normalize_drive_letter, CacheMode, MountDefaults, MountProfile, WriteMode,
};
use crate::probe::{probe_server_targets, ProbedTargets};
use crate::theme::{
    draw_xp_button, draw_xp_groupbox, draw_xp_header_banner, fill_solid, ThemeResources,
};
use crate::win32_util::{
    apply_dwm_dark_mode, enumerate_drive_letters, get_window_text, msgbox_warn, pick_folder, scale,
    set_control_theme, set_window_text, to_wide,
};
use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Once};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, EndPaint, InvalidateRect, SetBkColor, SetBkMode, SetTextColor, HDC, HGDIOBJ,
    PAINTSTRUCT, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, EM_SETPASSWORDCHAR};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, SetFocus};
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
const IDC_BTN_OK: i32 = 1;
const IDC_BTN_CANCEL: i32 = 2;

const CBN_SELCHANGE_U16: u16 = 1;
const BST_CHECKED_U32: usize = 1;
const BST_UNCHECKED_U32: usize = 0;

static REGISTER_ONCE: Once = Once::new();

#[derive(Default)]
struct DialogControls {
    ed_name: HWND,
    ed_host: HWND,
    ed_port: HWND,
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

type ProbeResultSlot = Arc<Mutex<Option<(u64, Result<ProbedTargets, String>)>>>;

struct DialogState {
    theme: ThemeResources,
    is_edit: bool,
    initial: MountProfile,
    drive_letters: Vec<String>,
    probed_names: RefCell<Vec<String>>,
    controls: RefCell<DialogControls>,
    alive: Arc<AtomicBool>,
    probe_gen: Cell<u64>,
    probe_slot: ProbeResultSlot,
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
    dpi: u32,
    is_dark: bool,
) -> Option<MountProfile> {
    let is_edit = initial.is_some();
    let drives = enumerate_drive_letters();
    let drive_letters: Vec<String> = drives.iter().map(|(d, _)| d.clone()).collect();
    let mut profile = initial
        .cloned()
        .unwrap_or_else(|| MountProfile::from_defaults(defaults));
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

    let dlg_w = scale(560, dpi);
    let dlg_h = scale(620, dpi);

    // Center over parent window
    let mut prc = RECT::default();
    let (pos_x, pos_y) = unsafe {
        if GetWindowRect(parent, &mut prc).is_ok() {
            let cx = prc.left + ((prc.right - prc.left - dlg_w) / 2);
            let cy = prc.top + ((prc.bottom - prc.top - dlg_h) / 2);
            (cx.max(24), cy.max(24))
        } else {
            (180, 120)
        }
    };

    let state = Rc::new(DialogState {
        theme: ThemeResources::new(dpi, is_dark),
        is_edit,
        initial: profile,
        drive_letters,
        probed_names: RefCell::new(Vec::new()),
        controls: RefCell::new(DialogControls::default()),
        alive: Arc::new(AtomicBool::new(true)),
        probe_gen: Cell::new(0),
        probe_slot: Arc::new(Mutex::new(None)),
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
            WS_EX_DLGMODALFRAME,
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VISIBLE,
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
            let probe_lbl = state.controls.borrow().lbl_probe_status;
            SetBkMode(hdc, TRANSPARENT);
            if ctl == probe_lbl {
                SetTextColor(hdc, p.text_muted);
            } else {
                SetTextColor(hdc, p.text);
            }
            SetBkColor(hdc, p.sheet_bg);
            LRESULT(state.theme.brush_sheet_handle().0 as isize)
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
                    sync_cache_controls_enabled(&state);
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
            if let Some((gen, result)) = taken {
                if gen == state.probe_gen.get() {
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

unsafe fn paint_dialog_surface(hwnd: HWND, hdc: HDC, state: &DialogState) {
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let dpi = state.theme.dpi;
    let p = state.theme.palette();

    fill_solid(hdc, &rc, p.bg);

    let hdr_h = scale(44, dpi);
    let hdr_rc = RECT {
        left: 0,
        top: 0,
        right: rc.right,
        bottom: hdr_h,
    };
    let title = if state.is_edit {
        "编辑挂载"
    } else {
        "新增挂载"
    };
    draw_xp_header_banner(hdc, &hdr_rc, &state.theme, title, "", "", COLORREF(0));

    let pad = scale(12, dpi);
    let bot_h = scale(44, dpi);
    let sheet_rc = RECT {
        left: pad,
        top: hdr_h + scale(10, dpi),
        right: rc.right - pad,
        bottom: rc.bottom - bot_h,
    };
    fill_solid(hdc, &sheet_rc, p.sheet_bg);

    let g1 = RECT {
        left: sheet_rc.left + scale(8, dpi),
        top: sheet_rc.top + scale(6, dpi),
        right: sheet_rc.right - scale(8, dpi),
        bottom: sheet_rc.top + scale(212, dpi),
    };
    draw_xp_groupbox(hdc, &g1, &state.theme, "连接目标", p.sheet_bg);

    let g2 = RECT {
        left: sheet_rc.left + scale(8, dpi),
        top: g1.bottom + scale(10, dpi),
        right: sheet_rc.right - scale(8, dpi),
        bottom: sheet_rc.bottom - scale(8, dpi),
    };
    draw_xp_groupbox(hdc, &g2, &state.theme, "传输与缓存", p.sheet_bg);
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
    let dpi = state.theme.dpi;
    let s = |v: i32| scale(v, dpi);
    let font = HGDIOBJ(state.theme.font_normal.0 .0);
    let font_sm = HGDIOBJ(state.theme.font_small.0 .0);

    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let left_x = s(32);
    let lbl_w = s(92);
    let ctl_x = left_x + lbl_w + s(6);
    let right_edge = rc.right - s(32);
    let full_w = right_edge - ctl_x;
    let row_h = s(24);
    let mut y = s(80);

    let p = &state.initial;
    let (host, port) = p.split_host_port();

    create_ctl(hwnd, "STATIC", "名称:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let ed_name = create_ctl(hwnd, "EDIT", &p.name, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, full_w, row_h, IDC_NAME, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "服务端 IP:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let port_lbl_w = s(42);
    let port_ed_w = s(76);
    let host_w = full_w - port_lbl_w - port_ed_w - s(14);
    let ed_host = create_ctl(hwnd, "EDIT", &host, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, host_w, row_h, IDC_HOST, font);
    create_ctl(hwnd, "STATIC", "端口:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, ctl_x + host_w + s(10), y + s(3), port_lbl_w, s(20), 0, font);
    let ed_port = create_ctl(hwnd, "EDIT", &port.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE((ES_AUTOHSCROLL | ES_NUMBER) as u32) | WS_TABSTOP, right_edge - port_ed_w, y, port_ed_w, row_h, IDC_PORT, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "目标目录:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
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
    y += s(26);

    let lbl_probe_status = create_ctl(
        hwnd,
        "STATIC",
        "点击「探测目标」获取服务端共享列表",
        WINDOW_EX_STYLE(0),
        SS_LEFT_STYLE,
        ctl_x,
        y,
        full_w,
        s(18),
        IDC_PROBE_STATUS,
        font_sm,
    );
    y += s(24);

    create_ctl(hwnd, "STATIC", "本地盘符:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let cb_drive = create_ctl(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_VSCROLL | WS_TABSTOP,
        ctl_x,
        y,
        s(130),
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
        ctl_x + s(148),
        y + s(2),
        full_w - s(148),
        s(22),
        IDC_AUTO_MOUNT,
        font,
    );
    let _ = SendMessageW(
        chk_auto_mount,
        BM_SETCHECK,
        Some(WPARAM(if p.auto_mount { BST_CHECKED_U32 } else { BST_UNCHECKED_U32 })),
        Some(LPARAM(0)),
    );
    y += s(32);

    create_ctl(hwnd, "STATIC", "访问令牌:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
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
        y + s(2),
        show_w,
        s(20),
        IDC_SHOW_TOKEN,
        font,
    );

    // Group 2: 传输与缓存
    y = s(300);
    create_ctl(hwnd, "STATIC", "缓存模式:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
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
    y += s(32);

    let half_gap = s(14);
    let half_lbl = s(92);
    let half_ed = (full_w - half_lbl - half_gap) / 2;
    create_ctl(hwnd, "STATIC", "内存上限(MB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let ed_ram_mb = create_ctl(hwnd, "EDIT", &p.ram_cache_mb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_RAM_MB, font);
    let col2_lbl_x = ctl_x + half_ed + half_gap;
    create_ctl(hwnd, "STATIC", "磁盘上限(MB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + s(3), half_lbl, s(20), 0, font);
    let ed_disk_mb = create_ctl(hwnd, "EDIT", &p.disk_cache_mb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_DISK_MB, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "缓存目录:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let browse_w = s(72);
    let ed_cache_dir = create_ctl(hwnd, "EDIT", &p.cache_dir, WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, ctl_x, y, full_w - browse_w - s(6), row_h, IDC_CACHE_DIR, font);
    let btn_browse = create_ctl(hwnd, "BUTTON", "浏览...", WINDOW_EX_STYLE(0), WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP, right_edge - browse_w, y, browse_w, row_h, IDC_BTN_BROWSE, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "请求超时(ms):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let ed_timeout_ms = create_ctl(hwnd, "EDIT", &p.timeout_ms.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_TIMEOUT_MS, font);
    create_ctl(hwnd, "STATIC", "并发连接数:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + s(3), half_lbl, s(20), 0, font);
    let ed_data_conns = create_ctl(hwnd, "EDIT", &p.data_conns.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_DATA_CONNS, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "小文件预取(KB):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
    let ed_dir_pack_kb = create_ctl(hwnd, "EDIT", &p.dir_pack_max_kb.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, ctl_x, y, half_ed, row_h, IDC_DIR_PACK_KB, font);
    create_ctl(hwnd, "STATIC", "属性缓存(ms):", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, col2_lbl_x, y + s(3), half_lbl, s(20), 0, font);
    let ed_file_info_ms = create_ctl(hwnd, "EDIT", &p.file_info_timeout_ms.to_string(), WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, col2_lbl_x + half_lbl, y, right_edge - (col2_lbl_x + half_lbl), row_h, IDC_FILE_INFO_MS, font);
    y += s(32);

    create_ctl(hwnd, "STATIC", "写入模式:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, left_x, y + s(3), lbl_w, s(20), 0, font);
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
    let btn_h = s(28);
    let btn_y = rc.bottom - s(36);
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

    *state.controls.borrow_mut() = DialogControls {
        ed_name,
        ed_host,
        ed_port,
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
    if state.theme.is_dark() {
        for cb in [cb_target, cb_drive, cb_cache_mode, cb_write_mode] {
            set_control_theme(cb, Some("DarkMode_CFD"), None);
        }
    }

    sync_cache_controls_enabled(state);
    let _ = SetFocus(Some(ed_name));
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
    let (host, port, token, btn_probe, lbl_status) = {
        let c = state.controls.borrow();
        (
            get_window_text(c.ed_host).trim().to_string(),
            get_window_text(c.ed_port).trim().to_string(),
            get_window_text(c.ed_token),
            c.btn_probe,
            c.lbl_probe_status,
        )
    };
    if host.is_empty() {
        msgbox_warn(hwnd, "提示", "请先输入服务端 IP 或主机名");
        return;
    }
    let port_num: u16 = match port.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            msgbox_warn(hwnd, "提示", "请输入有效的端口号 (1–65535)");
            return;
        }
    };
    let server = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port_num}")
    } else {
        format!("{host}:{port_num}")
    };

    let gen = state.probe_gen.get().wrapping_add(1);
    state.probe_gen.set(gen);

    let _ = EnableWindow(btn_probe, false);
    set_window_text(lbl_status, &format!("正在探测 {server} ..."));

    let alive = state.alive.clone();
    let slot = state.probe_slot.clone();
    let hwnd_raw = hwnd.0 as isize;
    std::thread::spawn(move || {
        let result = probe_server_targets(&server, &token, 3000);
        if alive.load(Ordering::Acquire) {
            *slot.lock() = Some((gen, result));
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
            let current_text = get_window_text(cb_target).trim().to_string();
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
                if (!current_text.is_empty() && t.name == current_text)
                    || (current_text.is_empty() && t.name == probed.default_target)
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
                &format!("已获取 {count} 个目标（默认: {def}）"),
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

    let port: u16 = match port_s.parse::<u16>() {
        Ok(p) if p > 0 => p,
        _ => {
            msgbox_warn(hwnd, "参数校验失败", "端口号必须为 1–65535 之间的有效整数");
            return None;
        }
    };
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
    if let Some((head, _)) = trimmed.split_once(' ') {
        head.trim().to_string()
    } else {
        trimmed.to_string()
    }
}
