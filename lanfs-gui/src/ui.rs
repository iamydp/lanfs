#![cfg(windows)]

use crate::autostart;
use crate::chart::{paint_oscilloscope, ChartMode};
use crate::config::{
    CacheMode, ClientConfig, ConfigLoadStatus, MountDefaults, MountProfile, NetworkProfile,
    ThemeMode, TransportMode, WriteMode,
};
use crate::dialog::show_mount_dialog;
use crate::icons::IconBadge;
use crate::stats::{
    format_bytes, format_mbps_compact, format_server_with_transport, format_transport_badge,
    format_uptime, AggregateSnapshot, HistorySample, LanfsStatsLine, MountState, RuntimeStore,
};
use crate::supervisor::{Supervisor, WM_APP_STATE_DIRTY};
use crate::theme::{
    draw_line, draw_text_line, draw_xp_button, draw_xp_groupbox, draw_xp_header_banner,
    draw_xp_status_bar, draw_xp_tab_strip, fill_gradient_v, fill_solid, rgb,
    subclass_themed_checkbox, subclass_themed_edit, ThemeResources,
};
use crate::tray::{
    show_context_menu, TrayController, IDM_TRAY_AUTOSTART, IDM_TRAY_EXIT, IDM_TRAY_MOUNT_ALL,
    IDM_TRAY_MOUNT_BASE, IDM_TRAY_OPEN, IDM_TRAY_THEME_DARK, IDM_TRAY_THEME_LIGHT,
    IDM_TRAY_THEME_SYSTEM, IDM_TRAY_UNMOUNT_ALL, WM_APP_TRAY,
};
use crate::win32_util::{
    apply_dwm_dark_mode, copy_text_to_clipboard, get_window_text, is_windows_system_dark,
    msgbox_confirm, msgbox_err, msgbox_info, msgbox_warn, open_file_with_shell, open_in_explorer,
    pick_folder, scale, set_control_theme, set_window_text, to_wide, wide_to_string, OwnedBitmap,
    OwnedMemDc,
};
use parking_lot::Mutex;
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::{Arc, Once};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, RECT, WPARAM};
use windows::Win32::Graphics::Gdi::{
    BeginPaint, BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, EndPaint, InvalidateRect,
    RedrawWindow, SelectObject, SetBkColor, SetBkMode, SetTextColor, DT_CENTER, DT_END_ELLIPSIS,
    DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER, HDC, HGDIOBJ, PAINTSTRUCT, RDW_ALLCHILDREN,
    RDW_ERASE, RDW_FRAME, RDW_INVALIDATE, RDW_UPDATENOW, SRCCOPY, TRANSPARENT,
};
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::System::Threading::{GetCurrentProcess, SetProcessWorkingSetSize};
use windows::Win32::UI::Controls::{
    InitCommonControlsEx, CDRF_DODEFAULT, CDRF_NOTIFYITEMDRAW, CDRF_NOTIFYSUBITEMDRAW,
    CDRF_SKIPDEFAULT, CDDS_ITEMPREPAINT, CDDS_PREPAINT, CDDS_SUBITEM, DRAWITEMSTRUCT,
    EM_SCROLLCARET, EM_SETSEL, ICC_LISTVIEW_CLASSES, ICC_STANDARD_CLASSES, INITCOMMONCONTROLSEX,
    LVCFMT_CENTER, LVCFMT_LEFT, LVCFMT_RIGHT, LVCF_FMT, LVCF_TEXT, LVCF_WIDTH, LVCOLUMNW,
    LVIF_STATE, LVIF_TEXT, LVITEMW, LVNI_SELECTED, LVM_DELETEITEM, LVM_GETHEADER,
    LVM_GETITEMCOUNT, LVM_GETNEXTITEM, LVM_INSERTCOLUMNW, LVM_INSERTITEMW, LVM_SETBKCOLOR,
    LVM_SETCOLUMNWIDTH, LVM_SETEXTENDEDLISTVIEWSTYLE, LVM_SETITEMTEXTW, LVM_SETTEXTBKCOLOR,
    LVM_SETTEXTCOLOR, LVS_EX_DOUBLEBUFFER, LVS_EX_FULLROWSELECT, LVS_EX_GRIDLINES, LVS_REPORT,
    LVS_SHOWSELALWAYS, LVS_SINGLESEL, NMCUSTOMDRAW, NMHDR, NMLISTVIEW, NMLVCUSTOMDRAW,
    NM_CUSTOMDRAW, NM_DBLCLK, WC_LISTVIEWW,
};
use windows::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows::Win32::UI::Input::KeyboardAndMouse::{EnableWindow, IsWindowEnabled};
use windows::Win32::UI::Shell::{DefSubclassProc, RemoveWindowSubclass, SetWindowSubclass};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect, GetMessageW,
    GetWindowLongPtrW, IsIconic, KillTimer, LoadCursorW, MoveWindow, PostQuitMessage,
    RegisterClassExW, RegisterWindowMessageW, SendMessageW, SetForegroundWindow, SetTimer,
    SetWindowLongPtrW, ShowWindow, TranslateMessage, BM_GETCHECK, BM_SETCHECK, BS_AUTOCHECKBOX,
    BS_OWNERDRAW, CBS_DROPDOWNLIST, CB_ADDSTRING, CB_GETCURSEL, CB_RESETCONTENT, CB_SETCURSEL,
    CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, ES_AUTOHSCROLL, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_NUMBER, ES_READONLY, GWLP_USERDATA, HMENU, ICON_BIG, ICON_SMALL, IDC_ARROW, MINMAXINFO, MSG,
    SW_HIDE, SW_RESTORE, SW_SHOW, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND, WM_CREATE,
    WM_CTLCOLORBTN, WM_CTLCOLOREDIT, WM_CTLCOLORLISTBOX, WM_CTLCOLORSTATIC, WM_DESTROY,
    WM_DRAWITEM, WM_ENDSESSION, WM_ERASEBKGND, WM_GETMINMAXINFO, WM_LBUTTONDBLCLK, WM_LBUTTONDOWN,
    WM_NCCREATE, WM_NCDESTROY, WM_NOTIFY, WM_PAINT, WM_QUERYENDSESSION, WM_RBUTTONUP, WM_SETFONT,
    WM_SETICON, WM_SETTINGCHANGE, WM_SIZE, WM_THEMECHANGED, WM_TIMER, WNDCLASSEXW, WS_BORDER,
    WS_CHILD, WS_CLIPCHILDREN, WS_EX_CLIENTEDGE, WS_OVERLAPPEDWINDOW, WS_TABSTOP, WS_VSCROLL,
};
const SS_LEFT_STYLE: WINDOW_STYLE = WINDOW_STYLE(0);

pub const MAIN_WINDOW_CLASS: &str = "LanFS_MainWindowClass";
pub const SHOW_MAIN_MSG_NAME: &str = "LanFS_ShowMainWindow_Msg";
const SCOPE_WINDOW_CLASS: &str = "LanFS_ScopeWndClass";
const METRICS_WINDOW_CLASS: &str = "LanFS_MetricsWndClass";

const TIMER_REFRESH_ID: usize = 1;
const TAB_LABELS: [&str; 4] = ["挂载管理", "网络统计", "高级设置", "运行日志"];

// Control IDs
const IDC_LISTVIEW: i32 = 1001;
const IDC_BTN_ADD: i32 = 1002;
const IDC_BTN_EDIT: i32 = 1003;
const IDC_BTN_DELETE: i32 = 1004;
const IDC_BTN_TOGGLE: i32 = 1005;
const IDC_BTN_EXPLORER: i32 = 1006;
const IDC_BTN_MOUNT_ALL: i32 = 1007;
const IDC_BTN_UNMOUNT_ALL: i32 = 1008;

const IDC_STATS_TARGET_CB: i32 = 1101;
const IDC_STATS_BADGE: i32 = 1102;
const IDC_SCOPE_BW: i32 = 1103;
const IDC_SCOPE_IOPS: i32 = 1104;
const IDC_METRICS_PANEL: i32 = 1105;

const IDC_SET_TARGET_CB: i32 = 1201;
const IDC_SET_TIMEOUT: i32 = 1202;
const IDC_SET_CONNS: i32 = 1203;
const IDC_SET_CACHE_MODE: i32 = 1204;
const IDC_SET_RAM_MB: i32 = 1205;
const IDC_SET_DISK_MB: i32 = 1206;
const IDC_SET_CACHE_DIR: i32 = 1207;
const IDC_SET_BROWSE: i32 = 1208;
const IDC_SET_DIR_PACK: i32 = 1209;
const IDC_SET_FILE_INFO: i32 = 1210;
const IDC_SET_WRITE_MODE: i32 = 1211;
const IDC_SET_AUTOSTART: i32 = 1212;
const IDC_SET_MIN_TRAY: i32 = 1213;
const IDC_SET_OPEN_CFG: i32 = 1214;
const IDC_SET_SAVE: i32 = 1215;
const IDC_SET_THEME_MODE: i32 = 1216;
const IDC_SET_THEME_HINT: i32 = 1217;
const IDC_SET_NET_PROFILE: i32 = 1218;
const IDC_SET_TRANSPORT: i32 = 1219;
const LV_SUBCLASS_ID: usize = 7001;

const LV_COL_TITLES: [&str; 8] = [
    "名称",
    "状态",
    "服务端",
    "目标",
    "盘符",
    "速率 (↓/↑)",
    "延迟",
    "自启",
];

const IDC_LOG_EDIT: i32 = 1301;
const IDC_LOG_COUNT: i32 = 1302;
const IDC_LOG_CLEAR: i32 = 1303;
const IDC_LOG_COPY: i32 = 1304;

const CBN_SELCHANGE_U16: u16 = 1;
const LVN_ITEMCHANGED_U32: u32 = (-101i32) as u32;
const BST_CHECKED_U32: usize = 1;
const BST_UNCHECKED_U32: usize = 0;

static REGISTER_CLASSES: Once = Once::new();

#[derive(Default)]
struct UiControls {
    // Tab 1: Mount Manager
    listview: HWND,
    lv_header: HWND,
    btn_add: HWND,
    btn_edit: HWND,
    btn_delete: HWND,
    btn_toggle: HWND,
    btn_explorer: HWND,
    btn_mount_all: HWND,
    btn_unmount_all: HWND,

    // Tab 2: Network & Performance
    lbl_stats_target: HWND,
    cb_stats_target: HWND,
    lbl_stats_badge: HWND,
    scope_bw: HWND,
    scope_iops: HWND,
    metrics_panel: HWND,

    // Tab 3: Advanced Settings
    lbl_set_target: HWND,
    cb_set_target: HWND,
    set_static_labels: Vec<HWND>,
    cb_set_net_profile: HWND,
    cb_set_transport: HWND,
    ed_set_timeout: HWND,
    ed_set_conns: HWND,
    cb_set_cache_mode: HWND,
    ed_set_ram_mb: HWND,
    ed_set_disk_mb: HWND,
    ed_set_cache_dir: HWND,
    btn_set_browse: HWND,
    ed_set_dir_pack: HWND,
    ed_set_file_info: HWND,
    cb_set_write_mode: HWND,
    cb_set_theme_mode: HWND,
    lbl_set_theme_hint: HWND,
    chk_set_autostart: HWND,
    chk_set_min_tray: HWND,
    btn_set_open_cfg: HWND,
    btn_set_save: HWND,

    // Tab 4: Event Logs
    ed_log: HWND,
    lbl_log_count: HWND,
    btn_log_clear: HWND,
    btn_log_copy: HWND,
}

impl UiControls {
    fn tab_handles(&self, tab: usize) -> Vec<HWND> {
        match tab {
            0 => vec![
                self.listview,
                self.btn_add,
                self.btn_edit,
                self.btn_delete,
                self.btn_toggle,
                self.btn_explorer,
                self.btn_mount_all,
                self.btn_unmount_all,
            ],
            1 => vec![
                self.lbl_stats_target,
                self.cb_stats_target,
                self.lbl_stats_badge,
                self.scope_bw,
                self.scope_iops,
                self.metrics_panel,
            ],
            2 => {
                let mut v = vec![
                    self.lbl_set_target,
                    self.cb_set_target,
                    self.cb_set_net_profile,
                    self.cb_set_transport,
                    self.ed_set_timeout,
                    self.ed_set_conns,
                    self.cb_set_cache_mode,
                    self.ed_set_ram_mb,
                    self.ed_set_disk_mb,
                    self.ed_set_cache_dir,
                    self.btn_set_browse,
                    self.ed_set_dir_pack,
                    self.ed_set_file_info,
                    self.cb_set_write_mode,
                    self.cb_set_theme_mode,
                    self.lbl_set_theme_hint,
                    self.chk_set_autostart,
                    self.chk_set_min_tray,
                    self.btn_set_open_cfg,
                    self.btn_set_save,
                ];
                v.extend_from_slice(&self.set_static_labels);
                v
            }
            3 => vec![
                self.ed_log,
                self.lbl_log_count,
                self.btn_log_clear,
                self.btn_log_copy,
            ],
            _ => Vec::new(),
        }
    }
}

struct MainCreateParam {
    app: Rc<AppState>,
}

struct ScopeChildState {
    app: Rc<AppState>,
    mode: ChartMode,
}

struct ScopeCreateParam {
    state: Rc<ScopeChildState>,
}

struct MetricsChildState {
    app: Rc<AppState>,
}

struct MetricsCreateParam {
    state: Rc<MetricsChildState>,
}

/// RAII guard tracking whether a modal dialog / message box / popup menu is active on the UI thread.
struct ModalGuard<'a>(&'a Cell<u32>);

impl<'a> ModalGuard<'a> {
    fn enter(counter: &'a Cell<u32>) -> Self {
        counter.set(counter.get().saturating_add(1));
        Self(counter)
    }
}

impl Drop for ModalGuard<'_> {
    fn drop(&mut self) {
        self.0.set(self.0.get().saturating_sub(1));
    }
}

struct AppState {
    theme: Rc<ThemeResources>,
    config_path: PathBuf,
    config: RefCell<ClientConfig>,
    supervisor: Supervisor,
    tray: RefCell<Option<TrayController>>,
    controls: RefCell<UiControls>,
    active_tab: Cell<usize>,
    tab_rects: RefCell<Vec<RECT>>,
    /// Selected mount ID in Tab 2 (`None` = aggregate 「全部挂载汇总」)
    stats_selected_id: RefCell<Option<String>>,
    /// Selected index in Tab 3 (`0` = default template, `1+i` = mounts[i])
    settings_selected_idx: Cell<usize>,
    last_log_revision: Cell<u64>,
    toggle_btn_is_unmount: Cell<bool>,
    status_hint: RefCell<String>,
    modal_depth: Cell<u32>,
    exiting: Cell<bool>,
    msg_taskbar_created: u32,
    msg_show_main: u32,
}

pub fn run_gui(start_minimized_arg: bool) -> i32 {
    unsafe {
        let icc = INITCOMMONCONTROLSEX {
            dwSize: std::mem::size_of::<INITCOMMONCONTROLSEX>() as u32,
            dwICC: ICC_LISTVIEW_CLASSES | ICC_STANDARD_CLASSES,
        };
        let _ = InitCommonControlsEx(&icc);
    }

    let hinst = unsafe {
        match GetModuleHandleW(None) {
            Ok(h) => HINSTANCE(h.0),
            Err(_) => return 1,
        }
    };
    register_window_classes(hinst);

    let (cfg, config_path, load_status) = ClientConfig::load_or_create_default();
    let store = Arc::new(Mutex::new(RuntimeStore::default()));
    let supervisor = Supervisor::new(store);
    supervisor.log_info(&format!(
        "LanFS 管理器已启动 (配置文件: {})",
        config_path.display()
    ));

    let mut suppress_auto_mount = false;
    let mut initial_status_hint = "就绪".to_string();
    if let ConfigLoadStatus::CorruptFallback { error, backup_path } = load_status {
        suppress_auto_mount = true;
        supervisor.log_warn(&error);
        if let Some(bak) = backup_path {
            supervisor.log_warn(&format!(
                "已将损坏的原配置文件备份至: {}",
                bak.display()
            ));
        }
        initial_status_hint = "配置解析失败：已备份原文件并暂停自动挂载，请检查日志".to_string();
    }

    let sys_dpi = unsafe { GetDpiForSystem() }.max(96);
    let initial_dark = cfg.theme_mode.resolve_is_dark(is_windows_system_dark());
    let theme = Rc::new(ThemeResources::new(sys_dpi, initial_dark));
    let msg_taskbar_created = unsafe { RegisterWindowMessageW(PCWSTR(to_wide("TaskbarCreated").as_ptr())) };
    let msg_show_main = unsafe { RegisterWindowMessageW(PCWSTR(to_wide(SHOW_MAIN_MSG_NAME).as_ptr())) };

    let state = Rc::new(AppState {
        theme,
        config_path,
        config: RefCell::new(cfg),
        supervisor,
        tray: RefCell::new(None),
        controls: RefCell::new(UiControls::default()),
        active_tab: Cell::new(0),
        tab_rects: RefCell::new(Vec::new()),
        stats_selected_id: RefCell::new(None),
        settings_selected_idx: Cell::new(0),
        last_log_revision: Cell::new(u64::MAX),
        toggle_btn_is_unmount: Cell::new(false),
        status_hint: RefCell::new(initial_status_hint),
        modal_depth: Cell::new(0),
        exiting: Cell::new(false),
        msg_taskbar_created,
        msg_show_main,
    });

    let mut create_param = MainCreateParam {
        app: Rc::clone(&state),
    };

    let win_w = scale(980, sys_dpi);
    let win_h = scale(740, sys_dpi);
    let cls_w = to_wide(MAIN_WINDOW_CLASS);
    let title_w = to_wide("LanFS 网络文件系统管理器");

    let hwnd = unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(cls_w.as_ptr()),
            PCWSTR(title_w.as_ptr()),
            WS_OVERLAPPEDWINDOW | WS_CLIPCHILDREN,
            120,
            80,
            win_w,
            win_h,
            None,
            None,
            Some(hinst),
            Some((&mut create_param as *mut MainCreateParam).cast()),
        )
    };

    let Ok(hwnd) = hwnd else {
        return 1;
    };

    unsafe {
        if let Some(ref ic) = state.theme.icon_large {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_BIG as usize)),
                Some(LPARAM(ic.0 .0 as isize)),
            );
        }
        if let Some(ref ic) = state.theme.icon_small_active {
            let _ = SendMessageW(
                hwnd,
                WM_SETICON,
                Some(WPARAM(ICON_SMALL as usize)),
                Some(LPARAM(ic.0 .0 as isize)),
            );
        }

        state.supervisor.set_notify_hwnd(hwnd);

        let mut tray = TrayController::new(hwnd);
        tray.add(
            state.theme.tray_icon(IconBadge::Idle),
            "LanFS: 0 个已挂载 | ↓0.0 Mbps ↑0.0 Mbps",
        );
        *state.tray.borrow_mut() = Some(tray);

        if !suppress_auto_mount {
            let cfg_snap = state.config.borrow().clone();
            state.supervisor.mount_auto_targets(&cfg_snap);
        }

        if start_minimized_arg {
            let _ = ShowWindow(hwnd, SW_HIDE);
            let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
        } else {
            let _ = ShowWindow(hwnd, SW_SHOW);
        }

        let _ = SetTimer(Some(hwnd), TIMER_REFRESH_ID, 500, None);
        refresh_all_views(hwnd, &state);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, None, 0, 0).0 > 0 {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        // `state` (`Rc<AppState>`) drops safely here AFTER all WndProc & modal loops have exited.
        msg.wParam.0 as i32
    }
}

fn register_window_classes(hinst: HINSTANCE) {
    REGISTER_CLASSES.call_once(|| unsafe {
        let main_w = to_wide(MAIN_WINDOW_CLASS);
        let wc_main = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(main_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: PCWSTR(main_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc_main);

        let scope_w = to_wide(SCOPE_WINDOW_CLASS);
        let wc_scope = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(scope_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: PCWSTR(scope_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc_scope);

        let metrics_w = to_wide(METRICS_WINDOW_CLASS);
        let wc_metrics = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(metrics_wnd_proc),
            hInstance: hinst,
            hCursor: LoadCursorW(None, IDC_ARROW).unwrap_or_default(),
            lpszClassName: PCWSTR(metrics_w.as_ptr()),
            ..Default::default()
        };
        RegisterClassExW(&wc_metrics);
    });
}

// ============================================================================
// Main Window Procedure
// ============================================================================

unsafe extern "system" fn main_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(|| main_wnd_proc_inner(hwnd, msg, wparam, lparam));
    match res {
        Ok(lr) => lr,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn main_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        if !cs.lpCreateParams.is_null() {
            let param = &*(cs.lpCreateParams as *const MainCreateParam);
            let raw = Rc::into_raw(Rc::clone(&param.app));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const AppState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _owned = Rc::from_raw(ptr);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    // Hold a strong Rc reference for the entire duration of this WndProc invocation so
    // any reentrant WM_NCDESTROY during nested modal loops cannot UAF `AppState`.
    Rc::increment_strong_count(ptr);
    let state_rc = Rc::from_raw(ptr);
    let state: &AppState = &state_rc;

    if msg == state.msg_show_main && state.msg_show_main != 0 {
        restore_main_window(hwnd);
        return LRESULT(0);
    }
    if msg == state.msg_taskbar_created && state.msg_taskbar_created != 0 {
        update_tray_visuals(state);
        return LRESULT(0);
    }

    match msg {
        WM_CREATE => {
            build_main_controls(hwnd, &state_rc);
            apply_theme_to_controls(hwnd, state);
            layout_main_controls(hwnd, state);
            switch_tab(hwnd, state, 0);
            LRESULT(0)
        }
        WM_GETMINMAXINFO => {
            let mmi = &mut *(lparam.0 as *mut MINMAXINFO);
            let dpi = GetDpiForWindow(hwnd).max(96);
            mmi.ptMinTrackSize.x = scale(920, dpi);
            mmi.ptMinTrackSize.y = scale(680, dpi);
            LRESULT(0)
        }
        WM_SIZE => {
            layout_main_controls(hwnd, state);
            let _ = InvalidateRect(Some(hwnd), None, false);
            LRESULT(0)
        }
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            paint_main_window(hwnd, hdc, state);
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
            let c = state.controls.borrow();
            let p = state.theme.palette();
            if ctl == c.ed_log {
                SetTextColor(hdc, p.log_text);
                SetBkColor(hdc, p.log_bg);
                LRESULT(state.theme.brush_log_handle().0 as isize)
            } else {
                let is_set_edit = ctl == c.ed_set_timeout
                    || ctl == c.ed_set_conns
                    || ctl == c.ed_set_dir_pack
                    || ctl == c.ed_set_file_info
                    || ctl == c.ed_set_ram_mb
                    || ctl == c.ed_set_disk_mb
                    || ctl == c.ed_set_cache_dir;
                if is_set_edit && !IsWindowEnabled(ctl).as_bool() {
                    SetTextColor(hdc, p.input_disabled_text);
                    SetBkColor(hdc, p.input_disabled_bg);
                    LRESULT(state.theme.brush_input_disabled_handle().0 as isize)
                } else {
                    SetBkMode(hdc, TRANSPARENT);
                    if !IsWindowEnabled(ctl).as_bool() {
                        SetTextColor(hdc, p.input_disabled_text);
                    } else {
                        SetTextColor(hdc, p.text);
                    }
                    SetBkColor(hdc, p.sheet_bg);
                    LRESULT(state.theme.brush_sheet_handle().0 as isize)
                }
            }
        }
        WM_LBUTTONDOWN => {
            let x = (lparam.0 & 0xFFFF) as i16 as i32;
            let y = ((lparam.0 >> 16) & 0xFFFF) as i16 as i32;
            let clicked_tab = {
                let rects = state.tab_rects.borrow();
                rects
                    .iter()
                    .position(|r| x >= r.left && x < r.right && y >= r.top && y < r.bottom)
            };
            if let Some(tab) = clicked_tab {
                switch_tab(hwnd, state, tab);
            }
            LRESULT(0)
        }
        WM_DRAWITEM => {
            let dis = &*(lparam.0 as *const DRAWITEMSTRUCT);
            let id = dis.CtlID as i32;
            let (label, primary) = match id {
                IDC_BTN_ADD => ("新增...", true),
                IDC_BTN_EDIT => ("编辑...", false),
                IDC_BTN_DELETE => ("删除", false),
                IDC_BTN_TOGGLE => (
                    if state.toggle_btn_is_unmount.get() {
                        "卸载"
                    } else {
                        "挂载"
                    },
                    false,
                ),
                IDC_BTN_EXPLORER => ("打开目录", false),
                IDC_BTN_MOUNT_ALL => ("全部挂载", false),
                IDC_BTN_UNMOUNT_ALL => ("全部卸载", false),
                IDC_SET_BROWSE => ("浏览...", false),
                IDC_SET_OPEN_CFG => ("打开 config.json", false),
                IDC_SET_SAVE => ("保存设置", true),
                IDC_LOG_CLEAR => ("清空日志", false),
                IDC_LOG_COPY => ("复制全部", false),
                _ => ("", false),
            };
            if !label.is_empty() {
                draw_xp_button(dis, &state.theme, label, primary);
                return LRESULT(1);
            }
            LRESULT(0)
        }
        WM_NOTIFY => handle_wm_notify(hwnd, state, lparam),
        WM_COMMAND => {
            let id = (wparam.0 & 0xFFFF) as usize;
            let code = ((wparam.0 >> 16) & 0xFFFF) as u16;
            handle_wm_command(hwnd, state, id, code);
            LRESULT(0)
        }
        WM_TIMER if wparam.0 == TIMER_REFRESH_ID => {
            {
                let mut store = state.supervisor.store.lock();
                let _ = store.tick_500ms();
            }
            refresh_all_views(hwnd, state);
            LRESULT(0)
        }
        WM_SETTINGCHANGE => {
            let should_check = if lparam.0 == 0 {
                true
            } else {
                let p = lparam.0 as *const u16;
                let mut len = 0usize;
                while len < 64 && *p.add(len) != 0 {
                    len += 1;
                }
                let slice = std::slice::from_raw_parts(p, len);
                let name = wide_to_string(slice);
                name.eq_ignore_ascii_case("ImmersiveColorSet")
            };
            if should_check {
                evaluate_and_apply_theme(hwnd, state, false);
                update_theme_hint_label(state);
            }
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_THEMECHANGED => {
            evaluate_and_apply_theme(hwnd, state, false);
            update_theme_hint_label(state);
            DefWindowProcW(hwnd, msg, wparam, lparam)
        }
        WM_APP_STATE_DIRTY => {
            state.supervisor.clear_dirty_flag();
            refresh_all_views(hwnd, state);
            LRESULT(0)
        }
        WM_APP_TRAY => {
            let evt = (lparam.0 & 0xFFFF) as u32;
            if evt == WM_LBUTTONDBLCLK {
                restore_main_window(hwnd);
            } else if evt == WM_RBUTTONUP {
                // Ignore tray context menu while a modal dialog/messagebox is open.
                if state.modal_depth.get() > 0 || state.exiting.get() {
                    let _ = SetForegroundWindow(hwnd);
                    return LRESULT(0);
                }
                // Snapshot config & mount states and DROP ALL locks/borrows BEFORE entering
                // TrackPopupMenu's nested modal message loop (prevents self-deadlock & RefCell panic).
                let cfg_snap = state.config.borrow().clone();
                let states_snap: HashMap<String, MountState> = {
                    let store_guard = state.supervisor.store.lock();
                    store_guard
                        .mounts
                        .iter()
                        .map(|(k, v)| (k.clone(), v.state))
                        .collect()
                };
                let _guard = ModalGuard::enter(&state.modal_depth);
                show_context_menu(hwnd, &cfg_snap, &states_snap);
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            if state.modal_depth.get() > 0 {
                return LRESULT(0);
            }
            let minimize = state.config.borrow().minimize_to_tray;
            if !state.exiting.get() && minimize {
                let _ = ShowWindow(hwnd, SW_HIDE);
                let _ = SetProcessWorkingSetSize(GetCurrentProcess(), usize::MAX, usize::MAX);
            } else {
                graceful_exit_app(hwnd, state);
            }
            LRESULT(0)
        }
        WM_QUERYENDSESSION => LRESULT(1),
        WM_ENDSESSION => {
            if wparam.0 != 0 {
                state.exiting.set(true);
                state.supervisor.clear_notify_hwnd();
                state.supervisor.stop_all_blocking();
                if let Some(ref mut tray) = *state.tray.borrow_mut() {
                    tray.remove();
                }
            }
            LRESULT(0)
        }
        WM_DESTROY => {
            let _ = KillTimer(Some(hwnd), TIMER_REFRESH_ID);
            state.supervisor.clear_notify_hwnd();
            if let Some(ref mut tray) = *state.tray.borrow_mut() {
                tray.remove();
            }
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn restore_main_window(hwnd: HWND) {
    if IsIconic(hwnd).as_bool() {
        let _ = ShowWindow(hwnd, SW_RESTORE);
    } else {
        let _ = ShowWindow(hwnd, SW_SHOW);
    }
    let _ = SetForegroundWindow(hwnd);
}

unsafe fn graceful_exit_app(hwnd: HWND, state: &AppState) {
    if state.exiting.replace(true) {
        return;
    }
    let _ = KillTimer(Some(hwnd), TIMER_REFRESH_ID);
    *state.status_hint.borrow_mut() = "正在安全卸载所有 LanFS 挂载点并退出...".to_string();
    let _ = InvalidateRect(Some(hwnd), None, false);
    state.supervisor.clear_notify_hwnd();
    state.supervisor.stop_all_blocking();
    if let Some(ref mut tray) = *state.tray.borrow_mut() {
        tray.remove();
    }
    let _ = DestroyWindow(hwnd);
}

// ============================================================================
// Main Window Double-Buffered Painting
// ============================================================================

struct LayoutMetrics {
    hdr_rc: RECT,
    tab_strip_rc: RECT,
    sheet_rc: RECT,
    status_rc: RECT,
}

fn compute_layout(rc: &RECT, dpi: u32) -> LayoutMetrics {
    let hdr_h = scale(48, dpi);
    let status_h = scale(26, dpi);
    let pad = scale(10, dpi);
    let tab_h = scale(28, dpi);

    let hdr_rc = RECT {
        left: 0,
        top: 0,
        right: rc.right,
        bottom: hdr_h,
    };
    let tab_strip_rc = RECT {
        left: pad,
        top: hdr_h + scale(8, dpi),
        right: rc.right - pad,
        bottom: hdr_h + scale(8, dpi) + tab_h,
    };
    let sheet_rc = RECT {
        left: pad,
        top: tab_strip_rc.bottom,
        right: rc.right - pad,
        bottom: rc.bottom - status_h - scale(8, dpi),
    };
    let status_rc = RECT {
        left: 0,
        top: rc.bottom - status_h,
        right: rc.right,
        bottom: rc.bottom,
    };
    LayoutMetrics {
        hdr_rc,
        tab_strip_rc,
        sheet_rc,
        status_rc,
    }
}

unsafe fn paint_main_window(hwnd: HWND, paint_dc: HDC, state: &AppState) {
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let w = (rc.right - rc.left).max(1);
    let h = (rc.bottom - rc.top).max(1);

    let mem_dc = OwnedMemDc(CreateCompatibleDC(Some(paint_dc)));
    if mem_dc.0.is_invalid() {
        return;
    }
    let mem_bmp = OwnedBitmap(CreateCompatibleBitmap(paint_dc, w, h));
    if mem_bmp.0.is_invalid() {
        return;
    }
    let old_bmp = SelectObject(mem_dc.0, HGDIOBJ(mem_bmp.0 .0));

    let dpi = state.theme.dpi;
    let layout = compute_layout(&rc, dpi);
    let pal = state.theme.palette();

    // Window backdrop: WinXP Luna `#ECE9D8` (Light) or Royale Noir `#1E2127` (Dark)
    fill_solid(mem_dc.0, &rc, pal.bg);

    // Aggregate status snapshot for header pill & status bar
    let agg: AggregateSnapshot = state.supervisor.store.lock().compute_aggregate();
    let pill_dot = if agg.alert_count > 0 {
        rgb(0xFF, 0x48, 0x38)
    } else if agg.mounted_count > 0 {
        rgb(0x30, 0xFF, 0x60)
    } else {
        rgb(0xC0, 0xD0, 0xE8)
    };
    let pill_text = format!(
        "{} 个已挂载 | ↓{} ↑{}",
        agg.mounted_count,
        format_mbps_compact(agg.stats.rx_bps),
        format_mbps_compact(agg.stats.tx_bps)
    );
    draw_xp_header_banner(
        mem_dc.0,
        &layout.hdr_rc,
        &state.theme,
        "LanFS 网络文件系统管理器",
        "",
        &pill_text,
        pill_dot,
    );

    let tab_rects = draw_xp_tab_strip(
        mem_dc.0,
        &layout.tab_strip_rc,
        &layout.sheet_rc,
        &state.theme,
        &TAB_LABELS,
        state.active_tab.get(),
    );
    *state.tab_rects.borrow_mut() = tab_rects;

    // Tab 3 XP GroupBox frames painted directly on the sheet behind controls
    if state.active_tab.get() == 2 {
        paint_tab3_groupboxes(mem_dc.0, &layout.sheet_rc, &state.theme);
    }

    let left_hint = state.status_hint.borrow().clone();
    let total_mounts = state.config.borrow().mounts.len();
    let mid_pane = format!("运行中: {} / {}", agg.active_count, total_mounts);
    let right_pane = format!(
        "累计 ↓{}  ↑{}",
        format_bytes(agg.stats.rx_bytes_total),
        format_bytes(agg.stats.tx_bytes_total)
    );
    draw_xp_status_bar(
        mem_dc.0,
        &layout.status_rc,
        &state.theme,
        &left_hint,
        &mid_pane,
        &right_pane,
    );

    let _ = BitBlt(paint_dc, 0, 0, w, h, Some(mem_dc.0), 0, 0, SRCCOPY);
    SelectObject(mem_dc.0, old_bmp);
}

struct Tab3Layout {
    g1: RECT,
    g2: RECT,
    g3: RECT,
    g1_y0: i32,
    g2_y0: i32,
    g3_y0: i32,
    step: i32,
    row_h: i32,
}

impl Tab3Layout {
    fn compute(sheet: &RECT, dpi: u32) -> Self {
        let s = |v: i32| scale(v, dpi);
        let left = sheet.left + s(14);
        let right = sheet.right - s(14);
        let btn_area_top = sheet.bottom - s(50);

        let g1_top = sheet.top + s(44);
        let avail = (btn_area_top - g1_top).max(s(340));
        // Compact gracefully if window is shrunk near minimum track size while keeping zero overlap (G8).
        let row_h = s(23);
        let step = ((avail - s(160)) / 9).clamp(s(26), s(29));
        let top_pad = s(21);
        let bot_pad = s(12);
        let g_gap = s(8);

        let g1_y0 = g1_top + top_pad;
        let g1 = RECT {
            left,
            top: g1_top,
            right,
            bottom: g1_y0 + 3 * step + row_h + bot_pad,
        };

        let g2_top = g1.bottom + g_gap;
        let g2_y0 = g2_top + top_pad;
        let g2 = RECT {
            left,
            top: g2_top,
            right,
            bottom: g2_y0 + 2 * step + row_h + bot_pad,
        };

        let g3_top = g2.bottom + g_gap;
        let g3_y0 = g3_top + top_pad;
        let g3_min_bot = g3_y0 + s(30) + s(26) + s(22) + s(10);
        let g3 = RECT {
            left,
            top: g3_top,
            right,
            bottom: btn_area_top.max(g3_min_bot),
        };

        Self {
            g1,
            g2,
            g3,
            g1_y0,
            g2_y0,
            g3_y0,
            step,
            row_h,
        }
    }
}

unsafe fn paint_tab3_groupboxes(hdc: HDC, sheet: &RECT, theme: &ThemeResources) {
    let bg = theme.palette().sheet_bg;
    let lay = Tab3Layout::compute(sheet, theme.dpi);
    draw_xp_groupbox(hdc, &lay.g1, theme, "连接与传输", bg);
    draw_xp_groupbox(hdc, &lay.g2, theme, "本地缓存", bg);
    draw_xp_groupbox(hdc, &lay.g3, theme, "外观与系统", bg);
}

// ============================================================================
// Control Creation & Dynamic Layout
// ============================================================================

unsafe fn mk_child(
    parent: HWND,
    class: &str,
    text: &str,
    ex_style: WINDOW_EX_STYLE,
    style: WINDOW_STYLE,
    id: i32,
    font: HGDIOBJ,
) -> HWND {
    let cls_w = to_wide(class);
    let txt_w = to_wide(text);
    let h = CreateWindowExW(
        ex_style,
        PCWSTR(cls_w.as_ptr()),
        PCWSTR(txt_w.as_ptr()),
        WS_CHILD | style,
        0,
        0,
        10,
        10,
        Some(parent),
        Some(HMENU(id as isize as *mut std::ffi::c_void)),
        None,
        None,
    )
    .unwrap_or_default();
    let _ = SendMessageW(h, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
    h
}

unsafe fn build_main_controls(hwnd: HWND, state_rc: &Rc<AppState>) {
    let state: &AppState = state_rc;
    let font = HGDIOBJ(state.theme.font_normal.0 .0);
    let font_bold = HGDIOBJ(state.theme.font_bold.0 .0);
    let font_mono = HGDIOBJ(state.theme.font_mono.0 .0);
    let dpi = state.theme.dpi;
    let s = |v: i32| scale(v, dpi);

    // ---- Tab 1: Mount Manager ----
    let lv_cls = WC_LISTVIEWW;
    let listview = CreateWindowExW(
        WS_EX_CLIENTEDGE,
        lv_cls,
        PCWSTR::null(),
        WS_CHILD
            | WINDOW_STYLE(LVS_REPORT | LVS_SINGLESEL | LVS_SHOWSELALWAYS)
            | WS_TABSTOP,
        0,
        0,
        100,
        100,
        Some(hwnd),
        Some(HMENU(IDC_LISTVIEW as isize as *mut std::ffi::c_void)),
        None,
        None,
    )
    .unwrap_or_default();
    let _ = SendMessageW(listview, WM_SETFONT, Some(WPARAM(font.0 as usize)), Some(LPARAM(1)));
    let ex_lv = (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER) as isize;
    let _ = SendMessageW(
        listview,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        Some(WPARAM(ex_lv as usize)),
        Some(LPARAM(ex_lv)),
    );

    let cols: [(&str, i32, i32); 8] = [
        ("名称", s(184), LVCFMT_LEFT.0),
        ("状态", s(72), LVCFMT_CENTER.0),
        ("服务端", s(240), LVCFMT_LEFT.0),
        ("目标", s(102), LVCFMT_LEFT.0),
        ("盘符", s(48), LVCFMT_CENTER.0),
        ("速率 (↓/↑)", s(146), LVCFMT_RIGHT.0),
        ("延迟", s(68), LVCFMT_RIGHT.0),
        ("自启", s(44), LVCFMT_CENTER.0),
    ];
    for (i, (title, width, fmt)) in cols.iter().enumerate() {
        let mut tw = to_wide(title);
        let col = LVCOLUMNW {
            mask: LVCF_TEXT | LVCF_WIDTH | LVCF_FMT,
            fmt: windows::Win32::UI::Controls::LVCOLUMNW_FORMAT(*fmt),
            cx: *width,
            pszText: PWSTR(tw.as_mut_ptr()),
            ..Default::default()
        };
        let _ = SendMessageW(
            listview,
            LVM_INSERTCOLUMNW,
            Some(WPARAM(i)),
            Some(LPARAM(&col as *const LVCOLUMNW as isize)),
        );
    }
    let lv_header = HWND(
        SendMessageW(listview, LVM_GETHEADER, Some(WPARAM(0)), Some(LPARAM(0))).0
            as *mut std::ffi::c_void,
    );
    // Subclass the ListView so we intercept SysHeader32's NM_CUSTOMDRAW for dark/light header painting.
    // Transfer an owned Rc clone to the subclass; reclaimed in `WM_NCDESTROY` (or immediately on failure).
    let lv_ref_raw = Rc::into_raw(Rc::clone(state_rc));
    if !SetWindowSubclass(
        listview,
        Some(listview_subclass_proc),
        LV_SUBCLASS_ID,
        lv_ref_raw as usize,
    )
    .as_bool()
    {
        let _ = Rc::from_raw(lv_ref_raw);
    }

    let mk_btn = |text: &str, id: i32| {
        mk_child(
            hwnd,
            "BUTTON",
            text,
            WINDOW_EX_STYLE(0),
            WINDOW_STYLE(BS_OWNERDRAW as u32) | WS_TABSTOP,
            id,
            font,
        )
    };
    let btn_add = mk_btn("新增...", IDC_BTN_ADD);
    let btn_edit = mk_btn("编辑...", IDC_BTN_EDIT);
    let btn_delete = mk_btn("删除", IDC_BTN_DELETE);
    let btn_toggle = mk_btn("挂载", IDC_BTN_TOGGLE);
    let btn_explorer = mk_btn("打开目录", IDC_BTN_EXPLORER);
    let btn_mount_all = mk_btn("全部挂载", IDC_BTN_MOUNT_ALL);
    let btn_unmount_all = mk_btn("全部卸载", IDC_BTN_UNMOUNT_ALL);

    // ---- Tab 2: Network & Performance ----
    let lbl_stats_target = mk_child(hwnd, "STATIC", "监控目标:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, 0, font_bold);
    let cb_stats_target = mk_child(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_VSCROLL | WS_TABSTOP,
        IDC_STATS_TARGET_CB,
        font,
    );
    let lbl_stats_badge = mk_child(hwnd, "STATIC", "汇总视图", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, IDC_STATS_BADGE, font);

    let scope_cls = to_wide(SCOPE_WINDOW_CLASS);
    let mut bw_param = ScopeCreateParam {
        state: Rc::new(ScopeChildState {
            app: Rc::clone(state_rc),
            mode: ChartMode::Bandwidth,
        }),
    };
    let scope_bw = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        PCWSTR(scope_cls.as_ptr()),
        PCWSTR::null(),
        WS_CHILD,
        0,
        0,
        10,
        10,
        Some(hwnd),
        Some(HMENU(IDC_SCOPE_BW as isize as *mut std::ffi::c_void)),
        None,
        Some((&mut bw_param as *mut ScopeCreateParam).cast()),
    )
    .unwrap_or_default();

    let mut iops_param = ScopeCreateParam {
        state: Rc::new(ScopeChildState {
            app: Rc::clone(state_rc),
            mode: ChartMode::IopsAndCache,
        }),
    };
    let scope_iops = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        PCWSTR(scope_cls.as_ptr()),
        PCWSTR::null(),
        WS_CHILD,
        0,
        0,
        10,
        10,
        Some(hwnd),
        Some(HMENU(IDC_SCOPE_IOPS as isize as *mut std::ffi::c_void)),
        None,
        Some((&mut iops_param as *mut ScopeCreateParam).cast()),
    )
    .unwrap_or_default();

    let metrics_cls = to_wide(METRICS_WINDOW_CLASS);
    let mut met_param = MetricsCreateParam {
        state: Rc::new(MetricsChildState {
            app: Rc::clone(state_rc),
        }),
    };
    let metrics_panel = CreateWindowExW(
        WINDOW_EX_STYLE(0),
        PCWSTR(metrics_cls.as_ptr()),
        PCWSTR::null(),
        WS_CHILD,
        0,
        0,
        10,
        10,
        Some(hwnd),
        Some(HMENU(IDC_METRICS_PANEL as isize as *mut std::ffi::c_void)),
        None,
        Some((&mut met_param as *mut MetricsCreateParam).cast()),
    )
    .unwrap_or_default();

    // ---- Tab 3: Advanced Settings ----
    let lbl_set_target = mk_child(hwnd, "STATIC", "配置目标:", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, 0, font_bold);
    let cb_set_target = mk_child(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_VSCROLL | WS_TABSTOP,
        IDC_SET_TARGET_CB,
        font,
    );

    let set_label_texts = [
        "请求超时 (ms):",
        "并发连接数:",
        "小文件预取 (KB):",
        "属性缓存 (ms):",
        "写入模式:",
        "缓存模式:",
        "内存上限 (MB):",
        "磁盘上限 (MB):",
        "缓存目录:",
        "外观主题:",
        "网络环境:",
        "传输协议:",
    ];
    let mut set_static_labels = Vec::with_capacity(set_label_texts.len());
    for txt in set_label_texts {
        set_static_labels.push(mk_child(
            hwnd,
            "STATIC",
            txt,
            WINDOW_EX_STYLE(0),
            SS_LEFT_STYLE,
            0,
            font,
        ));
    }

    let cb_set_net_profile = mk_child(hwnd, "COMBOBOX", "", WINDOW_EX_STYLE(0), WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP, IDC_SET_NET_PROFILE, font);
    for np in NetworkProfile::ALL {
        let lw = to_wide(np.label_zh());
        let _ = SendMessageW(cb_set_net_profile, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let cb_set_transport = mk_child(hwnd, "COMBOBOX", "", WINDOW_EX_STYLE(0), WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP, IDC_SET_TRANSPORT, font);
    for tr in TransportMode::ALL {
        let lw = to_wide(tr.label_zh());
        let _ = SendMessageW(cb_set_transport, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }

    let ed_set_timeout = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_TIMEOUT, font);
    let ed_set_conns = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_CONNS, font);
    let ed_set_dir_pack = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_DIR_PACK, font);
    let ed_set_file_info = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_FILE_INFO, font);
    let cb_set_write_mode = mk_child(hwnd, "COMBOBOX", "", WINDOW_EX_STYLE(0), WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP, IDC_SET_WRITE_MODE, font);
    for wm in [WriteMode::SyncClose, WriteMode::WriteThrough] {
        let lw = to_wide(wm.label_zh());
        let _ = SendMessageW(cb_set_write_mode, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }

    let cb_set_cache_mode = mk_child(hwnd, "COMBOBOX", "", WINDOW_EX_STYLE(0), WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP, IDC_SET_CACHE_MODE, font);
    for cm in CacheMode::ALL {
        let lw = to_wide(cm.label_zh());
        let _ = SendMessageW(cb_set_cache_mode, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(lw.as_ptr() as isize)));
    }
    let ed_set_ram_mb = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_RAM_MB, font);
    let ed_set_disk_mb = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_NUMBER as u32) | WS_TABSTOP, IDC_SET_DISK_MB, font);
    let ed_set_cache_dir = mk_child(hwnd, "EDIT", "", WS_EX_CLIENTEDGE, WINDOW_STYLE(ES_AUTOHSCROLL as u32) | WS_TABSTOP, IDC_SET_CACHE_DIR, font);
    let btn_set_browse = mk_btn("浏览...", IDC_SET_BROWSE);

    let cb_set_theme_mode = mk_child(
        hwnd,
        "COMBOBOX",
        "",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(CBS_DROPDOWNLIST as u32) | WS_TABSTOP,
        IDC_SET_THEME_MODE,
        font,
    );
    for tm in [ThemeMode::System, ThemeMode::Light, ThemeMode::Dark] {
        let lw = to_wide(tm.label_zh());
        let _ = SendMessageW(
            cb_set_theme_mode,
            CB_ADDSTRING,
            Some(WPARAM(0)),
            Some(LPARAM(lw.as_ptr() as isize)),
        );
    }
    let lbl_set_theme_hint = mk_child(
        hwnd,
        "STATIC",
        "",
        WINDOW_EX_STYLE(0),
        SS_LEFT_STYLE,
        IDC_SET_THEME_HINT,
        font,
    );

    let chk_set_autostart = mk_child(
        hwnd,
        "BUTTON",
        "开机自动启动（静默驻留托盘）",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        IDC_SET_AUTOSTART,
        font,
    );
    let chk_set_min_tray = mk_child(
        hwnd,
        "BUTTON",
        "关闭窗口时最小化到托盘",
        WINDOW_EX_STYLE(0),
        WINDOW_STYLE(BS_AUTOCHECKBOX as u32) | WS_TABSTOP,
        IDC_SET_MIN_TRAY,
        font,
    );
    let btn_set_open_cfg = mk_btn("打开 config.json", IDC_SET_OPEN_CFG);
    let btn_set_save = mk_btn("保存设置", IDC_SET_SAVE);

    // ---- Tab 4: Event Logs (word-wrapped Consolas monospace view) ----
    let ed_log = mk_child(
        hwnd,
        "EDIT",
        "",
        WS_EX_CLIENTEDGE,
        WINDOW_STYLE((ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL) as u32)
            | WS_VSCROLL
            | WS_BORDER,
        IDC_LOG_EDIT,
        font_mono,
    );
    let lbl_log_count = mk_child(hwnd, "STATIC", "共 0 条日志", WINDOW_EX_STYLE(0), SS_LEFT_STYLE, IDC_LOG_COUNT, font);
    let btn_log_clear = mk_btn("清空日志", IDC_LOG_CLEAR);
    let btn_log_copy = mk_btn("复制全部", IDC_LOG_COPY);

    for ed in [
        ed_set_timeout,
        ed_set_conns,
        ed_set_dir_pack,
        ed_set_file_info,
        ed_set_ram_mb,
        ed_set_disk_mb,
        ed_set_cache_dir,
    ] {
        subclass_themed_edit(ed, Rc::clone(&state.theme));
    }
    for chk in [chk_set_autostart, chk_set_min_tray] {
        subclass_themed_checkbox(chk, Rc::clone(&state.theme));
    }

    *state.controls.borrow_mut() = UiControls {
        listview,
        lv_header,
        btn_add,
        btn_edit,
        btn_delete,
        btn_toggle,
        btn_explorer,
        btn_mount_all,
        btn_unmount_all,
        lbl_stats_target,
        cb_stats_target,
        lbl_stats_badge,
        scope_bw,
        scope_iops,
        metrics_panel,
        lbl_set_target,
        cb_set_target,
        set_static_labels,
        cb_set_net_profile,
        cb_set_transport,
        ed_set_timeout,
        ed_set_conns,
        cb_set_cache_mode,
        ed_set_ram_mb,
        ed_set_disk_mb,
        ed_set_cache_dir,
        btn_set_browse,
        ed_set_dir_pack,
        ed_set_file_info,
        cb_set_write_mode,
        cb_set_theme_mode,
        lbl_set_theme_hint,
        chk_set_autostart,
        chk_set_min_tray,
        btn_set_open_cfg,
        btn_set_save,
        ed_log,
        lbl_log_count,
        btn_log_clear,
        btn_log_copy,
    };

    populate_target_combos(state);
    load_settings_form(state);
}

unsafe fn layout_main_controls(hwnd: HWND, state: &AppState) {
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let dpi = state.theme.dpi;
    let s = |v: i32| scale(v, dpi);
    let layout = compute_layout(&rc, dpi);
    let sh = layout.sheet_rc;
    let pad = s(14);
    let in_l = sh.left + pad;
    let in_r = sh.right - pad;
    let in_t = sh.top + pad;
    let in_b = sh.bottom - pad;
    let in_w = (in_r - in_l).max(100);
    let in_h = (in_b - in_t).max(100);

    let c = state.controls.borrow();

    // ---- Tab 1 Layout ----
    let btn_h = s(28);
    let lv_h = (in_h - btn_h - s(12)).max(120);
    let _ = MoveWindow(c.listview, in_l, in_t, in_w, lv_h, true);
    // Keep Name & Server columns wide enough so `[QUIC·弱网·待生效]` is never clipped (G12).
    let base_sum = s(904);
    let extra = (in_w - base_sum - s(6)).max(0);
    let col_name_w = s(184) + (extra * 55) / 100;
    let col_srv_w = s(240) + (extra - (extra * 55) / 100);
    let _ = SendMessageW(
        c.listview,
        LVM_SETCOLUMNWIDTH,
        Some(WPARAM(0)),
        Some(LPARAM(col_name_w as isize)),
    );
    let _ = SendMessageW(
        c.listview,
        LVM_SETCOLUMNWIDTH,
        Some(WPARAM(2)),
        Some(LPARAM(col_srv_w as isize)),
    );
    let by = in_t + lv_h + s(10);
    let gap = s(8);
    let mut bx = in_l;
    for (h, w) in [
        (c.btn_add, s(86)),
        (c.btn_edit, s(74)),
        (c.btn_delete, s(66)),
        (c.btn_toggle, s(76)),
        (c.btn_explorer, s(88)),
    ] {
        let _ = MoveWindow(h, bx, by, w, btn_h, true);
        bx += w + gap;
    }
    let w_all = s(88);
    let _ = MoveWindow(c.btn_unmount_all, in_r - w_all, by, w_all, btn_h, true);
    let _ = MoveWindow(
        c.btn_mount_all,
        in_r - w_all * 2 - gap,
        by,
        w_all,
        btn_h,
        true,
    );

    // ---- Tab 2 Layout ----
    let top_bar_h = s(26);
    let _ = MoveWindow(c.lbl_stats_target, in_l, in_t + s(4), s(76), s(20), true);
    let cb_w = s(250);
    let _ = MoveWindow(c.cb_stats_target, in_l + s(78), in_t, cb_w, s(220), true);
    let badge_x = in_l + s(78) + cb_w + s(14);
    let _ = MoveWindow(
        c.lbl_stats_badge,
        badge_x,
        in_t + s(4),
        (in_r - badge_x).max(80),
        s(20),
        true,
    );

    let body_top = in_t + top_bar_h + s(10);
    let body_h = (in_b - body_top).max(160);
    let metrics_h = s(156).min(body_h / 2);
    let charts_total = (body_h - metrics_h - s(16)).max(120);
    let chart1_h = charts_total / 2;
    let chart2_h = charts_total - chart1_h;

    let _ = MoveWindow(c.scope_bw, in_l, body_top, in_w, chart1_h, true);
    let _ = MoveWindow(
        c.scope_iops,
        in_l,
        body_top + chart1_h + s(8),
        in_w,
        chart2_h,
        true,
    );
    let _ = MoveWindow(
        c.metrics_panel,
        in_l,
        body_top + chart1_h + chart2_h + s(16),
        in_w,
        metrics_h,
        true,
    );

    // ---- Tab 3 Layout ----
    let _ = MoveWindow(c.lbl_set_target, in_l, sh.top + s(15), s(76), s(20), true);
    let _ = MoveWindow(c.cb_set_target, in_l + s(78), sh.top + s(12), s(320), s(220), true);

    let tab3 = Tab3Layout::compute(&sh, dpi);
    let col_gap = s(28);
    let g_in_l = in_l + s(18);
    let g_in_r = in_r - s(18);
    let half_w = (g_in_r - g_in_l - col_gap) / 2;
    let lbl_w = s(124);
    let ed_w = (half_w - lbl_w - s(6)).max(80);
    let c2_x = g_in_l + half_w + col_gap;
    let row_h = tab3.row_h;
    let step = tab3.step;
    let lbl_off = ((row_h - s(16)) / 2).max(1);

    // Group 1 (连接与传输)
    let g1_y0 = tab3.g1_y0;
    let _ = MoveWindow(c.set_static_labels[10], g_in_l, g1_y0 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.cb_set_net_profile, g_in_l + lbl_w, g1_y0, ed_w, s(120), true);
    let _ = MoveWindow(c.set_static_labels[11], c2_x, g1_y0 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.cb_set_transport, c2_x + lbl_w, g1_y0, ed_w, s(120), true);

    let g1_y = g1_y0 + step;
    let _ = MoveWindow(c.set_static_labels[0], g_in_l, g1_y + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_timeout, g_in_l + lbl_w, g1_y, ed_w, row_h, true);
    let _ = MoveWindow(c.set_static_labels[1], c2_x, g1_y + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_conns, c2_x + lbl_w, g1_y, ed_w, row_h, true);

    let g1_y2 = g1_y + step;
    let _ = MoveWindow(c.set_static_labels[2], g_in_l, g1_y2 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_dir_pack, g_in_l + lbl_w, g1_y2, ed_w, row_h, true);
    let _ = MoveWindow(c.set_static_labels[3], c2_x, g1_y2 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_file_info, c2_x + lbl_w, g1_y2, ed_w, row_h, true);

    let g1_y3 = g1_y2 + step;
    let _ = MoveWindow(c.set_static_labels[4], g_in_l, g1_y3 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.cb_set_write_mode, g_in_l + lbl_w, g1_y3, s(280).min(g_in_r - (g_in_l + lbl_w)), s(120), true);

    // Group 2 (本地缓存)
    let g2_y = tab3.g2_y0;
    let _ = MoveWindow(c.set_static_labels[5], g_in_l, g2_y + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.cb_set_cache_mode, g_in_l + lbl_w, g2_y, s(320).min(g_in_r - (g_in_l + lbl_w)), s(120), true);

    let g2_y2 = g2_y + step;
    let _ = MoveWindow(c.set_static_labels[6], g_in_l, g2_y2 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_ram_mb, g_in_l + lbl_w, g2_y2, ed_w, row_h, true);
    let _ = MoveWindow(c.set_static_labels[7], c2_x, g2_y2 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(c.ed_set_disk_mb, c2_x + lbl_w, g2_y2, ed_w, row_h, true);

    let g2_y3 = g2_y2 + step;
    let browse_w = s(84);
    let _ = MoveWindow(c.set_static_labels[8], g_in_l, g2_y3 + lbl_off, lbl_w, s(18), true);
    let _ = MoveWindow(
        c.ed_set_cache_dir,
        g_in_l + lbl_w,
        g2_y3,
        (g_in_r - (g_in_l + lbl_w) - browse_w - s(8)).max(120),
        row_h,
        true,
    );
    let _ = MoveWindow(c.btn_set_browse, g_in_r - browse_w, g2_y3, browse_w, row_h, true);

    // Group 3 (外观与系统)
    let g3_y = tab3.g3_y0;
    let _ = MoveWindow(c.set_static_labels[9], g_in_l, g3_y + lbl_off, lbl_w, s(18), true);
    let theme_cb_w = s(220).min(half_w - lbl_w);
    let _ = MoveWindow(c.cb_set_theme_mode, g_in_l + lbl_w, g3_y, theme_cb_w, s(120), true);
    let _ = MoveWindow(
        c.lbl_set_theme_hint,
        c2_x,
        g3_y + lbl_off,
        (g_in_r - c2_x).max(120),
        s(18),
        true,
    );

    let chk_w = (g_in_r - g_in_l).max(200);
    let _ = MoveWindow(c.chk_set_autostart, g_in_l, g3_y + s(30), chk_w, s(21), true);
    let _ = MoveWindow(c.chk_set_min_tray, g_in_l, g3_y + s(56), chk_w, s(21), true);

    // Tab 3 bottom action buttons (safely below Group 3 with >=10px margin)
    let set_by = (sh.bottom - s(12) - btn_h).max(tab3.g3.bottom + s(8));
    let save_w = s(118);
    let open_w = s(134);
    let _ = MoveWindow(c.btn_set_save, in_r - save_w, set_by, save_w, btn_h, true);
    let _ = MoveWindow(
        c.btn_set_open_cfg,
        in_r - save_w - open_w - s(10),
        set_by,
        open_w,
        btn_h,
        true,
    );

    // ---- Tab 4 Layout ----
    let log_h = (in_h - btn_h - s(12)).max(120);
    let _ = MoveWindow(c.ed_log, in_l, in_t, in_w, log_h, true);
    let log_by = in_t + log_h + s(10);
    let _ = MoveWindow(c.lbl_log_count, in_l, log_by + s(5), s(240), s(20), true);
    let lb_w = s(92);
    let _ = MoveWindow(c.btn_log_copy, in_r - lb_w, log_by, lb_w, btn_h, true);
    let _ = MoveWindow(c.btn_log_clear, in_r - lb_w * 2 - s(8), log_by, lb_w, btn_h, true);
}

unsafe fn switch_tab(hwnd: HWND, state: &AppState, new_tab: usize) {
    let clamped = new_tab.min(TAB_LABELS.len() - 1);
    state.active_tab.set(clamped);
    let handles_by_tab: [Vec<HWND>; 4] = {
        let c = state.controls.borrow();
        [
            c.tab_handles(0),
            c.tab_handles(1),
            c.tab_handles(2),
            c.tab_handles(3),
        ]
    };
    for (idx, list) in handles_by_tab.iter().enumerate() {
        let cmd = if idx == clamped { SW_SHOW } else { SW_HIDE };
        for &h in list {
            if !h.is_invalid() {
                let _ = ShowWindow(h, cmd);
            }
        }
    }
    if clamped == 2 {
        load_settings_form(state);
    }
    refresh_all_views(hwnd, state);
    let _ = InvalidateRect(Some(hwnd), None, false);
}

// ============================================================================
// Notifications & Commands
// ============================================================================

unsafe extern "system" fn listview_subclass_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
    uid: usize,
    ref_data: usize,
) -> LRESULT {
    let res = std::panic::catch_unwind(|| {
        if msg == WM_NCDESTROY {
            let _ = RemoveWindowSubclass(hwnd, Some(listview_subclass_proc), uid);
            if ref_data != 0 {
                let _owned = Rc::from_raw(ref_data as *const AppState);
            }
            return DefSubclassProc(hwnd, msg, wparam, lparam);
        }
        if msg == WM_NOTIFY && ref_data != 0 {
            let hdr = &*(lparam.0 as *const NMHDR);
            if hdr.code == NM_CUSTOMDRAW {
                let ptr = ref_data as *const AppState;
                Rc::increment_strong_count(ptr);
                let state = Rc::from_raw(ptr);
                let lv_header = state.controls.borrow().lv_header;
                if !lv_header.is_invalid() && hdr.hwndFrom == lv_header {
                    return draw_lv_header_custom(lv_header, &state, lparam);
                }
            }
        }
        DefSubclassProc(hwnd, msg, wparam, lparam)
    });
    match res {
        Ok(lr) => lr,
        Err(_) => DefSubclassProc(hwnd, msg, wparam, lparam),
    }
}

unsafe fn draw_lv_header_custom(lv_header: HWND, state: &AppState, lparam: LPARAM) -> LRESULT {
    let nmcd = &*(lparam.0 as *const NMCUSTOMDRAW);
    let stage = nmcd.dwDrawStage;
    let pal = state.theme.palette();
    if stage == CDDS_PREPAINT {
        let mut hrc = RECT::default();
        if GetClientRect(lv_header, &mut hrc).is_ok() {
            fill_gradient_v(nmcd.hdc, &hrc, pal.lv_hdr_top, pal.lv_hdr_bot);
            draw_line(
                nmcd.hdc,
                hrc.left,
                hrc.bottom - 1,
                hrc.right,
                hrc.bottom - 1,
                pal.lv_hdr_sep,
                1,
            );
        }
        return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
    }
    if stage == CDDS_ITEMPREPAINT {
        let col_idx = nmcd.dwItemSpec;
        let rc = nmcd.rc;
        fill_gradient_v(nmcd.hdc, &rc, pal.lv_hdr_top, pal.lv_hdr_bot);
        draw_line(
            nmcd.hdc,
            rc.left,
            rc.bottom - 1,
            rc.right,
            rc.bottom - 1,
            pal.lv_hdr_sep,
            1,
        );
        draw_line(
            nmcd.hdc,
            rc.right - 1,
            rc.top + 3,
            rc.right - 1,
            rc.bottom - 4,
            pal.lv_hdr_sep,
            1,
        );
        if let Some(title) = LV_COL_TITLES.get(col_idx) {
            let align = match col_idx {
                1 | 4 | 7 => DT_CENTER.0,
                5 | 6 => DT_RIGHT.0,
                _ => DT_LEFT.0,
            };
            let trc = RECT {
                left: rc.left + scale(6, state.theme.dpi),
                top: rc.top,
                right: rc.right - scale(6, state.theme.dpi),
                bottom: rc.bottom,
            };
            draw_text_line(
                nmcd.hdc,
                title,
                &trc,
                pal.text,
                HGDIOBJ(state.theme.font_bold.0 .0),
                align | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
            );
        }
        return LRESULT(CDRF_SKIPDEFAULT as isize);
    }
    LRESULT(CDRF_DODEFAULT as isize)
}

unsafe fn handle_wm_notify(hwnd: HWND, state: &AppState, lparam: LPARAM) -> LRESULT {
    let hdr = &*(lparam.0 as *const NMHDR);
    if hdr.idFrom as i32 != IDC_LISTVIEW {
        return LRESULT(0);
    }

    if hdr.code == NM_CUSTOMDRAW {
        let cd = &mut *(lparam.0 as *mut NMLVCUSTOMDRAW);
        let stage = cd.nmcd.dwDrawStage;
        let pal = state.theme.palette();
        if stage == CDDS_PREPAINT {
            return LRESULT(CDRF_NOTIFYITEMDRAW as isize);
        }
        if stage == CDDS_ITEMPREPAINT {
            let row = cd.nmcd.dwItemSpec;
            cd.clrTextBk = if row % 2 == 1 {
                pal.panel_alt
            } else {
                pal.input_bg
            };
            return LRESULT(CDRF_NOTIFYSUBITEMDRAW as isize);
        }
        if stage.0 == (CDDS_ITEMPREPAINT.0 | CDDS_SUBITEM.0) {
            let row = cd.nmcd.dwItemSpec;
            let sub = cd.iSubItem;
            cd.clrTextBk = if row % 2 == 1 {
                pal.panel_alt
            } else {
                pal.input_bg
            };
            if sub == 1 {
                let st = state
                    .config
                    .borrow()
                    .mounts
                    .get(row)
                    .map(|m| {
                        state
                            .supervisor
                            .store
                            .lock()
                            .mounts
                            .get(&m.id)
                            .map(|r| r.state)
                            .unwrap_or(MountState::Stopped)
                    })
                    .unwrap_or(MountState::Stopped);
                cd.clrText = match st {
                    MountState::Mounted => pal.status_mounted,
                    MountState::Connecting | MountState::Reconnecting => pal.status_connecting,
                    MountState::CircuitOpen | MountState::Error => pal.status_error,
                    MountState::Stopped => pal.status_stopped,
                };
            } else if sub == 4 {
                cd.clrText = pal.drive_accent;
            } else {
                cd.clrText = pal.text;
            }
            return LRESULT(CDRF_DODEFAULT as isize);
        }
        return LRESULT(CDRF_DODEFAULT as isize);
    }

    if hdr.code == LVN_ITEMCHANGED_U32 {
        let nm = &*(lparam.0 as *const NMLISTVIEW);
        if (nm.uChanged.0 & LVIF_STATE.0) != 0 {
            update_tab1_buttons(state);
        }
        return LRESULT(0);
    }

    if hdr.code == NM_DBLCLK {
        if let Some(idx) = selected_listview_index(state) {
            let profile = state.config.borrow().mounts.get(idx).cloned();
            if let Some(p) = profile {
                let st = state
                    .supervisor
                    .store
                    .lock()
                    .mounts
                    .get(&p.id)
                    .map(|r| r.state)
                    .unwrap_or(MountState::Stopped);
                if st == MountState::Mounted {
                    if let Err(e) = open_in_explorer(hwnd, &p.mount) {
                        let _g = ModalGuard::enter(&state.modal_depth);
                        msgbox_warn(hwnd, "提示", &e);
                    }
                } else if !st.is_running() {
                    let cfg = state.config.borrow().clone();
                    if let Err(e) = state.supervisor.start_mount(&cfg, &p) {
                        let _g = ModalGuard::enter(&state.modal_depth);
                        msgbox_err(hwnd, "挂载失败", &e);
                    }
                }
            }
        }
    }

    LRESULT(0)
}

unsafe fn handle_wm_command(hwnd: HWND, state: &AppState, id: usize, code: u16) {
    // Block reentrant tray menu commands while a modal dialog or messagebox is open.
    if state.modal_depth.get() > 0 && id >= IDM_TRAY_OPEN {
        if id == IDM_TRAY_OPEN {
            restore_main_window(hwnd);
        }
        return;
    }

    // Tray per-mount quick toggle
    if id >= IDM_TRAY_MOUNT_BASE && id < IDM_TRAY_MOUNT_BASE + 64 {
        let idx = id - IDM_TRAY_MOUNT_BASE;
        let profile = state.config.borrow().mounts.get(idx).cloned();
        if let Some(p) = profile {
            toggle_mount_profile(hwnd, state, &p);
        }
        return;
    }

    match id {
        IDM_TRAY_OPEN => restore_main_window(hwnd),
        IDM_TRAY_MOUNT_ALL => {
            let cfg = state.config.borrow().clone();
            state.supervisor.mount_all(&cfg);
            refresh_all_views(hwnd, state);
        }
        IDM_TRAY_UNMOUNT_ALL => {
            let cfg = state.config.borrow().clone();
            state.supervisor.unmount_all_async(&cfg);
            refresh_all_views(hwnd, state);
        }
        IDM_TRAY_AUTOSTART => {
            let target_state = !autostart::is_autostart_enabled();
            match autostart::set_autostart(target_state) {
                Ok(_) => {
                    state.supervisor.log_info(if target_state {
                        "已启用 Windows 开机自启动"
                    } else {
                        "已禁用 Windows 开机自启动"
                    });
                    load_settings_form(state);
                }
                Err(e) => {
                    let _g = ModalGuard::enter(&state.modal_depth);
                    msgbox_err(hwnd, "自启动设置失败", &e);
                }
            }
        }
        IDM_TRAY_THEME_SYSTEM => set_theme_mode_from_tray(hwnd, state, ThemeMode::System),
        IDM_TRAY_THEME_LIGHT => set_theme_mode_from_tray(hwnd, state, ThemeMode::Light),
        IDM_TRAY_THEME_DARK => set_theme_mode_from_tray(hwnd, state, ThemeMode::Dark),
        IDM_TRAY_EXIT => graceful_exit_app(hwnd, state),

        // Tab 1 buttons
        x if x == IDC_BTN_ADD as usize => action_add_mount(hwnd, state),
        x if x == IDC_BTN_EDIT as usize => action_edit_mount(hwnd, state),
        x if x == IDC_BTN_DELETE as usize => action_delete_mount(hwnd, state),
        x if x == IDC_BTN_TOGGLE as usize => {
            if let Some(idx) = selected_listview_index(state) {
                let profile = state.config.borrow().mounts.get(idx).cloned();
                if let Some(p) = profile {
                    toggle_mount_profile(hwnd, state, &p);
                }
            }
        }
        x if x == IDC_BTN_EXPLORER as usize => {
            if let Some(idx) = selected_listview_index(state) {
                let profile = state.config.borrow().mounts.get(idx).cloned();
                if let Some(p) = profile {
                    if let Err(e) = open_in_explorer(hwnd, &p.mount) {
                        let _g = ModalGuard::enter(&state.modal_depth);
                        msgbox_warn(hwnd, "无法打开", &e);
                    }
                }
            }
        }
        x if x == IDC_BTN_MOUNT_ALL as usize => {
            let cfg = state.config.borrow().clone();
            state.supervisor.mount_all(&cfg);
            refresh_all_views(hwnd, state);
        }
        x if x == IDC_BTN_UNMOUNT_ALL as usize => {
            let cfg = state.config.borrow().clone();
            state.supervisor.unmount_all_async(&cfg);
            refresh_all_views(hwnd, state);
        }

        // Tab 2 dropdown
        x if x == IDC_STATS_TARGET_CB as usize && code == CBN_SELCHANGE_U16 => {
            let cb = state.controls.borrow().cb_stats_target;
            let sel = SendMessageW(cb, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
            if sel <= 0 {
                *state.stats_selected_id.borrow_mut() = None;
            } else {
                let id_opt = state
                    .config
                    .borrow()
                    .mounts
                    .get((sel - 1) as usize)
                    .map(|m| m.id.clone());
                *state.stats_selected_id.borrow_mut() = id_opt;
            }
            refresh_tab2_views(state);
        }

        // Tab 3 controls
        x if x == IDC_SET_TARGET_CB as usize && code == CBN_SELCHANGE_U16 => {
            let cb = state.controls.borrow().cb_set_target;
            let sel = SendMessageW(cb, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
            state.settings_selected_idx.set(sel.max(0) as usize);
            load_settings_form(state);
        }
        x if x == IDC_SET_CACHE_MODE as usize && code == CBN_SELCHANGE_U16 => {
            sync_settings_cache_enabled(state);
        }
        x if x == IDC_SET_THEME_MODE as usize && code == CBN_SELCHANGE_U16 => {
            update_theme_hint_label(state);
        }
        x if x == IDC_SET_BROWSE as usize => {
            let picked = {
                let _g = ModalGuard::enter(&state.modal_depth);
                pick_folder(hwnd, "选择 LanFS 本地磁盘缓存目录")
            };
            if let Some(dir) = picked {
                let ed = state.controls.borrow().ed_set_cache_dir;
                set_window_text(ed, &dir);
            }
        }
        x if x == IDC_SET_OPEN_CFG as usize => {
            let path_str = state.config_path.to_string_lossy().to_string();
            if let Err(e) = open_file_with_shell(hwnd, &path_str) {
                let _g = ModalGuard::enter(&state.modal_depth);
                msgbox_err(hwnd, "打开失败", &e);
            }
        }
        x if x == IDC_SET_SAVE as usize => action_save_settings(hwnd, state),

        // Tab 4 controls
        x if x == IDC_LOG_CLEAR as usize => {
            state.supervisor.store.lock().logs.clear();
            refresh_tab4_logs(state);
        }
        x if x == IDC_LOG_COPY as usize => {
            let text = state.supervisor.store.lock().logs.join_crlf();
            match copy_text_to_clipboard(hwnd, &text) {
                Ok(()) => {
                    *state.status_hint.borrow_mut() = "日志已复制到剪贴板".to_string();
                    let _ = InvalidateRect(Some(hwnd), None, false);
                }
                Err(e) => {
                    let _g = ModalGuard::enter(&state.modal_depth);
                    msgbox_err(hwnd, "复制失败", &e);
                }
            }
        }
        _ => {}
    }
}

unsafe fn toggle_mount_profile(hwnd: HWND, state: &AppState, p: &MountProfile) {
    if state.supervisor.is_running(&p.id) {
        state.supervisor.stop_mount_async(&p.id, &p.name);
        *state.status_hint.borrow_mut() = format!("正在卸载 {} ({})...", p.name, p.mount);
    } else {
        let cfg = state.config.borrow().clone();
        match state.supervisor.start_mount(&cfg, p) {
            Ok(()) => {
                *state.status_hint.borrow_mut() = format!("正在挂载 {} -> {}...", p.name, p.mount);
            }
            Err(e) => {
                state
                    .supervisor
                    .log_error(&format!("启动挂载 [{}] 失败: {e}", p.name));
                let _g = ModalGuard::enter(&state.modal_depth);
                msgbox_err(hwnd, "挂载失败", &e);
            }
        }
    }
    refresh_all_views(hwnd, state);
}

unsafe fn action_add_mount(hwnd: HWND, state: &AppState) {
    let (defaults, lanfs_win_exe) = {
        let cfg = state.config.borrow();
        (cfg.defaults.clone(), cfg.find_lanfs_win_exe())
    };
    let dpi = state.theme.dpi;
    let is_dark = state.theme.is_dark();
    let dialog_res = {
        let _g = ModalGuard::enter(&state.modal_depth);
        show_mount_dialog(hwnd, None, &defaults, lanfs_win_exe, dpi, is_dark)
    };
    if state.exiting.get() {
        return;
    }
    if let Some(mut new_profile) = dialog_res {
        let mut candidate = state.config.borrow().clone();
        new_profile.id = candidate.ensure_unique_id(&new_profile.id);
        candidate.mounts.push(new_profile.clone());
        if let Err(e) = candidate.save_to_path(&state.config_path) {
            let _g = ModalGuard::enter(&state.modal_depth);
            msgbox_err(hwnd, "保存配置失败", &e);
            return;
        }
        *state.config.borrow_mut() = candidate;
        state.supervisor.log_info(&format!(
            "已新增挂载配置 [{}] -> {} ({} / {})",
            new_profile.name,
            new_profile.mount,
            new_profile.server,
            new_profile.display_target()
        ));
        *state.status_hint.borrow_mut() = format!("已添加挂载目标: {}", new_profile.name);
        populate_target_combos(state);
        refresh_all_views(hwnd, state);
    }
}

unsafe fn action_edit_mount(hwnd: HWND, state: &AppState) {
    let Some(idx) = selected_listview_index(state) else {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_info(hwnd, "提示", "请先在列表中选择一个挂载目标");
        return;
    };
    let (existing, defaults, lanfs_win_exe) = {
        let cfg = state.config.borrow();
        let Some(m) = cfg.mounts.get(idx).cloned() else {
            return;
        };
        (m, cfg.defaults.clone(), cfg.find_lanfs_win_exe())
    };
    let was_running = state.supervisor.is_running(&existing.id);
    let dpi = state.theme.dpi;
    let is_dark = state.theme.is_dark();
    let dialog_res = {
        let _g = ModalGuard::enter(&state.modal_depth);
        show_mount_dialog(hwnd, Some(&existing), &defaults, lanfs_win_exe, dpi, is_dark)
    };
    if state.exiting.get() {
        return;
    }

    if let Some(mut updated) = dialog_res {
        updated.id = existing.id.clone();
        let changed = updated != existing;
        let mut candidate = state.config.borrow().clone();
        if let Some(slot) = candidate.mounts.get_mut(idx) {
            *slot = updated.clone();
        }
        if let Err(e) = candidate.save_to_path(&state.config_path) {
            let _g = ModalGuard::enter(&state.modal_depth);
            msgbox_err(hwnd, "保存配置失败", &e);
            return;
        }
        *state.config.borrow_mut() = candidate;
        state
            .supervisor
            .log_info(&format!("已更新挂载配置 [{}]", updated.name));
        populate_target_combos(state);
        if state.active_tab.get() == 2 {
            load_settings_form(state);
        }
        if was_running && changed {
            let restart = {
                let _g = ModalGuard::enter(&state.modal_depth);
                msgbox_confirm(
                    hwnd,
                    "配置已更新",
                    &format!(
                        "挂载「{}」正在运行中，新配置将在重新挂载后生效。\n\n是否立即卸载当前挂载？（卸载完成后点击「挂载」即可应用新配置）",
                        updated.name
                    ),
                )
            };
            if restart {
                state.supervisor.stop_mount_async(&updated.id, &updated.name);
                *state.status_hint.borrow_mut() =
                    format!("正在卸载 {}，卸载完成后点击「挂载」即可应用新参数", updated.name);
            }
        }
        refresh_all_views(hwnd, state);
    }
}

unsafe fn action_delete_mount(hwnd: HWND, state: &AppState) {
    let Some(idx) = selected_listview_index(state) else {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_info(hwnd, "提示", "请先在列表中选择一个挂载目标");
        return;
    };
    let profile = match state.config.borrow().mounts.get(idx).cloned() {
        Some(m) => m,
        None => return,
    };
    let confirmed = {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_confirm(
            hwnd,
            "确认删除",
            &format!(
                "确定要删除挂载配置「{} ({})」吗？\n（若当前已挂载，将先安全卸载驱动器）",
                profile.name, profile.mount
            ),
        )
    };
    if !confirmed || state.exiting.get() {
        return;
    }
    if state.supervisor.is_running(&profile.id) {
        state.supervisor.stop_mount_async(&profile.id, &profile.name);
    }
    let save_err = {
        let mut cfg = state.config.borrow_mut();
        if idx < cfg.mounts.len() && cfg.mounts[idx].id == profile.id {
            cfg.mounts.remove(idx);
            cfg.save_to_path(&state.config_path).err()
        } else {
            None
        }
    };
    if let Some(e) = save_err {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_err(hwnd, "保存配置失败", &e);
    }
    state.supervisor.store.lock().remove_mount(&profile.id);
    if state.stats_selected_id.borrow().as_deref() == Some(&profile.id) {
        *state.stats_selected_id.borrow_mut() = None;
    }
    state
        .supervisor
        .log_info(&format!("已删除挂载配置 [{}]", profile.name));
    populate_target_combos(state);
    refresh_all_views(hwnd, state);
}

unsafe fn action_save_settings(hwnd: HWND, state: &AppState) {
    let (
        sel_idx,
        net_profile_sel,
        transport_sel,
        timeout_s,
        conns_s,
        cache_sel,
        ram_s,
        disk_s,
        cache_dir,
        dir_pack_s,
        file_info_s,
        write_sel,
        theme_sel,
        want_autostart,
        want_min_tray,
    ) = {
        let c = state.controls.borrow();
        (
            state.settings_selected_idx.get(),
            SendMessageW(c.cb_set_net_profile, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            SendMessageW(c.cb_set_transport, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_set_timeout).trim().to_string(),
            get_window_text(c.ed_set_conns).trim().to_string(),
            SendMessageW(c.cb_set_cache_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            get_window_text(c.ed_set_ram_mb).trim().to_string(),
            get_window_text(c.ed_set_disk_mb).trim().to_string(),
            get_window_text(c.ed_set_cache_dir).trim().to_string(),
            get_window_text(c.ed_set_dir_pack).trim().to_string(),
            get_window_text(c.ed_set_file_info).trim().to_string(),
            SendMessageW(c.cb_set_write_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            SendMessageW(c.cb_set_theme_mode, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0,
            SendMessageW(c.chk_set_autostart, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                as usize
                == BST_CHECKED_U32,
            SendMessageW(c.chk_set_min_tray, BM_GETCHECK, Some(WPARAM(0)), Some(LPARAM(0))).0
                as usize
                == BST_CHECKED_U32,
        )
    };

    let theme_mode = ThemeMode::from_combo_idx(theme_sel);
    let network_profile = NetworkProfile::from_combo_idx(net_profile_sel);
    let transport = TransportMode::from_combo_idx(transport_sel);

    let cache_mode = CacheMode::from_combo_idx(cache_sel);
    let write_mode = if write_sel == 1 {
        WriteMode::WriteThrough
    } else {
        WriteMode::SyncClose
    };
    let disk_mb = if cache_mode == CacheMode::Hybrid {
        disk_s.parse::<u64>().unwrap_or(0)
    } else {
        0
    };

    if cache_mode == CacheMode::Hybrid && (disk_mb == 0 || cache_dir.is_empty()) {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_warn(
            hwnd,
            "参数校验失败",
            "混合缓存模式下，请设置大于 0 MB 的磁盘上限并选择有效的缓存目录",
        );
        return;
    }

    let timeout_ms = timeout_s.parse::<u64>().unwrap_or(3000).clamp(200, 60_000);
    let data_conns = conns_s.parse::<usize>().unwrap_or(6).clamp(1, 32);
    let ram_cache_mb = if cache_mode == CacheMode::None {
        0
    } else {
        ram_s.parse::<usize>().unwrap_or(256).clamp(4, 4096)
    };
    let dir_pack_max_kb = if cache_mode == CacheMode::None {
        0
    } else {
        dir_pack_s.parse::<u32>().unwrap_or(32).min(1024)
    };
    let file_info_timeout_ms = file_info_s.parse::<u32>().unwrap_or(1000).min(60_000);

    // G10: Save a cloned candidate `ClientConfig` to disk FIRST before overwriting `state.config` in memory.
    let mut target_desc = "默认模板".to_string();
    let mut edited_mount_id: Option<String> = None;
    let mut candidate = state.config.borrow().clone();
    candidate.minimize_to_tray = want_min_tray;
    candidate.theme_mode = theme_mode;
    if sel_idx == 0 {
        candidate.defaults = MountDefaults {
            network_profile,
            transport,
            timeout_ms,
            data_conns,
            cache_mode,
            ram_cache_mb,
            cache_dir,
            disk_cache_mb: disk_mb,
            dir_pack_max_kb,
            file_info_timeout_ms,
            write_mode,
        };
        candidate.defaults.sanitize();
    } else if let Some(m) = candidate.mounts.get_mut(sel_idx - 1) {
        m.network_profile = network_profile;
        m.transport = transport;
        m.timeout_ms = timeout_ms;
        m.data_conns = data_conns;
        m.cache_mode = cache_mode;
        m.ram_cache_mb = ram_cache_mb;
        m.cache_dir = cache_dir;
        m.disk_cache_mb = disk_mb;
        m.dir_pack_max_kb = dir_pack_max_kb;
        m.file_info_timeout_ms = file_info_timeout_ms;
        m.write_mode = write_mode;
        m.sanitize();
        target_desc = m.name.clone();
        edited_mount_id = Some(m.id.clone());
    }
    if let Err(e) = candidate.save_to_path(&state.config_path) {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_err(hwnd, "保存配置失败", &e);
        return;
    }
    *state.config.borrow_mut() = candidate;

    if let Err(e) = autostart::set_autostart(want_autostart) {
        let _g = ModalGuard::enter(&state.modal_depth);
        msgbox_err(hwnd, "更新开机自启动注册表失败", &e);
        return;
    }

    evaluate_and_apply_theme(hwnd, state, true);
    state.supervisor.log_info(&format!(
        "已保存高级设置 [{target_desc}] (主题={}, 超时={timeout_ms}ms, 连接={data_conns}, 缓存={}, RAM={ram_cache_mb}MB, 磁盘={disk_mb}MB, 自启动={want_autostart})",
        theme_mode.as_str(),
        cache_mode.as_cli_str()
    ));
    *state.status_hint.borrow_mut() = format!("设置已保存到 {}", state.config_path.display());
    load_settings_form(state);
    refresh_tab1_listview(state);
    let _ = InvalidateRect(Some(hwnd), None, false);
    {
        let _g = ModalGuard::enter(&state.modal_depth);
        let save_msg = match edited_mount_id {
            None => "已保存默认模板设置（新建挂载将默认应用此参数）。".to_string(),
            Some(ref id) if state.supervisor.is_running(id) => {
                format!("已保存「{target_desc}」的设置。\n该挂载正在运行中，新参数将在重新挂载后生效。")
            }
            Some(_) => format!("已保存「{target_desc}」的设置。"),
        };
        msgbox_info(hwnd, "已保存", &save_msg);
    }
}

unsafe fn set_theme_mode_from_tray(hwnd: HWND, state: &AppState, mode: ThemeMode) {
    {
        let mut cfg = state.config.borrow_mut();
        cfg.theme_mode = mode;
        if let Err(e) = cfg.save_to_path(&state.config_path) {
            state
                .supervisor
                .log_error(&format!("保存主题配置失败: {e}"));
        }
    }
    evaluate_and_apply_theme(hwnd, state, true);
    load_settings_form(state);
    state
        .supervisor
        .log_info(&format!("已切换外观主题: {}", mode.label_zh()));
}

unsafe fn evaluate_and_apply_theme(hwnd: HWND, state: &AppState, force_log: bool) {
    let mode = state.config.borrow().theme_mode;
    let sys_dark = is_windows_system_dark();
    let want_dark = mode.resolve_is_dark(sys_dark);
    let changed = state.theme.set_dark(want_dark);
    if changed {
        apply_theme_to_controls(hwnd, state);
        if !force_log {
            state.supervisor.log_info(if want_dark {
                "检测到 Windows 系统主题变更，已自动切换为暗黑模式 (WinXP Royale Noir)"
            } else {
                "检测到 Windows 系统主题变更，已自动切换为浅色模式 (WinXP Luna)"
            });
        }
    }
}

unsafe fn apply_theme_to_controls(hwnd: HWND, state: &AppState) {
    let is_dark = state.theme.is_dark();
    let pal = state.theme.palette();

    apply_dwm_dark_mode(hwnd, is_dark);

    let (
        lv,
        lv_hdr,
        cb_stats,
        cb_set,
        cb_set_net,
        cb_set_tr,
        cb_write,
        cb_cache,
        cb_theme,
        chk_auto,
        chk_min,
        ed_log,
    ) = {
        let c = state.controls.borrow();
        (
            c.listview,
            c.lv_header,
            c.cb_stats_target,
            c.cb_set_target,
            c.cb_set_net_profile,
            c.cb_set_transport,
            c.cb_set_write_mode,
            c.cb_set_cache_mode,
            c.cb_set_theme_mode,
            c.chk_set_autostart,
            c.chk_set_min_tray,
            c.ed_log,
        )
    };

    // Toggle LVS_EX_GRIDLINES: subtle gray gridlines in Light XP Luna; clean zebra rows without
    // bright white lines in Dark Royale Noir.
    let ex_lv = if is_dark {
        (LVS_EX_FULLROWSELECT | LVS_EX_DOUBLEBUFFER) as isize
    } else {
        (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER) as isize
    };
    let mask_lv = (LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES | LVS_EX_DOUBLEBUFFER) as usize;
    let _ = SendMessageW(
        lv,
        LVM_SETEXTENDEDLISTVIEWSTYLE,
        Some(WPARAM(mask_lv)),
        Some(LPARAM(ex_lv)),
    );

    // ListView dark/light background & text + scrollbar theme
    let _ = SendMessageW(
        lv,
        LVM_SETBKCOLOR,
        Some(WPARAM(0)),
        Some(LPARAM(pal.input_bg.0 as isize)),
    );
    let _ = SendMessageW(
        lv,
        LVM_SETTEXTBKCOLOR,
        Some(WPARAM(0)),
        Some(LPARAM(pal.input_bg.0 as isize)),
    );
    let _ = SendMessageW(
        lv,
        LVM_SETTEXTCOLOR,
        Some(WPARAM(0)),
        Some(LPARAM(pal.text.0 as isize)),
    );
    let explorer_theme = if is_dark {
        Some("DarkMode_Explorer")
    } else {
        Some("Explorer")
    };
    set_control_theme(lv, explorer_theme, None);
    set_control_theme(ed_log, explorer_theme, None);

    // Classic themeable checkboxes so WM_CTLCOLORSTATIC renders crisp light/dark text without gray box
    set_control_theme(chk_auto, Some(""), Some(""));
    set_control_theme(chk_min, Some(""), Some(""));

    // Dark/Light ComboBox chrome
    let cb_theme_name = if is_dark {
        Some("DarkMode_CFD")
    } else {
        None
    };
    for cb in [cb_stats, cb_set, cb_set_net, cb_set_tr, cb_write, cb_cache, cb_theme] {
        set_control_theme(cb, cb_theme_name, None);
    }

    let _ = InvalidateRect(Some(lv_hdr), None, true);
    let _ = RedrawWindow(
        Some(hwnd),
        None,
        None,
        RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN | RDW_FRAME | RDW_UPDATENOW,
    );
}

// ============================================================================
// Data Sync & Refresh Helpers
// ============================================================================

unsafe fn populate_target_combos(state: &AppState) {
    let mounts = state.config.borrow().mounts.clone();
    let (cb_stats, cb_set) = {
        let c = state.controls.borrow();
        (c.cb_stats_target, c.cb_set_target)
    };

    // Tab 2 selector
    let _ = SendMessageW(cb_stats, CB_RESETCONTENT, Some(WPARAM(0)), Some(LPARAM(0)));
    let all_w = to_wide("全部挂载");
    let _ = SendMessageW(cb_stats, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(all_w.as_ptr() as isize)));
    let cur_stats_id = state.stats_selected_id.borrow().clone();
    let mut stats_sel = 0usize;
    for (i, m) in mounts.iter().enumerate() {
        let item = format!("{} {} [{}]", m.mount, m.name, m.display_target());
        let iw = to_wide(&item);
        let _ = SendMessageW(cb_stats, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(iw.as_ptr() as isize)));
        if cur_stats_id.as_deref() == Some(&m.id) {
            stats_sel = i + 1;
        }
    }
    let _ = SendMessageW(cb_stats, CB_SETCURSEL, Some(WPARAM(stats_sel)), Some(LPARAM(0)));

    // Tab 3 selector
    let _ = SendMessageW(cb_set, CB_RESETCONTENT, Some(WPARAM(0)), Some(LPARAM(0)));
    let def_w = to_wide("默认模板（新建挂载）");
    let _ = SendMessageW(cb_set, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(def_w.as_ptr() as isize)));
    for m in &mounts {
        let item = format!("{} {} [{}]", m.mount, m.name, m.display_target());
        let iw = to_wide(&item);
        let _ = SendMessageW(cb_set, CB_ADDSTRING, Some(WPARAM(0)), Some(LPARAM(iw.as_ptr() as isize)));
    }
    let clamped_sel = state.settings_selected_idx.get().min(mounts.len());
    state.settings_selected_idx.set(clamped_sel);
    let _ = SendMessageW(cb_set, CB_SETCURSEL, Some(WPARAM(clamped_sel)), Some(LPARAM(0)));
}

unsafe fn load_settings_form(state: &AppState) {
    let sel = state.settings_selected_idx.get();
    let (
        network_profile,
        transport,
        timeout_ms,
        data_conns,
        cache_mode,
        ram_cache_mb,
        disk_cache_mb,
        cache_dir,
        dir_pack_max_kb,
        file_info_timeout_ms,
        write_mode,
        min_tray,
        theme_mode,
    ) = {
        let cfg = state.config.borrow();
        if sel == 0 || sel > cfg.mounts.len() {
            let d = &cfg.defaults;
            (
                d.network_profile,
                d.transport,
                d.timeout_ms,
                d.data_conns,
                d.cache_mode,
                d.ram_cache_mb,
                d.disk_cache_mb,
                d.cache_dir.clone(),
                d.dir_pack_max_kb,
                d.file_info_timeout_ms,
                d.write_mode,
                cfg.minimize_to_tray,
                cfg.theme_mode,
            )
        } else {
            let m = &cfg.mounts[sel - 1];
            (
                m.network_profile,
                m.transport,
                m.timeout_ms,
                m.data_conns,
                m.cache_mode,
                m.ram_cache_mb,
                m.disk_cache_mb,
                m.cache_dir.clone(),
                m.dir_pack_max_kb,
                m.file_info_timeout_ms,
                m.write_mode,
                cfg.minimize_to_tray,
                cfg.theme_mode,
            )
        }
    };

    let auto_enabled = autostart::is_autostart_enabled();
    let (
        cb_net,
        cb_tr,
        ed_timeout,
        ed_conns,
        cb_cache,
        ed_ram,
        ed_disk,
        ed_dir,
        ed_pack,
        ed_fi,
        cb_write,
        cb_theme,
        chk_auto,
        chk_min,
    ) = {
        let c = state.controls.borrow();
        (
            c.cb_set_net_profile,
            c.cb_set_transport,
            c.ed_set_timeout,
            c.ed_set_conns,
            c.cb_set_cache_mode,
            c.ed_set_ram_mb,
            c.ed_set_disk_mb,
            c.ed_set_cache_dir,
            c.ed_set_dir_pack,
            c.ed_set_file_info,
            c.cb_set_write_mode,
            c.cb_set_theme_mode,
            c.chk_set_autostart,
            c.chk_set_min_tray,
        )
    };

    let _ = SendMessageW(
        cb_net,
        CB_SETCURSEL,
        Some(WPARAM(network_profile.to_combo_idx())),
        Some(LPARAM(0)),
    );
    let _ = SendMessageW(
        cb_tr,
        CB_SETCURSEL,
        Some(WPARAM(transport.to_combo_idx())),
        Some(LPARAM(0)),
    );
    set_window_text(ed_timeout, &timeout_ms.to_string());
    set_window_text(ed_conns, &data_conns.to_string());
    let _ = SendMessageW(
        cb_cache,
        CB_SETCURSEL,
        Some(WPARAM(cache_mode.to_combo_idx())),
        Some(LPARAM(0)),
    );
    set_window_text(ed_ram, &ram_cache_mb.to_string());
    set_window_text(ed_disk, &disk_cache_mb.to_string());
    set_window_text(ed_dir, &cache_dir);
    set_window_text(ed_pack, &dir_pack_max_kb.to_string());
    set_window_text(ed_fi, &file_info_timeout_ms.to_string());
    let _ = SendMessageW(
        cb_write,
        CB_SETCURSEL,
        Some(WPARAM(if write_mode == WriteMode::WriteThrough { 1 } else { 0 })),
        Some(LPARAM(0)),
    );
    let _ = SendMessageW(
        cb_theme,
        CB_SETCURSEL,
        Some(WPARAM(theme_mode.to_combo_idx())),
        Some(LPARAM(0)),
    );
    let _ = SendMessageW(
        chk_auto,
        BM_SETCHECK,
        Some(WPARAM(if auto_enabled { BST_CHECKED_U32 } else { BST_UNCHECKED_U32 })),
        Some(LPARAM(0)),
    );
    let _ = SendMessageW(
        chk_min,
        BM_SETCHECK,
        Some(WPARAM(if min_tray { BST_CHECKED_U32 } else { BST_UNCHECKED_U32 })),
        Some(LPARAM(0)),
    );
    sync_settings_cache_enabled(state);
    update_theme_hint_label(state);
}

unsafe fn update_theme_hint_label(state: &AppState) {
    let lbl = state.controls.borrow().lbl_set_theme_hint;
    let sys_dark = is_windows_system_dark();
    let msg = if sys_dark {
        "系统当前：深色"
    } else {
        "系统当前：浅色"
    };
    set_window_text(lbl, msg);
}

unsafe fn sync_settings_cache_enabled(state: &AppState) {
    let (cb_cache, ed_ram, ed_disk, ed_dir, btn_browse, ed_pack) = {
        let c = state.controls.borrow();
        (
            c.cb_set_cache_mode,
            c.ed_set_ram_mb,
            c.ed_set_disk_mb,
            c.ed_set_cache_dir,
            c.btn_set_browse,
            c.ed_set_dir_pack,
        )
    };
    let sel = SendMessageW(cb_cache, CB_GETCURSEL, Some(WPARAM(0)), Some(LPARAM(0))).0;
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

unsafe fn selected_listview_index(state: &AppState) -> Option<usize> {
    let lv = state.controls.borrow().listview;
    let idx = SendMessageW(
        lv,
        LVM_GETNEXTITEM,
        Some(WPARAM(usize::MAX)),
        Some(LPARAM(LVNI_SELECTED as isize)),
    )
    .0;
    if idx >= 0 {
        Some(idx as usize)
    } else {
        None
    }
}

unsafe fn update_tab1_buttons(state: &AppState) {
    let sel = selected_listview_index(state);
    let (btn_edit, btn_del, btn_toggle, btn_exp) = {
        let c = state.controls.borrow();
        (c.btn_edit, c.btn_delete, c.btn_toggle, c.btn_explorer)
    };

    if let Some(idx) = sel {
        let profile = state.config.borrow().mounts.get(idx).cloned();
        if let Some(p) = profile {
            let st = state
                .supervisor
                .store
                .lock()
                .mounts
                .get(&p.id)
                .map(|r| r.state)
                .unwrap_or(MountState::Stopped);
            let running = state.supervisor.is_running(&p.id);
            state.toggle_btn_is_unmount.set(running);
            let _ = EnableWindow(btn_edit, true);
            let _ = EnableWindow(btn_del, true);
            let _ = EnableWindow(btn_toggle, true);
            let _ = EnableWindow(btn_exp, st == MountState::Mounted);
            let _ = InvalidateRect(Some(btn_toggle), None, false);
            return;
        }
    }
    state.toggle_btn_is_unmount.set(false);
    let _ = EnableWindow(btn_edit, false);
    let _ = EnableWindow(btn_del, false);
    let _ = EnableWindow(btn_toggle, false);
    let _ = EnableWindow(btn_exp, false);
    let _ = InvalidateRect(Some(btn_toggle), None, false);
}

unsafe fn refresh_tab1_listview(state: &AppState) {
    let lv = state.controls.borrow().listview;
    let mounts = state.config.borrow().mounts.clone();
    let existing_count = SendMessageW(lv, LVM_GETITEMCOUNT, Some(WPARAM(0)), Some(LPARAM(0))).0 as usize;

    if existing_count > mounts.len() {
        for i in (mounts.len()..existing_count).rev() {
            let _ = SendMessageW(lv, LVM_DELETEITEM, Some(WPARAM(i)), Some(LPARAM(0)));
        }
    } else if existing_count < mounts.len() {
        for i in existing_count..mounts.len() {
            let mut empty = to_wide("");
            let item = LVITEMW {
                mask: LVIF_TEXT,
                iItem: i as i32,
                iSubItem: 0,
                pszText: PWSTR(empty.as_mut_ptr()),
                ..Default::default()
            };
            let _ = SendMessageW(
                lv,
                LVM_INSERTITEMW,
                Some(WPARAM(0)),
                Some(LPARAM(&item as *const LVITEMW as isize)),
            );
        }
    }

    // Snapshot ALL formatted rows under `store.lock()` and DROP the mutex BEFORE calling
    // `SendMessageW(LVM_SETITEMTEXTW)` so synchronous `LVN_ITEMCHANGED` notifications can
    // never deadlock on the UI thread.
    let rows: Vec<[String; 8]> = {
        let store = state.supervisor.store.lock();
        mounts
            .iter()
            .map(|m| {
                let rt = store.mounts.get(&m.id);
                let st = rt.map(|r| r.state).unwrap_or(MountState::Stopped);
                let ro = rt.map(|r| r.read_only).unwrap_or(false);
                let tgt = rt
                    .filter(|r| !r.resolved_target.is_empty())
                    .map(|r| r.resolved_target.as_str())
                    .unwrap_or_else(|| m.display_target());
                let tgt_label = if ro {
                    format!("{tgt} (只读)")
                } else {
                    tgt.to_string()
                };
                let rate = match rt {
                    Some(r) if r.state.is_running() => format!(
                        "↓{} / ↑{}",
                        format_mbps_compact(r.stats.rx_bps),
                        format_mbps_compact(r.stats.tx_bps)
                    ),
                    _ => "--".to_string(),
                };
                let rtt = match rt {
                    Some(r) if r.state.is_running() && r.stats.rtt_ms > 0.0 => {
                        format!("{:.2} ms", r.stats.rtt_ms)
                    }
                    _ => "--".to_string(),
                };
                let auto = if m.auto_mount { "是" } else { "否" };
                let is_running = rt.map(|r| r.state.is_running()).unwrap_or(false);
                let (active_np, active_tr) = if is_running {
                    rt.and_then(|r| r.active_transport)
                        .unwrap_or((m.network_profile, m.transport))
                } else {
                    (m.network_profile, m.transport)
                };
                let display_srv = if is_running {
                    rt.map(|r| r.stats.server.as_str())
                        .filter(|s| !s.is_empty())
                        .unwrap_or(m.server.as_str())
                } else {
                    m.server.as_str()
                };
                let pending_restart = is_running
                    && ((active_np, active_tr) != (m.network_profile, m.transport)
                        || display_srv != m.server);
                let srv_label = format_server_with_transport(
                    display_srv,
                    active_np,
                    active_tr,
                    pending_restart,
                );
                [
                    m.name.clone(),
                    st.label_zh().to_string(),
                    srv_label,
                    tgt_label,
                    m.mount.clone(),
                    rate,
                    rtt,
                    auto.to_string(),
                ]
            })
            .collect()
    };

    for (idx, cols) in rows.iter().enumerate() {
        for (sub, val) in cols.iter().enumerate() {
            let mut w = to_wide(val);
            let lvi = LVITEMW {
                mask: LVIF_TEXT,
                iItem: idx as i32,
                iSubItem: sub as i32,
                pszText: PWSTR(w.as_mut_ptr()),
                ..Default::default()
            };
            let _ = SendMessageW(
                lv,
                LVM_SETITEMTEXTW,
                Some(WPARAM(idx)),
                Some(LPARAM(&lvi as *const LVITEMW as isize)),
            );
        }
    }
    update_tab1_buttons(state);
}

unsafe fn refresh_tab2_views(state: &AppState) {
    let (lbl_badge, scope_bw, scope_iops, metrics) = {
        let c = state.controls.borrow();
        (c.lbl_stats_badge, c.scope_bw, c.scope_iops, c.metrics_panel)
    };

    let sel_id = state.stats_selected_id.borrow().clone();
    let badge_text = {
        let store = state.supervisor.store.lock();
        if let Some(ref id) = sel_id {
            if let Some(rt) = store.mounts.get(id) {
                let proto_suffix = if rt.state.is_running() {
                    rt.active_transport
                        .and_then(|(np, tr)| format_transport_badge(np, tr, false))
                        .map(|tag| format!(" {tag}"))
                        .unwrap_or_default()
                } else {
                    String::new()
                };
                format!(
                    "{}{}{}  |  连接: {}/{}  |  已运行: {}",
                    rt.state.label_zh(),
                    proto_suffix,
                    if rt.read_only { " (只读)" } else { "" },
                    rt.stats.active_data_conns,
                    rt.stats.configured_data_conns,
                    format_uptime(rt.stats.uptime_secs)
                )
            } else {
                "已停止".to_string()
            }
        } else {
            let agg = store.compute_aggregate();
            format!(
                "已挂载: {}  |  连接: {}/{}  |  IOPS: {}/s",
                agg.mounted_count,
                agg.stats.active_data_conns,
                agg.stats.configured_data_conns,
                agg.stats.iops
            )
        }
    };
    set_window_text(lbl_badge, &badge_text);
    let _ = InvalidateRect(Some(scope_bw), None, false);
    let _ = InvalidateRect(Some(scope_iops), None, false);
    let _ = InvalidateRect(Some(metrics), None, false);
}

unsafe fn refresh_tab4_logs(state: &AppState) {
    let (rev, count, text_opt) = {
        let store = state.supervisor.store.lock();
        let rev = store.logs.revision();
        let count = store.logs.len();
        if rev != state.last_log_revision.get() {
            (rev, count, Some(store.logs.join_crlf()))
        } else {
            (rev, count, None)
        }
    };
    if let Some(text) = text_opt {
        state.last_log_revision.set(rev);
        let (ed, lbl) = {
            let c = state.controls.borrow();
            (c.ed_log, c.lbl_log_count)
        };
        set_window_text(ed, &text);
        let len = text.encode_utf16().count();
        let _ = SendMessageW(ed, EM_SETSEL, Some(WPARAM(len)), Some(LPARAM(len as isize)));
        let _ = SendMessageW(ed, EM_SCROLLCARET, Some(WPARAM(0)), Some(LPARAM(0)));
        set_window_text(lbl, &format!("共 {count} 条日志"));
    }
}

unsafe fn update_tray_visuals(state: &AppState) {
    if state.exiting.get() {
        return;
    }
    let agg = state.supervisor.store.lock().compute_aggregate();
    let badge = if agg.alert_count > 0 {
        IconBadge::Alert
    } else if agg.mounted_count > 0 {
        IconBadge::Active
    } else {
        IconBadge::Idle
    };
    let tooltip = format!(
        "LanFS: {} 个已挂载 | ↓{} ↑{}",
        agg.mounted_count,
        format_mbps_compact(agg.stats.rx_bps),
        format_mbps_compact(agg.stats.tx_bps)
    );
    if let Some(ref mut tray) = *state.tray.borrow_mut() {
        tray.update(state.theme.tray_icon(badge), &tooltip);
    }
}

unsafe fn refresh_all_views(hwnd: HWND, state: &AppState) {
    if state.exiting.get() {
        return;
    }
    update_tray_visuals(state);
    match state.active_tab.get() {
        0 => refresh_tab1_listview(state),
        1 => refresh_tab2_views(state),
        3 => refresh_tab4_logs(state),
        _ => {}
    }
    // Redraw header live pill & bottom status bar without erasing child controls
    let mut rc = RECT::default();
    let _ = GetClientRect(hwnd, &mut rc);
    let layout = compute_layout(&rc, state.theme.dpi);
    let _ = InvalidateRect(Some(hwnd), Some(&layout.hdr_rc), false);
    let _ = InvalidateRect(Some(hwnd), Some(&layout.status_rc), false);
}

// ============================================================================
// Child Window: WinXP Task Manager Oscilloscope (`LanFS_ScopeWndClass`)
// ============================================================================

unsafe extern "system" fn scope_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(|| scope_wnd_proc_inner(hwnd, msg, wparam, lparam));
    match res {
        Ok(lr) => lr,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn scope_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        if !cs.lpCreateParams.is_null() {
            let param = &*(cs.lpCreateParams as *const ScopeCreateParam);
            let raw = Rc::into_raw(Rc::clone(&param.state));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const ScopeChildState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _owned = Rc::from_raw(ptr);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    Rc::increment_strong_count(ptr);
    let sc = Rc::from_raw(ptr);
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            let app: &AppState = &sc.app;
            let sel_id = app.stats_selected_id.borrow().clone();
            let (samples, grid_phase): (VecDeque<HistorySample>, u32) = {
                let store = app.supervisor.store.lock();
                let ring = if let Some(ref id) = sel_id {
                    store
                        .mounts
                        .get(id)
                        .map(|r| r.history.samples().clone())
                        .unwrap_or_else(|| store.aggregate_history.samples().clone())
                } else {
                    store.aggregate_history.samples().clone()
                };
                (ring, store.grid_phase)
            };
            paint_oscilloscope(hdc, &rc, &app.theme, sc.mode, &samples, grid_phase);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

// ============================================================================
// Child Window: Double-Buffered Tab 2 Metrics GroupBoxes (`LanFS_MetricsWndClass`)
// ============================================================================

unsafe extern "system" fn metrics_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let res = std::panic::catch_unwind(|| metrics_wnd_proc_inner(hwnd, msg, wparam, lparam));
    match res {
        Ok(lr) => lr,
        Err(_) => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn metrics_wnd_proc_inner(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    if msg == WM_NCCREATE {
        let cs = &*(lparam.0 as *const CREATESTRUCTW);
        if !cs.lpCreateParams.is_null() {
            let param = &*(cs.lpCreateParams as *const MetricsCreateParam);
            let raw = Rc::into_raw(Rc::clone(&param.state));
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, raw as isize);
        }
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    let ptr = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *const MetricsChildState;
    if ptr.is_null() {
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    if msg == WM_NCDESTROY {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        let _owned = Rc::from_raw(ptr);
        return DefWindowProcW(hwnd, msg, wparam, lparam);
    }
    Rc::increment_strong_count(ptr);
    let mc = Rc::from_raw(ptr);
    match msg {
        WM_ERASEBKGND => LRESULT(1),
        WM_PAINT => {
            let mut ps = PAINTSTRUCT::default();
            let hdc = BeginPaint(hwnd, &mut ps);
            let mut rc = RECT::default();
            let _ = GetClientRect(hwnd, &mut rc);
            paint_metrics_panel(hdc, &rc, &mc.app);
            let _ = EndPaint(hwnd, &ps);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn paint_metrics_panel(paint_dc: HDC, rc: &RECT, app: &AppState) {
    let w = (rc.right - rc.left).max(1);
    let h = (rc.bottom - rc.top).max(1);
    let mem_dc = OwnedMemDc(CreateCompatibleDC(Some(paint_dc)));
    if mem_dc.0.is_invalid() {
        return;
    }
    let mem_bmp = OwnedBitmap(CreateCompatibleBitmap(paint_dc, w, h));
    if mem_bmp.0.is_invalid() {
        return;
    }
    let old_bmp = SelectObject(mem_dc.0, HGDIOBJ(mem_bmp.0 .0));

    let full = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    let pal = app.theme.palette();
    fill_solid(mem_dc.0, &full, pal.sheet_bg);

    let sel_id = app.stats_selected_id.borrow().clone();
    let (stats, state_label): (LanfsStatsLine, String) = {
        let store = app.supervisor.store.lock();
        if let Some(ref id) = sel_id {
            if let Some(rt) = store.mounts.get(id) {
                (rt.stats.clone(), rt.state.label_zh().to_string())
            } else {
                (LanfsStatsLine::default(), "已停止".to_string())
            }
        } else {
            let agg = store.compute_aggregate();
            (agg.stats, format!("{} 个已挂载", agg.mounted_count))
        }
    };

    let dpi = app.theme.dpi;
    let gap = scale(10, dpi);
    let col_w = ((w - gap * 2) / 3).max(120);

    let g1 = RECT {
        left: 0,
        top: 0,
        right: col_w,
        bottom: h,
    };
    let g2 = RECT {
        left: col_w + gap,
        top: 0,
        right: col_w * 2 + gap,
        bottom: h,
    };
    let g3 = RECT {
        left: col_w * 2 + gap * 2,
        top: 0,
        right: w,
        bottom: h,
    };

    draw_xp_groupbox(mem_dc.0, &g1, &app.theme, "网络传输", pal.sheet_bg);
    draw_xp_groupbox(mem_dc.0, &g2, &app.theme, "缓存与索引", pal.sheet_bg);
    draw_xp_groupbox(mem_dc.0, &g3, &app.theme, "连接与同步", pal.sheet_bg);

    let rows1 = [
        (
            "下行速率:",
            format!("{:.1} Mbps ({:.2} MB/s)", stats.rx_mbps(), stats.rx_mbs()),
        ),
        (
            "上行速率:",
            format!("{:.1} Mbps ({:.2} MB/s)", stats.tx_mbps(), stats.tx_mbs()),
        ),
        ("累计接收:", format_bytes(stats.rx_bytes_total)),
        ("累计发送:", format_bytes(stats.tx_bytes_total)),
        (
            "网络延迟:",
            if stats.rtt_ms > 0.0 {
                format!("{:.2} ms", stats.rtt_ms)
            } else {
                "--".to_string()
            },
        ),
    ];

    let is_zero_cache = sel_id.is_some()
        && stats.ram_cache_max_bytes == 0
        && stats.disk_cache_max_bytes == 0
        && state_label != "已停止";
    let ram_str = if is_zero_cache {
        "已禁用（直通）".to_string()
    } else if stats.ram_cache_max_bytes == 0 {
        format_bytes(stats.ram_cache_used_bytes)
    } else {
        format!(
            "{} / {}",
            format_bytes(stats.ram_cache_used_bytes),
            format_bytes(stats.ram_cache_max_bytes)
        )
    };
    let disk_str = if stats.disk_cache_max_bytes == 0 {
        "未启用".to_string()
    } else {
        format!(
            "{} / {}",
            format_bytes(stats.disk_cache_used_bytes),
            format_bytes(stats.disk_cache_max_bytes)
        )
    };
    let hit_total = stats.cache_hits.saturating_add(stats.cache_misses);
    let hit_str = if is_zero_cache && hit_total == 0 {
        "--（直通）".to_string()
    } else {
        format!(
            "{:.1}% ({}/{})",
            stats.cache_hit_pct(),
            stats.cache_hits,
            hit_total
        )
    };
    let rows2 = [
        ("内存缓存:", ram_str),
        ("磁盘缓存:", disk_str),
        ("命中率:", hit_str),
        ("小文件预取:", format!("{} 次", stats.dir_pack_hits)),
        ("目录索引:", format!("{} 项", stats.meta_entries_count)),
    ];

    let rows3 = [
        ("当前状态:", state_label),
        (
            "数据连接:",
            format!(
                "{} / {}",
                stats.active_data_conns, stats.configured_data_conns
            ),
        ),
        ("实时 IOPS:", format!("{} /s", stats.iops)),
        (
            "读写次数:",
            format!("{} / {}", stats.read_ops, stats.write_ops),
        ),
        (
            "远端变更:",
            format!("{} 次", stats.fanotify_events),
        ),
    ];

    draw_kv_rows(mem_dc.0, &g1, &app.theme, &rows1);
    draw_kv_rows(mem_dc.0, &g2, &app.theme, &rows2);
    draw_kv_rows(mem_dc.0, &g3, &app.theme, &rows3);

    let _ = BitBlt(paint_dc, 0, 0, w, h, Some(mem_dc.0), 0, 0, SRCCOPY);
    SelectObject(mem_dc.0, old_bmp);
}

unsafe fn draw_kv_rows(
    hdc: HDC,
    box_rc: &RECT,
    theme: &ThemeResources,
    rows: &[(&str, String)],
) {
    let dpi = theme.dpi;
    let pad_x = scale(12, dpi);
    let top_y = box_rc.top + scale(24, dpi);
    let avail_h = (box_rc.bottom - top_y - scale(8, dpi)).max(60);
    let row_h = (avail_h / rows.len().max(1) as i32).clamp(scale(18, dpi), scale(26, dpi));
    let key_w = scale(96, dpi);

    for (idx, (k, v)) in rows.iter().enumerate() {
        let y = top_y + idx as i32 * row_h;
        let k_rc = RECT {
            left: box_rc.left + pad_x,
            top: y,
            right: (box_rc.left + pad_x + key_w).min(box_rc.right - pad_x),
            bottom: y + row_h,
        };
        let v_rc = RECT {
            left: k_rc.right + scale(4, dpi),
            top: y,
            right: box_rc.right - pad_x,
            bottom: y + row_h,
        };
        let pal = theme.palette();
        draw_text_line(
            hdc,
            k,
            &k_rc,
            pal.text_muted,
            HGDIOBJ(theme.font_normal.0 .0),
            DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
        );
        draw_text_line(
            hdc,
            v,
            &v_rc,
            pal.text,
            HGDIOBJ(theme.font_bold.0 .0),
            DT_RIGHT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
        );
    }
}
