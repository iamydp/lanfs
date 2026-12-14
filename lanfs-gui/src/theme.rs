#![cfg(windows)]

use crate::icons::{create_xp_drive_icon, IconBadge};
use crate::win32_util::{scale, to_wide, OwnedBrush, OwnedFont, OwnedIcon, OwnedPen};
use std::cell::{Cell, RefCell};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{COLORREF, RECT, SIZE};
use windows::Win32::Graphics::Gdi::{
    CreateFontW, CreatePen, CreateSolidBrush, DrawEdge, DrawFocusRect, DrawTextW, FillRect,
    GetStockObject, GetTextExtentPoint32W, LineTo, MoveToEx, RoundRect, SelectObject, SetBkMode,
    SetDCBrushColor, SetTextColor, BACKGROUND_MODE, CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS,
    DC_BRUSH, DEFAULT_CHARSET, DEFAULT_PITCH, DT_CENTER, DT_END_ELLIPSIS, DT_LEFT, DT_RIGHT,
    DT_SINGLELINE, DT_VCENTER, EDGE_SUNKEN, FF_DONTCARE, FW_BOLD, FW_NORMAL, HBRUSH, HDC, HGDIOBJ,
    NULL_BRUSH, OUT_DEFAULT_PRECIS, PS_SOLID, TRANSPARENT,
};
use windows::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_DISABLED, ODS_FOCUS, ODS_SELECTED};
use windows::Win32::UI::WindowsAndMessaging::{DrawIconEx, DI_NORMAL, HICON};

#[inline]
pub const fn rgb(r: u8, g: u8, b: u8) -> COLORREF {
    COLORREF((r as u32) | ((g as u32) << 8) | ((b as u32) << 16))
}

// WinXP Task Manager Oscilloscope colors (shared & iconic in both Light and Dark themes)
pub const SCOPE_BG: COLORREF = rgb(0x00, 0x00, 0x00);
pub const SCOPE_GRID: COLORREF = rgb(0x00, 0x80, 0x40);
pub const SCOPE_RX: COLORREF = rgb(0x00, 0xFF, 0x00);
pub const SCOPE_TX: COLORREF = rgb(0xFF, 0xFF, 0x00);
pub const SCOPE_IOPS: COLORREF = rgb(0x00, 0xFF, 0xFF);
pub const SCOPE_LED_OFF: COLORREF = rgb(0x00, 0x3C, 0x1E);
pub const SCOPE_HEADER_BG: COLORREF = rgb(0x08, 0x1A, 0x0E);

/// Complete WinXP visual palette supporting authentic **Luna Light** and **Royale Noir Dark**.
#[derive(Debug, Clone, Copy)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub bg: COLORREF,
    pub sheet_bg: COLORREF,
    pub panel_alt: COLORREF,
    pub input_bg: COLORREF,
    pub log_bg: COLORREF,
    pub log_text: COLORREF,
    pub text: COLORREF,
    pub text_muted: COLORREF,
    pub group_title: COLORREF,
    pub drive_accent: COLORREF,

    // Header gradient & pill
    pub header_left: (u8, u8, u8),
    pub header_right: (u8, u8, u8),
    pub header_top_hi: COLORREF,
    pub header_mid_sh: COLORREF,
    pub header_bot_sh: COLORREF,
    pub header_title_shadow: COLORREF,
    pub header_sub_text: COLORREF,
    pub pill_bg: COLORREF,
    pub pill_border: COLORREF,

    // Tabs
    pub tab_border: COLORREF,
    pub tab_accent_top: COLORREF,
    pub tab_accent_mid: COLORREF,
    pub tab_inactive_top: (u8, u8, u8),
    pub tab_inactive_bot: (u8, u8, u8),

    // Buttons
    pub btn_border: COLORREF,
    pub btn_focus: COLORREF,
    pub btn_norm_top: (u8, u8, u8),
    pub btn_norm_bot: (u8, u8, u8),
    pub btn_norm_hi: COLORREF,
    pub btn_norm_sh: COLORREF,
    pub btn_pri_top: (u8, u8, u8),
    pub btn_pri_bot: (u8, u8, u8),
    pub btn_pri_sh: COLORREF,
    pub btn_pri_text: COLORREF,
    pub btn_press_top: (u8, u8, u8),
    pub btn_press_bot: (u8, u8, u8),
    pub btn_pri_press_top: (u8, u8, u8),
    pub btn_pri_press_bot: (u8, u8, u8),
    pub btn_disabled_bg: COLORREF,
    pub btn_disabled_border: COLORREF,
    pub btn_disabled_text: COLORREF,

    // Borders & ListView Header
    pub border_light: COLORREF,
    pub border_shadow: COLORREF,
    pub group_border: COLORREF,
    pub lv_hdr_top: (u8, u8, u8),
    pub lv_hdr_bot: (u8, u8, u8),
    pub lv_hdr_sep: COLORREF,

    // Status colors
    pub status_mounted: COLORREF,
    pub status_connecting: COLORREF,
    pub status_error: COLORREF,
    pub status_stopped: COLORREF,
}

/// Authentic Windows XP Luna Blue (Light)
pub const PALETTE_LIGHT: ThemePalette = ThemePalette {
    is_dark: false,
    bg: rgb(0xEC, 0xE9, 0xD8),
    sheet_bg: rgb(0xFC, 0xFC, 0xFE),
    panel_alt: rgb(0xF5, 0xF4, 0xEE),
    input_bg: rgb(0xFF, 0xFF, 0xFF),
    log_bg: rgb(0xFF, 0xFF, 0xFF),
    log_text: rgb(0x16, 0x16, 0x16),
    text: rgb(0x11, 0x11, 0x11),
    text_muted: rgb(0x5A, 0x5A, 0x52),
    group_title: rgb(0x00, 0x46, 0xD5),
    drive_accent: rgb(0x00, 0x46, 0xD5),

    header_left: (0x00, 0x54, 0xE3),
    header_right: (0x3C, 0x81, 0xF3),
    header_top_hi: rgb(0x6B, 0xA5, 0xFA),
    header_mid_sh: rgb(0x16, 0x52, 0xC4),
    header_bot_sh: rgb(0x00, 0x38, 0x99),
    header_title_shadow: rgb(0x00, 0x29, 0x7A),
    header_sub_text: rgb(0xD6, 0xE7, 0xFF),
    pill_bg: rgb(0x0A, 0x3D, 0x99),
    pill_border: rgb(0x74, 0xAC, 0xFF),

    tab_border: rgb(0x91, 0x9B, 0x9C),
    tab_accent_top: rgb(0xE6, 0x8B, 0x2C),
    tab_accent_mid: rgb(0xFF, 0xC7, 0x3C),
    tab_inactive_top: (0xFF, 0xFF, 0xFF),
    tab_inactive_bot: (0xE2, 0xDF, 0xD2),

    btn_border: rgb(0x00, 0x3C, 0x74),
    btn_focus: rgb(0x69, 0xA1, 0xF0),
    btn_norm_top: (0xFF, 0xFF, 0xFF),
    btn_norm_bot: (0xDB, 0xD6, 0xC6),
    btn_norm_hi: rgb(0xFF, 0xFF, 0xFF),
    btn_norm_sh: rgb(0xC2, 0xBC, 0xAC),
    btn_pri_top: (0xF2, 0xF8, 0xFF),
    btn_pri_bot: (0xBD, 0xDA, 0xFC),
    btn_pri_sh: rgb(0x88, 0xB8, 0xF0),
    btn_pri_text: rgb(0x00, 0x2B, 0x6B),
    btn_press_top: (0xD2, 0xCD, 0xBE),
    btn_press_bot: (0xE8, 0xE5, 0xD8),
    btn_pri_press_top: (0xA8, 0xCB, 0xF8),
    btn_pri_press_bot: (0xD4, 0xE6, 0xFF),
    btn_disabled_bg: rgb(0xF5, 0xF4, 0xEA),
    btn_disabled_border: rgb(0xC9, 0xC7, 0xBA),
    btn_disabled_text: rgb(0xA1, 0xA1, 0x92),

    border_light: rgb(0xFF, 0xFF, 0xFF),
    border_shadow: rgb(0xAC, 0xA8, 0x99),
    group_border: rgb(0xD0, 0xD0, 0xBF),
    lv_hdr_top: (0xFB, 0xFA, 0xF7),
    lv_hdr_bot: (0xE7, 0xE4, 0xD7),
    lv_hdr_sep: rgb(0xC5, 0xC2, 0xB4),

    status_mounted: rgb(0x00, 0x7A, 0x1F),
    status_connecting: rgb(0xB8, 0x68, 0x00),
    status_error: rgb(0xC8, 0x18, 0x18),
    status_stopped: rgb(0x66, 0x66, 0x60),
};

/// Authentic Windows XP Royale Noir / Zune Dark
pub const PALETTE_DARK: ThemePalette = ThemePalette {
    is_dark: true,
    bg: rgb(0x1E, 0x21, 0x27),
    sheet_bg: rgb(0x24, 0x28, 0x30),
    panel_alt: rgb(0x2B, 0x30, 0x3A),
    input_bg: rgb(0x27, 0x2B, 0x33),
    log_bg: rgb(0x19, 0x1C, 0x22),
    log_text: rgb(0xD9, 0xE2, 0xEC),
    text: rgb(0xE6, 0xEA, 0xF0),
    text_muted: rgb(0x9A, 0xA4, 0xB4),
    group_title: rgb(0x74, 0xB0, 0xFF),
    drive_accent: rgb(0x74, 0xB0, 0xFF),

    header_left: (0x1B, 0x23, 0x36),
    header_right: (0x2C, 0x3D, 0x5E),
    header_top_hi: rgb(0x4D, 0x6A, 0x9E),
    header_mid_sh: rgb(0x15, 0x1C, 0x2B),
    header_bot_sh: rgb(0x0E, 0x12, 0x1B),
    header_title_shadow: rgb(0x0B, 0x0F, 0x18),
    header_sub_text: rgb(0xB6, 0xC9, 0xE6),
    pill_bg: rgb(0x12, 0x19, 0x28),
    pill_border: rgb(0x4C, 0x6B, 0x9E),

    tab_border: rgb(0x3D, 0x45, 0x56),
    tab_accent_top: rgb(0xE0, 0x7A, 0x1F),
    tab_accent_mid: rgb(0xF5, 0xA6, 0x23),
    tab_inactive_top: (0x2F, 0x34, 0x40),
    tab_inactive_bot: (0x22, 0x26, 0x2F),

    btn_border: rgb(0x4E, 0x5B, 0x73),
    btn_focus: rgb(0x6E, 0xA8, 0xFE),
    btn_norm_top: (0x38, 0x3F, 0x4D),
    btn_norm_bot: (0x28, 0x2D, 0x38),
    btn_norm_hi: rgb(0x4B, 0x54, 0x66),
    btn_norm_sh: rgb(0x1A, 0x1E, 0x26),
    btn_pri_top: (0x2E, 0x54, 0x8C),
    btn_pri_bot: (0x1E, 0x3A, 0x64),
    btn_pri_sh: rgb(0x15, 0x28, 0x47),
    btn_pri_text: rgb(0xF0, 0xF6, 0xFF),
    btn_press_top: (0x1C, 0x20, 0x28),
    btn_press_bot: (0x27, 0x2C, 0x36),
    btn_pri_press_top: (0x1A, 0x32, 0x57),
    btn_pri_press_bot: (0x28, 0x49, 0x7A),
    btn_disabled_bg: rgb(0x22, 0x25, 0x2C),
    btn_disabled_border: rgb(0x34, 0x3A, 0x46),
    btn_disabled_text: rgb(0x6C, 0x74, 0x84),

    border_light: rgb(0x3D, 0x45, 0x56),
    border_shadow: rgb(0x13, 0x15, 0x19),
    group_border: rgb(0x3B, 0x43, 0x54),
    lv_hdr_top: (0x32, 0x38, 0x45),
    lv_hdr_bot: (0x25, 0x29, 0x33),
    lv_hdr_sep: rgb(0x44, 0x4D, 0x60),

    status_mounted: rgb(0x4A, 0xDE, 0x80),
    status_connecting: rgb(0xFB, 0xBF, 0x24),
    status_error: rgb(0xF8, 0x71, 0x71),
    status_stopped: rgb(0x8E, 0x97, 0xA8),
};

struct DynamicBrushes {
    sheet: OwnedBrush,
    input: OwnedBrush,
    log: OwnedBrush,
}

impl DynamicBrushes {
    fn for_palette(p: &ThemePalette) -> Self {
        unsafe {
            Self {
                sheet: OwnedBrush(CreateSolidBrush(p.sheet_bg)),
                input: OwnedBrush(CreateSolidBrush(p.input_bg)),
                log: OwnedBrush(CreateSolidBrush(p.log_bg)),
            }
        }
    }
}

pub struct ThemeResources {
    pub dpi: u32,
    dark: Cell<bool>,
    brushes: RefCell<DynamicBrushes>,
    pub font_normal: OwnedFont,
    pub font_bold: OwnedFont,
    pub font_title: OwnedFont,
    pub font_subtitle: OwnedFont,
    pub font_small: OwnedFont,
    pub font_mono: OwnedFont,
    pub icon_large: Option<OwnedIcon>,
    pub icon_small_active: Option<OwnedIcon>,
    pub icon_small_idle: Option<OwnedIcon>,
    pub icon_small_alert: Option<OwnedIcon>,
}

impl ThemeResources {
    pub fn new(dpi: u32, is_dark: bool) -> Self {
        let mk_font = |pt: i32, bold: bool, face: &str| -> OwnedFont {
            let height = -((pt * dpi as i32 + 36) / 72);
            let face_w = to_wide(face);
            let mut face_buf = [0u16; 32];
            let copy_len = face_w.len().min(32);
            face_buf[..copy_len].copy_from_slice(&face_w[..copy_len]);
            face_buf[31] = 0;
            let hf = unsafe {
                CreateFontW(
                    height,
                    0,
                    0,
                    0,
                    if bold { FW_BOLD.0 as i32 } else { FW_NORMAL.0 as i32 },
                    0,
                    0,
                    0,
                    DEFAULT_CHARSET,
                    OUT_DEFAULT_PRECIS,
                    CLIP_DEFAULT_PRECIS,
                    CLEARTYPE_QUALITY,
                    (DEFAULT_PITCH.0 | FF_DONTCARE.0) as u32,
                    PCWSTR(face_buf.as_ptr()),
                )
            };
            OwnedFont(hf)
        };

        let pal = if is_dark { &PALETTE_DARK } else { &PALETTE_LIGHT };
        let brushes = DynamicBrushes::for_palette(pal);

        let large_sz = scale(32, dpi).clamp(32, 64);
        let small_sz = scale(16, dpi).clamp(16, 32);

        Self {
            dpi,
            dark: Cell::new(is_dark),
            brushes: RefCell::new(brushes),
            font_normal: mk_font(9, false, "Microsoft YaHei UI"),
            font_bold: mk_font(9, true, "Microsoft YaHei UI"),
            font_title: mk_font(13, true, "Microsoft YaHei UI"),
            font_subtitle: mk_font(8, false, "Microsoft YaHei UI"),
            font_small: mk_font(8, false, "Microsoft YaHei UI"),
            font_mono: mk_font(9, false, "Consolas"),
            icon_large: create_xp_drive_icon(large_sz, IconBadge::Active),
            icon_small_active: create_xp_drive_icon(small_sz, IconBadge::Active),
            icon_small_idle: create_xp_drive_icon(small_sz, IconBadge::Idle),
            icon_small_alert: create_xp_drive_icon(small_sz, IconBadge::Alert),
        }
    }

    #[inline]
    pub fn is_dark(&self) -> bool {
        self.dark.get()
    }

    #[inline]
    pub fn palette(&self) -> &'static ThemePalette {
        if self.dark.get() {
            &PALETTE_DARK
        } else {
            &PALETTE_LIGHT
        }
    }

    /// Hot-switches between WinXP Luna Light and Royale Noir Dark without GDI leaks.
    /// Returns `true` if the active palette changed.
    pub fn set_dark(&self, dark: bool) -> bool {
        if self.dark.get() == dark {
            return false;
        }
        self.dark.set(dark);
        let pal = self.palette();
        *self.brushes.borrow_mut() = DynamicBrushes::for_palette(pal);
        true
    }

    pub fn brush_sheet_handle(&self) -> HBRUSH {
        self.brushes.borrow().sheet.0
    }

    pub fn brush_input_handle(&self) -> HBRUSH {
        self.brushes.borrow().input.0
    }

    pub fn brush_log_handle(&self) -> HBRUSH {
        self.brushes.borrow().log.0
    }

    pub fn tray_icon(&self, badge: IconBadge) -> HICON {
        match badge {
            IconBadge::Active => self.icon_small_active.as_ref().map(|i| i.0),
            IconBadge::Idle => self.icon_small_idle.as_ref().map(|i| i.0),
            IconBadge::Alert => self.icon_small_alert.as_ref().map(|i| i.0),
        }
        .unwrap_or_default()
    }
}

/// Fast solid rectangle fill using `DC_BRUSH` (zero GDI allocations).
pub unsafe fn fill_solid(hdc: HDC, rc: &RECT, color: COLORREF) {
    let dc_brush = HBRUSH(GetStockObject(DC_BRUSH).0);
    SetDCBrushColor(hdc, color);
    FillRect(hdc, rc, dc_brush);
}

/// Fast vertical 24-bit gradient fill using `DC_BRUSH` (zero GDI allocations).
pub unsafe fn fill_gradient_v(hdc: HDC, rc: &RECT, top: (u8, u8, u8), bottom: (u8, u8, u8)) {
    let h = (rc.bottom - rc.top).max(1);
    let dc_brush = HBRUSH(GetStockObject(DC_BRUSH).0);
    let denom = (h - 1).max(1) as i32;
    for y in 0..h {
        let r = (top.0 as i32 + ((bottom.0 as i32 - top.0 as i32) * y) / denom) as u8;
        let g = (top.1 as i32 + ((bottom.1 as i32 - top.1 as i32) * y) / denom) as u8;
        let b = (top.2 as i32 + ((bottom.2 as i32 - top.2 as i32) * y) / denom) as u8;
        SetDCBrushColor(hdc, rgb(r, g, b));
        let strip = RECT {
            left: rc.left,
            top: rc.top + y,
            right: rc.right,
            bottom: rc.top + y + 1,
        };
        FillRect(hdc, &strip, dc_brush);
    }
}

/// Fast horizontal 24-bit gradient fill using `DC_BRUSH` (zero GDI allocations).
pub unsafe fn fill_gradient_h(hdc: HDC, rc: &RECT, left: (u8, u8, u8), right: (u8, u8, u8)) {
    let w = (rc.right - rc.left).max(1);
    let dc_brush = HBRUSH(GetStockObject(DC_BRUSH).0);
    let step = 2i32;
    let denom = (w - 1).max(1) as i32;
    let mut x = 0i32;
    while x < w {
        let r = (left.0 as i32 + ((right.0 as i32 - left.0 as i32) * x) / denom) as u8;
        let g = (left.1 as i32 + ((right.1 as i32 - left.1 as i32) * x) / denom) as u8;
        let b = (left.2 as i32 + ((right.2 as i32 - left.2 as i32) * x) / denom) as u8;
        SetDCBrushColor(hdc, rgb(r, g, b));
        let strip = RECT {
            left: rc.left + x,
            top: rc.top,
            right: (rc.left + x + step).min(rc.right),
            bottom: rc.bottom,
        };
        FillRect(hdc, &strip, dc_brush);
        x += step;
    }
}

pub unsafe fn draw_line(hdc: HDC, x1: i32, y1: i32, x2: i32, y2: i32, color: COLORREF, width: i32) {
    let pen = OwnedPen(CreatePen(PS_SOLID, width, color));
    let old = SelectObject(hdc, HGDIOBJ(pen.0 .0));
    let _ = MoveToEx(hdc, x1, y1, None);
    let _ = LineTo(hdc, x2, y2);
    SelectObject(hdc, old);
}

pub unsafe fn draw_text_line(
    hdc: HDC,
    text: &str,
    rc: &RECT,
    color: COLORREF,
    font: HGDIOBJ,
    flags: u32,
) {
    let old_font = SelectObject(hdc, font);
    let old_bk = SetBkMode(hdc, TRANSPARENT);
    let old_col = SetTextColor(hdc, color);
    let mut wide = to_wide(text);
    let len = wide.len().saturating_sub(1);
    let mut r = *rc;
    DrawTextW(
        hdc,
        &mut wide[..len],
        &mut r,
        windows::Win32::Graphics::Gdi::DRAW_TEXT_FORMAT(flags),
    );
    SetTextColor(hdc, old_col);
    if old_bk != 0 {
        SetBkMode(hdc, BACKGROUND_MODE(old_bk as u32));
    }
    SelectObject(hdc, old_font);
}

/// Paints the Windows XP Luna Blue (Light) / Royale Noir (Dark) top header banner.
pub unsafe fn draw_xp_header_banner(
    hdc: HDC,
    rc: &RECT,
    theme: &ThemeResources,
    title: &str,
    subtitle: &str,
    pill_text: &str,
    pill_dot_color: COLORREF,
) {
    let dpi = theme.dpi;
    let p = theme.palette();
    fill_gradient_h(hdc, rc, p.header_left, p.header_right);

    draw_line(hdc, rc.left, rc.top, rc.right, rc.top, p.header_top_hi, 1);
    draw_line(
        hdc,
        rc.left,
        rc.bottom - 2,
        rc.right,
        rc.bottom - 2,
        p.header_mid_sh,
        1,
    );
    draw_line(
        hdc,
        rc.left,
        rc.bottom - 1,
        rc.right,
        rc.bottom - 1,
        p.header_bot_sh,
        1,
    );

    let pad = scale(14, dpi);
    let icon_sz = scale(32, dpi);
    let icon_y = rc.top + ((rc.bottom - rc.top - icon_sz) / 2);
    if let Some(ref ic) = theme.icon_large {
        let _ = DrawIconEx(
            hdc,
            rc.left + pad,
            icon_y,
            ic.0,
            icon_sz,
            icon_sz,
            0,
            None,
            DI_NORMAL,
        );
    }

    let text_x = rc.left + pad + icon_sz + scale(12, dpi);
    let pill_w = if pill_text.is_empty() {
        0
    } else {
        scale(276, dpi)
    };
    let text_right = (rc.right - pill_w - scale(18, dpi)).max(text_x + scale(120, dpi));

    let (title_top, title_bot) = if subtitle.is_empty() {
        (rc.top, rc.bottom - scale(2, dpi))
    } else {
        (rc.top + scale(8, dpi), rc.top + scale(33, dpi))
    };
    let title_rc_shadow = RECT {
        left: text_x + 1,
        top: title_top + 1,
        right: text_right + 1,
        bottom: title_bot + 1,
    };
    let title_rc = RECT {
        left: text_x,
        top: title_top,
        right: text_right,
        bottom: title_bot,
    };
    draw_text_line(
        hdc,
        title,
        &title_rc_shadow,
        p.header_title_shadow,
        HGDIOBJ(theme.font_title.0 .0),
        DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
    );
    draw_text_line(
        hdc,
        title,
        &title_rc,
        rgb(0xFF, 0xFF, 0xFF),
        HGDIOBJ(theme.font_title.0 .0),
        DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
    );

    if !subtitle.is_empty() {
        let sub_rc = RECT {
            left: text_x,
            top: rc.top + scale(32, dpi),
            right: text_right,
            bottom: rc.bottom - scale(6, dpi),
        };
        draw_text_line(
            hdc,
            subtitle,
            &sub_rc,
            p.header_sub_text,
            HGDIOBJ(theme.font_subtitle.0 .0),
            DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
        );
    }

    if !pill_text.is_empty() {
        let pill_h = scale(28, dpi);
        let pill_rc = RECT {
            left: rc.right - pill_w - scale(14, dpi),
            top: rc.top + ((rc.bottom - rc.top - pill_h) / 2),
            right: rc.right - scale(14, dpi),
            bottom: rc.top + ((rc.bottom - rc.top + pill_h) / 2),
        };
        let pen = OwnedPen(CreatePen(PS_SOLID, 1, p.pill_border));
        let brush = OwnedBrush(CreateSolidBrush(p.pill_bg));
        let old_pen = SelectObject(hdc, HGDIOBJ(pen.0 .0));
        let old_br = SelectObject(hdc, HGDIOBJ(brush.0 .0));
        let _ = RoundRect(
            hdc,
            pill_rc.left,
            pill_rc.top,
            pill_rc.right,
            pill_rc.bottom,
            scale(14, dpi),
            scale(14, dpi),
        );
        SelectObject(hdc, old_br);
        SelectObject(hdc, old_pen);

        let dot_r = scale(4, dpi).max(4);
        let dot_cx = pill_rc.left + scale(14, dpi);
        let dot_cy = (pill_rc.top + pill_rc.bottom) / 2;
        let dot_pen = OwnedPen(CreatePen(PS_SOLID, 1, rgb(0xFF, 0xFF, 0xFF)));
        let dot_br = OwnedBrush(CreateSolidBrush(pill_dot_color));
        let op2 = SelectObject(hdc, HGDIOBJ(dot_pen.0 .0));
        let ob2 = SelectObject(hdc, HGDIOBJ(dot_br.0 .0));
        let _ = RoundRect(
            hdc,
            dot_cx - dot_r,
            dot_cy - dot_r,
            dot_cx + dot_r,
            dot_cy + dot_r,
            dot_r * 2,
            dot_r * 2,
        );
        SelectObject(hdc, ob2);
        SelectObject(hdc, op2);

        let pill_text_rc = RECT {
            left: dot_cx + dot_r + scale(8, dpi),
            top: pill_rc.top,
            right: pill_rc.right - scale(10, dpi),
            bottom: pill_rc.bottom,
        };
        draw_text_line(
            hdc,
            pill_text,
            &pill_text_rc,
            rgb(0xFF, 0xFF, 0xFF),
            HGDIOBJ(theme.font_bold.0 .0),
            DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
        );
    }
}

/// Paints Windows XP Luna / Royale Noir tabs with iconic orange top accent bar.
pub unsafe fn draw_xp_tab_strip(
    hdc: HDC,
    strip_rc: &RECT,
    sheet_rc: &RECT,
    theme: &ThemeResources,
    labels: &[&str],
    active_idx: usize,
) -> Vec<RECT> {
    let dpi = theme.dpi;
    let p = theme.palette();
    let mut rects = Vec::with_capacity(labels.len());

    fill_solid(hdc, sheet_rc, p.sheet_bg);
    let pen = OwnedPen(CreatePen(PS_SOLID, 1, p.tab_border));
    let old_pen = SelectObject(hdc, HGDIOBJ(pen.0 .0));
    let old_br = SelectObject(hdc, GetStockObject(NULL_BRUSH));
    let _ = RoundRect(
        hdc,
        sheet_rc.left,
        sheet_rc.top,
        sheet_rc.right,
        sheet_rc.bottom,
        0,
        0,
    );
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);

    draw_line(
        hdc,
        sheet_rc.left + 1,
        sheet_rc.bottom,
        sheet_rc.right + 1,
        sheet_rc.bottom,
        p.border_shadow,
        1,
    );
    draw_line(
        hdc,
        sheet_rc.right,
        sheet_rc.top + 1,
        sheet_rc.right,
        sheet_rc.bottom + 1,
        p.border_shadow,
        1,
    );

    let tab_w = scale(112, dpi);
    let tab_gap = scale(2, dpi);
    let mut x = strip_rc.left;

    for (idx, label) in labels.iter().enumerate() {
        let is_active = idx == active_idx;
        let top_offset = if is_active { 0 } else { scale(3, dpi) };
        let r = RECT {
            left: x,
            top: strip_rc.top + top_offset,
            right: x + tab_w,
            bottom: strip_rc.bottom + if is_active { 1 } else { 0 },
        };
        rects.push(r);

        if is_active {
            fill_solid(hdc, &r, p.sheet_bg);
            let orange_top = RECT {
                left: r.left + 1,
                top: r.top,
                right: r.right - 1,
                bottom: r.top + scale(1, dpi).max(1),
            };
            let orange_mid = RECT {
                left: r.left + 1,
                top: orange_top.bottom,
                right: r.right - 1,
                bottom: r.top + scale(3, dpi).max(3),
            };
            fill_solid(hdc, &orange_top, p.tab_accent_top);
            fill_solid(hdc, &orange_mid, p.tab_accent_mid);
            draw_line(hdc, r.left, r.top + 1, r.left, r.bottom, p.tab_border, 1);
            draw_line(
                hdc,
                r.right - 1,
                r.top + 1,
                r.right - 1,
                r.bottom,
                p.tab_border,
                1,
            );
            let seam = RECT {
                left: r.left + 1,
                top: sheet_rc.top,
                right: r.right - 1,
                bottom: sheet_rc.top + 2,
            };
            fill_solid(hdc, &seam, p.sheet_bg);

            let text_rc = RECT {
                left: r.left + 4,
                top: r.top + scale(3, dpi),
                right: r.right - 4,
                bottom: r.bottom,
            };
            draw_text_line(
                hdc,
                label,
                &text_rc,
                p.group_title,
                HGDIOBJ(theme.font_bold.0 .0),
                DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
            );
        } else {
            fill_gradient_v(hdc, &r, p.tab_inactive_top, p.tab_inactive_bot);
            draw_line(hdc, r.left, r.top + 1, r.left, r.bottom, p.tab_border, 1);
            draw_line(hdc, r.left + 1, r.top, r.right - 1, r.top, p.tab_border, 1);
            draw_line(
                hdc,
                r.right - 1,
                r.top + 1,
                r.right - 1,
                r.bottom,
                p.tab_border,
                1,
            );
            let text_rc = RECT {
                left: r.left + 4,
                top: r.top + 1,
                right: r.right - 4,
                bottom: r.bottom,
            };
            draw_text_line(
                hdc,
                label,
                &text_rc,
                p.text,
                HGDIOBJ(theme.font_normal.0 .0),
                DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
            );
        }

        x += tab_w + tab_gap;
    }

    rects
}

/// Owner-draw renderer (`WM_DRAWITEM`) for Windows XP Luna & Royale Noir push buttons.
pub unsafe fn draw_xp_button(
    dis: &DRAWITEMSTRUCT,
    theme: &ThemeResources,
    text: &str,
    primary: bool,
) {
    let hdc = dis.hDC;
    let rc = dis.rcItem;
    let state = dis.itemState;
    let p = theme.palette();
    let pressed = (state.0 & ODS_SELECTED.0) != 0;
    let disabled = (state.0 & ODS_DISABLED.0) != 0;
    let focused = (state.0 & ODS_FOCUS.0) != 0;

    // Paint background corners behind rounded button so no harsh white/black corner bleed appears.
    fill_solid(hdc, &rc, p.sheet_bg);

    let inner = RECT {
        left: rc.left + 1,
        top: rc.top + 1,
        right: rc.right - 1,
        bottom: rc.bottom - 1,
    };

    if disabled {
        fill_solid(hdc, &inner, p.btn_disabled_bg);
    } else if pressed {
        if primary {
            fill_gradient_v(hdc, &inner, p.btn_pri_press_top, p.btn_pri_press_bot);
        } else {
            fill_gradient_v(hdc, &inner, p.btn_press_top, p.btn_press_bot);
        }
    } else if primary {
        fill_gradient_v(hdc, &inner, p.btn_pri_top, p.btn_pri_bot);
    } else {
        fill_gradient_v(hdc, &inner, p.btn_norm_top, p.btn_norm_bot);
    }

    if !disabled {
        if pressed {
            draw_line(hdc, inner.left, inner.top, inner.right, inner.top, p.border_shadow, 1);
            draw_line(hdc, inner.left, inner.top, inner.left, inner.bottom, p.border_shadow, 1);
        } else {
            draw_line(
                hdc,
                inner.left + 1,
                inner.top,
                inner.right - 1,
                inner.top,
                p.btn_norm_hi,
                1,
            );
            let bottom_shade = if primary { p.btn_pri_sh } else { p.btn_norm_sh };
            draw_line(
                hdc,
                inner.left + 1,
                inner.bottom - 1,
                inner.right - 1,
                inner.bottom - 1,
                bottom_shade,
                1,
            );
        }
    }

    let border_col = if disabled {
        p.btn_disabled_border
    } else {
        p.btn_border
    };
    let pen = OwnedPen(CreatePen(PS_SOLID, 1, border_col));
    let old_pen = SelectObject(hdc, HGDIOBJ(pen.0 .0));
    let old_br = SelectObject(hdc, GetStockObject(NULL_BRUSH));
    let r_corner = scale(5, theme.dpi);
    let _ = RoundRect(
        hdc,
        rc.left,
        rc.top,
        rc.right,
        rc.bottom,
        r_corner,
        r_corner,
    );
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);

    if focused && !disabled && !pressed {
        let focus_pen = OwnedPen(CreatePen(PS_SOLID, 1, p.btn_focus));
        let op = SelectObject(hdc, HGDIOBJ(focus_pen.0 .0));
        let ob = SelectObject(hdc, GetStockObject(NULL_BRUSH));
        let _ = RoundRect(
            hdc,
            rc.left + 1,
            rc.top + 1,
            rc.right - 1,
            rc.bottom - 1,
            r_corner.saturating_sub(1),
            r_corner.saturating_sub(1),
        );
        SelectObject(hdc, ob);
        SelectObject(hdc, op);

        if !p.is_dark {
            let mut focus_rc = RECT {
                left: rc.left + 3,
                top: rc.top + 3,
                right: rc.right - 3,
                bottom: rc.bottom - 3,
            };
            let _ = DrawFocusRect(hdc, &mut focus_rc);
        }
    }

    let text_col = if disabled {
        p.btn_disabled_text
    } else if primary {
        p.btn_pri_text
    } else {
        p.text
    };
    let shift = if pressed { 1 } else { 0 };
    let text_rc = RECT {
        left: rc.left + 4 + shift,
        top: rc.top + shift,
        right: rc.right - 4 + shift,
        bottom: rc.bottom + shift,
    };
    let font = if primary {
        HGDIOBJ(theme.font_bold.0 .0)
    } else {
        HGDIOBJ(theme.font_normal.0 .0)
    };
    draw_text_line(
        hdc,
        text,
        &text_rc,
        text_col,
        font,
        DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
    );
}

/// Paints a classic Windows XP rounded GroupBox with measured header gap.
pub unsafe fn draw_xp_groupbox(
    hdc: HDC,
    rc: &RECT,
    theme: &ThemeResources,
    title: &str,
    bg_color: COLORREF,
) {
    let dpi = theme.dpi;
    let p = theme.palette();
    let top_line_y = rc.top + scale(8, dpi);
    let pen = OwnedPen(CreatePen(PS_SOLID, 1, p.group_border));
    let old_pen = SelectObject(hdc, HGDIOBJ(pen.0 .0));
    let old_br = SelectObject(hdc, GetStockObject(NULL_BRUSH));
    let _ = RoundRect(
        hdc,
        rc.left,
        top_line_y,
        rc.right,
        rc.bottom,
        scale(6, dpi),
        scale(6, dpi),
    );
    SelectObject(hdc, old_br);
    SelectObject(hdc, old_pen);

    if !title.is_empty() {
        let wide = to_wide(title);
        let len = wide.len().saturating_sub(1);
        let old_font = SelectObject(hdc, HGDIOBJ(theme.font_bold.0 .0));
        let mut sz = SIZE::default();
        let _ = GetTextExtentPoint32W(hdc, &wide[..len], &mut sz);
        SelectObject(hdc, old_font);

        let label_w = (sz.cx + scale(10, dpi)).min((rc.right - rc.left) - scale(20, dpi));
        let gap_rc = RECT {
            left: rc.left + scale(10, dpi),
            top: rc.top,
            right: rc.left + scale(10, dpi) + label_w,
            bottom: rc.top + scale(18, dpi),
        };
        fill_solid(hdc, &gap_rc, bg_color);
        let text_rc = RECT {
            left: gap_rc.left + scale(4, dpi),
            top: rc.top,
            right: gap_rc.right,
            bottom: rc.top + scale(18, dpi),
        };
        draw_text_line(
            hdc,
            title,
            &text_rc,
            p.group_title,
            HGDIOBJ(theme.font_bold.0 .0),
            DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
        );
    }
}

/// Draws a classic 3D sunken XP bezel (adapts cleanly to Light & Dark border shades).
pub unsafe fn draw_xp_sunken_frame(hdc: HDC, rc: &RECT, theme: &ThemeResources) {
    let p = theme.palette();
    if p.is_dark {
        draw_line(hdc, rc.left, rc.top, rc.right, rc.top, p.border_shadow, 1);
        draw_line(hdc, rc.left, rc.top, rc.left, rc.bottom, p.border_shadow, 1);
        draw_line(
            hdc,
            rc.left + 1,
            rc.top + 1,
            rc.right - 1,
            rc.top + 1,
            rgb(0x0A, 0x0C, 0x10),
            1,
        );
        draw_line(
            hdc,
            rc.left + 1,
            rc.top + 1,
            rc.left + 1,
            rc.bottom - 1,
            rgb(0x0A, 0x0C, 0x10),
            1,
        );
        draw_line(hdc, rc.left, rc.bottom - 1, rc.right, rc.bottom - 1, p.border_light, 1);
        draw_line(hdc, rc.right - 1, rc.top, rc.right - 1, rc.bottom, p.border_light, 1);
    } else {
        let mut r = *rc;
        let _ = DrawEdge(
            hdc,
            &mut r,
            EDGE_SUNKEN,
            windows::Win32::Graphics::Gdi::BF_RECT,
        );
    }
}

/// Paints the classic Windows XP multi-pane sunken status bar along the bottom edge.
pub unsafe fn draw_xp_status_bar(
    hdc: HDC,
    rc: &RECT,
    theme: &ThemeResources,
    pane_left: &str,
    pane_mid: &str,
    pane_right: &str,
) {
    let dpi = theme.dpi;
    let p = theme.palette();
    fill_solid(hdc, rc, p.bg);
    draw_line(hdc, rc.left, rc.top, rc.right, rc.top, p.border_shadow, 1);
    draw_line(
        hdc,
        rc.left,
        rc.top + 1,
        rc.right,
        rc.top + 1,
        p.border_light,
        1,
    );

    let pad = scale(3, dpi);
    let right_w = scale(210, dpi);
    let mid_w = scale(175, dpi);

    let r_right = RECT {
        left: (rc.right - right_w - pad).max(rc.left + scale(200, dpi)),
        top: rc.top + pad,
        right: rc.right - pad,
        bottom: rc.bottom - pad,
    };
    let r_mid = RECT {
        left: (r_right.left - mid_w - pad).max(rc.left + scale(100, dpi)),
        top: rc.top + pad,
        right: r_right.left - pad,
        bottom: rc.bottom - pad,
    };
    let r_left = RECT {
        left: rc.left + pad,
        top: rc.top + pad,
        right: r_mid.left - pad,
        bottom: rc.bottom - pad,
    };

    for (pane_rc, text, align) in [
        (&r_left, pane_left, DT_LEFT.0),
        (&r_mid, pane_mid, DT_CENTER.0),
        (&r_right, pane_right, DT_RIGHT.0),
    ] {
        draw_line(
            hdc,
            pane_rc.left,
            pane_rc.top,
            pane_rc.right,
            pane_rc.top,
            p.border_shadow,
            1,
        );
        draw_line(
            hdc,
            pane_rc.left,
            pane_rc.top,
            pane_rc.left,
            pane_rc.bottom,
            p.border_shadow,
            1,
        );
        draw_line(
            hdc,
            pane_rc.left,
            pane_rc.bottom - 1,
            pane_rc.right,
            pane_rc.bottom - 1,
            p.border_light,
            1,
        );
        draw_line(
            hdc,
            pane_rc.right - 1,
            pane_rc.top,
            pane_rc.right - 1,
            pane_rc.bottom,
            p.border_light,
            1,
        );

        let trc = RECT {
            left: pane_rc.left + scale(6, dpi),
            top: pane_rc.top,
            right: pane_rc.right - scale(6, dpi),
            bottom: pane_rc.bottom,
        };
        draw_text_line(
            hdc,
            text,
            &trc,
            p.text_muted,
            HGDIOBJ(theme.font_small.0 .0),
            align | DT_VCENTER.0 | DT_SINGLELINE.0 | DT_END_ELLIPSIS.0,
        );
    }
}
