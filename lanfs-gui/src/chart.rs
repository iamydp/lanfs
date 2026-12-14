#![cfg(windows)]

use crate::stats::{HistorySample, HISTORY_LEN};
use crate::theme::{
    draw_line, draw_text_line, draw_xp_sunken_frame, fill_solid, rgb, ThemeResources, SCOPE_BG,
    SCOPE_GRID, SCOPE_HEADER_BG, SCOPE_IOPS, SCOPE_LED_OFF, SCOPE_RX, SCOPE_TX,
};
use crate::win32_util::{scale, OwnedBitmap, OwnedMemDc, OwnedPen};
use std::collections::VecDeque;
use windows::Win32::Foundation::{COLORREF, RECT};
use windows::Win32::Graphics::Gdi::{
    BitBlt, CreateCompatibleBitmap, CreateCompatibleDC, CreatePen, LineTo, MoveToEx, SelectObject,
    HDC, HGDIOBJ, PS_SOLID, SRCCOPY,
};
use windows::Win32::Graphics::Gdi::{DT_CENTER, DT_LEFT, DT_RIGHT, DT_SINGLELINE, DT_VCENTER};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChartMode {
    /// WinXP Task Manager Network Oscilloscope: Downlink RX (`#00FF00`) + Uplink TX (`#FFFF00`).
    Bandwidth,
    /// Secondary XP Oscilloscope: IOPS (`#00FFFF`) + Cache Hit Rate % (`#00FF00`).
    IopsAndCache,
}

fn auto_scale_mbps(samples: &VecDeque<HistorySample>) -> f64 {
    let peak = samples
        .iter()
        .map(|s| s.rx_mbps.max(s.tx_mbps))
        .fold(0.0f64, f64::max);
    for &step in &[10.0, 25.0, 50.0, 100.0, 250.0, 500.0, 1000.0, 2500.0, 10000.0] {
        if peak <= step * 0.92 {
            return step;
        }
    }
    (peak * 1.15).ceil()
}

fn auto_scale_iops(samples: &VecDeque<HistorySample>) -> f64 {
    let peak = samples.iter().map(|s| s.iops).max().unwrap_or(0) as f64;
    for &step in &[100.0, 500.0, 1000.0, 2500.0, 5000.0, 10000.0, 25000.0, 50000.0] {
        if peak <= step * 0.92 {
            return step;
        }
    }
    (peak * 1.15).ceil()
}

fn format_scale_mbps(scale_mbps: f64) -> String {
    if scale_mbps >= 1000.0 {
        format!("{:.1} Gbps", scale_mbps / 1000.0)
    } else {
        format!("{:.0} Mbps", scale_mbps)
    }
}

/// Double-buffered GDI renderer for an authentic Windows XP Task Manager Performance oscilloscope.
pub unsafe fn paint_oscilloscope(
    paint_dc: HDC,
    client_rc: &RECT,
    theme: &ThemeResources,
    mode: ChartMode,
    samples: &VecDeque<HistorySample>,
    grid_phase: u32,
) {
    let w = (client_rc.right - client_rc.left).max(1);
    let h = (client_rc.bottom - client_rc.top).max(1);

    let mem_dc = OwnedMemDc(CreateCompatibleDC(Some(paint_dc)));
    if mem_dc.0.is_invalid() {
        return;
    }
    let mem_bmp = OwnedBitmap(CreateCompatibleBitmap(paint_dc, w, h));
    if mem_bmp.0.is_invalid() {
        return;
    }
    let old_bmp = SelectObject(mem_dc.0, HGDIOBJ(mem_bmp.0 .0));

    let full_rc = RECT {
        left: 0,
        top: 0,
        right: w,
        bottom: h,
    };
    fill_solid(mem_dc.0, &full_rc, theme.palette().sheet_bg);

    let dpi = theme.dpi;
    let meter_w = scale(86, dpi);
    let gap = scale(8, dpi);

    let meter_frame = RECT {
        left: 0,
        top: 0,
        right: meter_w.min(w / 3),
        bottom: h,
    };
    let graph_frame = RECT {
        left: meter_frame.right + gap,
        top: 0,
        right: w,
        bottom: h,
    };

    let latest = samples.back().copied().unwrap_or_default();

    match mode {
        ChartMode::Bandwidth => {
            let max_mbps = auto_scale_mbps(samples);
            let total_mbps = latest.rx_mbps + latest.tx_mbps;
            let pct = (total_mbps / max_mbps).clamp(0.0, 1.0);
            let meter_label = if total_mbps >= 1000.0 {
                format!("{:.2}G", total_mbps / 1000.0)
            } else {
                format!("{:.1}M", total_mbps)
            };
            paint_led_meter(
                mem_dc.0,
                &meter_frame,
                theme,
                "总吞吐",
                &meter_label,
                pct,
                SCOPE_RX,
            );
            let legend = format!(
                "■ 下行 {:.1} Mbps   ■ 上行 {:.1} Mbps   量程 {}",
                latest.rx_mbps,
                latest.tx_mbps,
                format_scale_mbps(max_mbps)
            );
            paint_graph_canvas(
                mem_dc.0,
                &graph_frame,
                theme,
                "网络吞吐",
                &legend,
                grid_phase,
                samples,
                |s| (s.rx_mbps / max_mbps).clamp(0.0, 1.0),
                SCOPE_RX,
                |s| (s.tx_mbps / max_mbps).clamp(0.0, 1.0),
                SCOPE_TX,
            );
        }
        ChartMode::IopsAndCache => {
            let max_iops = auto_scale_iops(samples);
            let hit_frac = (latest.cache_hit_pct / 100.0).clamp(0.0, 1.0);
            let meter_label = format!("{:.0}%", latest.cache_hit_pct);
            paint_led_meter(
                mem_dc.0,
                &meter_frame,
                theme,
                "缓存命中",
                &meter_label,
                hit_frac,
                SCOPE_RX,
            );
            let legend = format!(
                "■ IOPS {}/s (量程 {:.0})   ■ 命中率 {:.1}%",
                latest.iops, max_iops, latest.cache_hit_pct
            );
            paint_graph_canvas(
                mem_dc.0,
                &graph_frame,
                theme,
                "IOPS 与缓存命中率",
                &legend,
                grid_phase,
                samples,
                |s| (s.cache_hit_pct / 100.0).clamp(0.0, 1.0),
                SCOPE_RX,
                |s| (s.iops as f64 / max_iops).clamp(0.0, 1.0),
                SCOPE_IOPS,
            );
        }
    }

    let _ = BitBlt(
        paint_dc,
        client_rc.left,
        client_rc.top,
        w,
        h,
        Some(mem_dc.0),
        0,
        0,
        SRCCOPY,
    );
    SelectObject(mem_dc.0, old_bmp);
}

/// Paints the classic WinXP Task Manager left vertical segmented LED utilization meter.
unsafe fn paint_led_meter(
    hdc: HDC,
    frame_rc: &RECT,
    theme: &ThemeResources,
    caption: &str,
    readout: &str,
    fraction: f64,
    lit_color: COLORREF,
) {
    let dpi = theme.dpi;
    let inner = RECT {
        left: frame_rc.left + 2,
        top: frame_rc.top + 2,
        right: frame_rc.right - 2,
        bottom: frame_rc.bottom - 2,
    };
    fill_solid(hdc, &inner, SCOPE_BG);
    draw_xp_sunken_frame(hdc, frame_rc, theme);

    // Top mini caption
    let top_h = scale(18, dpi);
    let cap_rc = RECT {
        left: inner.left + 2,
        top: inner.top + 2,
        right: inner.right - 2,
        bottom: inner.top + top_h,
    };
    draw_text_line(
        hdc,
        caption,
        &cap_rc,
        rgb(0x90, 0xE8, 0xA8),
        HGDIOBJ(theme.font_small.0 .0),
        DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
    );

    // Bottom bright-green numeric readout
    let bot_h = scale(22, dpi);
    let val_rc = RECT {
        left: inner.left + 2,
        top: inner.bottom - bot_h,
        right: inner.right - 2,
        bottom: inner.bottom - 2,
    };
    draw_text_line(
        hdc,
        readout,
        &val_rc,
        lit_color,
        HGDIOBJ(theme.font_bold.0 .0),
        DT_CENTER.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
    );

    // Dual-column horizontal LED bars (classic WinXP Task Manager CPU/Net bar)
    let bar_top = cap_rc.bottom + scale(4, dpi);
    let bar_bot = val_rc.top - scale(4, dpi);
    let avail_h = (bar_bot - bar_top).max(10);
    let seg_h = scale(3, dpi).max(2);
    let seg_gap = scale(2, dpi).max(1);
    let seg_stride = seg_h + seg_gap;
    let total_segs = (avail_h / seg_stride).max(1);
    let lit_segs = ((fraction.clamp(0.0, 1.0) * total_segs as f64).round() as i32).min(total_segs);

    let pad_x = scale(12, dpi);
    let mid_gap = scale(4, dpi);
    let col_w = ((inner.right - inner.left - pad_x * 2 - mid_gap) / 2).max(6);
    let col1_x = inner.left + pad_x;
    let col2_x = col1_x + col_w + mid_gap;

    for i in 0..total_segs {
        let seg_bottom = bar_bot - i * seg_stride;
        let seg_top = (seg_bottom - seg_h).max(bar_top);
        let col = if i < lit_segs { lit_color } else { SCOPE_LED_OFF };
        let r1 = RECT {
            left: col1_x,
            top: seg_top,
            right: col1_x + col_w,
            bottom: seg_bottom,
        };
        let r2 = RECT {
            left: col2_x,
            top: seg_top,
            right: col2_x + col_w,
            bottom: seg_bottom,
        };
        fill_solid(hdc, &r1, col);
        fill_solid(hdc, &r2, col);
    }
}

#[allow(clippy::too_many_arguments)]
unsafe fn paint_graph_canvas<F1, F2>(
    hdc: HDC,
    frame_rc: &RECT,
    theme: &ThemeResources,
    title: &str,
    legend: &str,
    grid_phase: u32,
    samples: &VecDeque<HistorySample>,
    primary_fn: F1,
    primary_color: COLORREF,
    secondary_fn: F2,
    secondary_color: COLORREF,
) where
    F1: Fn(&HistorySample) -> f64,
    F2: Fn(&HistorySample) -> f64,
{
    let dpi = theme.dpi;
    let inner = RECT {
        left: frame_rc.left + 2,
        top: frame_rc.top + 2,
        right: frame_rc.right - 2,
        bottom: frame_rc.bottom - 2,
    };
    fill_solid(hdc, &inner, SCOPE_BG);

    // Top dark-green header strip inside oscilloscope
    let hdr_h = scale(20, dpi);
    let hdr_rc = RECT {
        left: inner.left,
        top: inner.top,
        right: inner.right,
        bottom: (inner.top + hdr_h).min(inner.bottom),
    };
    fill_solid(hdc, &hdr_rc, SCOPE_HEADER_BG);
    draw_line(
        hdc,
        hdr_rc.left,
        hdr_rc.bottom - 1,
        hdr_rc.right,
        hdr_rc.bottom - 1,
        SCOPE_GRID,
        1,
    );

    let title_rc = RECT {
        left: hdr_rc.left + scale(6, dpi),
        top: hdr_rc.top,
        right: hdr_rc.left + ((hdr_rc.right - hdr_rc.left) / 2),
        bottom: hdr_rc.bottom,
    };
    let legend_rc = RECT {
        left: title_rc.right,
        top: hdr_rc.top,
        right: hdr_rc.right - scale(6, dpi),
        bottom: hdr_rc.bottom,
    };
    draw_text_line(
        hdc,
        title,
        &title_rc,
        rgb(0xA4, 0xF5, 0xB8),
        HGDIOBJ(theme.font_small.0 .0),
        DT_LEFT.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
    );
    draw_text_line(
        hdc,
        legend,
        &legend_rc,
        rgb(0xE8, 0xFF, 0xB0),
        HGDIOBJ(theme.font_small.0 .0),
        DT_RIGHT.0 | DT_VCENTER.0 | DT_SINGLELINE.0,
    );

    // Plot area with scrolling `#008040` 12px WinXP Task Manager grid
    let plot = RECT {
        left: inner.left,
        top: hdr_rc.bottom,
        right: inner.right,
        bottom: inner.bottom,
    };
    let pw = (plot.right - plot.left).max(2);
    let ph = (plot.bottom - plot.top).max(2);

    let grid_step = scale(12, dpi).max(10);
    let grid_pen = OwnedPen(CreatePen(PS_SOLID, 1, SCOPE_GRID));
    let old_pen = SelectObject(hdc, HGDIOBJ(grid_pen.0 .0));

    // Horizontal dark-green grid lines
    let mut gy = plot.bottom - grid_step;
    while gy > plot.top {
        let _ = MoveToEx(hdc, plot.left, gy, None);
        let _ = LineTo(hdc, plot.right, gy);
        gy -= grid_step;
    }

    // Vertical dark-green grid lines scrolling smoothly left each 500ms tick
    let scroll_px = ((grid_phase as i32).wrapping_mul(scale(4, dpi).max(2))) % grid_step;
    let mut gx = plot.right - scroll_px;
    while gx > plot.left {
        let _ = MoveToEx(hdc, gx, plot.top, None);
        let _ = LineTo(hdc, gx, plot.bottom);
        gx -= grid_step;
    }
    SelectObject(hdc, old_pen);

    // Draw secondary polyline first (e.g. TX yellow or IOPS cyan), then primary on top (RX green)
    let line_w = scale(2, dpi).clamp(1, 3);
    draw_series(hdc, &plot, pw, ph, samples, secondary_fn, secondary_color, line_w);
    draw_series(hdc, &plot, pw, ph, samples, primary_fn, primary_color, line_w);

    // Sunken classic WinXP 3D bezel around the entire oscilloscope
    draw_xp_sunken_frame(hdc, frame_rc, theme);
}

unsafe fn draw_series<F>(
    hdc: HDC,
    plot: &RECT,
    pw: i32,
    ph: i32,
    samples: &VecDeque<HistorySample>,
    val_fn: F,
    color: COLORREF,
    width: i32,
) where
    F: Fn(&HistorySample) -> f64,
{
    let n = samples.len();
    if n < 2 {
        return;
    }
    let pen = OwnedPen(CreatePen(PS_SOLID, width, color));
    let old_pen = SelectObject(hdc, HGDIOBJ(pen.0 .0));
    let denom = (HISTORY_LEN - 1).max(1) as f64;
    let usable_h = (ph - 4).max(1) as f64;

    for (idx, sample) in samples.iter().enumerate() {
        // Right-align samples to the right edge of the oscilloscope
        let slot = idx + (HISTORY_LEN.saturating_sub(n));
        let x = plot.left + ((slot as f64 / denom) * (pw - 1) as f64).round() as i32;
        let frac = val_fn(sample).clamp(0.0, 1.0);
        let y = (plot.bottom - 2) - (frac * usable_h).round() as i32;
        if idx == 0 {
            let _ = MoveToEx(hdc, x, y, None);
        } else {
            let _ = LineTo(hdc, x, y);
        }
    }
    SelectObject(hdc, old_pen);
}
