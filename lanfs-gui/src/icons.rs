#![cfg(windows)]

use crate::win32_util::{OwnedBitmap, OwnedIcon};
use windows::Win32::Graphics::Gdi::{
    CreateBitmap, CreateDIBSection, BITMAPINFO, BITMAPINFOHEADER, BI_RGB, DIB_RGB_COLORS, HDC,
};
use windows::Win32::UI::WindowsAndMessaging::{CreateIconIndirect, HICON, ICONINFO};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IconBadge {
    /// Active / mounted — crisp green XP network pipe & bright cyan LED.
    Active,
    /// Idle / no active mounts — muted steel-blue network pipe & soft gray LED.
    Idle,
    /// Circuit-open or mount error — amber/red alert dot in corner.
    Alert,
}

/// Programmatically synthesizes an authentic Windows XP networked-drive icon
/// as a 32-bit ARGB `HICON` with zero external `.ico` file dependencies.
pub fn create_xp_drive_icon(size: i32, badge: IconBadge) -> Option<OwnedIcon> {
    let w = size.clamp(16, 64) as usize;
    let h = w;
    let mut pixels = vec![0u32; w * h];

    let pack = |r: u8, g: u8, b: u8, a: u8| -> u32 {
        ((a as u32) << 24) | ((r as u32) << 16) | ((g as u32) << 8) | (b as u32)
    };

    // Draw in normalized 32x32 coordinate space and sample into `w x h`.
    for py in 0..h {
        let ny = (py as f32 + 0.5) * (32.0 / h as f32);
        for px in 0..w {
            let nx = (px as f32 + 0.5) * (32.0 / w as f32);

            // 1. Classic XP green/steel network T-connector along bottom (y: 23..30)
            let (pipe_hi, pipe_mid, pipe_dark) = match badge {
                IconBadge::Active => (
                    pack(0x74, 0xE6, 0x74, 255),
                    pack(0x28, 0xA8, 0x28, 255),
                    pack(0x14, 0x5E, 0x14, 255),
                ),
                IconBadge::Idle => (
                    pack(0x9E, 0xB8, 0xD8, 255),
                    pack(0x52, 0x78, 0xA8, 255),
                    pack(0x2C, 0x46, 0x6B, 255),
                ),
                IconBadge::Alert => (
                    pack(0xFF, 0xB4, 0x64, 255),
                    pack(0xD9, 0x68, 0x1A, 255),
                    pack(0x7A, 0x32, 0x08, 255),
                ),
            };

            let mut color = 0u32;

            // Vertical stem of T-connector (x: 13.5..18.5, y: 20..26)
            if nx >= 13.5 && nx <= 18.5 && ny >= 20.0 && ny <= 26.5 {
                color = if nx < 15.0 {
                    pipe_hi
                } else if nx > 17.2 {
                    pipe_dark
                } else {
                    pipe_mid
                };
            }
            // Horizontal bar of T-connector (x: 4..28, y: 24.5..28.5)
            if nx >= 4.0 && nx <= 28.0 && ny >= 24.5 && ny <= 28.5 {
                color = if ny < 25.7 {
                    pipe_hi
                } else if ny > 27.4 {
                    pipe_dark
                } else {
                    pipe_mid
                };
            }
            // Center T-junction collar (x: 11.5..20.5, y: 23.0..29.5)
            if nx >= 11.5 && nx <= 20.5 && ny >= 23.0 && ny <= 29.5 {
                let border = nx < 12.6 || nx > 19.4 || ny < 24.0 || ny > 28.5;
                color = if border {
                    pipe_dark
                } else if ny < 25.5 {
                    pipe_hi
                } else {
                    pipe_mid
                };
            }

            // 2. Angled XP metallic drive top chassis (trapezoid y: 4..14)
            if ny >= 4.0 && ny <= 14.0 {
                let t = (ny - 4.0) / 10.0; // 0 at back, 1 at front
                let left = 7.5 - t * 4.5;  // 7.5 -> 3.0
                let right = 24.5 + t * 4.5; // 24.5 -> 29.0
                if nx >= left && nx <= right {
                    let on_edge = nx < left + 1.2 || nx > right - 1.2 || ny < 5.1;
                    if on_edge {
                        color = pack(0x4E, 0x5B, 0x70, 255);
                    } else {
                        // Smooth silver-blue XP metallic top sheen
                        let shade = (242.0 - t * 38.0 - ((nx - 16.0).abs() * 1.1)).clamp(150.0, 248.0) as u8;
                        let r = shade.saturating_sub(6);
                        let g = shade.saturating_sub(2);
                        let b = shade.saturating_add(4);
                        color = pack(r, g, b, 255);
                        // Subtle Luna blue drive stripe across top
                        if ny >= 7.5 && ny <= 10.2 && nx >= left + 4.0 && nx <= right - 4.0 {
                            color = pack(0x3C, 0x81, 0xF3, 255);
                        }
                    }
                }
            }

            // 3. Front bezel of drive chassis (x: 3..29, y: 14..21.5)
            if nx >= 3.0 && nx <= 29.0 && ny > 14.0 && ny <= 21.5 {
                let border = nx < 4.2 || nx > 27.8 || ny > 20.3;
                if border {
                    color = pack(0x3D, 0x47, 0x58, 255);
                } else if ny < 15.2 {
                    color = pack(0xFF, 0xFF, 0xFF, 255); // crisp XP top highlight
                } else {
                    let grad = (212.0 - (ny - 15.0) * 8.0).clamp(150.0, 220.0) as u8;
                    color = pack(grad, grad.saturating_add(2), grad.saturating_add(8), 255);
                    // Drive slot slit on left side
                    if nx >= 6.0 && nx <= 17.5 && ny >= 16.8 && ny <= 18.4 {
                        color = pack(0x40, 0x4B, 0x5E, 255);
                    }
                    // Status LED on right side of bezel
                    if nx >= 21.0 && nx <= 25.5 && ny >= 16.4 && ny <= 19.0 {
                        color = match badge {
                            IconBadge::Active => pack(0x00, 0xF0, 0x60, 255),
                            IconBadge::Idle => pack(0x64, 0x9C, 0xE6, 255),
                            IconBadge::Alert => pack(0xFF, 0x38, 0x20, 255),
                        };
                    }
                }
            }

            // 4. Alert corner badge (top-right red circle with white exclamation mark)
            if badge == IconBadge::Alert {
                let dx = nx - 24.5;
                let dy = ny - 7.5;
                let dist2 = dx * dx + dy * dy;
                if dist2 <= 36.0 {
                    if dist2 > 24.0 {
                        color = pack(0x8A, 0x10, 0x08, 255);
                    } else {
                        color = pack(0xEE, 0x24, 0x18, 255);
                        if (nx - 24.5).abs() <= 1.0 && ((ny >= 4.2 && ny <= 8.2) || (ny >= 9.4 && ny <= 10.9)) {
                            color = pack(0xFF, 0xFF, 0xFF, 255);
                        }
                    }
                }
            }

            pixels[py * w + px] = color;
        }
    }

    unsafe {
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: w as i32,
                biHeight: -(h as i32), // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };
        let mut bits_ptr: *mut std::ffi::c_void = std::ptr::null_mut();
        let color_bmp_raw = CreateDIBSection(
            Some(HDC::default()),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            None,
            0,
        )
        .ok()?;
        if bits_ptr.is_null() {
            let _ = OwnedBitmap(color_bmp_raw);
            return None;
        }
        let color_bmp = OwnedBitmap(color_bmp_raw);
        std::ptr::copy_nonoverlapping(pixels.as_ptr(), bits_ptr.cast::<u32>(), pixels.len());

        // Monochrome mask bitmap (all zeros: per-pixel alpha controls transparency)
        let mask_stride = ((w + 31) / 32) * 4;
        let mask_bytes = vec![0u8; mask_stride * h];
        let mask_bmp_raw = CreateBitmap(
            w as i32,
            h as i32,
            1,
            1,
            Some(mask_bytes.as_ptr().cast()),
        );
        if mask_bmp_raw.is_invalid() {
            return None;
        }
        let mask_bmp = OwnedBitmap(mask_bmp_raw);

        let info = ICONINFO {
            fIcon: true.into(),
            xHotspot: 0,
            yHotspot: 0,
            hbmMask: mask_bmp.0,
            hbmColor: color_bmp.0,
        };
        let hicon: HICON = CreateIconIndirect(&info).ok()?;
        // OwnedBitmap guards drop color_bmp and mask_bmp here; HICON keeps its own copy.
        Some(OwnedIcon(hicon))
    }
}
