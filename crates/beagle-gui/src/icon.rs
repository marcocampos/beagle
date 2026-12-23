//! Pure-Rust embedded 64x64 RGBA window icon matching `packaging/assets/beagle.svg`.

use eframe::egui::IconData;
use std::sync::Arc;

fn clamp01(v: f32) -> f32 {
    v.clamp(0.0, 1.0)
}

fn lerp(a: f32, b: f32, t: f32) -> f32 {
    a + (b - a) * t
}

fn sd_rounded_box(px: f32, py: f32, cx: f32, cy: f32, hx: f32, hy: f32, r: f32) -> f32 {
    let dx = (px - cx).abs() - (hx - r);
    let dy = (py - cy).abs() - (hy - r);
    let outside = dx.max(0.0).hypot(dy.max(0.0));
    let inside = dx.max(dy).min(0.0);
    outside + inside - r
}

fn dist_to_segment(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let vx = bx - ax;
    let vy = by - ay;
    let wx = px - ax;
    let wy = py - ay;
    let len2 = vx * vx + vy * vy;
    if len2 <= 1e-6 {
        return (px - ax).hypot(py - ay);
    }
    let t = clamp01((wx * vx + wy * vy) / len2);
    (px - (ax + t * vx)).hypot(py - (ay + t * vy))
}

fn sd_polygon(px: f32, py: f32, poly: &[(f32, f32)]) -> f32 {
    let mut inside = false;
    let mut min_d = f32::MAX;
    let n = poly.len();
    let mut j = n - 1;
    for i in 0..n {
        let (xi, yi) = poly[i];
        let (xj, yj) = poly[j];
        if ((yi > py) != (yj > py)) && (px < (xj - xi) * (py - yi) / (yj - yi + 1e-6) + xi) {
            inside = !inside;
        }
        let (bx, by) = poly[(i + 1) % n];
        let d = dist_to_segment(px, py, xi, yi, bx, by);
        if d < min_d {
            min_d = d;
        }
        j = i;
    }
    if inside { -min_d } else { min_d }
}

fn blend(dst: [f32; 4], src: [f32; 4]) -> [f32; 4] {
    let sa = src[3];
    let da = dst[3];
    let out_a = sa + da * (1.0 - sa);
    if out_a <= 1e-6 {
        return [0.0; 4];
    }
    [
        (src[0] * sa + dst[0] * da * (1.0 - sa)) / out_a,
        (src[1] * sa + dst[1] * da * (1.0 - sa)) / out_a,
        (src[2] * sa + dst[2] * da * (1.0 - sa)) / out_a,
        out_a,
    ]
}

const BOLT: &[(f32, f32)] = &[
    (274.0, 206.0),
    (206.0, 300.0),
    (256.0, 300.0),
    (238.0, 378.0),
    (306.0, 282.0),
    (256.0, 282.0),
];

/// Renders the Beagle app icon at 64x64 RGBA for the desktop window / taskbar / dock.
pub fn app_icon() -> Arc<IconData> {
    const SIZE: usize = 64;
    let scale = 512.0 / SIZE as f32;
    let aa = (scale * 0.75).max(1.0);
    let mut rgba = vec![0u8; SIZE * SIZE * 4];

    for iy in 0..SIZE {
        let py = (iy as f32 + 0.5) * scale;
        for ix in 0..SIZE {
            let px = (ix as f32 + 0.5) * scale;
            let mut col = [0.0f32; 4];

            let d_bg = sd_rounded_box(px, py, 256.0, 256.0, 232.0, 232.0, 108.0);
            if d_bg < aa {
                let a = clamp01(0.5 - d_bg / aa);
                let t = clamp01((px + py - 48.0) / 928.0);
                col = blend(
                    col,
                    [
                        lerp(0x1E as f32 / 255.0, 0x0F as f32 / 255.0, t),
                        lerp(0x29 as f32 / 255.0, 0x17 as f32 / 255.0, t),
                        lerp(0x3B as f32 / 255.0, 0x2A as f32 / 255.0, t),
                        a,
                    ],
                );
            }

            let d_metal = sd_rounded_box(px, py, 256.0, 130.0, 64.0, 42.0, 12.0);
            if d_metal < aa {
                let a = clamp01(0.5 - d_metal / aa);
                let t = clamp01((py - 88.0) / 84.0);
                col = blend(
                    col,
                    [
                        lerp(0xE2 as f32 / 255.0, 0x94 as f32 / 255.0, t),
                        lerp(0xE8 as f32 / 255.0, 0xA3 as f32 / 255.0, t),
                        lerp(0xF0 as f32 / 255.0, 0xB8 as f32 / 255.0, t),
                        a,
                    ],
                );
                let d_h = sd_rounded_box(px, py, 228.0, 128.0, 12.0, 16.0, 4.0)
                    .min(sd_rounded_box(px, py, 284.0, 128.0, 12.0, 16.0, 4.0));
                if d_h < aa {
                    col = blend(
                        col,
                        [
                            0x33 as f32 / 255.0,
                            0x41 as f32 / 255.0,
                            0x55 as f32 / 255.0,
                            clamp01(0.5 - d_h / aa),
                        ],
                    );
                }
            }

            let d_body = sd_rounded_box(px, py, 256.0, 290.0, 104.0, 126.0, 32.0);
            if d_body < aa {
                let a = clamp01(0.5 - d_body / aa);
                let t = clamp01((py - 164.0) / 252.0);
                col = blend(
                    col,
                    [
                        lerp(0xF5 as f32 / 255.0, 0xD9 as f32 / 255.0, t),
                        lerp(0x9E as f32 / 255.0, 0x77 as f32 / 255.0, t),
                        lerp(0x0B as f32 / 255.0, 0x06 as f32 / 255.0, t),
                        a,
                    ],
                );
                let d_bolt = sd_polygon(px, py, BOLT);
                if d_bolt < aa {
                    col = blend(
                        col,
                        [
                            0x0F as f32 / 255.0,
                            0x17 as f32 / 255.0,
                            0x2A as f32 / 255.0,
                            clamp01(0.5 - d_bolt / aa),
                        ],
                    );
                }
            }

            let off = (iy * SIZE + ix) * 4;
            rgba[off] = (clamp01(col[0]) * 255.0).round() as u8;
            rgba[off + 1] = (clamp01(col[1]) * 255.0).round() as u8;
            rgba[off + 2] = (clamp01(col[2]) * 255.0).round() as u8;
            rgba[off + 3] = (clamp01(col[3]) * 255.0).round() as u8;
        }
    }

    Arc::new(IconData {
        rgba,
        width: SIZE as u32,
        height: SIZE as u32,
    })
}
