#!/usr/bin/env python3
"""Generate PNG and macOS ICNS icons for Beagle using only Python stdlib.

This avoids requiring ImageMagick, Inkscape, or Pillow in CI or local builds.
"""

from __future__ import annotations

import argparse
import math
import pathlib
import struct
import zlib


def clamp(v: float, lo: float = 0.0, hi: float = 1.0) -> float:
    return lo if v < lo else (hi if v > hi else v)


def lerp(a: float, b: float, t: float) -> float:
    return a + (b - a) * t


def sd_rounded_box(px: float, py: float, cx: float, cy: float, hx: float, hy: float, r: float) -> float:
    dx = abs(px - cx) - (hx - r)
    dy = abs(py - cy) - (hy - r)
    outside = math.hypot(max(dx, 0.0), max(dy, 0.0))
    inside = min(max(dx, dy), 0.0)
    return outside + inside - r


def point_in_poly(x: float, y: float, poly: list[tuple[float, float]]) -> bool:
    inside = False
    n = len(poly)
    j = n - 1
    for i in range(n):
        xi, yi = poly[i]
        xj, yj = poly[j]
        if ((yi > y) != (yj > y)) and (x < (xj - xi) * (y - yi) / (yj - yi + 1e-12) + xi):
            inside = not inside
        j = i
    return inside


def dist_to_segment(px: float, py: float, ax: float, ay: float, bx: float, by: float) -> float:
    vx, vy = bx - ax, by - ay
    wx, wy = px - ax, py - ay
    seg_len2 = vx * vx + vy * vy
    if seg_len2 <= 1e-12:
        return math.hypot(px - ax, py - ay)
    t = clamp((wx * vx + wy * vy) / seg_len2)
    proj_x = ax + t * vx
    proj_y = ay + t * vy
    return math.hypot(px - proj_x, py - proj_y)


def sd_polygon(px: float, py: float, poly: list[tuple[float, float]]) -> float:
    min_d = 1e9
    n = len(poly)
    for i in range(n):
        ax, ay = poly[i]
        bx, by = poly[(i + 1) % n]
        d = dist_to_segment(px, py, ax, ay, bx, by)
        if d < min_d:
            min_d = d
    return -min_d if point_in_poly(px, py, poly) else min_d


def blend(dst: tuple[float, float, float, float], src: tuple[float, float, float, float]) -> tuple[float, float, float, float]:
    sr, sg, sb, sa = src
    dr, dg, db, da = dst
    out_a = sa + da * (1.0 - sa)
    if out_a <= 1e-9:
        return (0.0, 0.0, 0.0, 0.0)
    out_r = (sr * sa + dr * da * (1.0 - sa)) / out_a
    out_g = (sg * sa + dg * da * (1.0 - sa)) / out_a
    out_b = (sb * sa + db * da * (1.0 - sa)) / out_a
    return (out_r, out_g, out_b, out_a)


BOLT_POLY = [
    (274.0, 206.0),
    (206.0, 300.0),
    (256.0, 300.0),
    (238.0, 378.0),
    (306.0, 282.0),
    (256.0, 282.0),
]


def render_rgba(size: int) -> bytes:
    scale = 512.0 / float(size)
    aa = max(scale * 0.75, 1.0)
    out = bytearray(size * size * 4)

    for iy in range(size):
        py = (iy + 0.5) * scale
        row_off = iy * size * 4
        for ix in range(size):
            px = (ix + 0.5) * scale
            col = (0.0, 0.0, 0.0, 0.0)

            # Rounded squircle background
            d_bg = sd_rounded_box(px, py, 256.0, 256.0, 232.0, 232.0, 108.0)
            if d_bg < aa:
                alpha = clamp(0.5 - d_bg / aa)
                t = clamp((px + py - 48.0) / 928.0)
                r = lerp(0x1E / 255.0, 0x0F / 255.0, t)
                g = lerp(0x29 / 255.0, 0x17 / 255.0, t)
                b = lerp(0x3B / 255.0, 0x2A / 255.0, t)
                col = blend(col, (r, g, b, alpha))

                # Subtle inner border
                d_border = abs(sd_rounded_box(px, py, 256.0, 256.0, 226.0, 226.0, 102.0)) - 3.0
                if d_border < aa:
                    ba = clamp(0.5 - d_border / aa) * 0.9
                    col = blend(col, (0x33 / 255.0, 0x41 / 255.0, 0x55 / 255.0, ba))

            # USB metallic plug
            d_metal = sd_rounded_box(px, py, 256.0, 130.0, 64.0, 42.0, 12.0)
            if d_metal < aa:
                ma = clamp(0.5 - d_metal / aa)
                t = clamp((py - 88.0) / 84.0)
                col = blend(
                    col,
                    (
                        lerp(0xE2 / 255.0, 0x94 / 255.0, t),
                        lerp(0xE8 / 255.0, 0xA3 / 255.0, t),
                        lerp(0xF0 / 255.0, 0xB8 / 255.0, t),
                        ma,
                    ),
                )
                # Plug cutouts
                d_hole1 = sd_rounded_box(px, py, 228.0, 128.0, 12.0, 16.0, 4.0)
                d_hole2 = sd_rounded_box(px, py, 284.0, 128.0, 12.0, 16.0, 4.0)
                d_hole = min(d_hole1, d_hole2)
                if d_hole < aa:
                    ha = clamp(0.5 - d_hole / aa)
                    col = blend(col, (0x33 / 255.0, 0x41 / 255.0, 0x55 / 255.0, ha))

            # Amber USB casing
            d_body = sd_rounded_box(px, py, 256.0, 290.0, 104.0, 126.0, 32.0)
            if d_body < aa:
                ba = clamp(0.5 - d_body / aa)
                t = clamp((py - 164.0) / 252.0)
                col = blend(
                    col,
                    (
                        lerp(0xF5 / 255.0, 0xD9 / 255.0, t),
                        lerp(0x9E / 255.0, 0x77 / 255.0, t),
                        lerp(0x0B / 255.0, 0x06 / 255.0, t),
                        ba,
                    ),
                )
                # Top highlight bar
                d_hi = sd_rounded_box(px, py, 256.0, 183.0, 92.0, 7.0, 7.0)
                if d_hi < aa:
                    ha = clamp(0.5 - d_hi / aa) * 0.45
                    col = blend(col, (0xFD / 255.0, 0xE6 / 255.0, 0x8A / 255.0, ha))

                # Lightning bolt
                d_bolt = sd_polygon(px, py, BOLT_POLY)
                if d_bolt < aa:
                    la = clamp(0.5 - d_bolt / aa)
                    col = blend(col, (0x0F / 255.0, 0x17 / 255.0, 0x2A / 255.0, la))

            idx = row_off + ix * 4
            out[idx] = int(round(clamp(col[0]) * 255.0))
            out[idx + 1] = int(round(clamp(col[1]) * 255.0))
            out[idx + 2] = int(round(clamp(col[2]) * 255.0))
            out[idx + 3] = int(round(clamp(col[3]) * 255.0))

    return bytes(out)


def encode_png(width: int, height: int, rgba: bytes) -> bytes:
    def chunk(tag: bytes, payload: bytes) -> bytes:
        crc = zlib.crc32(tag + payload) & 0xFFFFFFFF
        return struct.pack(">I", len(payload)) + tag + payload + struct.pack(">I", crc)

    raw = bytearray()
    stride = width * 4
    for y in range(height):
        raw.append(0)  # Filter type 0 (None)
        start = y * stride
        raw.extend(rgba[start : start + stride])

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    idat = zlib.compress(bytes(raw), level=9)
    return (
        b"\x89PNG\r\n\x1a\n"
        + chunk(b"IHDR", ihdr)
        + chunk(b"IDAT", idat)
        + chunk(b"IEND", b"")
    )


def build_icns(path: pathlib.Path) -> None:
    # Modern macOS ICNS PNG-backed icon types: 16, 32, 64, 128, 256, 512 px
    entries = [
        (b"icp4", 16),
        (b"icp5", 32),
        (b"icp6", 64),
        (b"ic07", 128),
        (b"ic08", 256),
        (b"ic09", 512),
    ]
    body = bytearray()
    for ostype, size in entries:
        png_bytes = encode_png(size, size, render_rgba(size))
        body.extend(ostype)
        body.extend(struct.pack(">I", len(png_bytes) + 8))
        body.extend(png_bytes)

    header = b"icns" + struct.pack(">I", len(body) + 8)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(header + bytes(body))


def main() -> None:
    parser = argparse.ArgumentParser(description="Generate Beagle PNG and macOS ICNS icons.")
    parser.add_argument("--png", type=pathlib.Path, help="Output PNG path")
    parser.add_argument("--size", type=int, default=256, help="PNG size in pixels (default: 256)")
    parser.add_argument("--icns", type=pathlib.Path, help="Output macOS .icns path")
    args = parser.parse_args()

    if not args.png and not args.icns:
        parser.error("Specify at least one of --png or --icns")

    if args.png:
        args.png.parent.mkdir(parents=True, exist_ok=True)
        args.png.write_bytes(encode_png(args.size, args.size, render_rgba(args.size)))

    if args.icns:
        build_icns(args.icns)


if __name__ == "__main__":
    main()
