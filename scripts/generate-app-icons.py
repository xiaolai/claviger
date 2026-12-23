#!/usr/bin/env python3
"""
Single-source deterministic cross-platform icon generator for Claviger.

Reads canonical brand vector geometry & palette from:
  - apps/site/assets/brand/claviger-mark.svg
Verifies exact path identity against:
  - extensions/mv3/icons/claviger.svg
  - apps/apple/Support/Claviger.icon/Assets/keyhole.svg

Generates and verifies icons for all 7 pure-native platforms:
  1. macOS Menu Bar Tray (MenuBarIcon.pdf bundled at runtime + MenuBarIconLocked.pdf & icon18_safari*.png in Support/ for Safari/future locked states)
  2. Android Adaptive, Monochrome & Legacy (drawable XML + values XML + 20 mipmap PNGs)
  3. Windows Win32 (.ico with 10 uniform frames: 16..256)
  4. Linux Hicolor (scalable SVG, symbolic SVG, 16..512 PNGs)
  5. HarmonyOS NEXT (app_icon.png, background.png, foreground.png, layered_image.json, startIcon.png)
  6. Web Vault + Site (favicon.svg, favicon.ico, icon-192/512, maskable-192/512, apple-touch-icon)
  7. MV3 Browser Extension (delegates to extensions/mv3/scripts/gen-icons.mjs)
"""

from __future__ import annotations

import io
import json
import math
import re
import struct
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from PIL import Image, ImageChops, ImageDraw, ImageOps

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_MARK_SVG = REPO_ROOT / "apps/site/assets/brand/claviger-mark.svg"
MV3_MARK_SVG = REPO_ROOT / "extensions/mv3/icons/claviger.svg"
APPLE_KEYHOLE_SVG = REPO_ROOT / "apps/apple/Support/Claviger.icon/Assets/keyhole.svg"


@dataclass(frozen=True)
class BrandSpec:
    view_box: float
    rx: float
    bg_top: str
    bg_bottom: str
    fg_top: str
    fg_bottom: str
    path_d: str
    disc_cx: float
    disc_cy: float
    disc_r: float
    head_cx: float
    head_cy: float
    head_r: float
    leg_bot_left_x: float
    leg_bot_right_x: float
    leg_bot_y: float
    leg_top_left_x: float
    leg_top_right_x: float
    leg_top_y: float


def hex_to_rgb(h: str) -> tuple[int, int, int]:
    c = h.strip().lstrip("#")
    return (int(c[0:2], 16), int(c[2:4], 16), int(c[4:6], 16))


def parse_brand_spec() -> BrandSpec:
    mark = CANONICAL_MARK_SVG.read_text(encoding="utf-8")
    mv3 = MV3_MARK_SVG.read_text(encoding="utf-8")
    keyhole = APPLE_KEYHOLE_SVG.read_text(encoding="utf-8")

    def extract_path(svg_text: str, src: Path) -> str:
        m = re.search(r'<path[^>]*d="([^"]+)"', svg_text)
        if not m:
            raise ValueError(f"Missing <path d=...> in {src}")
        return m.group(1).strip()

    d_mark = extract_path(mark, CANONICAL_MARK_SVG)
    d_mv3 = extract_path(mv3, MV3_MARK_SVG)
    d_apple = extract_path(keyhole, APPLE_KEYHOLE_SVG)
    if not (d_mark == d_mv3 == d_apple):
        raise ValueError(
            "Canonical vector drift detected! Path strings differ between "
            "claviger-mark.svg, extensions/mv3/icons/claviger.svg, and Claviger.icon/Assets/keyhole.svg"
        )

    vb = re.search(r'viewBox="0 0 (\d+(?:\.\d+)?) (\d+(?:\.\d+)?)"', mark)
    if not vb or vb.group(1) != vb.group(2):
        raise ValueError("Expected square viewBox in claviger-mark.svg")
    view_box = float(vb.group(1))

    rx_m = re.search(r'<rect[^>]*rx="(\d+(?:\.\d+)?)"', mark)
    if not rx_m:
        raise ValueError("Missing rx on background rect in claviger-mark.svg")
    rx = float(rx_m.group(1))

    bg_m = re.search(
        r'<linearGradient[^>]*id="claviger-bg"[\s\S]*?'
        r'<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"[\s\S]*?'
        r'<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"',
        mark,
    )
    fg_m = re.search(
        r'<linearGradient[^>]*id="claviger-keyhole"[\s\S]*?'
        r'<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"[\s\S]*?'
        r'<stop[^>]*stop-color="(#[0-9a-fA-F]{6})"',
        mark,
    )
    if not bg_m or not fg_m:
        raise ValueError("Missing gradient stop colors in claviger-mark.svg")

    disc_m = re.search(
        r"M([0-9.]+)\s+([0-9.]+)A([0-9.]+)\s+([0-9.]+)\s+0\s+1\s+1\s+[0-9.]+\s+([0-9.]+)",
        d_mark,
    )
    key_m = re.search(
        r"M([0-9.]+)\s+([0-9.]+)L([0-9.]+)\s+([0-9.]+)A([0-9.]+)\s+([0-9.]+)\s+0\s+1\s+1\s+([0-9.]+)\s+([0-9.]+)L([0-9.]+)\s+([0-9.]+)Z",
        d_mark,
    )
    if not disc_m or not key_m:
        raise ValueError(f"Unexpected path geometry: {d_mark}")

    disc_cx = float(disc_m.group(1))
    disc_top = float(disc_m.group(2))
    disc_r = float(disc_m.group(3))
    disc_cy = disc_top + disc_r

    leg_bot_left_x = float(key_m.group(1))
    leg_bot_y = float(key_m.group(2))
    leg_top_left_x = float(key_m.group(3))
    leg_top_y = float(key_m.group(4))
    head_r = float(key_m.group(5))
    leg_top_right_x = float(key_m.group(7))
    leg_bot_right_x = float(key_m.group(9))

    half_chord = (leg_top_right_x - leg_top_left_x) / 2.0
    head_cx = (leg_top_left_x + leg_top_right_x) / 2.0
    head_cy = leg_top_y - math.sqrt(max(0.0, head_r * head_r - half_chord * half_chord))

    return BrandSpec(
        view_box=view_box,
        rx=rx,
        bg_top=bg_m.group(1).upper(),
        bg_bottom=bg_m.group(2).upper(),
        fg_top=fg_m.group(1).upper(),
        fg_bottom=fg_m.group(2).upper(),
        path_d=d_mark,
        disc_cx=disc_cx,
        disc_cy=disc_cy,
        disc_r=disc_r,
        head_cx=head_cx,
        head_cy=head_cy,
        head_r=head_r,
        leg_bot_left_x=leg_bot_left_x,
        leg_bot_right_x=leg_bot_right_x,
        leg_bot_y=leg_bot_y,
        leg_top_left_x=leg_top_left_x,
        leg_top_right_x=leg_top_right_x,
        leg_top_y=leg_top_y,
    )


def choose_ss(size: int) -> int:
    if size <= 24:
        return 32
    if size <= 64:
        return 16
    if size <= 192:
        return 8
    if size <= 512:
        return 4
    return 2


def make_vertical_gradient(width: int, height: int, top_hex: str, bot_hex: str) -> Image.Image:
    ramp = Image.linear_gradient("L").resize((width, height), Image.Resampling.BILINEAR)
    return ImageOps.colorize(ramp, black=hex_to_rgb(top_hex), white=hex_to_rgb(bot_hex)).convert("RGB")


def disc_keyhole_mask(
    size: int,
    spec: BrandSpec,
    disc_diameter_px: float,
    center: tuple[float, float] | None = None,
    ss: int | None = None,
) -> Image.Image:
    """Render antialiased disc-with-keyhole-cutout mask ('L') using exact BOX area coverage."""
    ss = ss or choose_ss(size)
    W = size * ss
    cx_out, cy_out = center if center is not None else (size / 2.0, size / 2.0)
    cx = cx_out * ss
    cy = cy_out * ss
    scale = (disc_diameter_px * ss) / (2.0 * spec.disc_r)

    mask = Image.new("L", (W, W), 0)
    draw = ImageDraw.Draw(mask)

    r_outer = spec.disc_r * scale
    draw.ellipse([cx - r_outer, cy - r_outer, cx + r_outer - 1, cy + r_outer - 1], fill=255)

    # Keyhole head circle
    hx = cx + (spec.head_cx - spec.disc_cx) * scale
    hy = cy + (spec.head_cy - spec.disc_cy) * scale
    hr = spec.head_r * scale
    draw.ellipse([hx - hr, hy - hr, hx + hr - 1, hy + hr - 1], fill=0)

    # Keyhole trapezoid leg (extend slightly up into head circle to avoid seam line)
    poly = [
        (cx + (spec.leg_bot_left_x - spec.disc_cx) * scale, cy + (spec.leg_bot_y - spec.disc_cy) * scale),
        (cx + (spec.leg_top_left_x - spec.disc_cx) * scale, cy + (spec.leg_top_y - spec.disc_cy - 6.0) * scale),
        (cx + (spec.leg_top_right_x - spec.disc_cx) * scale, cy + (spec.leg_top_y - spec.disc_cy - 6.0) * scale),
        (cx + (spec.leg_bot_right_x - spec.disc_cx) * scale, cy + (spec.leg_bot_y - spec.disc_cy) * scale),
    ]
    draw.polygon(poly, fill=0)

    return mask.resize((size, size), Image.Resampling.BOX)


def rounded_plate_mask(
    size: int,
    inset_px: float,
    rx_px: float,
    ss: int | None = None,
) -> Image.Image:
    ss = ss or choose_ss(size)
    W = size * ss
    m = Image.new("L", (W, W), 0)
    draw = ImageDraw.Draw(m)
    x0 = inset_px * ss
    y0 = inset_px * ss
    x1 = (size - inset_px) * ss - 1
    y1 = (size - inset_px) * ss - 1
    draw.rounded_rectangle([x0, y0, x1, y1], radius=rx_px * ss, fill=255)
    return m.resize((size, size), Image.Resampling.BOX)


def circle_plate_mask(size: int, ss: int | None = None) -> Image.Image:
    ss = ss or choose_ss(size)
    W = size * ss
    m = Image.new("L", (W, W), 0)
    draw = ImageDraw.Draw(m)
    draw.ellipse([0, 0, W - 1, W - 1], fill=255)
    return m.resize((size, size), Image.Resampling.BOX)


def render_badge_rgba(
    size: int,
    spec: BrandSpec,
    plate_fraction: float = 1.0,
    disc_to_plate_ratio: float = 756.0 / 1024.0,
    circular: bool = False,
    full_bleed_square: bool = False,
    bevel: bool = False,
    top_highlight: bool = False,
) -> Image.Image:
    """Render Claviger navy badge + cream keyhole disc cleanly at any resolution."""
    ss = choose_ss(size)
    W = size * ss

    plate_px = size * plate_fraction
    inset_px = (size - plate_px) / 2.0
    rx_px = (spec.rx / spec.view_box) * plate_px

    # Build background RGB gradient across the plate bounds
    bg_full = Image.new("RGB", (W, W), hex_to_rgb(spec.bg_bottom))
    top_i = round(inset_px * ss)
    plate_i = max(1, round(plate_px * ss))
    grad_plate = make_vertical_gradient(plate_i, plate_i, spec.bg_top, spec.bg_bottom)
    bg_full.paste(grad_plate, (top_i, top_i))

    # Optional subtle dark bottom bevel (GNOME HIG depth rim)
    bevel_layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    if bevel and not full_bleed_square and not circular:
        bd = ImageDraw.Draw(bevel_layer)
        bx0 = inset_px * ss
        by0 = inset_px * ss
        bx1 = (size - inset_px) * ss - 1
        by1 = (size - inset_px) * ss - 1
        rim_w = max(ss, round(plate_px * 0.015 * ss))
        # Subtle dark bottom edge inside the plate
        bd.rounded_rectangle(
            [bx0, by0, bx1, by1],
            radius=rx_px * ss,
            outline=(3, 9, 19, 115),
            width=rim_w,
        )

    # Optional 1px-equivalent top highlight rim (dark taskbar / dark panel separation)
    hl_layer = Image.new("RGBA", (W, W), (0, 0, 0, 0))
    if top_highlight and not full_bleed_square and not circular:
        hd = ImageDraw.Draw(hl_layer)
        bx0 = inset_px * ss
        by0 = inset_px * ss
        bx1 = (size - inset_px) * ss - 1
        by1 = (size - inset_px) * ss - 1
        stroke_w = max(ss, round(plate_px * (1.0 / 64.0) * ss))
        stroke_w = min(stroke_w, max(ss, round(ss * 1.25)))
        hd.rounded_rectangle(
            [bx0, by0, bx1, by1],
            radius=rx_px * ss,
            outline=(255, 255, 255, 42),
            width=stroke_w,
        )
        # Keep highlight primarily on upper half fading smoothly down to 0
        fade = Image.linear_gradient("L").resize((W, W), Image.Resampling.BILINEAR)
        # Invert: 255 at top -> 0 by ~55% height
        fade = fade.point(lambda v: max(0, min(255, int(255 - v * 2.1))))
        hl_a = ImageChops.multiply(hl_layer.split()[3], fade)
        hl_layer.putalpha(hl_a)

    # Downsample background + rims
    plate_rgb = bg_full.resize((size, size), Image.Resampling.BOX).convert("RGBA")
    if bevel:
        b_small = bevel_layer.resize((size, size), Image.Resampling.BOX)
        plate_rgb = Image.alpha_composite(plate_rgb, b_small)
    if top_highlight:
        h_small = hl_layer.resize((size, size), Image.Resampling.BOX)
        plate_rgb = Image.alpha_composite(plate_rgb, h_small)

    # Foreground cream disc gradient matching exact disc vertical bounds
    disc_d_px = plate_px * disc_to_plate_ratio
    fg_mask = disc_keyhole_mask(size, spec, disc_d_px, ss=ss)
    fg_canvas = Image.new("RGB", (W, W), hex_to_rgb(spec.fg_bottom))
    disc_top_i = round((size / 2.0 - disc_d_px / 2.0) * ss)
    disc_h_i = max(1, round(disc_d_px * ss))
    fg_grad = make_vertical_gradient(disc_h_i, disc_h_i, spec.fg_top, spec.fg_bottom)
    fg_canvas.paste(fg_grad, (disc_top_i, disc_top_i))
    fg_rgb = fg_canvas.resize((size, size), Image.Resampling.BOX).convert("RGBA")
    fg_rgb.putalpha(fg_mask)

    composited = Image.alpha_composite(plate_rgb, fg_rgb)

    if full_bleed_square:
        return composited.convert("RGB")
    if circular:
        plate_a = circle_plate_mask(size, ss=ss)
    else:
        plate_a = rounded_plate_mask(size, inset_px, rx_px, ss=ss)
    composited.putalpha(plate_a)
    return composited


def render_foreground_rgba(
    size: int,
    spec: BrandSpec,
    disc_diameter_px: float,
    solid_color_hex: str | None = None,
) -> Image.Image:
    ss = choose_ss(size)
    W = size * ss
    mask = disc_keyhole_mask(size, spec, disc_diameter_px, ss=ss)
    if solid_color_hex is not None:
        rgb = Image.new("RGB", (size, size), hex_to_rgb(solid_color_hex))
    else:
        fg_canvas = Image.new("RGB", (W, W), hex_to_rgb(spec.fg_bottom))
        disc_top_i = round((size / 2.0 - disc_diameter_px / 2.0) * ss)
        disc_h_i = max(1, round(disc_diameter_px * ss))
        fg_grad = make_vertical_gradient(disc_h_i, disc_h_i, spec.fg_top, spec.fg_bottom)
        fg_canvas.paste(fg_grad, (disc_top_i, disc_top_i))
        rgb = fg_canvas.resize((size, size), Image.Resampling.BOX)
    out = rgb.convert("RGBA")
    out.putalpha(mask)
    return out


# ---------------------------------------------------------------------------
# macOS Menu Bar Template PDF & PNG (including non-clipping Locked variant)
# ---------------------------------------------------------------------------

def _arc_to_cubic_pdf(
    cx: float, cy: float, r: float, a0: float, a1: float
) -> list[tuple[float, float, float, float, float, float]]:
    """Approximate circular arc from angle a0 to a1 (radians, y-up) using <=90deg cubic Beziers."""
    total = a1 - a0
    n = max(1, int(math.ceil(abs(total) / (math.pi / 2.0))))
    step = total / n
    k = (4.0 / 3.0) * math.tan(step / 4.0)
    segs = []
    for i in range(n):
        t0 = a0 + i * step
        t1 = t0 + step
        p0x, p0y = cx + r * math.cos(t0), cy + r * math.sin(t0)
        p3x, p3y = cx + r * math.cos(t1), cy + r * math.sin(t1)
        c1x, c1y = p0x - k * r * math.sin(t0), p0y + k * r * math.cos(t0)
        c2x, c2y = p3x + k * r * math.sin(t1), p3y - k * r * math.cos(t1)
        segs.append((c1x, c1y, c2x, c2y, p3x, p3y))
    return segs


def _rounded_rect_pdf_path(x: float, y: float, w: float, h: float, r: float) -> str:
    k = 0.5522847498
    c = r * k
    lines = [
        f"{x + r:.4f} {y:.4f} m",
        f"{x + w - r:.4f} {y:.4f} l",
        f"{x + w - r + c:.4f} {y:.4f} {x + w:.4f} {y + r - c:.4f} {x + w:.4f} {y + r:.4f} c",
        f"{x + w:.4f} {y + h - r:.4f} l",
        f"{x + w:.4f} {y + h - r + c:.4f} {x + w - r + c:.4f} {y + h:.4f} {x + w - r:.4f} {y + h:.4f} c",
        f"{x + r:.4f} {y + h:.4f} l",
        f"{x + r - c:.4f} {y + h:.4f} {x:.4f} {y + h - r + c:.4f} {x:.4f} {y + h - r:.4f} c",
        f"{x:.4f} {y + r:.4f} l",
        f"{x:.4f} {y + r - c:.4f} {x + r - c:.4f} {y:.4f} {x + r:.4f} {y:.4f} c",
        "h",
    ]
    return "\n".join(lines)


def _write_minimal_pdf(out_path: Path, size_pt: float, stream: str) -> None:
    stream_bytes = stream.encode("ascii")
    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            f"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {size_pt:g} {size_pt:g}] "
            f"/Contents 4 0 R /Resources << >> >>\nendobj\n"
        ).encode("ascii"),
        (
            f"4 0 obj\n<< /Length {len(stream_bytes)} >>\nstream\n".encode("ascii")
            + stream_bytes
            + b"\nendstream\nendobj\n"
        ),
    ]
    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)
    xref_pos = len(buf)
    buf.extend(f"xref\n0 {len(offsets)}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets[1:]:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    buf.extend(
        f"trailer\n<< /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(bytes(buf))


def _disc_keyhole_pdf_ops(spec: BrandSpec, board_pt: float, disc_d_pt: float) -> str:
    cx = board_pt / 2.0
    cy = board_pt / 2.0
    r = disc_d_pt / 2.0
    scale = r / spec.disc_r

    def to_pdf(sx: float, sy: float) -> tuple[float, float]:
        px = cx + (sx - spec.disc_cx) * scale
        py = cy - (sy - spec.disc_cy) * scale  # y-up flip
        return (px, py)

    ops = []
    # Outer disc (4 cubic quadrant arcs)
    k = 0.5522847498 * r
    ops.append(f"{cx:.4f} {cy + r:.4f} m")
    ops.append(f"{cx + k:.4f} {cy + r:.4f} {cx + r:.4f} {cy + k:.4f} {cx + r:.4f} {cy:.4f} c")
    ops.append(f"{cx + r:.4f} {cy - k:.4f} {cx + k:.4f} {cy - r:.4f} {cx:.4f} {cy - r:.4f} c")
    ops.append(f"{cx - k:.4f} {cy - r:.4f} {cx - r:.4f} {cy - k:.4f} {cx - r:.4f} {cy:.4f} c")
    ops.append(f"{cx - r:.4f} {cy + k:.4f} {cx - k:.4f} {cy + r:.4f} {cx:.4f} {cy + r:.4f} c")
    ops.append("h")

    # Inner keyhole subpath (evenodd cutout)
    bl = to_pdf(spec.leg_bot_left_x, spec.leg_bot_y)
    tl = to_pdf(spec.leg_top_left_x, spec.leg_top_y)
    tr = to_pdf(spec.leg_top_right_x, spec.leg_top_y)
    br = to_pdf(spec.leg_bot_right_x, spec.leg_bot_y)
    hc = to_pdf(spec.head_cx, spec.head_cy)
    hr = spec.head_r * scale
    ang_l = math.atan2(tl[1] - hc[1], tl[0] - hc[0])
    ang_r = math.atan2(tr[1] - hc[1], tr[0] - hc[0])
    # Clockwise over the top in y-up coords -> decreasing angle from ang_l (around -115 deg -> +245) to ang_r (-65 deg)
    a_start = ang_l if ang_l > ang_r else ang_l + 2.0 * math.pi
    segs = _arc_to_cubic_pdf(hc[0], hc[1], hr, a_start, ang_r)

    ops.append(f"{bl[0]:.4f} {bl[1]:.4f} m")
    ops.append(f"{tl[0]:.4f} {tl[1]:.4f} l")
    for c1x, c1y, c2x, c2y, p3x, p3y in segs:
        ops.append(f"{c1x:.4f} {c1y:.4f} {c2x:.4f} {c2y:.4f} {p3x:.4f} {p3y:.4f} c")
    ops.append(f"{br[0]:.4f} {br[1]:.4f} l")
    ops.append("h")
    return "\n".join(ops)


def render_menubar_png(size: int, spec: BrandSpec, locked: bool = False) -> Image.Image:
    """Render crisp monochrome template PNG (18x18 / 36x36) at 16pt inside 18pt (88.9%)."""
    ss = 32 if size <= 24 else 16
    pt = size / 18.0
    disc_d_px = 16.0 * pt
    mask = disc_keyhole_mask(size, spec, disc_d_px, ss=ss)

    if locked:
        W = size * ss
        # Keep entire padlock strictly inside [1.0, 17.0] x [1.0, 17.0] pt (pad >= 1pt all sides)
        u = pt * ss
        halo_mask = Image.new("L", (W, W), 0)
        hd = ImageDraw.Draw(halo_mask)
        lock_mask = Image.new("L", (W, W), 0)
        ld = ImageDraw.Draw(lock_mask)

        # Padlock body: x=11.4..16.8, y=12.8..16.8 (center x=14.1, width=5.4, height=4.0)
        bx0, by0, bx1, by1 = 11.4 * u, 12.8 * u, 16.8 * u, 16.8 * u
        scx = 14.1 * u
        scy = 12.8 * u
        sr_out = 1.95 * u
        sr_in = 1.05 * u
        pad_halo = 0.85 * u

        # Knock out halo behind lock
        hd.rounded_rectangle(
            [bx0 - pad_halo, by0 - pad_halo, bx1 + pad_halo, by1 + pad_halo],
            radius=1.35 * u,
            fill=255,
        )
        hd.ellipse(
            [scx - sr_out - pad_halo, scy - sr_out - pad_halo, scx + sr_out + pad_halo, scy + sr_out + pad_halo],
            fill=255,
        )
        halo_small = halo_mask.resize((size, size), Image.Resampling.BOX)
        mask = ImageChops.subtract(mask, halo_small)

        # Draw padlock shackle (outer arc - inner arc) + body
        ld.pieslice([scx - sr_out, scy - sr_out, scx + sr_out, scy + sr_out], start=180, end=360, fill=255)
        ld.rectangle([scx - sr_out, scy - 0.1 * u, scx + sr_out, by0 + 0.4 * u], fill=255)
        ld.pieslice([scx - sr_in, scy - sr_in, scx + sr_in, scy + sr_in], start=180, end=360, fill=0)
        ld.rectangle([scx - sr_in, scy - 0.1 * u, scx + sr_in, by0 + 0.4 * u], fill=0)
        ld.rounded_rectangle([bx0, by0, bx1, by1], radius=0.75 * u, fill=255)
        lock_small = lock_mask.resize((size, size), Image.Resampling.BOX)
        mask = ImageChops.lighter(mask, lock_small)

    out = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    out.putalpha(mask)
    return out


def generate_macos_tray(spec: BrandSpec) -> None:
    support = REPO_ROOT / "apps/apple/Support"
    # Pure vector MenuBarIcon.pdf (18x18pt, 16x16pt disc = 88.9% fill)
    ops = _disc_keyhole_pdf_ops(spec, 18.0, 16.0)
    stream = f"0 0 0 rg\n{ops}\nf*"
    _write_minimal_pdf(support / "MenuBarIcon.pdf", 18.0, stream)

    # Pure vector MenuBarIconLocked.pdf (18x18pt, two sequential knockout clips + padlock strictly inside [1..17])
    # In PDF y-up: body y = 18-16.8 = 1.2 .. 18-12.8 = 5.2, shackle center (14.1, 5.2)
    halo_rect_ops = _rounded_rect_pdf_path(11.4 - 0.85, 1.2 - 0.85, 5.4 + 1.7, 4.0 + 1.7, 1.35)
    halo_circ_ops = "\n".join([
        f"{14.1:.4f} {5.2 + 2.8:.4f} m",
        *[
            f"{c1x:.4f} {c1y:.4f} {c2x:.4f} {c2y:.4f} {p3x:.4f} {p3y:.4f} c"
            for c1x, c1y, c2x, c2y, p3x, p3y in _arc_to_cubic_pdf(14.1, 5.2, 2.8, math.pi / 2.0, -3.0 * math.pi / 2.0)
        ],
        "h",
    ])
    shackle_segs_out = _arc_to_cubic_pdf(14.1, 5.2, 1.95, math.pi, 0.0)
    shackle_segs_in = _arc_to_cubic_pdf(14.1, 5.2, 1.05, 0.0, math.pi)
    shackle_ops = "\n".join([
        f"{14.1 - 1.95:.4f} {4.8:.4f} m",
        f"{14.1 - 1.95:.4f} {5.2:.4f} l",
        *[f"{c1x:.4f} {c1y:.4f} {c2x:.4f} {c2y:.4f} {p3x:.4f} {p3y:.4f} c" for c1x, c1y, c2x, c2y, p3x, p3y in shackle_segs_out],
        f"{14.1 + 1.95:.4f} {4.8:.4f} l",
        f"{14.1 + 1.05:.4f} {4.8:.4f} l",
        f"{14.1 + 1.05:.4f} {5.2:.4f} l",
        *[f"{c1x:.4f} {c1y:.4f} {c2x:.4f} {c2y:.4f} {p3x:.4f} {p3y:.4f} c" for c1x, c1y, c2x, c2y, p3x, p3y in shackle_segs_in],
        f"{14.1 - 1.05:.4f} {4.8:.4f} l",
        "h",
    ])
    body_ops = _rounded_rect_pdf_path(11.4, 1.2, 5.4, 4.0, 0.75)
    locked_stream = "\n".join([
        "0 0 0 rg",
        "q",
        "0 0 18 18 re",
        halo_rect_ops,
        "W* n",
        "0 0 18 18 re",
        halo_circ_ops,
        "W* n",
        ops,
        "f*",
        "Q",
        shackle_ops,
        "f",
        body_ops,
        "f",
    ])
    _write_minimal_pdf(support / "MenuBarIconLocked.pdf", 18.0, locked_stream)

    # Fallback & Safari 18pt/36px PNGs (16pt disc = 88.9% fill, exact 1pt margin)
    render_menubar_png(18, spec, locked=False).save(support / "icon18_safari.png")
    render_menubar_png(36, spec, locked=False).save(support / "icon18_safari@2x.png")
    render_menubar_png(18, spec, locked=True).save(support / "icon18_safari_locked.png")
    render_menubar_png(36, spec, locked=True).save(support / "icon18_safari_locked@2x.png")


# ---------------------------------------------------------------------------
# Multi-frame ICO writer (32-bit BGRA DIB BMP for <=128, PNG for 256)
# ---------------------------------------------------------------------------

def _dib_bmp_payload(img: Image.Image) -> bytes:
    rgba = img.convert("RGBA")
    w, h = rgba.size
    px = rgba.tobytes()
    # BITMAPINFOHEADER (40 bytes)
    header = struct.pack(
        "<IIIHHIIIIII",
        40,
        w,
        h * 2,  # XOR + AND masks stacked
        1,
        32,
        0,  # BI_RGB
        w * h * 4,
        0,
        0,
        0,
        0,
    )
    xor_rows = bytearray()
    for y in range(h - 1, -1, -1):
        row = px[y * w * 4 : (y + 1) * w * 4]
        for x in range(w):
            r, g, b, a = row[x * 4 : x * 4 + 4]
            xor_rows.extend((b, g, r, a))
    row_stride = ((w + 31) // 32) * 4
    and_rows = bytearray(row_stride * h)
    for y in range(h - 1, -1, -1):
        row = px[y * w * 4 : (y + 1) * w * 4]
        dy = h - 1 - y
        for x in range(w):
            a = row[x * 4 + 3]
            if a == 0:
                byte_i = dy * row_stride + (x >> 3)
                bit_i = 7 - (x & 7)
                and_rows[byte_i] |= 1 << bit_i
    return header + bytes(xor_rows) + bytes(and_rows)


def _png_payload(img: Image.Image) -> bytes:
    buf = io.BytesIO()
    img.convert("RGBA").save(buf, format="PNG", optimize=True)
    return buf.getvalue()


def write_ico(out_path: Path, frames: list[Image.Image]) -> None:
    entries = []
    payloads = []
    offset = 6 + 16 * len(frames)
    for im in frames:
        w, h = im.size
        data = _png_payload(im) if max(w, h) >= 256 else _dib_bmp_payload(im)
        bw = 0 if w >= 256 else w
        bh = 0 if h >= 256 else h
        entries.append(struct.pack("<BBBBHHII", bw, bh, 0, 0, 1, 32, len(data), offset))
        payloads.append(data)
        offset += len(data)
    header = struct.pack("<HHH", 0, 1, len(frames))
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_bytes(header + b"".join(entries) + b"".join(payloads))


# ---------------------------------------------------------------------------
# Android Adaptive + Monochrome + Legacy
# ---------------------------------------------------------------------------

def _android_disc_keyhole_path(spec: BrandSpec, dp_canvas: float = 108.0, dp_disc_d: float = 56.0) -> str:
    c = dp_canvas / 2.0
    r = dp_disc_d / 2.0
    s = r / spec.disc_r

    def tx(x: float) -> float:
        return c + (x - spec.disc_cx) * s

    def ty(y: float) -> float:
        return c + (y - spec.disc_cy) * s

    outer = (
        f"M{c:.4f},{c - r:.4f}"
        f" A{r:.4f},{r:.4f} 0 1,1 {c:.4f},{c + r:.4f}"
        f" A{r:.4f},{r:.4f} 0 1,1 {c:.4f},{c - r:.4f} Z"
    )
    hr = spec.head_r * s
    inner = (
        f"M{tx(spec.leg_bot_left_x):.4f},{ty(spec.leg_bot_y):.4f}"
        f" L{tx(spec.leg_top_left_x):.4f},{ty(spec.leg_top_y):.4f}"
        f" A{hr:.4f},{hr:.4f} 0 1,1 {tx(spec.leg_top_right_x):.4f},{ty(spec.leg_top_y):.4f}"
        f" L{tx(spec.leg_bot_right_x):.4f},{ty(spec.leg_bot_y):.4f} Z"
    )
    return f"{outer} {inner}"


def generate_android(spec: BrandSpec) -> None:
    res = REPO_ROOT / "apps/android/res"
    fg_dp = 56.0  # 51.85% of 108dp, 84.85% of 66dp safe circle
    bg_argb_top = f"#FF{spec.bg_top.lstrip('#')}"
    bg_argb_bot = f"#FF{spec.bg_bottom.lstrip('#')}"
    fg_argb_top = f"#FF{spec.fg_top.lstrip('#')}"
    fg_argb_bot = f"#FF{spec.fg_bottom.lstrip('#')}"

    (res / "values/ic_launcher_background.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        "<resources>\n"
        f'    <color name="ic_launcher_background">{spec.bg_top}</color>\n'
        "</resources>\n",
        encoding="utf-8",
    )
    (res / "drawable/ic_launcher_background.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    xmlns:aapt="http://schemas.android.com/aapt"\n'
        '    android:width="108dp"\n'
        '    android:height="108dp"\n'
        '    android:viewportWidth="108"\n'
        '    android:viewportHeight="108">\n'
        '    <path android:pathData="M0,0h108v108h-108z">\n'
        '        <aapt:attr name="android:fillColor">\n'
        "            <gradient\n"
        '                android:type="linear"\n'
        '                android:startX="54"\n'
        '                android:startY="0"\n'
        '                android:endX="54"\n'
        '                android:endY="108">\n'
        f'                <item android:offset="0" android:color="{bg_argb_top}" />\n'
        f'                <item android:offset="1" android:color="{bg_argb_bot}" />\n'
        "            </gradient>\n"
        "        </aapt:attr>\n"
        "    </path>\n"
        "</vector>\n",
        encoding="utf-8",
    )

    path_data = _android_disc_keyhole_path(spec, 108.0, fg_dp)
    y0 = 54.0 - fg_dp / 2.0
    y1 = 54.0 + fg_dp / 2.0
    (res / "drawable/ic_launcher_foreground.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    xmlns:aapt="http://schemas.android.com/aapt"\n'
        '    android:width="108dp"\n'
        '    android:height="108dp"\n'
        '    android:viewportWidth="108"\n'
        '    android:viewportHeight="108">\n'
        "    <path\n"
        '        android:fillType="evenOdd"\n'
        f'        android:pathData="{path_data}">\n'
        '        <aapt:attr name="android:fillColor">\n'
        "            <gradient\n"
        '                android:type="linear"\n'
        '                android:startX="54"\n'
        f'                android:startY="{y0:.4f}"\n'
        '                android:endX="54"\n'
        f'                android:endY="{y1:.4f}">\n'
        f'                <item android:offset="0" android:color="{fg_argb_top}" />\n'
        f'                <item android:offset="1" android:color="{fg_argb_bot}" />\n'
        "            </gradient>\n"
        "        </aapt:attr>\n"
        "    </path>\n"
        "</vector>\n",
        encoding="utf-8",
    )
    (res / "drawable/ic_launcher_monochrome.xml").write_text(
        '<?xml version="1.0" encoding="utf-8"?>\n'
        '<vector xmlns:android="http://schemas.android.com/apk/res/android"\n'
        '    android:width="108dp"\n'
        '    android:height="108dp"\n'
        '    android:viewportWidth="108"\n'
        '    android:viewportHeight="108">\n'
        "    <path\n"
        '        android:fillColor="#FFFFFFFF"\n'
        '        android:fillType="evenOdd"\n'
        f'        android:pathData="{path_data}" />\n'
        "</vector>\n",
        encoding="utf-8",
    )

    densities = [
        ("mipmap-mdpi", 48, 108),
        ("mipmap-hdpi", 72, 162),
        ("mipmap-xhdpi", 96, 216),
        ("mipmap-xxhdpi", 144, 324),
        ("mipmap-xxxhdpi", 192, 432),
    ]
    for folder, legacy_px, adapt_px in densities:
        d = res / folder
        d.mkdir(parents=True, exist_ok=True)
        fg_px = adapt_px * (fg_dp / 108.0)
        render_foreground_rgba(adapt_px, spec, fg_px, solid_color_hex=None).save(d / "ic_launcher_foreground.png")
        render_foreground_rgba(adapt_px, spec, fg_px, solid_color_hex="#FFFFFF").save(d / "ic_launcher_monochrome.png")
        render_badge_rgba(legacy_px, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0).save(
            d / "ic_launcher.png"
        )
        render_badge_rgba(
            legacy_px, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0, circular=True
        ).save(d / "ic_launcher_round.png")


# ---------------------------------------------------------------------------
# Windows .ico (10 uniform frames, zero DPI split jump)
# ---------------------------------------------------------------------------

def generate_windows(spec: BrandSpec) -> None:
    sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256]
    frames = [
        render_badge_rgba(
            s,
            spec,
            plate_fraction=1.0,
            disc_to_plate_ratio=756.0 / 1024.0,
            top_highlight=True,
        )
        for s in sizes
    ]
    write_ico(REPO_ROOT / "apps/desktop/windows/Claviger.ico", frames)


# ---------------------------------------------------------------------------
# Linux Hicolor + Symbolic
# ---------------------------------------------------------------------------

def generate_linux(spec: BrandSpec) -> None:
    hicolor = REPO_ROOT / "apps/desktop/linux/icons/hicolor"
    # Scalable GNOME plate (87.5% = 896/1024) with 73.8%-of-plate cream disc (64.6% of canvas)
    plate_frac = 0.875
    plate_size = 1024.0 * plate_frac  # 896
    plate_off = (1024.0 - plate_size) / 2.0  # 64
    plate_rx = spec.rx * plate_frac  # 200.435

    scalable_svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024" width="1024" height="1024">
  <defs>
    <linearGradient id="claviger-bg" x1="0.5" y1="0" x2="0.5" y2="1">
      <stop offset="0%" stop-color="{spec.bg_top}"/>
      <stop offset="100%" stop-color="{spec.bg_bottom}"/>
    </linearGradient>
    <linearGradient id="claviger-keyhole" x1="0.5" y1="0" x2="0.5" y2="1">
      <stop offset="0%" stop-color="{spec.fg_top}"/>
      <stop offset="100%" stop-color="{spec.fg_bottom}"/>
    </linearGradient>
    <linearGradient id="claviger-rim" x1="0.5" y1="0" x2="0.5" y2="1">
      <stop offset="0%" stop-color="#FFFFFF" stop-opacity="0.16"/>
      <stop offset="45%" stop-color="#FFFFFF" stop-opacity="0"/>
      <stop offset="100%" stop-color="#000000" stop-opacity="0.40"/>
    </linearGradient>
  </defs>
  <rect x="{plate_off:g}" y="{plate_off:g}" width="{plate_size:g}" height="{plate_size:g}" rx="{plate_rx:.3f}" fill="url(#claviger-bg)"/>
  <rect x="{plate_off + 6:g}" y="{plate_off + 6:g}" width="{plate_size - 12:g}" height="{plate_size - 12:g}" rx="{plate_rx - 5:.3f}" fill="none" stroke="url(#claviger-rim)" stroke-width="12"/>
  <path fill="url(#claviger-keyhole)" fill-rule="evenodd" transform="translate(512 512) scale({plate_frac:g}) translate(-512 -512)" d="{spec.path_d}"/>
</svg>
"""
    scalable_dir = hicolor / "scalable/apps"
    scalable_dir.mkdir(parents=True, exist_ok=True)
    (scalable_dir / "org.claviger.Claviger.svg").write_text(scalable_svg, encoding="utf-8")

    # Symbolic icon (16x16 viewBox, frameless monochrome #222222, 14x14 = 87.5%)
    sym_scale = 14.0 / (2.0 * spec.disc_r)
    symbolic_svg = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 16 16" width="16" height="16">
  <path fill="#222222" fill-rule="evenodd" transform="translate(8 8) scale({sym_scale:.6f}) translate(-{spec.disc_cx:g} -{spec.disc_cy:g})" d="{spec.path_d}"/>
</svg>
"""
    sym_dir = hicolor / "symbolic/apps"
    sym_dir.mkdir(parents=True, exist_ok=True)
    (sym_dir / "org.claviger.Claviger-symbolic.svg").write_text(symbolic_svg, encoding="utf-8")

    for s in [16, 22, 24]:
        out = hicolor / f"{s}x{s}/apps/org.claviger.Claviger.png"
        out.parent.mkdir(parents=True, exist_ok=True)
        render_badge_rgba(s, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0, top_highlight=True).save(out)

    for s in [32, 48, 64, 128, 256, 512]:
        out = hicolor / f"{s}x{s}/apps/org.claviger.Claviger.png"
        out.parent.mkdir(parents=True, exist_ok=True)
        render_badge_rgba(
            s,
            spec,
            plate_fraction=0.875,
            disc_to_plate_ratio=756.0 / 1024.0,
            bevel=True,
            top_highlight=True,
        ).save(out)


# ---------------------------------------------------------------------------
# HarmonyOS NEXT (P0 missing media)
# ---------------------------------------------------------------------------

def generate_harmonyos(spec: BrandSpec) -> None:
    app_media = REPO_ROOT / "apps/harmonyos/AppScope/resources/base/media"
    entry_media = REPO_ROOT / "apps/harmonyos/entry/src/main/resources/base/media"
    app_media.mkdir(parents=True, exist_ok=True)
    entry_media.mkdir(parents=True, exist_ok=True)

    bg_1024 = make_vertical_gradient(1024, 1024, spec.bg_top, spec.bg_bottom)
    bg_1024.save(entry_media / "background.png")

    # Layered foreground: 640 px diameter (62.5% of 1024) cream disc + keyhole cutout
    fg_1024 = render_foreground_rgba(1024, spec, 640.0, solid_color_hex=None)
    fg_1024.save(entry_media / "foreground.png")

    # AppScope opaque composite matching layered icon exactly
    composite = Image.alpha_composite(bg_1024.convert("RGBA"), fg_1024).convert("RGB")
    composite.save(app_media / "app_icon.png")

    # HarmonyOS layered_image.json descriptor
    layered_json = {
        "layered-image": {
            "background": "$media:background",
            "foreground": "$media:foreground",
        }
    }
    (entry_media / "layered_image.json").write_text(json.dumps(layered_json, indent=2) + "\n", encoding="utf-8")

    # Splash startIcon (288x288 RGBA rounded navy badge + 73.8% cream disc so visible on both light/dark splash)
    start_icon = render_badge_rgba(288, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0)
    start_icon.save(entry_media / "startIcon.png")


# ---------------------------------------------------------------------------
# Web Vault + Site
# ---------------------------------------------------------------------------

def generate_web_and_site(spec: BrandSpec) -> None:
    web_icons = REPO_ROOT / "apps/web/icons"
    site_brand = REPO_ROOT / "apps/site/assets/brand"
    canonical_bytes = CANONICAL_MARK_SVG.read_bytes()

    (web_icons / "favicon.svg").write_bytes(canonical_bytes)
    (site_brand / "favicon.svg").write_bytes(canonical_bytes)

    fav_frames = [render_badge_rgba(s, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0) for s in [16, 32, 48]]
    write_ico(web_icons / "favicon.ico", fav_frames)
    write_ico(site_brand / "favicon.ico", fav_frames)

    # PWA purpose="any" icons (100% plate, 73.8% cream disc — NOT Linux copy)
    render_badge_rgba(192, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0).save(web_icons / "icon-192.png")
    render_badge_rgba(512, spec, plate_fraction=1.0, disc_to_plate_ratio=756.0 / 1024.0).save(web_icons / "icon-512.png")

    # Full-bleed RGB maskable & apple-touch-icon (NO baked corners, 58.0% disc well inside 80% safe circle)
    render_badge_rgba(192, spec, disc_to_plate_ratio=0.58, full_bleed_square=True).save(web_icons / "icon-maskable-192.png")
    render_badge_rgba(512, spec, disc_to_plate_ratio=0.58, full_bleed_square=True).save(web_icons / "icon-maskable-512.png")
    ati = render_badge_rgba(180, spec, disc_to_plate_ratio=0.58, full_bleed_square=True)
    ati.save(web_icons / "apple-touch-icon.png")
    ati.save(site_brand / "apple-touch-icon.png")


# ---------------------------------------------------------------------------
# MV3 Extension (delegates to zero-dep Node script)
# ---------------------------------------------------------------------------

def generate_mv3() -> None:
    subprocess.run(
        ["node", str(REPO_ROOT / "extensions/mv3/scripts/gen-icons.mjs"), str(REPO_ROOT / "extensions/mv3/icons")],
        check=True,
    )


# ---------------------------------------------------------------------------
# Objective Pixel / BBox Verification Gate
# ---------------------------------------------------------------------------

def measure_alpha_bbox(im: Image.Image, thresh: int = 16) -> tuple[int, int, int, int] | None:
    a = im.convert("RGBA").split()[3]
    return a.point(lambda v: 255 if v >= thresh else 0).getbbox()


def measure_cream_bbox(im: Image.Image) -> tuple[int, int, int, int] | None:
    rgba = im.convert("RGBA")
    w, h = rgba.size
    px = rgba.load()
    min_x, min_y, max_x, max_y = w, h, -1, -1
    for y in range(h):
        for x in range(w):
            r, g, b, a = px[x, y]
            if a >= 128 and r >= 180 and g >= 175 and b >= 165:
                if x < min_x:
                    min_x = x
                if y < min_y:
                    min_y = y
                if x > max_x:
                    max_x = x
                if y > max_y:
                    max_y = y
    if max_x < 0:
        return None
    return (min_x, min_y, max_x + 1, max_y + 1)


def read_ico_frames(path: Path) -> list[Image.Image]:
    data = path.read_bytes()
    _, typ, count = struct.unpack("<HHH", data[:6])
    assert typ == 1, f"{path}: expected ICO type=1"
    frames = []
    for i in range(count):
        w, h, _, _, _, _, sz, off = struct.unpack("<BBBBHHII", data[6 + i * 16 : 6 + (i + 1) * 16])
        payload = data[off : off + sz]
        if payload[:8] == b"\x89PNG\r\n\x1a\n":
            frames.append(Image.open(io.BytesIO(payload)).convert("RGBA"))
        else:
            # Parse 32-bit DIB BMP
            hdr_sz, bw, bh2, _, bpp = struct.unpack("<IIIHH", payload[:16])
            bh = bh2 // 2
            assert bpp == 32
            xor = payload[hdr_sz : hdr_sz + bw * bh * 4]
            im = Image.new("RGBA", (bw, bh))
            out = bytearray(bw * bh * 4)
            for y in range(bh):
                sy = bh - 1 - y
                for x in range(bw):
                    si = (sy * bw + x) * 4
                    di = (y * bw + x) * 4
                    b, g, r, a = xor[si : si + 4]
                    out[di : di + 4] = bytes((r, g, b, a))
            im.frombytes(bytes(out))
            frames.append(im)
    return frames


def verify_all(spec: BrandSpec) -> int:
    rows = []
    failures = []

    def check_item(label: str, path: Path, im: Image.Image, outer_range: tuple[float, float], inner_range: tuple[float, float] | None, expect_pad_min: int = 0) -> None:
        w, h = im.size
        bb = measure_alpha_bbox(im, 16)
        assert bb is not None, f"{label}: empty alpha"
        ow = (bb[2] - bb[0]) / w * 100.0
        oh = (bb[3] - bb[1]) / h * 100.0
        pad_min = min(bb[0], bb[1], w - bb[2], h - bb[3])
        inner_str = "-"
        ok = outer_range[0] <= ow <= outer_range[1] and outer_range[0] <= oh <= outer_range[1] and pad_min >= expect_pad_min
        if inner_range is not None:
            cbb = measure_cream_bbox(im)
            if cbb is None:
                ok = False
                inner_str = "MISSING"
            else:
                iw = (cbb[2] - cbb[0]) / w * 100.0
                ih = (cbb[3] - cbb[1]) / h * 100.0
                inner_str = f"{iw:.1f}x{ih:.1f}%"
                if not (inner_range[0] <= iw <= inner_range[1] and inner_range[0] <= ih <= inner_range[1]):
                    ok = False
        rows.append((label, f"{w}x{h}", f"{ow:.1f}x{oh:.1f}%", inner_str, f"pad={pad_min}", "PASS" if ok else "FAIL"))
        if not ok:
            failures.append(f"{label} ({path.name}): outer={ow:.1f}x{oh:.1f}% inner={inner_str} pad={pad_min}")

    # macOS tray
    support = REPO_ROOT / "apps/apple/Support"
    check_item("macOS tray 1x", support / "icon18_safari.png", Image.open(support / "icon18_safari.png"), (86.0, 92.0), None, expect_pad_min=1)
    check_item("macOS tray 2x", support / "icon18_safari@2x.png", Image.open(support / "icon18_safari@2x.png"), (86.0, 92.0), None, expect_pad_min=2)
    check_item("macOS tray locked 1x", support / "icon18_safari_locked.png", Image.open(support / "icon18_safari_locked.png"), (86.0, 92.0), None, expect_pad_min=1)
    check_item("macOS tray locked 2x", support / "icon18_safari_locked@2x.png", Image.open(support / "icon18_safari_locked@2x.png"), (86.0, 92.0), None, expect_pad_min=2)
    assert (support / "MenuBarIcon.pdf").stat().st_size > 200
    assert (support / "MenuBarIconLocked.pdf").stat().st_size > 200

    # Android
    ares = REPO_ROOT / "apps/android/res"
    for folder in ["mipmap-mdpi", "mipmap-hdpi", "mipmap-xhdpi", "mipmap-xxhdpi", "mipmap-xxxhdpi"]:
        check_item(f"Android fg {folder}", ares / folder / "ic_launcher_foreground.png", Image.open(ares / folder / "ic_launcher_foreground.png"), (49.5, 54.0), (49.5, 54.0))
        check_item(f"Android mono {folder}", ares / folder / "ic_launcher_monochrome.png", Image.open(ares / folder / "ic_launcher_monochrome.png"), (49.5, 54.0), (49.5, 54.0))
        check_item(f"Android legacy {folder}", ares / folder / "ic_launcher.png", Image.open(ares / folder / "ic_launcher.png"), (98.0, 100.0), (70.0, 77.0))
        check_item(f"Android round {folder}", ares / folder / "ic_launcher_round.png", Image.open(ares / folder / "ic_launcher_round.png"), (98.0, 100.0), (70.0, 77.0))

    # Windows .ico (10 uniform frames)
    win_frames = read_ico_frames(REPO_ROOT / "apps/desktop/windows/Claviger.ico")
    assert len(win_frames) == 10, f"Expected 10 Windows ICO frames, got {len(win_frames)}"
    for im in win_frames:
        s = im.size[0]
        tol_inner = (68.0, 82.0) if s <= 24 else (71.5, 76.5)
        check_item(f"Windows .ico {s}", REPO_ROOT / "apps/desktop/windows/Claviger.ico", im, (99.0, 100.0), tol_inner)

    # Linux hicolor
    ldir = REPO_ROOT / "apps/desktop/linux/icons/hicolor"
    for s in [16, 22, 24]:
        p = ldir / f"{s}x{s}/apps/org.claviger.Claviger.png"
        check_item(f"Linux {s}", p, Image.open(p), (99.0, 100.0), (68.0, 82.0))
    for s in [32, 48, 64, 128, 256, 512]:
        p = ldir / f"{s}x{s}/apps/org.claviger.Claviger.png"
        check_item(f"Linux {s}", p, Image.open(p), (85.0, 91.0), (61.5, 68.5))
    assert (ldir / "symbolic/apps/org.claviger.Claviger-symbolic.svg").is_file()

    # HarmonyOS
    h_app = REPO_ROOT / "apps/harmonyos/AppScope/resources/base/media"
    h_ent = REPO_ROOT / "apps/harmonyos/entry/src/main/resources/base/media"
    check_item("HarmonyOS app_icon", h_app / "app_icon.png", Image.open(h_app / "app_icon.png"), (100.0, 100.0), (61.0, 64.0))
    check_item("HarmonyOS bg", h_ent / "background.png", Image.open(h_ent / "background.png"), (100.0, 100.0), None)
    check_item("HarmonyOS fg", h_ent / "foreground.png", Image.open(h_ent / "foreground.png"), (61.0, 64.0), (61.0, 64.0))
    check_item("HarmonyOS startIcon", h_ent / "startIcon.png", Image.open(h_ent / "startIcon.png"), (99.0, 100.0), (72.0, 76.0))
    layered = json.loads((h_ent / "layered_image.json").read_text(encoding="utf-8"))
    assert layered["layered-image"]["background"] == "$media:background"
    assert layered["layered-image"]["foreground"] == "$media:foreground"

    # Web + Site
    wdir = REPO_ROOT / "apps/web/icons"
    sdir = REPO_ROOT / "apps/site/assets/brand"
    assert (wdir / "favicon.svg").read_bytes() == CANONICAL_MARK_SVG.read_bytes()
    assert (sdir / "favicon.svg").read_bytes() == CANONICAL_MARK_SVG.read_bytes()
    for im in read_ico_frames(wdir / "favicon.ico"):
        check_item(f"Web favicon.ico {im.size[0]}", wdir / "favicon.ico", im, (99.0, 100.0), (68.0, 82.0))
    check_item("Web icon-192", wdir / "icon-192.png", Image.open(wdir / "icon-192.png"), (99.0, 100.0), (72.0, 76.0))
    check_item("Web icon-512", wdir / "icon-512.png", Image.open(wdir / "icon-512.png"), (99.0, 100.0), (72.0, 76.0))
    check_item("Web maskable-192", wdir / "icon-maskable-192.png", Image.open(wdir / "icon-maskable-192.png"), (100.0, 100.0), (56.0, 60.0))
    check_item("Web maskable-512", wdir / "icon-maskable-512.png", Image.open(wdir / "icon-maskable-512.png"), (100.0, 100.0), (56.0, 60.0))
    check_item("Web apple-touch-icon", wdir / "apple-touch-icon.png", Image.open(wdir / "apple-touch-icon.png"), (100.0, 100.0), (56.0, 60.0))
    assert (sdir / "apple-touch-icon.png").read_bytes() == (wdir / "apple-touch-icon.png").read_bytes()

    # MV3
    mdir = REPO_ROOT / "extensions/mv3/icons"
    for s in [16, 32, 48, 128]:
        tol_inner = (68.0, 82.0) if s <= 32 else (71.5, 76.5)
        check_item(f"MV3 claviger-{s}", mdir / f"claviger-{s}.png", Image.open(mdir / f"claviger-{s}.png"), (99.0, 100.0), tol_inner)

    print(f"{'Icon':<30} {'Size':<9} {'Outer Fill':<12} {'Inner Disc':<12} {'Pad':<7} Status")
    print("-" * 82)
    for label, sz, outer, inner, pad, status in rows:
        print(f"{label:<30} {sz:<9} {outer:<12} {inner:<12} {pad:<7} {status}")
    if failures:
        print("\nFAILURES:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print(f"\nPASS: All {len(rows)} icon measurements satisfy HIG targets.")
    return 0


def main() -> int:
    check_only = "--check" in sys.argv[1:]
    spec = parse_brand_spec()
    if not check_only:
        generate_macos_tray(spec)
        generate_android(spec)
        generate_windows(spec)
        generate_linux(spec)
        generate_harmonyos(spec)
        generate_web_and_site(spec)
        generate_mv3()
    return verify_all(spec)


if __name__ == "__main__":
    raise SystemExit(main())
