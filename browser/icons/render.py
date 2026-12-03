#!/usr/bin/env python3
"""Render the checked-in extension icons with librsvg's rsvg-convert."""

from pathlib import Path
import subprocess
import xml.etree.ElementTree as ET


HERE = Path(__file__).resolve().parent
SIZES = (16, 19, 32, 38, 48, 96, 128)


def render(source, name, size, height=None):
    subprocess.run(
        ["rsvg-convert", "--width", str(size), "--height", str(height or size), "--output", str(HERE / name)],
        input=source.encode(), check=True,
    )


def main():
    source = (HERE / "keyhole.svg").read_text()
    gray = source.replace("#0B1F3A", "#4B5563").replace("#F4F1EA", "#E5E7EB")
    lock = (
        '<path d="M720 789v-54a106 106 0 0 1 212 0v54" fill="none" '
        'stroke="currentColor" stroke-width="63"/>'
        '<rect x="660" y="783" width="332" height="223" rx="44" fill="currentColor"/>'
    )
    locked = gray.replace(
        "</svg>",
        '<circle cx="827" cy="825" r="191" fill="#334155"/>'
        f'<g color="#F9FAFB">{lock}</g></svg>',
    )
    root = ET.fromstring(source)
    mark, = root.findall("{http://www.w3.org/2000/svg}path")
    template = f'<path fill-rule="evenodd" transform="{mark.attrib["transform"]}" d="{mark.attrib["d"]}"/>'
    safari = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">{template}</svg>'
    safari_locked = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1024 1024">'
        '<mask id="badge-cutout"><rect width="1024" height="1024" fill="white"/>'
        '<circle cx="825" cy="828" r="219" fill="black"/></mask>'
        f'<g mask="url(#badge-cutout)">{template}</g>{lock}</svg>'
    )
    berry = source.replace(
        "</svg>",
        '<circle cx="804" cy="804" r="220" fill="#FFFFFF"/>'
        '<circle cx="804" cy="804" r="168" fill="#B5006B"/></svg>',
    )
    logo_tpl = (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 284 43" width="568" height="86">'
        '<rect x="1" y="1.5" width="40" height="40" rx="9" fill="{bg}"/>'
        '<g transform="translate(1 1.5) scale(0.0390625)">'
        '<path fill="{fg}" fill-rule="evenodd" '
        'transform="translate(512 512) scale(1.42629) translate(-512 -512)" '
        'd="M512 232A280 280 0 1 1 512 792A280 280 0 1 1 512 232Z '
        'M432 700L467 534.9A105 105 0 1 1 557 534.9L592 700Z"/>'
        '</g>'
        '<text x="54" y="31.5" fill="{text}" '
        'font-family="-apple-system, BlinkMacSystemFont, \'Segoe UI\', Helvetica, Arial, sans-serif" '
        'font-size="30" font-weight="600" letter-spacing="-0.4">Claviger</text>'
        '</svg>'
    )
    logo_dark = logo_tpl.format(bg="#0B1F3A", fg="#F4F1EA", text="#0B1F3A")
    logo_white = logo_tpl.format(bg="#F4F1EA", fg="#0B1F3A", text="#FFFFFF")
    for size in SIZES:
        render(source, f"icon{size}.png", size)
        render(gray, f"icon{size}_gray.png", size)
    for size in (19, 38):
        render(locked, f"icon{size}_locked.png", size)
        render(berry, f"berry{size}.png", size)
    for scale, suffix in ((1, ""), (2, "@2x")):
        render(safari, f"icon18_safari{suffix}.png", 18 * scale)
        render(safari_locked, f"icon18_safari_locked{suffix}.png", 18 * scale)
    render(logo_dark, "logo-dark@2x.png", 568, 86)
    render(logo_white, "logo-white@2x.png", 568, 86)


if __name__ == "__main__":
    main()
