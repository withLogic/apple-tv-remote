#!/usr/bin/env python3
"""Fetch pinned Simple Icons brand marks and rasterize for the Vita launcher."""
import pathlib
import subprocess
import tempfile
import urllib.request
import xml.etree.ElementTree as ET
import re

root = pathlib.Path(__file__).resolve().parents[1]
out = root / "assets" / "apps"
out.mkdir(parents=True, exist_ok=True)
base = "https://raw.githubusercontent.com/simple-icons/simple-icons/14.0.0/"
marks = {
    "netflix": "#E50914", "youtube": "#FF0033", "plex": "#E5A00D",
    "appletv": "#FFFFFF", "spotify": "#1ED760", "twitch": "#9146FF",
    "disneyplus": "#FFFFFF", "primevideo": "#00A8E1",
    "hulu": "#1CE783", "max": "#FFFFFF", "paramountplus": "#FFFFFF",
    "crunchyroll": "#F47521", "peacock": "#FFFFFF",
}
def fetch(path):
    with urllib.request.urlopen(base + path, timeout=10) as response:
        return response.read(65537)

license_bytes = fetch("LICENSE.md")
if len(license_bytes) > 65536:
    raise ValueError("Unexpected license size")
(out / "LICENSE.txt").write_bytes(license_bytes)
(out / "NOTICE.txt").write_text("Simple Icons v14.0.0 (CC0 project); third-party trademarks remain the property of their owners. These are brand marks, not extracted tvOS app icons. https://github.com/simple-icons/simple-icons/tree/14.0.0\n", encoding="utf-8")
for slug, color in marks.items():
    try:
        data = fetch("icons/" + slug + ".svg")
        if len(data) > 65536:
            raise ValueError("Oversize SVG")
        svg = ET.fromstring(data)
        path = svg.find("{http://www.w3.org/2000/svg}path")
        d = path.attrib["d"]
        if not re.fullmatch(r"[a-zA-Z0-9.,+\-\s]+", d):
            raise ValueError("Unexpected path")
        # Render only the verified path, not arbitrary SVG resource references.
        image = f'<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 32 32"><g transform="translate(4 4)" fill="{color}"><path d="{d}"/></g></svg>'
        with tempfile.TemporaryDirectory() as temp:
            src = pathlib.Path(temp) / "logo.svg"
            src.write_text(image, encoding="utf-8")
            subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y", "-i", str(src), "-frames:v", "1", "-pix_fmt", "rgba", str(out / (slug + ".png"))], check=True, timeout=15)
        print("OK", slug, flush=True)
    except Exception as e:
        print("Unavailable", slug, str(e), flush=True)
