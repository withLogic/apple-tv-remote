#!/usr/bin/env python3
"""Render the Vita manual page with FFmpeg and the bundled Inter fonts."""
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / "sce_sys/manual/001.png"


def main():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vita-manual-") as scratch:
        filters = []

        def box(x, y, width, height, color):
            filters.append(f"drawbox=x={x}:y={y}:w={width}:h={height}:color={color}:t=fill")

        def text(x, y, words, size, color="0xe9edf5", medium=False):
            font = "Inter-Medium.ttf" if medium else "Inter-Regular.ttf"
            file = Path(scratch) / f"{len(filters)}.txt"
            file.write_text(words, encoding="utf-8")
            filters.append(
                f"drawtext=fontfile=assets/fonts/{font}:textfile={file}:expansion=none:"
                f"fontsize={size}:fontcolor={color}:x={x}:y={y}"
            )

        def section(x, y, title, lines):
            text(x, y, title, 22, "0xc4d4ff", medium=True)
            for i, line in enumerate(lines):
                text(x, y + 32 + 21 * i, line, 17)

        text(32, 24, "Apple TV Remote", 38, "0xf8faff", medium=True)
        text(782, 37, "PS Vita manual", 18, "0xc4d4ff", medium=True)
        text(34, 78, "Start   Switch TVs", 17)
        text(332, 78, "Select   Switch tabs", 17)
        text(636, 78, "Start + Select   Quit", 17)
        box(32, 102, 896, 1, "0x454f6b")

        for left in (32, 488):
            box(left, 116, 440, 308, "0x1b202f")
            box(left + 20, 264, 400, 1, "0x3c465e")

        section(52, 129, "Connect", (
            "Put both devices on the same local network.",
            "Highlight your TV and press Cross.",
            "Left / Right selects a PIN digit.",
            "Up / Down changes it. Cross confirms.",
            "Square scans. Triangle pairs again.",
        ))
        section(52, 279, "Remote", (
            "D-pad / left stick to move. Cross to select.",
            "Circle goes back. Triangle opens Home.",
            "Square plays or pauses. L / R adjusts volume.",
            "Drag the pad to move. Tap its center to select.",
            "Focus a TV text field before tapping Keyboard.",
        ))
        section(508, 129, "Apps", (
            "Tap a tile, or highlight it and press Cross.",
            "Swipe the grid or press L / R to browse.",
            "Triangle toggles a favorite.",
            "Square switches All Apps and Favorites.",
            "Tap Refresh to reload apps and logos.",
        ))
        section(508, 279, "Playing", (
            "See titles, progress and available artwork.",
            "Choose Pair AirPlay if a second PIN is needed.",
            "Cross or Square plays or pauses.",
            "Left / Right skips to the previous / next item.",
        ))

        text(34, 442, "Thanks & credits", 20, "0xc4d4ff", medium=True)
        text(34, 472, "AppleTV-Remote (protocol and system art)  ·  pyatv (protocol)  ·  pair_ap (comparison)", 15)
        text(34, 494, "VitaSDK and libvita2d  ·  Inter  ·  Simple Icons  ·  PicoJSON  ·  Mozilla CA bundle via curl", 15)
        text(34, 516, "Independent homebrew. See the bundled notices for license details.", 14, "0xb5bfd2")

        subprocess.run([
            "ffmpeg", "-y", "-hide_banner", "-loglevel", "error",
            "-f", "lavfi", "-i", "color=0x111523:s=960x544,format=rgb24",
            "-vf", ",".join(filters), "-frames:v", "1", "-threads", "1", "-update", "1", str(OUTPUT),
        ], cwd=ROOT, check=True)


if __name__ == "__main__":
    main()
