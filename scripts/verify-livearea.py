#!/usr/bin/env python3
"""Check packaged Vita shell assets, not merely the presence of source files."""
import argparse
from pathlib import Path, PurePosixPath
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib

ROOT = Path(__file__).resolve().parents[1]
BASE = "sce_sys/livearea/contents/"

def require(ok, msg):
    if not ok:
        raise ValueError(msg)

def check_png(name, data, size, indexed=True, opaque=False):
    require(data[:8] == b"\x89PNG\r\n\x1a\n", f"{name}: invalid PNG signature")
    pos = 8
    chunks = {}
    while pos + 12 <= len(data):
        n, kind = struct.unpack_from(">I4s", data, pos)
        require(n <= len(data) - pos - 12, f"{name}: truncated chunk")
        body = data[pos+8:pos+8+n]
        crc, = struct.unpack_from(">I", data, pos+8+n)
        require(zlib.crc32(kind + body) & 0xffffffff == crc, f"{name}: bad chunk CRC")
        chunks.setdefault(kind, []).append(body)
        pos += n + 12
        if kind == b"IEND":
            break
    require(pos == len(data) and b"IEND" in chunks, f"{name}: incomplete PNG")
    require(len(chunks.get(b"IHDR", [])) == 1, f"{name}: missing/duplicate IHDR")
    w,h,depth,color,compression,filtering,interlace = struct.unpack(">IIBBBBB", chunks[b"IHDR"][0])
    require((w,h) == size, f"{name}: expected {size}, got {w}x{h}")
    require(depth == 8 and (color == 3 if indexed else color in (2,3,6)), f"{name}: unsuitable PNG color format")
    require((compression,filtering,interlace) == (0,0,0), f"{name}: unexpected PNG encoding")
    if color == 3:
        palette = chunks.get(b"PLTE", [b""])[0]
        require(0 < len(palette) <= 768 and len(palette)%3 == 0, f"{name}: invalid palette")
        if opaque:
            require(all(a == 255 for a in chunks.get(b"tRNS", [b""])[0]), f"{name}: background palette has transparency")
    raw = zlib.decompress(b"".join(chunks.get(b"IDAT", [])))
    row = w * {2:3,3:1,6:4}[color] + 1
    require(len(raw) == h*row and all(raw[i] <= 4 for i in range(0,len(raw),row)), f"{name}: invalid raster data")
    print(f"OK {name}: {w}x{h}, {depth}-bit {'indexed' if color == 3 else 'RGB/RGBA'}, {len(data):,} bytes")

def verify(path, compare_source):
    with zipfile.ZipFile(path) as z:
        bad = z.testzip()
        require(bad is None, f"Archive CRC failed: {bad}")
        names = z.namelist()
        require(len(names) == len(set(names)), "Duplicate archive entries")
        def read(name, source=None):
            require(name in names, f"Missing {name}")
            data = z.read(name)
            if compare_source and source is not None:
                require(data == (ROOT / source).read_bytes(), f"Stale packaged asset: {name}")
            return data
        for name in ("eboot.bin","sce_sys/param.sfo"):
            read(name)
        check_png("sce_sys/icon0.png", read("sce_sys/icon0.png","assets/icon0.png"), (128,128))
        check_png("sce_sys/pic0.png", read("sce_sys/pic0.png","assets/pic0.png"), (960,544))
        check_png("sce_sys/manual/001.png", read("sce_sys/manual/001.png","sce_sys/manual/001.png"), (960,544), indexed=False)
        controller_icons = ["assets/ui/"+key+".png" for key in ("cross","circle","square","triangle")]
        if compare_source or any(name in names for name in controller_icons):
            for name in controller_icons:
                check_png(name, read(name,name), (64,64), indexed=False)
        root = ET.fromstring(read(BASE+"template.xml","assets/livearea/contents/template.xml"))
        require(root.tag == "livearea", "Invalid LiveArea root")
        bg = root.findtext("./livearea-background/image")
        require(bool(bg), "LiveArea template has no background reference")
        for tag in ("image","startup-image"):
            for el in root.iter(tag):
                ref = (el.text or "").strip()
                require(ref and PurePosixPath(ref).name == ref and ref.lower().endswith(".png"), f"Invalid image reference: {ref}")
                name = BASE+ref
                data = read(name,"assets/livearea/contents/"+ref)
                if ref == bg:
                    size = (840,500)
                elif tag == "startup-image":
                    size = (280,158)
                else:
                    require("width" in el.attrib and "height" in el.attrib, f"{ref}: no declared frame dimensions")
                    size = (int(el.attrib["width"]),int(el.attrib["height"]))
                check_png(name,data,size,opaque=(ref == bg))
        require(any((el.text or "").strip() == "psla:eboot" for el in root.iter("target")) or root.find("./gate/startup-image") is not None, "No launch gate in template")
        print(f"OK LiveArea XML: style {root.attrib.get('style')}, background {bg}, image references resolved")
        print(f"PASS {path}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vpk",type=Path)
    parser.add_argument("--archive-only",action="store_true",help="Do not compare to current source assets (for historical builds)")
    args = parser.parse_args()
    verify(args.vpk, not args.archive_only)
