#!/usr/bin/env python3
"""exifscrape - EXIF/metadata extractor for OSINT (stdlib only, no Pillow).

Reads EXIF from JPEG (incl. GPS) and basic metadata from PNG and PDF.
Authorized use only: examine files you own or are permitted to analyze.

Examples:
  exifscrape photo.jpg
  exifscrape *.jpg --gps-only
"""
import argparse, struct, sys, os, json, zlib

__version__ = "1.1.0"
MAX_COUNT = 4096   # cap per-tag value counts so corrupt files can't blow up memory

# minimal EXIF tag maps
TAGS = {0x010F:"Make",0x0110:"Model",0x0112:"Orientation",0x0132:"DateTime",
        0x8769:"ExifIFD",0x8825:"GPSIFD",0x9003:"DateTimeOriginal",0x9004:"DateTimeDigitized",
        0xA002:"PixelXDim",0xA003:"PixelYDim",0x013B:"Artist",0x8298:"Copyright",0x0131:"Software"}
GPS = {0x0001:"GPSLatRef",0x0002:"GPSLat",0x0003:"GPSLonRef",0x0004:"GPSLon",
       0x0005:"GPSAltRef",0x0006:"GPSAlt",0x0007:"GPSTime",0x001D:"GPSDate"}
TYPESZ = {1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8}

def read_ifd(buf, off, base, le, tagmap):
    fmt = "<" if le else ">"
    try: count = struct.unpack(fmt+"H", buf[off:off+2])[0]
    except struct.error: return {}, None
    out = {}; off += 2; nextoff = None
    for i in range(count):
        e = buf[off:off+12]; off += 12
        if len(e) < 12: break
        tag, typ, cnt = struct.unpack(fmt+"HHI", e[:8])
        if cnt > MAX_COUNT: continue
        size = TYPESZ.get(typ,1)*cnt
        if size <= 4: valbytes = e[8:8+size]
        else:
            ptr = struct.unpack(fmt+"I", e[8:12])[0]; valbytes = buf[base+ptr:base+ptr+size]
        name = tagmap.get(tag)
        if not name: continue
        out[name] = decode(typ, cnt, valbytes, fmt)
        if name in ("ExifIFD","GPSIFD"):
            out[name] = struct.unpack(fmt+"I", e[8:12])[0]
    try: nextoff = struct.unpack(fmt+"I", buf[off:off+4])[0]
    except struct.error: pass
    return out, nextoff

def decode(typ, cnt, b, fmt):
    try:
        if typ == 2: return b.split(b"\x00")[0].decode("latin-1","replace")
        if typ == 3:
            v = struct.unpack(fmt+"H"*cnt, b[:2*cnt]); return v[0] if cnt==1 else v
        if typ == 4:
            v = struct.unpack(fmt+"I"*cnt, b[:4*cnt]); return v[0] if cnt==1 else v
        if typ in (5,10):
            vals = []
            for i in range(cnt):
                n,d = struct.unpack(fmt+("ii" if typ==10 else "II"), b[i*8:i*8+8]); vals.append((n,d))
            return vals[0] if cnt==1 else vals
        return b.hex()
    except struct.error:
        return None

def to_deg(rat, ref):
    try:
        d = rat[0][0]/rat[0][1]; m = rat[1][0]/rat[1][1]; s = rat[2][0]/rat[2][1]
        val = d + m/60 + s/3600
        if ref in ("S","W"): val = -val
        return round(val, 6)
    except Exception: return None

def jpeg_exif(data):
    if data[:2] != b"\xff\xd8": return None
    i = 2
    while i + 4 <= len(data):
        if data[i] != 0xFF: i += 1; continue
        marker = data[i+1]
        if marker == 0xFF: i += 1; continue          # fill byte
        if marker == 0xD9 or marker == 0xDA: break
        if marker in (0x01,) or 0xD0 <= marker <= 0xD7: i += 2; continue  # no length
        seglen = struct.unpack(">H", data[i+2:i+4])[0]
        if seglen < 2: break                          # corrupt segment
        seg = data[i+4:i+2+seglen]
        if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
            tiff = seg[6:]; base = 0
            if len(tiff) < 8 or tiff[:2] not in (b"II", b"MM"): return {"note": "corrupt EXIF header"}
            le = tiff[:2] == b"II"; fmt = "<" if le else ">"
            ifd0_off = struct.unpack(fmt+"I", tiff[4:8])[0]
            res = {}
            ifd0, _ = read_ifd(tiff, ifd0_off, base, le, TAGS); res.update(ifd0)
            if "ExifIFD" in ifd0:
                sub,_ = read_ifd(tiff, ifd0["ExifIFD"], base, le, TAGS); res.update(sub)
            if "GPSIFD" in ifd0:
                g,_ = read_ifd(tiff, ifd0["GPSIFD"], base, le, GPS)
                lat = to_deg(g.get("GPSLat"), g.get("GPSLatRef")) if g.get("GPSLat") else None
                lon = to_deg(g.get("GPSLon"), g.get("GPSLonRef")) if g.get("GPSLon") else None
                if lat is not None and lon is not None:
                    res["GPS"] = {"lat": lat, "lon": lon, "maps": f"https://maps.google.com/?q={lat},{lon}"}
            res.pop("ExifIFD", None); res.pop("GPSIFD", None)
            return res
        i += 2 + seglen
    return {}

def png_text_chunk(typ, body):
    """Decode a PNG tEXt / zTXt / iTXt chunk -> (key, value) or None."""
    key, sep, rest = body.partition(b"\x00")
    if not sep: return None
    k = key.decode("latin-1", "replace")
    if typ == b"tEXt":
        return k, rest.decode("latin-1", "replace")
    if typ == b"zTXt":
        if not rest: return None
        try: return k, zlib.decompress(rest[1:]).decode("latin-1", "replace")
        except zlib.error: return k, "(corrupt compressed text)"
    if typ == b"iTXt":
        # flag(1) method(1) language\0 translated-keyword\0 text(UTF-8)
        if len(rest) < 2: return None
        comp_flag = rest[0]; rest = rest[2:]
        _lang, _, rest = rest.partition(b"\x00")
        _tkey, _, text = rest.partition(b"\x00")
        if comp_flag == 1:
            try: text = zlib.decompress(text)
            except zlib.error: return k, "(corrupt compressed text)"
        return k, text.decode("utf-8", "replace")
    return None

def png_meta(data):
    if data[:8] != b"\x89PNG\r\n\x1a\n": return None
    out = {}; i = 8
    while i + 8 <= len(data):
        ln = struct.unpack(">I", data[i:i+4])[0]; typ = data[i+4:i+8]
        body = data[i+8:i+8+ln]
        if len(body) < ln:
            out["warning"] = "file is truncated"; break
        if typ in (b"tEXt", b"zTXt", b"iTXt"):
            kv = png_text_chunk(typ, body)
            if kv: out[kv[0]] = kv[1][:200]
        elif typ == b"IHDR" and len(body) >= 8:
            w,h = struct.unpack(">II", body[:8]); out["dimensions"] = f"{w}x{h}"
        elif typ == b"eXIf":
            out["note_exif"] = "PNG has an eXIf chunk"
        i += 12 + ln
        if typ == b"IEND": break
    return out

def pdf_meta(data):
    import re
    out = {}
    for key in ("Author","Creator","Producer","CreationDate","ModDate","Title"):
        m = re.search(rb"/%b\s*\(([^)]*)\)" % key.encode(), data)
        if m: out[key] = m.group(1).decode("latin-1","replace")
    return out

def scan(path, gps_only):
    try: data = open(path, "rb").read()
    except OSError as e: return {"file": path, "error": str(e)}
    ext = os.path.splitext(path)[1].lower()
    meta = None
    try:
        # sniff by magic bytes first so a mislabelled file still parses
        if data[:2] == b"\xff\xd8": meta = jpeg_exif(data)
        elif data[:8] == b"\x89PNG\r\n\x1a\n": meta = png_meta(data)
        elif data[:5] == b"%PDF-" or ext == ".pdf": meta = pdf_meta(data)
    except (struct.error, IndexError, ValueError, ZeroDivisionError) as e:
        return {"file": path, "error": f"corrupt or truncated file ({e.__class__.__name__})"}
    if meta is None: meta = {"note": "unsupported type"}
    if gps_only: meta = {"GPS": meta.get("GPS")} if isinstance(meta,dict) and meta.get("GPS") else {}
    return {"file": path, "meta": meta}

def main():
    ap = argparse.ArgumentParser(description="EXIF/metadata extractor for OSINT (authorized use only).")
    ap.add_argument("files", nargs="+")
    ap.add_argument("--gps-only", action="store_true")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"exifscrape {__version__}")
    a = ap.parse_args()
    results = [scan(f, a.gps_only) for f in a.files]
    if a.json: print(json.dumps(results, indent=2, default=str)); return
    for r in results:
        print(f"== {r['file']}")
        if r.get("error"): print(f"   error: {r['error']}"); continue
        m = r["meta"]
        if not m: print("   (no metadata / none matching)"); continue
        for k, v in m.items():
            if k == "GPS" and isinstance(v, dict):
                print(f"   GPS: {v['lat']}, {v['lon']}   {v['maps']}")
            else:
                print(f"   {k}: {v}")

if __name__ == "__main__":
    main()
