"""Image/video intelligence. Uploaded files only; no face recognition or person identification."""
import base64, hashlib, io, json, re, shutil, subprocess, time
from pathlib import Path
from PIL import ExifTags, Image
from .core import finding

Image.MAX_IMAGE_PIXELS = 50_000_000  # decompression-bomb guard
FORMATS = ["JPEG", "PNG", "GIF", "WEBP", "BMP", "TIFF"]  # no EPS/PDF/SVG: those can invoke Ghostscript or parsers we don't want
ML = "local-analysis (uploaded file)"
VTAGS = {"creation_time", "encoder", "make", "model", "software", "location", "com.apple.quicktime.make", "com.apple.quicktime.model",
         "com.apple.quicktime.software", "com.apple.quicktime.creationdate", "com.apple.quicktime.location.iso6709"}


class MediaError(Exception):
    pass


def _run(cmd, timeout):  # list args, never a shell
    try:
        return subprocess.run(cmd, capture_output=True, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        raise MediaError("processing tool timed out")
    except OSError:
        raise MediaError("processing tool unavailable")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for ch in iter(lambda: f.read(1 << 20), b""):
            h.update(ch)
    return h.hexdigest()


def dhash(im):
    px = im.convert("L").resize((9, 8)).tobytes()
    bits = 0
    for r in range(8):
        for c in range(8):
            bits = (bits << 1) | (px[r * 9 + c] > px[r * 9 + c + 1])
    return f"{bits:016x}"


def hamming(a, b):
    return bin(int(a, 16) ^ int(b, 16)).count("1")


def _open_image(path):
    with open(path, "rb") as fh:
        head = fh.read(16)
    is_img_magic = (
        head.startswith(b"\xff\xd8\xff")
        or head.startswith(b"\x89PNG\r\n\x1a\n")
        or head.startswith((b"GIF87a", b"GIF89a"))
        or (head[:4] == b"RIFF" and head[8:12] == b"WEBP")
        or head.startswith(b"BM")
        or head.startswith((b"II*\x00", b"MM\x00*"))
    )
    if not is_img_magic:
        raise MediaError("not a supported image (magic header mismatch)")
    try:
        with Image.open(path, formats=FORMATS) as im:
            im.verify()
        im = Image.open(path, formats=FORMATS)
        im.load()
        return im
    except (Image.DecompressionBombError, OSError, ValueError, SyntaxError):
        raise MediaError("not a supported image (JPEG, PNG, GIF, WEBP, BMP, TIFF)")


def _s(v):
    return (v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v)).strip("\x00 \t\r\n")[:200]


def _deg(v, ref):
    d, m, s = (float(x) for x in v)
    r = d + m / 60 + s / 3600
    return -r if ref in ("S", "W") else r


def exif_findings(im):
    ex, fs = im.getexif(), []
    sub = ex.get_ifd(0x8769)
    for tag, name, src in ((0x010F, "make", ex), (0x0110, "model", ex), (0x0131, "software", ex), (0x0132, "datetime", ex),
                           (0x8298, "copyright", ex), (0x9003, "datetime-original", sub), (0xA434, "lens-model", sub)):
        if (v := src.get(tag)) not in (None, ""):
            fs.append(finding("exif-" + name, _s(v), "Embedded EXIF", "", "exif", "Observed", "Medium", "Embedded metadata can be edited, stripped or stale", ML))
    gps = ex.get_ifd(0x8825)
    try:
        if 2 in gps and 4 in gps:
            lat, lon = _deg(gps[2], gps.get(1)), _deg(gps[4], gps.get(3))
            fs.append(finding("exif-gps", f"{lat:.6f}, {lon:.6f}", "Embedded EXIF", f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}", "exif",
                              "Observed", "Medium", "Shows what the file claims, not where it was verified to be taken; coordinates can be forged or stale", ML))
    except (TypeError, ValueError, ZeroDivisionError):
        pass
    return fs


def ocr_text(path):
    r = _run(["tesseract", str(path), "stdout", "-l", "eng"], 40)
    return re.sub(r"\s+", " ", r.stdout.decode("utf-8", "ignore")).strip()[:1500]


def _fps(s):
    try:
        a, _, b = s.partition("/")
        return f"{float(a) / float(b or 1):.3f}".rstrip("0").rstrip(".")
    except (ValueError, ZeroDivisionError):
        return s


def probe(path):
    r = _run(["ffprobe", "-v", "error", "-print_format", "json", "-show_format", "-show_streams", str(path)], 30)
    try:
        j = json.loads(r.stdout or b"{}")
    except ValueError:
        j = {}
    if r.returncode or not any(s.get("codec_type") == "video" for s in j.get("streams", [])):
        raise MediaError("not a readable video")
    return j


def probe_findings(j):
    f, fm = [], j.get("format", {})
    add = lambda t, v: f.append(finding("video-" + t, v, "ffprobe", "", "probe", "Observed", "High", "", ML))
    add("container", fm.get("format_name", "unknown"))
    if fm.get("duration"):
        add("duration", f"{float(fm['duration']):.2f} s")
    if fm.get("bit_rate"):
        add("bitrate", f"{int(fm['bit_rate']) // 1000} kb/s")
    for s in j.get("streams", []):
        if s.get("codec_type") == "video":
            add("codec", f"{s.get('codec_name')} {s.get('profile', '')} {s.get('pix_fmt', '')}".strip())
            add("resolution", f"{s.get('width')}×{s.get('height')}")
            add("fps", _fps(s.get("avg_frame_rate", "0/1")))
        elif s.get("codec_type") == "audio":
            add("audio", f"{s.get('codec_name')} {s.get('channels')} ch {s.get('sample_rate')} Hz")
    for src in [fm.get("tags", {})] + [s.get("tags", {}) for s in j.get("streams", [])]:
        for k, v in src.items():
            if k.lower() in VTAGS:
                f.append(finding("video-tag-" + k.lower().rsplit(".", 1)[-1], _s(v), "ffprobe container tags", "", "probe", "Observed", "Medium",
                                 "Embedded metadata can be edited, stripped or stale", ML))
    return f


def keyframes(path, duration, max_frames, tmp, scene_threshold=0.3):
    thresh = max(0.05, min(float(scene_threshold), 0.9))
    r = _run(["ffmpeg", "-hide_banner", "-nostdin", "-i", str(path), "-an", "-vf", f"select='gt(scene,{thresh:.2f})',showinfo", "-f", "null", "-"], 90)
    scenes = [float(x) for x in re.findall(r"pts_time:([0-9.]+)", r.stderr.decode("utf-8", "ignore"))]
    ts = [0.0] + scenes
    if len(ts) < 4 and duration > 0:  # few scene cuts: fall back to even sampling
        ts += [duration * (i + 0.5) / 8 for i in range(8)]
    ts = sorted({round(t, 2) for t in ts})[: max_frames * 2]
    kept, dup, end = [], 0, time.monotonic() + 120
    for i, t in enumerate(ts):
        if len(kept) >= max_frames or time.monotonic() > end:
            break
        out = tmp / f"f{i}.jpg"
        _run(["ffmpeg", "-hide_banner", "-nostdin", "-y", "-ss", f"{t:.3f}", "-i", str(path), "-frames:v", "1", "-vf", "scale=640:-2", "-q:v", "4", str(out)], 20)
        if not out.exists() or out.stat().st_size == 0:
            continue
        with Image.open(out) as im:
            h = dhash(im)
        if any(hamming(h, k[2]) <= 5 for k in kept):
            dup += 1
            continue
        kept.append((t, out, h))
    return kept, dup, len(scenes)


def _p(pv, pid, fn, skip, tool=None):
    if pid in skip:
        pv[pid] = {"status": "skipped"}
        return []
    if tool and not shutil.which(tool):
        pv[pid] = {"status": "not_configured", "detail": f"{tool} is not installed on the backend"}
        return []
    try:
        fs = fn()
    except MediaError as e:
        pv[pid] = {"status": "failed", "detail": str(e)}
        return []
    pv[pid] = {"status": "ok" if fs else "empty", "count": len(fs)}
    return fs


def build_contact_sheet(frame_paths, cols=4):
    """Build a single JPEG contact sheet from extracted keyframe files."""
    if not frame_paths:
        return None
    thumbs = []
    for p in frame_paths[:24]:
        with Image.open(p) as im:
            cp = im.copy()
        cp.thumbnail((240, 160))
        thumbs.append(cp.convert("RGB"))
    w = max(t.width for t in thumbs)
    h = max(t.height for t in thumbs)
    rows = (len(thumbs) + cols - 1) // cols
    sheet = Image.new("RGB", (w * min(cols, len(thumbs)), h * rows), (10, 15, 28))
    for idx, t in enumerate(thumbs):
        r, c = divmod(idx, cols)
        sheet.paste(t, (c * w, r * h))
    buf = io.BytesIO()
    sheet.save(buf, "JPEG", quality=75)
    return base64.b64encode(buf.getvalue()).decode()


def compare_dhashes(h1: str, h2: str) -> dict:
    dist = hamming(h1, h2)
    similarity = max(0, round((1 - dist / 64) * 100, 1))
    assessment = "near-identical" if dist <= 5 else ("visually similar" if dist <= 12 else "distinct")
    return {"hamming_distance": dist, "similarity_pct": similarity, "assessment": assessment}


def analyze(path: Path, ocr_on: bool, max_frames: int, skip: set, tmp: Path, scene_threshold: float = 0.3):
    pv, fs, frames, contact_sheet_b64 = {}, [], [], None
    fs += [finding("file-sha256", sha256_file(path), ML, "", "mhash", method=ML), finding("file-size", f"{path.stat().st_size} bytes", ML, "", "mhash", method=ML)]
    pv["mhash"] = {"status": "ok", "count": 2}
    try:
        im, kind = _open_image(path), "image"
    except MediaError:
        im, kind = None, "video"
    if kind == "image":
        fs += [finding("image-format", im.format, ML, "", "mhash", method=ML), finding("image-dimensions", f"{im.width}×{im.height}", ML, "", "mhash", method=ML),
               finding("image-dhash", dhash(im), ML, "", "mhash", "Observed", "High", "Perceptual hash: similar images have a small Hamming distance. Not an identifier of people", ML)]
        pv["mhash"]["count"] = len(fs)
        fs += _p(pv, "exif", lambda: exif_findings(im), skip)
        fs += _p(pv, "ocr", (lambda: [finding("image-ocr", t, "Tesseract OCR", "", "ocr", "Unverified", "Low", "OCR can misread text; verify against the image", ML)] if (t := ocr_text(path)) else []) if ocr_on else (lambda: []), skip if ocr_on else skip | {"ocr"}, "tesseract")
    else:
        if not shutil.which("ffprobe"):
            raise MediaError("not a supported image, and video tooling (ffprobe) is not installed")
        j = probe(path)
        dur = float(j.get("format", {}).get("duration") or 0)
        fs += _p(pv, "probe", lambda: probe_findings(j), skip, "ffprobe")
        box = {}

        def fr():
            kept, dup, sc = keyframes(path, dur, max_frames, tmp, scene_threshold=scene_threshold)
            box.update(k=kept)
            return [finding("video-keyframe", f"{t:.1f}s (dHash {h})", ML, "", "frames", "Observed", "High",
                            f"{sc} scene cuts detected; {dup} near-duplicate frames removed", ML) for t, _, h in kept]
        fs += _p(pv, "frames", fr, skip, "ffmpeg")
        kept_list = box.get("k", [])
        if kept_list:
            contact_sheet_b64 = build_contact_sheet([p for _, p, _ in kept_list])
        for t, p, h in kept_list:
            with Image.open(p) as fim:
                th = fim.copy()
            th.thumbnail((240, 240))
            buf = io.BytesIO()
            th.convert("RGB").save(buf, "JPEG", quality=70)
            frames.append({"t": round(t, 2), "dhash": h, "jpeg_b64": base64.b64encode(buf.getvalue()).decode(), "ocr": ""})

        def vo():
            out = []
            for idx, (t, p, _) in enumerate(kept_list[:12]):
                if x := ocr_text(p):
                    if idx < len(frames):
                        frames[idx]["ocr"] = x[:300]
                    out.append(finding("frame-ocr", f"{t:.1f}s: {x[:300]}", "Tesseract OCR", "", "ocr", "Unverified", "Low", "OCR can misread text; verify against the frame", ML))
            return out
        fs += _p(pv, "ocr", vo if ocr_on else (lambda: []), skip if ocr_on else skip | {"ocr"}, "tesseract")
    return {"kind": kind, "findings": fs, "providers": pv, "frames": frames, "contact_sheet_b64": contact_sheet_b64}
