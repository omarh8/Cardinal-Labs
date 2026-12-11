#!/usr/bin/env python3
"""Render the narrated demo (./demo) as captioned social videos.

Produces a landscape 1920x1080 cut (X / LinkedIn / YouTube) and a vertical
1080x1920 cut (Shorts / Reels / TikTok / LinkedIn mobile), with burned-in
captions plus matching .srt caption files.

The demo runs on a virtual clock (no real waiting) and its terminal output is
drawn frame by frame with Pillow, so the result is deterministic and needs only
Python + Pillow + ffmpeg. Simulated lab data only; nothing touches a device.

Usage:
  python3 scripts/render_social_videos.py --out /path/to/dir [--only landscape|vertical]
"""
from __future__ import annotations

import argparse
import io
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import cardinal_demo  # noqa: E402

FPS = 30
MONO = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"
MONO_B = "/usr/share/fonts/truetype/dejavu/DejaVuSansMono-Bold.ttf"
SANS_CANDIDATES = [
    "/usr/share/fonts/truetype/sand-box/google/Inter/Inter-VariableFont_opsz,wght.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf",
]

# Catppuccin Mocha-ish palette
BG = (17, 17, 27)
TERM_BG = (30, 30, 46)
FG = (205, 214, 244)
DIM = (127, 132, 156)
COL = {
    "31": (243, 139, 168), "32": (166, 227, 161), "33": (249, 226, 175),
    "34": (137, 180, 250), "35": (203, 166, 247), "36": (137, 220, 235), "37": (205, 214, 244),
    "97": (255, 255, 255),
}
BGCOL = {"41": (210, 15, 57), "42": (64, 160, 43), "44": (30, 102, 245)}
ACCENT = (137, 220, 235)
RED = (243, 139, 168)

CAPTIONS = [
    # (timeline event, caption)
    ("start", "Did anything change on the PLC that nobody approved?"),
    ("baseline", "Week 0: the controller matches its approved golden baseline."),
    ("change", "A week later: one approved change, and two that nobody approved (simulated)."),
    ("detect", "Weekly C3 check: every drift is matched against the approved-change (MOC) log."),
    ("attest", "The result is sealed: Ed25519 AND post-quantum ML-DSA-65 signatures."),
    ("tamper", "Now someone tries to rewrite history."),
    ("tamper_forge", "Forge a PASS? Rejected."),
    ("tamper_strip", "Strip the post-quantum signature? Rejected."),
    ("tamper_input", "Quietly edit the evidence? Rejected."),
    ("summary", "2 unapproved changes caught. 3/3 tamper attempts rejected."),
]

FORMATS = {
    # cols: wrap width passed to the demo; pace: pause multiplier
    # The video opens on the terminal already typing (no still title card);
    # the hook question is the first burned-in caption.
    "landscape": dict(W=1920, H=1080, cols=74, pace=1.6, font=36, line=46,
                      term=(60, 110, 1860, 880), cap_box=(60, 900, 1860, 1050), cap_size=42,
                      title_size=112, sub_size=52, mono=None),
    # Vertical: terminal fills the frame; 32-column demo + 56px mono gives
    # ~1.5x larger text than v0.6.0 (38px). Captions sit over the repeated
    # "CARDINAL VERIFIER" header lines at the top of each beat.
    "vertical": dict(W=1080, H=1920, cols=32, pace=1.15, font=56, line=60,
                     term=(8, 8, 1072, 1856), cap_box=(24, 24, 1056, 250), cap_size=58,
                     title_size=78, sub_size=40, term_top=262, term_pad=22,
                     mono=("/usr/share/fonts/truetype/sand-box/google/Inconsolata/Inconsolata-VariableFont_wdth,wght.ttf",
                           [600, 100])),
}


def mono_fonts(fmt: dict):
    spec = fmt.get("mono")
    if not spec or not Path(spec[0]).exists():
        return ImageFont.truetype(MONO, fmt["font"]), ImageFont.truetype(MONO_B, fmt["font"])
    out = []
    for weight in (spec[1][0], 800):
        f = ImageFont.truetype(spec[0], fmt["font"])
        f.set_variation_by_axes([weight, spec[1][1]])
        out.append(f)
    return tuple(out)


def sans(size: int, weight: int = 700) -> ImageFont.FreeTypeFont:
    for p in SANS_CANDIDATES:
        if Path(p).exists():
            f = ImageFont.truetype(p, size)
            try:
                axes = f.get_variation_axes()
                vals = []
                for a in axes:
                    name = a.get("name", b"")
                    name = name.decode() if isinstance(name, bytes) else str(name)
                    if "eight" in name:
                        vals.append(weight)
                    elif "ptical" in name:
                        vals.append(min(max(size, a["minimum"]), a["maximum"]))
                    else:
                        vals.append(a["default"])
                f.set_variation_by_axes(vals)
            except Exception:
                pass
            return f
    return ImageFont.load_default()


# ── Capture the demo on a virtual clock ─────────────────────────────

class VirtualTime:
    def __init__(self):
        self.now = 0.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, s: float) -> None:
        self.now += max(0.0, s)


class Recorder(io.TextIOBase):
    def __init__(self, clock: VirtualTime):
        self.clock = clock
        self.chunks: list[tuple[float, str]] = []

    def write(self, s: str) -> int:
        self.chunks.append((self.clock.now, s))
        return len(s)

    def flush(self) -> None:
        pass


def capture(cols: int, pace: float):
    clock = VirtualTime()
    real_time = cardinal_demo.time
    cardinal_demo.time = clock  # type: ignore[assignment]
    try:
        rec = Recorder(clock)
        timeline: list = []
        result = cardinal_demo.run_demo(rec, color=True, pace=pace, width=cols,
                                        timeline=timeline, clear_steps=True)
    finally:
        cardinal_demo.time = real_time
    return rec.chunks, timeline, result


# ── Minimal terminal model (SGR colors, clear screen, newlines) ─────

TOKEN = re.compile(r"\x1b\[H\x1b\[2J|\x1b\[([0-9;]*)m|\n|[^\x1b\n]+")


class Term:
    def __init__(self):
        self.lines: list[list[tuple[str, tuple]]] = [[]]
        self.style: tuple = ()

    def feed(self, s: str) -> None:
        for m in TOKEN.finditer(s):
            tok = m.group(0)
            if tok.startswith("\x1b[H"):
                self.lines = [[]]
            elif tok == "\n":
                self.lines.append([])
            elif tok.startswith("\x1b["):
                codes = (m.group(1) or "0").split(";")
                self.style = () if codes == ["0"] else tuple(codes)
            else:
                self.lines[-1].append((tok, self.style))

    def snapshot(self):
        return [list(l) for l in self.lines]


def draw_term(img: Image.Image, lines, fmt: dict, fonts, cursor: bool) -> None:
    d = ImageDraw.Draw(img)
    x0, y0, x1, y1 = fmt["term"]
    d.rounded_rectangle((x0, y0, x1, y1), radius=22, fill=TERM_BG, outline=(49, 50, 68), width=2)
    for i, c in enumerate(((243, 139, 168), (249, 226, 175), (166, 227, 161))):
        d.ellipse((x0 + 24 + i * 30, y0 + 20, x0 + 42 + i * 30, y0 + 38), fill=c)
    reg, bold = fonts
    cw = reg.getlength("M")
    lh = fmt["line"]
    top = y0 + fmt.get("term_top", 62)
    max_rows = int((y1 - top - 16) // lh)
    rows = lines[-max_rows:]
    y = top
    for row in rows:
        x = x0 + fmt.get("term_pad", 30)
        for text, style in row:
            is_bold = "1" in style
            fg, bg = FG, None
            for code in style:
                if code in COL:
                    fg = COL[code]
                if code in BGCOL:
                    bg = BGCOL[code]
            if "2" in style:
                fg = DIM
            w = cw * len(text)
            if bg:
                d.rectangle((x, y - 4, x + w, y + lh - 10), fill=bg)
            d.text((x, y), text, font=bold if is_bold else reg, fill=fg)
            x += w
        y += lh
    if cursor:
        last = rows[-1] if rows else []
        cx = x0 + fmt.get("term_pad", 30) + cw * sum(len(t) for t, _ in last)
        cy = top + lh * (len(rows) - 1)
        d.rectangle((cx, cy, cx + cw * 0.9, cy + lh - 12), fill=(245, 224, 220))


def wrap_px(text: str, font, max_w: int) -> list[str]:
    words, lines, cur = text.split(), [], ""
    for w in words:
        trial = (cur + " " + w).strip()
        if font.getlength(trial) <= max_w or not cur:
            cur = trial
        else:
            lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def draw_caption(img: Image.Image, text: str, fmt: dict, font) -> None:
    if not text:
        return
    d = ImageDraw.Draw(img)
    x0, y0, x1, y1 = fmt["cap_box"]
    lines = wrap_px(text, font, (x1 - x0) - 60)
    asc, desc = font.getmetrics()
    lh = int((asc + desc) * 1.18)
    total = lh * len(lines)
    cy = y0 + max(0, ((y1 - y0) - total) // 2)
    pad_y = 18
    d.rounded_rectangle((x0, cy - pad_y, x1, cy + total + pad_y - 8), radius=18, fill=(0, 0, 0))
    for i, l in enumerate(lines):
        w = font.getlength(l)
        d.text(((x0 + x1 - w) / 2, cy + i * lh), l, font=font, fill=(255, 255, 255))


def draw_chrome(img: Image.Image, fmt: dict, name: str) -> None:
    d = ImageDraw.Draw(img)
    W = fmt["W"]
    if name == "vertical":
        # Terminal fills the frame; only a small "simulated" tag at the very bottom.
        tag = "SIMULATED LAB DATA · CARDINAL LABS"
        f3 = sans(28, 700)
        tw = f3.getlength(tag)
        d.rounded_rectangle(((W - tw) / 2 - 16, 1866, (W + tw) / 2 + 16, 1910), radius=8, fill=(154, 103, 0))
        d.text(((W - tw) / 2, 1870), tag, font=f3, fill=(255, 255, 255))
    else:
        f1, f2 = sans(40, 800), sans(28, 500)
        d.text((60, 40), "CARDINAL LABS", font=f1, fill=ACCENT)
        d.text((60 + f1.getlength("CARDINAL LABS") + 24, 52), "Open-source OT/ICS verifier · demo",
               font=f2, fill=DIM)
        tag = "SIMULATED LAB DATA"
        f3 = sans(24, 700)
        tw = f3.getlength(tag)
        d.rounded_rectangle((1860 - tw - 32, 40, 1860, 84), radius=8, fill=(154, 103, 0))
        d.text((1860 - tw - 16, 47), tag, font=f3, fill=(255, 255, 255))


def card(fmt: dict, lines: list[tuple[str, int, int, tuple]]) -> Image.Image:
    W, H = fmt["W"], fmt["H"]
    img = Image.new("RGB", (W, H), BG)
    d = ImageDraw.Draw(img)
    blocks = []
    for text, size, weight, color in lines:
        f = sans(size, weight)
        wrapped = wrap_px(text, f, int(W * 0.84)) if text else [""]
        asc, desc = f.getmetrics()
        for w in wrapped:
            blocks.append((w, f, color, int((asc + desc) * 1.25)))
    total = sum(b[3] for b in blocks)
    y = (H - total) / 2
    for text, f, color, lh in blocks:
        d.text(((W - f.getlength(text)) / 2, y), text, font=f, fill=color)
        y += lh
    return img


def srt_time(t: float) -> str:
    ms = int(round(t * 1000))
    h, ms = divmod(ms, 3600000)
    m, ms = divmod(ms, 60000)
    s, ms = divmod(ms, 1000)
    return f"{h:02}:{m:02}:{s:02},{ms:03}"


def render(name: str, out_dir: Path) -> dict:
    fmt = FORMATS[name]
    chunks, timeline, result = capture(fmt["cols"], fmt["pace"])
    marks = {e["event"]: e["t"] for e in timeline}
    demo_end = marks["end"]
    reg, bold = mono_fonts(fmt)
    cap_font = sans(fmt["cap_size"], 700)

    TYPE, HOLD, END = 1.2, 1.0, 3.6
    t_demo0 = TYPE  # typing starts at 0:00
    total = t_demo0 + demo_end + HOLD + END
    n_frames = int(round(total * FPS))

    end = card(fmt, [
        ("Catch unapproved changes.", fmt["sub_size"] + 14, 800, FG),
        ("Prove the record wasn't rewritten.", fmt["sub_size"] + 14, 800, FG),
        ("", 30, 400, FG),
        ("Post-quantum-ready attestations for OT/ICS", fmt["sub_size"] - 4, 500, ACCENT),
        ("", 24, 400, FG),
        ("github.com/omarh8/Cardinal-Labs", fmt["sub_size"], 700, (255, 255, 255)),
        ("", 24, 400, FG),
        ("Cardinal Labs · Apache-2.0 · defense-only, read-only", fmt["sub_size"] - 12, 500, DIM),
        ("Simulated lab data. Not a claim that any site is secure.", fmt["sub_size"] - 12, 500, DIM),
    ])

    cap_times = [(marks[e], c) for e, c in CAPTIONS if e in marks]

    def caption_at(td: float) -> str:
        cur = ""
        for t, c in cap_times:
            if td >= t:
                cur = c
        return cur

    tmp = Path(tempfile.mkdtemp(prefix=f"render_{name}_"))
    frames_dir = tmp / "f"
    frames_dir.mkdir()
    term = Term()
    prompt = "$ ./demo"
    ci = 0
    cache: dict = {}
    concat = []
    last_key, last_file, run = None, None, 0

    def emit(key, make):
        nonlocal last_key, last_file, run
        if key == last_key:
            run += 1
            return
        if last_key is not None:
            concat.append((last_file, run))
        if key not in cache:
            p = frames_dir / f"{len(cache):05}.png"
            make().save(p, compress_level=1)
            cache[key] = p
        last_key, last_file, run = key, cache[key], 1

    for i in range(n_frames):
        t = i / FPS
        if t >= t_demo0 + demo_end + HOLD:
            emit(("end",), lambda: end)
            continue
        if t < t_demo0:
            k = min(len(prompt), 1 + int(t / 0.11))
            lines = [[(prompt[:k], ())]]
            cap = caption_at(0.0)
            key = ("type", k, cap)
        else:
            td = t - t_demo0
            while ci < len(chunks) and chunks[ci][0] <= td:
                term.feed(chunks[ci][1])
                ci += 1
            lines = term.snapshot()
            cap = caption_at(td)
            key = ("demo", ci, cap)

        def make(lines=lines, cap=cap):
            img = Image.new("RGB", (fmt["W"], fmt["H"]), BG)
            draw_chrome(img, fmt, name)
            draw_term(img, lines, fmt, (reg, bold), cursor=True)
            draw_caption(img, cap, fmt, cap_font)
            return img
        emit(key, make)
    concat.append((last_file, run))

    lst = tmp / "concat.txt"
    with lst.open("w") as fh:
        for p, n in concat:
            fh.write(f"file '{p}'\nduration {n / FPS:.6f}\n")
        fh.write(f"file '{concat[-1][0]}'\n")
    out_mp4 = out_dir / f"cardinal-demo-{name}-{fmt['W']}x{fmt['H']}.mp4"
    subprocess.run([
        "ffmpeg", "-v", "error", "-y", "-f", "concat", "-safe", "0", "-i", str(lst),
        "-f", "lavfi", "-i", "anullsrc=channel_layout=stereo:sample_rate=48000",
        "-vf", f"fps={FPS},format=yuv420p", "-c:v", "libx264", "-preset", "medium",
        "-crf", "18", "-profile:v", "high", "-c:a", "aac", "-b:a", "64k", "-shortest",
        "-t", f"{total:.3f}", "-movflags", "+faststart", str(out_mp4),
    ], check=True)

    # Caption file (same text as the burned-in captions, for platform CC upload)
    shifted = [(t + t_demo0 if t > 0 else 0.0, c) for t, c in cap_times]
    entries = []
    for j, (t, c) in enumerate(shifted):
        stop = shifted[j + 1][0] if j + 1 < len(shifted) else t_demo0 + demo_end + HOLD
        entries.append((t, stop, c))
    entries.append((t_demo0 + demo_end + HOLD, total,
                    "Open-source, post-quantum-ready verifier: github.com/omarh8/Cardinal-Labs. Simulated lab data."))
    srt = out_dir / f"cardinal-demo-{name}.srt"
    srt.write_text("".join(f"{k + 1}\n{srt_time(a)} --> {srt_time(b)}\n{c}\n\n"
                           for k, (a, b, c) in enumerate(entries)))
    shutil.rmtree(tmp, ignore_errors=True)
    return {"video": str(out_mp4), "srt": str(srt), "duration": round(total, 2),
            "unique_frames": len(cache), "c3": result["c3_verdict"],
            "tamper_rejected": sum(1 for t in result["tamper"] if not t["accepted"])}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", default=str(ROOT / "social-videos"))
    ap.add_argument("--only", choices=sorted(FORMATS), default=None)
    args = ap.parse_args()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for name in ([args.only] if args.only else list(FORMATS)):
        print(json.dumps({name: render(name, out)}))
    return 0


if __name__ == "__main__":
    sys.exit(main())
