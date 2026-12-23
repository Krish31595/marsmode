"""Render the 1080x1080 race video for social posts.

Usage: python scripts/render_demo.py out.mp4
Needs: pip install cairocffi, and ffmpeg on PATH.
"""

import subprocess
import sys

import cairocffi as cairo

from marsmode import Task, bench, fmt_duration, profiles, simulate_marsmode, simulate_react

W = H = 1080
FPS = 30
INTRO, RACE, OUTRO = 2.5, 14.0, 5.0
BG = (0.043, 0.051, 0.071)
FG = (0.95, 0.95, 0.97)
DIM = (0.55, 0.58, 0.65)
MARS = (0.886, 0.384, 0.169)
EARTH = (0.231, 0.510, 0.965)
GOOD = (0.22, 0.80, 0.48)
BAD = (0.94, 0.33, 0.33)
FONT = "Fira Sans"

link = profiles()["mars-far"]
task = Task()
SEED = 20  # a typical run: ReAct at its 8.2 h average, Mars Mode needing one replan
react = simulate_react(task, link, SEED)
mars = simulate_marsmode(task, link, SEED)
RTT = link.nominal_rtt()
T_END = react.total_s * 1.04
rows = {r["link"]: r for r in bench(task, profiles(), runs=200)}


def text(ctx, s, x, y, size, color=FG, weight=cairo.FONT_WEIGHT_NORMAL, align="left", alpha=1.0):
    ctx.select_font_face(FONT, cairo.FONT_SLANT_NORMAL, weight)
    ctx.set_font_size(size)
    adv = ctx.text_extents(s)[4]
    if align == "center":
        x -= adv / 2
    elif align == "right":
        x -= adv
    ctx.set_source_rgba(*color, alpha)
    ctx.move_to(x, y)
    ctx.show_text(s)


def circle(ctx, x, y, r, color, alpha=1.0):
    ctx.set_source_rgba(*color, alpha)
    ctx.arc(x, y, r, 0, 6.2832)
    ctx.fill()


def packets(result, t):
    """Yield (progress 0..1 from agent to model, outbound?) for packets in flight at sim time t."""
    sends = [e.t for e in result.events if e.kind == "send"]
    recvs = [e.t for e in result.events if e.kind == "recv"]
    for s, r in zip(sends, recvs):
        if s <= t <= s + RTT / 2:
            yield (t - s) / (RTT / 2), True
        elif r - RTT / 2 <= t <= r:
            yield 1 - (t - (r - RTT / 2)) / (RTT / 2), False


def lane(ctx, y0, label, sub, result, t, color):
    x0, x1 = 170, 910
    text(ctx, label, 80, y0 - 62, 38, FG, cairo.FONT_WEIGHT_BOLD)
    text(ctx, sub, 80, y0 - 24, 26, DIM)
    ctx.set_source_rgba(*DIM, 0.35)
    ctx.set_line_width(3)
    ctx.set_dash([10, 12])
    ctx.move_to(x0, y0 + 80); ctx.line_to(x1, y0 + 80); ctx.stroke()
    ctx.set_dash([])
    circle(ctx, x0, y0 + 80, 34, MARS)
    circle(ctx, x1, y0 + 80, 34, EARTH)
    text(ctx, "agent on Mars", x0, y0 + 150, 22, DIM, align="center")
    text(ctx, "model on Earth", x1, y0 + 150, 22, DIM, align="center")
    for p, out in packets(result, t):
        x = x0 + (x1 - x0) * p
        circle(ctx, x, y0 + 80, 16, FG if out else color, 0.25)
        circle(ctx, x, y0 + 80, 9, FG if out else color)
    for e in result.events:
        if e.kind in ("tool", "fail") and 0 <= t - e.t < 0.03 * T_END:
            a = 1 - (t - e.t) / (0.03 * T_END)
            circle(ctx, x0, y0 + 80, 34 + 22 * (1 - a), BAD if e.kind == "fail" else GOOD, 0.5 * a)
    trips = sum(1 for e in result.events if e.kind == "send" and e.t <= t)
    done = t >= result.total_s
    shown = min(t, result.total_s)
    text(ctx, fmt_clock(shown), 1000, y0 - 62, 38, GOOD if done else FG, cairo.FONT_WEIGHT_BOLD, "right")
    text(ctx, ("DONE  ·  " if done else "") + f"{trips} round trips", 1000, y0 - 24, 26, GOOD if done else DIM, align="right")


def fmt_clock(s):
    h, m = int(s // 3600), int(s % 3600 // 60)
    return f"{h}h {m:02d}m" if h else f"{m} min"


def frame_intro(ctx, k):
    a = min(1, k / 0.6)
    text(ctx, "Every AI agent breaks on Mars.", W / 2, 470, 64, FG, cairo.FONT_WEIGHT_BOLD, "center", a)
    text(ctx, "Light takes up to 22 minutes each way.", W / 2, 550, 38, MARS, align="center", alpha=a)
    text(ctx, "Same 8-step task, same failures. Two agents.", W / 2, 620, 30, DIM, align="center", alpha=a)


def frame_race(ctx, k):
    t = T_END * min(1, k / (RACE - 1.0))
    text(ctx, "Model 22 light-minutes away", W / 2, 90, 34, MARS, cairo.FONT_WEIGHT_BOLD, "center")
    lane(ctx, 260, "Today's agents (ReAct)", "one model call per step", react, t, BAD)
    lane(ctx, 650, "Mars Mode", "plan once + local fallbacks", mars, t, GOOD)
    ctx.set_source_rgba(*DIM, 0.3)
    ctx.rectangle(80, 1000, 920, 6); ctx.fill()
    ctx.set_source_rgba(*MARS, 1)
    ctx.rectangle(80, 1000, 920 * t / T_END, 6); ctx.fill()


def frame_outro(ctx, k):
    a = min(1, k / 0.5)
    sp = rows["mars-far"]["react_s"] / rows["mars-far"]["marsmode_s"]
    text(ctx, f"{sp:.0f}x faster on Mars.", W / 2, 200, 72, GOOD, cairo.FONT_WEIGHT_BOLD, "center", a)
    text(ctx, "Same task, simulated per link (avg of 200 runs):", W / 2, 270, 30, DIM, align="center", alpha=a)
    y = 360
    cols = [100, 520, 730, 960]
    for c, h in zip(cols, ["link", "round trip", "ReAct", "Mars Mode"]):
        text(ctx, h, c, y, 28, DIM, align="left" if c == 100 else "right", alpha=a)
    labels = {"ground": "Earth cloud", "orbit": "Orbital DC", "moon": "Moon", "mars-far": "Mars (far)"}
    for name, lab in labels.items():
        y += 70
        r = rows[name]
        text(ctx, lab, 100, y, 34, FG, alpha=a)
        text(ctx, fmt_duration(r["rtt_s"]), 520, y, 34, FG, align="right", alpha=a)
        text(ctx, fmt_duration(r["react_s"]), 730, y, 34, BAD if name.startswith("mars") else FG, align="right", alpha=a)
        text(ctx, fmt_duration(r["marsmode_s"]), 960, y, 34, GOOD, cairo.FONT_WEIGHT_BOLD, "right", a)
    text(ctx, "In orbit, latency barely matters. On Mars, it's everything.", W / 2, 790, 32, FG, align="center", alpha=a)
    text(ctx, "github.com/Krish31595/marsmode", W / 2, 900, 40, MARS, cairo.FONT_WEIGHT_BOLD, "center", a)
    text(ctx, "open source · MIT", W / 2, 955, 26, DIM, align="center", alpha=a)


def main(out):
    surf = cairo.ImageSurface(cairo.FORMAT_RGB24, W, H)
    ff = subprocess.Popen(["ffmpeg", "-y", "-loglevel", "error", "-f", "rawvideo", "-pix_fmt", "bgra",
                           "-s", f"{W}x{H}", "-r", str(FPS), "-i", "-", "-c:v", "libx264", "-preset", "veryfast",
                           "-crf", "20", "-pix_fmt", "yuv420p", "-movflags", "+faststart", out], stdin=subprocess.PIPE)
    total = int((INTRO + RACE + OUTRO) * FPS)
    for i in range(total):
        s = i / FPS
        ctx = cairo.Context(surf)
        ctx.set_source_rgb(*BG); ctx.paint()
        if s < INTRO:
            frame_intro(ctx, s)
        elif s < INTRO + RACE:
            frame_race(ctx, s - INTRO)
        else:
            frame_outro(ctx, s - INTRO - RACE)
        surf.flush()
        ff.stdin.write(bytes(surf.get_data()))
    ff.stdin.close()
    ff.wait()


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "marsmode-demo.mp4")
