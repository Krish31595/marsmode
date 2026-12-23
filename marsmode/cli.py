"""``marsmode bench`` and ``marsmode links``."""

from __future__ import annotations

import argparse
import json

from . import __version__
from .links import fmt_duration, profiles
from .sim import Task, bench


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="marsmode", description="Simulate AI agents over orbital and deep-space links.")
    p.add_argument("--version", action="version", version=f"marsmode {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("links", help="list link profiles and their round-trip times")
    b = sub.add_parser("bench", help="compare ReAct and Mars Mode on every link")
    b.add_argument("--steps", type=int, default=8)
    b.add_argument("--p-fail", type=float, default=0.25)
    b.add_argument("--coverage", type=float, default=0.8)
    b.add_argument("--runs", type=int, default=200)
    b.add_argument("--only", help="comma-separated link names")
    b.add_argument("--json", action="store_true")
    args = p.parse_args(argv)

    links = profiles()
    if args.cmd == "links":
        for link in links.values():
            print(link.describe())
        return 0

    if args.only:
        links = {k: links[k] for k in args.only.split(",")}
    rows = bench(Task(steps=args.steps, p_fail=args.p_fail, coverage=args.coverage), links, args.runs)
    if args.json:
        print(json.dumps(rows, indent=2))
        return 0
    print(f"{'link':<10} {'round trip':>11} {'ReAct':>10} {'Mars Mode':>10} {'speedup':>8} {'trips':>11}")
    for r in rows:
        print(f"{r['link']:<10} {fmt_duration(r['rtt_s']):>11} {fmt_duration(r['react_s']):>10} "
              f"{fmt_duration(r['marsmode_s']):>10} {r['react_s'] / r['marsmode_s']:>7.1f}x "
              f"{r['react_trips']:>4.1f} -> {r['marsmode_trips']:.1f}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
