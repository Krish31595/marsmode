"""``marsmode bench`` and ``marsmode links``."""

from __future__ import annotations

import argparse
import json

from . import __version__
from .agent import strict_loads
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
    sub.add_parser("attack-demo", help="run every attack against a Signed Plans agent")
    k = sub.add_parser("keygen", help="create a signing key (JSON)")
    k.add_argument("--id", required=True, help="key id, e.g. earth-1")
    k.add_argument("--alg", choices=["hmac-sha256", "ed25519"], default="hmac-sha256")
    k.add_argument("--public-out", help="ed25519 only: also write the public key here")
    sg = sub.add_parser("sign", help="sign a plan JSON file")
    sg.add_argument("plan")
    sg.add_argument("--key", required=True)
    sg.add_argument("--seq", type=int, required=True)
    sg.add_argument("--ttl", type=float, default=3600)
    vf = sub.add_parser("verify", help="check a signed plan against keys and a policy")
    vf.add_argument("envelope")
    vf.add_argument("--key", action="append", required=True)
    vf.add_argument("--policy", required=True)
    vf.add_argument("--state", help="file that remembers the last accepted sequence number")
    args = p.parse_args(argv)

    if args.cmd == "attack-demo":
        from .attacks import main as demo
        return demo()
    if args.cmd in ("keygen", "sign", "verify"):
        return _crypto(args)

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


def _read_json(path):
    try:
        return strict_loads(_read_text(path))
    except ValueError as e:
        raise SystemExit(f"{path}: {e}") from e


def _read_text(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def _crypto(args) -> int:
    from .secure import HMACKey, PlanRejected, Policy, Verifier, load_key, sign_plan
    if args.cmd == "keygen":
        if args.alg == "ed25519":
            from .secure import Ed25519Key
            key = Ed25519Key.generate(args.id)
            if args.public_out:
                with open(args.public_out, "w", encoding="utf-8") as f:
                    json.dump(key.public().export(), f)
        else:
            key = HMACKey.generate(args.id)
        print(json.dumps(key.export()))
        return 0
    if args.cmd == "sign":
        env = sign_plan(_read_json(args.plan), load_key(_read_json(args.key)), args.seq, args.ttl)
        print(json.dumps(env, indent=2))
        return 0
    keys = [load_key(_read_json(k)) for k in args.key]
    v = Verifier(keys, Policy.from_dict(_read_json(args.policy)), state_path=args.state)
    try:
        plan = v.verify(_read_text(args.envelope))
    except PlanRejected as e:
        print(f"REJECTED {e.reason}: {e.detail}")
        return 2
    print(f"OK {len(plan['steps'])} step(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
