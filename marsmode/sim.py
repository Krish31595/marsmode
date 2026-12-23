"""Discrete-event simulation of two agent strategies over a slow link.

* **ReAct** (what most agents do today): one model call per step, so every
  tool step waits a full round trip.
* **Mars Mode**: one call returns the whole plan plus contingencies for likely
  failures; tools run locally, and the agent only calls home again when a
  failure was not anticipated.

No real time passes: the clock is simulated, so a 22-minute Mars round trip
costs nothing to run.
"""

from __future__ import annotations

import random
from dataclasses import dataclass, field

from .links import Link


@dataclass
class Task:
    steps: int = 8                 # tool steps needed to finish
    p_fail: float = 0.25           # chance a step fails and needs a fix
    tool_s: float = 2.0            # local time to run one tool step
    model_s: float = 4.0           # model think time for one ReAct step
    plan_model_s: float = 12.0     # model think time for a full plan
    coverage: float = 0.8          # share of failures the plan's contingencies handle


@dataclass
class Event:
    t: float
    kind: str      # "send", "recv", "tool", "fail", "done"
    note: str = ""


@dataclass
class Result:
    strategy: str
    link: str
    total_s: float
    round_trips: int
    waiting_s: float
    events: list[Event] = field(default_factory=list)


def _call(t, link, think, rng, events, note):
    rtt = link.rtt(t, rng)
    events.append(Event(t, "send", note))
    t += rtt + think
    events.append(Event(t, "recv", note))
    return t, rtt


def simulate_react(task: Task, link: Link, seed: int = 0) -> Result:
    rng = random.Random(seed)
    fails = random.Random(seed + 1)
    t, trips, wait, ev = 0.0, 0, 0.0, []
    for i in range(task.steps):
        t, rtt = _call(t, link, task.model_s, rng, ev, f"step {i + 1}")
        trips += 1; wait += rtt
        t += task.tool_s; ev.append(Event(t, "tool", f"step {i + 1}"))
        if fails.random() < task.p_fail:
            ev.append(Event(t, "fail", f"step {i + 1}"))
            t, rtt = _call(t, link, task.model_s, rng, ev, f"fix {i + 1}")
            trips += 1; wait += rtt
            t += task.tool_s; ev.append(Event(t, "tool", f"fix {i + 1}"))
    t, rtt = _call(t, link, task.model_s, rng, ev, "final answer")
    trips += 1; wait += rtt
    ev.append(Event(t, "done"))
    return Result("react", link.name, t, trips, wait, ev)


def simulate_marsmode(task: Task, link: Link, seed: int = 0) -> Result:
    rng = random.Random(seed)
    fails = random.Random(seed + 1)      # same failures as the ReAct run
    cover = random.Random(seed + 2)
    t, trips, wait, ev = 0.0, 0, 0.0, []
    t, rtt = _call(t, link, task.plan_model_s, rng, ev, "full plan + contingencies")
    trips += 1; wait += rtt
    for i in range(task.steps):
        t += task.tool_s; ev.append(Event(t, "tool", f"step {i + 1}"))
        if fails.random() < task.p_fail:
            ev.append(Event(t, "fail", f"step {i + 1}"))
            if cover.random() < task.coverage:
                t += task.tool_s; ev.append(Event(t, "tool", f"contingency {i + 1}"))
            else:
                t, rtt = _call(t, link, task.plan_model_s * 0.5, rng, ev, f"replan from {i + 1}")
                trips += 1; wait += rtt
                t += task.tool_s; ev.append(Event(t, "tool", f"fix {i + 1}"))
    ev.append(Event(t, "done", "verified locally"))
    return Result("marsmode", link.name, t, trips, wait, ev)


def bench(task: Task, links: dict[str, Link], runs: int = 200) -> list[dict]:
    rows = []
    for name, link in links.items():
        r = [simulate_react(task, link, s) for s in range(runs)]
        m = [simulate_marsmode(task, link, s) for s in range(runs)]
        avg = lambda xs, a: sum(getattr(x, a) for x in xs) / len(xs)
        rows.append({
            "link": name,
            "rtt_s": link.nominal_rtt(),
            "react_s": avg(r, "total_s"),
            "marsmode_s": avg(m, "total_s"),
            "react_trips": avg(r, "round_trips"),
            "marsmode_trips": avg(m, "round_trips"),
            "react_wait_share": avg(r, "waiting_s") / avg(r, "total_s"),
        })
    return rows
