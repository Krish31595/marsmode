import json
import random

import pytest

from marsmode import (DelayedModel, DeepSpaceLink, OrbitalLink, PlanAheadAgent, PlanError, Task, bench,
                      fmt_duration, parse_plan, profiles, simulate_marsmode, simulate_react)
from marsmode.cli import main
from marsmode.links import C_KM_S, MARS_MAX_KM, MARS_MIN_KM, slant_range_km


def test_physics_light_delay():
    assert MARS_MIN_KM / C_KM_S / 60 == pytest.approx(3.04, abs=0.01)
    assert MARS_MAX_KM / C_KM_S / 60 == pytest.approx(22.3, abs=0.05)
    assert profiles()["moon"].nominal_rtt() == pytest.approx(2.61, abs=0.01)


def test_slant_range():
    assert slant_range_km(550, 90) == pytest.approx(550, abs=0.01)
    assert slant_range_km(550, 25) > 1000


def test_orbit_in_published_estimate_range():
    rtt = OrbitalLink().nominal_rtt()
    assert 0.03 < rtt < 0.1


def test_handoff_penalty_applies_only_across_boundary():
    link = OrbitalLink(jitter_s=0)
    rng = random.Random(0)
    assert link.rtt(14.99, rng) - link.rtt(1.0, rng) == pytest.approx(link.handoff_penalty_s)


def test_same_failures_both_strategies():
    task = Task(p_fail=0.5)
    link = DeepSpaceLink(name="x")
    r, m = simulate_react(task, link, 3), simulate_marsmode(task, link, 3)
    fr = [e.note for e in r.events if e.kind == "fail"]
    fm = [e.note for e in m.events if e.kind == "fail"]
    assert fr == fm


def test_react_trips_count():
    r = simulate_react(Task(steps=5, p_fail=0), DeepSpaceLink(), 0)
    assert r.round_trips == 6


def test_marsmode_wins_big_on_mars_and_small_on_orbit():
    rows = {r["link"]: r for r in bench(Task(), profiles(), runs=50)}
    assert rows["mars-far"]["react_s"] / rows["mars-far"]["marsmode_s"] > 5
    assert rows["orbit"]["react_s"] - rows["ground"]["react_s"] < 1.0


def test_fmt_duration():
    assert fmt_duration(0.044) == "44 ms"
    assert fmt_duration(2.6) == "2.6 s"
    assert fmt_duration(600) == "10.0 min"
    assert fmt_duration(29_000) == "8.1 h"


def test_parse_plan_extracts_json_and_defaults():
    plan = parse_plan('Sure! {"steps": [{"tool": "a"}], "answer": "ok"} thanks')
    assert plan["steps"][0] == {"tool": "a", "args": {}, "fallbacks": []}
    with pytest.raises(PlanError):
        parse_plan("no json here")
    with pytest.raises(PlanError):
        parse_plan('{"answer": "x"}')


def _model(replies):
    it = iter(replies)
    return lambda prompt: next(it)


def test_agent_uses_fallback_without_calling_model_again():
    plan = {"steps": [{"tool": "fetch", "args": {"url": "primary"},
                       "fallbacks": [{"tool": "fetch", "args": {"url": "mirror"}}]},
                      {"tool": "save", "args": {"x": 1}}], "answer": "done"}
    def fetch(url):
        if url == "primary":
            raise ConnectionError("down")
        return "data"
    model = DelayedModel(_model([json.dumps(plan)]), rtt_s=1200, sleep=lambda s: None)
    answer, trace = PlanAheadAgent(model, {"fetch": fetch, "save": lambda x: x}).run("get data")
    assert answer == "done"
    assert model.calls == 1 and trace.calls == 1
    assert [ok for _, ok, _ in trace.steps] == [False, True, True]


def test_agent_replans_when_fallbacks_exhausted():
    bad = {"steps": [{"tool": "boom"}], "answer": "no"}
    good = {"steps": [{"tool": "ok"}], "answer": "yes"}
    def boom():
        raise RuntimeError("x")
    seen = []
    def model(prompt):
        seen.append(prompt)
        return json.dumps(bad if len(seen) == 1 else good)
    answer, trace = PlanAheadAgent(model, {"boom": boom, "ok": lambda: 1}).run("t")
    assert answer == "yes" and trace.calls == 2
    assert "failed" in seen[1] and "REMAINING" in seen[1]


def test_agent_gives_up_after_max_replans():
    def boom():
        raise RuntimeError("x")
    model = lambda p: json.dumps({"steps": [{"tool": "boom"}]})
    with pytest.raises(RuntimeError):
        PlanAheadAgent(model, {"boom": boom}, max_replans=1).run("t")


def test_cli(capsys):
    assert main(["links"]) == 0
    assert "mars-far" in capsys.readouterr().out
    assert main(["bench", "--runs", "5", "--only", "orbit,mars-far"]) == 0
    out = capsys.readouterr().out
    assert "orbit" in out and "mars-far" in out and "ground" not in out
    assert main(["bench", "--runs", "5", "--json"]) == 0
    assert len(json.loads(capsys.readouterr().out)) == 6
