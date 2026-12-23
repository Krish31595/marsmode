"""A real plan-ahead agent you can point at any LLM.

``PlanAheadAgent`` asks the model once for a JSON plan whose steps carry
fallbacks, runs the steps locally with your tools, and only goes back to the
model when every fallback for a step has failed. Over a slow link that turns
N round trips into one or two.
"""

from __future__ import annotations

import json
import math
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable

Model = Callable[[str], str]
Tool = Callable[..., Any]

PLAN_PROMPT = """You are planning for an agent on a very slow link: every message to you takes minutes.
Return ONLY JSON: {{"steps": [{{"tool": str, "args": object, "fallbacks": [{{"tool": str, "args": object}}]}}], "answer": str}}
Plan every step now. For each step add fallbacks for its likely failures so the agent never has to ask you again.
Available tools: {tools}
Task: {task}
{context}"""


class PlanError(ValueError):
    pass


def _reject_constant(name: str):
    raise ValueError(f"non-finite number in JSON: {name}")


def _finite_float(text: str) -> float:
    value = float(text)
    if not math.isfinite(value):  # e.g. 1e999, which overflows to infinity
        raise ValueError(f"non-finite number in JSON: {text}")
    return value


def strict_loads(text: str | bytes) -> Any:
    """``json.loads`` that raises ValueError on NaN, Infinity and overflowing floats."""
    return json.loads(text, parse_constant=_reject_constant, parse_float=_finite_float)


def parse_plan(text: str) -> dict:
    m = re.search(r"\{.*\}", text, re.S)
    if not m:
        raise PlanError("model reply contained no JSON object")
    try:
        plan = strict_loads(m.group(0))
    except ValueError as e:
        raise PlanError(f"bad JSON from model: {e}") from e
    if not isinstance(plan.get("steps"), list):
        raise PlanError("plan has no 'steps' list")
    for s in plan["steps"]:
        if not isinstance(s, dict) or "tool" not in s:
            raise PlanError(f"bad step: {s!r}")
        s.setdefault("args", {})
        s.setdefault("fallbacks", [])
    return plan


@dataclass
class Trace:
    calls: int = 0
    steps: list = field(default_factory=list)


class PlanAheadAgent:
    def __init__(self, model: Model, tools: dict[str, Tool], max_replans: int = 2):
        self.model, self.tools, self.max_replans = model, tools, max_replans

    def _ask(self, task: str, context: str, trace: Trace) -> dict:
        trace.calls += 1
        prompt = PLAN_PROMPT.format(tools=", ".join(sorted(self.tools)), task=task, context=context)
        return parse_plan(self.model(prompt))

    def _try(self, step: dict) -> tuple[bool, Any]:
        tool = self.tools.get(step["tool"])
        if tool is None:
            return False, f"unknown tool {step['tool']!r}"
        try:
            return True, tool(**step.get("args", {}))
        except Exception as e:  # tool failures are data for the next attempt
            return False, f"{type(e).__name__}: {e}"

    def run(self, task: str) -> tuple[str, Trace]:
        trace, context = Trace(), ""
        plan = self._ask(task, context, trace)
        i = 0
        while i < len(plan["steps"]):
            step = plan["steps"][i]
            for attempt in [step, *step["fallbacks"]]:
                ok, out = self._try(attempt)
                trace.steps.append((attempt["tool"], ok, out))
                if ok:
                    break
            else:
                if trace.calls > self.max_replans:
                    raise RuntimeError(f"step {i + 1} failed after {self.max_replans} replans: {out}")
                done = [s for s in trace.steps if s[1]]
                context = f"Already done: {done}\nStep {i + 1} ({step['tool']}) failed: {out}\nPlan the REMAINING work only."
                plan = self._ask(task, context, trace)
                i = 0
                continue
            i += 1
        return plan.get("answer", ""), trace


class DelayedModel:
    """Wrap a model so each call pays a link's round trip (for local testing)."""

    def __init__(self, model: Model, rtt_s: float, sleep: Callable[[float], None] = time.sleep):
        self.model, self.rtt_s, self.sleep = model, rtt_s, sleep
        self.calls = 0

    def __call__(self, prompt: str) -> str:
        self.calls += 1
        self.sleep(self.rtt_s)
        return self.model(prompt)
