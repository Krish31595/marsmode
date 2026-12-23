Changelog
=========

0.2.0 (2026-12-23)
------------------

* Signed Plans: ``SecureAgent`` runs only plans in a valid signed envelope
  (HMAC-SHA256, or Ed25519 with the ``ed25519`` extra).
* Replay protection with sequence numbers that persist across restarts, plus
  plan expiry and clock-skew checks.
* Local ``Policy``: allowed tools and argument limits that cap even validly
  signed plans, fallbacks included.
* Tool output is returned to mission control only as fenced, quoted data.
* Safe mode: an on-board plan that runs when a plan is rejected.
* ``AuditLog``: hash-chained flight recorder that detects edits and deletions.
* ``marsmode attack-demo``, ``keygen``, ``sign`` and ``verify`` commands.

0.1.0 (2026-12-23)
------------------

* Latency profiles for Earth cloud, orbital data center, GEO, Moon and Mars.
* Discrete-event simulator comparing ReAct agents with plan-ahead agents.
* ``PlanAheadAgent`` for any LLM, with per-step fallbacks and bounded replanning.
* ``marsmode links`` and ``marsmode bench`` commands.
* Script to render the demo video.
