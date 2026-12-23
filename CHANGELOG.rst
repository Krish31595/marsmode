Changelog
=========

0.2.3 (2026-12-23)
------------------

* With a ``safe_plan`` set, ``SecureAgent`` now enters safe mode instead of
  raising when the link call fails (``link_failed:<ExceptionType>``) or a step
  still fails after the last replan (``replans_exhausted``). Without a
  ``safe_plan`` it raises as before.
* Both failures are recorded in the audit log.
* ``marsmode attack-demo`` has a jammed link attack.

0.2.2 (2026-12-23)
------------------

* Malformed messages can no longer crash the agent. In 0.2.1 and earlier, a
  message with a list as its ``key_id``, invalid Unicode or very deep nesting
  raised a raw Python error, with no key needed, and skipped safe mode.
* ``Verifier`` checks the type of every envelope field before use, and caps
  message size (``max_bytes``, 256 KiB) and nesting (``max_depth``, 32).
* Any unexpected error during verification is now a ``malformed`` rejection.
* A failed audit log write no longer stops a rejection or safe mode.
* ``marsmode attack-demo`` has a garbage message attack.
* Documented that requests sent home, including audit anchors, are not yet
  signed.

0.2.1 (2026-12-23)
------------------

Security fixes for Signed Plans.

* NaN and infinity are rejected in plan arguments, policy limits, envelope
  fields and all parsed JSON. In 0.2.0 a validly signed plan could use NaN to
  pass ``min`` and ``max`` limits, and a NaN sequence number wiped the replay
  counter, so recorded plans could be run again.
* ``seq`` must be an integer, and ``issued_at`` and ``expires_at`` must be
  finite numbers; anything else is rejected as ``malformed``.
* ``AuditLog`` takes an optional HMAC key. The keyed chain detects edits, even
  if the attacker rehashes the log.
* ``SecureAgent`` sends the log's entry count and head hash home with every
  request. Deletions are detected against the last anchor sent home, using
  ``MissionControl.check_log`` or ``AuditLog.check``.
* Corrected the documentation: an attacker with the audit key and the only copy
  of the log can still rewrite it.
* ``marsmode attack-demo`` has a non-finite numbers attack.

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
* ``AuditLog``: hash-chained flight recorder. It had no key and no anchors, so it
  missed rehashed edits and deleted tail entries (fixed in 0.2.1).
* ``marsmode attack-demo``, ``keygen``, ``sign`` and ``verify`` commands.

0.1.0 (2026-12-23)
------------------

* Latency profiles for Earth cloud, orbital data center, GEO, Moon and Mars.
* Discrete-event simulator comparing ReAct agents with plan-ahead agents.
* ``PlanAheadAgent`` for any LLM, with per-step fallbacks and bounded replanning.
* ``marsmode links`` and ``marsmode bench`` commands.
* Script to render the demo video.
