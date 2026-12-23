Mars Mode: AI agents that keep working when the model is minutes away
======================================================================

.. image:: https://github.com/Krish31595/marsmode/actions/workflows/test.yml/badge.svg
   :target: https://github.com/Krish31595/marsmode/actions/workflows/test.yml
   :alt: tests

.. image:: https://img.shields.io/badge/python-3.10%2B-blue
   :alt: Python 3.10+

.. image:: https://img.shields.io/badge/license-MIT-green
   :alt: MIT license

Today's AI agents call the model once per step and wait for the answer. That
is fine when the model is 40 ms away. It falls apart when the model is in
orbit with a flaky link, on the Moon (2.6 s), or on the other side of a
Mars link (6 to 45 minutes per round trip).

**Mars Mode** is three things:

1. **A latency simulator** for agents talking to models on Earth, in orbital
   data centers, in GEO, on the Moon and on Mars, built from speed-of-light
   physics plus clearly labelled assumptions.
2. **A plan-ahead agent** (``PlanAheadAgent``) that asks the model once for
   the whole plan with fallbacks for each step, runs the steps locally, and
   only calls home when every fallback has failed.
3. **Signed Plans** (``SecureAgent``): zero-trust delivery, so a hijacked or
   spoofed link cannot command the agent.

Results
-------

An 8-step task where each step has a 25% chance of failing. Same failures
for both agents, averaged over 200 runs (``marsmode bench``):

===============  ===========  ========  =========  =======  ============
Link             Round trip   ReAct     Mars Mode  Speedup  Model calls
===============  ===========  ========  =========  =======  ============
Earth cloud      44 ms        64.8 s    34.4 s     1.9x     11.0 to 1.4
Orbital DC       63 ms        65.0 s    34.4 s     1.9x     11.0 to 1.4
GEO              269 ms       67.2 s    34.7 s     1.9x     11.0 to 1.4
Moon             2.6 s        93.1 s    37.9 s     2.5x     11.0 to 1.4
Mars (nearest)   6.1 min      68.1 min  8.9 min    7.6x     11.0 to 1.4
Mars (farthest)  44.6 min     8.2 h     61.9 min   8.0x     11.0 to 1.4
===============  ===========  ========  =========  =======  ============

Two findings:

* **For an orbital data center, link latency barely matters to agents.** It
  adds about 0.2 s to a 65 s task. Model think time dominates. (The 1.9x
  there comes from making fewer model calls, not from the link.)
* **On the Moon and Mars, round trips are the whole problem.** Cutting 11
  round trips to about 1.4 turns an 8-hour task into about an hour.

Quick start
-----------

::

   pip install git+https://github.com/Krish31595/marsmode
   marsmode links                 # round-trip time for every profile
   marsmode bench                 # the table above
   marsmode bench --steps 20 --p-fail 0.4 --only orbit,moon,mars-far

No dependencies beyond the Python standard library.

Use the agent with any model
----------------------------

``PlanAheadAgent`` takes any ``prompt -> text`` function (OpenAI, Anthropic,
Grok, a local model) and a dict of tools:

.. code-block:: python

   from marsmode import PlanAheadAgent

   def model(prompt: str) -> str:
       ...  # call your LLM, return its text

   tools = {
       "fetch": lambda url: download(url),
       "save": lambda path, data: write(path, data),
   }

   answer, trace = PlanAheadAgent(model, tools, max_replans=2).run("Mirror today's telemetry to disk")
   print(answer, trace.calls)   # usually 1 model call

The model is asked for JSON like this, with fallbacks for likely failures:

.. code-block:: json

   {"steps": [{"tool": "fetch", "args": {"url": "primary"},
               "fallbacks": [{"tool": "fetch", "args": {"url": "mirror"}}]}],
    "answer": "Telemetry saved."}

To feel the delay locally, wrap your model:
``DelayedModel(model, rtt_s=2.6)`` makes every call pay a Moon round trip.

Signed Plans: zero trust for autonomous agents
----------------------------------------------

An agent that runs a plan on its own for hours, 22 light-minutes from
anyone who could stop it, has to assume the link can be hijacked. Satellite
networks have been: in 2022 attackers reached Viasat's KA-SAT management
network through a misconfigured VPN and pushed a wiper to modems across
Europe. Over a slow link, the agent's plan is that channel.

Before running a single step, ``SecureAgent`` checks:

=====================  =====================================================
Check                  Stops
=====================  =====================================================
Signature              Plans altered in transit, or signed by anyone else
Sequence number        Replays of recorded genuine plans (survives reboots)
Expiry                 Plans held back and delivered late
Local policy           Tools, and argument limits, the owner never allowed,
                       even in a validly signed plan from a leaked key
Finite numbers         NaN and infinity, which would slip past every limit
Shape and size         Garbage, oversized or deeply nested messages meant to
                       crash the agent
Data fence             Tool output (sensor text, web pages) becoming a
                       command: it only goes home as quoted data
=====================  =====================================================

When a plan is rejected, nothing from it runs. With a ``safe_plan`` the
agent instead runs a pre-approved plan stored on board (stop, hold
position, beacon), the way spacecraft enter safe mode.

With a ``safe_plan`` set, the agent fails safe on rejected plans, link failures and exhausted replans.

Every decision is written to a hash-chained flight recorder (``AuditLog``):

* With an audit key, the chain detects edits. Without one, anyone who can
  write the log can edit it and rehash it.
* Deletions are detected against the last anchor sent home. The anchor is the
  log's entry count and head hash, and it goes out with every request.
  Entries written after the last anchor can still be deleted unnoticed.
* An attacker with the audit key and the only copy of the log can still
  rewrite it.

See every attack fail::

   marsmode attack-demo

::

   Genuine plan        RAN
   Tampered            BLOCKED (bad_signature)
   Replay              BLOCKED (replayed)
   Delayed             BLOCKED (expired)
   Forged              BLOCKED (bad_signature)
   Unsigned            BLOCKED (unsigned)
   Prompt injection    IGNORED (sent home as quoted data)
   Leaked key          BLOCKED by local rules + SAFE MODE (arg_over_limit)
   Non-finite numbers  BLOCKED (malformed)
   Garbage message     BLOCKED + SAFE MODE (malformed)
   Jammed link         SAFE MODE (link_failed:ConnectionError)
   Log tampering       DETECTED (chain breaks at entry 0)

   11/11 attacks stopped. Dangerous commands executed: 0.

Use it in code:

.. code-block:: python

   from marsmode import AuditLog, HMACKey, MissionControl, Policy, SecureAgent, Verifier

   key = HMACKey.generate("earth-1")          # or Ed25519Key (pip install "marsmode[ed25519]")
   policy = Policy.from_dict({
       "tools": {"drive": {"max": {"meters": 50}, "min": {"meters": 0}, "args": ["meters"]},
                 "photo": {"args": []}, "hold": {"args": []}},
   })

   audit_key = HMACKey.generate("audit-1")     # keep a copy at mission control
   audit = AuditLog("flight.jsonl", key=audit_key)

   earth = MissionControl(model, key)          # signs every plan it sends
   rover = SecureAgent(
       link=earth,                              # in real life: the radio link
       tools=tools,
       verifier=Verifier([key], policy, state_path="seq.json", audit=audit),
       safe_plan={"steps": [{"tool": "hold"}], "answer": "SAFE MODE"},
   )
   answer, trace = rover.run("Take a photo 20 m north")

   intact, where = earth.check_log(audit.entries, audit_key)  # chain + anchors

From the command line::

   marsmode keygen --id earth-1 > earth.key            # HMAC-SHA256
   marsmode keygen --id earth-1 --alg ed25519 --public-out rover.pub > earth.key
   marsmode sign plan.json --key earth.key --seq 7 --ttl 3600 > plan.signed.json
   marsmode verify plan.signed.json --key rover.pub --policy policy.json --state seq.json

With Ed25519 the rover holds only the public key, so capturing the rover
does not let anyone sign plans.

What Signed Plans does not do:

* It does not encrypt plans. Add TLS or a link-layer cipher for
  confidentiality.
* It cannot stop a stolen key from sending plans that stay inside your
  policy. Keep policies tight and rotate keys with ``Verifier.revoke``.
* It does not yet sign requests sent home, including audit anchors, so
  someone controlling the link can alter them. Signing them is planned for
  0.3.

The latency model
-----------------

Exact physics:

* Speed of light in vacuum, and about 1.47x slower in fibre.
* Earth-Moon 384,400 km; Earth-Mars 54.6 million km (closest) to 401 million
  km (near conjunction), which is 3.0 to 22.3 light-minutes each way.
* Slant range from a ground user to a satellite at a given elevation.

Assumptions (all configurable in ``marsmode/links.py``):

* **Orbital DC**: user to a 550 km relay at 40 degrees elevation, 3 laser
  hops of 1,500 km, plus 20 ms of terminal and queuing overhead and 8 ms
  jitter. That gives about 63 ms, in line with analysts' estimates of
  30 to 60 ms real-world round trips for LEO compute.
* **Handoffs**: Starlink measurement studies report satellite reassignment
  every 15 s; requests crossing a boundary pay an assumed 30 ms.
* **Agent task**: 2 s per tool step, 4 s model think time per ReAct call,
  12 s for a full plan, and plan fallbacks covering 80% of failures.

Context: in January 2026 SpaceX asked the FCC to approve up to one million
satellites as an orbital data center, in 500 to 2,000 km shells linked to
Starlink by laser. SpaceX has not published latency targets, so every
number here is computed or assumed, not quoted from SpaceX.

Render the demo video
---------------------

::

   pip install cairocffi        # and have ffmpeg installed
   PYTHONPATH=. python scripts/render_demo.py marsmode-demo.mp4

Roadmap
-------

* Solar conjunction blackouts and Deep Space Network contact windows.
* Store-and-forward queue so agents keep working through outages.
* Signed requests home, including audit anchors (planned for 0.3).
* Key rotation messages signed by the outgoing key.
* Adapters for OpenAI, Anthropic and xAI SDKs.
* Real orbital ephemeris (TLE) for time-varying LEO paths.

Development
-----------

::

   pip install -e ".[test]"
   pytest -q

License
-------

MIT, see ``LICENSE``.
