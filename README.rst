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

**Mars Mode** is two things:

1. **A latency simulator** for agents talking to models on Earth, in orbital
   data centers, in GEO, on the Moon and on Mars, built from speed-of-light
   physics plus clearly labelled assumptions.
2. **A plan-ahead agent** (``PlanAheadAgent``) that asks the model once for
   the whole plan with fallbacks for each step, runs the steps locally, and
   only calls home when every fallback has failed.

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
