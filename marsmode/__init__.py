"""Mars Mode: AI agents that keep working when the model is minutes away."""

__version__ = "0.1.0"

from .agent import DelayedModel, PlanAheadAgent, PlanError, parse_plan  # noqa: E402
from .links import DeepSpaceLink, GroundLink, OrbitalLink, fmt_duration, profiles  # noqa: E402
from .sim import Task, bench, simulate_marsmode, simulate_react  # noqa: E402

__all__ = ["DeepSpaceLink", "DelayedModel", "GroundLink", "OrbitalLink", "PlanAheadAgent", "PlanError",
           "Task", "bench", "fmt_duration", "parse_plan", "profiles", "simulate_marsmode", "simulate_react",
           "__version__"]
