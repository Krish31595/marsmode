"""Latency models for links between a user and an AI model.

Everything here is physics plus clearly labelled assumptions. Propagation
delay is exact (distance / speed of light); overheads, jitter and handoff
penalties are configurable estimates, not measured SpaceX figures.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass

C_KM_S = 299_792.458          # speed of light in vacuum
FIBER_KM_S = C_KM_S / 1.468   # typical single-mode fibre (refractive index ~1.47)
EARTH_RADIUS_KM = 6371.0
MOON_DISTANCE_KM = 384_400.0
GEO_ALTITUDE_KM = 35_786.0
MARS_MIN_KM = 54.6e6          # closest approach
MARS_MAX_KM = 401.0e6         # near solar conjunction


def slant_range_km(altitude_km: float, elevation_deg: float) -> float:
    """Distance from a ground user to a satellite seen at a given elevation."""
    r, e = EARTH_RADIUS_KM, math.radians(elevation_deg)
    return math.sqrt((r + altitude_km) ** 2 - (r * math.cos(e)) ** 2) - r * math.sin(e)


def light_seconds(km: float) -> float:
    return km / C_KM_S


class Link:
    """A link has a name and returns the round-trip time for a request sent at time t."""

    name = "link"

    def rtt(self, t: float, rng: random.Random) -> float:  # pragma: no cover - interface
        raise NotImplementedError

    def nominal_rtt(self) -> float:
        return self.rtt(0.0, random.Random(0))

    def describe(self) -> str:
        return f"{self.name}: ~{fmt_duration(self.nominal_rtt())} round trip"


@dataclass
class GroundLink(Link):
    """User to a terrestrial cloud region over fibre."""

    fiber_km: float = 2000.0
    overhead_s: float = 0.020     # assumption: routing, TLS, queuing
    jitter_s: float = 0.005
    name: str = "ground"

    def rtt(self, t, rng):
        return 2 * self.fiber_km / FIBER_KM_S + self.overhead_s + abs(rng.gauss(0, self.jitter_s))


@dataclass
class OrbitalLink(Link):
    """User -> Starlink-style relay -> laser hops -> orbital data center -> back.

    Starlink measurement studies report the network reassigns users to
    satellites on a ~15 s schedule; a request in flight across that boundary
    pays ``handoff_penalty_s``.
    """

    relay_altitude_km: float = 550.0
    odc_altitude_km: float = 550.0     # SpaceX's filing describes 500-2,000 km shells
    elevation_deg: float = 40.0
    isl_hops: int = 3
    hop_km: float = 1_500.0
    overhead_s: float = 0.020          # assumption: terminal, scheduling, queuing
    jitter_s: float = 0.008
    handoff_interval_s: float = 15.0
    handoff_penalty_s: float = 0.030   # assumption
    name: str = "orbit"

    def propagation_s(self) -> float:
        up = slant_range_km(self.relay_altitude_km, self.elevation_deg)
        climb = abs(self.odc_altitude_km - self.relay_altitude_km)
        one_way = up + self.isl_hops * self.hop_km + climb
        return 2 * light_seconds(one_way)

    def rtt(self, t, rng):
        base = self.propagation_s() + self.overhead_s + abs(rng.gauss(0, self.jitter_s))
        if self.handoff_interval_s and math.floor(t / self.handoff_interval_s) != math.floor((t + base) / self.handoff_interval_s):
            base += self.handoff_penalty_s
        return base


@dataclass
class DeepSpaceLink(Link):
    """A fixed-distance link where light delay dominates (GEO, Moon, Mars)."""

    distance_km: float = MOON_DISTANCE_KM
    overhead_s: float = 0.050
    name: str = "moon"

    def rtt(self, t, rng):
        return 2 * light_seconds(self.distance_km) + self.overhead_s


def profiles() -> dict[str, Link]:
    return {
        "ground": GroundLink(),
        "orbit": OrbitalLink(),
        "geo": DeepSpaceLink(GEO_ALTITUDE_KM, 0.030, "geo"),
        "moon": DeepSpaceLink(MOON_DISTANCE_KM, 0.050, "moon"),
        "mars-near": DeepSpaceLink(MARS_MIN_KM, 0.100, "mars-near"),
        "mars-far": DeepSpaceLink(MARS_MAX_KM, 0.100, "mars-far"),
    }


def fmt_duration(s: float) -> str:
    if s < 1:
        return f"{s * 1000:.0f} ms"
    if s < 120:
        return f"{s:.1f} s"
    if s < 7200:
        return f"{s / 60:.1f} min"
    return f"{s / 3600:.1f} h"
