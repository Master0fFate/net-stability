"""Small, bounded view of the current CLI run. Missing readings stay missing."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field

PROBES = ("Gateway ICMP", "Public ICMP", "DNS lookup", "npm registry")
PHASES = {
    "Measurement summary:": "Diagnostics",
    "Baseline:": "Baseline",
    "Idle router baseline:": "Idle",
    "During download load:": "Download load",
    "During router pressure load:": "Router load",
}
_NUMBER = r"(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?"


def _reading(pattern: str, line: str) -> float | None:
    match = re.search(pattern, line)
    if match:
        number = float(match[1])
        if math.isfinite(number):
            return number
    return None


@dataclass(frozen=True)
class Probe:
    median: float | None
    p95: float | None
    failure: float | None


@dataclass
class Measurements:
    phase: str = "Current run"
    probes: dict[str, Probe] = field(default_factory=dict)
    speeds: dict[str, float] = field(default_factory=dict)

    def feed(self, line: str) -> bool:
        line = line.strip()
        if line in PHASES:
            self.probes.clear()
            self.phase = PHASES[line]
            return True
        label, _, details = line.partition(":")
        if label in PROBES:
            self.probes[label] = Probe(
                _reading(rf"\bmedian ({_NUMBER}) ms", details),
                _reading(rf"\bp95 ({_NUMBER}) ms", details),
                _reading(rf"({_NUMBER})% (?:loss|failures)", details),
            )
            return True
        if label in ("Download", "Upload"):
            rate = _reading(rf"^\s*({_NUMBER}) Mbps", details)
            if rate is not None:
                self.speeds[label] = rate
                return True
        return False
