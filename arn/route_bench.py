"""RouteBench - offline static route ranking (comparability, not live capability)."""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .run_record import RunRecord

RouteFn = Callable[[str], str]


def _wilson_low(successes: int, n: int, z: float = 1.96) -> float:
    if n <= 0:
        return 0.0
    p = successes / n
    z2 = z * z
    denom = 1 + z2 / n
    centre = p + z2 / (2 * n)
    margin = z * math.sqrt((p * (1 - p) + z2 / (4 * n)) / n)
    return max(0.0, (centre - margin) / denom)


@dataclass
class RouteScore:
    route: str
    n: int
    correct: int
    rate: float
    wilson_low: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "route": self.route,
            "n": self.n,
            "correct": self.correct,
            "rate": self.rate,
            "wilson_low": self.wilson_low,
        }


@dataclass
class BenchReport:
    rankings: list[RouteScore] = field(default_factory=list)
    ok: bool = True
    reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.route_bench.v1",
            "ok": self.ok,
            "reason": self.reason,
            "rankings": [r.to_dict() for r in self.rankings],
            "note": "PUBLIC-STATIC fixtures - comparability only",
        }


SAMPLE_CASES: list[dict[str, str]] = [
    {"q": "2+2", "a": "4"},
    {"q": "capital of france", "a": "paris"},
    {"q": "color of sky", "a": "blue"},
]


def exact_route(prompt: str) -> str:
    table = {c["q"]: c["a"] for c in SAMPLE_CASES}
    return table.get(prompt.strip().lower(), "")


def noisy_route(prompt: str) -> str:
    # Wrong on purpose for ranking contrast
    return "unknown"


class RouteBench:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last: Optional[dict[str, Any]] = None

    def run(
        self,
        cases: Optional[list[dict[str, str]]] = None,
        routes: Optional[dict[str, RouteFn]] = None,
    ) -> dict[str, Any]:
        cases = cases if cases is not None else list(SAMPLE_CASES)
        routes = routes if routes is not None else {
            "exact": exact_route,
            "noisy": noisy_route,
        }
        if not cases:
            d = BenchReport(ok=False, reason="no_cases").to_dict()
            self.last = d
            self.record.append("routebench.failed", d)
            return d
        if not routes:
            d = BenchReport(ok=False, reason="no_routes").to_dict()
            self.last = d
            self.record.append("routebench.failed", d)
            return d

        scores: list[RouteScore] = []
        for name, fn in routes.items():
            correct = 0
            try:
                for case in cases:
                    pred = str(fn(case["q"])).strip().lower()
                    if pred == str(case["a"]).strip().lower():
                        correct += 1
            except Exception as exc:  # fail closed per route
                d = BenchReport(ok=False, reason=f"route_threw:{name}:{type(exc).__name__}").to_dict()
                self.last = d
                self.record.append("routebench.failed", d)
                return d
            n = len(cases)
            scores.append(
                RouteScore(
                    route=name,
                    n=n,
                    correct=correct,
                    rate=correct / n,
                    wilson_low=_wilson_low(correct, n),
                )
            )
        scores.sort(key=lambda s: (s.wilson_low, s.rate, s.correct), reverse=True)
        report = BenchReport(rankings=scores)
        d = report.to_dict()
        self.last = d
        self.record.append("routebench.completed", d)
        return d

    def panel(self) -> dict[str, Any]:
        return self.last or {"schema": "arn.route_bench.v1", "present": False}
