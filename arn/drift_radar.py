"""DriftRadar - offline snapshot diff with threshold findings."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .run_record import RunRecord


@dataclass
class DriftFinding:
    key: str
    before: Any
    after: Any
    delta: float
    threshold: float

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "before": self.before,
            "after": self.after,
            "delta": self.delta,
            "threshold": self.threshold,
        }


@dataclass
class DriftReport:
    findings: list[DriftFinding] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    quiet: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.drift_radar.v1",
            "findings": [f.to_dict() for f in self.findings],
            "added": list(self.added),
            "removed": list(self.removed),
            "quiet": self.quiet,
        }


class DriftRadar:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last: Optional[dict[str, Any]] = None
        self._cooldown: set[str] = set()

    def evaluate(
        self,
        before: dict[str, Any],
        after: dict[str, Any],
        *,
        thresholds: Optional[dict[str, float]] = None,
        cooldown: bool = True,
    ) -> dict[str, Any]:
        if not isinstance(before, dict) or not isinstance(after, dict):
            d = {"schema": "arn.drift_radar.v1", "ok": False, "reason": "missing_snapshot"}
            self.last = d
            self.record.append("drift.failed", d)
            return d

        thresholds = thresholds or {}
        report = DriftReport()
        b_keys, a_keys = set(before), set(after)
        report.added = sorted(a_keys - b_keys)
        report.removed = sorted(b_keys - a_keys)

        for key in sorted(b_keys & a_keys):
            bv, av = before[key], after[key]
            try:
                delta = float(av) - float(bv)
            except (TypeError, ValueError):
                if bv != av:
                    # non-numeric change counts as finding with threshold 0
                    finding = DriftFinding(key, bv, av, 1.0, 0.0)
                    ck = f"{key}:{bv!r}->{av!r}"
                    if cooldown and ck in self._cooldown:
                        continue
                    report.findings.append(finding)
                    if cooldown:
                        self._cooldown.add(ck)
                continue
            thr = float(thresholds.get(key, 0.0))
            if abs(delta) > thr:
                ck = f"{key}:{delta}"
                if cooldown and ck in self._cooldown:
                    continue
                report.findings.append(DriftFinding(key, bv, av, delta, thr))
                if cooldown:
                    self._cooldown.add(ck)

        report.quiet = not (report.findings or report.added or report.removed)
        d = report.to_dict()
        d["ok"] = True
        self.last = d
        self.record.append("drift.evaluated", d)
        return d

    def panel(self) -> dict[str, Any]:
        return self.last or {"schema": "arn.drift_radar.v1", "present": False}
