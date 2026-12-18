"""OutcomeLedger - task outcomes with optional escrow hooks (shape only)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .run_record import RunRecord, _utc


@dataclass
class Outcome:
    outcome_id: str
    task_id: str
    status: str  # pending|success|failure|escrow_held|settled
    summary: str = ""
    escrow_ref: Optional[str] = None
    metrics: dict[str, Any] = field(default_factory=dict)
    ts: str = field(default_factory=_utc)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome_id": self.outcome_id,
            "task_id": self.task_id,
            "status": self.status,
            "summary": self.summary,
            "escrow_ref": self.escrow_ref,
            "metrics": dict(self.metrics),
            "ts": self.ts,
        }


class OutcomeLedger:
    ALLOWED = frozenset(
        {"pending", "success", "failure", "escrow_held", "settled"}
    )

    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.outcomes: dict[str, Outcome] = {}

    def open(
        self,
        outcome_id: str,
        task_id: str,
        *,
        summary: str = "",
        escrow_ref: Optional[str] = None,
    ) -> Outcome:
        if outcome_id in self.outcomes:
            raise ValueError(f"outcome_exists:{outcome_id}")
        o = Outcome(
            outcome_id=outcome_id,
            task_id=task_id,
            status="pending" if not escrow_ref else "escrow_held",
            summary=summary,
            escrow_ref=escrow_ref,
        )
        self.outcomes[outcome_id] = o
        self.record.append("outcome.opened", o.to_dict())
        return o

    def resolve(
        self,
        outcome_id: str,
        *,
        status: str,
        summary: str = "",
        metrics: Optional[dict[str, Any]] = None,
    ) -> Outcome:
        if status not in self.ALLOWED:
            raise ValueError(f"bad_status:{status}")
        o = self.outcomes.get(outcome_id)
        if o is None:
            raise KeyError(outcome_id)
        if o.status in {"settled"}:
            raise PermissionError(f"outcome_immutable:{outcome_id}")
        o.status = status
        if summary:
            o.summary = summary
        if metrics:
            o.metrics.update(metrics)
        o.ts = _utc()
        self.record.append("outcome.resolved", o.to_dict())
        return o

    def settle(self, outcome_id: str) -> Outcome:
        o = self.outcomes.get(outcome_id)
        if o is None:
            raise KeyError(outcome_id)
        if o.status not in {"success", "escrow_held"}:
            raise PermissionError(f"settle_requires_success_or_escrow:{o.status}")
        # Settlement is recorded locally; live ACP/AwLPay spend stays gated elsewhere.
        o.status = "settled"
        o.ts = _utc()
        self.record.append(
            "outcome.settled",
            {**o.to_dict(), "spend": False, "note": "local record only; no payment fired"},
        )
        return o

    def panel(self) -> dict[str, Any]:
        return {
            "schema": "arn.outcome_ledger.v1",
            "outcomes": {k: v.to_dict() for k, v in self.outcomes.items()},
        }
