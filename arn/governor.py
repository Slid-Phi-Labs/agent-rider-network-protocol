"""PSI Governor core - task/outcome budget ledger, fail-closed.

Meters spend against per-task budgets. Over-budget and missing-passport
paths raise; they never silently continue. PSI Meter sits underneath as
the finance/inference core; this module is the control plane.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .passport import PassportDesk
from .run_record import RunRecord


@dataclass
class TaskBudget:
    task_id: str
    limit_tokens: int
    limit_usd_micros: int = 0  # integer micros to avoid float drift
    spent_tokens: int = 0
    spent_usd_micros: int = 0
    outcome_id: Optional[str] = None
    closed: bool = False

    def remaining_tokens(self) -> int:
        return max(0, self.limit_tokens - self.spent_tokens)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "limit_tokens": self.limit_tokens,
            "limit_usd_micros": self.limit_usd_micros,
            "spent_tokens": self.spent_tokens,
            "spent_usd_micros": self.spent_usd_micros,
            "remaining_tokens": self.remaining_tokens(),
            "outcome_id": self.outcome_id,
            "closed": self.closed,
        }


class BudgetExceeded(PermissionError):
    """Fail-closed over-budget."""


class Governor:
    def __init__(self, record: RunRecord, passport: PassportDesk) -> None:
        self.record = record
        self.passport = passport
        self.tasks: dict[str, TaskBudget] = {}

    def open_task(
        self,
        task_id: str,
        *,
        limit_tokens: int,
        limit_usd_micros: int = 0,
        outcome_id: Optional[str] = None,
    ) -> TaskBudget:
        self.passport.assert_usable()
        if limit_tokens < 0 or limit_usd_micros < 0:
            raise ValueError("budget_negative")
        if not task_id:
            raise ValueError("task_id_required")
        if task_id in self.tasks and not self.tasks[task_id].closed:
            raise ValueError(f"task_open:{task_id}")
        tb = TaskBudget(
            task_id=task_id,
            limit_tokens=limit_tokens,
            limit_usd_micros=limit_usd_micros,
            outcome_id=outcome_id,
        )
        self.tasks[task_id] = tb
        self.record.append("governor.task_opened", tb.to_dict())
        return tb

    def charge(
        self,
        task_id: str,
        *,
        tokens: int = 0,
        usd_micros: int = 0,
        note: str = "",
    ) -> TaskBudget:
        self.passport.assert_usable()
        if tokens < 0 or usd_micros < 0:
            raise ValueError("charge_negative")
        tb = self.tasks.get(task_id)
        if tb is None or tb.closed:
            raise PermissionError(f"task_unavailable:{task_id}")
        next_tok = tb.spent_tokens + tokens
        next_usd = tb.spent_usd_micros + usd_micros
        if next_tok > tb.limit_tokens or (
            tb.limit_usd_micros > 0 and next_usd > tb.limit_usd_micros
        ):
            self.record.append(
                "governor.budget_denied",
                {
                    "task_id": task_id,
                    "attempt_tokens": tokens,
                    "attempt_usd_micros": usd_micros,
                    "spent_tokens": tb.spent_tokens,
                    "limit_tokens": tb.limit_tokens,
                    "note": note,
                },
            )
            raise BudgetExceeded(
                f"budget_exceeded:{task_id}:tokens={next_tok}/{tb.limit_tokens}"
            )
        tb.spent_tokens = next_tok
        tb.spent_usd_micros = next_usd
        self.record.append(
            "governor.charged",
            {
                "task_id": task_id,
                "tokens": tokens,
                "usd_micros": usd_micros,
                "spent_tokens": tb.spent_tokens,
                "note": note,
            },
        )
        return tb

    def close_task(self, task_id: str, *, outcome_id: Optional[str] = None) -> TaskBudget:
        tb = self.tasks.get(task_id)
        if tb is None:
            raise KeyError(task_id)
        tb.closed = True
        if outcome_id:
            tb.outcome_id = outcome_id
        self.record.append("governor.task_closed", tb.to_dict())
        return tb

    def panel(self) -> dict[str, Any]:
        return {
            "schema": "arn.governor.v1",
            "tasks": {k: v.to_dict() for k, v in self.tasks.items()},
            "open_count": sum(1 for t in self.tasks.values() if not t.closed),
        }
