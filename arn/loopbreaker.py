"""LoopBreaker - trip when a task exceeds step/retry bounds. Fail-closed."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Optional

from .passport import PassportDesk
from .run_record import RunRecord


class LoopTripped(PermissionError):
    """Fail-closed loop breaker."""


@dataclass
class LoopState:
    task_id: str
    max_steps: int
    max_retries: int
    steps: int = 0
    retries: int = 0
    tripped: bool = False
    reason: str = ""
    pending_approvals: list[dict[str, Any]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "max_steps": self.max_steps,
            "max_retries": self.max_retries,
            "steps": self.steps,
            "retries": self.retries,
            "tripped": self.tripped,
            "reason": self.reason,
            "pending_approvals": list(self.pending_approvals),
            "breaker_state": "tripped" if self.tripped else "armed",
        }


class LoopBreaker:
    def __init__(self, record: RunRecord, passport: PassportDesk) -> None:
        self.record = record
        self.passport = passport
        self.loops: dict[str, LoopState] = {}

    def arm(self, task_id: str, *, max_steps: int = 32, max_retries: int = 3) -> LoopState:
        self.passport.assert_usable()
        if max_steps < 1 or max_retries < 0:
            raise ValueError("loop_bounds_invalid")
        st = LoopState(task_id=task_id, max_steps=max_steps, max_retries=max_retries)
        self.loops[task_id] = st
        self.record.append("loopbreaker.armed", st.to_dict())
        return st

    def step(self, task_id: str, *, label: str = "") -> LoopState:
        self.passport.assert_usable()
        st = self._require(task_id)
        if st.tripped:
            raise LoopTripped(f"loop_tripped:{task_id}:{st.reason}")
        st.steps += 1
        if st.steps > st.max_steps:
            return self._trip(st, f"max_steps:{st.max_steps}", label=label)
        self.record.append(
            "loopbreaker.step",
            {"task_id": task_id, "steps": st.steps, "label": label},
        )
        return st

    def retry(self, task_id: str, *, label: str = "") -> LoopState:
        self.passport.assert_usable()
        st = self._require(task_id)
        if st.tripped:
            raise LoopTripped(f"loop_tripped:{task_id}:{st.reason}")
        st.retries += 1
        if st.retries > st.max_retries:
            return self._trip(st, f"max_retries:{st.max_retries}", label=label)
        self.record.append(
            "loopbreaker.retry",
            {"task_id": task_id, "retries": st.retries, "label": label},
        )
        return st

    def request_approval(self, task_id: str, action: str) -> dict[str, Any]:
        st = self._require(task_id)
        item = {"action": action, "status": "pending"}
        st.pending_approvals.append(item)
        self.record.append(
            "loopbreaker.approval_requested",
            {"task_id": task_id, "action": action},
        )
        return item

    def resolve_approval(self, task_id: str, action: str, *, approved: bool) -> LoopState:
        st = self._require(task_id)
        for item in st.pending_approvals:
            if item["action"] == action and item["status"] == "pending":
                item["status"] = "approved" if approved else "denied"
                break
        else:
            raise KeyError(f"approval_missing:{action}")
        if not approved:
            self._trip(st, f"approval_denied:{action}")
        else:
            self.record.append(
                "loopbreaker.approval_resolved",
                {"task_id": task_id, "action": action, "approved": approved},
            )
        return st

    def _require(self, task_id: str) -> LoopState:
        st = self.loops.get(task_id)
        if st is None:
            raise KeyError(f"loop_unarmed:{task_id}")
        return st

    def _trip(self, st: LoopState, reason: str, label: str = "") -> LoopState:
        st.tripped = True
        st.reason = reason
        self.record.append(
            "loopbreaker.tripped",
            {"task_id": st.task_id, "reason": reason, "label": label, **st.to_dict()},
        )
        raise LoopTripped(f"loop_tripped:{st.task_id}:{reason}")

    def panel(self) -> dict[str, Any]:
        return {
            "schema": "arn.loopbreaker.v1",
            "loops": {k: v.to_dict() for k, v in self.loops.items()},
        }
