"""Outcome Escrow - local hold/release/refund/slash. Never moves money."""
from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from typing import Any, Optional

from .run_record import RunRecord, _utc


@dataclass
class EscrowRow:
    id: str
    task_id: str
    amount_cents: int
    state: str  # held|released|refunded|slashed
    expected_digest: Optional[str] = None
    receipt_id: Optional[str] = None
    created_at: str = field(default_factory=_utc)
    settled_at: Optional[str] = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "task_id": self.task_id,
            "amount_cents": self.amount_cents,
            "state": self.state,
            "expected_digest": self.expected_digest,
            "receipt_id": self.receipt_id,
            "created_at": self.created_at,
            "settled_at": self.settled_at,
        }


class OutcomeEscrow:
    TERMINAL = frozenset({"released", "refunded", "slashed"})

    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.rows: dict[str, EscrowRow] = {}

    def hold(
        self,
        *,
        task_id: str,
        amount_cents: int,
        expected_digest: Optional[str] = None,
        escrow_id: Optional[str] = None,
    ) -> dict[str, Any]:
        if amount_cents <= 0:
            return {"ok": False, "reason": "bad_amount"}
        if not task_id:
            return {"ok": False, "reason": "missing_task_id"}
        eid = escrow_id or f"esc_{uuid.uuid4().hex[:12]}"
        row = EscrowRow(
            id=eid,
            task_id=task_id,
            amount_cents=amount_cents,
            state="held",
            expected_digest=(expected_digest or "").lower() or None,
        )
        self.rows[eid] = row
        instruction = {
            "type": "hold",
            "escrow_id": eid,
            "amount_cents": amount_cents,
            "signed": False,
            "spend": False,
            "note": "unsigned instruction only - Tollkeeper/warrant rail executes",
        }
        self.record.append("escrow.held", {**row.to_dict(), "instruction": instruction})
        return {"ok": True, "escrow": row.to_dict(), "instruction": instruction}

    def release(self, escrow_id: str, receipt: dict[str, Any]) -> dict[str, Any]:
        row = self.rows.get(escrow_id)
        if row is None:
            return {"ok": False, "reason": "unknown_escrow"}
        if row.state != "held":
            return {"ok": False, "reason": f"not_held:{row.state}"}
        ok, reason = self._verify_receipt(row, receipt)
        if not ok:
            self.record.append(
                "escrow.release_denied",
                {"escrow_id": escrow_id, "reason": reason},
            )
            return {"ok": False, "reason": reason, "escrow": row.to_dict()}
        row.state = "released"
        row.receipt_id = str(receipt.get("id") or receipt.get("receipt_id") or "")
        row.settled_at = _utc()
        instruction = {
            "type": "release",
            "escrow_id": escrow_id,
            "signed": False,
            "spend": False,
        }
        self.record.append("escrow.released", {**row.to_dict(), "instruction": instruction})
        return {"ok": True, "escrow": row.to_dict(), "instruction": instruction}

    def refund(self, escrow_id: str, *, reason: str = "operator") -> dict[str, Any]:
        return self._terminal(escrow_id, "refunded", reason)

    def slash(self, escrow_id: str, *, reason: str = "policy") -> dict[str, Any]:
        return self._terminal(escrow_id, "slashed", reason)

    def _terminal(self, escrow_id: str, state: str, reason: str) -> dict[str, Any]:
        row = self.rows.get(escrow_id)
        if row is None:
            return {"ok": False, "reason": "unknown_escrow"}
        if row.state != "held":
            return {"ok": False, "reason": f"not_held:{row.state}"}
        row.state = state
        row.settled_at = _utc()
        instruction = {
            "type": state.rstrip("ed") if state != "slashed" else "slash",
            "escrow_id": escrow_id,
            "reason": reason,
            "signed": False,
            "spend": False,
        }
        self.record.append(f"escrow.{state}", {**row.to_dict(), "instruction": instruction})
        return {"ok": True, "escrow": row.to_dict(), "instruction": instruction}

    def _verify_receipt(
        self, row: EscrowRow, receipt: dict[str, Any]
    ) -> tuple[bool, str]:
        if not isinstance(receipt, dict):
            return False, "missing_receipt"
        verdict = receipt.get("verdict")
        if verdict not in {"pass", "success"} and receipt.get("ok") is not True:
            return False, "outcome_not_pass"
        dig = str(receipt.get("output_digest") or receipt.get("sha256") or "").lower()
        if len(dig) != 64 or any(c not in "0123456789abcdef" for c in dig):
            return False, "missing_output_digest"
        if row.expected_digest and dig != row.expected_digest:
            return False, "digest_mismatch"
        if row.task_id and receipt.get("task_id") and receipt["task_id"] != row.task_id:
            return False, "task_mismatch"
        return True, ""

    def panel(self) -> dict[str, Any]:
        return {
            "schema": "arn.outcome_escrow.v1",
            "rows": {k: v.to_dict() for k, v in self.rows.items()},
            "spend": False,
        }
