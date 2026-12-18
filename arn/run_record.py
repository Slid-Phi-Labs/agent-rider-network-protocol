"""Shared ArN run record - one hash-linked trail for all first-release modules."""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def event_hash(prev: str, event: dict[str, Any]) -> str:
    """SHA-256 over prev_hash || canonical event body (without this hash field)."""
    body = {k: v for k, v in event.items() if k != "hash"}
    raw = (prev or "") + "\n" + _canon(body)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass
class RunRecord:
    """Append-only hash-linked event log for one ArN run."""

    run_id: str
    root: Path
    created_at: str = field(default_factory=_utc)
    events: list[dict[str, Any]] = field(default_factory=list)
    _prev: str = ""

    @property
    def dir(self) -> Path:
        return self.root / "chamber" / self.run_id / "arn"

    @property
    def trail_path(self) -> Path:
        return self.dir / "run.jsonl"

    @property
    def head_hash(self) -> str:
        return self._prev

    @classmethod
    def create(cls, root: Path, run_id: Optional[str] = None) -> "RunRecord":
        rid = run_id or f"arn-{uuid.uuid4().hex[:12]}"
        root_p = Path(root)
        existing = root_p / "chamber" / rid / "arn" / "run.jsonl"
        if existing.exists() and existing.stat().st_size > 0:
            # Resume intact chain - never append a fresh genesis onto old events.
            return cls.load(root_p, rid)
        rec = cls(run_id=rid, root=root_p)
        rec.dir.mkdir(parents=True, exist_ok=True)
        rec.append(
            "run.opened",
            {
                "run_id": rid,
                "created_at": rec.created_at,
                "schema": "arn.run_record.v1",
            },
        )
        return rec

    @classmethod
    def load(cls, root: Path, run_id: str) -> "RunRecord":
        rec = cls(run_id=run_id, root=Path(root))
        path = rec.trail_path
        if not path.exists():
            raise FileNotFoundError(f"run_record_missing:{run_id}")
        prev = ""
        events: list[dict[str, Any]] = []
        for line in path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            ev = json.loads(line)
            expect = event_hash(prev, ev)
            if ev.get("hash") != expect:
                raise ValueError(f"run_record_tamper:{run_id}:{ev.get('id')}")
            prev = expect
            events.append(ev)
        rec.events = events
        rec._prev = prev
        if events:
            rec.created_at = str(events[0].get("ts") or rec.created_at)
        return rec

    def append(self, kind: str, payload: Optional[dict[str, Any]] = None) -> dict[str, Any]:
        ev: dict[str, Any] = {
            "id": uuid.uuid4().hex,
            "ts": _utc(),
            "kind": kind,
            "payload": payload or {},
        }
        ev["hash"] = event_hash(self._prev, ev)
        self._prev = ev["hash"]
        self.events.append(ev)
        self.dir.mkdir(parents=True, exist_ok=True)
        with self.trail_path.open("a", encoding="utf-8") as fh:
            fh.write(_canon(ev) + "\n")
        return ev

    def snapshot(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "run_id": self.run_id,
            "created_at": self.created_at,
            "head_hash": self.head_hash,
            "event_count": len(self.events),
            "trail": str(self.trail_path.as_posix()),
            "schema": "arn.run_record.v1",
        }
        # Additive optional passport block: frozen charter/scopes/expires
        # snapshot from the latest passport.issued trail event.
        for ev in reversed(self.events):
            if ev.get("kind") == "passport.issued":
                pl = ev.get("payload") or {}
                out["passport"] = {
                    "agent_id": pl.get("agent_id") or pl.get("fp") or "",
                    "fp": pl.get("fp") or "",
                    "charter_id": pl.get("charter_id") or "",
                    "scopes": list(pl.get("scopes") or []),
                    "expires_at": pl.get("expires_at") or "",
                    "membership": pl.get("membership") or "",
                    "ring_id": pl.get("ring_id") or "",
                }
                break
        return out
