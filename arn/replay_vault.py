"""ReplayVault - sealed offline replay packs from the run record.

Builds a deterministic pack (events + head hash + module panels). Verifies
integrity on load. No network.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Optional

from .run_record import RunRecord, _canon, event_hash


class ReplayVault:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last_pack_path: Optional[Path] = None

    @property
    def vault_dir(self) -> Path:
        d = self.record.dir / "replay"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def seal(self, *, panels: Optional[dict[str, Any]] = None, label: str = "default") -> dict[str, Any]:
        events = list(self.record.events)
        # re-verify chain before seal
        prev = ""
        for ev in events:
            expect = event_hash(prev, ev)
            if ev.get("hash") != expect:
                raise ValueError("replay_refuse_tampered_trail")
            prev = expect
        pack = {
            "schema": "arn.replay_vault.v1",
            "run_id": self.record.run_id,
            "label": label,
            "head_hash": self.record.head_hash,
            "event_count": len(events),
            "events": events,
            "panels": panels or {},
        }
        raw = _canon(pack)
        digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
        pack["pack_hash"] = digest
        # rewrite with pack_hash included using stable body sans pack_hash for hash?
        # Store pack_hash as sibling metadata file to keep body hash clean.
        body = {k: v for k, v in pack.items() if k != "pack_hash"}
        body_raw = _canon(body)
        digest = hashlib.sha256(body_raw.encode("utf-8")).hexdigest()
        path = self.vault_dir / f"{label}-{digest[:12]}.json"
        path.write_text(
            _canon({"pack_hash": digest, "body": body}) + "\n",
            encoding="utf-8",
        )
        self.last_pack_path = path
        meta = {
            "label": label,
            "pack_hash": digest,
            "path": str(path.as_posix()),
            "event_count": len(events),
            "head_hash": self.record.head_hash,
        }
        self.record.append("replay.sealed", meta)
        return meta

    @staticmethod
    def verify_file(path: Path) -> dict[str, Any]:
        blob = json.loads(Path(path).read_text(encoding="utf-8"))
        body = blob.get("body")
        claimed = blob.get("pack_hash")
        if not isinstance(body, dict) or not claimed:
            raise ValueError("replay_pack_malformed")
        digest = hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()
        if digest != claimed:
            raise ValueError("replay_pack_hash_mismatch")
        prev = ""
        for ev in body.get("events") or []:
            expect = event_hash(prev, ev)
            if ev.get("hash") != expect:
                raise ValueError("replay_pack_event_tamper")
            prev = expect
        if body.get("head_hash") != prev:
            raise ValueError("replay_pack_head_mismatch")
        return {
            "ok": True,
            "run_id": body.get("run_id"),
            "pack_hash": claimed,
            "event_count": body.get("event_count"),
            "head_hash": body.get("head_hash"),
        }

    def panel(self) -> dict[str, Any]:
        return {
            "schema": "arn.replay_vault.v1",
            "last_pack": str(self.last_pack_path.as_posix()) if self.last_pack_path else None,
        }
