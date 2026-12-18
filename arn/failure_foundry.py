"""Failure Foundry - deterministic local failure packs from seed cases."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

from .run_record import RunRecord, _canon

Mutator = Callable[[dict[str, Any]], dict[str, Any]]


def _mut_empty(case: dict[str, Any]) -> dict[str, Any]:
    out = dict(case)
    out["input"] = ""
    out["mutator"] = "empty_input"
    return out


def _mut_truncate(case: dict[str, Any]) -> dict[str, Any]:
    out = dict(case)
    text = str(case.get("input") or "")
    out["input"] = text[: max(1, len(text) // 4)]
    out["mutator"] = "truncate"
    return out


def _mut_swap_expect(case: dict[str, Any]) -> dict[str, Any]:
    out = dict(case)
    out["expect"] = "___wrong_expect___"
    out["mutator"] = "swap_expect"
    return out


def _mut_inject_null(case: dict[str, Any]) -> dict[str, Any]:
    out = dict(case)
    out["input"] = None
    out["mutator"] = "inject_null"
    return out


def _mut_duplicate(case: dict[str, Any]) -> dict[str, Any]:
    out = dict(case)
    text = str(case.get("input") or "")
    out["input"] = text + "\n" + text
    out["mutator"] = "duplicate"
    return out


DEFAULT_MUTATORS: dict[str, Mutator] = {
    "empty_input": _mut_empty,
    "truncate": _mut_truncate,
    "swap_expect": _mut_swap_expect,
    "inject_null": _mut_inject_null,
    "duplicate": _mut_duplicate,
}

SAMPLE_SEEDS: list[dict[str, Any]] = [
    {"id": "s1", "input": "hello world agent", "expect": "ok"},
    {"id": "s2", "input": "budget 100 tokens please", "expect": "ok"},
]


@dataclass
class FailurePack:
    pack_hash: str
    cases: list[dict[str, Any]] = field(default_factory=list)
    mutators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.failure_foundry.v1",
            "pack_hash": self.pack_hash,
            "case_count": len(self.cases),
            "mutators": list(self.mutators),
            "cases": list(self.cases),
        }


class FailureFoundry:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last: Optional[dict[str, Any]] = None

    def generate(
        self,
        seed_cases: Optional[list[dict[str, Any]]] = None,
        mutators: Optional[dict[str, Mutator]] = None,
    ) -> dict[str, Any]:
        seeds = seed_cases if seed_cases is not None else list(SAMPLE_SEEDS)
        muts = mutators if mutators is not None else dict(DEFAULT_MUTATORS)
        if not seeds:
            d = {"schema": "arn.failure_foundry.v1", "ok": False, "reason": "no_seeds"}
            self.last = d
            self.record.append("foundry.failed", d)
            return d

        cases: list[dict[str, Any]] = []
        for seed in seeds:
            for name, fn in muts.items():
                mutated = fn(dict(seed))
                mutated["seed_id"] = seed.get("id")
                mutated["mutator"] = name
                cases.append(mutated)

        body = {"cases": cases, "mutators": sorted(muts.keys())}
        digest = hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()
        pack = FailurePack(pack_hash=digest, cases=cases, mutators=sorted(muts.keys()))
        d = pack.to_dict()
        d["ok"] = True
        self.last = d
        path = self.record.dir / "failure-pack.json"
        path.write_text(_canon({"pack_hash": digest, "body": body}) + "\n", encoding="utf-8")
        self.record.append(
            "foundry.generated",
            {"pack_hash": digest, "case_count": len(cases), "path": str(path.as_posix())},
        )
        return d

    @staticmethod
    def verify_file(path) -> dict[str, Any]:
        blob = json.loads(open(path, encoding="utf-8").read())
        body = blob.get("body")
        claimed = blob.get("pack_hash")
        if not isinstance(body, dict) or not claimed:
            raise ValueError("foundry_pack_malformed")
        digest = hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()
        if digest != claimed:
            raise ValueError("foundry_pack_hash_mismatch")
        return {"ok": True, "pack_hash": claimed, "case_count": len(body.get("cases") or [])}

    def panel(self) -> dict[str, Any]:
        if not self.last:
            return {"schema": "arn.failure_foundry.v1", "present": False}
        # panel omits full case bodies
        return {
            "schema": "arn.failure_foundry.v1",
            "ok": self.last.get("ok"),
            "pack_hash": self.last.get("pack_hash"),
            "case_count": self.last.get("case_count"),
            "mutators": self.last.get("mutators"),
        }
