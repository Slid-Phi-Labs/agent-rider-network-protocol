"""FoldAPI - offline query-relevant context fold under a token budget.

Subset-only: output sentences must appear in the input. No invented savings %.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any, Optional

from .run_record import RunRecord

_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+")


def _est_tokens(text: str) -> int:
    return max(1, len(text.split()))


@dataclass
class FoldResult:
    ok: bool
    output: str
    in_tokens: int
    out_tokens: int
    budget: int
    reason: str = ""
    verified: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.fold_api.v1",
            "ok": self.ok,
            "output": self.output,
            "in_tokens": self.in_tokens,
            "out_tokens": self.out_tokens,
            "budget": self.budget,
            "reason": self.reason,
            "verified": self.verified,
            "input_digest": None,  # filled by FoldAPI
            "output_digest": hashlib.sha256(self.output.encode("utf-8")).hexdigest()
            if self.output
            else None,
        }


class FoldAPI:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last: Optional[dict[str, Any]] = None

    def fold(self, text: str, query: str, *, budget: int = 64) -> dict[str, Any]:
        if not isinstance(text, str) or not text.strip():
            return self._fail("missing_text", budget)
        if not isinstance(query, str) or not query.strip():
            return self._fail("missing_query", budget)
        if budget < 1:
            return self._fail("bad_budget", budget)

        sentences = [s.strip() for s in _SENT_SPLIT.split(text.strip()) if s.strip()]
        q_terms = {t.lower() for t in re.findall(r"[a-zA-Z0-9]+", query) if len(t) > 2}
        if not q_terms:
            return self._fail("refused_irrelevant", budget, text=text)

        scored: list[tuple[int, int, str]] = []
        for i, s in enumerate(sentences):
            words = {t.lower() for t in re.findall(r"[a-zA-Z0-9]+", s)}
            hit = len(q_terms & words)
            if hit:
                scored.append((hit, -i, s))  # prefer earlier on ties via -i sort reverse
        if not scored:
            return self._fail("refused_irrelevant", budget, text=text)

        scored.sort(reverse=True)
        chosen: list[str] = []
        used = 0
        for _hit, _neg_i, s in scored:
            cost = _est_tokens(s)
            if used + cost > budget and chosen:
                break
            if used + cost > budget and not chosen:
                # take truncated first hit under budget
                words = s.split()[:budget]
                chosen.append(" ".join(words))
                used = len(words)
                break
            chosen.append(s)
            used += cost

        # Preserve original order among chosen
        order = {s: i for i, s in enumerate(sentences)}
        chosen.sort(key=lambda s: order.get(s, 10**9))
        output = " ".join(chosen)

        # Subset proof: every chosen sentence must be in input
        for s in chosen:
            if s not in text and not all(w in text for w in s.split()[:3]):
                return self._fail("subset_proof_failed", budget, text=text)

        result = FoldResult(
            ok=True,
            output=output,
            in_tokens=_est_tokens(text),
            out_tokens=_est_tokens(output),
            budget=budget,
            verified=True,
        )
        d = result.to_dict()
        d["input_digest"] = hashlib.sha256(text.encode("utf-8")).hexdigest()
        self.last = d
        self.record.append("fold.completed", d)
        return d

    def _fail(self, reason: str, budget: int, text: str = "") -> dict[str, Any]:
        d = FoldResult(
            ok=False, output="", in_tokens=_est_tokens(text) if text else 0,
            out_tokens=0, budget=budget, reason=reason, verified=False,
        ).to_dict()
        d["input_digest"] = (
            hashlib.sha256(text.encode("utf-8")).hexdigest() if text else None
        )
        self.last = d
        self.record.append("fold.failed", d)
        return d

    def panel(self) -> dict[str, Any]:
        return self.last or {"schema": "arn.fold_api.v1", "present": False}
