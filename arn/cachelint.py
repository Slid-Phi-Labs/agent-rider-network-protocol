"""CacheLint - offline cache-prefix / prompt-stability analyzer.

Reports measurable findings only. Never invents savings percentages.
"""
from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .run_record import RunRecord


_VOLATILE = re.compile(
    r"\b(20\d{2}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z|\bnonce[=:]\s*\S+|\buuid[=:]\s*\S+)\b",
    re.I,
)


@dataclass
class LintFinding:
    code: str
    severity: str  # info|warn|error
    detail: str
    span: Optional[tuple[int, int]] = None

    def to_dict(self) -> dict[str, Any]:
        d: dict[str, Any] = {
            "code": self.code,
            "severity": self.severity,
            "detail": self.detail,
        }
        if self.span:
            d["span"] = list(self.span)
        return d


@dataclass
class LintReport:
    prefix_hash: str
    prefix_len: int
    stable_prefix_len: int
    findings: list[LintFinding] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.cachelint.v1",
            "prefix_hash": self.prefix_hash,
            "prefix_len": self.prefix_len,
            "stable_prefix_len": self.stable_prefix_len,
            "findings": [f.to_dict() for f in self.findings],
            # Honesty: no fabricated avoid%/savings fields
        }


class CacheLint:
    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self.last: Optional[LintReport] = None

    def analyze(self, prompt: str, *, prefix_chars: int = 2048) -> LintReport:
        if not isinstance(prompt, str):
            raise TypeError("prompt_must_be_str")
        prefix = prompt[: max(0, prefix_chars)]
        findings: list[LintFinding] = []

        if len(prefix) < 64:
            findings.append(
                LintFinding(
                    "short_prefix",
                    "warn",
                    f"prefix only {len(prefix)} chars - weak cache share surface",
                )
            )

        # volatile tokens in the would-be cache prefix
        for m in _VOLATILE.finditer(prefix):
            findings.append(
                LintFinding(
                    "volatile_in_prefix",
                    "error",
                    f"volatile token in prefix: {m.group(0)[:48]}",
                    span=(m.start(), m.end()),
                )
            )

        # system/instructions should precede large context dumps (T12 echo)
        lower = prefix.lower()
        ctx_markers = ("```", "<context>", "file:", "traceback")
        instr_markers = ("you are", "instructions:", "system:", "stop when")
        first_ctx = min(
            (lower.find(m) for m in ctx_markers if lower.find(m) >= 0),
            default=-1,
        )
        first_instr = min(
            (lower.find(m) for m in instr_markers if lower.find(m) >= 0),
            default=-1,
        )
        if first_ctx >= 0 and (first_instr < 0 or first_ctx < first_instr):
            findings.append(
                LintFinding(
                    "context_before_instructions",
                    "warn",
                    "large context appears before instruction markers (T12 risk)",
                    span=(first_ctx, first_ctx + 8),
                )
            )

        # stable prefix = chars before first volatile match
        first_vol = next(_VOLATILE.finditer(prefix), None)
        stable_len = first_vol.start() if first_vol else len(prefix)
        ph = hashlib.sha256(prefix.encode("utf-8")).hexdigest()
        report = LintReport(
            prefix_hash=ph,
            prefix_len=len(prefix),
            stable_prefix_len=stable_len,
            findings=findings,
        )
        self.last = report
        self.record.append("cachelint.report", report.to_dict())
        return report

    def panel(self) -> dict[str, Any]:
        return self.last.to_dict() if self.last else {"schema": "arn.cachelint.v1", "present": False}
