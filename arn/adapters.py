"""Framework adapters - normalize agent traces into Governor-chargeable events.

Supports a generic dict shape and a minimal OpenTelemetry-inspired span dict.
Does not import LangGraph/OpenAI/CrewAI SDKs; callers pass already-captured events.
"""
from __future__ import annotations

from typing import Any, Iterator


def normalize_generic(event: dict[str, Any]) -> dict[str, Any]:
    """Generic: {task_id, tokens?, usd_micros?, label?, outcome_id?}."""
    if not isinstance(event, dict):
        raise TypeError("event_must_be_dict")
    task_id = str(event.get("task_id") or event.get("task") or "").strip()
    if not task_id:
        raise ValueError("missing_task_id")
    tokens = int(event.get("tokens") or event.get("token_count") or 0)
    usd_micros = int(event.get("usd_micros") or 0)
    if tokens < 0 or usd_micros < 0:
        raise ValueError("negative_usage")
    return {
        "task_id": task_id,
        "tokens": tokens,
        "usd_micros": usd_micros,
        "label": str(event.get("label") or event.get("name") or ""),
        "outcome_id": event.get("outcome_id"),
        "source": "generic",
    }


def normalize_otel_span(span: dict[str, Any]) -> dict[str, Any]:
    """Minimal OTel-shaped span: attributes.task_id + gen_ai.usage.* tokens."""
    if not isinstance(span, dict):
        raise TypeError("span_must_be_dict")
    attrs = span.get("attributes") or span.get("attr") or {}
    if not isinstance(attrs, dict):
        attrs = {}
    task_id = str(
        attrs.get("task_id")
        or attrs.get("arn.task_id")
        or span.get("task_id")
        or ""
    ).strip()
    if not task_id:
        raise ValueError("missing_task_id")
    prompt = int(attrs.get("gen_ai.usage.input_tokens") or attrs.get("input_tokens") or 0)
    completion = int(
        attrs.get("gen_ai.usage.output_tokens") or attrs.get("output_tokens") or 0
    )
    tokens = prompt + completion
    if tokens < 0:
        raise ValueError("negative_usage")
    return {
        "task_id": task_id,
        "tokens": tokens,
        "usd_micros": int(attrs.get("arn.usd_micros") or 0),
        "label": str(span.get("name") or attrs.get("label") or "span"),
        "outcome_id": attrs.get("arn.outcome_id"),
        "source": "otel",
    }


def iter_normalized(
    events: list[dict[str, Any]], *, kind: str = "generic"
) -> Iterator[dict[str, Any]]:
    fn = normalize_otel_span if kind == "otel" else normalize_generic
    for ev in events:
        yield fn(ev)


def apply_to_governor(governor: Any, events: list[dict[str, Any]], *, kind: str = "generic") -> list[dict[str, Any]]:
    """Charge a Governor from normalized events. Fail-closed on first deny."""
    charged = []
    for norm in iter_normalized(events, kind=kind):
        governor.charge(
            norm["task_id"],
            tokens=norm["tokens"],
            usd_micros=norm["usd_micros"],
            note=f"{norm['source']}:{norm['label']}",
        )
        charged.append(norm)
    return charged
