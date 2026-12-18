"""Vendored Interlink signed-card verifier - byte-identical to psi.

Mirrors psi/interlink/cards.py ``verify_card``/``canonicalize`` and
psi/interlink/keys.py ``fingerprint`` exactly (same error strings), so
ARN never imports the sibling psi tree at runtime. Canonical JSON:
sorted keys, separators (",", ":"), UTF-8, integers only, non-ASCII
fail-closed. agent_id is pk-bound: sha256(raw32 pk)[:16].
"""
from __future__ import annotations

import base64
import hashlib
import json
import time
from typing import Any, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

CARD_VERSION = 1
CARD_FIELDS = ("agent_id", "caps", "evidence_ref", "expires_at", "issued_at", "pk", "ring_id", "v")


def _b64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def fingerprint(public_raw: bytes) -> str:
    return hashlib.sha256(public_raw).hexdigest()[:16]


def agent_id_for_pk(public_raw: bytes) -> str:
    return fingerprint(public_raw)


def _check(v: Any) -> None:
    if v is None or isinstance(v, bool):
        return
    if isinstance(v, int):
        return
    if isinstance(v, float):
        raise ValueError("non_integer_number")
    if isinstance(v, str):
        if any(ord(c) > 127 for c in v):
            raise ValueError("non_ascii_value")
        return
    if isinstance(v, (list, tuple)):
        for x in v:
            _check(x)
        return
    if isinstance(v, dict):
        for k, x in v.items():
            if any(ord(c) > 127 for c in str(k)):
                raise ValueError("non_ascii_key")
            _check(x)
        return
    raise ValueError("unsupported_type")


def canonicalize(value: Any) -> bytes:
    _check(value)
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _utc(epoch: Optional[float] = None) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(epoch if epoch is not None else time.time()))


def verify_card(card: Any, *, expected_ring_id: Optional[str] = None,
                expected_agent_id: Optional[str] = None,
                now_iso: Optional[str] = None) -> dict[str, Any]:
    """Mirror psi verify_card / TS verifyAgentCard. Never raises."""
    try:
        if isinstance(card, str):
            card = json.loads(card)
        if not isinstance(card, dict):
            return {"ok": False, "error": "card_must_be_object"}
        if card.get("v") != CARD_VERSION:
            return {"ok": False, "error": "unsupported_version"}
        if not isinstance(card.get("sig"), str):
            return {"ok": False, "error": "missing_sig"}
        extra = sorted(k for k in card if k != "sig" and k not in CARD_FIELDS)
        if extra:
            return {"ok": False, "error": f"unsigned_extra_fields:{','.join(extra)}"}
        for f in CARD_FIELDS:
            if f not in card:
                return {"ok": False, "error": f"missing_field:{f}"}
        picked = {f: card[f] for f in CARD_FIELDS}
        if not picked["agent_id"]:
            return {"ok": False, "error": "bad_agent_id"}
        if not isinstance(picked["caps"], list) or not all(isinstance(c, str) for c in picked["caps"]):
            return {"ok": False, "error": "caps_must_be_string_list"}
        try:
            pk_raw = _b64d(picked["pk"])
        except Exception:
            return {"ok": False, "error": "bad_pk_encoding"}
        if len(pk_raw) != 32:
            return {"ok": False, "error": "pk_must_be_32_bytes"}
        if picked["agent_id"] != agent_id_for_pk(pk_raw):
            return {"ok": False, "error": "agent_id_not_pk_bound"}
        if expected_ring_id is not None and picked["ring_id"] != expected_ring_id:
            return {"ok": False, "error": "ring_id_mismatch"}
        if expected_agent_id is not None and picked["agent_id"] != expected_agent_id:
            return {"ok": False, "error": "agent_id_mismatch"}
        if picked.get("expires_at") is not None:
            if not isinstance(picked["expires_at"], str):
                return {"ok": False, "error": "bad_expires_at"}
            if picked["expires_at"] <= (now_iso or _utc()):
                return {"ok": False, "error": "card_expired"}
        try:
            canonical = canonicalize(picked)
        except ValueError:
            return {"ok": False, "error": "non_ascii_value"}
        try:
            sig = _b64d(card["sig"])
        except Exception:
            return {"ok": False, "error": "bad_sig_encoding"}
        if len(sig) != 64:
            return {"ok": False, "error": "sig_must_be_64_bytes"}
        try:
            Ed25519PublicKey.from_public_bytes(pk_raw).verify(sig, canonical)
        except InvalidSignature:
            return {"ok": False, "error": "bad_signature"}
        except Exception:
            return {"ok": False, "error": "verify_failed"}
        return {"ok": True, "value": card}
    except Exception:
        return {"ok": False, "error": "verify_failed"}
