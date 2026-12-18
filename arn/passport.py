"""Agent Passport - binds Interlink-shaped identity into an ArN run.

Does not invent a second identity root. Fields mirror interlink agent_card
+ charter membership. Offline issue / expire / revoke with run-record scars.
"""
from __future__ import annotations

import base64
import calendar
import hashlib
import json
import time
from dataclasses import dataclass, field
from typing import Any, Optional

from .interlink_card import verify_card
from .run_record import RunRecord, _canon


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _fp(pk: str) -> str:
    """Interlink fingerprint: SHA-256 of raw Ed25519 public-key bytes.

    Real Interlink cards carry ``pk`` as base64url. Hashing that text
    produces a different identity, so decode first when the value is a
    valid 32-byte public key. Offline fixtures may use short labels;
    those retain the legacy label hash and never claim a live card.
    """
    raw: bytes | None = None
    try:
        decoded = base64.urlsafe_b64decode(pk + "=" * (-len(pk) % 4))
        if len(decoded) == 32:
            raw = decoded
    except Exception:
        raw = None
    return hashlib.sha256(raw if raw is not None else pk.encode("utf-8")).hexdigest()[:16]


def _is_real_pk(pk: str) -> bool:
    try:
        return len(base64.urlsafe_b64decode(pk + "=" * (-len(pk) % 4))) == 32
    except Exception:
        return False


@dataclass
class Passport:
    peer_id: str
    pk: str
    charter_id: str
    membership: str  # founder|admitted|pending|denied|left|revoked
    scopes: list[str] = field(default_factory=list)
    ring_id: str = ""
    caps: list[str] = field(default_factory=lambda: ["chat", "model.route", "receipt"])
    issued_at: str = field(default_factory=_utc)
    expires_at: str = ""
    status: str = "active"  # active|expired|revoked
    fp: str = ""
    agent_id: str = ""  # pk-bound id; equals fp (derived, never trusted)

    def __post_init__(self) -> None:
        # Fingerprint/agent identity is always derived from pk; never trust
        # a stale sidecar value manufactured by an older derivation.
        self.fp = _fp(self.pk)
        self.agent_id = self.fp
        if not self.expires_at:
            issued = time.strptime(self.issued_at, "%Y-%m-%dT%H:%M:%SZ")
            exp = calendar.timegm(issued) + 86400
            self.expires_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(exp))

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": "arn.passport.v1",
            "peer_id": self.peer_id,
            "agent_id": self.agent_id,
            "fp": self.fp,
            "pk": self.pk,
            "ring_id": self.ring_id,
            "charter_id": self.charter_id,
            "membership": self.membership,
            "scopes": list(self.scopes),
            "caps": list(self.caps),
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "status": self.status,
        }

    def is_usable(self, now: Optional[str] = None) -> bool:
        if self.status != "active":
            return False
        if self.membership not in {"founder", "admitted"}:
            return False
        ts = now or _utc()
        return ts < self.expires_at


class PassportDesk:
    """Issue / revoke passports against a RunRecord."""

    def __init__(self, record: RunRecord) -> None:
        self.record = record
        self._current: Optional[Passport] = None
        self._load_sidecar()

    def _load_sidecar(self) -> None:
        path = self.record.dir / "passport.json"
        if not path.exists():
            return
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        try:
            self._current = Passport(
                peer_id=str(data["peer_id"]),
                pk=str(data["pk"]),
                charter_id=str(data["charter_id"]),
                membership=str(data.get("membership") or "admitted"),
                scopes=list(data.get("scopes") or []),
                ring_id=str(data.get("ring_id") or ""),
                caps=list(data.get("caps") or ["chat", "model.route", "receipt"]),
                issued_at=str(data.get("issued_at") or _utc()),
                expires_at=str(data.get("expires_at") or ""),
                status=str(data.get("status") or "active"),
                fp=str(data.get("fp") or ""),
            )
        except (KeyError, TypeError, ValueError):
            self._current = None

    @property
    def current(self) -> Optional[Passport]:
        return self._current

    def issue(
        self,
        *,
        peer_id: str,
        pk: str,
        charter_id: str,
        membership: str = "admitted",
        scopes: Optional[list[str]] = None,
        ring_id: str = "",
        caps: Optional[list[str]] = None,
        expires_at: Optional[str] = None,
        require_live_pk: bool = False,
    ) -> Passport:
        if membership not in {"founder", "admitted", "pending", "denied", "left", "revoked"}:
            raise ValueError(f"bad_membership:{membership}")
        if membership not in {"founder", "admitted"}:
            raise ValueError("passport_refuse_non_admitted")
        if not peer_id or not pk or not charter_id:
            raise ValueError("passport_missing_identity_fields")
        if require_live_pk and not _is_real_pk(pk):
            raise ValueError("passport_pk_not_32_bytes")
        p = Passport(
            peer_id=peer_id,
            pk=pk,
            charter_id=charter_id,
            membership=membership,
            scopes=list(scopes or []),
            ring_id=ring_id,
            caps=list(caps) if caps is not None else ["chat", "model.route", "receipt"],
        )
        if expires_at:
            p.expires_at = expires_at
        self._current = p
        path = self.record.dir / "passport.json"
        path.write_text(_canon(p.to_dict()) + "\n", encoding="utf-8")
        self.record.append("passport.issued", p.to_dict())
        return p

    def snapshot(self) -> Optional[dict[str, Any]]:
        p = self._current
        if p is None:
            return None
        return {
            "agent_id": p.agent_id, "fp": p.fp, "charter_id": p.charter_id,
            "scopes": list(p.scopes), "expires_at": p.expires_at,
            "membership": p.membership, "ring_id": p.ring_id,
        }

    def issue_from_card(
        self,
        card: Any,
        *,
        charter_id: str,
        membership: str = "admitted",
        charter_scopes: Optional[list[str]] = None,
        peer_id: Optional[str] = None,
        expected_ring_id: Optional[str] = None,
        now_iso: Optional[str] = None,
    ) -> Passport:
        """Fail-closed: only a verified signed Interlink card binds a run.

        scopes = card.caps INTERSECT charter_scopes (when given), frozen at
        issue; expires_at = min(card.expires_at, issued+24h).
        """
        res = verify_card(card, expected_ring_id=expected_ring_id, now_iso=now_iso)
        if not res.get("ok"):
            raise ValueError(f"card_rejected:{res.get('error')}")
        c = res["value"]
        caps = [str(x) for x in c.get("caps") or []]
        scopes = sorted(set(caps) & set(charter_scopes)) if charter_scopes is not None else caps
        card_exp = c.get("expires_at")
        plus24 = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 86400))
        eff_exp = min(card_exp, plus24) if isinstance(card_exp, str) and card_exp else None
        return self.issue(
            peer_id=peer_id or str(c["agent_id"]),
            pk=str(c["pk"]), charter_id=charter_id, membership=membership,
            scopes=scopes, ring_id=str(c.get("ring_id") or ""), caps=caps,
            expires_at=eff_exp, require_live_pk=True,
        )

    def revoke(self, reason: str = "operator") -> Passport:
        if self._current is None:
            raise ValueError("passport_absent")
        self._current.status = "revoked"
        path = self.record.dir / "passport.json"
        path.write_text(_canon(self._current.to_dict()) + "\n", encoding="utf-8")
        self.record.append(
            "passport.revoked",
            {
                "peer_id": self._current.peer_id, "fp": self._current.fp,
                "reason": reason, "revoked_at": _utc(),
                "passport": self.snapshot(),
            },
        )
        return self._current

    def assert_usable(self) -> Passport:
        p = self._current
        if p is None:
            raise PermissionError("passport_missing")
        if not p.is_usable():
            raise PermissionError(f"passport_unusable:{p.status}:{p.membership}")
        return p

    def jwks_status(self) -> dict[str, Any]:
        """Export panel shape for ArN workspace right-rail (no private keys)."""
        p = self._current
        if p is None:
            return {"present": False, "revoked": False}
        return {
            "present": True,
            "peer_id": p.peer_id,
            "agent_id": p.agent_id,
            "fp": p.fp,
            "charter_id": p.charter_id,
            "scopes": list(p.scopes),
            "membership": p.membership,
            "status": p.status,
            "expires_at": p.expires_at,
            "usable": p.is_usable(),
            "revoke_list": [p.fp] if p.status == "revoked" else [],
        }

    def jwks(self) -> dict[str, Any]:
        """Local OKP JWKS + revoke-list export (no live endpoint).

        keys: current passport when it carries a real 32-byte pk.
        revoked: accumulated from RunRecord passport.revoked events so
        revocations survive re-issue.
        """
        keys: list[dict[str, Any]] = []
        p = self._current
        if p is not None and _is_real_pk(p.pk):
            keys.append({
                "kty": "OKP", "crv": "Ed25519", "x": p.pk, "kid": p.fp,
                "alg": "EdDSA", "use": "sig",
            })
        revoked: list[dict[str, Any]] = []
        seen: set[str] = set()
        for ev in self.record.events:
            if ev.get("kind") != "passport.revoked":
                continue
            payload = ev.get("payload") or {}
            kid = str(payload.get("fp") or "")
            if kid and kid not in seen:
                seen.add(kid)
                revoked.append({"kid": kid, "revoked_at": str(payload.get("revoked_at") or ev.get("ts") or "")})
        if p is not None and p.status == "revoked" and p.fp not in seen:
            revoked.append({"kid": p.fp, "revoked_at": _utc()})
        return {"keys": keys, "revoked": revoked}
