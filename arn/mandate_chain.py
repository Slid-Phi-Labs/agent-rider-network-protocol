"""MandateChain - cascading delegated authority for ArN (novel P1).

Human mandate -> rider root grant -> child hire grants.
Scopes and budget attenuate at each hop. Revoke fences descendants.
Every tool/session action should carry grant_id + chain proof.

This fills the gap MCP/A2A/AP2 leave open (IETF agentproto CMN-10,
NIST tenets 02/04/06): delegated authority, constraint, cascading revoke.
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Optional


SCHEMA = "arn.mandate_chain.v1"


def _utc() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def _id() -> str:
    return "grant_" + uuid.uuid4().hex[:12]


def _canon(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _seal(node: dict[str, Any]) -> str:
    """Content hash over authority fields (not status transitions after revoke)."""
    body = {
        "grant_id": node["grant_id"],
        "parent_id": node.get("parent_id"),
        "workspace_id": node["workspace_id"],
        "mandate_id": node["mandate_id"],
        "grantor": node["grantor"],
        "grantee": node["grantee"],
        "scopes": sorted(node.get("scopes") or []),
        "budget_tokens": int(node.get("budget_tokens") or 0),
        "expires_at": node.get("expires_at") or "",
        "issued_at": node.get("issued_at") or "",
    }
    return hashlib.sha256(_canon(body).encode("utf-8")).hexdigest()[:32]


def attenuate_scopes(parent: list[str], child: list[str]) -> list[str]:
    """Child scopes must be a subset of parent (empty child -> inherit all)."""
    pset = set(parent or [])
    if not child:
        return sorted(pset)
    out = sorted(s for s in child if s in pset)
    if not out and child:
        raise ValueError("scope_attenuation_empty")
    return out


@dataclass
class GrantNode:
    grant_id: str
    workspace_id: str
    mandate_id: str
    grantor: str  # account_id or rider_id
    grantee: str  # rider_id (or child agent id)
    scopes: list[str] = field(default_factory=list)
    budget_tokens: int = 0
    spent_tokens: int = 0
    parent_id: Optional[str] = None
    status: str = "active"  # active|revoked|expired|fenced
    issued_at: str = field(default_factory=_utc)
    expires_at: str = ""
    revoked_at: Optional[str] = None
    revoke_reason: str = ""
    seal: str = ""
    depth: int = 0

    def to_dict(self) -> dict[str, Any]:
        d = {
            "schema": SCHEMA,
            "grant_id": self.grant_id,
            "parent_id": self.parent_id,
            "workspace_id": self.workspace_id,
            "mandate_id": self.mandate_id,
            "grantor": self.grantor,
            "grantee": self.grantee,
            "scopes": list(self.scopes),
            "budget_tokens": int(self.budget_tokens),
            "spent_tokens": int(self.spent_tokens),
            "remaining_tokens": max(0, int(self.budget_tokens) - int(self.spent_tokens)),
            "status": self.status,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "revoked_at": self.revoked_at,
            "revoke_reason": self.revoke_reason,
            "seal": self.seal,
            "depth": int(self.depth),
        }
        return d

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "GrantNode":
        return cls(
            grant_id=str(d["grant_id"]),
            workspace_id=str(d["workspace_id"]),
            mandate_id=str(d["mandate_id"]),
            grantor=str(d["grantor"]),
            grantee=str(d["grantee"]),
            scopes=list(d.get("scopes") or []),
            budget_tokens=int(d.get("budget_tokens") or 0),
            spent_tokens=int(d.get("spent_tokens") or 0),
            parent_id=d.get("parent_id"),
            status=str(d.get("status") or "active"),
            issued_at=str(d.get("issued_at") or _utc()),
            expires_at=str(d.get("expires_at") or ""),
            revoked_at=d.get("revoked_at"),
            revoke_reason=str(d.get("revoke_reason") or ""),
            seal=str(d.get("seal") or ""),
            depth=int(d.get("depth") or 0),
        )

    def remaining(self) -> int:
        return max(0, int(self.budget_tokens) - int(self.spent_tokens))

    def is_usable(self, now: Optional[str] = None) -> bool:
        if self.status != "active":
            return False
        ts = now or _utc()
        if self.expires_at and ts >= self.expires_at:
            return False
        return self.remaining() > 0 or self.budget_tokens == 0


class MandateChain:
    """In-memory / store-backed grant tree for one workspace (or all)."""

    def __init__(self, nodes: Optional[dict[str, dict[str, Any]]] = None) -> None:
        self.nodes: dict[str, dict[str, Any]] = dict(nodes or {})

    def get(self, grant_id: str) -> dict[str, Any]:
        n = self.nodes.get(grant_id)
        if not n:
            raise KeyError("grant_missing")
        return n

    def issue_root(
        self,
        *,
        workspace_id: str,
        mandate_id: str,
        grantor: str,
        grantee: str,
        scopes: Optional[list[str]] = None,
        budget_tokens: int = 0,
        expires_at: str = "",
    ) -> dict[str, Any]:
        if not workspace_id or not mandate_id or not grantor or not grantee:
            raise ValueError("grant_missing_fields")
        if int(budget_tokens) < 0:
            raise ValueError("negative_budget")
        node = GrantNode(
            grant_id=_id(),
            workspace_id=workspace_id,
            mandate_id=mandate_id,
            grantor=grantor,
            grantee=grantee,
            scopes=sorted(set(scopes or [])),
            budget_tokens=int(budget_tokens),
            parent_id=None,
            expires_at=expires_at,
            depth=0,
        )
        d = node.to_dict()
        d["seal"] = _seal(d)
        self.nodes[d["grant_id"]] = d
        return d

    def delegate(
        self,
        parent_id: str,
        *,
        grantee: str,
        grantor: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        budget_tokens: Optional[int] = None,
        expires_at: str = "",
    ) -> dict[str, Any]:
        parent = self.get(parent_id)
        if parent.get("status") != "active":
            raise PermissionError("parent_not_active")
        if parent.get("expires_at") and _utc() >= parent["expires_at"]:
            raise PermissionError("parent_expired")
        parent_remaining = max(0, int(parent["budget_tokens"]) - int(parent.get("spent_tokens") or 0))
        # Child budget cannot exceed parent remaining
        if budget_tokens is None:
            child_budget = parent_remaining
        else:
            child_budget = int(budget_tokens)
            if child_budget < 0:
                raise ValueError("negative_budget")
            if child_budget > parent_remaining:
                raise PermissionError("child_budget_exceeds_parent")
        child_scopes = attenuate_scopes(list(parent.get("scopes") or []), list(scopes or []))
        # Expiry cannot extend past parent
        child_exp = expires_at or str(parent.get("expires_at") or "")
        if parent.get("expires_at") and child_exp and child_exp > parent["expires_at"]:
            child_exp = parent["expires_at"]
        node = GrantNode(
            grant_id=_id(),
            workspace_id=str(parent["workspace_id"]),
            mandate_id=str(parent["mandate_id"]),
            grantor=str(grantor or parent["grantee"]),
            grantee=grantee,
            scopes=child_scopes,
            budget_tokens=child_budget,
            parent_id=parent_id,
            expires_at=child_exp,
            depth=int(parent.get("depth") or 0) + 1,
        )
        d = node.to_dict()
        d["seal"] = _seal(d)
        self.nodes[d["grant_id"]] = d
        return d

    def children(self, grant_id: str) -> list[str]:
        return [gid for gid, n in self.nodes.items() if n.get("parent_id") == grant_id]

    def descendants(self, grant_id: str) -> list[str]:
        out: list[str] = []
        stack = list(self.children(grant_id))
        while stack:
            cid = stack.pop()
            out.append(cid)
            stack.extend(self.children(cid))
        return out

    def ancestors(self, grant_id: str) -> list[str]:
        out: list[str] = []
        cur = self.get(grant_id)
        while cur.get("parent_id"):
            pid = cur["parent_id"]
            out.append(pid)
            cur = self.get(pid)
        return out

    def revoke(
        self,
        grant_id: str,
        *,
        reason: str = "revoked",
        cascade: bool = True,
    ) -> dict[str, Any]:
        """Revoke grant; cascade fences all descendants (CMN-10)."""
        node = self.get(grant_id)
        now = _utc()
        revoked_ids = [grant_id]
        node["status"] = "revoked"
        node["revoked_at"] = now
        node["revoke_reason"] = reason
        self.nodes[grant_id] = node
        if cascade:
            for did in self.descendants(grant_id):
                child = self.nodes[did]
                if child.get("status") == "active":
                    child["status"] = "fenced"
                    child["revoked_at"] = now
                    child["revoke_reason"] = f"cascade:{grant_id}:{reason}"
                    self.nodes[did] = child
                    revoked_ids.append(did)
        return {
            "schema": SCHEMA,
            "revoked": grant_id,
            "fenced": revoked_ids[1:],
            "all": revoked_ids,
            "reason": reason,
            "at": now,
        }

    def charge(self, grant_id: str, tokens: int) -> dict[str, Any]:
        """Debit grant; fail-closed if insufficient or not active.
        Also checks ancestor remaining ceilings conceptually via own remaining.
        """
        tokens = int(tokens)
        if tokens < 0:
            raise ValueError("negative_charge")
        node = self.get(grant_id)
        if not GrantNode.from_dict(node).is_usable():
            # refresh expiry
            if node.get("expires_at") and _utc() >= node["expires_at"] and node.get("status") == "active":
                node["status"] = "expired"
                self.nodes[grant_id] = node
            raise PermissionError(f"grant_unusable:{node.get('status')}")
        # Walk ancestors - none may be revoked/fenced
        for aid in self.ancestors(grant_id):
            an = self.nodes[aid]
            if an.get("status") != "active":
                raise PermissionError(f"ancestor_unusable:{aid}:{an.get('status')}")
        rem = max(0, int(node["budget_tokens"]) - int(node.get("spent_tokens") or 0))
        if node["budget_tokens"] > 0 and tokens > rem:
            raise PermissionError("grant_budget_exceeded")
        node["spent_tokens"] = int(node.get("spent_tokens") or 0) + tokens
        self.nodes[grant_id] = node
        return {
            "grant_id": grant_id,
            "charged": tokens,
            "spent_tokens": node["spent_tokens"],
            "remaining_tokens": max(0, int(node["budget_tokens"]) - int(node["spent_tokens"])),
        }

    def assert_action(
        self,
        grant_id: str,
        *,
        scope: str = "",
        tokens: int = 0,
    ) -> dict[str, Any]:
        """Pre-flight: grant usable, scope allowed, optional charge preview."""
        node = self.get(grant_id)
        g = GrantNode.from_dict(node)
        if not g.is_usable():
            raise PermissionError(f"grant_unusable:{g.status}")
        for aid in self.ancestors(grant_id):
            if self.nodes[aid].get("status") != "active":
                raise PermissionError(f"ancestor_unusable:{aid}")
        if scope and g.scopes and scope not in g.scopes:
            raise PermissionError(f"scope_denied:{scope}")
        rem = g.remaining()
        if g.budget_tokens > 0 and tokens > rem:
            raise PermissionError("grant_budget_exceeded")
        return {
            "ok": True,
            "grant_id": grant_id,
            "scopes": g.scopes,
            "remaining_tokens": rem,
            "seal": node.get("seal"),
            "depth": g.depth,
            "chain": [grant_id] + self.ancestors(grant_id),
        }

    def list_workspace(self, workspace_id: str) -> list[dict[str, Any]]:
        return [n for n in self.nodes.values() if n.get("workspace_id") == workspace_id]

    def verify_seal(self, grant_id: str) -> bool:
        node = self.get(grant_id)
        return node.get("seal") == _seal(node)
