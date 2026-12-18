#!/usr/bin/env python3
"""B1 identity bridge: vendored card verify + Passport issue_from_card.

Allowed and declined cases, including the shared ACN protocol parity fixtures.
"""
from __future__ import annotations

import base64
import json
import sys
import tempfile
import unittest
from pathlib import Path

ARN = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ARN))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402

from arn.interlink_card import agent_id_for_pk, canonicalize, verify_card  # noqa: E402
from arn.passport import PassportDesk, _fp  # noqa: E402
from arn.run_record import RunRecord  # noqa: E402

# Synced from Slid-Phi-Labs/SlidPhiLabs at 603523933b8f32282c4177350ee2b1f55d2f5b5a.
# Source: docs/site/acn-protocol/schemas/fixtures/
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "agent-card"


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")


def make_card(priv: Ed25519PrivateKey, *, expires_at="2036-01-01T00:00:00Z",
              caps=("chat", "model.route")) -> dict:
    raw = priv.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    payload = {
        "agent_id": agent_id_for_pk(raw), "caps": sorted(caps),
        "evidence_ref": None, "expires_at": expires_at,
        "issued_at": "2026-11-28T00:00:00Z", "pk": _b64(raw),
        "ring_id": "ring-1", "v": 1,
    }
    return {**payload, "sig": _b64(priv.sign(canonicalize(payload)))}


class CardVerifyTests(unittest.TestCase):
    def setUp(self):
        self.priv = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
        self.card = make_card(self.priv)

    def test_valid_allowed_tampered_and_selfchosen_declined(self):
        self.assertTrue(verify_card(self.card, expected_ring_id="ring-1")["ok"])
        bad = dict(self.card, caps=["chat", "admin"])
        self.assertEqual(verify_card(bad)["error"], "bad_signature")  # DECLINED
        bad2 = dict(self.card, agent_id="muse")
        self.assertEqual(verify_card(bad2)["error"], "agent_id_not_pk_bound")  # DECLINED
        self.assertEqual(verify_card(dict(self.card, admin=True))["error"],
                         "unsigned_extra_fields:admin")
        self.assertEqual(verify_card(None)["ok"], False)

    def test_expired_declined(self):
        old = make_card(self.priv, expires_at="2020-01-01T00:00:00Z")
        self.assertEqual(verify_card(old)["error"], "card_expired")

    def test_raw_pk_fingerprint_preserved(self):
        # Interlink vector: fp hashes decoded pk bytes, not base64 text.
        self.assertEqual(_fp("xZmphXhOz7_H3IN_Jt_9twv-Etd4ikApLnP9KndM4Lg"),
                         "39f2d5d987a73d4d")

    def test_shared_fixtures_parity(self):
        valid = json.loads((FIXTURES / "agent-card.valid.json").read_text(encoding="utf-8"))
        self.assertTrue(verify_card(valid)["ok"])  # ALLOWED
        tampered = json.loads((FIXTURES / "agent-card.tampered-caps.json").read_text(encoding="utf-8"))
        self.assertEqual(verify_card(tampered)["error"], "bad_signature")  # DECLINED
        selfchosen = json.loads((FIXTURES / "agent-card.selfchosen-id.json").read_text(encoding="utf-8"))
        self.assertEqual(verify_card(selfchosen)["error"], "agent_id_not_pk_bound")


class IssueFromCardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.record = RunRecord.create(self.root, "arn-card-test")
        self.desk = PassportDesk(self.record)
        self.priv = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)

    def tearDown(self):
        self.tmp.cleanup()

    def test_issue_from_card_allowed_snapshot_and_jwks(self):
        card = make_card(self.priv, expires_at="2036-01-01T00:00:00Z")
        p = self.desk.issue_from_card(
            card, charter_id="charter-1", charter_scopes=["chat", "receipt"])
        # scopes = caps INTERSECT charter scopes, frozen
        self.assertEqual(p.scopes, ["chat"])
        self.assertEqual(p.agent_id, card["agent_id"])
        self.assertEqual(p.agent_id, p.fp)
        # expires = min(card 2036, issued+24h) -> not the card expiry
        self.assertNotEqual(p.expires_at, "2036-01-01T00:00:00Z")
        snap = self.record.snapshot()["passport"]
        self.assertEqual(snap["agent_id"], card["agent_id"])
        self.assertEqual(snap["charter_id"], "charter-1")
        self.assertEqual(snap["scopes"], ["chat"])
        jwks = self.desk.jwks()
        self.assertEqual(jwks["keys"][0]["kty"], "OKP")
        self.assertEqual(jwks["keys"][0]["crv"], "Ed25519")
        self.assertEqual(jwks["keys"][0]["x"], card["pk"])
        self.assertEqual(jwks["keys"][0]["kid"], p.fp)
        self.assertEqual(jwks["revoked"], [])

    def test_card_expiry_caps_passport_expiry(self):
        soon = "2026-12-31T00:00:00Z"
        # now_iso before expiry so card verifies; passport inherits sooner expiry
        p = self.desk.issue_from_card(
            make_card(self.priv, expires_at=soon), charter_id="c1",
            now_iso="2026-12-01T00:00:00Z")
        # min(soon, real-now+24h): real now is 2026-12+, so soon or +24h wins;
        # either way passport never outlives the card
        self.assertLessEqual(p.expires_at, soon)

    def test_tampered_card_declined_no_passport(self):
        bad = dict(make_card(self.priv), caps=["admin"])
        with self.assertRaises(ValueError) as cm:  # DECLINED
            self.desk.issue_from_card(bad, charter_id="c1")
        self.assertIn("card_rejected:bad_signature", str(cm.exception))
        self.assertIsNone(self.desk.current)

    def test_live_pk_required_and_revoke_accumulates(self):
        with self.assertRaises(ValueError):  # DECLINED: label pk for live issue
            self.desk.issue(peer_id="x", pk="test-pk", charter_id="c",
                            require_live_pk=True)
        p = self.desk.issue_from_card(make_card(self.priv), charter_id="c1")
        self.desk.revoke("test")
        jwks = self.desk.jwks()
        self.assertEqual([r["kid"] for r in jwks["revoked"]], [p.fp])
        revoked_ev = [e for e in self.record.events
                      if e["kind"] == "passport.revoked"][0]
        self.assertEqual(revoked_ev["payload"]["passport"]["agent_id"], p.agent_id)


if __name__ == "__main__":
    unittest.main()
