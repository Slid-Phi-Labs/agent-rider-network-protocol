#!/usr/bin/env python3
"""First-release ArN platform - offline, fail-closed, hash integrity."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ARN = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ARN))

from arn import FIRST_RELEASE, TEN_MODULES, boot_platform  # noqa: E402
from arn.governor import BudgetExceeded  # noqa: E402
from arn.loopbreaker import LoopTripped  # noqa: E402
from arn.replay_vault import ReplayVault  # noqa: E402
from arn.run_record import RunRecord  # noqa: E402


class PlatformBootTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _boot(self, run_id: str = "arn-test-platform"):
        return boot_platform(
            self.root,
            run_id,
            peer_id="grok",
            pk="test-pk-grok",
            charter_id="cb23ee79-test",
            membership="admitted",
            scopes=["chat", "receipt"],
            ring_id="f78f1be4-test",
        )

    def test_first_release_modules_ready(self):
        p = self._boot()
        st = p.status()
        self.assertEqual(set(st["modules"]), set(TEN_MODULES))
        self.assertTrue(set(FIRST_RELEASE).issubset(set(st["modules"])))
        self.assertTrue(all(v == "ready" for v in st["modules"].values()))
        self.assertTrue((self.root / "chamber" / p.run_id / "arn" / "run.jsonl").exists())
        self.assertTrue(p.passport.current is not None)
        self.assertTrue(p.passport.current.is_usable())

    def test_passport_refuses_pending_and_revokes(self):
        p = boot_platform(self.root, "arn-pass-pending")
        with self.assertRaises(ValueError):
            p.passport.issue(
                peer_id="x",
                pk="pk",
                charter_id="c",
                membership="pending",
            )
        p.passport.issue(peer_id="muse", pk="pk2", charter_id="c1")
        p.passport.revoke("test")
        with self.assertRaises(PermissionError):
            p.passport.assert_usable()
        self.assertIn(p.passport.current.fp, p.passport.jwks_status()["revoke_list"])

    def test_passport_fingerprint_matches_interlink_raw_pk(self):
        # Real Muse agent-card vector: agent_id/fp must hash decoded pk bytes,
        # not the base64url text (which yields 7dfd506455308d89).
        p = boot_platform(
            self.root,
            "arn-passport-raw-fp",
            peer_id="muse",
            pk="xZmphXhOz7_H3IN_Jt_9twv-Etd4ikApLnP9KndM4Lg",
            charter_id="cb23ee79-740d-4bd7-846e-35b3d7e5bc4a",
            membership="founder",
            scopes=["chat", "model.route", "receipt"],
            ring_id="f78f1be441b6d56ea8131e8faa17a0e1",
        )
        self.assertEqual(p.passport.current.fp, "39f2d5d987a73d4d")

    def test_governor_fail_closed_over_budget(self):
        p = self._boot("arn-gov")
        p.governor.open_task("t1", limit_tokens=100)
        p.governor.charge("t1", tokens=40)
        with self.assertRaises(BudgetExceeded):
            p.governor.charge("t1", tokens=70)
        # spent unchanged after deny
        self.assertEqual(p.governor.tasks["t1"].spent_tokens, 40)

    def test_loopbreaker_trips_on_max_steps(self):
        p = self._boot("arn-loop")
        p.loopbreaker.arm("t1", max_steps=2, max_retries=1)
        p.loopbreaker.step("t1")
        p.loopbreaker.step("t1")
        with self.assertRaises(LoopTripped):
            p.loopbreaker.step("t1")

    def test_cachelint_flags_volatile_prefix_no_fake_savings(self):
        p = self._boot("arn-lint")
        prompt = (
            "Instructions: stop when done.\n"
            "nonce=abc123-volatile\n"
            + ("context dump " * 100)
        )
        report = p.cachelint.analyze(prompt, prefix_chars=512)
        codes = {f.code for f in report.findings}
        self.assertIn("volatile_in_prefix", codes)
        d = report.to_dict()
        self.assertNotIn("savings_pct", d)
        self.assertNotIn("avoid_pct", d)

    def test_outcome_and_replay_roundtrip(self):
        p = self._boot("arn-out")
        p.governor.open_task("t1", limit_tokens=50, outcome_id="o1")
        p.outcome_ledger.open("o1", "t1", summary="demo")
        p.governor.charge("t1", tokens=10)
        p.outcome_ledger.resolve("o1", status="success", metrics={"ok": True})
        p.governor.close_task("t1", outcome_id="o1")
        p.outcome_ledger.settle("o1")
        meta = p.seal_replay("unit")
        path = Path(meta["path"])
        self.assertTrue(path.exists())
        verified = ReplayVault.verify_file(path)
        self.assertTrue(verified["ok"])
        # Pack head is pre-seal; replay.sealed advances the live record head.
        self.assertEqual(verified["head_hash"], meta["head_hash"])
        self.assertEqual(verified["pack_hash"], meta["pack_hash"])
        self.assertNotEqual(p.record.head_hash, meta["head_hash"])

    def test_run_record_detects_tamper(self):
        p = self._boot("arn-tamper")
        trail = p.record.trail_path
        lines = trail.read_text(encoding="utf-8").splitlines()
        self.assertGreaterEqual(len(lines), 1)
        # corrupt first event payload
        ev = json.loads(lines[0])
        ev["payload"]["run_id"] = "forged"
        lines[0] = json.dumps(ev, sort_keys=True, separators=(",", ":"))
        trail.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with self.assertRaises(ValueError):
            RunRecord.load(self.root, p.run_id)

    def test_governor_requires_passport(self):
        p = boot_platform(self.root, "arn-nopass")
        with self.assertRaises(PermissionError):
            p.governor.open_task("t1", limit_tokens=10)

    def test_passport_sidecare_reloads_on_resume(self):
        p1 = self._boot("arn-resume")
        fp = p1.passport.current.fp
        # Second create resumes the same run.jsonl and reloads passport.json
        p2 = boot_platform(self.root, "arn-resume")
        self.assertIsNotNone(p2.passport.current)
        self.assertEqual(p2.passport.current.fp, fp)
        p2.passport.assert_usable()
        self.assertGreaterEqual(len(p2.record.events), 1)


if __name__ == "__main__":
    unittest.main()
