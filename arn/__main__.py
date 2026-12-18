"""CLI: python -m arn status|demo"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def cmd_status() -> int:
    from arn import FIRST_RELEASE, TEN_MODULES, __version__

    print(
        json.dumps(
            {
                "version": __version__,
                "first_release": list(FIRST_RELEASE),
                "modules": list(TEN_MODULES),
                "bridge": "arn/BRIDGE.md",
            },
            indent=2,
        )
    )
    return 0


def cmd_demo() -> int:
    from arn import boot_platform

    p = boot_platform(
        ROOT,
        peer_id="grok",
        pk="demo-pk-not-secret",
        charter_id="cb23ee79-demo",
        membership="admitted",
        scopes=["chat", "receipt"],
        ring_id="f78f1be4-demo",
    )
    p.governor.open_task("demo-task", limit_tokens=200)
    p.loopbreaker.arm("demo-task", max_steps=8, max_retries=2)
    p.loopbreaker.step("demo-task", label="plan")
    p.cachelint.analyze(
        "Instructions: stop when done.\n" + ("stable context " * 40),
        prefix_chars=256,
    )
    p.fold_api.fold(
        "Quantum error correction protects qubits. Classical relays forward packets.",
        "quantum qubits",
        budget=20,
    )
    p.drift_radar.evaluate({"x": 1}, {"x": 5}, thresholds={"x": 2})
    p.route_bench.run()
    p.failure_foundry.generate()
    digest = "b" * 64
    p.outcome_escrow.hold(task_id="demo-task", amount_cents=25, expected_digest=digest)
    p.governor.charge("demo-task", tokens=25, note="lint")
    p.outcome_ledger.open("demo-out", "demo-task", summary="demo ok")
    p.outcome_ledger.resolve("demo-out", status="success")
    p.governor.close_task("demo-task", outcome_id="demo-out")
    p.outcome_ledger.settle("demo-out")
    meta = p.seal_replay("demo")
    out = {
        "run_id": p.run_id,
        "modules": p.status()["modules"],
        "passport_usable": p.passport.current.is_usable() if p.passport.current else False,
        "replay": meta,
        "head_hash": p.record.head_hash,
    }
    print(json.dumps(out, indent=2))
    return 0


def main(argv: list[str]) -> int:
    cmd = (argv[1] if len(argv) > 1 else "status").lower()
    if cmd == "status":
        return cmd_status()
    if cmd == "demo":
        return cmd_demo()
    print("usage: python -m arn [status|demo]", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
