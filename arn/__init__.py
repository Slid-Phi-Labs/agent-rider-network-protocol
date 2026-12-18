"""ArN platform modules - offline, fail-closed, no spend.

Plan modules (10): Passport, Governor (PSI Meter), CacheLint, LoopBreaker,
OutcomeLedger, RouteBench, FailureFoundry, ReplayVault, FoldAPI, DriftRadar,
plus Outcome Escrow as the settlement interface beside OutcomeLedger.
"""
from __future__ import annotations

__version__ = "0.2.0"

# First usable release (ship gate for "usable")
FIRST_RELEASE = (
    "passport",
    "governor",
    "loopbreaker",
    "cachelint",
    "outcome_ledger",
    "replay_vault",
)

# Full plan product set (ten research modules + escrow)
TEN_MODULES = (
    "passport",
    "governor",
    "cachelint",
    "loopbreaker",
    "outcome_ledger",
    "route_bench",
    "failure_foundry",
    "replay_vault",
    "fold_api",
    "drift_radar",
    "outcome_escrow",
)

from .platform import Platform, boot_platform  # noqa: E402

__all__ = [
    "FIRST_RELEASE",
    "TEN_MODULES",
    "Platform",
    "boot_platform",
    "__version__",
]
