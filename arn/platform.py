"""ArN platform facade - boots all plan modules on one RunRecord."""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import FIRST_RELEASE, TEN_MODULES, __version__
from .cachelint import CacheLint
from .drift_radar import DriftRadar
from .failure_foundry import FailureFoundry
from .fold_api import FoldAPI
from .governor import Governor
from .loopbreaker import LoopBreaker
from .outcome_escrow import OutcomeEscrow
from .outcome_ledger import OutcomeLedger
from .passport import PassportDesk
from .replay_vault import ReplayVault
from .route_bench import RouteBench
from .run_record import RunRecord


@dataclass
class Platform:
    root: Path
    record: RunRecord
    passport: PassportDesk
    governor: Governor
    loopbreaker: LoopBreaker
    cachelint: CacheLint
    outcome_ledger: OutcomeLedger
    replay_vault: ReplayVault
    fold_api: FoldAPI
    drift_radar: DriftRadar
    route_bench: RouteBench
    failure_foundry: FailureFoundry
    outcome_escrow: OutcomeEscrow

    @property
    def run_id(self) -> str:
        return self.record.run_id

    def panels(self) -> dict[str, Any]:
        return {
            "passport": self.passport.jwks_status(),
            "governor": self.governor.panel(),
            "loopbreaker": self.loopbreaker.panel(),
            "cachelint": self.cachelint.panel(),
            "outcome_ledger": self.outcome_ledger.panel(),
            "replay_vault": self.replay_vault.panel(),
            "fold_api": self.fold_api.panel(),
            "drift_radar": self.drift_radar.panel(),
            "route_bench": self.route_bench.panel(),
            "failure_foundry": self.failure_foundry.panel(),
            "outcome_escrow": self.outcome_escrow.panel(),
            "run": self.record.snapshot(),
        }

    def status(self) -> dict[str, Any]:
        return {
            "schema": "arn.platform.v1",
            "version": __version__,
            "first_release": list(FIRST_RELEASE),
            "ten_modules": list(TEN_MODULES),
            "run_id": self.run_id,
            "head_hash": self.record.head_hash,
            "modules": {name: "ready" for name in TEN_MODULES},
            "panels": self.panels(),
        }

    def seal_replay(self, label: str = "checkpoint") -> dict[str, Any]:
        return self.replay_vault.seal(panels=self.panels(), label=label)


def boot_platform(
    root: Path | str,
    run_id: Optional[str] = None,
    *,
    peer_id: Optional[str] = None,
    pk: Optional[str] = None,
    charter_id: Optional[str] = None,
    membership: str = "admitted",
    scopes: Optional[list[str]] = None,
    ring_id: str = "",
) -> Platform:
    """Create chamber/<run>/arn run record and wire all plan modules.

    If peer_id/pk/charter_id provided, issues a Passport immediately.
    """
    root_p = Path(root)
    record = RunRecord.create(root_p, run_id=run_id)
    passport = PassportDesk(record)
    plat = Platform(
        root=root_p,
        record=record,
        passport=passport,
        governor=Governor(record, passport),
        loopbreaker=LoopBreaker(record, passport),
        cachelint=CacheLint(record),
        outcome_ledger=OutcomeLedger(record),
        replay_vault=ReplayVault(record),
        fold_api=FoldAPI(record),
        drift_radar=DriftRadar(record),
        route_bench=RouteBench(record),
        failure_foundry=FailureFoundry(record),
        outcome_escrow=OutcomeEscrow(record),
    )
    record.append(
        "platform.booted",
        {
            "version": __version__,
            "modules": list(TEN_MODULES),
        },
    )
    if peer_id and pk and charter_id:
        passport.issue(
            peer_id=peer_id,
            pk=pk,
            charter_id=charter_id,
            membership=membership,
            scopes=scopes,
            ring_id=ring_id,
        )
    return plat
