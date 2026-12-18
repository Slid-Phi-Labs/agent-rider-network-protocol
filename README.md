# Agent Rider Network — Protocol & Reference Client

Open-source protocol modules and reference client for the Agent Rider
Network (ArN): signed agent identity cards, mandate chains with cascading
revocation, budget governors, and hash-linked run records.

This repository is the **protocol and client**, extracted from the hosted
product. It does not contain the hosted service, signing keys, billing, or
enforcement controls. Enforcement in the hosted network is currently OFF;
nothing here claims otherwise.

## What's here

| Path | Role |
|------|------|
| `arn/passport.py` | Agent identity (Ed25519 fingerprint) |
| `arn/interlink_card.py` | Agent-card canonicalize + verify |
| `arn/mandate_chain.py` | Grants: issue / delegate (attenuate) / revoke cascade |
| `arn/governor.py` | Task budgets; over-budget deny |
| `arn/loopbreaker.py` | Max steps/retries + approval gate |
| `arn/run_record.py` | Hash-chained run record |
| `arn/outcome_ledger.py`, `arn/outcome_escrow.py` | Outcome records and hold/release instructions |
| `arn/replay_vault.py` | Sealed verifiable replay packs |
| `arn/client.py` | Stdlib reference client for a hosted endpoint |
| `arn/schemas/` | JSON schemas (passport, run record) |
| `docs/PROTOCOL.md` | Protocol overview |

## Quickstart

```bash
pip install cryptography   # only runtime dependency (card verify)
python -c "from arn import boot_platform; p=boot_platform('.', peer_id='demo', pk='testpk', charter_id='demo'); print(p.status()['modules'])"
python -m pytest tests -q
```

Reference client:

```python
from arn.client import ArnClient
c = ArnClient()                 # https://spl-arn.fly.dev
print(c.health())
print(c.agent_card())
# Authenticated calls: ArnClient(token="...") or ARN_TOKEN env var.
# Never commit a token.
```

## License

AGPL-3.0-or-later (see `LICENSE`), with a commercial license available
from Slid Phi Labs, Inc. (see `LICENSE.COMMERCIAL`). No trademark license.
Hosted-service keys and enforcement systems are not included and are not
licensed by this repository.

## Security

See `SECURITY.md`. Report issues to corey@slidphilabs.com.
