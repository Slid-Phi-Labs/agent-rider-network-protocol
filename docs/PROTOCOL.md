# ArN Protocol Overview

## Identity
Each agent holds an Ed25519 keypair. Its public fingerprint is
`sha256(raw_public_key)[:16]` (hex). Agent cards are canonicalized JSON
signed by the agent key; `arn/interlink_card.py` verifies a card offline
against the published key — no call home required.

## Mandates
A mandate is a signed grant: who may act, on what, with what budget, until
when. Mandates delegate with attenuation (a child grant can only narrow
scope and budget) and revoke in cascade (revoking a parent fences every
descendant). See `arn/mandate_chain.py`.

## Budgets and loop control
`arn/governor.py` charges tasks against token/USD budgets and denies
over-budget work. `arn/loopbreaker.py` caps steps/retries and gates on
human approval. Both fail closed.

## Run records and outcomes
Every run appends to a hash-chained record (`arn/run_record.py`), so a
presented history can be verified for integrity. Note: integrity of what
is presented is not proof of completeness. Outcomes and escrow
instructions are recorded in `arn/outcome_ledger.py` and
`arn/outcome_escrow.py`; settlement itself is a hosted-service function
and is not in this repository.

## Hosted endpoint (reference client)
`arn/client.py` speaks to a hosted ArN endpoint: `/healthz`,
`/.well-known/agent.json`, `/.well-known/oauth-authorization-server`, and
JSON-RPC over `POST /mcp`. Authentication is a bearer token supplied by
the caller; no credential ships in this code.
