# Polkadot Chain E2E Validation

This runbook defines the deterministic wallet-signed DID lifecycle + auth flow used for Polkadot integration validation in CI and local environments.

## Script

- `scripts/interop/run_polkadot_chain_e2e.sh`

The script performs:

1. Devnet startup (`zombienet`, `omni-dev`, or `cargo-node` backend).
2. Resolver startup in `RESOLVER_BACKEND=chain` mode.
3. OIDC bridge and API gateway startup.
4. BYOI write-path enforcement checks:
   - direct backend mutation endpoint is blocked in chain mode
   - tx-intent route is required
5. Full wallet-signed DID lifecycle:
   - create
   - update
   - rotate key
   - deactivate
   - recover
6. Failure-injection scenarios:
   - unauthorized signer rejection
   - nonce conflict rejection
   - transient RPC disconnect handling
7. DID-auth/OIDC smoke:
   - authorize bootstrap
   - challenge issuance
   - wallet signature verify
   - authorization code redirect check
   - token exchange
8. Artifact and trace export.

## CI-Equivalent Local Command

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=omni-dev \
PROFILE=dev \
WALLET_SIGNER_URI=//Alice \
UNAUTHORIZED_SIGNER_URI=//Bob \
./scripts/interop/run_polkadot_chain_e2e.sh
```

## Full Relay + Parachain Local Command

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=zombienet \
PROFILE=dev \
WALLET_SIGNER_URI=//Alice \
UNAUTHORIZED_SIGNER_URI=//Bob \
./scripts/interop/run_polkadot_chain_e2e.sh
```

## Required Tools

- `cargo`
- `curl`
- `jq`
- `openssl`

Optional signer controls:

- `WALLET_SIGNER_URI` (default `//Alice`)
- `UNAUTHORIZED_SIGNER_URI` (default `//Bob`)

`zombienet` backend also requires:

- `zombienet`
- `polkadot`
- `polkadot-omni-node`

## Guardrails

The script includes:

- readiness gates for chain and services
- finalized-head checks before chain-mode mutations
- tx-intent + tx-status finalization checks for each lifecycle operation
- deterministic failure-injection assertions (unauthorized signer, nonce conflict, RPC disconnect)
- HTTP retry loops for lifecycle/auth requests
- deterministic artifact/report output on success and failure

## Output Artifacts

Default output directory: `artifacts/polkadot-e2e`

- `report.json`: run outcome summary including `lifecycleComplete`, `authComplete`, `failureInjectionComplete`, signer accounts, and tx receipts.
- `resolver.log`, `oidc.log`, `vc.log`, `gateway.log`: service logs.
- `devnet.log`: devnet supervisor log.
- `traces/*.json`: endpoint and chain RPC traces used for debugging.
- `traces/tx-receipts.jsonl`: operation-wise extrinsic hash/block/nonce/signer ledger for create/update/rotate/deactivate/recover.
- `keys/`: ephemeral E2E signing keys generated for the run.

## Failure Triage

1. Inspect `artifacts/polkadot-e2e/report.json`.
2. Confirm all gates are true:
   - `lifecycleComplete`
   - `authComplete`
   - `failureInjectionComplete`
3. Confirm chain finalized head in `artifacts/polkadot-e2e/traces/chain-finalized-head.json`.
4. Inspect tx receipts and status traces:
   - `traces/tx-receipts.jsonl`
   - `traces/tx-status-*.json`
5. Inspect failure-injection traces:
   - `traces/failure-backend-write-blocked.json`
   - `traces/failure-unauthorized-signer.json`
   - `traces/failure-nonce-conflict.json`
   - `traces/failure-transient-rpc-disconnect.json`
6. Inspect auth traces (`auth-challenge.json`, `auth-verify.json`, `auth-token.json`).
7. Review `resolver.log`, `oidc.log`, `vc.log`, `gateway.log`, and `devnet.log`.
