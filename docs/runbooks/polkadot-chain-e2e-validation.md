# Polkadot Chain E2E Validation

This runbook defines the deterministic DID lifecycle + auth smoke flow used for Polkadot integration validation in CI and local environments.

## Script

- `scripts/interop/run_polkadot_chain_e2e.sh`

The script performs:

1. Devnet startup (`zombienet`, `omni-dev`, or `cargo-node` backend).
2. Resolver startup in `RESOLVER_BACKEND=chain` mode.
3. OIDC bridge and API gateway startup.
4. Full DID lifecycle smoke:
   - create
   - update
   - rotate key
   - deactivate
   - recover
5. DID-auth/OIDC smoke:
   - authorize bootstrap
   - challenge issuance
   - wallet signature verify
   - authorization code redirect check
   - token exchange
6. Artifact and trace export.

## CI-Equivalent Local Command

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=omni-dev \
PROFILE=dev \
./scripts/interop/run_polkadot_chain_e2e.sh
```

## Full Relay + Parachain Local Command

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=zombienet \
PROFILE=dev \
./scripts/interop/run_polkadot_chain_e2e.sh
```

## Required Tools

- `cargo`
- `curl`
- `jq`
- `openssl`

`zombienet` backend also requires:

- `zombienet`
- `polkadot`
- `polkadot-omni-node`

## Guardrails

The script includes:

- readiness gates for chain and services
- finalized-head checks before chain-mode mutations
- HTTP retry loops for lifecycle/auth requests
- deterministic artifact/report output on success and failure

## Output Artifacts

Default output directory: `artifacts/polkadot-e2e`

- `report.json`: run outcome summary (backend, DID, lifecycle/auth completion, chain endpoints).
- `resolver.log`, `oidc.log`, `vc.log`, `gateway.log`: service logs.
- `devnet.log`: devnet supervisor log.
- `traces/*.json`: endpoint and chain RPC traces used for debugging.
- `keys/`: ephemeral E2E signing keys generated for the run.

## Failure Triage

1. Inspect `artifacts/polkadot-e2e/report.json`.
2. Confirm chain finalized head in `artifacts/polkadot-e2e/traces/chain-finalized-head.json`.
3. Inspect DID lifecycle traces (`did-create.json`, `did-update.json`, `did-rotate.json`, `did-deactivate.json`, `did-recover.json`).
4. Inspect auth traces (`auth-challenge.json`, `auth-verify.json`, `auth-token.json`).
5. Review `resolver.log`, `oidc.log`, `vc.log`, `gateway.log`, and `devnet.log`.
