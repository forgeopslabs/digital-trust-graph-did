# Polkadot Runtime Upgrade and Operator Response

This runbook defines the production-oriented operating path for runtime upgrades, Subxt metadata regeneration, rollback control, and chain node incident response.

## Scope

Applies to:

- `chain/overlays/parachain-template/*` runtime and pallet changes
- `crates/did-chain-client/metadata/parachain.scale` metadata contract
- chain-mode services (`resolver-service`, `oidc-bridge-service`, `vc-service`, `api-gateway`)

## Runtime Upgrade Workflow

1. Prepare runtime change set
- Update runtime/pallet overlays in `chain/overlays/parachain-template`.
- Record upgrade rationale and compatibility notes in the linked issue/PR.

2. Build runtime artifact

```bash
./scripts/bootstrap_parachain_template.sh
```

- Verify Wasm artifact path:
  - `chain/parachain-template/target/release/wbuild/parachain-template-runtime/parachain_template_runtime.wasm`

3. Start chain profile for validation

```bash
DEVNET_BACKEND=omni-dev ./scripts/run_local_devnet.sh start dev
```

4. Regenerate typed chain metadata

```bash
./scripts/update_did_chain_metadata.sh ws://127.0.0.1:9944
```

5. Rebuild and validate contract consumers

```bash
cargo check -p did-chain-client --locked
cargo test -p did-chain-client --locked
cargo test -p resolver-service contract_ --locked
cargo clippy --workspace --all-targets -- -D warnings
```

6. Run chain-integrated smoke path

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=omni-dev \
PROFILE=dev \
./scripts/interop/run_polkadot_chain_e2e.sh
```

7. Promote through release flow
- Follow `docs/runbooks/release-checklist.md`.
- Ensure `polkadot-chain-e2e` CI job passes and artifacts are retained.

## Metadata Versioning and Compatibility Rules

- `crates/did-chain-client/metadata/parachain.scale` is a pinned runtime contract artifact and MUST be committed with runtime API-affecting changes.
- Runtime and metadata updates MUST ship together in the same release train.
- If metadata changes are additive but runtime behavior is unchanged, still run resolver contract tests to confirm decode/query stability.
- For each metadata update, capture:
  - runtime source commit SHA
  - metadata refresh command used
  - validation commands/results

## Runtime Rollback Strategy

1. Trigger rollback when one or more occur:
- chain-mode mutation endpoints return sustained 5xx from decode/RPC incompatibility.
- resolver cannot replay DID events from finalized blocks.
- auth decisions fail due to resolver/metadata incompatibility.

2. Rollback steps
- Revert runtime/service rollout to last compatible release set.
- Restore previous `crates/did-chain-client/metadata/parachain.scale` from the last known good tag.
- Redeploy resolver/auth/VC services with restored metadata.
- Re-run DID lifecycle and auth smoke tests.

3. Verification
- `GET /readyz` healthy for resolver, oidc, vc, gateway.
- finalized head progressing on chain RPC.
- resolver mutation/read paths and OIDC verify/token flow recover.

## Node/Collator Incident Response

### Scenario A: Collator/Parachain Node Down

Detection signals:

- chain RPC unavailable (`curl` fails to connect).
- finalized head no longer updates.
- gateway/resolver upstream 5xx for chain-backed paths.

Response:

1. Check devnet state:

```bash
./scripts/run_local_devnet.sh status dev
```

2. Inspect logs:

```bash
tail -n 200 .local/devnet/dev.log
```

3. Restart profile:

```bash
./scripts/run_local_devnet.sh stop dev
./scripts/run_local_devnet.sh start dev
```

4. Confirm finalized head progression:

```bash
curl -sS http://127.0.0.1:9944 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}'
```

### Scenario B: Finality Stalled

Detection signals:

- `chain_getFinalizedHead` returns same value over sustained intervals.
- high RPC latency/timeouts from resolver chain calls.

Response:

1. Confirm whether stall is relay/parachain specific (zombienet profiles).
2. Check node peer/connectivity logs in `.local/devnet/<profile>.log`.
3. Restart affected profile and re-check finalized head progression.
4. If persistent, freeze high-risk write paths and escalate to runtime/operator owner.

### Scenario C: Metadata/Runtime Mismatch

Detection signals:

- resolver chain-mode requests fail with decode/invalid data errors.
- DID mutations fail immediately after runtime upgrade.

Response:

1. Regenerate metadata:

```bash
./scripts/update_did_chain_metadata.sh ws://127.0.0.1:9944
```

2. Rebuild and restart affected services:

```bash
cargo check -p did-chain-client --locked
```

3. Re-run contract and smoke validations.
4. If mismatch persists, execute runtime rollback strategy above.

## On-Call Escalation and Communications

- `SEV-1`: no finalized progression + auth/resolution outage > 10 minutes.
- `SEV-2`: partial degradation with available mitigation.
- `SEV-3`: isolated/transient node instability.

For `SEV-1`:

1. Declare incident channel and owner.
2. Post updates every 15 minutes until stabilized.
3. Attach logs, `report.json`, and relevant trace artifacts from chain E2E runs.

## Post-Incident Checklist

- [ ] Root cause documented.
- [ ] Runtime/metadata compatibility gap tracked with owner.
- [ ] Regression tests/runbook updates added.
- [ ] Related GitHub issue and project item status updated.
