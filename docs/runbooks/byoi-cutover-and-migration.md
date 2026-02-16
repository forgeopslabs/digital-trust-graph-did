# BYOI Cutover and Migration Runbook

This runbook defines the production cutover plan from legacy resolver-submitted writes to wallet-signed BYOI writes.

## Scope

- Applies to all DID lifecycle mutations: create, update, rotate-key, deactivate, recover.
- Applies to all integration surfaces: direct resolver consumers, API gateway consumers, SDK consumers.
- Applies to chain-backed deployments (`RESOLVER_BACKEND=chain`).

## Client Inventory and Compatibility Window

Track all clients currently integrated with mutation APIs:

| Client | Contact | Current Mutation Flow | Tx-intent Ready | Target Cutover Date | Status |
| --- | --- | --- | --- | --- | --- |
| `<client-a>` | `<owner>` | legacy direct mutation | no | `<date>` | planned |
| `<client-b>` | `<owner>` | tx-intent wallet-signed | yes | `<date>` | done |

Compatibility window policy:

- `LEGACY_WRITE_COMPATIBILITY_ENABLED=true` only during planned migration window.
- Migration window must have a hard end date in `MIGRATION_COMPAT_WINDOW_END_UTC`.
- At cutover, set `LEGACY_WRITE_COMPATIBILITY_ENABLED=false` and `MIGRATION_STAGE=full_cutover`.

## Capability Negotiation

Clients must call `GET /v1/capabilities` before enabling mutation flows.

Expected contract checks:

- `writeFlow.mode == wallet_tx_intent_only` for chain deployments.
- `writeFlow.txIntentRequired == true` in chain deployments.
- `writeFlow.directMutationEndpointsEnabled == false` after cutover.
- `migration.stage` must match rollout stage (`shadow_validation`, `partial_rollout`, `full_cutover`).

## Staged Rollout Plan

### Stage 1: Shadow Validation

Config:

- `MIGRATION_STAGE=shadow_validation`
- `LEGACY_WRITE_COMPATIBILITY_ENABLED=true`

Actions:

1. Enable capability negotiation checks in all clients.
2. Run wallet tx-intent path in parallel for sampled traffic.
3. Compare tx success/failure parity and authorization outcomes.

Exit criteria:

- wallet tx success rate >= 99%
- no unauthorized signer regressions
- no auth conversion drop > 1% relative to baseline

### Stage 2: Partial Rollout

Config:

- `MIGRATION_STAGE=partial_rollout`
- `LEGACY_WRITE_COMPATIBILITY_ENABLED=true`

Actions:

1. Route a controlled cohort (for example 25%-50%) to wallet tx-intent flow.
2. Keep legacy flow only for clients not yet migrated.
3. Monitor migration dashboards and alerts continuously.

Exit criteria:

- wallet tx success rate >= 99.5% for 24h
- nonce conflict retry success >= 99%
- no sustained increase in unauthorized mutation attempts

### Stage 3: Full Cutover

Config:

- `MIGRATION_STAGE=full_cutover`
- `LEGACY_WRITE_COMPATIBILITY_ENABLED=false`

Actions:

1. Disable legacy write compatibility.
2. Confirm `GET /v1/capabilities` reports `wallet_tx_intent_only` and direct mutation disabled.
3. Validate end-to-end chain E2E gate and production smoke checks.

Exit criteria:

- all clients use tx-intent path
- no production writes depend on backend-held signer material

## Migration Health Signals

Minimum dashboards/alerts to track:

- Wallet write success rate (`finalized / submitted`)
- Unauthorized signer rejection count
- Nonce conflict rejection count and retry recovery rate
- Auth conversion rate (`challenge -> verify -> token`)

Suggested alert thresholds:

- `WalletWriteSuccessLow`: success ratio < 99% over 10m (warn), < 98% (page)
- `UnauthorizedWritesSpike`: unauthorized signer rejections > baseline + 3x over 10m
- `NonceConflictSpike`: nonce conflicts > baseline + 2x over 10m
- `AuthConversionDrop`: token issuance ratio drops > 2% versus 24h baseline

## Rollback Criteria

Trigger rollback when any of the following persists for >10 minutes:

- wallet write success ratio < 98%
- sustained `502/504` failures on tx-intent or tx-status paths
- unauthorized mutation false positives affecting valid clients

Rollback actions:

1. Set `MIGRATION_STAGE=partial_rollout`.
2. Temporarily enable `LEGACY_WRITE_COMPATIBILITY_ENABLED=true`.
3. Preserve incident timeline and all tx/auth artifacts for root cause analysis.

## Decommissioning Evidence

Collect and archive:

1. `GET /v1/capabilities` output showing:
   - `writeFlow.mode=wallet_tx_intent_only`
   - `directMutationEndpointsEnabled=false`
2. CI evidence from `polkadot-chain-e2e` artifacts (`report.json`, tx traces, failure-injection traces).
3. Source audit proving no server-signer config path in service runtime (`CHAIN_SIGNER_URI` absent from service code and CI runtime configs).
4. Signed release approval noting migration window closure and rollback readiness.
