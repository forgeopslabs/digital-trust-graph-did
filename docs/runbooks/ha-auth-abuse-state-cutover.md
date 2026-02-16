# HA Auth/Abuse State Cutover Runbook

This runbook defines the production migration from local sqlite-backed state to managed Redis for:

- OIDC auth challenge/code state (`oidc-bridge-service`)
- Gateway abuse/rate-limit counters (`api-gateway`)

## Target Architecture

- `oidc-bridge-service`:
  - `OIDC_AUTH_STATE_BACKEND=redis`
  - `OIDC_AUTH_STATE_REDIS_URL` from `dtg-runtime-secrets.oidcAuthStateRedisUrl`
  - per-operation timeout/retry controls:
    - `OIDC_AUTH_STATE_REDIS_TIMEOUT_MS`
    - `OIDC_AUTH_STATE_REDIS_MAX_RETRIES`
- `api-gateway`:
  - `ABUSE_LIMIT_BACKEND=redis`
  - `ABUSE_LIMIT_REDIS_URL` from `dtg-runtime-secrets.abuseRedisUrl`
  - per-operation timeout/retry controls:
    - `ABUSE_LIMIT_REDIS_TIMEOUT_MS`
    - `ABUSE_LIMIT_REDIS_RETRIES`

## Rollout Strategy (Phased Cutover)

1. Pre-checks:
   - Redis endpoint reachable from cluster.
   - Redis TLS/auth configured by platform team.
   - `dtg-runtime-secrets` contains both Redis URLs.
2. Canary:
   - Deploy one `oidc-bridge-service` and one `api-gateway` pod with Redis backend.
   - Keep remaining pods on previous backend only during canary window.
3. Validate:
   - `/readyz` returns backend values:
     - OIDC: `"authStateBackend": "redis"`
     - Gateway: `"abuseLimitBackend": "redis"`
   - Run end-to-end auth smoke flow and abuse-control smoke.
4. Full rollout:
   - Roll all pods in staging, then preprod, then production.
5. Post-cutover verification:
   - Run Redis HA tests: `scripts/reliability/run_ha_state_backend_tests.sh`
   - Confirm no spike in auth `503` and gateway `429` anomaly metrics.

## Rollback Procedure

1. If Redis availability is degraded, halt rollout.
2. Revert deployments:
   - OIDC: set `OIDC_AUTH_STATE_BACKEND=memory` (or `sqlite` in non-prod), restart pods.
   - Gateway: set `ABUSE_LIMIT_BACKEND=memory` (or `sqlite` in non-prod), restart pods.
3. Re-run smoke auth flow.
4. Record rollback trigger and evidence in release folder.

Note: rolling back to `memory` drops in-flight auth/challenge state and distributed abuse counters.

## Failover and Correctness Validation

Run these tests before production promotion:

```bash
./scripts/reliability/run_ha_state_backend_tests.sh
```

With Redis available (`TEST_REDIS_URL` set), this validates:

- one-time challenge consumption across replicas
- one-time authorization-code take across replicas
- distributed abuse-limit consistency across replicas

Outage tests validate fail-closed behavior:

- auth-state store outage returns `503`
- abuse backend outage returns `503`

### Manual Failover Drill Matrix

Execute at least once per release cycle in preprod:

1. Redis node restart:
   - restart the primary Redis pod/node
   - verify OIDC/gateway recover without replay-window regressions
2. Network partition simulation:
   - temporarily block service egress to Redis (NetworkPolicy deny)
   - verify fail-closed `503` behavior
   - restore network and verify recovery
3. Backend failover:
   - trigger managed Redis failover event
   - verify service readiness returns healthy and auth flow resumes

## Evidence Requirements

Attach these artifacts to release evidence:

- Redis HA test output
- `/readyz` payloads from OIDC and gateway
- rollout timestamps and deployment revisions
- rollback drill output (at least once per quarter)
