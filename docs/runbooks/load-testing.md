# Load Testing Runbook

This runbook defines high-concurrency load scenarios for DID resolution and DID-auth flows.

## Scenarios

### Scenario A: DID Resolution Concurrency

- Endpoint: `GET /v1/dids/{did}`
- Purpose: validate resolver latency and gateway-read path under concurrent reads.
- Metric outputs:
  - success rate
  - p50/p95/p99 latency
  - throughput (requests/sec)

### Scenario B: DID-Auth Challenge + Verify Concurrency

- Endpoints:
  - `POST /did/challenge`
  - `POST /did/verify`
- Purpose: validate challenge issuance and signature verification path under concurrent auth attempts.
- Metric outputs:
  - successful verification ratio
  - p50/p95/p99 latency
  - throughput (successful auths/sec)

## Execution

Run the automated local baseline:

```bash
./scripts/run_load_tests.sh
```

Optional tuning:

```bash
CONCURRENCY=50 ITERATIONS=500 ./scripts/run_load_tests.sh
```

Artifacts generated:

- timestamped JSON: `docs/runbooks/load-test-artifacts/load-baseline-<timestamp>.json`
- latest mirror: `docs/runbooks/load-test-baseline.latest.json`
- service logs:
  - `docs/runbooks/load-test-artifacts/resolver-<timestamp>.log`
  - `docs/runbooks/load-test-artifacts/oidc-<timestamp>.log`

## Baseline Capture Policy

- capture a baseline before each release candidate.
- store the JSON artifact in `docs/runbooks/load-test-artifacts/`.
- update release notes with any SLO-impacting regression.

## Failure Triage

1. resolver scenario fails:
- check resolver log for request errors and validation failures.
- verify DID seed creation succeeded before scenario start.

2. auth scenario fails:
- inspect challenge issuance volume and verification rejects.
- inspect replay or invalid-signature spikes.
- correlate with `abuse_control_decision` logs.

3. throughput collapse with high reject ratio:
- check if rate limiting is too aggressive for test profile.
- rerun with adjusted `RATE_LIMIT_MAX_REQUESTS` for benchmark context.
