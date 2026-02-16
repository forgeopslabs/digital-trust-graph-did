# SLOs, Dashboards, and Alerting

This runbook defines measurable SLOs, dashboard assets, and alert thresholds for M3 rollout.

## SLO Definitions

Measurement window: rolling 28 days.

### Resolver Latency SLO

- SLI: p95 latency for `GET /v1/dids/{did}`
- Target: `<= 250ms`
- Error budget policy: page when 10-minute rolling p95 exceeds threshold.

PromQL reference:

```promql
histogram_quantile(
  0.95,
  sum(rate(http_request_duration_ms_bucket{service="resolver",route="/v1/dids/{did}",method="GET"}[5m])) by (le)
)
```

### Auth Success Rate SLO

- SLI: DID-auth verification success ratio (`auth_verify_total`)
- Target: `>= 99.5%`
- Error budget policy: page when 10-minute rolling success ratio is below threshold.

PromQL reference:

```promql
sum(rate(auth_verify_total{service="oidc",result="success"}[5m]))
/
clamp_min(sum(rate(auth_verify_total{service="oidc"}[5m])), 1)
```

### Gateway Availability SLO

- SLI: non-5xx gateway request ratio
- Target: `>= 99.9%`
- Error budget policy: page when 10-minute rolling availability drops below threshold.

PromQL reference:

```promql
sum(rate(http_requests_total{service="gateway",status!~"5.."}[5m]))
/
clamp_min(sum(rate(http_requests_total{service="gateway"}[5m])), 1)
```

## Dashboard Assets

Dashboard template source:

- `ops/grafana/digital-trust-graph-slo-dashboard.json`

Recommended dashboard URLs (replace host/workspace as needed):

- `https://grafana.example.com/d/dtg-slo-overview/digital-trust-graph-slo-dashboard`
- `https://grafana.example.com/d/dtg-auth-security/did-auth-security-signals`

Managed observability pipeline config:

- `ops/observability/otel-collector-config.yaml`
- `ops/alerting/alertmanager-routing.yaml`

## Alerts

Alert rule source:

- `ops/alerting/digital-trust-graph-alert-rules.yaml`

Alert thresholds:

- `ResolverLatencyP95High`: resolver p95 latency > `250ms` for 10m (`severity=page`).
- `OidcAuthSuccessRateLow`: auth success ratio < `99.5%` for 10m (`severity=page`).
- `GatewayAvailabilityLow`: availability < `99.9%` for 10m (`severity=page`).
- `ReplayDenialsSpike`: replay denials > `2 req/s` over 5m (`severity=warn`).
- `AbuseRejectionsSpike`: abuse-control rejects > `5 req/s` over 5m (`severity=warn`).
- `OidcSignatureFailuresSpike`: OIDC signature failures > `2 req/s` over 5m (`severity=warn`).
- `GatewayRateLimitSaturation`: gateway `429` ratio > `15%` over 5m (`severity=warn`).

Routing/escalation policy:

- `severity=page` -> PagerDuty (`pagerduty-critical`) + `#dtg-oncall-critical`
- `severity=warn` -> `#dtg-oncall-warn`
- Warn alerts are inhibited when matching page alerts are active.

BYOI migration-specific thresholds:

- `WalletWriteSuccessLow`: finalized wallet-signed tx ratio < `99%` for 10m (`severity=warn`) and < `98%` (`severity=page`).
- `UnauthorizedSignerSpike`: unauthorized signer rejection rate > 3x 24h baseline for 10m (`severity=warn`).
- `NonceConflictSpike`: nonce conflict rate > 2x 24h baseline for 10m (`severity=warn`).
- `AuthConversionDrop`: challenge->token conversion drop > 2% versus 24h baseline (`severity=warn`).

## On-Call Response

1. `severity=page`:
- acknowledge within 5 minutes.
- open incident timeline and attach affected dashboard links.
- follow `docs/runbooks/security-incident-response.md` if replay/abuse patterns are involved.

2. `severity=warn`:
- acknowledge within 15 minutes.
- verify if spike is deployment-related.
- tune rate limits or escalate to incident if sustained beyond 30 minutes.

## Alert Acknowledgement Drill

Run monthly acknowledgement drill through routing test alerts and record:

- alert fired timestamp
- on-call acknowledgement timestamp
- acknowledgement latency
- escalation outcome

## Load-Test Inputs

SLO baseline load scenarios are executed using:

- `scripts/run_load_tests.sh`
- `services/oidc-bridge-service/examples/load_test_baseline.rs`

Latest captured baseline artifact:

- `docs/runbooks/load-test-baseline.latest.json`
