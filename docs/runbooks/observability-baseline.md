# Observability Baseline Runbook

This runbook standardizes logging, readiness probes, and baseline metrics expectations for:

- `resolver-service`
- `oidc-bridge-service`
- `api-gateway`

## Structured Logging

All services use:

- `tracing` + `tower_http::TraceLayer`
- shared correlation header: `x-request-id`
- request-id propagation via `SetRequestIdLayer` and `PropagateRequestIdLayer`

### Required log fields

- `request_id`
- `method`
- `uri`
- `status`
- `latency_ms` (from trace completion events)
- service-specific context fields where applicable

## Health and Readiness Probes

Each service exposes:

- `GET /healthz`: process liveness
- `GET /readyz`: dependency/readiness semantics

Readiness expectations:

- Resolver service: backend initialized and runtime block state queryable.
- OIDC bridge service: configured auth-state backend writable (`memory`, `sqlite`, or `redis`).
- API gateway: upstream resolver and OIDC `/healthz` endpoints reachable.

## Baseline Metrics Definition

Metrics are defined as operational baselines for dashboards/alerts:

- `http_requests_total{service,route,method,status}`
- `http_request_duration_ms{service,route,method,status}`
- `did_resolution_total{result,deactivated}`
- `did_replay_denials_total{reason}`
- `auth_challenge_total{result,reason}`
- `auth_verify_total{result,reason}`
- `abuse_control_total{service,scope,result,reason}`

Minimum label set:

- `service`
- `environment` (`local`, `staging-local`, `prod`)
- `result` (`success`, `error`)

## Local Triage Workflow

1. Start services with explicit `RUST_LOG` filters.
2. Generate request traffic through gateway and direct service endpoints.
3. Confirm `x-request-id` is present and consistent in logs.
4. On failure:
   - follow a single `request_id` across gateway and upstream services
   - correlate endpoint status and error body
   - inspect resolver runtime metadata and finalized block context if applicable

## Staging-Local Triage Workflow

1. Use `staging-local` chain profile from `scripts/run_local_devnet.sh`.
2. Validate `readyz` endpoints before traffic tests.
3. Collect logs by `request_id` for failed requests.
4. Distinguish failure domain:
   - gateway upstream/network
   - resolver runtime validation or authorization
   - OIDC challenge verification or replay protection

## Common Failure Patterns

- Missing `x-request-id` in client request:
  - service generates one automatically; verify response header propagation.
- Gateway `502 Bad Gateway`:
  - upstream service unavailable or timed out.
- Resolver `402 Payment Required`:
  - runtime actor account lacks required balance.
- OIDC `409 Conflict` for challenge:
  - challenge replay attempt detected.
- OIDC/Resolver `429 Too Many Requests`:
  - abuse control rate limit threshold exceeded for client identity/scope.
