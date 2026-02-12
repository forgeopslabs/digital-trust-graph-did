#!/usr/bin/env bash
set -euo pipefail

REPO="keaz/digital-trust-graph-did"
PROJECT_NUMBER="3"
PROJECT_OWNER="keaz"
PROJECT_ID="PVT_kwHOAIE3l84BPCqp"

FIELD_PRIORITY_ID="PVTSSF_lAHOAIE3l84BPCqpzg9kTlQ"
FIELD_AREA_ID="PVTSSF_lAHOAIE3l84BPCqpzg9kTlg"

PRIORITY_P0="766c01a8"
PRIORITY_P1="91322153"
PRIORITY_P2="cdcc33ad"

AREA_RUNTIME="b3d1c624"
AREA_RESOLVER="0369095d"
AREA_AUTH="5df85e5c"
AREA_VC="676e19ce"
AREA_SDK="00b304e8"
AREA_DEVOPS="2944697b"
AREA_SECURITY="b9080cbf"
AREA_DOCS="4ac7f631"

create_issue() {
  local title="$1"
  local milestone="$2"
  local labels_csv="$3"
  local priority_id="$4"
  local area_id="$5"
  local body_file="$6"

  local label_args=()
  IFS=',' read -r -a labels <<<"${labels_csv}"
  for label in "${labels[@]}"; do
    label_args+=("--label" "$label")
  done

  local issue_url
  issue_url=$(env -u GITHUB_TOKEN gh issue create \
    --repo "$REPO" \
    --title "$title" \
    --body-file "$body_file" \
    --milestone "$milestone" \
    "${label_args[@]}")

  local item_id
  item_id=$(env -u GITHUB_TOKEN gh project item-add "$PROJECT_NUMBER" \
    --owner "$PROJECT_OWNER" \
    --url "$issue_url" \
    --format json \
    --jq '.id')

  env -u GITHUB_TOKEN gh project item-edit \
    --id "$item_id" \
    --project-id "$PROJECT_ID" \
    --field-id "$FIELD_PRIORITY_ID" \
    --single-select-option-id "$priority_id" >/dev/null

  env -u GITHUB_TOKEN gh project item-edit \
    --id "$item_id" \
    --project-id "$PROJECT_ID" \
    --field-id "$FIELD_AREA_ID" \
    --single-select-option-id "$area_id" >/dev/null

  echo "Created and added: $issue_url"
}

TMP_DIR=$(mktemp -d)
trap 'rm -rf "$TMP_DIR"' EXIT

cat > "$TMP_DIR/issue02.md" <<'MD'
## Objective
Bootstrap Polkadot SDK parachain template and define deterministic local devnet startup for runtime-oriented DID development.

## Detailed Tasks
- Clone and pin parachain template baseline under `chain/parachain-template`.
- Add bootstrap scripts for node startup and Wasm build verification.
- Document prerequisites and troubleshooting for macOS/Linux environments.
- Define local chain config profiles for `dev` and `staging-local`.

## Acceptance Criteria
- One command bootstraps template and verifies runtime Wasm artifact path.
- Devnet starts locally and produces finalized blocks.
- Runbook documents setup, start, stop, reset, and common failures.
MD
create_issue "M0-02: Bootstrap Polkadot SDK template and local devnet workflow" "M0 Foundation" "devops,runtime,p0" "$PRIORITY_P0" "$AREA_DEVOPS" "$TMP_DIR/issue02.md"

cat > "$TMP_DIR/issue03.md" <<'MD'
## Objective
Establish CI quality gates for formatting, linting, test execution, and build stability.

## Detailed Tasks
- Add GitHub Actions for `cargo fmt`, `cargo clippy -D warnings`, and `cargo test --workspace`.
- Add optional matrix jobs for service binaries and SDK package checks.
- Add branch protections and required checks documentation.
- Add dependency/cache strategy for reproducible CI performance.

## Acceptance Criteria
- PRs fail fast on format/lint/test regressions.
- CI runtime and cache behavior are documented.
- Required checks are listed in contributor docs.
MD
create_issue "M0-03: Implement CI quality gates and branch protections" "M0 Foundation" "devops,p0" "$PRIORITY_P0" "$AREA_DEVOPS" "$TMP_DIR/issue03.md"

cat > "$TMP_DIR/issue04.md" <<'MD'
## Objective
Create an observability baseline across resolver, OIDC bridge, and gateway services.

## Detailed Tasks
- Standardize structured logs with correlation/request IDs.
- Define baseline metrics (latency, error rate, throughput, replay denials).
- Add health check probes and readiness semantics.
- Write runbook for log/metric inspection in local and staging environments.

## Acceptance Criteria
- Services emit structured logs with shared correlation field.
- Metrics list and expected labels are documented.
- Operational runbook enables triage of common failures.
MD
create_issue "M0-04: Add service observability baseline and runbooks" "M0 Foundation" "devops,docs,p1" "$PRIORITY_P1" "$AREA_DEVOPS" "$TMP_DIR/issue04.md"

cat > "$TMP_DIR/issue05.md" <<'MD'
## Objective
Define runtime DID storage model and event schema aligned with W3C DID Core lifecycle.

## Detailed Tasks
- Specify storage maps for DID metadata, methods, services, versioning, and status.
- Define on-chain event schema for create/update/rotate/recover/deactivate.
- Define error codes and invariants (unique method IDs, stale version checks, deactivation guards).
- Document storage cost and growth constraints.

## Acceptance Criteria
- Runtime storage schema and event list are finalized in code/docs.
- Invariants are explicitly encoded and unit tested.
- Error codes are stable and documented.
MD
create_issue "M1-01: Implement runtime DID storage schema and event model" "M1 DID Core" "runtime,p0" "$PRIORITY_P0" "$AREA_RUNTIME" "$TMP_DIR/issue05.md"

cat > "$TMP_DIR/issue06.md" <<'MD'
## Objective
Implement `did_create`, `did_update`, and `did_deactivate` runtime extrinsics with deterministic validation.

## Detailed Tasks
- Implement create flow with ownership proof and fee checks.
- Implement update flow with optimistic version checks and patch validation.
- Implement deactivate flow with authorization checks.
- Emit canonical events and ensure deterministic ordering.

## Acceptance Criteria
- Extrinsics execute correctly with success/failure paths covered.
- Stale version and invalid signature scenarios are rejected.
- Event payloads contain sufficient data for resolver reconstruction.
MD
create_issue "M1-02: Implement create/update/deactivate runtime extrinsics" "M1 DID Core" "runtime,p0" "$PRIORITY_P0" "$AREA_RUNTIME" "$TMP_DIR/issue06.md"

cat > "$TMP_DIR/issue07.md" <<'MD'
## Objective
Implement key rotation and recovery runtime flows with strict authorization and replay controls.

## Detailed Tasks
- Implement `did_rotate_key` with previous key revocation semantics.
- Implement `did_recover` with recovery commitment/proof checks.
- Add constraints for compromised/deactivated transitions.
- Add eventing for auditability of rotation and recovery actions.

## Acceptance Criteria
- Rotation and recovery flows succeed for valid proofs and fail otherwise.
- Replay and invalid commitment scenarios are rejected.
- Resolver can reconstruct latest keys from events/state.
MD
create_issue "M1-03: Implement key rotation and recovery runtime extrinsics" "M1 DID Core" "runtime,security,p0" "$PRIORITY_P0" "$AREA_RUNTIME" "$TMP_DIR/issue07.md"

cat > "$TMP_DIR/issue08.md" <<'MD'
## Objective
Harden runtime behavior with deterministic tests and state transition property checks.

## Detailed Tasks
- Add unit tests for all lifecycle extrinsics and failure branches.
- Add property tests for DID state invariants across random operation sequences.
- Add weight benchmarking scaffolding and target baselines.
- Add regression tests for deactivated DID access restrictions.

## Acceptance Criteria
- Unit/property tests cover lifecycle happy and failure paths.
- Benchmarks are runnable and documented.
- Regression suite blocks invalid state transitions.
MD
create_issue "M1-04: Build runtime lifecycle test and benchmark suite" "M1 DID Core" "runtime,security,p1" "$PRIORITY_P1" "$AREA_RUNTIME" "$TMP_DIR/issue08.md"

cat > "$TMP_DIR/issue09.md" <<'MD'
## Objective
Connect resolver service to chain-backed state and expose DID resolution history APIs.

## Detailed Tasks
- Replace in-memory store path with chain query adapter interface.
- Implement version-aware DID document materialization.
- Add resolver cache with block-height-aware invalidation.
- Add response metadata fields for deactivated/versioned resolution.

## Acceptance Criteria
- Resolver returns chain-accurate DID documents.
- History endpoint provides ordered lifecycle events.
- Cache invalidates correctly on new finalized blocks.
MD
create_issue "M1-05: Implement chain-backed resolver and DID history APIs" "M1 DID Core" "resolver,p0" "$PRIORITY_P0" "$AREA_RESOLVER" "$TMP_DIR/issue09.md"

cat > "$TMP_DIR/issue10.md" <<'MD'
## Objective
Implement DID-native authentication challenge and verification flows for OIDC bridge.

## Detailed Tasks
- Build challenge issuance API with nonce, audience, domain binding, and expiry.
- Implement signature verification using resolved DID keys.
- Enforce one-time challenge usage and replay protection.
- Emit auth decision telemetry with error reason taxonomy.

## Acceptance Criteria
- Valid challenge-response yields authorization code.
- Replayed, expired, or mismatched challenges are rejected.
- Verification pipeline is covered by unit/integration tests.
MD
create_issue "M2-01: Implement DID challenge and signature verification pipeline" "M2 Auth + Integration" "auth,security,p0" "$PRIORITY_P0" "$AREA_AUTH" "$TMP_DIR/issue10.md"

cat > "$TMP_DIR/issue11.md" <<'MD'
## Objective
Complete OIDC bridge interoperability surface for relying-party login.

## Detailed Tasks
- Implement `/.well-known/openid-configuration`, `/authorize`, `/token`, and `/jwks.json` stability paths.
- Define auth code lifetime and exchange validation rules.
- Add RP integration sample and conformance tests.
- Document OIDC and DID-auth mapping semantics.

## Acceptance Criteria
- RP can complete full OIDC code flow backed by DID proofs.
- Token exchange rejects invalid/expired authorization codes.
- Integration sample is runnable and documented.
MD
create_issue "M2-02: Complete OIDC bridge endpoints and RP integration sample" "M2 Auth + Integration" "auth,p1" "$PRIORITY_P1" "$AREA_AUTH" "$TMP_DIR/issue11.md"

cat > "$TMP_DIR/issue12.md" <<'MD'
## Objective
Implement API gateway composition layer and GraphQL query surface for integrators.

## Detailed Tasks
- Add REST proxy flows for DID resolution and auth operations.
- Add GraphQL query for DID resolution and metadata fields.
- Add upstream timeout/retry/error mapping policy.
- Add integration tests for gateway -> resolver/OIDC paths.

## Acceptance Criteria
- Gateway exposes stable REST + GraphQL interfaces.
- Upstream failures map to predictable API errors.
- Integration tests verify proxy correctness and error behavior.
MD
create_issue "M2-03: Build REST/GraphQL API gateway integration layer" "M2 Auth + Integration" "resolver,auth,p1" "$PRIORITY_P1" "$AREA_RESOLVER" "$TMP_DIR/issue12.md"

cat > "$TMP_DIR/issue13.md" <<'MD'
## Objective
Ship Rust SDK for backend/verifier integration with typed DID/auth clients.

## Detailed Tasks
- Implement typed client APIs for DID lifecycle, challenge, and verification.
- Add robust error types and retry-safe request handling patterns.
- Publish usage examples for backend services and command-line utilities.
- Add SDK unit tests and minimal integration test harness.

## Acceptance Criteria
- SDK covers core DID and auth API paths.
- Error handling is typed and documented.
- Example integrations compile and run.
MD
create_issue "M2-04: Implement and document Rust integration SDK" "M2 Auth + Integration" "sdk,p1" "$PRIORITY_P1" "$AREA_SDK" "$TMP_DIR/issue13.md"

cat > "$TMP_DIR/issue14.md" <<'MD'
## Objective
Ship TypeScript SDK for web/mobile applications and browser-compatible signing helpers.

## Detailed Tasks
- Implement TS client wrappers for DID resolve/create and auth challenge/verify.
- Add browser-safe API surface and package build config.
- Provide integration samples for SPA/mobile frontend usage.
- Define API stability and semver policy for SDK consumers.

## Acceptance Criteria
- TS SDK compiles and supports core integration paths.
- Example app integration demonstrates login flow.
- Release/versioning policy is documented.
MD
create_issue "M2-05: Implement TypeScript SDK and browser integration examples" "M2 Auth + Integration" "sdk,p1" "$PRIORITY_P1" "$AREA_SDK" "$TMP_DIR/issue14.md"

cat > "$TMP_DIR/issue15.md" <<'MD'
## Objective
Implement JWT VC issuance, verification, and revocation checks anchored to DID resolution.

## Detailed Tasks
- Define VC schema binding and issuer policy controls.
- Implement issue/verify/revoke endpoints with DID-based key resolution.
- Add revocation status anchoring strategy and lookup API.
- Add conformance tests for valid/invalid/revoked credential scenarios.

## Acceptance Criteria
- JWT VC issue/verify/revoke paths are functional.
- Revoked credentials fail verification deterministically.
- VC test vectors are included and automated.
MD
create_issue "M3-01: Implement JWT VC issuance/verification/revocation service" "M3 VC + Hardening" "vc,p0" "$PRIORITY_P0" "$AREA_VC" "$TMP_DIR/issue15.md"

cat > "$TMP_DIR/issue16.md" <<'MD'
## Objective
Complete security hardening for auth and DID lifecycle operations.

## Detailed Tasks
- Produce threat model covering replay, phishing domain mismatch, key compromise, and downgrade vectors.
- Add negative security tests for signature substitution and nonce replay.
- Add rate-limiting and abuse mitigation policy for public endpoints.
- Document incident response process for compromised keys and abnormal auth events.

## Acceptance Criteria
- Threat model document approved and linked from architecture docs.
- Security regression tests run in CI.
- Abuse controls and incident runbook are published.
MD
create_issue "M3-02: Execute security hardening and threat-model test suite" "M3 VC + Hardening" "security,auth,p0" "$PRIORITY_P0" "$AREA_SECURITY" "$TMP_DIR/issue16.md"

cat > "$TMP_DIR/issue17.md" <<'MD'
## Objective
Define and validate performance and reliability targets before wider rollout.

## Detailed Tasks
- Define SLOs for resolver latency, auth success rate, and gateway availability.
- Add load test scenarios for high-concurrency DID resolution/auth.
- Build dashboards for latency/error/replay metrics.
- Define alert thresholds and on-call response guidance.

## Acceptance Criteria
- SLOs are documented and measurable.
- Load test baselines are captured and stored.
- Alerts and dashboard links are part of ops runbook.
MD
create_issue "M3-03: Add load testing, SLOs, dashboards, and alerting" "M3 VC + Hardening" "devops,security,p1" "$PRIORITY_P1" "$AREA_DEVOPS" "$TMP_DIR/issue17.md"

cat > "$TMP_DIR/issue18.md" <<'MD'
## Objective
Finalize production-ready documentation and release operations workflow.

## Detailed Tasks
- Add release checklist for runtime upgrades and service rollouts.
- Add rollback playbooks for runtime and API services.
- Add environment matrix and configuration source-of-truth docs.
- Add contributor onboarding for architecture, testing, and delivery flow.

## Acceptance Criteria
- Release/rollback runbooks are complete and peer-reviewed.
- Environment config guidance is explicit and versioned.
- Onboarding docs enable new contributor setup without tribal knowledge.
MD
create_issue "M3-04: Publish release, rollback, and operational runbooks" "M3 VC + Hardening" "docs,devops,p1" "$PRIORITY_P1" "$AREA_DOCS" "$TMP_DIR/issue18.md"

echo "Backlog creation complete."
