#!/usr/bin/env bash
set -euo pipefail

REPO="keaz/digital-trust-graph-did"
PROJECT_NUMBER="3"
PROJECT_OWNER="keaz"
PROJECT_ID="PVT_kwHOAIE3l84BPCqp"
MILESTONE_TITLE="M8 OIDC4VP + OIDC4VCI"

FIELD_PRIORITY_ID="PVTSSF_lAHOAIE3l84BPCqpzg9kTlQ"
FIELD_AREA_ID="PVTSSF_lAHOAIE3l84BPCqpzg9kTlg"

PRIORITY_P0="766c01a8"
PRIORITY_P1="91322153"

AREA_RUNTIME="b3d1c624"
AREA_RESOLVER="0369095d"
AREA_AUTH="5df85e5c"
AREA_VC="676e19ce"
AREA_SDK="00b304e8"
AREA_DEVOPS="2944697b"
AREA_SECURITY="b9080cbf"
AREA_DOCS="4ac7f631"

TMP_DIR=""
MILESTONE_NUMBER=""
declare -a CREATED_URLS=()

cleanup() {
  if [[ -n "${TMP_DIR}" && -d "${TMP_DIR}" ]]; then
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT

require_command() {
  local cmd="$1"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "required command not found: ${cmd}" >&2
    exit 1
  fi
}

preflight() {
  require_command gh
  require_command jq

  echo "Running preflight checks..."
  env -u GITHUB_TOKEN gh auth status >/dev/null
  env -u GITHUB_TOKEN gh repo view "${REPO}" >/dev/null
  env -u GITHUB_TOKEN gh project view "${PROJECT_NUMBER}" --owner "${PROJECT_OWNER}" >/dev/null
}

ensure_milestone() {
  local milestones_json count
  milestones_json="$(env -u GITHUB_TOKEN gh api "repos/${REPO}/milestones?state=all&per_page=100")"

  count="$(printf '%s' "${milestones_json}" \
    | jq -r --arg title "${MILESTONE_TITLE}" '[.[] | select(.title == $title)] | length')"

  if [[ "${count}" -gt 1 ]]; then
    echo "multiple milestones found with title '${MILESTONE_TITLE}'; aborting." >&2
    exit 1
  fi

  if [[ "${count}" -eq 0 ]]; then
    echo "Creating milestone: ${MILESTONE_TITLE}"
    env -u GITHUB_TOKEN gh api -X POST "repos/${REPO}/milestones" \
      -f title="${MILESTONE_TITLE}" >/dev/null
    milestones_json="$(env -u GITHUB_TOKEN gh api "repos/${REPO}/milestones?state=all&per_page=100")"
  fi

  MILESTONE_NUMBER="$(printf '%s' "${milestones_json}" \
    | jq -r --arg title "${MILESTONE_TITLE}" '.[] | select(.title == $title) | .number' \
    | head -n1)"

  if [[ -z "${MILESTONE_NUMBER}" || "${MILESTONE_NUMBER}" == "null" ]]; then
    echo "failed to resolve milestone number for '${MILESTONE_TITLE}'." >&2
    exit 1
  fi

  echo "Using milestone '${MILESTONE_TITLE}' (#${MILESTONE_NUMBER})."
}

issue_exists_by_title() {
  local title="$1"
  local matches_json
  matches_json="$(env -u GITHUB_TOKEN gh issue list \
    --repo "${REPO}" \
    --state all \
    --search "\"${title}\" in:title" \
    --limit 200 \
    --json title)"

  printf '%s' "${matches_json}" \
    | jq -e --arg title "${title}" '.[] | select(.title == $title)' >/dev/null 2>&1
}

validate_issue_body() {
  local issue_url="$1"
  local body
  body="$(env -u GITHUB_TOKEN gh issue view "${issue_url}" --repo "${REPO}" --json body --jq '.body')"

  if ! grep -Fq "## Objective" <<<"${body}"; then
    echo "issue body missing Objective: ${issue_url}" >&2
    exit 1
  fi
  if ! grep -Fq "## Requirements" <<<"${body}"; then
    echo "issue body missing Requirements: ${issue_url}" >&2
    exit 1
  fi
  if ! grep -Fq "## Acceptance Criteria" <<<"${body}"; then
    echo "issue body missing Acceptance Criteria: ${issue_url}" >&2
    exit 1
  fi
  if ! grep -Fq "## Definition of Done" <<<"${body}"; then
    echo "issue body missing Definition of Done: ${issue_url}" >&2
    exit 1
  fi
  if ! grep -Fq "cargo clippy --workspace --all-targets -- -D warnings" <<<"${body}"; then
    echo "issue body missing clippy DoD item: ${issue_url}" >&2
    exit 1
  fi
}

create_issue() {
  local title="$1"
  local labels_csv="$2"
  local priority_id="$3"
  local area_id="$4"
  local body_file="$5"

  if issue_exists_by_title "${title}"; then
    echo "issue with title already exists, refusing to create duplicate: ${title}" >&2
    exit 1
  fi

  local label_args=()
  IFS=',' read -r -a labels <<<"${labels_csv}"
  for label in "${labels[@]}"; do
    label_args+=("--label" "$label")
  done

  local issue_url item_id
  issue_url="$(env -u GITHUB_TOKEN gh issue create \
    --repo "${REPO}" \
    --title "${title}" \
    --body-file "${body_file}" \
    --milestone "${MILESTONE_TITLE}" \
    "${label_args[@]}")"

  item_id="$(env -u GITHUB_TOKEN gh project item-add "${PROJECT_NUMBER}" \
    --owner "${PROJECT_OWNER}" \
    --url "${issue_url}" \
    --format json \
    --jq '.id')"

  env -u GITHUB_TOKEN gh project item-edit \
    --id "${item_id}" \
    --project-id "${PROJECT_ID}" \
    --field-id "${FIELD_PRIORITY_ID}" \
    --single-select-option-id "${priority_id}" >/dev/null

  env -u GITHUB_TOKEN gh project item-edit \
    --id "${item_id}" \
    --project-id "${PROJECT_ID}" \
    --field-id "${FIELD_AREA_ID}" \
    --single-select-option-id "${area_id}" >/dev/null

  validate_issue_body "${issue_url}"
  CREATED_URLS+=("${issue_url}")
  echo "Created and added: ${issue_url}"
}

write_dod_block() {
  cat <<'MD'
## Definition of Done
- [ ] Tests added/updated and passing locally (command used is documented in the issue updates).
- [ ] `cargo clippy --workspace --all-targets -- -D warnings` passes.
- [ ] Code committed and pushed to GitHub branch, and PR is linked in the issue.
MD
}

create_issue_bodies() {
  TMP_DIR="$(mktemp -d)"

  cat > "${TMP_DIR}/m8-00.md" <<'MD'
## Objective
Coordinate and deliver dual-stack OIDC4VP/OIDC4VCI adoption while preserving current DID-auth/OIDC and VC flows during migration.

## Requirements
- Define target architecture for dual-stack OIDC4VP/OIDC4VCI and legacy compatibility boundaries.
- Define dependency order and rollout checkpoints for M8-01 through M8-10.
- Define migration gates for canary, partial rollout, full cutover, and rollback.
- Track and sequence child tasks to avoid integration deadlocks.

## Acceptance Criteria
- All M8 child issues are created, linked, and sequenced.
- Rollout and cutover gates are explicitly documented and reviewable.
- Dual-stack compatibility constraints are documented and actionable.

## Subtasks
- [ ] M8-01: Implement OIDC4VP metadata and authorization request-object flow
- [ ] M8-02: Implement OIDC4VP response handling (direct_post/direct_post.jwt)
- [ ] M8-03: Implement OIDC4VCI issuer metadata and credential offer flow
- [ ] M8-04: Implement OIDC4VCI token grants and c_nonce lifecycle
- [ ] M8-05: Implement OIDC4VCI credential issuance endpoint (SD-JWT VC phase 1)
- [ ] M8-06: Add blockchain anchoring for encrypted VC/VP references + hashes
- [ ] M8-07: Upgrade Rust/TypeScript SDKs for OIDC4VP/OIDC4VCI
- [ ] M8-08: Update sample RP wallet app and runbooks for OIDC4VP/OIDC4VCI
- [ ] M8-09: Security hardening and threat-model updates for OIDC4VP/OIDC4VCI
- [ ] M8-10: Add CI interop gates and rollout checklist for M8 cutover
MD
  write_dod_block >> "${TMP_DIR}/m8-00.md"

  cat > "${TMP_DIR}/m8-01.md" <<'MD'
## Objective
Implement OIDC4VP discovery metadata and authorization request-object flow.

## Requirements
- Add OIDC4VP metadata endpoints and required discovery fields.
- Implement authorization request-object creation/validation pipeline.
- Enforce nonce/state/session binding for request-object lifecycle.
- Ensure compatibility with existing auth service contracts in dual-stack mode.

## Acceptance Criteria
- Conformant OIDC4VP authorization request-objects are generated and validated end-to-end.
- Invalid request-objects are rejected with deterministic error taxonomy.
- Discovery metadata is test-covered and documented.
MD
  write_dod_block >> "${TMP_DIR}/m8-01.md"

  cat > "${TMP_DIR}/m8-02.md" <<'MD'
## Objective
Implement OIDC4VP response handling for `direct_post` and `direct_post.jwt`.

## Requirements
- Add VP response endpoints for `direct_post` and `direct_post.jwt`.
- Validate `vp_token` and `presentation_submission` semantics.
- Enforce replay defenses and transaction binding checks.
- Provide deterministic error mapping for tampered or mismatched submissions.

## Acceptance Criteria
- Valid VP submissions are accepted and produce expected verification outcomes.
- Replayed, tampered, and mismatched VP submissions are rejected deterministically.
- Response handling path has unit/integration test coverage.
MD
  write_dod_block >> "${TMP_DIR}/m8-02.md"

  cat > "${TMP_DIR}/m8-03.md" <<'MD'
## Objective
Implement OIDC4VCI credential issuer metadata and credential offer flow.

## Requirements
- Add credential issuer metadata endpoint(s) required by OIDC4VCI.
- Implement credential offer creation and serving (by value and/or URI contract as decided in implementation).
- Bind offers to issuer configuration and supported credential types.
- Document interoperability assumptions for wallet consumption.

## Acceptance Criteria
- Wallet can discover issuer metadata and retrieve a valid credential offer.
- Invalid or expired offers are rejected with deterministic errors.
- Offer flow is covered by integration tests and runbook updates.
MD
  write_dod_block >> "${TMP_DIR}/m8-03.md"

  cat > "${TMP_DIR}/m8-04.md" <<'MD'
## Objective
Implement OIDC4VCI token grant handling and `c_nonce` lifecycle controls.

## Requirements
- Support pre-authorized code and authorization-code grant handling for issuance sessions.
- Implement secure `c_nonce` issue/rotate/expire behavior.
- Enforce grant replay protections and token binding constraints.
- Align token endpoint behavior with OIDC4VCI error semantics.

## Acceptance Criteria
- Token issuance succeeds for valid grants and proof prerequisites.
- Invalid, expired, or replayed grants are rejected correctly.
- `c_nonce` lifecycle behavior is covered by automated tests.
MD
  write_dod_block >> "${TMP_DIR}/m8-04.md"

  cat > "${TMP_DIR}/m8-05.md" <<'MD'
## Objective
Implement OIDC4VCI credential issuance endpoint for SD-JWT VC phase 1.

## Requirements
- Implement credential endpoint proof validation for configured credential types.
- Issue SD-JWT VC payloads with deterministic claim and signing rules.
- Define and implement deferred and batch issuance policy handling.
- Ensure issuer state and proof validation telemetry is captured.

## Acceptance Criteria
- Credential issuance succeeds for valid proofs and issuance grants.
- Invalid proof/nonce/grant scenarios fail deterministically.
- Deferred and batch handling behavior is documented and test-covered.
MD
  write_dod_block >> "${TMP_DIR}/m8-05.md"

  cat > "${TMP_DIR}/m8-06.md" <<'MD'
## Objective
Add blockchain anchoring for encrypted VC/VP references and integrity hashes.

## Requirements
- Persist on-chain anchors for VC/VP integrity and status.
- Keep credential/presentation payloads off-chain and encrypted while anchoring references and hashes.
- Add verification logic to detect hash/reference mismatch.
- Expose anchor queryability for audit and troubleshooting.

## Acceptance Criteria
- Anchor records are persisted and retrievable for issued credentials/presentations.
- Verification path rejects mismatched hash/reference conditions.
- Anchoring behavior is covered by integration tests and operational docs.
MD
  write_dod_block >> "${TMP_DIR}/m8-06.md"

  cat > "${TMP_DIR}/m8-07.md" <<'MD'
## Objective
Upgrade Rust and TypeScript SDKs for OIDC4VP/OIDC4VCI interoperability.

## Requirements
- Add typed SDK client methods for OIDC4VP and OIDC4VCI flows.
- Add runnable examples for wallet/RP integration paths.
- Preserve backward compatibility for existing DID-auth methods during dual-stack period.
- Document API changes and migration guidance.

## Acceptance Criteria
- SDK examples compile and run for OIDC4VP/OIDC4VCI core paths.
- Legacy DID-auth SDK methods remain operational in dual-stack mode.
- SDK tests cover new methods and expected failure scenarios.
MD
  write_dod_block >> "${TMP_DIR}/m8-07.md"

  cat > "${TMP_DIR}/m8-08.md" <<'MD'
## Objective
Update sample RP wallet app and runbooks for OIDC4VP/OIDC4VCI flows.

## Requirements
- Update sample app flow to new OIDC4VP/OIDC4VCI endpoint contracts.
- Update runbooks with setup, execution, and troubleshooting for the new flows.
- Keep dual-stack guidance explicit for migration window.
- Ensure docs include expected request/response artifacts and validation outcomes.

## Acceptance Criteria
- Updated sample app executes documented OIDC4VP/OIDC4VCI flow successfully.
- Runbooks are reproducible and cover end-to-end setup to token/credential exchange.
- Documentation review confirms consistency with implemented behavior.
MD
  write_dod_block >> "${TMP_DIR}/m8-08.md"

  cat > "${TMP_DIR}/m8-09.md" <<'MD'
## Objective
Implement security hardening and threat-model updates for OIDC4VP/OIDC4VCI.

## Requirements
- Extend threat model for OIDC4VP/OIDC4VCI attack surfaces and trust boundaries.
- Add negative security tests for replay, tampering, substitution, and flow abuse.
- Tighten abuse controls/rate limits/logging for new endpoints.
- Update incident response and security runbook references for new protocols.

## Acceptance Criteria
- Security regression tests for OIDC4VP/OIDC4VCI run in CI and pass.
- Threat model and runbook updates are published and linked.
- Audit logs provide sufficient forensic context for new auth/issuance flows.
MD
  write_dod_block >> "${TMP_DIR}/m8-09.md"

  cat > "${TMP_DIR}/m8-10.md" <<'MD'
## Objective
Add CI interoperability gates and release rollout checklist for M8 cutover.

## Requirements
- Add CI end-to-end interop workflow coverage for OIDC4VP/OIDC4VCI paths.
- Add deterministic artifacts for troubleshooting failed interop checks.
- Add release checklist gates for M8 validation and rollback criteria.
- Ensure go-live runbooks reference M8 protocol validation steps.

## Acceptance Criteria
- CI reliably blocks regressions in OIDC4VP/OIDC4VCI interop flows.
- Release checklist includes explicit M8 validation and rollback gates.
- Artifact outputs are sufficient for root-cause analysis without rerunning immediately.
MD
  write_dod_block >> "${TMP_DIR}/m8-10.md"
}

post_create_checks() {
  local milestone_count open_count

  milestone_count="$(env -u GITHUB_TOKEN gh api "repos/${REPO}/milestones?state=all&per_page=100" \
    | jq -r --arg title "${MILESTONE_TITLE}" '[.[] | select(.title == $title)] | length')"

  if [[ "${milestone_count}" -ne 1 ]]; then
    echo "milestone validation failed: expected 1, found ${milestone_count}" >&2
    exit 1
  fi

  open_count="$(env -u GITHUB_TOKEN gh issue list \
    --repo "${REPO}" \
    --state open \
    --search "M8- in:title" \
    --limit 200 \
    --json title \
    | jq -r '[.[] | select(.title | test("^M8-"))] | length')"

  if [[ "${open_count}" -ne 11 ]]; then
    echo "issue count validation failed: expected 11 open M8 issues, found ${open_count}" >&2
    exit 1
  fi
}

main() {
  preflight
  ensure_milestone
  create_issue_bodies

  create_issue "M8-00: OIDC4VP/OIDC4VCI dual-stack adoption epic" \
    "auth,p0" \
    "${PRIORITY_P0}" \
    "${AREA_AUTH}" \
    "${TMP_DIR}/m8-00.md"

  create_issue "M8-01: Implement OIDC4VP metadata and authorization request-object flow" \
    "auth,p0" \
    "${PRIORITY_P0}" \
    "${AREA_AUTH}" \
    "${TMP_DIR}/m8-01.md"

  create_issue "M8-02: Implement OIDC4VP response handling (direct_post/direct_post.jwt)" \
    "auth,p0" \
    "${PRIORITY_P0}" \
    "${AREA_AUTH}" \
    "${TMP_DIR}/m8-02.md"

  create_issue "M8-03: Implement OIDC4VCI issuer metadata and credential offer flow" \
    "vc,p0" \
    "${PRIORITY_P0}" \
    "${AREA_VC}" \
    "${TMP_DIR}/m8-03.md"

  create_issue "M8-04: Implement OIDC4VCI token grants and c_nonce lifecycle" \
    "auth,p0" \
    "${PRIORITY_P0}" \
    "${AREA_AUTH}" \
    "${TMP_DIR}/m8-04.md"

  create_issue "M8-05: Implement OIDC4VCI credential issuance endpoint (SD-JWT VC phase 1)" \
    "vc,p0" \
    "${PRIORITY_P0}" \
    "${AREA_VC}" \
    "${TMP_DIR}/m8-05.md"

  create_issue "M8-06: Add blockchain anchoring for encrypted VC/VP references + hashes" \
    "runtime,resolver,p0" \
    "${PRIORITY_P0}" \
    "${AREA_RESOLVER}" \
    "${TMP_DIR}/m8-06.md"

  create_issue "M8-07: Upgrade Rust/TypeScript SDKs for OIDC4VP/OIDC4VCI" \
    "sdk,p1" \
    "${PRIORITY_P1}" \
    "${AREA_SDK}" \
    "${TMP_DIR}/m8-07.md"

  create_issue "M8-08: Update sample RP wallet app and runbooks for OIDC4VP/OIDC4VCI" \
    "docs,p1" \
    "${PRIORITY_P1}" \
    "${AREA_DOCS}" \
    "${TMP_DIR}/m8-08.md"

  create_issue "M8-09: Security hardening and threat-model updates for OIDC4VP/OIDC4VCI" \
    "security,auth,p0" \
    "${PRIORITY_P0}" \
    "${AREA_SECURITY}" \
    "${TMP_DIR}/m8-09.md"

  create_issue "M8-10: Add CI interop gates and rollout checklist for M8 cutover" \
    "devops,p1" \
    "${PRIORITY_P1}" \
    "${AREA_DEVOPS}" \
    "${TMP_DIR}/m8-10.md"

  post_create_checks

  echo
  echo "Created ${#CREATED_URLS[@]} issues under milestone '${MILESTONE_TITLE}'."
  echo "Issue URLs:"
  for url in "${CREATED_URLS[@]}"; do
    echo "- ${url}"
  done
}

main "$@"
