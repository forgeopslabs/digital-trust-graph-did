#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
SCRIPT="${ROOT_DIR}/scripts/interop/validate_oidc4_contract_drift.sh"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

PASS_RUNBOOK="${TMP_DIR}/runbook.md"
cat > "${PASS_RUNBOOK}" <<'MD'
/oidc4vp/metadata
/oidc4vp/request-object
/oidc4vp/request-object/validate
/oidc4vp/response/direct-post
/oidc4vp/response/direct-post.jwt
/oidc4vci/metadata
/oidc4vci/credential-offers
/oidc4vci/credentials
/oidc4vci/deferred-credentials
/token
direct_post_jwt_encryption_supported
authorization_encryption_alg_values_supported
authorization_encryption_enc_values_supported
MD

PASS_BRIDGE="${TMP_DIR}/bridge.rs"
cat > "${PASS_BRIDGE}" <<'RS'
"response_modes_supported": ["direct_post", "direct_post.jwt"]
"direct_post_jwt_encryption_supported": false
"authorization_encryption_alg_values_supported": []
"authorization_encryption_enc_values_supported": []
encrypted direct_post.jwt responses are not enabled
RS

PASS_GATEWAY="${TMP_DIR}/gateway.rs"
cat > "${PASS_GATEWAY}" <<'RS'
/v1/auth/oidc4vp/metadata
/v1/auth/oidc4vp/request-object
/v1/auth/oidc4vp/request-object/validate
/v1/auth/oidc4vp/response/direct-post
/v1/auth/oidc4vp/response/direct-post.jwt
/v1/auth/oidc4vci/metadata
/v1/auth/oidc4vci/credential-offers
/v1/auth/oidc4vci/credentials
/v1/auth/oidc4vci/deferred-credentials
/v1/auth/token
direct_post_jwt_encryption_supported
RS

PASS_RUST_SDK="${TMP_DIR}/sdk-rust.rs"
cat > "${PASS_RUST_SDK}" <<'RS'
/v1/auth/oidc4vp/metadata
/v1/auth/oidc4vp/request-object
/v1/auth/oidc4vp/request-object/validate
/v1/auth/oidc4vp/response/direct-post
/v1/auth/oidc4vp/response/direct-post.jwt
/v1/auth/oidc4vci/metadata
/v1/auth/oidc4vci/credential-offers
/v1/auth/oidc4vci/credentials
/v1/auth/oidc4vci/deferred-credentials
/v1/auth/token
direct_post_jwt_encryption_supported
RS

PASS_TS_SDK="${TMP_DIR}/sdk-ts.ts"
cat > "${PASS_TS_SDK}" <<'TS'
/v1/auth/oidc4vp/metadata
/v1/auth/oidc4vp/request-object
/v1/auth/oidc4vp/request-object/validate
/v1/auth/oidc4vp/response/direct-post
/v1/auth/oidc4vp/response/direct-post.jwt
/v1/auth/oidc4vci/metadata
/v1/auth/oidc4vci/credential-offers
/v1/auth/oidc4vci/credentials
/v1/auth/oidc4vci/deferred-credentials
/v1/auth/token
TS

PASS_TS_SDK_TEST="${TMP_DIR}/sdk-ts-test.mjs"
cat > "${PASS_TS_SDK_TEST}" <<'TS'
direct_post_jwt_encryption_supported
TS

"${SCRIPT}" \
  --runbook "${PASS_RUNBOOK}" \
  --bridge "${PASS_BRIDGE}" \
  --gateway "${PASS_GATEWAY}" \
  --rust-sdk "${PASS_RUST_SDK}" \
  --ts-sdk "${PASS_TS_SDK}" \
  --ts-sdk-test "${PASS_TS_SDK_TEST}" \
  >/dev/null

FAIL_RUNBOOK="${TMP_DIR}/runbook-fail.md"
grep -v 'direct_post_jwt_encryption_supported' "${PASS_RUNBOOK}" > "${FAIL_RUNBOOK}"

if "${SCRIPT}" \
  --runbook "${FAIL_RUNBOOK}" \
  --bridge "${PASS_BRIDGE}" \
  --gateway "${PASS_GATEWAY}" \
  --rust-sdk "${PASS_RUST_SDK}" \
  --ts-sdk "${PASS_TS_SDK}" \
  --ts-sdk-test "${PASS_TS_SDK_TEST}" \
  >/dev/null 2>&1; then
  echo "expected drift validator to fail when encryption signal is missing from runbook" >&2
  exit 1
fi

echo "validate_oidc4_contract_drift tests passed"
