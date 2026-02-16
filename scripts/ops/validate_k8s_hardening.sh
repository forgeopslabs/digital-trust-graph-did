#!/usr/bin/env bash
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/ops/validate_k8s_hardening.sh <rendered-manifest.yaml>

Validates Kubernetes runtime hardening/admission-policy requirements for DTG manifests.
EOF
}

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
  usage
  exit 0
fi

if [[ $# -ne 1 ]]; then
  usage >&2
  exit 2
fi

manifest="$1"
if [[ ! -f "${manifest}" ]]; then
  echo "manifest file not found: ${manifest}" >&2
  exit 1
fi

failures=0

record_failure() {
  local msg="$1"
  echo "ERROR: ${msg}" >&2
  failures=$((failures + 1))
}

deployment_count="$(grep -c '^kind: Deployment$' "${manifest}" || true)"
if (( deployment_count < 1 )); then
  record_failure "no Deployment resources found"
fi

if ! grep -q 'pod-security.kubernetes.io/enforce: restricted' "${manifest}"; then
  record_failure "namespace pod-security enforce label must be restricted"
fi
if ! grep -q 'pod-security.kubernetes.io/audit: restricted' "${manifest}"; then
  record_failure "namespace pod-security audit label must be restricted"
fi
if ! grep -q 'pod-security.kubernetes.io/warn: restricted' "${manifest}"; then
  record_failure "namespace pod-security warn label must be restricted"
fi

readonly_count="$(grep -c 'readOnlyRootFilesystem: true' "${manifest}" || true)"
if (( readonly_count < deployment_count )); then
  record_failure "every deployment container must set readOnlyRootFilesystem: true"
fi

no_escalation_count="$(grep -c 'allowPrivilegeEscalation: false' "${manifest}" || true)"
if (( no_escalation_count < deployment_count )); then
  record_failure "every deployment container must set allowPrivilegeEscalation: false"
fi

run_as_non_root_count="$(grep -c 'runAsNonRoot: true' "${manifest}" || true)"
if (( run_as_non_root_count < deployment_count * 2 )); then
  record_failure "pod + container runAsNonRoot hardening is incomplete"
fi

seccomp_count="$(grep -c 'type: RuntimeDefault' "${manifest}" || true)"
if (( seccomp_count < deployment_count )); then
  record_failure "every pod must set seccompProfile.type=RuntimeDefault"
fi

drop_all_count="$(grep -c -- '- ALL' "${manifest}" || true)"
if (( drop_all_count < deployment_count )); then
  record_failure "every deployment container must drop ALL capabilities"
fi

if grep -q 'privileged: true' "${manifest}"; then
  record_failure "privileged containers are prohibited"
fi
if grep -q 'hostNetwork: true' "${manifest}"; then
  record_failure "hostNetwork is prohibited"
fi
if grep -q 'hostPID: true' "${manifest}"; then
  record_failure "hostPID is prohibited"
fi
if grep -q 'hostIPC: true' "${manifest}"; then
  record_failure "hostIPC is prohibited"
fi

if awk '
  /^[[:space:]]*image:[[:space:]]*/ {
    if ($2 !~ /^ghcr.io\/keaz\/digital-trust-graph\//) {
      bad = 1
    }
  }
  END { exit bad ? 0 : 1 }
' "${manifest}"; then
  record_failure "only ghcr.io/keaz/digital-trust-graph images are allowed"
fi
if grep -Eq '^[[:space:]]*image:[[:space:]].*:latest$' "${manifest}"; then
  record_failure "latest tags are prohibited"
fi

provenance_count="$(grep -c 'security.digital-trust-graph.io/image-provenance: attested' "${manifest}" || true)"
if (( provenance_count < deployment_count )); then
  record_failure "every workload must declare provenance annotation security.digital-trust-graph.io/image-provenance=attested"
fi

vap_count="$(grep -c '^kind: ValidatingAdmissionPolicy$' "${manifest}" || true)"
if (( vap_count < 2 )); then
  record_failure "expected at least two ValidatingAdmissionPolicy resources"
fi
vap_binding_count="$(grep -c '^kind: ValidatingAdmissionPolicyBinding$' "${manifest}" || true)"
if (( vap_binding_count < 2 )); then
  record_failure "expected at least two ValidatingAdmissionPolicyBinding resources"
fi

if ! grep -q 'name: allow-dns-egress' "${manifest}"; then
  record_failure "missing DNS egress allowlist policy"
fi
if ! grep -q 'name: allow-gateway-egress' "${manifest}"; then
  record_failure "missing gateway egress allowlist policy"
fi
if ! grep -q 'name: allow-oidc-egress' "${manifest}"; then
  record_failure "missing oidc egress allowlist policy"
fi

if (( failures > 0 )); then
  echo "k8s hardening validation failed (${failures} issue(s))" >&2
  exit 1
fi

echo "k8s hardening validation passed"
