# Kubernetes Runtime Hardening and Admission Controls

This runbook defines mandatory workload hardening controls for production Kubernetes deployments.

## Scope

- Namespace: `digital-trust-graph`
- Workloads: `api-gateway`, `resolver-service`, `oidc-bridge-service`, `vc-service`
- Policy manifests:
  - `ops/k8s/base/admission-policies.yaml`
  - `ops/k8s/base/network-policies.yaml`

## Enforced Controls

1. Pod Security Standards (`restricted`) namespace labels:
   - `pod-security.kubernetes.io/enforce=restricted`
   - `pod-security.kubernetes.io/audit=restricted`
   - `pod-security.kubernetes.io/warn=restricted`
2. Pod/container security contexts:
   - `runAsNonRoot: true`
   - `seccompProfile.type: RuntimeDefault`
   - `allowPrivilegeEscalation: false`
   - `readOnlyRootFilesystem: true`
   - `capabilities.drop: [ALL]`
3. Admission guardrails:
   - required labels (`app.kubernetes.io/name`, `app.kubernetes.io/component`)
   - prohibited host settings (`hostNetwork`, `hostPID`, `hostIPC`)
   - prohibited privileged containers
   - allowed image registry only (`ghcr.io/keaz/digital-trust-graph/*`)
   - no `:latest` tags
4. Image provenance policy:
   - requires pod annotation:
     - `security.digital-trust-graph.io/image-provenance=attested`
5. Egress allowlists:
   - DNS egress policy
   - explicit service dependency egress policies
   - explicit chain RPC/Redis egress ports

## CI Enforcement

- Workflow: `.github/workflows/ci.yml`
- Hardening checks:
  - `k8s-security-hardening`
  - `k8s-prod-backend-policy`
- Validator scripts:
  - `scripts/ops/validate_k8s_hardening.sh`
  - `scripts/ops/tests/validate_k8s_hardening_test.sh`

The test suite validates rendered production manifests and confirms an insecure fixture is rejected.

## Ownership

- Platform/SRE: admission policies + network policy maintenance
- Security: provenance controls and policy exception approvals
- Service owners: workload manifest securityContext compliance

## Break-Glass Process

1. Open an incident/change record with explicit risk statement.
2. Apply temporary policy exception in a short-lived branch/environment only.
3. Record approvers (Security + SRE).
4. Revert exception and restore controls before release closure.
