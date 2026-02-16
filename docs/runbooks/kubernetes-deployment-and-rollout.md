# Kubernetes Deployment and Rollout Runbook

This runbook defines production deployment controls for Digital Trust Graph services.

## Scope

- `api-gateway`
- `resolver-service`
- `oidc-bridge-service`
- `vc-service`

## Deployment Artifacts

- Base manifests: `ops/k8s/base`
- Environment overlays:
  - `ops/k8s/overlays/staging`
  - `ops/k8s/overlays/preprod`
  - `ops/k8s/overlays/prod`
- Promotion workflow: `.github/workflows/release-promotion.yml`

## Platform Controls Implemented

- Rolling updates with `maxUnavailable=0` and `maxSurge=1`
- Readiness + liveness probes for every service
- PodDisruptionBudgets for availability during node maintenance
- HorizontalPodAutoscaler per service
- Namespace-level default deny network policy + explicit allow rules
- Istio strict mTLS (`PeerAuthentication` + `DestinationRule`)
- ExternalSecrets integration for signing keys and runtime secrets

## Staged Promotion Process

1. Build and publish images with a version tag.
2. Trigger `Release Promotion` workflow with `image_tag`.
3. Approve and deploy in order:
   - `staging`
   - `preprod`
   - `production`
4. Verify each environment before promoting:
   - `GET /healthz`
   - `GET /readyz`
   - DID resolve/auth/token/VC smoke tests

## Canary and Rollback Guidance

- Default rollout mode is rolling update.
- For canary behavior, run preprod at higher replica count and production with temporary lower `maxUnavailable` + SLO monitoring gate.
- If error budget burn exceeds threshold or 5xx/429 alerts spike:
  1. `kubectl rollout undo deploy/<service> -n digital-trust-graph`
  2. confirm `/readyz` returns healthy
  3. keep previous stable image pinned in overlay until incident closure

## Secret Management

- Runtime secrets are injected via `ExternalSecret` named `dtg-runtime-secrets`.
- Secret source is `ClusterSecretStore/dtg-secrets-manager`.
- Access to secret store must use workload identity with short-lived credentials (no long-lived static cloud keys in pods).
- OIDC signing key (`oidcSigningKeyMultibase`) must exist before deployment.

## mTLS and Network Policy Validation

- Confirm strict mTLS:
  - `kubectl get peerauthentication -n digital-trust-graph`
- Confirm default deny + allow policies:
  - `kubectl get networkpolicy -n digital-trust-graph`
- Confirm service-to-service traffic only on declared ports.

## HPA and PDB Validation

- `kubectl get hpa -n digital-trust-graph`
- `kubectl get pdb -n digital-trust-graph`
- Ensure desired replicas remain above PDB minimum during drain tests.
