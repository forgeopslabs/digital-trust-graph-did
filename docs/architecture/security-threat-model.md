# Security Threat Model (M8 OIDC4VP/OIDC4VCI)

This threat model covers authentication, DID lifecycle, and credential issuance flows for:

- `services/oidc-bridge-service`
- `services/resolver-service`
- `services/vc-service`
- `services/api-gateway`

It is aligned to:

- `docs/adr/0001-did-method-and-lifecycle.md`
- `docs/adr/0002-custody-and-auth.md`
- `docs/adr/0003-chain-topology.md`

## Assets and Security Objectives

Critical assets:

- DID verification keys and recovery commitments.
- Legacy DID-auth artifacts (`challenge`, `authorization code`, `token`).
- OIDC4VP artifacts (`request_object`, `request_object_id`, `transaction_id`, `vp_token`, `presentation_submission`).
- OIDC4VCI artifacts (`credential_offer`, `pre-authorized_code`, `access_token`, `c_nonce`, proof JWT, issued credential JWT).
- VC/VP anchor integrity (`anchorId`, encrypted reference, content hash).

Security objectives:

- only DID key holders can authenticate and satisfy proof requirements.
- replay, tampering, and substitution are rejected deterministically.
- verifier/issuer binding remains explicit (`client_id`, `redirect_uri`, `aud`, `nonce`, `state`, `session_id`).
- abuse pressure is rate-limited with fail-closed behavior and auditable decisions.
- credential/verification artifacts remain traceable through logs and anchor records.

## Trust Boundaries

1. Client boundary: browsers/mobile wallets/RP backends invoking gateway auth APIs.
2. Gateway boundary: external ingress to internal OIDC/resolver/VC services.
3. Service boundary: OIDC bridge dependencies on resolver DID state and anchor APIs.
4. Runtime boundary: resolver chain/runtime-backed DID state and finalization guarantees.
5. Key custody boundary: DID signing keys remain client-side; server keys only sign OIDC service tokens.

## Threat Scenarios and Controls

| Threat Vector | Entry Point | Primary Impact | Controls | Residual Risk |
| --- | --- | --- | --- | --- |
| DID-auth nonce/challenge replay | `POST /did/verify` | Unauthorized reuse of signed challenge | One-time challenge marker, expiry checks, replay tests (`security_nonce_replay_is_rejected`) | Replay window bounded by challenge TTL before first successful verify |
| OIDC4VP request-object replay or binding substitution | `POST /oidc4vp/request-object/validate`, `POST /oidc4vp/response/direct-post*` | Verifier accepts VP response for wrong client/session transaction | Signed request object validation, nonce/state/session/transaction binding checks, one-time submission tracking, security tests (`security_oidc4vp_binding_substitution_is_rejected`) | Malicious wallet UX can still trick users to approve attacker-owned contexts |
| OIDC4VP tampering | `POST /oidc4vp/response/direct-post.jwt` | Forged VP response accepted | JWT signature verification, expiry checks, explicit encryption-disabled metadata signaling, encrypted-JWE rejection tests | Key theft of trusted signer still allows valid signatures until rotated |
| OIDC4VCI proof subject substitution | `POST /oidc4vci/credentials` | Credential issuance to attacker identity using another issuance session | Proof JWT checks (`iss`/`sub` vs token subject, `aud` issuer, `nonce` c_nonce), DID-key verification by `kid`, security test (`security_oidc4vci_subject_substitution_is_rejected`) | Stolen subject key can still satisfy proof until compromise is contained |
| Pre-authorized-code replay / flow abuse | `POST /token` | Token minting abuse, nonce churn, service degradation | One-time offer redemption + c_nonce rotation, replay conflicts, fixed-window abuse controls, OIDC scope-specific limits | Distributed abuse across many identities may still pressure infrastructure |
| Anchor mismatch injection | Resolver anchor API via OIDC4 submission paths | VC/VP tamper evidence bypass | Existing-anchor parity checks (reference/hash), reject conflict, deterministic bad-request responses | Upstream resolver outage can block issuance/verification (fail closed) |

## Abuse Controls and Logging

Rate limiting is enforced at gateway and OIDC bridge layers.

- Baseline OIDC bridge controls:
  - `RATE_LIMIT_WINDOW_SECONDS` (default `60`)
  - `RATE_LIMIT_MAX_REQUESTS` (default `120`)
- Tightened OIDC4 high-risk scope cap:
  - `oidc4vp_direct_post_response`
  - `oidc4vp_direct_post_jwt_response`
  - `oidc4vci_credential_issue`
  - effective max is `min(RATE_LIMIT_MAX_REQUESTS, 60)`.

Forensics-oriented logs include:

- `abuse_control_decision` with `scope`, `identity`, `request_id`, `method`, `path`, and effective threshold.
- `oidc4vp_submission` with acceptance/rejection outcome, mode, request/transaction/session binding identifiers.
- `oidc4vci_credential_issue` success/rejection with credential configuration and proof context.

## Security Regression Coverage

Security regression suite (CI job `security-regression`) includes:

- legacy DID-auth replay/substitution/rate-limit tests (`security_*`).
- OIDC4VP substitution and rate-limit abuse tests:
  - `security_oidc4vp_binding_substitution_is_rejected`
  - `security_oidc4vp_rate_limit_blocks_repeated_request_object_creation`
  - `oidc4vp_direct_post_jwt_rejects_encrypted_payload_when_not_enabled`
- OIDC4VCI subject substitution test:
  - `security_oidc4vci_subject_substitution_is_rejected`
- high-risk OIDC scope cap validation:
  - `security_oidc4_high_risk_scopes_use_tighter_rate_limit_cap`

Encryption profile policy:
- Current profile locks `direct_post.jwt` to signed compact JWS (`alg=EdDSA`) and rejects encrypted compact JWE.
- Metadata advertises encryption-disabled mode (`direct_post_jwt_encryption_supported=false` and empty authorization encryption algorithm lists) to prevent capability downgrade ambiguity.

## Out of Scope / Follow-Ups

- adaptive anomaly detection (beyond fixed-window controls).
- wallet attestation/hardware custody guarantees.
- automated multi-region failover policy tuning under coordinated abuse events.
