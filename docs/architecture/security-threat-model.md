# Security Threat Model (M3-02)

This threat model covers authentication and DID lifecycle operations for:

- `services/oidc-bridge-service`
- `services/resolver-service`
- `services/vc-service`

It is aligned to:

- `docs/adr/0001-did-method-and-lifecycle.md`
- `docs/adr/0002-custody-and-auth.md`
- `docs/adr/0003-chain-topology.md`

## Assets and Security Objectives

Critical assets:

- DID private keys and recovery commitments.
- DID-auth challenge lifecycle (`/did/challenge` -> `/did/verify` -> `/token`).
- DID state transition authority (`create/update/rotate/recover/deactivate`).
- VC issuance and revocation status integrity.

Security objectives:

- Only key holders can authenticate and mutate DID state.
- Replay and substitution attempts are rejected deterministically.
- Domain/audience binding is explicit in challenge material.
- Compromised keys can be rotated/recovered/deactivated with auditable trails.

## Trust Boundaries

1. Client boundary: browser/mobile/backend callers to gateway/service endpoints.
2. Service boundary: gateway <-> resolver/oidc/vc internal hops.
3. Chain/runtime boundary: resolver runtime-backed state and event sourcing.
4. Key custody boundary: signer private key material remains client-side.

## Threat Scenarios and Controls

| Threat Vector | Entry Point | Primary Impact | Controls | Residual Risk |
| --- | --- | --- | --- | --- |
| Nonce/challenge replay | `POST /did/verify` | Unauthorized re-use of previous auth proof | Challenge `used` guard, expiry enforcement, replay test coverage (`security_nonce_replay_is_rejected`) | Replay window exists until first successful verify; bounded by one-time-use and TTL |
| Phishing domain mismatch | `POST /did/challenge`, `GET /authorize` | User signs for attacker-controlled relying party | Domain/audience/client binding inside signed challenge message; redirect URI validation and client consistency checks | Users can still approve malicious domains if wallet UX does not surface domain clearly |
| Signature substitution | `POST /did/verify` | Attacker replays signature with alternate key context | DID resolver key lookup by `verificationMethodId`, Ed25519 verification, negative security test (`security_signature_substitution_is_rejected`) | Compromise of registered key still enables valid signatures until rotated/deactivated |
| Key compromise | DID lifecycle + auth | Full impersonation / unauthorized updates | Runtime ownership checks, key rotation/recovery/deactivation flows, incident runbook actions, revocation anchoring for VC | Detection latency before compromise is reported and containment completed |
| Protocol downgrade | OIDC + JWT VC verification | Acceptance of weaker/legacy verification path | Explicit algorithm restrictions (`EdDSA`), strict grant type checks (`authorization_code`), policy-driven VC validation | Future protocol extensions can reintroduce downgrade paths if not gated by ADR review |

## Abuse Controls (Rate Limiting)

Public endpoint abuse controls are implemented as fixed-window per-identity limits:

- OIDC bridge scopes:
  - `authorize`
  - `token_exchange`
  - `did_challenge`
  - `did_verify`
- Resolver scopes:
  - `did_create`
  - `did_update`
  - `did_rotate_key`
  - `did_deactivate`
  - `did_recover`

Identity extraction order: `x-forwarded-for`, then `x-real-ip`, then `unknown`.

Configuration:

- `RATE_LIMIT_WINDOW_SECONDS`
- `RATE_LIMIT_MAX_REQUESTS`

429 responses are emitted with structured error payload (`code=429`).

## Security Regression Coverage

Automated regression coverage includes:

- OIDC signature substitution rejection.
- OIDC nonce/challenge replay rejection.
- OIDC rate-limit rejection behavior.
- Resolver mutation endpoint rate-limit rejection behavior.

CI job: `security-regression` in `.github/workflows/ci.yml`.

## Out of Scope / Follow-Ups

- Distributed/shared rate limiting backend (current implementation is in-memory per service instance).
- Automated anomaly scoring for auth decision telemetry.
- Hardware-backed key custody attestation.
