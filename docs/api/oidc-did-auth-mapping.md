# OIDC and DID-Auth Mapping Semantics

This document defines how OIDC authorization code flow is mapped to DID-native proof operations.

## Mapping

1. OIDC authorization bootstrap:
- RP calls `GET /authorize` with `response_type=code`, `client_id`, `redirect_uri`, and optional `state/scope/nonce`.
- RP includes `did` and `domain` to initialize DID-auth context.

2. DID challenge:
- RP calls `POST /did/challenge` with DID-auth fields.
- Service returns nonce-bearing signed message payload.

3. DID verify:
- Wallet signs challenge message.
- RP calls `POST /did/verify` with `challengeId`, `did`, `signatureBase64`, `verificationMethodId`.
- Service resolves DID document from resolver and verifies signature against resolved verification method.

4. OIDC code return:
- On success, service issues short-lived authorization code.
- RP may call `GET /authorize?...&code=<code>` to obtain redirect URL semantics with `code` and `state`.

5. Token exchange:
- RP calls `POST /token` with either camelCase JSON (`grantType`, `clientId`, `redirectUri`) or OIDC-standard form fields (`grant_type`, `client_id`, `redirect_uri`), plus `code`.
- OIDC-form requests receive snake_case token response fields (`access_token`, `id_token`, `token_type`, `expires_in`).
- Service enforces code TTL, one-time use, client binding, and redirect URI binding.

## Security Invariants

- Challenge is one-time use and expires by TTL.
- DID mismatch, expired challenge, replay attempts, and invalid signatures are rejected.
- Authorization code has TTL and is invalidated after first exchange attempt.
- Authorization code is bound to `client_id`.
- Authorization code is bound to `redirect_uri` when challenge request contains redirect URI.
- DID verification and token exchange are bound to finalized DID snapshot state (`version`, `controller(s)`, `finalizedBlock`).
- DID key/controller/deactivation races between challenge and verify are rejected as stale.
- DID key/controller/deactivation races between verify and token exchange are rejected as stale.

## Telemetry Reason Taxonomy

Auth decision telemetry (`event=did_auth_decision`) reason values include:
- `challenge_not_found`
- `challenge_replayed`
- `challenge_expired`
- `did_mismatch`
- `resolver_upstream_error`
- `resolver_parse_error`
- `verification_method_not_found`
- `unsupported_key_type`
- `invalid_verification_key_material`
- `invalid_signature_payload`
- `invalid_signature`
- `did_state_changed_since_challenge`
- `verified`

Token decision telemetry (`event=oidc_token_decision`) reason values include:
- `unsupported_grant_type`
- `authorization_code_expired`
- `client_id_mismatch`
- `redirect_uri_mismatch`
- `did_state_changed_since_verify`
- `authorization_code_exchanged`
