# OIDC RP Integration Sample

This runbook demonstrates a full relying-party code flow backed by DID proof verification.

## Prerequisites

1. Start resolver service:
```bash
cargo run -p resolver-service
```
2. Start OIDC bridge service (pointing to resolver):
```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 cargo run -p oidc-bridge-service
```

## Run the Sample

The sample creates (or reuses) a test DID, starts `/authorize`, performs DID challenge+verify, follows authorize redirect semantics, and exchanges code at `/token`.

```bash
RESOLVER_BASE_URL=http://127.0.0.1:8081 \
OIDC_BASE_URL=http://127.0.0.1:8082 \
cargo run -p oidc-bridge-service --example rp_oidc_flow
```

Expected output includes:

- authorize bootstrap payload (`status=challenge_required`)
- verify response with `authorizationCode`
- authorize redirect `Location` header containing `code` and `state`
- token response with `accessToken` and `idToken`

## Flow Summary

1. `GET /authorize` initializes OIDC code flow context and DID-auth request parameters.
2. `POST /did/challenge` issues nonce-bound challenge message.
3. Wallet signs challenge message and submits `POST /did/verify`.
4. Service resolves DID key from resolver and validates signature.
5. Service issues short-lived authorization code.
6. RP calls `GET /authorize?...&code=...` to obtain redirect URL payload.
7. RP exchanges code at `POST /token` (client and redirect URI binding enforced).

## Failure Checks

- Invalid or expired authorization code must fail at `/token`.
- Mismatched `client_id` or `redirect_uri` at `/token` must fail.
- Replay or DID mismatch at `/did/verify` must fail.
