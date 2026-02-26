# OIDC4 UI Complete Demo (From Scratch)

This is the shortest complete path to demonstrate the implemented OIDC4VP + OIDC4VCI stack with a browser UI.

## What You Will Get

- Resolver service (DID + anchor APIs)
- OIDC bridge service (OIDC4VP/OIDC4VCI endpoints)
- API gateway (`/v1/auth/*`)
- Sample RP + wallet emulator UI (`apps/sample-rp-wallet`)
- One-click full demo flow in UI

## Prerequisites

Install once:

- Rust toolchain (`cargo`)
- Node.js 20+
- `pnpm`
- `openssl`
- `curl`

## Start Everything

From repository root:

```bash
scripts/interop/run_oidc4_ui_demo.sh start
```

This command:

- generates a local Ed25519 key if missing
- starts resolver, oidc-bridge, api-gateway, and sample UI app
- waits until all services are healthy

## Run The Demo In Browser

Open:

```text
http://127.0.0.1:3000
```

Use UI buttons in order:

1. `0) Run Full Demo`
2. `1) Stack Health`
3. `5) Show Config`

`Run Full Demo` performs:

- stack readiness check
- DID setup (`created` or `exists`)
- OIDC4VP request-object/validate/direct-post flow
- OIDC4VCI offer/token/credential (with deferred completion when returned)
- legacy DID-auth challenge/verify/token flow

## Expected Success Signals

From full demo JSON output:

- `validationSummary.didReady = true`
- `validationSummary.oidc4FlowCompleted = true`
- `validationSummary.legacyTokenIssued = true`
- `validationSummary.credentialAnchored = true`

## Service Control

Check status:

```bash
scripts/interop/run_oidc4_ui_demo.sh status
```

Show log paths:

```bash
scripts/interop/run_oidc4_ui_demo.sh logs
```

Stop all demo processes:

```bash
scripts/interop/run_oidc4_ui_demo.sh stop
```

Restart:

```bash
scripts/interop/run_oidc4_ui_demo.sh restart
```

## Optional Overrides

Common overrides:

```bash
SAMPLE_APP_PORT=3010 \
DID=did:dtg:dev:bob \
VERIFICATION_METHOD_ID=did:dtg:dev:bob#key-1 \
SIGNING_KEY_PATH=.local/keys/bob/did_ed25519_private.pem \
scripts/interop/run_oidc4_ui_demo.sh start
```

## Troubleshooting

- UI shows unhealthy stack:
  - run `scripts/interop/run_oidc4_ui_demo.sh status`
  - inspect logs via `scripts/interop/run_oidc4_ui_demo.sh logs`
- Full demo fails with `oidc4vp metadata ... status=404`:
  - this indicates your gateway process does not expose OIDC4 routes.
  - restart with `scripts/interop/run_oidc4_ui_demo.sh restart` so a fresh gateway binary is used.
- Port conflicts:
  - override `RESOLVER_BASE_URL`, `OIDC_BASE_URL`, `GATEWAY_BASE_URL`, `SAMPLE_APP_PORT`
- Credential proof audience mismatch:
  - confirm `OIDC_ISSUER` matches OIDC bridge base URL used in demo
