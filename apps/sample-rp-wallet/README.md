# Sample RP Wallet App

Local development demo that runs:

- DID setup (create if missing)
- OIDC4VP request-object + direct-post submission
- OIDC4VCI credential-offer + token + credential issuance
- legacy DID-auth challenge/token flow with PKCE `S256` (for dual-stack migration)

Default OIDC4 behavior is standards-first (`responseUri` + form direct-post transport).
Set `OIDC4VP_MODE=compat` only when validating legacy JSON direct-post compatibility.

## Run (Manual)

```bash
pnpm --dir apps/sample-rp-wallet start
```

Open:

```text
http://127.0.0.1:3000
```

Optional test run:

```bash
pnpm --dir apps/sample-rp-wallet test
```

## Run (From Scratch, UI Demo Stack)

From repository root:

```bash
scripts/interop/run_oidc4_ui_demo.sh start
```

Then open:

```text
http://127.0.0.1:3000
```

In UI, click:
- `A) User DID Login Experience` for realistic browser flow: RP start -> wallet approve -> callback -> token
- `0) Run Full Demo` for end-to-end setup + OIDC4 + legacy flow
- `1) Stack Health` to verify dependencies

Lifecycle commands:

```bash
scripts/interop/run_oidc4_ui_demo.sh status
scripts/interop/run_oidc4_ui_demo.sh logs
scripts/interop/run_oidc4_ui_demo.sh stop
```

## Configuration

See `docs/runbooks/sample-rp-wallet-app.md` for full environment variable configuration and end-to-end prerequisites.
