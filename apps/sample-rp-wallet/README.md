# Sample RP Wallet App

Local development demo that runs:

- DID setup (create if missing)
- OIDC4VP request-object + direct-post submission
- OIDC4VCI credential-offer + token + credential issuance
- legacy DID-auth challenge/token flow with PKCE `S256` (for dual-stack migration)

## Run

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

## Configuration

See `docs/runbooks/sample-rp-wallet-app.md` for full environment variable configuration and end-to-end prerequisites.
