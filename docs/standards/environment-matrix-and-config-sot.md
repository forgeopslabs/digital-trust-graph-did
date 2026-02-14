# Environment Matrix and Configuration Source of Truth

This document defines environment expectations and canonical configuration ownership.

## Environment Matrix

| Environment | Purpose | Chain Profile | Service Mode | Data Persistence | Notes |
| --- | --- | --- | --- | --- | --- |
| `local` | day-to-day development | `chain/config/dev.env` | in-memory + runtime simulation | ephemeral | fastest iteration |
| `staging-local` | pre-release integration checks | `chain/config/staging-local.env` | runtime-backed resolver + full service mesh | ephemeral/persistent mix | mirrors production flows |
| `prod` | production traffic | managed chain/runtime profile | hardened service deployment | persistent | controlled rollout and rollback required |

## Configuration Source of Truth

### Chain Profiles

- `chain/config/dev.env`
- `chain/config/staging-local.env`

### Service Runtime Configuration

Primary service env vars:

- shared:
  - `PORT`
  - `RUST_LOG`
  - `RATE_LIMIT_WINDOW_SECONDS`
  - `RATE_LIMIT_MAX_REQUESTS`
- resolver:
  - `RESOLVER_BACKEND`
  - `RUNTIME_MIN_BALANCE`
- oidc bridge:
  - `RESOLVER_BASE_URL`
  - `CHALLENGE_TTL_SECONDS`
  - `AUTH_CODE_TTL_SECONDS`
  - `OIDC_AUTH_STATE_BACKEND`
  - `OIDC_AUTH_STATE_SQLITE_PATH`
  - `OIDC_AUTH_STATE_CLEANUP_INTERVAL_SECONDS`
- vc service:
  - `RESOLVER_BASE_URL`
  - `VC_DEFAULT_TTL_SECONDS`
  - `VC_MAX_TTL_SECONDS`
  - `VC_RESOLVER_TIMEOUT_MS`
  - `VC_SCHEMA_POLICIES_JSON`
- api gateway:
  - `RESOLVER_BASE_URL`
  - `OIDC_BASE_URL`
  - `VC_BASE_URL`
  - `UPSTREAM_TIMEOUT_MS`
  - `UPSTREAM_RETRIES`

## Ownership Rules

- Environment profiles and config docs are versioned in Git.
- Any new required env var must be documented before merge.
- Changes to config defaults must include rollback guidance in runbooks.

## Drift Control

- CI validates build/test behavior against committed defaults.
- Release checklist requires explicit config delta review.
- Incident response requires capturing effective runtime config for forensic context.
