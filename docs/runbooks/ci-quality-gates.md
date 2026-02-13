# CI Quality Gates and Branch Protection

This runbook defines mandatory CI checks, cache strategy, and branch protection settings.

## CI Workflow

Workflow file: `.github/workflows/ci.yml`

Primary quality gates:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`

Additional checks:

- matrix `cargo check -p` for service binaries and Rust SDK
- TypeScript SDK build (`npm ci`, `npm run build` in `sdk/typescript`)

## Required Checks for Protected Branch

Configure these checks as required status checks on `main`/`master`:

- `rust-quality`
- `rust-package-check`
- `typescript-sdk-check`

Recommended additional branch protection settings:

- Require pull request before merging.
- Require approvals (minimum 1).
- Dismiss stale approvals on new commits.
- Require branches to be up to date before merging.
- Restrict direct pushes to protected branch.

## Cache Strategy

Rust cache strategy:

- `Swatinem/rust-cache@v2` for target artifacts and Cargo registry/git caches.
- Cache key derived from Cargo manifests and lockfile by the action.
- Goal: reduce repeated compile time while preserving reproducibility.

Node cache strategy:

- `actions/setup-node@v4` with `cache: npm` and lockfile path `sdk/typescript/package-lock.json`.
- Goal: stable dependency resolution and faster TypeScript SDK build jobs.

## Failure Triage

1. `rust-quality` fails:
   - Run local checks:
   - `cargo fmt --all -- --check`
   - `cargo clippy --workspace --all-targets -- -D warnings`
   - `cargo test --workspace`
2. `rust-package-check` fails:
   - Run `cargo check -p <package>` for failing matrix package.
3. `typescript-sdk-check` fails:
   - Run `npm ci --prefix sdk/typescript`
   - Run `npm run build --prefix sdk/typescript`

## Updating Required Checks

When adding/removing CI jobs:

1. Update `.github/workflows/ci.yml`.
2. Update this runbook section `Required Checks for Protected Branch`.
3. Update repository branch protection settings to match new job names.
