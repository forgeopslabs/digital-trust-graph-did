# Repository Engineering Standards

This document defines repository-wide engineering standards for all implementation milestones.

## ADR Baseline

The project is governed by these accepted ADRs:

- `docs/adr/0001-did-method-and-lifecycle.md`
- `docs/adr/0002-custody-and-auth.md`
- `docs/adr/0003-chain-topology.md`

All implementation issues in M1-M3 must reference at least one ADR in their issue body or issue comments.

## Branching Strategy

- Stable branch: `main` (or `master` where configured).
- Feature branches: `feat/<issue-number>-<short-name>`.
- Fix branches: `fix/<issue-number>-<short-name>`.
- Docs-only branches: `docs/<issue-number>-<short-name>`.

Rules:

- Rebase feature branches on latest stable branch before opening PR.
- Merge via PR only; no direct commits to stable branch.
- Do not force-push to stable branch.

## Commit Convention

Use semantic commit prefixes:

- `feat:` new functionality
- `fix:` bug fix
- `docs:` documentation change
- `refactor:` non-functional restructuring
- `test:` tests and validation improvements
- `chore:` tooling, maintenance, or dependency updates
- `ci:` pipeline changes

Examples:

- `feat: add runtime event replay reconstruction`
- `ci: add matrix checks for service binaries`

## PR and Issue Templates

- PR template: `.github/PULL_REQUEST_TEMPLATE.md`
- Issue templates:
  - `.github/ISSUE_TEMPLATE/bug_report.yml`
  - `.github/ISSUE_TEMPLATE/feature_request.yml`

PRs must include linked issues, tests, and docs updates when behavior changes.

## Ownership and Review

Code ownership is enforced through `CODEOWNERS`.

Ownership map:

- `docs/` -> `@keaz`
- `crates/` -> `@keaz`
- `services/` -> `@keaz`
- `sdk/` -> `@keaz`
- `scripts/` -> `@keaz`
- `.github/` -> `@keaz`

## Canonical Documentation Structure

- `docs/adr/`: architecture decision records
- `docs/architecture/`: architecture descriptions and flow/state/component diagrams
- `docs/api/`: endpoint contracts and protocol integration notes
- `docs/runbooks/`: operational procedures (bootstrap, CI, observability, release)
- `docs/standards/`: repository engineering standards, taxonomy, and versioning policy
- `docs/diagrams/`: diagram source index and conventions
