# DID v1.1 Draft Change Policy

This policy defines how the project handles breaking changes while DID Core v1.1 evolves.

## Principles

1. Preserve DID Core v1.0 compatibility as release baseline.
2. Track v1.1 deltas explicitly with owner and target version.
3. Introduce breaking behavior only behind explicit feature flags until validated.

## Change Handling Workflow

1. Detect spec delta in DID v1.1 draft.
2. Classify impact:
   - no-impact
   - additive
   - potentially-breaking
3. For potentially-breaking changes:
   - add tracker item in `did-nonconformance-tracker.v1.json`
   - add migration note and rollout plan
   - gate merge on compatibility pipeline review
4. Promote to default behavior only after:
   - compatibility pipeline pass
   - migration guide published
   - release note callout completed

## Required Artifacts per Breaking Change

- issue with owner + target version
- compatibility report diff
- migration instructions
- rollback strategy
