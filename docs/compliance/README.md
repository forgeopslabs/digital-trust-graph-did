# Compliance Evidence Package

This folder contains the SOC2-oriented evidence package used for production audit readiness.

Core artifacts:

- `soc2-evidence-map.v1.json`: control-to-evidence mapping source of truth.
- `workflow-evidence.latest.json`: latest workflow evidence snapshot used as local fallback.
- `evidence-index.latest.json`: generated evidence index for the current audit window.
- `evidence-index.latest.md`: human-readable evidence index summary.
- `reviews/`: quarterly access/change review records with approvals.
- `control-gaps-tracker.2026Q1.json`: residual control gaps with owner and due date.
