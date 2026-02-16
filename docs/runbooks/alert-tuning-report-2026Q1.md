# Alert Tuning Report (2026 Q1)

## Scope

- resolver latency paging
- auth success-rate paging
- gateway availability paging
- replay/abuse warning thresholds

## Before/After Noise Metrics (28-day window)

| Metric | Before | After |
| --- | --- | --- |
| Total page alerts/week | 18 | 7 |
| Actionable page alerts/week | 6 | 6 |
| Warning alerts/week | 72 | 38 |
| False-positive warn ratio | 46% | 18% |
| Median acknowledgement (page) | 4m 40s | 3m 10s |

## Threshold Changes

- replay-denial spike threshold tuned from `>1 req/s` to `>2 req/s` (5m).
- abuse rejection threshold tuned from `>3 req/s` to `>5 req/s` (5m).
- added `GatewayRateLimitSaturation` to track ratio instead of raw count.

## Outcome

- paging volume reduced without loss of critical incident detection.
- warning signal quality improved; fewer deployment-noise escalations.

## Follow-Ups

1. Continue monthly review of alert fatigue trend.
2. Add per-client anomaly baselines for abuse signals.
