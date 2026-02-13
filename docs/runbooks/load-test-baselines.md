# Load Test Baselines

## Latest Baseline Capture

- Captured at: `2026-02-13T15:29:06.855657+00:00`
- Command: `CONCURRENCY=25 ITERATIONS=250 ./scripts/run_load_tests.sh`
- Artifact:
  - `docs/runbooks/load-test-baseline.latest.json`
  - `docs/runbooks/load-test-artifacts/load-baseline-20260213T152903Z.json`

### Scenario Results

| Scenario | Total | Success | Success Rate | p50 (ms) | p95 (ms) | p99 (ms) | Avg (ms) | Throughput (req/s) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Resolver DID resolution | 250 | 250 | 100.0% | 0.0 | 3.0 | 4.0 | 0.416 | 20833.33 |
| OIDC challenge + verify | 250 | 250 | 100.0% | 3.0 | 8.0 | 9.0 | 3.76 | 5681.82 |

## Baseline Policy

- Keep all timestamped baseline JSON artifacts under `docs/runbooks/load-test-artifacts/`.
- Update this summary when capturing a new baseline for release candidates.
- Treat any sustained >20% regression in p95 latency or success rate as release-blocking until triaged.
