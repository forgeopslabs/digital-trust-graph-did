# Polkadot SDK Template Bootstrap and Local Devnet

This runbook defines the deterministic local workflow for bootstrapping the pinned parachain template, validating runtime Wasm output, and running a local devnet profile.

For runtime promotion, metadata regeneration, and operator incident handling, use:
- `docs/runbooks/polkadot-runtime-upgrade-and-operator-response.md`

## Scope

- Bootstrap and pin `chain/parachain-template` to a known commit.
- Apply tracked project overlay (`chain/overlays/parachain-template`) after pinning.
- Verify runtime Wasm artifact path.
- Start/stop/reset local devnet profiles.
- Validate finalized heads through JSON-RPC.

## Devnet Backends

`./scripts/run_local_devnet.sh` supports three backends:

- `zombienet` (default): relay + parachain topology managed by zombienet with monitored lifecycle.
- `omni-dev` (fallback): single `polkadot-omni-node --dev` flow for local runtime iteration.
- `cargo-node` (experimental fallback): single `parachain-template-node --dev` flow built from the pinned template.

Backend is selected per profile in `chain/config/*.env` via `DEVNET_BACKEND`, and can be overridden per command with environment variables.

## Prerequisites

### macOS

1. Install Xcode command-line tools:
```bash
xcode-select --install
```
2. Install Rust + Wasm target:
```bash
rustup default stable
rustup target add wasm32-unknown-unknown
```
3. Install zombienet CLI:
```bash
pnpm add -g @zombienet/cli
```
4. Install Polkadot binaries (`polkadot`, `polkadot-omni-node`, workers) on `PATH`.
5. Ensure required commands exist: `git`, `cargo`, `curl`, `zombienet`, `polkadot`, `polkadot-omni-node`.

### Linux (Debian/Ubuntu)

1. Install build dependencies:
```bash
sudo apt-get update
sudo apt-get install -y build-essential pkg-config libssl-dev clang cmake git curl
```
2. Install Rust + Wasm target:
```bash
rustup default stable
rustup target add wasm32-unknown-unknown
```
3. Install zombienet CLI:
```bash
pnpm add -g @zombienet/cli
```
4. Install Polkadot binaries (`polkadot`, `polkadot-omni-node`, workers) on `PATH`.

## Profiles

Profile config files:

- `chain/config/dev.env`
- `chain/config/staging-local.env`

Default ports:

- `dev`: relay RPC `9944`, parachain RPC `9988`
- `staging-local`: relay RPC `9954`, parachain RPC `9998`

## One-Command Bootstrap + Wasm Verification

```bash
./scripts/bootstrap_parachain_template.sh
```

Expected result:

- Template exists at `chain/parachain-template`.
- Template is pinned to commit `ab8a5f2c78653ffcc0b5b1a0e752a6ee49087b6a`.
- Overlay is applied from `chain/overlays/parachain-template` (unless explicitly disabled).
- Runtime Wasm artifact exists at:
  - `chain/parachain-template/target/release/wbuild/parachain-template-runtime/parachain_template_runtime.wasm`

To skip applying the overlay:

```bash
PARACHAIN_TEMPLATE_APPLY_OVERLAY=false ./scripts/bootstrap_parachain_template.sh
```

## Local Devnet Lifecycle

### Start

```bash
./scripts/run_local_devnet.sh start dev
```

Or staging-local profile:

```bash
./scripts/run_local_devnet.sh start staging-local
```

For `zombienet` backend, start does the following:

- Generates a profile-scoped zombienet config under `.local/devnet`.
- Spawns relay + parachain nodes with `spawn --monitor`.
- Waits for finalized heads on relay and parachain RPC endpoints.
- Reapplies tracked overlay files to `chain/parachain-template` before launch.

### Status

```bash
./scripts/run_local_devnet.sh status dev
```

### Stop

```bash
./scripts/run_local_devnet.sh stop dev
```

### Reset

```bash
./scripts/run_local_devnet.sh reset dev
```

## JSON-RPC Verification (Manual)

Relay finalized head:

```bash
curl -sS http://127.0.0.1:9944 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}'
```

Parachain finalized head:

```bash
curl -sS http://127.0.0.1:9988 \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"chain_getFinalizedHead","params":[]}'
```

## Fallback Backends

To run single-node fallback mode for runtime-only local iteration:

```bash
DEVNET_BACKEND=omni-dev ./scripts/run_local_devnet.sh start dev
```

This mode uses `chain-spec-builder` + `polkadot-omni-node --dev` and is useful when zombienet dependencies are unavailable.

In `omni-dev`, runtime Wasm is built with `omni-dev-relaxed-consensus` by default to avoid relay-slot panics in single-node mode. Override features when needed:

```bash
DEVNET_BACKEND=omni-dev OMNI_DEV_RUNTIME_FEATURES= ./scripts/run_local_devnet.sh start dev
```

By default, local fallback backends start with archive pruning:
- `STATE_PRUNING=archive`
- `BLOCKS_PRUNING=archive`

This is required for resolver event-replay reconstruction from historical finalized blocks. Override explicitly only if you do not need replay/history reads:

```bash
DEVNET_BACKEND=omni-dev \
STATE_PRUNING=archive \
BLOCKS_PRUNING=archive \
./scripts/run_local_devnet.sh start dev
```

To run CI-safe fallback mode that compiles and starts `parachain-template-node` directly:

```bash
DEVNET_BACKEND=cargo-node ./scripts/run_local_devnet.sh start dev
```

This mode avoids `zombienet` and `polkadot-omni-node` runtime dependencies for local experimentation.

## CI-Equivalent E2E Validation

Run the same DID lifecycle + auth smoke path used by CI:

```bash
ARTIFACT_DIR=./artifacts/polkadot-e2e \
E2E_DEVNET_BACKEND=omni-dev \
PROFILE=dev \
./scripts/interop/run_polkadot_chain_e2e.sh
```

Outputs:

- `artifacts/polkadot-e2e/report.json`
- service logs (`resolver.log`, `oidc.log`, `vc.log`, `gateway.log`)
- chain/service traces under `artifacts/polkadot-e2e/traces`
- devnet log copied to `artifacts/polkadot-e2e/devnet.log`

## Troubleshooting

### `missing required command`

Install the missing dependency reported by the script.

If startup reports `missing required command: polkadot`:
- `zombienet` backend requires a relay-chain `polkadot` binary on `PATH`.
- Use `DEVNET_BACKEND=omni-dev` as fallback until `polkadot` is installed.

### Runtime Wasm artifact not found

- Re-run bootstrap and inspect build output.
- Confirm `wasm32-unknown-unknown` target is installed.
- Ensure `chain/parachain-template` is not partially corrupted.

### Node fails to start due to port conflicts

- Use `staging-local` profile on alternate ports.
- Stop existing process with `./scripts/run_local_devnet.sh stop <profile>`.
- Run `./scripts/run_local_devnet.sh reset <profile>` before retry.

### No finalized head within timeout

- Inspect `.local/devnet/<profile>.log`.
- Confirm the selected backend in `chain/config/<profile>.env`.
- Verify relay and parachain RPC ports in the profile config are free.

### Resolver chain mode returns `UnknownBlock: State already discarded`

- Cause: chain node pruned historical state, but resolver chain mode replays historical events/state.
- Fix: restart local chain with archive pruning:

```bash
DEVNET_BACKEND=omni-dev \
STATE_PRUNING=archive \
BLOCKS_PRUNING=archive \
./scripts/run_local_devnet.sh reset dev

DEVNET_BACKEND=omni-dev \
STATE_PRUNING=archive \
BLOCKS_PRUNING=archive \
./scripts/run_local_devnet.sh start dev
```
