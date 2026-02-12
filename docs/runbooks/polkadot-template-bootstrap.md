# Polkadot SDK Template Bootstrap

This runbook sets up the baseline Polkadot SDK parachain template for integrating `pallet_did` logic.

## Prerequisites

- Rust toolchain with Wasm target.
- `git` and build prerequisites for Polkadot SDK.

## Bootstrap

```bash
./scripts/bootstrap_parachain_template.sh
```

Default clone location: `chain/parachain-template`.

## Next integration steps

1. Create `pallet-did` within template `pallets/`.
2. Add the pallet to runtime `construct_runtime!`.
3. Expose extrinsics `did_create`, `did_update`, `did_rotate_key`, `did_deactivate`, `did_recover`.
4. Build runtime Wasm and validate generated blob.
5. Wire RPC/runtime APIs needed by resolver.
