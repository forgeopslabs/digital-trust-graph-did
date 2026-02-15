# did-chain-client

Typed Subxt client for the `pallet_did` runtime contract.

## Metadata Contract

Pinned metadata artifact:

- `metadata/parachain.scale`

Regenerate from a running local chain RPC endpoint:

```bash
./scripts/update_did_chain_metadata.sh ws://127.0.0.1:9944
```

The script fetches `state_getMetadata` and rewrites the pinned SCALE metadata file.

## Devnet Integration Test

Run the ignored local integration test when a DID-enabled chain is available:

```bash
cargo test -p did-chain-client -- --ignored --nocapture
```

## External Signer / Offline Flow

`did-chain-client` supports wallet/offline signing with these APIs:

- Build deterministic unsigned payload metadata:
  - `build_create_did_intent`
  - `build_update_did_intent`
  - `build_rotate_keys_intent`
  - `build_deactivate_did_intent`
  - `build_recover_did_intent`
- Decode payload bytes for an external signer:
  - `TxIntent::signer_payload_bytes()`
  - `TxIntent::call_data_bytes()`
- Submit externally signed extrinsics:
  - `submit_signed_extrinsic(...)`
  - `submit_signed_extrinsic_hex(...)`
