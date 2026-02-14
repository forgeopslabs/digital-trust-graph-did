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
cargo test -p did-chain-client integration_create_and_query_roundtrip -- --ignored --nocapture
```
