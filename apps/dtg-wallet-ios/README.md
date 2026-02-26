# DTG Wallet iOS App

A starter SwiftUI iOS wallet app for the Digital Trust Graph project.

## What this includes

- Wallet home screen with account summary and quick send action
- Credentials screen for verifiable credentials
- Activity screen for transaction history
- Live resolver API integration (`/v1/capabilities`, `/v1/dids/{did}`, `/v1/anchors`)
- Keychain + Secure Enclave backed signing for mutation payloads
- Optional local mock wallet service toggle

## Build and run

1. Open `apps/dtg-wallet-ios` in Xcode 26+.
2. Select the `DTGWalletApp` scheme.
3. Run on an iOS simulator.

Or build from terminal:

```bash
cd apps/dtg-wallet-ios
xcodebuild -scheme DTGWalletApp -destination 'generic/platform=iOS Simulator' build
```

## Notes

- By default the app uses live DTG resolver endpoints.
- Use `DTG_USE_MOCK_SERVICE=1` (scheme environment variable) to force mock mode.
- Optional environment variables for live mode:
  - `DTG_RESOLVER_BASE_URL` (default `http://127.0.0.1:8081`)
  - `DTG_WALLET_DID` (default `did:dtg:dev:alice`)
  - `DTG_WALLET_OWNER_NAME` (default `DTG Wallet User`)
  - `DTG_WALLET_INITIAL_BALANCE` (default `250`)
