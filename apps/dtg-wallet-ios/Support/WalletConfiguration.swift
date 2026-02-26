import Foundation

struct WalletConfiguration: Sendable {
    let resolverBaseURL: URL
    let walletDID: String
    let ownerName: String
    let signerAccount: String
    let oidcClientID: String
    let initialBalance: Double
    let useMockService: Bool

    static func current() -> WalletConfiguration {
        let environment = ProcessInfo.processInfo.environment

        let defaultBaseURL = URL(string: "http://127.0.0.1:8081")!
        let baseURL = URL(string: environment["DTG_RESOLVER_BASE_URL"] ?? "") ?? defaultBaseURL

        let did = environment["DTG_WALLET_DID"] ?? "did:dtg:dev:alice"
        let ownerName = environment["DTG_WALLET_OWNER_NAME"] ?? "DTG Wallet User"
        let signerAccount = environment["DTG_WALLET_SIGNER_ACCOUNT"]
            ?? "5GrwvaEF5zXb26Fz9rcQpDWS57CtERHpNehXCPcNoHGKutQY"
        let oidcClientID = environment["DTG_WALLET_OIDC_CLIENT_ID"] ?? "wallet-mobile"
        let initialBalance = Double(environment["DTG_WALLET_INITIAL_BALANCE"] ?? "250") ?? 250
        let useMockService = parseBool(environment["DTG_USE_MOCK_SERVICE"]) ?? false

        return WalletConfiguration(
            resolverBaseURL: baseURL,
            walletDID: did,
            ownerName: ownerName,
            signerAccount: signerAccount,
            oidcClientID: oidcClientID,
            initialBalance: initialBalance,
            useMockService: useMockService
        )
    }

    private static func parseBool(_ value: String?) -> Bool? {
        guard let value else {
            return nil
        }

        switch value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "1", "true", "yes", "on":
            return true
        case "0", "false", "no", "off":
            return false
        default:
            return nil
        }
    }
}

enum WalletServiceFactory {
    static func makeDefaultService() -> any WalletService {
        let configuration = WalletConfiguration.current()

        if configuration.useMockService {
            return MockWalletService()
        }

        return DTGWalletAPIService(
            configuration: configuration,
            signer: WalletSigningKeyManager()
        )
    }
}
