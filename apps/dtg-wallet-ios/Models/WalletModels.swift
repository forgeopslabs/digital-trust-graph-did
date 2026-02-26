import Foundation

enum CredentialStatus: String, CaseIterable, Hashable, Sendable {
    case active
    case expiringSoon
    case suspended
    case expired
    case revoked

    var displayName: String {
        switch self {
        case .active:
            return "Active"
        case .expiringSoon:
            return "Expiring Soon"
        case .suspended:
            return "Suspended"
        case .expired:
            return "Expired"
        case .revoked:
            return "Revoked"
        }
    }
}

enum TransactionDirection: String, CaseIterable, Hashable, Sendable {
    case incoming
    case outgoing
}

enum TransactionStatus: String, CaseIterable, Hashable, Sendable {
    case confirmed
    case pending
    case failed
}

struct WalletAccount: Identifiable, Hashable, Sendable {
    let id: String
    let ownerName: String
    let did: String
    let network: String
    let writeMode: String
    let signerMode: String
    let availableBalance: Double
}

struct WalletCredential: Identifiable, Hashable, Sendable {
    let id: UUID
    let name: String
    let issuer: String
    let issuedAt: Date
    let expiresAt: Date?
    let status: CredentialStatus
}

struct WalletTransaction: Identifiable, Hashable, Sendable {
    let id: UUID
    let counterparty: String
    let note: String
    let amount: Double
    let direction: TransactionDirection
    let status: TransactionStatus
    let timestamp: Date
}

struct WalletSnapshot: Hashable, Sendable {
    let account: WalletAccount
    let credentials: [WalletCredential]
    let transactions: [WalletTransaction]
}

enum WalletActionStatus: String, Codable, CaseIterable, Hashable, Sendable {
    case completed
    case pending
    case requiresUserAction
    case failed
}

enum WalletEventCategory: String, Codable, CaseIterable, Hashable, Sendable {
    case didLifecycle = "did_lifecycle"
    case oidc4vci
    case oidc4vp
}

struct WalletActionResult: Hashable, Sendable {
    let action: String
    let status: WalletActionStatus
    let message: String
    let metadata: [String: String]
}

enum OIDC4VCIGrantType: String, CaseIterable, Hashable, Sendable {
    case preAuthorizedCode = "urn:ietf:params:oauth:grant-type:pre-authorized_code"
    case authorizationCode = "authorization_code"

    var displayName: String {
        switch self {
        case .preAuthorizedCode:
            return "Pre-Authorized Code"
        case .authorizationCode:
            return "Authorization Code"
        }
    }
}

struct OIDC4VCIOfferContext: Identifiable, Hashable, Sendable {
    let id: UUID
    let sourceURL: URL
    let credentialOfferURI: URL?
    let inlineCredentialOffer: String?
    let credentialConfigurationIDs: [String]
    let issuer: String?
    let grantTypes: [OIDC4VCIGrantType]
    let metadata: [String: String]
}

struct OIDC4VPRequestContext: Identifiable, Hashable, Sendable {
    let id: UUID
    let sourceURL: URL
    let requestURI: String
    let clientID: String?
    let responseURI: String?
    let state: String?
    let nonce: String?
    let scope: String?
    let metadata: [String: String]
}

struct WalletEventLogEntry: Identifiable, Codable, Hashable, Sendable {
    let id: UUID
    let timestamp: Date
    let category: WalletEventCategory
    let action: String
    let status: WalletActionStatus
    let message: String
    let metadata: [String: String]
}
