import Foundation

protocol WalletService: Sendable {
    func fetchWalletSnapshot() async throws -> WalletSnapshot
    func sendTransfer(amount: Double, to recipient: String, note: String) async throws -> WalletSnapshot
    func createDid() async throws -> WalletActionResult
    func rotateDidKey() async throws -> WalletActionResult
    func issueCredential(from offer: OIDC4VCIOfferContext) async throws -> WalletActionResult
    func approvePresentation(request: OIDC4VPRequestContext) async throws -> WalletActionResult
}

enum WalletServiceError: LocalizedError, Sendable {
    case insufficientFunds

    var errorDescription: String? {
        switch self {
        case .insufficientFunds:
            return "Insufficient funds for this transfer."
        }
    }
}

actor MockWalletService: WalletService {
    private var account: WalletAccount
    private var credentials: [WalletCredential]
    private var transactions: [WalletTransaction]
    private var didVersion = 1

    init() {
        account = WalletAccount(
            id: "wallet-main",
            ownerName: "DTG Demo User",
            did: "did:dtg:demo:alice",
            network: "DTG Testnet",
            writeMode: "wallet_tx_intent_preferred",
            signerMode: "mock",
            availableBalance: 248.35
        )

        credentials = [
            WalletCredential(
                id: UUID(),
                name: "Employee Credential",
                issuer: "Acme Identity",
                issuedAt: .now.addingTimeInterval(-86_400 * 120),
                expiresAt: .now.addingTimeInterval(86_400 * 60),
                status: .active
            ),
            WalletCredential(
                id: UUID(),
                name: "Access Badge",
                issuer: "DTG Ops",
                issuedAt: .now.addingTimeInterval(-86_400 * 365),
                expiresAt: .now.addingTimeInterval(86_400 * 10),
                status: .expiringSoon
            )
        ]

        transactions = [
            WalletTransaction(
                id: UUID(),
                counterparty: "did:dtg:merchant:bookstore",
                note: "Credential verification fee",
                amount: 4.50,
                direction: .outgoing,
                status: .confirmed,
                timestamp: .now.addingTimeInterval(-86_400)
            ),
            WalletTransaction(
                id: UUID(),
                counterparty: "did:dtg:issuer:acme",
                note: "Reimbursement",
                amount: 25.00,
                direction: .incoming,
                status: .confirmed,
                timestamp: .now.addingTimeInterval(-86_400 * 2)
            )
        ]
    }

    func fetchWalletSnapshot() async throws -> WalletSnapshot {
        try await Task.sleep(for: .milliseconds(300))

        return WalletSnapshot(
            account: account,
            credentials: credentials,
            transactions: transactions
        )
    }

    func sendTransfer(amount: Double, to recipient: String, note: String) async throws -> WalletSnapshot {
        guard amount <= account.availableBalance else {
            throw WalletServiceError.insufficientFunds
        }

        try await Task.sleep(for: .milliseconds(350))

        account = WalletAccount(
            id: account.id,
            ownerName: account.ownerName,
            did: account.did,
            network: account.network,
            writeMode: account.writeMode,
            signerMode: account.signerMode,
            availableBalance: account.availableBalance - amount
        )

        let transaction = WalletTransaction(
            id: UUID(),
            counterparty: recipient,
            note: note,
            amount: amount,
            direction: .outgoing,
            status: .pending,
            timestamp: .now
        )

        transactions.insert(transaction, at: 0)

        return WalletSnapshot(
            account: account,
            credentials: credentials,
            transactions: transactions
        )
    }

    func createDid() async throws -> WalletActionResult {
        try await Task.sleep(for: .milliseconds(220))

        didVersion = max(didVersion, 1)

        return WalletActionResult(
            action: "did.create",
            status: .pending,
            message: "DID create intent prepared for wallet signer approval.",
            metadata: [
                "did": account.did,
                "intent": "mock",
                "version": "\(didVersion)"
            ]
        )
    }

    func rotateDidKey() async throws -> WalletActionResult {
        try await Task.sleep(for: .milliseconds(220))

        didVersion += 1

        return WalletActionResult(
            action: "did.rotate_keys",
            status: .pending,
            message: "DID rotate-key intent prepared for wallet signer approval.",
            metadata: [
                "did": account.did,
                "intent": "mock",
                "next_version": "\(didVersion)"
            ]
        )
    }

    func issueCredential(from offer: OIDC4VCIOfferContext) async throws -> WalletActionResult {
        try await Task.sleep(for: .milliseconds(220))

        if offer.grantTypes.contains(.authorizationCode) {
            return WalletActionResult(
                action: "oidc4vci.issue",
                status: .requiresUserAction,
                message: "Authorization-code credential issuance requires external browser handoff.",
                metadata: [
                    "grant": OIDC4VCIGrantType.authorizationCode.rawValue,
                    "source": offer.sourceURL.absoluteString
                ]
            )
        }

        let credentialName = offer.credentialConfigurationIDs.first ?? "Issued Credential"
        credentials.insert(
            WalletCredential(
                id: UUID(),
                name: credentialName,
                issuer: offer.issuer ?? "Mock Issuer",
                issuedAt: .now,
                expiresAt: .now.addingTimeInterval(86_400 * 90),
                status: .active
            ),
            at: 0
        )

        return WalletActionResult(
            action: "oidc4vci.issue",
            status: .completed,
            message: "Credential issuance completed in mock mode.",
            metadata: [
                "grant": offer.grantTypes.first?.rawValue ?? OIDC4VCIGrantType.preAuthorizedCode.rawValue,
                "credential_configuration_id": credentialName
            ]
        )
    }

    func approvePresentation(request: OIDC4VPRequestContext) async throws -> WalletActionResult {
        try await Task.sleep(for: .milliseconds(180))

        return WalletActionResult(
            action: "oidc4vp.approve",
            status: .requiresUserAction,
            message: "Consent approved. Presentation submission wiring is pending production proof binding.",
            metadata: [
                "request_uri": request.requestURI,
                "client_id": request.clientID ?? "unknown"
            ]
        )
    }
}
