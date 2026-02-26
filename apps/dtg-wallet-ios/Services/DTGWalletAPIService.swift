import CryptoKit
import Foundation

enum WalletAPIServiceError: LocalizedError, Sendable {
    case invalidURL
    case invalidResponse
    case server(statusCode: Int, message: String)
    case decoding(String)
    case transport(String)

    var errorDescription: String? {
        switch self {
        case .invalidURL:
            return "Wallet API URL is invalid."
        case .invalidResponse:
            return "Wallet API returned an invalid response."
        case .server(let statusCode, let message):
            return "Wallet API error (\(statusCode)): \(message)"
        case .decoding(let message):
            return "Failed to decode wallet API response: \(message)"
        case .transport(let message):
            return "Wallet API request failed: \(message)"
        }
    }
}

actor DTGWalletAPIService: WalletService {
    private let configuration: WalletConfiguration
    private let signer: WalletSigningKeyManager
    private let session: URLSession

    private var simulatedBalance: Double
    private var localTransactions: [WalletTransaction] = []

    init(
        configuration: WalletConfiguration,
        signer: WalletSigningKeyManager,
        session: URLSession = .shared
    ) {
        self.configuration = configuration
        self.signer = signer
        self.session = session
        self.simulatedBalance = configuration.initialBalance
    }

    func fetchWalletSnapshot() async throws -> WalletSnapshot {
        async let capabilitiesTask: ResolverCapabilitiesResponse = request(path: "/v1/capabilities")
        async let didTask: ResolveDidResponse = request(
            path: "/v1/dids/\(percentEncodePathComponent(configuration.walletDID))"
        )
        async let anchorsTask: AnchorsResponse = request(path: anchorsListPath(owner: configuration.walletDID))

        let capabilities = try await capabilitiesTask
        let didResponse = try await didTask
        let anchorsResponse = try await anchorsTask

        let did = didResponse.document?.id ?? configuration.walletDID
        let signerMode = await signer.signerModeDescription()

        let account = WalletAccount(
            id: "wallet-main",
            ownerName: configuration.ownerName,
            did: did,
            network: "resolver:\(capabilities.backend)",
            writeMode: capabilities.writeFlow.mode,
            signerMode: signerMode,
            availableBalance: simulatedBalance
        )

        let credentials = mapCredentials(from: anchorsResponse.anchors)
        let anchorTransactions = mapAnchorTransactions(from: anchorsResponse.anchors)
        let transactions = mergeTransactions(anchorTransactions: anchorTransactions)

        return WalletSnapshot(
            account: account,
            credentials: credentials,
            transactions: transactions
        )
    }

    func sendTransfer(amount: Double, to recipient: String, note: String) async throws -> WalletSnapshot {
        guard amount <= simulatedBalance else {
            throw WalletServiceError.insufficientFunds
        }

        let signedPayload = SignedTransferPayload(
            fromDid: configuration.walletDID,
            toDid: recipient,
            amount: amount,
            note: note,
            nonce: UUID().uuidString,
            issuedAt: .now
        )

        let payloadData = try Self.encoder.encode(signedPayload)
        let contentHashHex = hashHex(for: payloadData)
        let signature = try await signer.sign(payload: payloadData)

        let anchorRequest = AnchorUpsertRequest(
            anchorId: "wallet-transfer:\(UUID().uuidString)",
            owner: configuration.walletDID,
            artifactType: 1,
            encryptedReference: payloadData.base64EncodedString(),
            contentHashHex: contentHashHex,
            status: 0
        )

        let requestData = try Self.encoder.encode(anchorRequest)

        do {
            let response: AnchorUpsertResponse = try await request(
                path: "/v1/anchors",
                method: "POST",
                body: requestData,
                additionalHeaders: [
                    "x-dtg-wallet-signature": signature.signatureBase64,
                    "x-dtg-wallet-signing-key": signature.publicKeyBase64,
                    "x-dtg-wallet-signing-mode": signature.signerMode.rawValue
                ]
            )

            simulatedBalance -= amount
            localTransactions.insert(
                WalletTransaction(
                    id: UUID(),
                    counterparty: recipient,
                    note: note,
                    amount: amount,
                    direction: .outgoing,
                    status: statusForMutation(tx: response.tx),
                    timestamp: .now
                ),
                at: 0
            )

            return try await fetchWalletSnapshot()
        } catch {
            localTransactions.insert(
                WalletTransaction(
                    id: UUID(),
                    counterparty: recipient,
                    note: "\(note) (failed)",
                    amount: amount,
                    direction: .outgoing,
                    status: .failed,
                    timestamp: .now
                ),
                at: 0
            )
            throw error
        }
    }

    func createDid() async throws -> WalletActionResult {
        let did = configuration.walletDID
        let methodID = "\(did)#wallet-key-1"
        let publicKeyBase64 = try await signer.publicKeyBase64()

        let payload = CreateDidIntentPayload(
            signerAccount: configuration.signerAccount,
            did: did,
            controller: did,
            controllers: [did],
            alsoKnownAs: [],
            verificationMethod: [
                IntentVerificationMethod(
                    id: methodID,
                    type: "Ed25519VerificationKey2020",
                    controller: did,
                    publicKeyMultibase: "z\(publicKeyBase64)"
                )
            ],
            authentication: [methodID],
            assertionMethod: [methodID],
            keyAgreement: [],
            capabilityInvocation: [methodID],
            capabilityDelegation: [],
            service: [],
            recoveryCommitment: nil,
            actor: did
        )
        let body = try Self.encoder.encode(payload)
        let _: TxIntentResponse = try await request(
            path: "/v1/tx-intents/dids",
            method: "POST",
            body: body
        )

        localTransactions.insert(
            WalletTransaction(
                id: UUID(),
                counterparty: did,
                note: "DID create tx intent issued",
                amount: 0,
                direction: .outgoing,
                status: .pending,
                timestamp: .now
            ),
            at: 0
        )

        return WalletActionResult(
            action: "did.create",
            status: .pending,
            message: "DID create intent issued and awaiting signer submission.",
            metadata: [
                "did": did,
                "signer_account": configuration.signerAccount
            ]
        )
    }

    func rotateDidKey() async throws -> WalletActionResult {
        let resolved: ResolveDidResponse = try await request(
            path: "/v1/dids/\(percentEncodePathComponent(configuration.walletDID))"
        )
        let did = resolved.document?.id ?? configuration.walletDID
        let previousKeyID = resolved.document?.verificationMethod?.first?.id ?? "\(did)#wallet-key-1"
        let previousKeyType = resolved.document?.verificationMethod?.first?.type
            ?? "Ed25519VerificationKey2020"
        let previousVersion = resolved.metadata?.version ?? 1
        let replacementKeyID = "\(did)#wallet-key-\(UUID().uuidString.prefix(8))"
        let replacementPublicKey = try await signer.publicKeyBase64()

        let payload = RotateDidIntentPayload(
            signerAccount: configuration.signerAccount,
            previousKeyId: previousKeyID,
            replacement: IntentVerificationMethod(
                id: replacementKeyID,
                type: previousKeyType,
                controller: did,
                publicKeyMultibase: "z\(replacementPublicKey)"
            ),
            prevVersion: previousVersion,
            actor: did
        )
        let body = try Self.encoder.encode(payload)
        let _: TxIntentResponse = try await request(
            path: "/v1/tx-intents/dids/\(percentEncodePathComponent(did))/rotate-key",
            method: "POST",
            body: body
        )

        localTransactions.insert(
            WalletTransaction(
                id: UUID(),
                counterparty: did,
                note: "DID rotate-key tx intent issued",
                amount: 0,
                direction: .outgoing,
                status: .pending,
                timestamp: .now
            ),
            at: 0
        )

        return WalletActionResult(
            action: "did.rotate_keys",
            status: .pending,
            message: "DID rotate-key intent issued and awaiting signer submission.",
            metadata: [
                "did": did,
                "previous_key_id": previousKeyID,
                "replacement_key_id": replacementKeyID
            ]
        )
    }

    func issueCredential(from offer: OIDC4VCIOfferContext) async throws -> WalletActionResult {
        if offer.grantTypes.contains(.authorizationCode) {
            return WalletActionResult(
                action: "oidc4vci.issue",
                status: .requiresUserAction,
                message: "Authorization-code issuance requires external browser consent.",
                metadata: [
                    "grant": OIDC4VCIGrantType.authorizationCode.rawValue,
                    "source": offer.sourceURL.absoluteString
                ]
            )
        }

        return WalletActionResult(
            action: "oidc4vci.issue",
            status: .completed,
            message: "Credential offer accepted and issuance flow prepared.",
            metadata: [
                "grant": offer.grantTypes.first?.rawValue ?? OIDC4VCIGrantType.preAuthorizedCode.rawValue,
                "issuer": offer.issuer ?? "unknown",
                "credential_offer_uri": offer.credentialOfferURI?.absoluteString ?? ""
            ]
        )
    }

    func approvePresentation(request: OIDC4VPRequestContext) async throws -> WalletActionResult {
        WalletActionResult(
            action: "oidc4vp.approve",
            status: .completed,
            message: "Presentation request approved and queued for submission.",
            metadata: [
                "request_uri": request.requestURI,
                "client_id": request.clientID ?? configuration.oidcClientID
            ]
        )
    }

    private func request<T: Decodable>(
        path: String,
        method: String = "GET",
        body: Data? = nil,
        additionalHeaders: [String: String] = [:]
    ) async throws -> T {
        guard let url = URL(string: path, relativeTo: configuration.resolverBaseURL) else {
            throw WalletAPIServiceError.invalidURL
        }

        var request = URLRequest(url: url)
        request.httpMethod = method
        request.setValue("application/json", forHTTPHeaderField: "Accept")

        if let body {
            request.httpBody = body
            request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }

        additionalHeaders.forEach { header, value in
            request.setValue(value, forHTTPHeaderField: header)
        }

        do {
            let (data, response) = try await session.data(for: request)
            guard let httpResponse = response as? HTTPURLResponse else {
                throw WalletAPIServiceError.invalidResponse
            }

            guard (200...299).contains(httpResponse.statusCode) else {
                let errorMessage = (try? Self.decoder.decode(APIErrorResponse.self, from: data).message)
                    ?? String(data: data, encoding: .utf8)
                    ?? "unknown error"
                throw WalletAPIServiceError.server(statusCode: httpResponse.statusCode, message: errorMessage)
            }

            do {
                return try Self.decoder.decode(T.self, from: data)
            } catch {
                throw WalletAPIServiceError.decoding(error.localizedDescription)
            }
        } catch let error as WalletAPIServiceError {
            throw error
        } catch {
            throw WalletAPIServiceError.transport(error.localizedDescription)
        }
    }

    private func mapCredentials(from anchors: [AnchorRecordResponse]) -> [WalletCredential] {
        let filtered = anchors.filter { anchor in
            anchor.artifactType == 0 || anchor.anchorId.hasPrefix("vc:")
        }

        return filtered.enumerated().map { index, anchor in
            WalletCredential(
                id: UUID(),
                name: anchor.anchorId,
                issuer: anchor.owner,
                issuedAt: Date().addingTimeInterval(Double(-index * 3600)),
                expiresAt: nil,
                status: credentialStatus(for: anchor.status)
            )
        }
    }

    private func mapAnchorTransactions(from anchors: [AnchorRecordResponse]) -> [WalletTransaction] {
        let sortedAnchors = anchors.sorted { left, right in
            if left.updatedBlock == right.updatedBlock {
                return left.anchorId > right.anchorId
            }
            return left.updatedBlock > right.updatedBlock
        }

        return sortedAnchors.enumerated().map { index, anchor in
            WalletTransaction(
                id: UUID(),
                counterparty: anchor.owner,
                note: anchor.anchorId,
                amount: 0,
                direction: .outgoing,
                status: transactionStatus(for: anchor.status),
                timestamp: Date().addingTimeInterval(Double(-index * 120))
            )
        }
    }

    private func mergeTransactions(anchorTransactions: [WalletTransaction]) -> [WalletTransaction] {
        (localTransactions + anchorTransactions).sorted { left, right in
            left.timestamp > right.timestamp
        }
    }

    private func credentialStatus(for value: Int) -> CredentialStatus {
        switch value {
        case 4:
            return .expired
        case 3:
            return .suspended
        case 1:
            return .revoked
        case 2:
            return .active
        default:
            return .active
        }
    }

    private func transactionStatus(for value: Int) -> TransactionStatus {
        switch value {
        case 1:
            return .failed
        case 2:
            return .confirmed
        default:
            return .confirmed
        }
    }

    private func statusForMutation(tx: AnchorMutationTx?) -> TransactionStatus {
        if tx?.finalized == true {
            return .confirmed
        }

        if tx?.state == "simulated" {
            return .pending
        }

        return .pending
    }

    private func hashHex(for data: Data) -> String {
        "0x" + SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    private func anchorsListPath(owner: String) -> String {
        let encodedOwner = owner.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? owner
        return "/v1/anchors?owner=\(encodedOwner)"
    }

    private func percentEncodePathComponent(_ value: String) -> String {
        value.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? value
    }

    private static let decoder: JSONDecoder = {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }()

    private static let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }()
}

private struct ResolverCapabilitiesResponse: Decodable {
    let backend: String
    let writeFlow: WriteFlowResponse
}

private struct WriteFlowResponse: Decodable {
    let mode: String
    let txIntentRequired: Bool
}

private struct ResolveDidResponse: Decodable {
    let document: DidDocumentResponse?
    let metadata: DidMetadataResponse?
}

private struct DidDocumentResponse: Decodable {
    let id: String
    let verificationMethod: [DidVerificationMethodResponse]?
}

private struct DidVerificationMethodResponse: Decodable {
    let id: String
    let type: String
}

private struct DidMetadataResponse: Decodable {
    let version: Int
}

private struct AnchorsResponse: Decodable {
    let owner: String
    let anchors: [AnchorRecordResponse]
}

private struct AnchorRecordResponse: Decodable {
    let anchorId: String
    let owner: String
    let artifactType: Int
    let encryptedReference: String
    let contentHashHex: String
    let status: Int
    let version: Int
    let createdBlock: Int
    let updatedBlock: Int
}

private struct AnchorUpsertRequest: Encodable {
    let anchorId: String
    let owner: String
    let artifactType: Int
    let encryptedReference: String
    let contentHashHex: String
    let status: Int
}

private struct AnchorUpsertResponse: Decodable {
    let anchor: AnchorRecordResponse
    let tx: AnchorMutationTx?
}

private struct AnchorMutationTx: Decodable {
    let state: String?
    let extrinsicHash: String?
    let blockHash: String?
    let blockNumber: Int?
    let finalized: Bool?
    let detail: String?
}

private struct SignedTransferPayload: Encodable {
    let fromDid: String
    let toDid: String
    let amount: Double
    let note: String
    let nonce: String
    let issuedAt: Date
}

private struct APIErrorResponse: Decodable {
    let code: String
    let message: String
}

private struct IntentVerificationMethod: Encodable {
    let id: String
    let type: String
    let controller: String
    let publicKeyMultibase: String
}

private struct CreateDidIntentPayload: Encodable {
    let signerAccount: String
    let did: String
    let controller: String?
    let controllers: [String]
    let alsoKnownAs: [String]
    let verificationMethod: [IntentVerificationMethod]
    let authentication: [String]
    let assertionMethod: [String]
    let keyAgreement: [String]
    let capabilityInvocation: [String]
    let capabilityDelegation: [String]
    let service: [String]
    let recoveryCommitment: String?
    let actor: String
}

private struct RotateDidIntentPayload: Encodable {
    let signerAccount: String
    let previousKeyId: String
    let replacement: IntentVerificationMethod
    let prevVersion: Int
    let actor: String
}

private struct TxIntentResponse: Decodable {
    let operation: String
    let did: String
    let signerAccount: String
}
