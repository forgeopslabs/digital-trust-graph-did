import Foundation

@MainActor
final class WalletViewModel: ObservableObject {
    @Published private(set) var account: WalletAccount?
    @Published private(set) var credentials: [WalletCredential] = []
    @Published private(set) var transactions: [WalletTransaction] = []
    @Published private(set) var eventLog: [WalletEventLogEntry] = []
    @Published private(set) var isLoading = false
    @Published var infoMessage: String?
    @Published var errorMessage: String?
    @Published private(set) var lastIncomingRequestURL: URL?
    @Published private(set) var pendingPresentationRequest: OIDC4VPRequestContext?

    private var hasLoaded = false
    private let walletService: any WalletService
    private let eventStore: WalletEventStore

    init(
        walletService: any WalletService,
        eventStore: WalletEventStore = .shared
    ) {
        self.walletService = walletService
        self.eventStore = eventStore
    }

    func loadIfNeeded() async {
        guard !hasLoaded else { return }
        eventLog = eventStore.load()
        await reload()
    }

    func reload() async {
        isLoading = true
        defer { isLoading = false }

        do {
            let snapshot = try await walletService.fetchWalletSnapshot()
            apply(snapshot)
            hasLoaded = true
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func sendDemoTransfer() async {
        isLoading = true
        defer { isLoading = false }

        do {
            let snapshot = try await walletService.sendTransfer(
                amount: 12.75,
                to: "did:dtg:merchant:coffee-shop",
                note: "Coffee and workspace"
            )
            apply(snapshot)
            infoMessage = "Signed transfer submitted"
            errorMessage = nil
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    func createDid() async {
        await runAction(category: .didLifecycle, refreshSnapshotOnSuccess: true) {
            try await walletService.createDid()
        }
    }

    func rotateDidKey() async {
        await runAction(category: .didLifecycle, refreshSnapshotOnSuccess: true) {
            try await walletService.rotateDidKey()
        }
    }

    func approvePresentationRequest() async {
        guard let pendingPresentationRequest else {
            return
        }

        await runAction(category: .oidc4vp) {
            try await walletService.approvePresentation(request: pendingPresentationRequest)
        }
        self.pendingPresentationRequest = nil
    }

    func denyPresentationRequest() {
        guard let pendingPresentationRequest else {
            return
        }

        let result = WalletActionResult(
            action: "oidc4vp.deny",
            status: .completed,
            message: "Presentation request denied. No credential was disclosed.",
            metadata: [
                "request_uri": pendingPresentationRequest.requestURI,
                "client_id": pendingPresentationRequest.clientID ?? "unknown"
            ]
        )
        recordEvent(result, category: .oidc4vp)
        infoMessage = result.message
        errorMessage = nil
        self.pendingPresentationRequest = nil
    }

    func handleIncomingURL(_ url: URL) {
        lastIncomingRequestURL = url

        guard let parsedRequest = WalletIncomingRequestParser.parse(url) else {
            errorMessage = "Unsupported wallet request URL."
            infoMessage = nil
            return
        }

        switch parsedRequest {
        case .oidc4vp(let request):
            pendingPresentationRequest = request
            infoMessage = "OIDC4VP request received. Review and approve or deny."
            errorMessage = nil
        case .oidc4vci(let offer):
            Task {
                await issueCredential(from: offer)
            }
        }
    }

    private func apply(_ snapshot: WalletSnapshot) {
        account = snapshot.account
        credentials = snapshot.credentials
        transactions = snapshot.transactions
    }

    private func issueCredential(from offer: OIDC4VCIOfferContext) async {
        await runAction(category: .oidc4vci, refreshSnapshotOnSuccess: true) {
            try await walletService.issueCredential(from: offer)
        }
    }

    private func runAction(
        category: WalletEventCategory,
        refreshSnapshotOnSuccess: Bool = false,
        operation: () async throws -> WalletActionResult
    ) async {
        isLoading = true
        defer { isLoading = false }

        do {
            let result = try await operation()
            recordEvent(result, category: category)
            infoMessage = result.message
            errorMessage = nil

            if refreshSnapshotOnSuccess {
                let snapshot = try await walletService.fetchWalletSnapshot()
                apply(snapshot)
            }
        } catch {
            errorMessage = error.localizedDescription
            infoMessage = nil
        }
    }

    private func recordEvent(
        _ result: WalletActionResult,
        category: WalletEventCategory
    ) {
        let event = WalletEventLogEntry(
            id: UUID(),
            timestamp: .now,
            category: category,
            action: result.action,
            status: result.status,
            message: result.message,
            metadata: result.metadata
        )
        eventLog = eventStore.append(event)
    }
}
