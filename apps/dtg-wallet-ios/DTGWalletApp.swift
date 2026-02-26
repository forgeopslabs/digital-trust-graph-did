import SwiftUI

@main
struct DTGWalletApp: App {
    @StateObject private var viewModel = WalletViewModel(
        walletService: WalletServiceFactory.makeDefaultService()
    )

    var body: some Scene {
        WindowGroup {
            ContentView(viewModel: viewModel)
                .onOpenURL { url in
                    viewModel.handleIncomingURL(url)
                }
        }
    }
}
