import SwiftUI

enum WalletTab: String, CaseIterable, Hashable {
    case home = "Wallet"
    case credentials = "Credentials"
    case activity = "Activity"

    var systemImage: String {
        switch self {
        case .home:
            return "wallet.pass"
        case .credentials:
            return "checkmark.shield"
        case .activity:
            return "clock.arrow.circlepath"
        }
    }
}

struct ContentView: View {
    @ObservedObject var viewModel: WalletViewModel

    var body: some View {
        TabView {
            WalletHomeView(viewModel: viewModel)
                .tabItem {
                    Label(WalletTab.home.rawValue, systemImage: WalletTab.home.systemImage)
                }

            CredentialsView(viewModel: viewModel)
                .tabItem {
                    Label(WalletTab.credentials.rawValue, systemImage: WalletTab.credentials.systemImage)
                }

            ActivityView(viewModel: viewModel)
                .tabItem {
                    Label(WalletTab.activity.rawValue, systemImage: WalletTab.activity.systemImage)
                }
        }
        .task {
            await viewModel.loadIfNeeded()
        }
    }
}
