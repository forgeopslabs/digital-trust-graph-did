import SwiftUI

struct WalletHomeView: View {
    @ObservedObject var viewModel: WalletViewModel

    var body: some View {
        NavigationStack {
            List {
                if let account = viewModel.account {
                    Section("Account") {
                        VStack(alignment: .leading, spacing: 6) {
                            Text(account.ownerName)
                                .font(.headline)
                            Text(account.did)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                            Text(account.network)
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }

                        LabeledContent("Write Mode") {
                            Text(account.writeMode)
                                .font(.footnote)
                        }

                        LabeledContent("Signer") {
                            Text(account.signerMode)
                                .font(.footnote)
                        }

                        LabeledContent("Available Balance") {
                            Text(WalletFormatters.money(account.availableBalance))
                                .fontWeight(.semibold)
                        }
                    }

                    Section("Quick Actions") {
                        Button {
                            Task {
                                await viewModel.createDid()
                            }
                        } label: {
                            Label("Create DID Intent", systemImage: "person.crop.rectangle.badge.plus")
                        }
                        .disabled(viewModel.isLoading)

                        Button {
                            Task {
                                await viewModel.rotateDidKey()
                            }
                        } label: {
                            Label("Rotate DID Key", systemImage: "key.2.on.ring")
                        }
                        .disabled(viewModel.isLoading)

                        Button {
                            Task {
                                await viewModel.sendDemoTransfer()
                            }
                        } label: {
                            Label("Send Signed Transfer", systemImage: "paperplane.fill")
                        }
                        .disabled(viewModel.isLoading)

                        Button {
                            Task {
                                await viewModel.reload()
                            }
                        } label: {
                            Label("Refresh", systemImage: "arrow.clockwise")
                        }
                        .disabled(viewModel.isLoading)
                    }

                    if let pending = viewModel.pendingPresentationRequest {
                        Section("Presentation Request") {
                            VStack(alignment: .leading, spacing: 6) {
                                Text("Client: \(pending.clientID ?? "unknown")")
                                    .font(.subheadline)
                                Text("Request URI")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                                Text(pending.requestURI)
                                    .font(.footnote)
                                    .lineLimit(3)
                            }

                            Button {
                                Task {
                                    await viewModel.approvePresentationRequest()
                                }
                            } label: {
                                Label("Approve Presentation", systemImage: "checkmark.shield")
                            }
                            .disabled(viewModel.isLoading)

                            Button(role: .destructive) {
                                viewModel.denyPresentationRequest()
                            } label: {
                                Label("Deny Request", systemImage: "xmark.shield")
                            }
                            .disabled(viewModel.isLoading)
                        }
                    }
                } else {
                    Section {
                        ProgressView("Loading wallet")
                    }
                }
            }
            .navigationTitle("DTG Wallet")
            .overlay(alignment: .bottom) {
                if let infoMessage = viewModel.infoMessage {
                    StatusBanner(text: infoMessage, color: .green)
                        .padding(.bottom, 12)
                } else if let errorMessage = viewModel.errorMessage {
                    StatusBanner(text: errorMessage, color: .red)
                        .padding(.bottom, 12)
                }
            }
        }
    }
}

private struct StatusBanner: View {
    let text: String
    let color: Color

    var body: some View {
        Text(text)
            .font(.footnote)
            .padding(.horizontal, 12)
            .padding(.vertical, 8)
            .background(color.opacity(0.16), in: Capsule())
            .foregroundStyle(color)
    }
}
