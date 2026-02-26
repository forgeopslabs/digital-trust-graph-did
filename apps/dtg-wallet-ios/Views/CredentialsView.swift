import SwiftUI

struct CredentialsView: View {
    @ObservedObject var viewModel: WalletViewModel

    var body: some View {
        NavigationStack {
            List(viewModel.credentials) { credential in
                VStack(alignment: .leading, spacing: 6) {
                    HStack {
                        Text(credential.name)
                            .font(.headline)
                        Spacer()
                        Text(credential.status.displayName)
                            .font(.caption)
                            .padding(.horizontal, 8)
                            .padding(.vertical, 4)
                            .background(statusColor(for: credential.status).opacity(0.16), in: Capsule())
                            .foregroundStyle(statusColor(for: credential.status))
                    }

                    Text("Issuer: \(credential.issuer)")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)

                    Text("Issued: \(WalletFormatters.shortDate.string(from: credential.issuedAt))")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    if let expiresAt = credential.expiresAt {
                        Text("Expires: \(WalletFormatters.shortDate.string(from: expiresAt))")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.vertical, 4)
            }
            .navigationTitle("Credentials")
        }
    }

    private func statusColor(for status: CredentialStatus) -> Color {
        switch status {
        case .active:
            return .green
        case .expiringSoon:
            return .orange
        case .suspended:
            return .yellow
        case .expired:
            return .gray
        case .revoked:
            return .red
        }
    }
}
