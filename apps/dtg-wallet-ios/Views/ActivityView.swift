import SwiftUI

struct ActivityView: View {
    @ObservedObject var viewModel: WalletViewModel

    var body: some View {
        NavigationStack {
            List {
                if !viewModel.eventLog.isEmpty {
                    Section("Wallet Events") {
                        ForEach(viewModel.eventLog) { event in
                            VStack(alignment: .leading, spacing: 4) {
                                HStack {
                                    Text(event.action)
                                        .font(.headline)
                                        .lineLimit(1)
                                    Spacer()
                                    Text(event.status.rawValue)
                                        .font(.caption)
                                        .padding(.horizontal, 8)
                                        .padding(.vertical, 4)
                                        .background(statusColor(for: event.status).opacity(0.16), in: Capsule())
                                        .foregroundStyle(statusColor(for: event.status))
                                }
                                Text(event.message)
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                                Text(WalletFormatters.shortDate.string(from: event.timestamp))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                }

                Section("Transactions") {
                    ForEach(viewModel.transactions) { transaction in
                        VStack(alignment: .leading, spacing: 6) {
                            HStack {
                                Text(transaction.counterparty)
                                    .font(.headline)
                                    .lineLimit(1)
                                Spacer()
                                Text(signedAmount(for: transaction))
                                    .font(.headline)
                                    .foregroundStyle(
                                        transaction.direction == .incoming ? .green : .primary
                                    )
                            }

                            Text(transaction.note)
                                .font(.subheadline)
                                .foregroundStyle(.secondary)

                            HStack {
                                Text(WalletFormatters.shortDate.string(from: transaction.timestamp))
                                Spacer()
                                Text(transaction.status.rawValue)
                                    .padding(.horizontal, 8)
                                    .padding(.vertical, 4)
                                    .background(
                                        statusColor(for: transaction.status).opacity(0.16),
                                        in: Capsule()
                                    )
                                    .foregroundStyle(statusColor(for: transaction.status))
                            }
                            .font(.footnote)
                        }
                        .padding(.vertical, 4)
                    }
                }
            }
            .navigationTitle("Activity")
        }
    }

    private func signedAmount(for transaction: WalletTransaction) -> String {
        let absoluteValue = WalletFormatters.money(transaction.amount)
        switch transaction.direction {
        case .incoming:
            return "+\(absoluteValue)"
        case .outgoing:
            return "-\(absoluteValue)"
        }
    }

    private func statusColor(for status: TransactionStatus) -> Color {
        switch status {
        case .confirmed:
            return .green
        case .pending:
            return .orange
        case .failed:
            return .red
        }
    }

    private func statusColor(for status: WalletActionStatus) -> Color {
        switch status {
        case .completed:
            return .green
        case .pending:
            return .orange
        case .requiresUserAction:
            return .blue
        case .failed:
            return .red
        }
    }
}
