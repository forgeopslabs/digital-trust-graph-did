import Foundation

@MainActor
final class WalletEventStore {
    static let shared = WalletEventStore()

    private let storageKey = "com.digitaltrustgraph.wallet.event-log.v1"
    private let maxEntries = 80
    private let defaults: UserDefaults
    private let encoder: JSONEncoder
    private let decoder: JSONDecoder

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.encoder = JSONEncoder()
        self.decoder = JSONDecoder()
        encoder.dateEncodingStrategy = .iso8601
        decoder.dateDecodingStrategy = .iso8601
    }

    func load() -> [WalletEventLogEntry] {
        guard let data = defaults.data(forKey: storageKey) else {
            return []
        }

        do {
            return try decoder.decode([WalletEventLogEntry].self, from: data)
        } catch {
            defaults.removeObject(forKey: storageKey)
            return []
        }
    }

    func append(_ event: WalletEventLogEntry) -> [WalletEventLogEntry] {
        var entries = load()
        entries.insert(event, at: 0)

        if entries.count > maxEntries {
            entries = Array(entries.prefix(maxEntries))
        }

        if let data = try? encoder.encode(entries) {
            defaults.set(data, forKey: storageKey)
        }

        return entries
    }
}
