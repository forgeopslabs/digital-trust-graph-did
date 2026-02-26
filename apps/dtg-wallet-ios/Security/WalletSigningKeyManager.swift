import CryptoKit
import Foundation
import Security

enum WalletSignerMode: String, Sendable {
    case secureEnclaveP256 = "secure_enclave_p256"
    case keychainP256 = "keychain_p256"
}

struct WalletSignatureMetadata: Sendable {
    let signatureBase64: String
    let publicKeyBase64: String
    let signerMode: WalletSignerMode
}

actor WalletSigningKeyManager {
    private let keychainService = "com.digitaltrustgraph.wallet.signing"
    private let secureEnclaveAccount = "secure-enclave-key-reference"
    private let softwareKeyAccount = "software-p256-key"

    private var cachedKey: SigningKey?
    private var cachedMode: WalletSignerMode?

    func sign(payload: Data) throws -> WalletSignatureMetadata {
        let (key, mode) = try loadOrCreateKey()
        let signature = try key.signatureDER(for: payload)

        return WalletSignatureMetadata(
            signatureBase64: signature.base64EncodedString(),
            publicKeyBase64: key.publicKeyRawRepresentation.base64EncodedString(),
            signerMode: mode
        )
    }

    func signerModeDescription() async -> String {
        do {
            let (_, mode) = try loadOrCreateKey()
            return mode.rawValue
        } catch {
            return "unavailable"
        }
    }

    func publicKeyBase64() throws -> String {
        let (key, _) = try loadOrCreateKey()
        return key.publicKeyRawRepresentation.base64EncodedString()
    }

    private func loadOrCreateKey() throws -> (SigningKey, WalletSignerMode) {
        if let cachedKey, let cachedMode {
            return (cachedKey, cachedMode)
        }

        if let secureEnclaveKey = try loadSecureEnclaveKey() {
            cachedKey = .secureEnclave(secureEnclaveKey)
            cachedMode = .secureEnclaveP256
            return (.secureEnclave(secureEnclaveKey), .secureEnclaveP256)
        }

        if let softwareKey = try loadSoftwareKey() {
            cachedKey = .software(softwareKey)
            cachedMode = .keychainP256
            return (.software(softwareKey), .keychainP256)
        }

        do {
            let secureEnclaveKey = try createSecureEnclaveKey()
            cachedKey = .secureEnclave(secureEnclaveKey)
            cachedMode = .secureEnclaveP256
            return (.secureEnclave(secureEnclaveKey), .secureEnclaveP256)
        } catch {
            let softwareKey = try createSoftwareKey()
            cachedKey = .software(softwareKey)
            cachedMode = .keychainP256
            return (.software(softwareKey), .keychainP256)
        }
    }

    private func loadSecureEnclaveKey() throws -> SecureEnclave.P256.Signing.PrivateKey? {
        guard let data = try KeychainStore.read(
            service: keychainService,
            account: secureEnclaveAccount
        ) else {
            return nil
        }

        return try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: data)
    }

    private func loadSoftwareKey() throws -> P256.Signing.PrivateKey? {
        guard let data = try KeychainStore.read(
            service: keychainService,
            account: softwareKeyAccount
        ) else {
            return nil
        }

        return try P256.Signing.PrivateKey(rawRepresentation: data)
    }

    private func createSecureEnclaveKey() throws -> SecureEnclave.P256.Signing.PrivateKey {
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage],
            nil
        ) else {
            throw KeychainStoreError.invalidData
        }

        let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: accessControl)

        try KeychainStore.upsert(
            data: key.dataRepresentation,
            service: keychainService,
            account: secureEnclaveAccount
        )

        return key
    }

    private func createSoftwareKey() throws -> P256.Signing.PrivateKey {
        let key = P256.Signing.PrivateKey()

        try KeychainStore.upsert(
            data: key.rawRepresentation,
            service: keychainService,
            account: softwareKeyAccount
        )

        return key
    }
}

private enum SigningKey {
    case secureEnclave(SecureEnclave.P256.Signing.PrivateKey)
    case software(P256.Signing.PrivateKey)

    var publicKeyRawRepresentation: Data {
        switch self {
        case .secureEnclave(let key):
            return key.publicKey.rawRepresentation
        case .software(let key):
            return key.publicKey.rawRepresentation
        }
    }

    func signatureDER(for payload: Data) throws -> Data {
        switch self {
        case .secureEnclave(let key):
            return try key.signature(for: payload).derRepresentation
        case .software(let key):
            return try key.signature(for: payload).derRepresentation
        }
    }
}
