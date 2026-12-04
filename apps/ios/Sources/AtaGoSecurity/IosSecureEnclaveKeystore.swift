import Foundation
#if canImport(Security) && canImport(LocalAuthentication)
import LocalAuthentication
import Security
#endif

public enum IosProtectionLevel: String, Equatable, Sendable {
    case hardware
    case software
    case unavailable
}

public enum IosPasscodeStatus: String, Equatable, Sendable {
    case enabled
    case disabled
    case unknown
}

public struct IosSecurityPosture: Equatable, Sendable {
    public let protectionLevel: IosProtectionLevel
    public let passcodeStatus: IosPasscodeStatus
    public let secureEnclaveSupported: Bool
    public let biometryEnrolled: Bool

    public init(
        protectionLevel: IosProtectionLevel,
        passcodeStatus: IosPasscodeStatus,
        secureEnclaveSupported: Bool,
        biometryEnrolled: Bool
    ) {
        self.protectionLevel = protectionLevel
        self.passcodeStatus = passcodeStatus
        self.secureEnclaveSupported = secureEnclaveSupported
        self.biometryEnrolled = biometryEnrolled
    }
}

public enum IosKeystoreError: Error, Equatable {
    case secureEnclaveUnavailable(message: String)
    case passcodeRequired(message: String)
    case invalidLabel(message: String)
    case keychainFailure(message: String)
    case cryptoOperationFailed(message: String)
}

/// Hardware-backed device secret wrapper using iOS Secure Enclave (`SAD §6.1`).
///
/// Always fails closed if the device lacks a Secure Enclave or has no OS passcode set.
public final class IosSecureEnclaveKeystore {
    public static let deviceSecretByteLength: Int = 32
    private static let keyTagPrefix = "id.atago.kasir.se.wrap."
    private static let keychainService = "id.atago.kasir.device_secret"

    private let applicationTagPrefix: String

    public init(applicationTagPrefix: String = IosSecureEnclaveKeystore.keyTagPrefix) {
        self.applicationTagPrefix = applicationTagPrefix
    }

    public func currentSecurityPosture(label: String = "default") -> IosSecurityPosture {
        #if canImport(Security) && canImport(LocalAuthentication)
        let passcode = Self.detectPasscodeStatus()
        let biometry = IosLocalAuthAdapter().isBiometryEnrolled()
        guard passcode == .enabled else {
            return IosSecurityPosture(
                protectionLevel: .unavailable,
                passcodeStatus: passcode,
                secureEnclaveSupported: false,
                biometryEnrolled: biometry
            )
        }
        let seAvailable = (try? loadOrCreateEnclaveKey(label: label)) != nil
        return IosSecurityPosture(
            protectionLevel: seAvailable ? .hardware : .unavailable,
            passcodeStatus: passcode,
            secureEnclaveSupported: seAvailable,
            biometryEnrolled: biometry
        )
        #else
        return IosSecurityPosture(
            protectionLevel: .unavailable,
            passcodeStatus: .unknown,
            secureEnclaveSupported: false,
            biometryEnrolled: false
        )
        #endif
    }

    /// Generates and wraps a fresh 32-byte device secret, or unwraps an existing ciphertext blob.
    public func sealOrUnsealDeviceSecret(
        label: String,
        wrappedBlob: [UInt8]?
    ) throws -> (deviceSecret: [UInt8], wrappedBlob: [UInt8]) {
        guard !label.isEmpty, label.count <= 64 else {
            throw IosKeystoreError.invalidLabel(
                message: "Label kunci perangkat tidak valid."
            )
        }
        #if canImport(Security) && canImport(LocalAuthentication)
        guard Self.detectPasscodeStatus() == .enabled else {
            throw IosKeystoreError.passcodeRequired(
                message: "Kode sandi layar perangkat wajib diaktifkan sebelum membuka vault."
            )
        }
        let privateKey = try loadOrCreateEnclaveKey(label: label)
        if let existingCipher = wrappedBlob {
            let plainSecret = try decryptWithEnclaveKey(privateKey: privateKey, ciphertext: existingCipher)
            return (deviceSecret: plainSecret, wrappedBlob: existingCipher)
        }
        var freshSecret = try generateRandomBytes(count: Self.deviceSecretByteLength)
        do {
            let cipher = try encryptWithEnclavePublicKey(privateKey: privateKey, plaintext: freshSecret)
            try storeWrappedBlobInKeychain(label: label, wrappedBlob: cipher)
            return (deviceSecret: freshSecret, wrappedBlob: cipher)
        } catch {
            PinByteBuffer.zeroizeBytes(&freshSecret)
            throw error
        }
        #else
        throw IosKeystoreError.secureEnclaveUnavailable(
            message: "Perangkat tidak mendukung Secure Enclave perangkat keras."
        )
        #endif
    }

    /// Deletes the wrapped blob and enclave key for crypto-shredding / device revocation (`SAD §8.1`).
    public func deleteDeviceSecretAndKey(label: String) throws {
        #if canImport(Security)
        let secretQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: label
        ]
        SecItemDelete(secretQuery as CFDictionary)

        if let tagData = (applicationTagPrefix + label).data(using: .utf8) {
            let keyQuery: [String: Any] = [
                kSecClass as String: kSecClassKey,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom
            ]
            SecItemDelete(keyQuery as CFDictionary)
        }
        #endif
    }

    #if canImport(Security) && canImport(LocalAuthentication)
    private static func detectPasscodeStatus() -> IosPasscodeStatus {
        let context = LAContext()
        var authError: NSError?
        let enabled = context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &authError)
        if enabled {
            return .enabled
        }
        if let code = authError?.code, code == LAError.passcodeNotSet.rawValue {
            return .disabled
        }
        return .disabled
    }

    private func loadOrCreateEnclaveKey(label: String) throws -> SecKey {
        guard let tagData = (applicationTagPrefix + label).data(using: .utf8) else {
            throw IosKeystoreError.invalidLabel(message: "Label kunci perangkat tidak valid.")
        }
        if let existing = queryEnclaveKey(tagData: tagData) {
            return existing
        }
        return try createEnclaveKey(tagData: tagData)
    }

    private func queryEnclaveKey(tagData: Data) -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: tagData,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let keyRef = item else {
            return nil
        }
        return (keyRef as! SecKey)
    }

    private func createEnclaveKey(tagData: Data) throws -> SecKey {
        var aclError: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.privateKeyUsage],
            &aclError
        ) else {
            throw IosKeystoreError.secureEnclaveUnavailable(
                message: "Gagal membuat kebijakan akses Secure Enclave."
            )
        }
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
            kSecPrivateKeyAttrs as String: [
                kSecAttrIsPermanent as String: true,
                kSecAttrApplicationTag as String: tagData,
                kSecAttrAccessControl as String: accessControl
            ]
        ]
        var keyError: Unmanaged<CFError>?
        guard let createdKey = SecKeyCreateRandomKey(attributes as CFDictionary, &keyError) else {
            throw IosKeystoreError.secureEnclaveUnavailable(
                message: "Perangkat tidak mendukung Secure Enclave perangkat keras."
            )
        }
        return createdKey
    }

    private func encryptWithEnclavePublicKey(
        privateKey: SecKey,
        plaintext: [UInt8]
    ) throws -> [UInt8] {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw IosKeystoreError.cryptoOperationFailed(
                message: "Kunci publik Secure Enclave tidak tersedia."
            )
        }
        let algorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(publicKey, .encrypt, algorithm) else {
            throw IosKeystoreError.secureEnclaveUnavailable(
                message: "Algoritma enkripsi Secure Enclave tidak didukung perangkat."
            )
        }
        var plainData = Data(plaintext)
        defer {
            if !plainData.isEmpty {
                plainData.resetBytes(in: 0..<plainData.count)
            }
        }
        var encError: Unmanaged<CFError>?
        guard let cipherData = SecKeyCreateEncryptedData(
            publicKey,
            algorithm,
            plainData as CFData,
            &encError
        ) as Data? else {
            throw IosKeystoreError.cryptoOperationFailed(
                message: "Gagal membungkus rahasia perangkat di Secure Enclave."
            )
        }
        return [UInt8](cipherData)
    }

    private func decryptWithEnclaveKey(
        privateKey: SecKey,
        ciphertext: [UInt8]
    ) throws -> [UInt8] {
        let algorithm: SecKeyAlgorithm = .eciesEncryptionCofactorVariableIVX963SHA256AESGCM
        guard SecKeyIsAlgorithmSupported(privateKey, .decrypt, algorithm) else {
            throw IosKeystoreError.secureEnclaveUnavailable(
                message: "Algoritma dekripsi Secure Enclave tidak didukung perangkat."
            )
        }
        let cipherData = Data(ciphertext)
        var decError: Unmanaged<CFError>?
        guard var plainData = SecKeyCreateDecryptedData(
            privateKey,
            algorithm,
            cipherData as CFData,
            &decError
        ) as Data? else {
            throw IosKeystoreError.cryptoOperationFailed(
                message: "Gagal membuka rahasia perangkat dari Secure Enclave."
            )
        }
        defer {
            if !plainData.isEmpty {
                plainData.resetBytes(in: 0..<plainData.count)
            }
        }
        return [UInt8](plainData)
    }

    private func storeWrappedBlobInKeychain(label: String, wrappedBlob: [UInt8]) throws {
        let blobData = Data(wrappedBlob)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: Self.keychainService,
            kSecAttrAccount as String: label
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: blobData,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if updateStatus == errSecSuccess {
            return
        }
        var addQuery = query
        addQuery[kSecValueData as String] = blobData
        addQuery[kSecAttrAccessible as String] = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
        let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
        guard addStatus == errSecSuccess else {
            throw IosKeystoreError.keychainFailure(
                message: "Gagal menyimpan metadata kunci terbungkus di Keychain."
            )
        }
    }

    private func generateRandomBytes(count: Int) throws -> [UInt8] {
        var buffer = [UInt8](repeating: 0, count: count)
        let status = buffer.withUnsafeMutableBytes { rawBuffer -> OSStatus in
            guard let baseAddress = rawBuffer.baseAddress else {
                return errSecAllocate
            }
            return SecRandomCopyBytes(kSecRandomDefault, count, baseAddress)
        }
        guard status == errSecSuccess else {
            PinByteBuffer.zeroizeBytes(&buffer)
            throw IosKeystoreError.cryptoOperationFailed(
                message: "Gagal menghasilkan entropi acak perangkat."
            )
        }
        return buffer
    }
    #endif
}
