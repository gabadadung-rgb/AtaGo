import Foundation
import AtaGoSecurity

/// Isolates all blocking FFI / Argon2id / SQLCipher work off `@MainActor` (`SAD §6.2`).
public actor AtaGoEngineActor {
    private let bridge: AtaGoEngineBridge
    private let keystore: IosSecureEnclaveKeystore
    private let localAuth: IosLocalAuthAdapter

    public init(
        bridge: AtaGoEngineBridge,
        keystore: IosSecureEnclaveKeystore = IosSecureEnclaveKeystore(),
        localAuth: IosLocalAuthAdapter = IosLocalAuthAdapter()
    ) {
        self.bridge = bridge
        self.keystore = keystore
        self.localAuth = localAuth
    }

    public func currentPosture() -> IosSecurityPosture {
        keystore.currentSecurityPosture()
    }

    public func refreshState() throws -> ThinAppViewState {
        try bridge.currentState()
    }

    public func provisionVault(pinBuffer: PinByteBuffer, deviceLabel: String) throws -> ThinAppViewState {
        let posture = keystore.currentSecurityPosture(label: deviceLabel)
        guard posture.protectionLevel == .hardware, posture.passcodeStatus == .enabled else {
            throw IosKeystoreError.passcodeRequired(
                message: "Kode sandi perangkat dan Secure Enclave wajib aktif."
            )
        }
        var secretPair = try keystore.sealOrUnsealDeviceSecret(label: deviceLabel, wrappedBlob: nil)
        defer { PinByteBuffer.zeroizeBytes(&secretPair.deviceSecret) }

        try pinBuffer.consumeAndWipe { pinBytes in
            try bridge.provisionVault(pinBytes: &pinBytes)
        }
        return try bridge.currentState()
    }

    public func unlockWithPin(
        pinBuffer: PinByteBuffer,
        actorIdHex: String
    ) throws -> ThinAppViewState {
        try pinBuffer.consumeAndWipe { pinBytes in
            try bridge.unlockWithPin(pinBytes: &pinBytes, actorIdHex: actorIdHex)
        }
        return try bridge.currentState()
    }

    public func unlockWithBiometric(actorIdHex: String) async throws -> ThinAppViewState {
        let posture = keystore.currentSecurityPosture()
        guard posture.protectionLevel == .hardware, posture.passcodeStatus == .enabled else {
            throw IosKeystoreError.passcodeRequired(
                message: "Kode sandi perangkat dan Secure Enclave wajib aktif."
            )
        }
        let verified = await localAuth.evaluateBiometric(
            localizedReason: "Buka kunci sesi kasir AtaGO"
        )
        try bridge.unlockWithLocalAuth(authVerified: verified, actorIdHex: actorIdHex)
        return try bridge.currentState()
    }

    public func recordFailedPinAttempt() throws -> ThinVaultStatus {
        try bridge.recordFailedPinAttempt()
    }

    public func lockSession(reason: ThinSessionLockReason) throws -> ThinAppViewState {
        try bridge.lockSession(reason: reason)
        return try bridge.currentState()
    }

    public func recordActivity() throws {
        try bridge.recordActivity()
    }
}
