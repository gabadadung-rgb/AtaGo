import Foundation
#if canImport(LocalAuthentication) && canImport(Security)
import LocalAuthentication
import Security
#endif

/// Biometric convenience unlock adapter via `LocalAuthentication` (`SAD §1 #7, §6.1`).
///
/// Biometry never replaces the Rust 5-attempt `PinGuard` wipe counter; failures or OS lockout
/// always fall back to the zeroized `PinByteBuffer` keypad.
public final class IosLocalAuthAdapter {
    public static let fallbackButtonTitle = "Masukkan PIN Kasir"

    public init() {}

    public func isBiometryEnrolled() -> Bool {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        var error: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error)
        #else
        return false
        #endif
    }

    public func evaluateBiometric(localizedReason: String) async -> Bool {
        #if canImport(LocalAuthentication)
        let context = LAContext()
        context.localizedFallbackTitle = Self.fallbackButtonTitle
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return false
        }
        return await withCheckedContinuation { continuation in
            context.evaluatePolicy(
                .deviceOwnerAuthenticationWithBiometrics,
                localizedReason: localizedReason
            ) { success, _ in
                continuation.resume(returning: success)
            }
        }
        #else
        return false
        #endif
    }

    #if canImport(Security)
    /// Access control bound to the current biometry set + device passcode (`SAD §6.1`).
    /// Adding/changing Face ID or Touch ID automatically invalidates any item protected by this ACL.
    public static func createCurrentBiometryAccessControl() throws -> SecAccessControl {
        var aclError: Unmanaged<CFError>?
        guard let acl = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
            [.biometryCurrentSet],
            &aclError
        ) else {
            throw IosKeystoreError.secureEnclaveUnavailable(
                message: "Kebijakan biometrik perangkat tidak dapat dibuat."
            )
        }
        return acl
    }
    #endif
}
