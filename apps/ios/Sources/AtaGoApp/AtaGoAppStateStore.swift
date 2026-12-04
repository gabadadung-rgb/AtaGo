import Foundation
import Combine
import AtaGoHal
import AtaGoSecurity

/// Thin `@MainActor` UI state store (`SAD §6.2`).
///
/// Holds zero business logic, zero monetary/stock calculations, and zero immutable PIN strings.
@MainActor
public final class AtaGoAppStateStore: ObservableObject {
    @Published public private(set) var viewState: ThinAppViewState = .emptyLocked
    @Published public private(set) var isLocked: Bool = true
    @Published public private(set) var activeReceipt: ReceiptPrintSnapshot?
    @Published public private(set) var bannerMessage: String?

    public let pinBuffer = PinByteBuffer()
    private let engineActor: AtaGoEngineActor
    private let printerHal: IosEscPosPrinterHal?

    public init(engineActor: AtaGoEngineActor, printerHal: IosEscPosPrinterHal? = nil) {
        self.engineActor = engineActor
        self.printerHal = printerHal
    }

    public func handleEngineEvent(_ event: ThinEngineEvent) {
        switch event {
        case let .stateUpdated(state):
            applyViewState(state)
        case let .receiptIssued(sessionEpoch, receipt):
            guard sessionEpoch == viewState.sessionEpoch, !isLocked else { return }
            activeReceipt = receipt
        case let .sessionLocked(_, state):
            pinBuffer.wipe()
            activeReceipt = nil
            applyViewState(state)
            isLocked = true
            bannerMessage = "Sesi dikunci otomatis. Silakan buka kunci kembali."
        case let .commandFailed(sessionEpoch, message):
            guard sessionEpoch == viewState.sessionEpoch else { return }
            bannerMessage = message
        }
    }

    public func submitPinUnlock(actorIdHex: String) {
        bannerMessage = nil
        Task {
            do {
                let next = try await engineActor.unlockWithPin(
                    pinBuffer: pinBuffer,
                    actorIdHex: actorIdHex
                )
                applyViewState(next)
            } catch {
                _ = try? await engineActor.recordFailedPinAttempt()
                bannerMessage = "PIN belum sesuai atau sesi terkunci."
            }
        }
    }

    public func triggerBiometricUnlock(actorIdHex: String) {
        bannerMessage = nil
        Task {
            do {
                let next = try await engineActor.unlockWithBiometric(actorIdHex: actorIdHex)
                applyViewState(next)
            } catch {
                bannerMessage = "Verifikasi biometrik belum berhasil. Gunakan keypad PIN."
            }
        }
    }

    public func lockForShiftOrBackground(reason: ThinSessionLockReason) {
        pinBuffer.wipe()
        activeReceipt = nil
        isLocked = true
        Task {
            if let next = try? await engineActor.lockSession(reason: reason) {
                applyViewState(next)
            }
        }
    }

    public func printActiveReceipt() {
        guard let receipt = activeReceipt, let printerHal, !isLocked else { return }
        Task {
            do {
                try await printerHal.printReceipt(receipt)
            } catch let halErr as HalError {
                bannerMessage = Self.describeHalError(halErr)
            } catch {
                bannerMessage = "Printer struk tidak dapat dijangkau saat ini."
            }
        }
    }

    private func applyViewState(_ state: ThinAppViewState) {
        viewState = state
        isLocked = state.vaultStatus != .unlocked
    }

    private static func describeHalError(_ err: HalError) -> String {
        switch err {
        case let .permissionDenied(msg),
             let .invalidEndpoint(msg),
             let .connectionFailed(msg),
             let .writeTimeout(msg),
             let .payloadTooLarge(msg):
            return msg
        }
    }
}
