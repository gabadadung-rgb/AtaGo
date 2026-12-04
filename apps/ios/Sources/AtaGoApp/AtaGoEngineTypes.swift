import Foundation
import AtaGoHal

public enum ThinVaultStatus: Equatable, Sendable {
    case notProvisioned
    case locked
    case unlocked
    case wipedLocked
}

public enum ThinSessionLockReason: Equatable, Sendable {
    case idleTimeout
    case clockRollback
    case shiftChange
    case pinWipe
}

public struct ThinCatalogItem: Identifiable, Equatable, Sendable {
    public let id: String
    public let sku: String?
    public let itemName: String
    public let sellingPriceFormatted: String
    public let stockQtyFormatted: String
    public let oversellFlag: Bool

    public init(
        id: String,
        sku: String?,
        itemName: String,
        sellingPriceFormatted: String,
        stockQtyFormatted: String,
        oversellFlag: Bool
    ) {
        self.id = id
        self.sku = sku
        self.itemName = itemName
        self.sellingPriceFormatted = sellingPriceFormatted
        self.stockQtyFormatted = stockQtyFormatted
        self.oversellFlag = oversellFlag
    }
}

public struct ThinCartLine: Identifiable, Equatable, Sendable {
    public let id: String
    public let itemName: String
    public let qtyFormatted: String
    public let unitPriceFormatted: String
    public let subtotalFormatted: String

    public init(
        id: String,
        itemName: String,
        qtyFormatted: String,
        unitPriceFormatted: String,
        subtotalFormatted: String
    ) {
        self.id = id
        self.itemName = itemName
        self.qtyFormatted = qtyFormatted
        self.unitPriceFormatted = unitPriceFormatted
        self.subtotalFormatted = subtotalFormatted
    }
}

public struct ThinAppViewState: Equatable, Sendable {
    public let sessionEpoch: UInt64
    public let vaultStatus: ThinVaultStatus
    public let lockReason: ThinSessionLockReason?
    public let protectionLabel: String?
    public let activeActorIdHex: String?
    public let storeName: String
    public let catalog: [ThinCatalogItem]
    public let cartLines: [ThinCartLine]
    public let cartTotalFormatted: String
    public let lastReceipt: ReceiptPrintSnapshot?
    public let pendingOutboxCount: UInt64
    public let chainBlocked: Bool

    public static let emptyLocked = ThinAppViewState(
        sessionEpoch: 1,
        vaultStatus: .locked,
        lockReason: nil,
        protectionLabel: "Secure Enclave",
        activeActorIdHex: nil,
        storeName: "AtaGO Kasir",
        catalog: [],
        cartLines: [],
        cartTotalFormatted: "Rp 0",
        lastReceipt: nil,
        pendingOutboxCount: 0,
        chainBlocked: false
    )
}

public enum ThinEngineEvent: Equatable, Sendable {
    case stateUpdated(ThinAppViewState)
    case receiptIssued(sessionEpoch: UInt64, receipt: ReceiptPrintSnapshot)
    case sessionLocked(reason: ThinSessionLockReason, state: ThinAppViewState)
    case commandFailed(sessionEpoch: UInt64, message: String)
}

/// Bridge protocol implemented by the UniFFI `FfiEngineHandle` wrapper on iOS (`SAD §6.2`).
public protocol AtaGoEngineBridge: Sendable {
    func currentState() throws -> ThinAppViewState
    func provisionVault(pinBytes: inout [UInt8]) throws
    func unlockWithPin(pinBytes: inout [UInt8], actorIdHex: String) throws
    func unlockWithLocalAuth(authVerified: Bool, actorIdHex: String) throws
    func recordFailedPinAttempt() throws -> ThinVaultStatus
    func lockSession(reason: ThinSessionLockReason) throws
    func recordActivity() throws
}
