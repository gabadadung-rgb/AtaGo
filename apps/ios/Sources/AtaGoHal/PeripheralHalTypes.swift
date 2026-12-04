import Foundation

/// Exact mirror of `FfiReceiptLineView` from `atago-ffi` (pre-formatted by Rust).
public struct ReceiptPrintLine: Equatable, Sendable {
    public let itemName: String
    public let qtyFormatted: String
    public let unitPriceFormatted: String
    public let subtotalFormatted: String

    public init(
        itemName: String,
        qtyFormatted: String,
        unitPriceFormatted: String,
        subtotalFormatted: String
    ) {
        self.itemName = itemName
        self.qtyFormatted = qtyFormatted
        self.unitPriceFormatted = unitPriceFormatted
        self.subtotalFormatted = subtotalFormatted
    }
}

/// Exact mirror of `FfiReceiptViewState` from `atago-ffi` (zero calculation in Swift).
public struct ReceiptPrintSnapshot: Equatable, Sendable {
    public let eventIdHex: String
    public let storeName: String
    public let cashierActorIdHex: String
    public let occurredAtDisplay: String
    public let lines: [ReceiptPrintLine]
    public let totalFormatted: String
    public let cashReceivedFormatted: String?
    public let changeFormatted: String?
    public let isReversal: Bool

    public init(
        eventIdHex: String,
        storeName: String,
        cashierActorIdHex: String,
        occurredAtDisplay: String,
        lines: [ReceiptPrintLine],
        totalFormatted: String,
        cashReceivedFormatted: String?,
        changeFormatted: String?,
        isReversal: Bool
    ) {
        self.eventIdHex = eventIdHex
        self.storeName = storeName
        self.cashierActorIdHex = cashierActorIdHex
        self.occurredAtDisplay = occurredAtDisplay
        self.lines = lines
        self.totalFormatted = totalFormatted
        self.cashReceivedFormatted = cashReceivedFormatted
        self.changeFormatted = changeFormatted
        self.isReversal = isReversal
    }
}

public enum HalError: Error, Equatable, Sendable {
    case permissionDenied(message: String)
    case invalidEndpoint(message: String)
    case connectionFailed(message: String)
    case writeTimeout(message: String)
    case payloadTooLarge(message: String)
}

public protocol PrinterTransport: Sendable {
    func connect() async throws
    func write(_ bytes: [UInt8]) async throws
    func disconnect() async
}
