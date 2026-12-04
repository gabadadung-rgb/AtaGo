import Foundation

public enum PinBufferError: Error, Equatable {
    case invalidDigit
    case maxLengthExceeded
    case minLengthNotMet
}

/// Mutable PIN byte buffer enforcing zero-immutable-String hygiene (`SAD §6.2, §13`).
///
/// UI keypads append ASCII digit bytes (`'0'...'9'`) and wipe all backing storage
/// immediately after handing bytes across the UniFFI boundary.
public final class PinByteBuffer {
    public static let minPinBytes: Int = 6
    public static let maxPinBytes: Int = 64

    private var storage: [UInt8] = []

    public init() {
        storage.reserveCapacity(Self.maxPinBytes)
    }

    deinit {
        wipe()
    }

    public var count: Int {
        storage.count
    }

    public var canSubmit: Bool {
        storage.count >= Self.minPinBytes && storage.count <= Self.maxPinBytes
    }

    public func appendDigit(_ digit: UInt8) throws {
        guard digit <= 9 else {
            throw PinBufferError.invalidDigit
        }
        guard storage.count < Self.maxPinBytes else {
            throw PinBufferError.maxLengthExceeded
        }
        storage.append(UInt8(ascii: "0") + digit)
    }

    public func popLast() {
        guard !storage.isEmpty else { return }
        storage[storage.count - 1] = 0
        storage.removeLast()
    }

    /// Passes a copy of raw PIN bytes to `body` and wipes both buffers on exit.
    public func consumeAndWipe<R>(_ body: (inout [UInt8]) throws -> R) throws -> R {
        guard canSubmit else {
            wipe()
            throw PinBufferError.minLengthNotMet
        }
        var copy = storage
        defer {
            Self.zeroizeBytes(&copy)
            wipe()
        }
        return try body(&copy)
    }

    public func wipe() {
        Self.zeroizeBytes(&storage)
        storage.removeAll(keepingCapacity: false)
    }

    public static func zeroizeBytes(_ bytes: inout [UInt8]) {
        guard !bytes.isEmpty else { return }
        bytes.withUnsafeMutableBytes { rawBuffer in
            guard let baseAddress = rawBuffer.baseAddress else { return }
            for offset in 0..<rawBuffer.count {
                baseAddress.storeBytes(of: UInt8(0), toByteOffset: offset, as: UInt8.self)
            }
        }
        bytes.removeAll(keepingCapacity: false)
    }
}
