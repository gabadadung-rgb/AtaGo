import Foundation

/// Pure ESC/POS byte encoder over `ReceiptPrintSnapshot` (`SAD §6.2`).
///
/// Strictly performs zero monetary/stock arithmetic and sanitizes ESC/GS control bytes
/// in printable text fields.
public enum EscPosCommandBuilder {
    public static let defaultColumns58mm: Int = 32
    public static let defaultColumns80mm: Int = 48
    public static let maxReceiptBytes: Int = 32_768
    public static let maxLineWidth: Int = 64
    public static let minLineWidth: Int = 24

    private static let cmdInit: [UInt8] = [0x1B, 0x40]
    private static let cmdAlignCenter: [UInt8] = [0x1B, 0x61, 0x01]
    private static let cmdAlignLeft: [UInt8] = [0x1B, 0x61, 0x00]
    private static let cmdFeedAndCut: [UInt8] = [0x1B, 0x64, 0x03, 0x1D, 0x56, 0x01]

    public static func encode(
        receipt: ReceiptPrintSnapshot,
        lineWidthColumns: Int = defaultColumns58mm
    ) throws -> [UInt8] {
        let cols = min(max(lineWidthColumns, minLineWidth), maxLineWidth)
        let separator = String(repeating: "-", count: cols)
        var out: [UInt8] = []
        out.reserveCapacity(1024)

        out.append(contentsOf: cmdInit)
        out.append(contentsOf: cmdAlignCenter)
        appendLine(&out, sanitizePrintable(receipt.storeName))
        if receipt.isReversal {
            appendLine(&out, "*** PEMBATALAN / VOID ***")
        }
        out.append(contentsOf: cmdAlignLeft)
        appendLine(&out, sanitizePrintable(receipt.occurredAtDisplay))
        appendLine(&out, "Kasir: \(sanitizePrintable(String(receipt.cashierActorIdHex.prefix(12))))")
        appendLine(&out, separator)

        for line in receipt.lines {
            appendLine(&out, sanitizePrintable(line.itemName))
            let left = "  \(sanitizePrintable(line.qtyFormatted)) x \(sanitizePrintable(line.unitPriceFormatted))"
            let right = sanitizePrintable(line.subtotalFormatted)
            appendLine(&out, alignColumns(left: left, right: right, width: cols))
        }

        appendLine(&out, separator)
        appendLine(&out, alignColumns(left: "TOTAL", right: sanitizePrintable(receipt.totalFormatted), width: cols))
        if let cash = receipt.cashReceivedFormatted {
            appendLine(&out, alignColumns(left: "TUNAI", right: sanitizePrintable(cash), width: cols))
        }
        if let change = receipt.changeFormatted {
            appendLine(&out, alignColumns(left: "KEMBALI", right: sanitizePrintable(change), width: cols))
        }
        appendLine(&out, separator)
        appendLine(&out, "ID: \(sanitizePrintable(String(receipt.eventIdHex.prefix(16))))")
        out.append(contentsOf: cmdFeedAndCut)

        guard out.count <= maxReceiptBytes else {
            throw HalError.payloadTooLarge(
                message: "Ukuran struk melebihi batas maksimum printer."
            )
        }
        return out
    }

    public static func sanitizePrintable(_ text: String) -> String {
        let scalars = text.unicodeScalars.filter { scalar in
            scalar.value >= 0x20 && scalar.value != 0x7F
        }
        return String(String.UnicodeScalarView(scalars))
    }

    private static func alignColumns(left: String, right: String, width: Int) -> String {
        let spaceCount = max(1, width - left.count - right.count)
        return left + String(repeating: " ", count: spaceCount) + right
    }

    private static func appendLine(_ out: inout [UInt8], _ text: String) {
        out.append(contentsOf: text.utf8)
        out.append(0x0A)
    }
}
