import Foundation

/// High-level receipt printing HAL actor (`SAD §6.2`).
public actor IosEscPosPrinterHal {
    private let transport: PrinterTransport
    private let lineWidthColumns: Int

    public init(
        transport: PrinterTransport,
        lineWidthColumns: Int = EscPosCommandBuilder.defaultColumns58mm
    ) {
        self.transport = transport
        self.lineWidthColumns = lineWidthColumns
    }

    public func printReceipt(_ receipt: ReceiptPrintSnapshot) async throws {
        let payload = try EscPosCommandBuilder.encode(
            receipt: receipt,
            lineWidthColumns: lineWidthColumns
        )
        try await transport.connect()
        do {
            try await transport.write(payload)
            await transport.disconnect()
        } catch {
            await transport.disconnect()
            throw error
        }
    }
}
