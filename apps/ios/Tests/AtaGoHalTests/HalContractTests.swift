import XCTest
@testable import AtaGoHal

private final class MockPrinterTransport: PrinterTransport, @unchecked Sendable {
    var connectedCount = 0
    var disconnectedCount = 0
    var writtenPayloads: [[UInt8]] = []
    var shouldFailWrite = false

    func connect() async throws {
        connectedCount += 1
    }

    func write(_ bytes: [UInt8]) async throws {
        if shouldFailWrite {
            throw HalError.connectionFailed(message: "Simulasi gagal tulis.")
        }
        writtenPayloads.append(bytes)
    }

    func disconnect() async {
        disconnectedCount += 1
    }
}

final class HalContractTests: XCTestCase {
    private func sampleReceipt() -> ReceiptPrintSnapshot {
        ReceiptPrintSnapshot(
            eventIdHex: "0123456789abcdef0123456789abcdef",
            storeName: "Warung\u{1B}Maju",
            cashierActorIdHex: "fedcba9876543210fedcba9876543210",
            occurredAtDisplay: "2026-12-04 12:00",
            lines: [
                ReceiptPrintLine(
                    itemName: "Beras 5kg\u{1D}",
                    qtyFormatted: "2",
                    unitPriceFormatted: "Rp 75.000",
                    subtotalFormatted: "Rp 150.000"
                )
            ],
            totalFormatted: "Rp 150.000",
            cashReceivedFormatted: "Rp 200.000",
            changeFormatted: "Rp 50.000",
            isReversal: false
        )
    }

    func testEscPosSanitizesControlBytesAndPrintsViaHal() async throws {
        let transport = MockPrinterTransport()
        let hal = IosEscPosPrinterHal(transport: transport)
        try await hal.printReceipt(sampleReceipt())

        XCTAssertEqual(transport.connectedCount, 1)
        XCTAssertEqual(transport.disconnectedCount, 1)
        XCTAssertEqual(transport.writtenPayloads.count, 1)
        let bytes = transport.writtenPayloads[0]
        let text = String(decoding: bytes, as: UTF8.self)
        XCTAssertTrue(text.contains("WarungMaju"))
        XCTAssertTrue(text.contains("Beras 5kg"))
        XCTAssertTrue(text.contains("Rp 150.000"))
    }

    func testPrinterHalAlwaysDisconnectsOnWriteError() async {
        let transport = MockPrinterTransport()
        transport.shouldFailWrite = true
        let hal = IosEscPosPrinterHal(transport: transport)
        do {
            try await hal.printReceipt(sampleReceipt())
            XCTFail("Expected write error")
        } catch {
            XCTAssertEqual(transport.connectedCount, 1)
            XCTAssertEqual(transport.disconnectedCount, 1)
        }
    }

    func testBarcodeSanitizerStripsControlCharsAndEnforcesBounds() {
        XCTAssertEqual(BarcodeInputSanitizer.normalize(" 8991234567890\n"), "8991234567890")
        XCTAssertNil(BarcodeInputSanitizer.normalize("   \n\t "))
        XCTAssertNil(BarcodeInputSanitizer.normalize(String(repeating: "9", count: 129)))
    }
}
