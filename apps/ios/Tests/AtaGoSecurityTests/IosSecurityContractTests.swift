import XCTest
@testable import AtaGoSecurity

final class IosSecurityContractTests: XCTestCase {
    func testPinByteBufferRejectsInvalidDigitAndWipesAfterConsume() throws {
        let buffer = PinByteBuffer()
        XCTAssertThrowsError(try buffer.appendDigit(10)) { error in
            XCTAssertEqual(error as? PinBufferError, .invalidDigit)
        }

        for digit: UInt8 in [1, 2, 3, 4, 5, 6] {
            try buffer.appendDigit(digit)
        }
        XCTAssertTrue(buffer.canSubmit)

        var capturedCopy: [UInt8] = []
        try buffer.consumeAndWipe { pinBytes in
            capturedCopy = pinBytes
            XCTAssertEqual(pinBytes, Array("123456".utf8))
        }

        XCTAssertEqual(buffer.count, 0)
        XCTAssertFalse(buffer.canSubmit)
        XCTAssertEqual(capturedCopy, Array("123456".utf8))
    }

    func testPinByteBufferRejectsTooShortAndWipes() throws {
        let buffer = PinByteBuffer()
        for digit: UInt8 in [1, 2, 3, 4, 5] {
            try buffer.appendDigit(digit)
        }
        XCTAssertFalse(buffer.canSubmit)
        XCTAssertThrowsError(try buffer.consumeAndWipe { _ in }) { error in
            XCTAssertEqual(error as? PinBufferError, .minLengthNotMet)
        }
        XCTAssertEqual(buffer.count, 0)
    }

    func testPinByteBufferEnforcesMaxLength() throws {
        let buffer = PinByteBuffer()
        for _ in 0..<PinByteBuffer.maxPinBytes {
            try buffer.appendDigit(7)
        }
        XCTAssertThrowsError(try buffer.appendDigit(8)) { error in
            XCTAssertEqual(error as? PinBufferError, .maxLengthExceeded)
        }
        buffer.wipe()
        XCTAssertEqual(buffer.count, 0)
    }

    #if !canImport(Security)
    func testSecureEnclaveFailsClosedWhenHardwareUnavailable() {
        let keystore = IosSecureEnclaveKeystore()
        let posture = keystore.currentSecurityPosture()
        XCTAssertEqual(posture.protectionLevel, .unavailable)
        XCTAssertFalse(posture.secureEnclaveSupported)
        XCTAssertThrowsError(
            try keystore.sealOrUnsealDeviceSecret(label: "pos-device", wrappedBlob: nil)
        ) { error in
            guard case .secureEnclaveUnavailable = error as? IosKeystoreError else {
                XCTFail("Expected secureEnclaveUnavailable")
                return
            }
        }
    }
    #endif
}
