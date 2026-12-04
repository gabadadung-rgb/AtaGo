import Foundation
#if canImport(AVFoundation)
import AVFoundation
#endif

/// Pure barcode string sanitizer for camera or Bluetooth HID scanners (`SAD §6.2`).
public enum BarcodeInputSanitizer {
    public static let maxBarcodeLength: Int = 128

    public static func normalize(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let cleanScalars = trimmed.unicodeScalars.filter { $0.value >= 0x20 && $0.value != 0x7F }
        let normalized = String(String.UnicodeScalarView(cleanScalars))
        guard !normalized.isEmpty, normalized.count <= maxBarcodeLength else {
            return nil
        }
        return normalized
    }
}

/// Thin camera/HID barcode scanner HAL (`SAD §6.2`).
public final class IosBarcodeScannerHal: NSObject, @unchecked Sendable {
    private let onScan: @Sendable (String) -> Void
    private let queue = DispatchQueue(label: "id.atago.hal.barcode-scanner", qos: .userInitiated)
    #if canImport(AVFoundation) && !os(macOS)
    private var captureSession: AVCaptureSession?
    #endif

    public init(onScan: @escaping @Sendable (String) -> Void) {
        self.onScan = onScan
        super.init()
    }

    public func submitExternalHidScan(_ raw: String) {
        guard let code = BarcodeInputSanitizer.normalize(raw) else { return }
        onScan(code)
    }

    public func startCameraScanning() async throws {
        #if canImport(AVFoundation) && !os(macOS)
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        if status == .denied || status == .restricted {
            throw HalError.permissionDenied(
                message: "Izin kamera diperlukan untuk memindai kode batang barang."
            )
        }
        if status == .notDetermined {
            let granted = await AVCaptureDevice.requestAccess(for: .video)
            guard granted else {
                throw HalError.permissionDenied(
                    message: "Izin kamera diperlukan untuk memindai kode batang barang."
                )
            }
        }
        let session = AVCaptureSession()
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input)
        else {
            throw HalError.connectionFailed(message: "Kamera perangkat tidak dapat diakses.")
        }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else {
            throw HalError.connectionFailed(message: "Pemindai metadata kamera tidak tersedia.")
        }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: queue)
        output.metadataObjectTypes = [.ean8, .ean13, .code128, .qr]
        captureSession = session
        queue.async { session.startRunning() }
        #else
        throw HalError.connectionFailed(
            message: "Pemindaian kamera hanya tersedia di perangkat iOS."
        )
        #endif
    }

    public func stopCameraScanning() {
        #if canImport(AVFoundation) && !os(macOS)
        let session = captureSession
        captureSession = nil
        queue.async { session?.stopRunning() }
        #endif
    }
}

#if canImport(AVFoundation) && !os(macOS)
extension IosBarcodeScannerHal: AVCaptureMetadataOutputObjectsDelegate {
    public func metadataOutput(
        _ output: AVCaptureMetadataOutput,
        didOutput metadataObjects: [AVMetadataObject],
        from connection: AVCaptureConnection
    ) {
        for obj in metadataObjects {
            guard let readable = obj as? AVMetadataMachineReadableCodeObject,
                  let raw = readable.stringValue,
                  let normalized = BarcodeInputSanitizer.normalize(raw)
            else { continue }
            onScan(normalized)
            break
        }
    }
}
#endif
