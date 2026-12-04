import Foundation
#if canImport(CoreBluetooth)
import CoreBluetooth
#endif

/// Off-main-thread Bluetooth Low Energy GATT printer transport (`SAD §6.2`).
public final class IosBlePrinterTransport: NSObject, PrinterTransport, @unchecked Sendable {
    public static let minBleChunkBytes: Int = 20
    public static let connectTimeoutSeconds: TimeInterval = 8.0

    private let peripheralIdentifier: UUID
    private let serviceUuid: String
    private let writeCharacteristicUuid: String
    private let queue = DispatchQueue(label: "id.atago.hal.ble-printer", qos: .userInitiated)
    private let stateLock = NSLock()

    #if canImport(CoreBluetooth)
    private var centralManager: CBCentralManager?
    private var targetPeripheral: CBPeripheral?
    private var writeCharacteristic: CBCharacteristic?
    private var connectContinuation: CheckedContinuation<Void, Error>?
    private var writeContinuation: CheckedContinuation<Void, Error>?
    #endif

    public init(
        peripheralIdentifier: UUID,
        serviceUuid: String,
        writeCharacteristicUuid: String
    ) {
        self.peripheralIdentifier = peripheralIdentifier
        self.serviceUuid = serviceUuid
        self.writeCharacteristicUuid = writeCharacteristicUuid
        super.init()
    }

    public func connect() async throws {
        #if canImport(CoreBluetooth)
        let auth = CBCentralManager.authorization
        if auth == .denied || auth == .restricted {
            throw HalError.permissionDenied(
                message: "Izin Bluetooth diperlukan untuk mencetak struk ke printer."
            )
        }
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            stateLock.lock()
            connectContinuation = continuation
            let manager = CBCentralManager(delegate: self, queue: queue)
            centralManager = manager
            stateLock.unlock()

            queue.asyncAfter(deadline: .now() + Self.connectTimeoutSeconds) { [weak self] in
                self?.finishConnect(with: .failure(HalError.writeTimeout(
                    message: "Batas waktu koneksi ke printer Bluetooth habis."
                )))
            }
        }
        #else
        throw HalError.connectionFailed(
            message: "Transport Bluetooth printer hanya tersedia di iOS/macOS."
        )
        #endif
    }

    public func write(_ bytes: [UInt8]) async throws {
        guard bytes.count <= EscPosCommandBuilder.maxReceiptBytes else {
            throw HalError.payloadTooLarge(
                message: "Ukuran struk melebihi batas maksimum printer."
            )
        }
        #if canImport(CoreBluetooth)
        stateLock.lock()
        let peripheral = targetPeripheral
        let characteristic = writeCharacteristic
        stateLock.unlock()

        guard let peripheral, let characteristic else {
            throw HalError.connectionFailed(message: "Printer Bluetooth belum siap.")
        }
        let writeType: CBCharacteristicWriteType = characteristic.properties.contains(.write)
            ? .withResponse
            : .withoutResponse
        let maxChunk = max(Self.minBleChunkBytes, peripheral.maximumWriteValueLength(for: writeType))

        var offset = 0
        while offset < bytes.count {
            let end = min(offset + maxChunk, bytes.count)
            let chunk = Data(bytes[offset..<end])
            if writeType == .withResponse {
                try await writeChunkWithResponse(
                    peripheral: peripheral,
                    characteristic: characteristic,
                    chunk: chunk
                )
            } else {
                peripheral.writeValue(chunk, for: characteristic, type: .withoutResponse)
            }
            offset = end
        }
        #else
        throw HalError.connectionFailed(
            message: "Transport Bluetooth printer hanya tersedia di iOS/macOS."
        )
        #endif
    }

    public func disconnect() async {
        #if canImport(CoreBluetooth)
        stateLock.lock()
        let manager = centralManager
        let peripheral = targetPeripheral
        targetPeripheral = nil
        writeCharacteristic = nil
        centralManager = nil
        stateLock.unlock()
        if let manager, let peripheral {
            manager.cancelPeripheralConnection(peripheral)
        }
        #endif
    }

    #if canImport(CoreBluetooth)
    private func writeChunkWithResponse(
        peripheral: CBPeripheral,
        characteristic: CBCharacteristic,
        chunk: Data
    ) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            stateLock.lock()
            writeContinuation = continuation
            stateLock.unlock()
            peripheral.writeValue(chunk, for: characteristic, type: .withResponse)
        }
    }

    private func finishConnect(with result: Result<Void, Error>) {
        stateLock.lock()
        let cont = connectContinuation
        connectContinuation = nil
        stateLock.unlock()
        cont?.resume(with: result)
    }

    private func finishWrite(with result: Result<Void, Error>) {
        stateLock.lock()
        let cont = writeContinuation
        writeContinuation = nil
        stateLock.unlock()
        cont?.resume(with: result)
    }
    #endif
}

#if canImport(CoreBluetooth)
extension IosBlePrinterTransport: CBCentralManagerDelegate, CBPeripheralDelegate {
    public func centralManagerDidUpdateState(_ central: CBCentralManager) {
        guard central.state == .poweredOn else {
            if central.state == .unauthorized || central.state == .unsupported {
                finishConnect(with: .failure(HalError.permissionDenied(
                    message: "Bluetooth tidak aktif atau izin belum diberikan."
                )))
            }
            return
        }
        let known = central.retrievePeripherals(withIdentifiers: [peripheralIdentifier])
        guard let peripheral = known.first else {
            finishConnect(with: .failure(HalError.connectionFailed(
                message: "Perangkat printer Bluetooth tidak ditemukan."
            )))
            return
        }
        stateLock.lock()
        targetPeripheral = peripheral
        stateLock.unlock()
        peripheral.delegate = self
        central.connect(peripheral, options: nil)
    }

    public func centralManager(_ central: CBCentralManager, didConnect peripheral: CBPeripheral) {
        peripheral.discoverServices([CBUUID(string: serviceUuid)])
    }

    public func centralManager(
        _ central: CBCentralManager,
        didFailToConnect peripheral: CBPeripheral,
        error: Error?
    ) {
        finishConnect(with: .failure(HalError.connectionFailed(
            message: "Gagal menyambungkan printer Bluetooth."
        )))
    }

    public func peripheral(_ peripheral: CBPeripheral, didDiscoverServices error: Error?) {
        guard error == nil, let service = peripheral.services?.first else {
            finishConnect(with: .failure(HalError.connectionFailed(
                message: "Layanan cetak Bluetooth tidak tersedia pada printer."
            )))
            return
        }
        peripheral.discoverCharacteristics([CBUUID(string: writeCharacteristicUuid)], for: service)
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didDiscoverCharacteristicsFor service: CBService,
        error: Error?
    ) {
        let targetUuid = CBUUID(string: writeCharacteristicUuid)
        guard error == nil,
              let ch = service.characteristics?.first(where: { $0.uuid == targetUuid })
        else {
            finishConnect(with: .failure(HalError.connectionFailed(
                message: "Karakteristik tulis printer Bluetooth tidak ditemukan."
            )))
            return
        }
        stateLock.lock()
        writeCharacteristic = ch
        stateLock.unlock()
        finishConnect(with: .success(()))
    }

    public func peripheral(
        _ peripheral: CBPeripheral,
        didWriteValueFor characteristic: CBCharacteristic,
        error: Error?
    ) {
        if error != nil {
            finishWrite(with: .failure(HalError.connectionFailed(
                message: "Gagal menulis data struk ke printer Bluetooth."
            )))
        } else {
            finishWrite(with: .success(()))
        }
    }
}
#endif
