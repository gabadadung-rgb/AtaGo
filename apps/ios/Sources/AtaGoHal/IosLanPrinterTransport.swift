import Foundation
#if canImport(Network)
import Network
#endif

/// Off-main-thread LAN ESC/POS TCP transport (`SAD §6.2`).
///
/// Strictly isolated to physical thermal printer output (`ReceiptPrintSnapshot` bytes only).
/// Sensitive store/sync traffic never uses this transport (`SAD §2.1`).
public final class IosLanPrinterTransport: PrinterTransport, @unchecked Sendable {
    public static let defaultEscPosPort: UInt16 = 9100
    public static let connectTimeoutSeconds: TimeInterval = 5.0

    private let host: String
    private let port: UInt16
    private let queue = DispatchQueue(label: "id.atago.hal.lan-printer", qos: .userInitiated)
    private let lock = NSLock()
    #if canImport(Network)
    private var connection: NWConnection?
    #endif

    public init(host: String, port: UInt16 = IosLanPrinterTransport.defaultEscPosPort) throws {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, trimmed.count <= 253, port > 0 else {
            throw HalError.invalidEndpoint(
                message: "Alamat IP atau port printer LAN tidak valid."
            )
        }
        self.host = trimmed
        self.port = port
    }

    public func connect() async throws {
        #if canImport(Network)
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw HalError.invalidEndpoint(message: "Port printer LAN tidak valid.")
        }
        let nwHost = NWEndpoint.Host(host)
        let conn = NWConnection(host: nwHost, port: nwPort, using: .tcp)
        setConnection(conn)

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let resumeLock = NSLock()
            var resumed = false
            let finish: (Result<Void, Error>) -> Void = { result in
                resumeLock.lock()
                defer { resumeLock.unlock() }
                guard !resumed else { return }
                resumed = true
                continuation.resume(with: result)
            }

            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    finish(.success(()))
                case .failed:
                    finish(.failure(HalError.connectionFailed(
                        message: "Tidak dapat terhubung ke printer LAN."
                    )))
                case .cancelled:
                    finish(.failure(HalError.connectionFailed(
                        message: "Koneksi printer LAN dibatalkan."
                    )))
                case .waiting:
                    finish(.failure(HalError.connectionFailed(
                        message: "Printer LAN tidak merespons di jaringan lokal."
                    )))
                default:
                    break
                }
            }
            conn.start(queue: queue)
            queue.asyncAfter(deadline: .now() + Self.connectTimeoutSeconds) {
                finish(.failure(HalError.writeTimeout(
                    message: "Batas waktu koneksi ke printer LAN habis."
                )))
            }
        }
        #else
        throw HalError.connectionFailed(
            message: "Transport jaringan printer LAN hanya tersedia di iOS/macOS."
        )
        #endif
    }

    public func write(_ bytes: [UInt8]) async throws {
        guard bytes.count <= EscPosCommandBuilder.maxReceiptBytes else {
            throw HalError.payloadTooLarge(
                message: "Ukuran struk melebihi batas maksimum printer."
            )
        }
        #if canImport(Network)
        guard let conn = getConnection() else {
            throw HalError.connectionFailed(message: "Printer LAN belum terhubung.")
        }
        let data = Data(bytes)
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if error != nil {
                    continuation.resume(throwing: HalError.connectionFailed(
                        message: "Gagal mengirim data cetak ke printer LAN."
                    ))
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
        #else
        throw HalError.connectionFailed(
            message: "Transport jaringan printer LAN hanya tersedia di iOS/macOS."
        )
        #endif
    }

    public func disconnect() async {
        #if canImport(Network)
        lock.lock()
        let conn = connection
        connection = nil
        lock.unlock()
        conn?.cancel()
        #endif
    }

    #if canImport(Network)
    private func setConnection(_ conn: NWConnection) {
        lock.lock()
        connection = conn
        lock.unlock()
    }

    private func getConnection() -> NWConnection? {
        lock.lock()
        defer { lock.unlock() }
        return connection
    }
    #endif
}
