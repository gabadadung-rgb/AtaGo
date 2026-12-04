#if canImport(SwiftUI)
import SwiftUI
import AtaGoHal

/// Displays pre-calculated `ReceiptPrintSnapshot` and invokes ESC/POS HAL print (`SAD §6.2`).
public struct ReceiptSheetView: View {
    private let receipt: ReceiptPrintSnapshot
    private let onPrint: () -> Void
    @Environment(\.dismiss) private var dismiss

    public init(receipt: ReceiptPrintSnapshot, onPrint: @escaping () -> Void) {
        self.receipt = receipt
        self.onPrint = onPrint
    }

    public var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 10) {
                    Text(receipt.storeName)
                        .font(.title3.bold())
                    Text(receipt.occurredAtDisplay)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if receipt.isReversal {
                        Text("PEMBATALAN / VOID")
                            .font(.caption.bold())
                            .foregroundStyle(.red)
                    }
                    Divider()

                    ForEach(Array(receipt.lines.enumerated()), id: \.offset) { _, line in
                        VStack(alignment: .leading, spacing: 2) {
                            Text(line.itemName)
                                .font(.body)
                            HStack {
                                Text("\(line.qtyFormatted) x \(line.unitPriceFormatted)")
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(line.subtotalFormatted)
                                    .font(.body.monospacedDigit())
                            }
                        }
                    }

                    Divider()
                    receiptRow(label: "TOTAL", value: receipt.totalFormatted, bold: true)
                    if let cash = receipt.cashReceivedFormatted {
                        receiptRow(label: "TUNAI", value: cash, bold: false)
                    }
                    if let change = receipt.changeFormatted {
                        receiptRow(label: "KEMBALI", value: change, bold: false)
                    }
                }
                .padding()
            }
            .navigationTitle("Struk Transaksi")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("Tutup") { dismiss() }
                        .accessibilityIdentifier("receipt_close_button")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        onPrint()
                    } label: {
                        Label("Cetak Struk", systemImage: "printer.fill")
                    }
                    .accessibilityIdentifier("receipt_print_button")
                }
            }
        }
    }

    private func receiptRow(label: String, value: String, bold: Bool) -> some View {
        HStack {
            Text(label)
                .font(bold ? .headline : .subheadline)
            Spacer()
            Text(value)
                .font((bold ? Font.headline : Font.subheadline).monospacedDigit())
        }
    }
}
#endif
