#if canImport(SwiftUI)
import SwiftUI

/// Thin cashier POS terminal screen (`SAD §6.2`: zero pricing/stock arithmetic in UI).
public struct PosTerminalView: View {
    @ObservedObject private var store: AtaGoAppStateStore
    @Environment(\.scenePhase) private var scenePhase
    private let actorIdHex: String
    private let onSelectCatalogItem: (String) -> Void
    private let onCheckoutTap: () -> Void

    public init(
        store: AtaGoAppStateStore,
        actorIdHex: String,
        onSelectCatalogItem: @escaping (String) -> Void,
        onCheckoutTap: @escaping () -> Void
    ) {
        self.store = store
        self.actorIdHex = actorIdHex
        self.onSelectCatalogItem = onSelectCatalogItem
        self.onCheckoutTap = onCheckoutTap
    }

    public var body: some View {
        Group {
            if store.isLocked {
                LockAndPinView(store: store, actorIdHex: actorIdHex)
            } else {
                activeTerminalBody
            }
        }
        .onChange(of: scenePhase) { newPhase in
            if newPhase == .background {
                store.pinBuffer.wipe()
            }
        }
        .sheet(item: Binding(
            get: { store.activeReceipt.map { IdentifiableReceiptWrapper(receipt: $0) } },
            set: { _ in }
        )) { wrapper in
            ReceiptSheetView(receipt: wrapper.receipt, onPrint: {
                store.printActiveReceipt()
            })
        }
    }

    private var activeTerminalBody: some View {
        NavigationStack {
            VStack(spacing: 12) {
                if store.viewState.chainBlocked {
                    Text("Sinkronisasi rantai memerlukan pemulihan sebelum transaksi baru.")
                        .font(.footnote)
                        .padding(10)
                        .frame(maxWidth: .infinity)
                        .background(Color.orange.opacity(0.2))
                }

                List(store.viewState.catalog) { item in
                    Button {
                        onSelectCatalogItem(item.id)
                    } label: {
                        HStack {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(item.itemName)
                                    .font(.headline)
                                Text("Stok: \(item.stockQtyFormatted)")
                                    .font(.caption)
                                    .foregroundStyle(item.oversellFlag ? .red : .secondary)
                            }
                            Spacer()
                            Text(item.sellingPriceFormatted)
                                .font(.body.monospacedDigit())
                        }
                        .frame(minHeight: 48)
                    }
                    .accessibilityIdentifier("catalog_item_\(item.id)")
                }

                VStack(spacing: 8) {
                    HStack {
                        Text("Total Belanja")
                            .font(.headline)
                        Spacer()
                        Text(store.viewState.cartTotalFormatted)
                            .font(.title3.bold().monospacedDigit())
                    }
                    Button {
                        onCheckoutTap()
                    } label: {
                        Text("Bayar Sekarang")
                            .frame(maxWidth: .infinity, minHeight: 48)
                    }
                    .buttonStyle(.borderedProminent)
                    .disabled(store.viewState.cartLines.isEmpty || store.viewState.chainBlocked)
                    .accessibilityIdentifier("checkout_submit_button")
                }
                .padding()
            }
            .navigationTitle(store.viewState.storeName)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        store.lockForShiftOrBackground(reason: .shiftChange)
                    } label: {
                        Label("Kunci Shift", systemImage: "lock.fill")
                    }
                    .accessibilityIdentifier("shift_lock_button")
                }
            }
        }
    }
}

private struct IdentifiableReceiptWrapper: Identifiable {
    let receipt: AtaGoHal.ReceiptPrintSnapshot
    var id: String { receipt.eventIdHex }
}
#endif
