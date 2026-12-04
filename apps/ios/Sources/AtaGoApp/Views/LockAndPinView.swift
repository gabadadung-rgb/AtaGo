#if canImport(SwiftUI)
import SwiftUI

/// Custom zero-String numeric PIN keypad (`SAD §6.2, §13`) with optional LocalAuthentication.
public struct LockAndPinView: View {
    @ObservedObject private var store: AtaGoAppStateStore
    private let actorIdHex: String
    @State private var enteredDigitCount: Int = 0

    private let rows: [[UInt8]] = [
        [1, 2, 3],
        [4, 5, 6],
        [7, 8, 9]
    ]

    public init(store: AtaGoAppStateStore, actorIdHex: String) {
        self.store = store
        self.actorIdHex = actorIdHex
    }

    public var body: some View {
        VStack(spacing: 24) {
            VStack(spacing: 8) {
                Image(systemName: "lock.shield.fill")
                    .font(.largeTitle)
                    .accessibilityHidden(true)
                Text(store.viewState.storeName)
                    .font(.title2.bold())
                if let label = store.viewState.protectionLabel {
                    Text(label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }

            HStack(spacing: 12) {
                ForEach(0..<6, id: \.self) { idx in
                    Circle()
                        .fill(idx < enteredDigitCount ? Color.accentColor : Color.secondary.opacity(0.3))
                        .frame(width: 14, height: 14)
                }
            }
            .accessibilityLabel("Jumlah digit PIN terisi: \(enteredDigitCount)")

            if let message = store.bannerMessage {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .multilineTextAlignment(.center)
                    .padding(.horizontal)
            }

            VStack(spacing: 12) {
                ForEach(rows, id: \.self) { row in
                    HStack(spacing: 16) {
                        ForEach(row, id: \.self) { digit in
                            digitButton(digit)
                        }
                    }
                }
                HStack(spacing: 16) {
                    Button {
                        store.triggerBiometricUnlock(actorIdHex: actorIdHex)
                    } label: {
                        Image(systemName: "faceid")
                            .frame(width: 72, height: 56)
                    }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("biometric_unlock_button")
                    .accessibilityLabel("Buka kunci dengan biometrik")

                    digitButton(0)

                    Button {
                        store.pinBuffer.popLast()
                        enteredDigitCount = store.pinBuffer.count
                    } label: {
                        Image(systemName: "delete.left")
                            .frame(width: 72, height: 56)
                    }
                    .buttonStyle(.bordered)
                    .accessibilityIdentifier("pin_backspace_button")
                    .accessibilityLabel("Hapus digit PIN terakhir")
                }
            }

            Button {
                enteredDigitCount = 0
                store.submitPinUnlock(actorIdHex: actorIdHex)
            } label: {
                Text("Buka Kunci Kasir")
                    .frame(maxWidth: 248, minHeight: 48)
            }
            .buttonStyle(.borderedProminent)
            .disabled(!store.pinBuffer.canSubmit)
            .accessibilityIdentifier("pin_submit_button")
        }
        .padding(24)
        .onDisappear {
            store.pinBuffer.wipe()
            enteredDigitCount = 0
        }
    }

    private func digitButton(_ digit: UInt8) -> some View {
        Button {
            try? store.pinBuffer.appendDigit(digit)
            enteredDigitCount = store.pinBuffer.count
        } label: {
            Text("\(digit)")
                .font(.title2.monospacedDigit())
                .frame(width: 72, height: 56)
        }
        .buttonStyle(.bordered)
        .accessibilityIdentifier("pin_digit_\(digit)")
    }
}
#endif
