//! POS peripheral Hardware Abstraction Layer (ESC/POS thermal printer, cash drawer, barcode scanner).
//!
//! Printing and drawer kicks always execute strictly AFTER SQLCipher commits the sale event,
//! so a disconnected or timed-out printer never blocks or rolls back cashier bookkeeping.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use atago_client_engine::{CatalogItemView, ReceiptViewState};
use atago_core::ids::ItemId;
use tokio::fs::OpenOptions;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

use crate::config::{AgentError, ESC_POS_MAX_BYTES, PERIPHERAL_IO_TIMEOUT_MS};

const MAX_BARCODE_LEN: usize = 64;

/// Canonical ESC/POS command sequences (`ESC @`, `ESC a`, `GS V`, `ESC p`).
pub const ESC_POS_INIT: [u8; 2] = [0x1B, 0x40];
pub const ESC_POS_ALIGN_LEFT: [u8; 3] = [0x1B, 0x61, 0x00];
pub const ESC_POS_ALIGN_CENTER: [u8; 3] = [0x1B, 0x61, 0x01];
pub const ESC_POS_FEED_AND_PARTIAL_CUT: [u8; 4] = [0x1D, 0x56, 0x42, 0x00];
pub const ESC_POS_DRAWER_KICK_PIN2: [u8; 5] = [0x1B, 0x70, 0x00, 0x19, 0xFA];

/// Configured ESC/POS printer destination.
#[derive(Debug, Clone)]
pub enum PosPrinterTarget {
    /// No physical printer attached; print requests return `Ok(false)` immediately.
    Disabled,
    /// Raw TCP port 9100 network ESC/POS thermal printer.
    TcpRaw9100 { addr: SocketAddr },
    /// Local OS character device or spool file (`/dev/usb/lp0`, `/dev/ttyUSB0`, `\\.\COM3`).
    DeviceFile { path: PathBuf },
    /// In-memory capture buffer for deterministic verification.
    VirtualBuffer(Arc<Mutex<Vec<u8>>>),
}

/// Encodes a pre-rendered [`ReceiptViewState`] into bounded ESC/POS binary bytes (`<= 64 KiB`).
pub fn encode_receipt_escpos(receipt: &ReceiptViewState) -> Result<Vec<u8>, AgentError> {
    let mut out = Vec::with_capacity(1024);
    out.extend_from_slice(&ESC_POS_INIT);
    out.extend_from_slice(&ESC_POS_ALIGN_LEFT);

    for (idx, line) in receipt.escpos_lines.iter().enumerate() {
        if idx < 2 {
            out.extend_from_slice(&ESC_POS_ALIGN_CENTER);
        } else if idx == 2 {
            out.extend_from_slice(&ESC_POS_ALIGN_LEFT);
        }
        for ch in line.chars() {
            if ch.is_ascii() && !ch.is_ascii_control() {
                out.push(ch as u8);
            } else if !ch.is_control() {
                out.push(b'?');
            }
        }
        out.push(b'\n');
        if out.len() > ESC_POS_MAX_BYTES {
            return Err(AgentError::PeripheralIoFailed(
                "Ukuran data cetak struk melebihi batas 64 KiB.".to_owned(),
            ));
        }
    }

    out.extend_from_slice(b"\n\n\n");
    out.extend_from_slice(&ESC_POS_FEED_AND_PARTIAL_CUT);
    if out.len() > ESC_POS_MAX_BYTES {
        return Err(AgentError::PeripheralIoFailed(
            "Ukuran data cetak struk melebihi batas 64 KiB.".to_owned(),
        ));
    }
    Ok(out)
}

/// Validates and normalizes a raw barcode scan string (`1..=64` printable ASCII characters).
pub fn normalize_barcode_scan(raw: &str) -> Result<String, AgentError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_BARCODE_LEN {
        return Err(AgentError::PeripheralIoFailed(
            "Panjang barcode tidak valid.".to_owned(),
        ));
    }
    if !trimmed.bytes().all(|b| b.is_ascii_graphic() || b == b' ') {
        return Err(AgentError::PeripheralIoFailed(
            "Barcode mengandung karakter kontrol yang tidak didukung.".to_owned(),
        ));
    }
    Ok(trimmed.to_owned())
}

/// Resolves a normalized barcode against the cashier-safe catalog view (`sku` or `uom_options.barcode`).
pub fn resolve_catalog_item_by_barcode(
    catalog: &[CatalogItemView],
    normalized_barcode: &str,
) -> Option<ItemId> {
    for item in catalog {
        if !item.is_active {
            continue;
        }
        if let Some(sku) = item.sku.as_deref() {
            if sku.eq_ignore_ascii_case(normalized_barcode) {
                return Some(item.item_id);
            }
        }
        for uom in &item.uom_options {
            if let Some(bc) = uom.barcode.as_deref() {
                if bc.eq_ignore_ascii_case(normalized_barcode) {
                    return Some(item.item_id);
                }
            }
        }
    }
    None
}

/// Local POS peripheral controller with strict I/O timeouts.
#[derive(Debug, Clone)]
pub struct PosPeripheralHal {
    printer: PosPrinterTarget,
    timeout: Duration,
}

impl PosPeripheralHal {
    pub fn new(printer: PosPrinterTarget, timeout_ms: u64) -> Self {
        let effective_ms = if timeout_ms == 0 {
            PERIPHERAL_IO_TIMEOUT_MS
        } else {
            timeout_ms
        };
        Self {
            printer,
            timeout: Duration::from_millis(effective_ms),
        }
    }

    /// Sends encoded ESC/POS receipt bytes to the configured thermal printer.
    /// Returns `Ok(true)` when printed, `Ok(false)` when printer is `Disabled`.
    pub async fn print_receipt(&self, receipt: &ReceiptViewState) -> Result<bool, AgentError> {
        if matches!(self.printer, PosPrinterTarget::Disabled) {
            return Ok(false);
        }
        let payload = encode_receipt_escpos(receipt)?;
        self.write_raw_escpos(&payload).await?;
        Ok(true)
    }

    /// Sends the ESC/POS cash drawer kick pulse (`ESC p 0 25 250`).
    /// Returns `Ok(true)` when sent, `Ok(false)` when printer is `Disabled`.
    pub async fn kick_cash_drawer(&self) -> Result<bool, AgentError> {
        if matches!(self.printer, PosPrinterTarget::Disabled) {
            return Ok(false);
        }
        self.write_raw_escpos(&ESC_POS_DRAWER_KICK_PIN2).await?;
        Ok(true)
    }

    async fn write_raw_escpos(&self, bytes: &[u8]) -> Result<(), AgentError> {
        if bytes.len() > ESC_POS_MAX_BYTES {
            return Err(AgentError::PeripheralIoFailed(
                "Muatan ESC/POS melebihi 64 KiB.".to_owned(),
            ));
        }
        match &self.printer {
            PosPrinterTarget::Disabled => Ok(()),
            PosPrinterTarget::VirtualBuffer(buf) => {
                let mut guard = buf.lock().map_err(|_| {
                    AgentError::PeripheralIoFailed("Penyangga printer virtual terkunci.".to_owned())
                })?;
                guard.extend_from_slice(bytes);
                Ok(())
            }
            PosPrinterTarget::TcpRaw9100 { addr } => {
                let target = *addr;
                let io_fut = async move {
                    let mut stream = TcpStream::connect(target)
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    stream
                        .write_all(bytes)
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    stream
                        .flush()
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    Ok::<(), AgentError>(())
                };
                tokio::time::timeout(self.timeout, io_fut)
                    .await
                    .map_err(|_| {
                        AgentError::PeripheralIoFailed(
                            "Waktu tunggu koneksi printer jaringan habis.".to_owned(),
                        )
                    })?
            }
            PosPrinterTarget::DeviceFile { path } => {
                let dev_path = path.clone();
                let io_fut = async move {
                    let mut file = OpenOptions::new()
                        .write(true)
                        .open(&dev_path)
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    file.write_all(bytes)
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    file.flush()
                        .await
                        .map_err(|e| AgentError::PeripheralIoFailed(e.to_string()))?;
                    Ok::<(), AgentError>(())
                };
                tokio::time::timeout(self.timeout, io_fut)
                    .await
                    .map_err(|_| {
                        AgentError::PeripheralIoFailed(
                            "Waktu tunggu penulisan perangkat printer habis.".to_owned(),
                        )
                    })?
            }
        }
    }
}
