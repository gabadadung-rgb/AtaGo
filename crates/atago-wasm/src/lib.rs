//! Read-only WebAssembly verification, integer receipt projection, and Jalur B wire codec
//! (`ADR-0141`, Fase 11D).
//!
//! Security & architectural invariants (`SAD §1.9`, `§2.1`, `§6.2`, `§13`, `CLAUDE.md §3` & `§5.6`):
//! - Zero `unsafe { ... }` blocks (`#![deny(unsafe_code)]`; `#[allow(unsafe_code)]` scoped strictly
//!   to `#[no_mangle]` C-ABI linker export attributes at the WASM boundary).
//! - Zero private key generation, signing, DEK wrapping, or offline outbox storage.
//! - Zero floating-point arithmetic (`clippy::float_arithmetic` denied).

#![deny(
    unsafe_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

pub mod lane_b_codec;
pub mod readonly_verify;
pub mod receipt_projector;
pub mod types;

use std::sync::Mutex;

use atago_core::constants::{
    ED25519_PUBKEY_LEN, ED25519_SIG_LEN, MAX_CAPABILITY_CERT_BYTES, UUID_LEN,
};

use crate::readonly_verify::verify_capability_cert_readonly;
use crate::types::WebErrorCode;

/// ABI version exported to the browser WebAssembly host.
pub const ATAGO_WASM_ABI_VERSION: u32 = 1;

struct WasmStagingSlot {
    cert_bytes: Vec<u8>,
    sig_bytes: Vec<u8>,
    pub_bytes: Vec<u8>,
    tenant_bytes: Vec<u8>,
    last_error_code: i32,
}

impl WasmStagingSlot {
    const fn new() -> Self {
        Self {
            cert_bytes: Vec::new(),
            sig_bytes: Vec::new(),
            pub_bytes: Vec::new(),
            tenant_bytes: Vec::new(),
            last_error_code: 0,
        }
    }

    fn reset(&mut self) {
        self.cert_bytes.clear();
        self.sig_bytes.clear();
        self.pub_bytes.clear();
        self.tenant_bytes.clear();
        self.last_error_code = 0;
    }
}

static WASM_SLOT: Mutex<WasmStagingSlot> = Mutex::new(WasmStagingSlot::new());

/// Returns the ABI version of `atago-wasm`.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_abi_version() -> u32 {
    ATAGO_WASM_ABI_VERSION
}

/// Resets the safe WebAssembly staging buffers without unsafe raw-pointer access.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_reset_buffers() -> i32 {
    match WASM_SLOT.lock() {
        Ok(mut guard) => {
            guard.reset();
            0
        }
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Returns the last deterministic `WebErrorCode` recorded on the staging slot (`0` if OK).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_last_error_code() -> i32 {
    match WASM_SLOT.lock() {
        Ok(guard) => guard.last_error_code,
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Appends one byte to the staged capability certificate CBOR buffer (capped at `4096` bytes).
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_push_cert_byte(byte: u8) -> i32 {
    match WASM_SLOT.lock() {
        Ok(mut guard) => {
            if guard.cert_bytes.len() >= MAX_CAPABILITY_CERT_BYTES {
                guard.last_error_code = WebErrorCode::BufferLimitExceeded.as_i32();
                return guard.last_error_code;
            }
            guard.cert_bytes.push(byte);
            0
        }
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Appends one byte to the staged 64-byte owner Ed25519 signature buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_push_sig_byte(byte: u8) -> i32 {
    match WASM_SLOT.lock() {
        Ok(mut guard) => {
            if guard.sig_bytes.len() >= ED25519_SIG_LEN {
                guard.last_error_code = WebErrorCode::BufferLimitExceeded.as_i32();
                return guard.last_error_code;
            }
            guard.sig_bytes.push(byte);
            0
        }
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Appends one byte to the staged 32-byte owner Ed25519 public key buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_push_pub_byte(byte: u8) -> i32 {
    match WASM_SLOT.lock() {
        Ok(mut guard) => {
            if guard.pub_bytes.len() >= ED25519_PUBKEY_LEN {
                guard.last_error_code = WebErrorCode::BufferLimitExceeded.as_i32();
                return guard.last_error_code;
            }
            guard.pub_bytes.push(byte);
            0
        }
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Appends one byte to the staged 16-byte tenant UUID buffer.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_push_tenant_byte(byte: u8) -> i32 {
    match WASM_SLOT.lock() {
        Ok(mut guard) => {
            if guard.tenant_bytes.len() >= UUID_LEN {
                guard.last_error_code = WebErrorCode::BufferLimitExceeded.as_i32();
                return guard.last_error_code;
            }
            guard.tenant_bytes.push(byte);
            0
        }
        Err(_) => WebErrorCode::BufferLimitExceeded.as_i32(),
    }
}

/// Verifies the staged capability certificate for the `"sale"` action at `at_occurred_us`.
/// Returns `0` when valid, or a negative `-WebErrorCode` on rejection.
#[allow(unsafe_code)]
#[no_mangle]
pub extern "C" fn atago_wasm_verify_loaded_sale_cert(at_occurred_us: i64, is_revoked: u32) -> i32 {
    let mut guard = match WASM_SLOT.lock() {
        Ok(g) => g,
        Err(_) => return -WebErrorCode::BufferLimitExceeded.as_i32(),
    };
    let sig: [u8; ED25519_SIG_LEN] = match guard.sig_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            guard.last_error_code = WebErrorCode::InvalidCapabilityCert.as_i32();
            return -guard.last_error_code;
        }
    };
    let pubkey: [u8; ED25519_PUBKEY_LEN] = match guard.pub_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            guard.last_error_code = WebErrorCode::InvalidCapabilityCert.as_i32();
            return -guard.last_error_code;
        }
    };
    let tenant: [u8; UUID_LEN] = match guard.tenant_bytes.as_slice().try_into() {
        Ok(arr) => arr,
        Err(_) => {
            guard.last_error_code = WebErrorCode::InvalidCapabilityCert.as_i32();
            return -guard.last_error_code;
        }
    };

    match verify_capability_cert_readonly(
        &guard.cert_bytes,
        &sig,
        &pubkey,
        &tenant,
        "sale",
        at_occurred_us,
        is_revoked != 0,
    ) {
        Ok(_) => {
            guard.last_error_code = 0;
            0
        }
        Err(code) => {
            guard.last_error_code = code.as_i32();
            -guard.last_error_code
        }
    }
}
