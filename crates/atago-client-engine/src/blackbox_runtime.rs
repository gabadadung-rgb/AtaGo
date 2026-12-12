//! K3-gamma blackbox runtime (ADR-0165): the ring, the lazy key, the nonce source and the writer,
//! owned by the engine core. `record` only writes 16 bytes into the ring. A flush copies the ring
//! and hands it to the writer thread; it never waits for the disk. Failures are counted and
//! retried on a later tick; nothing is ever written in plaintext.

use std::path::PathBuf;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use atago_core::ports::{DeviceSecretPort, EntropyPort};
use atago_vault_store::io::{StdIo, StoreIo};

use crate::blackbox::{BlackboxCode, BlackboxRing};
use crate::blackbox_policy::flush_due;
use crate::blackbox_seal::{derive_blackbox_key, BlackboxContext, BlackboxKey, NonceSource};
use crate::blackbox_writer::{BlackboxWriter, BoxedIo, FlushJob};

/// Counters for diagnostics and tests. Carries no ring bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct BlackboxStats {
    pub records: usize,
    pub flush_requests: u64,
    pub flush_ok: u64,
    pub flush_failed: u64,
    pub coalesced: u64,
    pub last_flush_seq: u64,
}

pub struct BlackboxRuntime {
    ring: BlackboxRing,
    base: PathBuf,
    ctx: BlackboxContext,
    key: Option<Arc<BlackboxKey>>,
    nonces: NonceSource,
    dirty: bool,
    last_flush_micros: Option<u64>,
    flush_requests: u64,
    coalesced: u64,
    core_failed: u64,
    seen_writer_failed: u64,
    pending_io: Option<Box<dyn StoreIo + Send>>,
    writer: Option<BlackboxWriter>,
}

impl BlackboxRuntime {
    pub fn new(base: PathBuf, ctx: BlackboxContext) -> Self {
        Self {
            ring: BlackboxRing::new(),
            base,
            ctx,
            key: None,
            nonces: NonceSource::default(),
            dirty: false,
            last_flush_micros: None,
            flush_requests: 0,
            coalesced: 0,
            core_failed: 0,
            seen_writer_failed: 0,
            pending_io: None,
            writer: None,
        }
    }

    pub fn record(&mut self, now_micros: u64, code: BlackboxCode, arg: u32) {
        self.ring.record(now_micros, code, arg);
    }

    /// Marks the ring as worth writing; `service` decides when.
    pub fn request_flush(&mut self) {
        self.dirty = true;
    }

    /// Injects the disk used by the writer. Ignored once the writer thread has started.
    pub fn set_io(&mut self, io: Box<dyn StoreIo + Send>) {
        if self.writer.is_none() {
            self.pending_io = Some(io);
        }
    }

    pub fn stats(&self) -> BlackboxStats {
        let shared = self.writer.as_ref().map(|w| w.shared());
        let load =
            |pick: fn(&crate::blackbox_writer::WriterShared) -> u64| shared.map_or(0, |s| pick(s));
        BlackboxStats {
            records: self.ring.len(),
            flush_requests: self.flush_requests,
            flush_ok: load(|s| s.ok.load(Ordering::SeqCst)),
            flush_failed: self.core_failed + load(|s| s.failed.load(Ordering::SeqCst)),
            coalesced: self.coalesced,
            last_flush_seq: load(|s| s.last_seq.load(Ordering::SeqCst)),
        }
    }

    /// Called after events and on every worker tick. Cheap when nothing is due.
    pub fn service(
        &mut self,
        now_micros: u64,
        secret: &impl DeviceSecretPort,
        entropy: &mut impl EntropyPort,
    ) {
        self.note_writer_failures(now_micros);
        if flush_due(self.dirty, self.last_flush_micros, now_micros) {
            self.flush(now_micros, secret, entropy);
        }
    }

    /// A failure seen by the writer becomes a `FlushFailed` record and a retry on a later tick.
    fn note_writer_failures(&mut self, now_micros: u64) {
        let failed = self
            .writer
            .as_ref()
            .map_or(0, |w| w.shared().failed.load(Ordering::SeqCst));
        if failed > self.seen_writer_failed {
            self.seen_writer_failed = failed;
            let arg = u32::try_from(failed).unwrap_or(u32::MAX);
            self.ring.record(now_micros, BlackboxCode::FlushFailed, arg);
            self.dirty = true;
        }
    }

    fn flush(
        &mut self,
        now_micros: u64,
        secret: &impl DeviceSecretPort,
        entropy: &mut impl EntropyPort,
    ) {
        self.last_flush_micros = Some(now_micros);
        if self.writer.as_ref().is_some_and(BlackboxWriter::is_busy) {
            self.coalesced += 1;
            return;
        }
        let Some(key) = self.ensure_key(secret) else {
            self.core_failed += 1;
            return;
        };
        let Ok(nonce) = self.nonces.draw(entropy) else {
            self.core_failed += 1;
            return;
        };
        if !self.ensure_writer() {
            self.core_failed += 1;
            return;
        }
        let job = FlushJob {
            key,
            ctx: self.ctx,
            nonce,
            snapshot: self.ring.snapshot_chronological(),
        };
        let submitted = self.writer.as_ref().is_some_and(|w| w.submit(job));
        if submitted {
            self.dirty = false;
            self.flush_requests += 1;
        } else {
            self.coalesced += 1;
        }
    }

    fn ensure_key(&mut self, secret: &impl DeviceSecretPort) -> Option<Arc<BlackboxKey>> {
        if self.key.is_none() {
            let device_secret = secret.device_secret().ok()?;
            self.key = Some(Arc::new(derive_blackbox_key(&device_secret, &self.ctx)));
        }
        self.key.clone()
    }

    /// Starts the writer thread on first use; `false` when it cannot be started.
    fn ensure_writer(&mut self) -> bool {
        if self.writer.is_none() {
            let io = self.pending_io.take().unwrap_or_else(|| Box::new(StdIo));
            self.writer = BlackboxWriter::spawn(BoxedIo(io), self.base.clone());
        }
        self.writer.is_some()
    }
}
