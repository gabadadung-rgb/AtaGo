//! K3-gamma blackbox writer (ADR-0165): one dedicated thread that seals and writes snapshots, so
//! the cashier thread only ever copies a buffer and hands it over. The queue holds one job; the
//! core checks `is_busy` first and coalesces instead of waiting. A failure is only counted.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::Arc;

use atago_vault_store::io::StoreIo;

use crate::blackbox::BlackboxError;
use crate::blackbox_seal::{seal_with_nonce, BlackboxContext, BlackboxKey, BLACKBOX_NONCE_BYTES};
use crate::blackbox_slots::{read_latest_slot, write_slot};

const WRITER_QUEUE_DEPTH: usize = 1;
const WRITER_THREAD_NAME: &str = "atago-blackbox-writer";
const FIRST_FLUSH_SEQ: u64 = 1;

/// One snapshot to seal and write. Holds no secret except the shared key.
pub struct FlushJob {
    pub key: Arc<BlackboxKey>,
    pub ctx: BlackboxContext,
    pub nonce: [u8; BLACKBOX_NONCE_BYTES],
    pub snapshot: Vec<u8>,
}

/// Counters shared between the writer thread and the engine core.
#[derive(Default)]
pub struct WriterShared {
    pub busy: AtomicBool,
    pub ok: AtomicU64,
    pub failed: AtomicU64,
    pub last_seq: AtomicU64,
}

/// Boxed `StoreIo`, so tests can inject a controlled disk.
pub struct BoxedIo(pub Box<dyn StoreIo + Send>);

impl StoreIo for BoxedIo {
    fn read_exact_at(&mut self, path: &Path, buf: &mut [u8], offset: u64) -> io::Result<()> {
        self.0.read_exact_at(path, buf, offset)
    }
    fn write_all_at(&mut self, path: &Path, buf: &[u8], offset: u64) -> io::Result<()> {
        self.0.write_all_at(path, buf, offset)
    }
    fn sync_all(&mut self, path: &Path) -> io::Result<()> {
        self.0.sync_all(path)
    }
    fn sync_parent_dir(&mut self, path: &Path) -> io::Result<()> {
        self.0.sync_parent_dir(path)
    }
    fn exists(&mut self, path: &Path) -> bool {
        self.0.exists(path)
    }
    fn remove_file(&mut self, path: &Path) -> io::Result<()> {
        self.0.remove_file(path)
    }
    fn len(&mut self, path: &Path) -> io::Result<u64> {
        self.0.len(path)
    }
}

pub struct BlackboxWriter {
    tx: SyncSender<FlushJob>,
    shared: Arc<WriterShared>,
}

impl BlackboxWriter {
    /// Starts the thread; `None` when the OS refuses to spawn it.
    pub fn spawn(io: BoxedIo, base: PathBuf) -> Option<Self> {
        let (tx, rx) = sync_channel(WRITER_QUEUE_DEPTH);
        let shared = Arc::new(WriterShared::default());
        let thread_shared = Arc::clone(&shared);
        std::thread::Builder::new()
            .name(WRITER_THREAD_NAME.to_owned())
            .spawn(move || writer_loop(&rx, io, &base, &thread_shared))
            .ok()?;
        Some(Self { tx, shared })
    }

    pub fn shared(&self) -> &Arc<WriterShared> {
        &self.shared
    }

    pub fn is_busy(&self) -> bool {
        self.shared.busy.load(Ordering::SeqCst)
    }

    /// Hands a job over without waiting. `false` when the writer is busy or gone.
    pub fn submit(&self, job: FlushJob) -> bool {
        self.shared.busy.store(true, Ordering::SeqCst);
        if self.tx.try_send(job).is_ok() {
            return true;
        }
        self.shared.busy.store(false, Ordering::SeqCst);
        false
    }
}

fn writer_loop(rx: &Receiver<FlushJob>, mut io: BoxedIo, base: &Path, shared: &WriterShared) {
    let mut next_seq: Option<u64> = None;
    while let Ok(job) = rx.recv() {
        let outcome = process(&mut io, base, &mut next_seq, &job);
        shared.busy.store(false, Ordering::SeqCst);
        match outcome {
            Ok(seq) => {
                shared.last_seq.store(seq, Ordering::SeqCst);
                shared.ok.fetch_add(1, Ordering::SeqCst);
            }
            Err(_) => {
                shared.failed.fetch_add(1, Ordering::SeqCst);
            }
        }
    }
}

/// The sequence continues from the newest valid slot on disk, so a restart never makes an older
/// slot look newer.
fn initial_seq(io: &mut BoxedIo, base: &Path, job: &FlushJob) -> Result<u64, BlackboxError> {
    let latest = read_latest_slot(io, base, &job.key, &job.ctx)?;
    Ok(latest.map_or(FIRST_FLUSH_SEQ, |opened| opened.flush_seq.saturating_add(1)))
}

fn process(
    io: &mut BoxedIo,
    base: &Path,
    next_seq: &mut Option<u64>,
    job: &FlushJob,
) -> Result<u64, BlackboxError> {
    let seq = match *next_seq {
        Some(seq) => seq,
        None => initial_seq(io, base, job)?,
    };
    let sealed = seal_with_nonce(&job.key, &job.ctx, seq, &job.nonce, &job.snapshot)?;
    write_slot(io, base, seq, &sealed)?;
    *next_seq = Some(seq.saturating_add(1));
    Ok(seq)
}
