//! Production reject log (Step 6F-1, ADR-0088). Writes one line per reject code to any
//! `std::io::Write` sink, so `atago-admit` still needs no log crate (ADR-0085 D1).

use std::io::Write;
use std::sync::Mutex;

use atago_core::decision::RejectCode;

use crate::batch_ports::RejectLog;
use crate::error::WorkerError;

/// Lowercase hex of a 16-byte id. Carries ids only: no payload, signature, or key.
pub(crate) fn hex16(bytes: &[u8; 16]) -> String {
    bytes
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .concat()
}

/// One log line, without the trailing newline. The keys and their order are fixed.
pub fn format_reject_line(tenant_id: &[u8; 16], event_id: &[u8; 16], code: RejectCode) -> String {
    format!(
        "REJECT tenant_id={} event_id={} code={}",
        hex16(tenant_id),
        hex16(event_id),
        code.name()
    )
}

/// A `RejectLog` that writes to `W` and flushes after every line, so a code has reached the
/// sink before the row is marked processed. A failed write or flush is an error, never
/// swallowed. The same line may be written twice if `mark_processed` fails afterwards
/// (ADR-0085): the `event_id` identifies the duplicate.
pub struct WriterRejectLog<W: Write> {
    sink: Mutex<W>,
}

impl<W: Write> WriterRejectLog<W> {
    pub fn new(sink: W) -> Self {
        Self {
            sink: Mutex::new(sink),
        }
    }

    /// Gives the sink back, for example to read what a test sink collected.
    pub fn into_inner(self) -> Result<W, WorkerError> {
        self.sink
            .into_inner()
            .map_err(|_| WorkerError::RejectLogFailed)
    }
}

impl<W: Write> RejectLog for WriterRejectLog<W> {
    fn record_reject(
        &self,
        tenant_id: &[u8; 16],
        event_id: &[u8; 16],
        code: RejectCode,
    ) -> Result<(), WorkerError> {
        let line = format_reject_line(tenant_id, event_id, code);
        let mut sink = self.sink.lock().map_err(|_| WorkerError::RejectLogFailed)?;
        writeln!(sink, "{line}").map_err(|_| WorkerError::RejectLogFailed)?;
        sink.flush().map_err(|_| WorkerError::RejectLogFailed)
    }
}
