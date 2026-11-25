//! Pure tests for the production reject log (Step 6F-1, ADR-0088).

use std::io::{self, Write};

use atago_admit::batch_ports::RejectLog;
use atago_admit::error::WorkerError;
use atago_admit::process_event::is_batch_fatal;
use atago_admit::reject_log::{format_reject_line, WriterRejectLog};
use atago_core::decision::RejectCode;

type TestResult = Result<(), Box<dyn std::error::Error>>;

const TENANT: [u8; 16] = [0x01; 16];
const EVENT: [u8; 16] = [0xab; 16];
const TENANT_HEX: &str = "01010101010101010101010101010101";
const EVENT_HEX: &str = "abababababababababababababababab";

#[derive(Default)]
struct Sink {
    data: Vec<u8>,
    flushes: usize,
}

impl Write for Sink {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flushes += 1;
        Ok(())
    }
}

struct WriteFails;

impl Write for WriteFails {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        Err(io::Error::other("write failed"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct FlushFails;

impl Write for FlushFails {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Err(io::Error::other("flush failed"))
    }
}

#[test]
fn the_line_has_a_fixed_shape_with_tenant_before_event() {
    let line = format_reject_line(&TENANT, &EVENT, RejectCode::BadDeviceSig);
    assert_eq!(
        line,
        format!("REJECT tenant_id={TENANT_HEX} event_id={EVENT_HEX} code=BAD_DEVICE_SIG")
    );
}

#[test]
fn every_code_appears_by_its_sad_name() {
    for code in RejectCode::ALL {
        let line = format_reject_line(&TENANT, &EVENT, code);
        assert!(
            line.ends_with(&format!("code={}", code.name())),
            "line: {line}"
        );
    }
}

#[test]
fn each_reject_is_one_line_and_is_flushed() -> TestResult {
    let log = WriterRejectLog::new(Sink::default());
    log.record_reject(&TENANT, &EVENT, RejectCode::ClockDrift)?;
    log.record_reject(&TENANT, &EVENT, RejectCode::Malformed)?;
    let sink = log.into_inner()?;
    let expected = format!(
        "REJECT tenant_id={TENANT_HEX} event_id={EVENT_HEX} code=CLOCK_DRIFT\n\
         REJECT tenant_id={TENANT_HEX} event_id={EVENT_HEX} code=MALFORMED\n"
    );
    assert_eq!(String::from_utf8(sink.data)?, expected);
    assert_eq!(
        sink.flushes, 2,
        "a code must reach the sink before the row is marked"
    );
    Ok(())
}

#[test]
fn a_failed_write_is_an_error_not_swallowed() {
    let log = WriterRejectLog::new(WriteFails);
    let result = log.record_reject(&TENANT, &EVENT, RejectCode::ClockDrift);
    assert_eq!(result, Err(WorkerError::RejectLogFailed));
}

#[test]
fn a_failed_flush_is_an_error_not_swallowed() {
    let log = WriterRejectLog::new(FlushFails);
    let result = log.record_reject(&TENANT, &EVENT, RejectCode::ClockDrift);
    assert_eq!(result, Err(WorkerError::RejectLogFailed));
}

#[test]
fn a_log_failure_halts_one_device_not_the_batch() {
    assert!(!is_batch_fatal(&WorkerError::RejectLogFailed));
}

#[test]
fn the_log_error_explains_itself_without_blame() {
    let text = WorkerError::RejectLogFailed.to_string();
    assert!(text.contains("dicatat"), "message: {text}");
}

/// A sink that unwinds inside `write`, so the lock is held while the thread panics.
/// `resume_unwind` poisons the lock without printing a panic message.
struct PanicsInWrite;

impl Write for PanicsInWrite {
    fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
        std::panic::resume_unwind(Box::new("the sink panicked while the log lock was held"))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_poisoned_sink_lock_is_a_log_failure_not_a_panic() -> TestResult {
    let log = std::sync::Arc::new(WriterRejectLog::new(PanicsInWrite));
    let in_thread = std::sync::Arc::clone(&log);
    let outcome = std::thread::spawn(move || {
        in_thread.record_reject(&TENANT, &EVENT, RejectCode::ClockDrift)
    })
    .join();
    assert!(
        outcome.is_err(),
        "the sink must have unwound inside the thread"
    );

    assert_eq!(
        log.record_reject(&TENANT, &EVENT, RejectCode::ClockDrift),
        Err(WorkerError::RejectLogFailed),
        "a poisoned lock is a log failure, never a panic and never a silent success"
    );
    let log = std::sync::Arc::try_unwrap(log).map_err(|_| "the log is still shared")?;
    assert!(matches!(
        log.into_inner(),
        Err(WorkerError::RejectLogFailed)
    ));
    Ok(())
}
