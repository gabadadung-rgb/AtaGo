//! Native OS modal PIN gate and in-agent actor credential resolver (`SAD §6.1`, `ADR-0139`).
//!
//! Ensures raw PIN bytes, DEKs, and Ed25519 actor signing keys never enter browser JS/WASM memory.

use std::future::Future;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Mutex;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::process::Command;
use zeroize::{Zeroize, Zeroizing};

use crate::config::{
    AgentError, MAX_PIN_LENGTH_BYTES, MIN_PIN_LENGTH_BYTES, PIN_DIALOG_TIMEOUT_SECS,
};

const MAX_PIN_STDOUT_BYTES: usize = 256;

/// Purpose displayed in the native OS modal PIN prompt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PinPromptPurpose {
    InitialProvision,
    UnlockCashier,
    StepUpApproval { action_label: String },
}

impl PinPromptPurpose {
    pub fn dialog_title(&self) -> &'static str {
        match self {
            Self::InitialProvision => "AtaGO — Pembuatan PIN Vault Perangkat",
            Self::UnlockCashier => "AtaGO — Buka Kunci Sesi Kasir",
            Self::StepUpApproval { .. } => "AtaGO — Otorisasi Supervisor (Step-Up)",
        }
    }

    pub fn dialog_message(&self) -> String {
        match self {
            Self::InitialProvision => {
                "Masukkan PIN baru vault perangkat (6–64 karakter):".to_owned()
            }
            Self::UnlockCashier => {
                "Masukkan PIN kasir untuk membuka kunci brankas lokal:".to_owned()
            }
            Self::StepUpApproval { action_label } => {
                format!("Masukkan PIN otorisator untuk menyetujui: {action_label}")
            }
        }
    }
}

/// Boxed future returned by [`OsPinPromptPort`].
pub type PinPromptFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Zeroizing<Vec<u8>>, AgentError>> + Send + 'a>>;

/// Port abstracting native OS modal PIN entry (`zenity`/`kdialog`, Windows secure prompt, or test mock).
pub trait OsPinPromptPort: Send + Sync {
    fn prompt_pin<'a>(&'a self, purpose: &'a PinPromptPurpose) -> PinPromptFuture<'a>;
}

/// Checks whether an interactive desktop GUI session is available so headless daemons fail closed.
pub fn ensure_gui_session_available() -> Result<(), AgentError> {
    #[cfg(target_os = "linux")]
    {
        let has_display = std::env::var("DISPLAY")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        let has_wayland = std::env::var("WAYLAND_DISPLAY")
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false);
        if !has_display && !has_wayland {
            return Err(AgentError::GuiSessionUnavailable);
        }
        Ok(())
    }
    #[cfg(target_os = "windows")]
    {
        if let Ok(session_name) = std::env::var("SESSIONNAME") {
            if session_name.trim().eq_ignore_ascii_case("Services") {
                return Err(AgentError::GuiSessionUnavailable);
            }
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", target_os = "windows")))]
    {
        Ok(())
    }
}

/// Validates and trims trailing CR/LF from a captured PIN buffer without leaking unzeroized copies.
pub fn sanitize_and_validate_pin(
    mut raw: Zeroizing<Vec<u8>>,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    while matches!(raw.last(), Some(b'\n' | b'\r')) {
        let _ = raw.pop();
    }
    if raw.len() < MIN_PIN_LENGTH_BYTES || raw.len() > MAX_PIN_LENGTH_BYTES {
        return Err(AgentError::PinPromptCancelledOrTimedOut);
    }
    if raw.contains(&0) {
        return Err(AgentError::PinPromptCancelledOrTimedOut);
    }
    Ok(raw)
}

/// Native OS modal PIN prompter (`zenity` / `kdialog` on Linux, WinForms `PasswordBox` on Windows).
#[derive(Debug, Clone, Copy, Default)]
pub struct HostOsPinPrompter {
    pub timeout_secs: u64,
}

impl HostOsPinPrompter {
    pub const fn new() -> Self {
        Self {
            timeout_secs: PIN_DIALOG_TIMEOUT_SECS,
        }
    }

    fn effective_timeout(&self) -> Duration {
        let secs = if self.timeout_secs == 0 {
            PIN_DIALOG_TIMEOUT_SECS
        } else {
            self.timeout_secs
        };
        Duration::from_secs(secs)
    }
}

impl OsPinPromptPort for HostOsPinPrompter {
    fn prompt_pin<'a>(&'a self, purpose: &'a PinPromptPurpose) -> PinPromptFuture<'a> {
        Box::pin(async move {
            ensure_gui_session_available()?;
            let timeout = self.effective_timeout();
            #[cfg(target_os = "linux")]
            {
                prompt_pin_linux(purpose, timeout).await
            }
            #[cfg(target_os = "windows")]
            {
                prompt_pin_windows(purpose, timeout).await
            }
            #[cfg(not(any(target_os = "linux", target_os = "windows")))]
            {
                let _ = (purpose, timeout);
                Err(AgentError::GuiSessionUnavailable)
            }
        })
    }
}

#[cfg(target_os = "linux")]
async fn prompt_pin_linux(
    purpose: &PinPromptPurpose,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    let title = purpose.dialog_title();
    let msg = purpose.dialog_message();

    let mut zenity_cmd = Command::new("zenity");
    zenity_cmd
        .args(["--password", "--title", title, "--text", &msg])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    match run_pin_subprocess(zenity_cmd, timeout).await {
        Ok(pin) => Ok(pin),
        Err(PinSubprocessError::BinaryNotFound) => {
            let mut kdialog_cmd = Command::new("kdialog");
            kdialog_cmd
                .args(["--title", title, "--password", &msg])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .kill_on_drop(true);
            run_pin_subprocess(kdialog_cmd, timeout)
                .await
                .map_err(|_| AgentError::PinPromptCancelledOrTimedOut)
        }
        Err(PinSubprocessError::CancelledOrFailed) => Err(AgentError::PinPromptCancelledOrTimedOut),
    }
}

#[cfg(target_os = "windows")]
async fn prompt_pin_windows(
    purpose: &PinPromptPurpose,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, AgentError> {
    let title = purpose.dialog_title().replace('\'', "''");
    let msg = purpose.dialog_message().replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; \
         $f = New-Object System.Windows.Forms.Form; \
         $f.Text = '{title}'; $f.Width = 420; $f.Height = 180; $f.TopMost = $true; \
         $f.StartPosition = 'CenterScreen'; \
         $l = New-Object System.Windows.Forms.Label; $l.Text = '{msg}'; \
         $l.SetBounds(16, 16, 370, 28); $f.Controls.Add($l); \
         $tb = New-Object System.Windows.Forms.TextBox; $tb.UseSystemPasswordChar = $true; \
         $tb.SetBounds(16, 52, 370, 28); $f.Controls.Add($tb); \
         $ok = New-Object System.Windows.Forms.Button; $ok.Text = 'OK'; \
         $ok.DialogResult = [System.Windows.Forms.DialogResult]::OK; \
         $ok.SetBounds(220, 96, 80, 30); $f.AcceptButton = $ok; $f.Controls.Add($ok); \
         $ca = New-Object System.Windows.Forms.Button; $ca.Text = 'Batal'; \
         $ca.DialogResult = [System.Windows.Forms.DialogResult]::Cancel; \
         $ca.SetBounds(306, 96, 80, 30); $f.CancelButton = $ca; $f.Controls.Add($ca); \
         if ($f.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ [Console]::Out.Write($tb.Text) }} else {{ exit 1 }}"
    );
    let mut cmd = Command::new("powershell");
    cmd.args(["-NoProfile", "-NonInteractive", "-STA", "-Command", &script])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);

    run_pin_subprocess(cmd, timeout)
        .await
        .map_err(|_| AgentError::PinPromptCancelledOrTimedOut)
}

enum PinSubprocessError {
    BinaryNotFound,
    CancelledOrFailed,
}

async fn run_pin_subprocess(
    mut cmd: Command,
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>, PinSubprocessError> {
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err(PinSubprocessError::BinaryNotFound);
        }
        Err(_) => return Err(PinSubprocessError::CancelledOrFailed),
    };

    let Some(mut stdout) = child.stdout.take() else {
        return Err(PinSubprocessError::CancelledOrFailed);
    };

    let read_and_wait = async move {
        let mut buf = Zeroizing::new(Vec::with_capacity(64));
        let mut chunk = [0u8; 64];
        loop {
            let n = stdout
                .read(&mut chunk)
                .await
                .map_err(|_| PinSubprocessError::CancelledOrFailed)?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_PIN_STDOUT_BYTES {
                chunk.zeroize();
                return Err(PinSubprocessError::CancelledOrFailed);
            }
            if let Some(slice) = chunk.get(..n) {
                buf.extend_from_slice(slice);
            }
            chunk.zeroize();
        }
        let status = child
            .wait()
            .await
            .map_err(|_| PinSubprocessError::CancelledOrFailed)?;
        if !status.success() {
            return Err(PinSubprocessError::CancelledOrFailed);
        }
        Ok(buf)
    };

    let raw_pin = tokio::time::timeout(timeout, read_and_wait)
        .await
        .map_err(|_| PinSubprocessError::CancelledOrFailed)??;

    sanitize_and_validate_pin(raw_pin).map_err(|_| PinSubprocessError::CancelledOrFailed)
}

/// Deterministic mock PIN prompter for automated testing without spawning GUI binaries.
#[doc(hidden)]
#[derive(Debug)]
pub struct VirtualPinPrompter {
    next_response: Mutex<Result<Zeroizing<Vec<u8>>, AgentError>>,
}

impl VirtualPinPrompter {
    pub fn with_pin(pin: &[u8]) -> Self {
        Self {
            next_response: Mutex::new(Ok(Zeroizing::new(pin.to_vec()))),
        }
    }

    pub fn cancelled() -> Self {
        Self {
            next_response: Mutex::new(Err(AgentError::PinPromptCancelledOrTimedOut)),
        }
    }

    pub fn set_pin(&self, pin: &[u8]) {
        if let Ok(mut g) = self.next_response.lock() {
            *g = Ok(Zeroizing::new(pin.to_vec()));
        }
    }

    pub fn set_cancelled(&self) {
        if let Ok(mut g) = self.next_response.lock() {
            *g = Err(AgentError::PinPromptCancelledOrTimedOut);
        }
    }
}

impl OsPinPromptPort for VirtualPinPrompter {
    fn prompt_pin<'a>(&'a self, _purpose: &'a PinPromptPurpose) -> PinPromptFuture<'a> {
        Box::pin(async move {
            let guard = self
                .next_response
                .lock()
                .map_err(|_| AgentError::PinPromptCancelledOrTimedOut)?;
            match &*guard {
                Ok(pin) => sanitize_and_validate_pin(pin.clone()),
                Err(err) => Err(err.clone()),
            }
        })
    }
}
