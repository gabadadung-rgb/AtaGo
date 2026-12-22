//! Loopback V2 enrollment status & completion routes (`ADR-0182`, RFC §7.4).

use crate::agent_state::{load_agent_enrollment_state, AgentEnrollmentState};
use crate::config::AgentError;
use crate::ipc_router::{
    json_error_response, json_ok_response, json_quote, HttpRawResponse, LocalAgentRuntime,
};
use crate::pin_dialog::OsPinPromptPort;

impl<P: OsPinPromptPort + 'static> LocalAgentRuntime<P> {
    /// `GET /api/v1/enrollment/status` — reports `UNENROLLED`, `ENROLLED`, or `503 CORRUPT`.
    pub(crate) fn route_enrollment_status(&self) -> HttpRawResponse {
        match load_agent_enrollment_state(&self.config.state_dir) {
            AgentEnrollmentState::Unenrolled => {
                json_ok_response("{\"status\":\"UNENROLLED\"}".to_owned(), None)
            }
            AgentEnrollmentState::Enrolled(meta) => {
                let body = format!(
                    "{{\"status\":\"ENROLLED\",\"display_name\":{},\"role_label\":{},\"protection_label\":{}}}",
                    json_quote(&meta.display_name),
                    json_quote(&meta.role_label),
                    self.current_protection_label_json(),
                );
                json_ok_response(body, None)
            }
            AgentEnrollmentState::CorruptOrIncomplete => json_error_response(
                503,
                "AGENT_STATE_CORRUPT_OR_INCOMPLETE",
                &AgentError::AgentStateCorruptOrIncomplete.to_string(),
            ),
        }
    }

    /// `POST /api/v1/enrollment/complete` — fail-closed if already enrolled or corrupt.
    pub(crate) fn route_enrollment_complete(&self) -> HttpRawResponse {
        match load_agent_enrollment_state(&self.config.state_dir) {
            AgentEnrollmentState::Enrolled(_) => json_error_response(
                409,
                "AGENT_ALREADY_ENROLLED",
                &AgentError::AgentAlreadyEnrolled.to_string(),
            ),
            AgentEnrollmentState::CorruptOrIncomplete => json_error_response(
                503,
                "AGENT_STATE_CORRUPT_OR_INCOMPLETE",
                &AgentError::AgentStateCorruptOrIncomplete.to_string(),
            ),
            AgentEnrollmentState::Unenrolled => json_error_response(
                409,
                "AGENT_UNENROLLED",
                &AgentError::AgentUnenrolled.to_string(),
            ),
        }
    }

    fn current_protection_label_json(&self) -> String {
        let state = self.engine.current_state();
        match state.protection_label {
            Some(label) => json_quote(&label),
            None => "null".to_owned(),
        }
    }
}
