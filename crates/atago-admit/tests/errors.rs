//! Worker error display safety and completeness tests.

use atago_admit::error::WorkerError;

#[test]
fn every_worker_error_has_a_nonempty_display_message() {
    let errors = [
        WorkerError::SealSignerUnavailable,
        WorkerError::OwnerKeyUnavailable,
        WorkerError::DatabaseUnavailable,
        WorkerError::DatabasePermissionDenied,
        WorkerError::DatabaseOther {
            sqlstate: "40001".to_owned(),
        },
        WorkerError::SessionNotActive,
        WorkerError::SessionTenantMismatch,
        WorkerError::InvalidWorkerId,
        WorkerError::InvalidDatabaseValue,
        WorkerError::AdmissionInconsistent,
    ];

    for error in errors {
        assert!(!error.to_string().trim().is_empty());
    }
}

#[test]
fn valid_sqlstate_is_displayed() {
    let error = WorkerError::DatabaseOther {
        sqlstate: "40001".to_owned(),
    };

    assert_eq!(
        error.to_string(),
        "Kesalahan database (SQLSTATE 40001). Proses belum dilanjutkan."
    );
}

#[test]
fn malformed_sqlstate_is_never_displayed() {
    let invalid_codes = [
        "",
        "400",
        "40001x",
        "4000a",
        "40001\n",
        "password",
        "host=db;password=secret",
    ];

    for sqlstate in invalid_codes {
        let error = WorkerError::DatabaseOther {
            sqlstate: sqlstate.to_owned(),
        };
        let message = error.to_string();

        assert_eq!(
            message,
            "Kesalahan database dengan kode yang tidak valid. Proses belum dilanjutkan."
        );
        if !sqlstate.is_empty() {
            assert!(!message.contains(sqlstate));
        }
    }
}
