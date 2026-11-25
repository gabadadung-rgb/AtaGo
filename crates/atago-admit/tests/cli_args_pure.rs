//! Pure tests for worker binary CLI argument parsing (Step 6G-4, ADR-0101).

use std::path::PathBuf;

use atago_admit::cli::{parse_cli_args, CliOutcome, CliParseError, RunMode, DEFAULT_DB_PORT};

fn args(list: &[&str]) -> Vec<String> {
    std::iter::once("atago-admit")
        .chain(list.iter().copied())
        .map(String::from)
        .collect()
}

#[test]
fn parses_minimal_required_flags_with_default_port_and_polling_mode() {
    let parsed = parse_cli_args(args(&[
        "--config",
        "/etc/atago/worker.conf",
        "--owner-keys",
        "/etc/atago/owner_keys.conf",
        "--db-host",
        "127.0.0.1",
        "--db-name",
        "atago",
        "--db-user",
        "atago_admit",
    ]))
    .expect("valid minimal flags");

    match parsed {
        CliOutcome::Parsed(cfg) => {
            assert_eq!(cfg.config_path, PathBuf::from("/etc/atago/worker.conf"));
            assert_eq!(
                cfg.owner_keys_path,
                PathBuf::from("/etc/atago/owner_keys.conf")
            );
            assert_eq!(cfg.test_seal_key_file, None);
            assert_eq!(cfg.db.host, "127.0.0.1");
            assert_eq!(cfg.db.port, DEFAULT_DB_PORT);
            assert_eq!(cfg.db.dbname, "atago");
            assert_eq!(cfg.db.user, "atago_admit");
            assert_eq!(cfg.db.password_file, None);
            assert_eq!(cfg.mode, RunMode::Polling);
        }
        CliOutcome::HelpPrinted => panic!("expected Parsed"),
    }
}

#[test]
fn parses_all_optional_flags_including_once_port_password_and_seed_file() {
    let parsed = parse_cli_args(args(&[
        "--config",
        "/tmp/w.conf",
        "--owner-keys",
        "/tmp/o.conf",
        "--test-seal-key-file",
        "/tmp/seed.hex",
        "--db-host",
        "/var/run/postgresql",
        "--db-port",
        "25432",
        "--db-name",
        "atago_test",
        "--db-user",
        "atago_admit",
        "--db-password-file",
        "/tmp/db.pass",
        "--once",
    ]))
    .expect("valid full flags");

    match parsed {
        CliOutcome::Parsed(cfg) => {
            assert_eq!(cfg.test_seal_key_file, Some(PathBuf::from("/tmp/seed.hex")));
            assert_eq!(cfg.db.port, 25432);
            assert_eq!(cfg.db.password_file, Some(PathBuf::from("/tmp/db.pass")));
            assert_eq!(cfg.mode, RunMode::Once);
        }
        CliOutcome::HelpPrinted => panic!("expected Parsed"),
    }
}

#[test]
fn help_flag_short_circuits_validation() {
    assert_eq!(
        parse_cli_args(args(&["--help"])).expect("help"),
        CliOutcome::HelpPrinted
    );
    assert_eq!(
        parse_cli_args(args(&["-h"])).expect("-h"),
        CliOutcome::HelpPrinted
    );
}

#[test]
fn rejects_missing_duplicate_unknown_empty_or_invalid_port_flags() {
    assert_eq!(
        parse_cli_args(args(&[])).unwrap_err(),
        CliParseError::MissingRequiredFlag { flag: "--config" }
    );
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--config",
            "b",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-name",
            "d",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--config" }
    );
    assert_eq!(
        parse_cli_args(args(&["--unknown"])).unwrap_err(),
        CliParseError::UnknownFlag {
            flag: "--unknown".to_owned()
        }
    );
    assert_eq!(
        parse_cli_args(args(&["positional"])).unwrap_err(),
        CliParseError::UnexpectedPositional {
            arg: "positional".to_owned()
        }
    );
    assert_eq!(
        parse_cli_args(args(&["--config"])).unwrap_err(),
        CliParseError::MissingValue { flag: "--config" }
    );
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-name",
            "d",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::EmptyValue { flag: "--config" }
    );
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-port",
            "0",
            "--db-name",
            "d",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::InvalidPort {
            raw: "0".to_owned()
        }
    );
}

#[test]
fn rejects_duplicate_text_flag_db_host() {
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h1",
            "--db-host",
            "h2",
            "--db-name",
            "d",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--db-host" }
    );
}

#[test]
fn rejects_duplicate_text_flag_db_name() {
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-name",
            "d1",
            "--db-name",
            "d2",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--db-name" }
    );
}

#[test]
fn rejects_duplicate_text_flag_db_user() {
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-name",
            "d",
            "--db-user",
            "u1",
            "--db-user",
            "u2",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--db-user" }
    );
}

#[test]
fn rejects_duplicate_db_port_flag() {
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-port",
            "5432",
            "--db-port",
            "5433",
            "--db-name",
            "d",
            "--db-user",
            "u",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--db-port" }
    );
}

#[test]
fn rejects_duplicate_once_flag() {
    assert_eq!(
        parse_cli_args(args(&[
            "--config",
            "a",
            "--owner-keys",
            "c",
            "--db-host",
            "h",
            "--db-name",
            "d",
            "--db-user",
            "u",
            "--once",
            "--once",
        ]))
        .unwrap_err(),
        CliParseError::DuplicateFlag { flag: "--once" }
    );
}
