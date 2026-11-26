//! Characterization of CLI error priority and texts, written before the 6H-3 refactor.

use std::io::ErrorKind;

use atago_admit::cli::{
    parse_cli_args, BinaryError, CliOutcome, CliParseError, EXIT_CONFIG_OR_USAGE,
    EXIT_RUNTIME_ERROR,
};
use atago_admit::test_seal_signer::SealSignerError;

const REQUIRED: [(&str, &str); 5] = [
    ("--config", "c"),
    ("--owner-keys", "o"),
    ("--db-host", "localhost"),
    ("--db-name", "d"),
    ("--db-user", "u"),
];

fn parse(args: &[&str]) -> Result<CliOutcome, CliParseError> {
    let mut all = vec!["atago-admit".to_owned()];
    all.extend(args.iter().map(|arg| (*arg).to_owned()));
    parse_cli_args(all)
}

fn required_prefix(count: usize) -> Vec<&'static str> {
    REQUIRED
        .iter()
        .take(count)
        .flat_map(|(flag, value)| [*flag, *value])
        .collect()
}

fn with_required(extra: &[&'static str]) -> Result<CliOutcome, CliParseError> {
    let mut args = required_prefix(REQUIRED.len());
    args.extend_from_slice(extra);
    parse(&args)
}

fn missing(flag: &'static str) -> Result<CliOutcome, CliParseError> {
    Err(CliParseError::MissingRequiredFlag { flag })
}

#[test]
fn required_flags_are_reported_in_a_fixed_order() {
    for (count, (flag, _)) in REQUIRED.iter().enumerate() {
        assert_eq!(parse(&required_prefix(count)), missing(flag));
    }
}

#[test]
fn a_missing_required_flag_wins_over_a_signer_conflict() {
    let mut args = required_prefix(REQUIRED.len() - 1);
    args.extend_from_slice(&["--test-seal-key-file", "k", "--openbao-url", "x"]);
    assert_eq!(parse(&args), missing("--db-user"));
}

#[test]
fn a_signer_conflict_wins_over_incomplete_openbao_and_bad_tls() {
    let result = with_required(&[
        "--test-seal-key-file",
        "k",
        "--openbao-url",
        "x",
        "--db-ssl-mode",
        "bogus",
    ]);
    assert_eq!(result, Err(CliParseError::ConflictingSealSigners));
}

#[test]
fn every_openbao_flag_alone_conflicts_with_the_test_key() {
    for flag in [
        "--openbao-url",
        "--openbao-token-file",
        "--openbao-mount",
        "--openbao-ca-cert",
    ] {
        let result = with_required(&["--test-seal-key-file", "k", flag, "x"]);
        assert_eq!(result, Err(CliParseError::ConflictingSealSigners), "{flag}");
    }
}

#[test]
fn incomplete_openbao_flags_name_the_missing_partner_before_tls() {
    let cases = [
        ("--openbao-url", "--openbao-token-file"),
        ("--openbao-token-file", "--openbao-url"),
        ("--openbao-mount", "--openbao-url"),
        ("--openbao-ca-cert", "--openbao-url"),
    ];
    for (given, wanted) in cases {
        let result = with_required(&[given, "x", "--db-ssl-mode", "bogus"]);
        assert_eq!(result, missing(wanted), "{given}");
    }
}

#[test]
fn tls_is_checked_last() {
    let result = with_required(&["--db-ssl-mode", "bogus"]);
    assert!(matches!(result, Err(CliParseError::InvalidTls(_))));
}

#[test]
fn cli_parse_error_texts_are_unchanged() {
    let cases = [
        (
            CliParseError::UnknownFlag { flag: "--x".to_owned() },
            "Opsi --x tidak dikenal. Proses belum dimulai.",
        ),
        (
            CliParseError::MissingValue { flag: "--x" },
            "Opsi --x memerlukan nilai. Proses belum dimulai.",
        ),
        (
            CliParseError::DuplicateFlag { flag: "--x" },
            "Opsi --x hanya boleh diberikan satu kali. Proses belum dimulai.",
        ),
        (
            CliParseError::EmptyValue { flag: "--x" },
            "Nilai untuk opsi --x tidak boleh kosong. Proses belum dimulai.",
        ),
        (
            CliParseError::InvalidPort { raw: "0".to_owned() },
            "Port database '0' tidak valid (harus 1..=65535). Proses belum dimulai.",
        ),
        (
            CliParseError::UnexpectedPositional { arg: "a".to_owned() },
            "Argumen posisi 'a' tidak didukung. Proses belum dimulai.",
        ),
        (
            CliParseError::MissingRequiredFlag { flag: "--x" },
            "Opsi wajib --x belum diberikan. Proses belum dimulai.",
        ),
        (
            CliParseError::ConflictingSealSigners,
            "Opsi --test-seal-key-file tidak dapat digabung dengan opsi OpenBao. Proses belum dimulai.",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn binary_error_texts_and_exit_codes_are_unchanged() {
    let io_kind = ErrorKind::NotFound;
    let cases = [
        (
            BinaryError::ConfigReadFailed { io_kind },
            "Berkas konfigurasi worker gagal dibaca (NotFound). Proses belum dimulai.",
            EXIT_CONFIG_OR_USAGE,
        ),
        (
            BinaryError::PasswordReadFailed { io_kind },
            "Berkas kata sandi database gagal dibaca (NotFound). Proses belum dimulai.",
            EXIT_CONFIG_OR_USAGE,
        ),
        (
            BinaryError::InvalidPasswordFile,
            "Berkas kata sandi database kosong atau memuat lebih dari satu baris. Proses belum dimulai.",
            EXIT_CONFIG_OR_USAGE,
        ),
        (
            BinaryError::DatabaseConnectFailed,
            "Sambungan ke database PostgreSQL gagal dibuka. Proses belum dimulai.",
            EXIT_RUNTIME_ERROR,
        ),
    ];
    for (error, text, code) in cases {
        assert_eq!(error.to_string(), text);
        assert_eq!(error.exit_code(), code);
    }
}

#[test]
fn seal_signer_error_texts_are_unchanged() {
    let cases = [
        (
            SealSignerError::ProductionSignerUnavailable,
            "Penanda tangan segel produksi (KMS/HSM, ADR-0098) belum tersedia. Proses belum dimulai.",
        ),
        (
            SealSignerError::TestSealKeyFlagForbiddenWithoutFeature,
            "Opsi --test-seal-key-file tidak diizinkan pada build produksi tanpa fitur uji. Proses belum dimulai.",
        ),
        (
            SealSignerError::MissingTestSealKeyPath,
            "Opsi --test-seal-key-file wajib diisi saat fitur uji segel aktif. Proses belum dimulai.",
        ),
        (
            SealSignerError::EmptyKeyId,
            "Pengaturan seal_key_id tidak boleh kosong. Proses belum dimulai.",
        ),
        (
            SealSignerError::ReadFailed { io_kind: ErrorKind::NotFound },
            "Berkas benih segel uji gagal dibaca (NotFound). Proses belum dimulai.",
        ),
        (
            SealSignerError::EmptySeedFile,
            "Berkas benih segel uji kosong. Proses belum dimulai.",
        ),
        (
            SealSignerError::MultipleSeedLines,
            "Berkas benih segel uji hanya boleh memuat satu baris benih. Proses belum dimulai.",
        ),
        (
            SealSignerError::InvalidHexLength { actual_chars: 3 },
            "Benih segel uji harus 64 karakter heksadesimal (32 byte), ditemukan 3 karakter. Proses belum dimulai.",
        ),
        (
            SealSignerError::InvalidHexCharacter,
            "Benih segel uji memuat karakter bukan heksadesimal. Proses belum dimulai.",
        ),
        (
            SealSignerError::AllZeroSeed,
            "Benih segel uji bernilai nol seluruhnya dan ditolak. Proses belum dimulai.",
        ),
    ];
    for (error, text) in cases {
        assert_eq!(error.to_string(), text);
    }
}
