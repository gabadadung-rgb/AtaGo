#![forbid(unsafe_code)]

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};

use atago_admit::admit_material::select_cert_for_action;
use atago_admit::config_error::ConfigError;
use atago_admit::error::WorkerError;
use atago_admit::file_owner_keys::{FileOwnerKeys, OwnerKeyConfigError};
use atago_admit::lookup_cert::CertMaterial;
use atago_admit::owner_keys::TrustedOwnerKeys;
use atago_admit::pending_alarm::{PendingAlarmTracker, PendingStats};
use atago_admit::pending_sweep::SweepReport;
use atago_admit::process_batch::{is_unknown_actor_reject, BatchReport};
use atago_admit::quarantine_release::{
    verify_release_command_with_keys, ReleaseAuthError, SignedQuarantineRelease,
};
use atago_admit::round_log::{format_round_lines, RoundLogger};
use atago_admit::stuck_alarm::{StuckAlarmTracker, StuckStats};
use atago_admit::tenant_loop::{
    is_tenant_isolatable, LoopStopError, RoundReport, TenantBatchOutcome, TenantLoopRunner,
};
use atago_admit::worker_config::{parse_worker_config, TenantEntry, TenantErrorPolicy};
use atago_core::actor_record::{ActorRecord, ActorStatus};
use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    CAP_CERT_SCHEMA_VERSION, CAP_CERT_SIGNATURE_PREFIX, KEY_ACTIONS, KEY_ACTOR_ID, KEY_NOT_AFTER,
    KEY_NOT_BEFORE, KEY_SCHEMA, KEY_TENANT_ID, RELEASE_QUARANTINE_ACTION,
};
use atago_core::decision::RejectCode;
use atago_core::ids::{ActorId, EventId};
use atago_core::quarantine_release::{quarantine_release_preimage, QuarantineReleaseCommand};
use ed25519_dalek::{Signer, SigningKey};

fn signing_key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn hex_of(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

fn signed_cert(
    owner: &SigningKey,
    tenant_id: [u8; 16],
    actor_id: [u8; 16],
    actions: &[&str],
    not_before: u64,
    not_after: u64,
    revoked: bool,
) -> CertMaterial {
    let action_vec = actions.to_vec();
    let root = CborValue::Map(vec![
        (KEY_ACTIONS, CborValue::TextList(action_vec)),
        (KEY_ACTOR_ID, CborValue::Bytes(&actor_id)),
        (KEY_NOT_AFTER, CborValue::Uint(not_after)),
        (KEY_NOT_BEFORE, CborValue::Uint(not_before)),
        (KEY_SCHEMA, CborValue::Uint(CAP_CERT_SCHEMA_VERSION)),
        (KEY_TENANT_ID, CborValue::Bytes(&tenant_id)),
    ]);
    let cbor = encode(&root).expect("cert encode");
    let msg = [CAP_CERT_SIGNATURE_PREFIX, cbor.as_slice()].concat();
    let sig: [u8; 64] = owner.sign(&msg).to_bytes();
    CertMaterial {
        cert_cbor: cbor,
        owner_sig: sig,
        revoked,
    }
}

fn base_worker_config(extra: &str) -> String {
    format!(
        "worker_id = worker-1\nseal_key_id = seal-1\npending_alarm_max_count = 10\npending_alarm_max_age_secs = 60\nmax_pending_per_tenant = 1000\nstuck_alarm_max_age_secs = 300\ntenant = {t1} {s1}\ntenant = {t2} {s2}\nevent_type = sale schemas=1 step_up=no\n{extra}",
        t1 = "11".repeat(16),
        s1 = "a1".repeat(16),
        t2 = "22".repeat(16),
        s2 = "b2".repeat(16),
    )
}

#[test]
fn file_owner_keys_supports_active_plus_grace_and_rejects_weak_and_duplicate() {
    let tenant_a = TenantEntry {
        tenant_id: [0x11; 16],
        session_id: [0xa1; 16],
    };
    let active_sk = signing_key(0x21);
    let grace_sk = signing_key(0x22);
    let active_pub = active_sk.verifying_key().to_bytes();
    let grace_pub = grace_sk.verifying_key().to_bytes();

    let text = format!(
        "{} {} active\n{} {} grace\n",
        hex_of(&tenant_a.tenant_id),
        hex_of(&active_pub),
        hex_of(&tenant_a.tenant_id),
        hex_of(&grace_pub),
    );
    let keys = FileOwnerKeys::from_str_strict_for_tenants(&text, std::slice::from_ref(&tenant_a))
        .expect("active + grace valid");
    assert_eq!(keys.owner_pub(&tenant_a.tenant_id), Ok(Some(active_pub)));
    assert_eq!(
        keys.trusted_owner_pubs(&tenant_a.tenant_id),
        Ok(vec![active_pub, grace_pub])
    );

    // Grace-only fails missing active owner key requirement.
    let grace_only = format!(
        "{} {} grace\n",
        hex_of(&tenant_a.tenant_id),
        hex_of(&grace_pub)
    );
    assert_eq!(
        FileOwnerKeys::from_str_strict_for_tenants(&grace_only, std::slice::from_ref(&tenant_a)),
        Err(OwnerKeyConfigError::MissingOwnerKey {
            tenant_id: tenant_a.tenant_id
        })
    );

    // Two active keys fail DuplicateTenantKey.
    let two_active = format!(
        "{} {} active\n{} {} active\n",
        hex_of(&tenant_a.tenant_id),
        hex_of(&active_pub),
        hex_of(&tenant_a.tenant_id),
        hex_of(&grace_pub),
    );
    assert_eq!(
        FileOwnerKeys::from_str_strict_for_tenants(&two_active, std::slice::from_ref(&tenant_a)),
        Err(OwnerKeyConfigError::DuplicateTenantKey { line: 2 })
    );

    // Weak identity key [1, 0..] fails WeakOrInvalidPublicKey in strict mode.
    let mut weak = [0u8; 32];
    weak[0] = 1;
    let weak_text = format!("{} {}\n", hex_of(&tenant_a.tenant_id), hex_of(&weak));
    assert_eq!(
        FileOwnerKeys::from_str_strict_for_tenants(&weak_text, &[tenant_a]),
        Err(OwnerKeyConfigError::WeakOrInvalidPublicKey { line: 1 })
    );
}

#[test]
fn select_cert_for_action_handles_multi_cert_revoked_and_grace_owner_rotation() {
    let tenant_id = [0x11; 16];
    let actor_id = [0x33; 16];
    let old_owner = signing_key(0x41);
    let new_owner = signing_key(0x42);
    let owner_pubs = [
        new_owner.verifying_key().to_bytes(),
        old_owner.verifying_key().to_bytes(),
    ];

    // Newest cert lacks "void", second cert is revoked, older grace-key cert grants "void".
    let newest_sale_only = signed_cert(
        &new_owner,
        tenant_id,
        actor_id,
        &["sale"],
        100,
        9_000,
        false,
    );
    let revoked_void = signed_cert(&new_owner, tenant_id, actor_id, &["void"], 100, 9_000, true);
    let older_grace_void = signed_cert(
        &old_owner,
        tenant_id,
        actor_id,
        &["void"],
        100,
        9_000,
        false,
    );

    let certs = [
        newest_sale_only.clone(),
        revoked_void,
        older_grace_void.clone(),
    ];
    let picked = select_cert_for_action(&certs, &owner_pubs, &tenant_id, &actor_id, "void", 500)
        .expect("should pick valid older grace cert");
    assert_eq!(picked.0, old_owner.verifying_key().to_bytes());
    assert_eq!(picked.1, older_grace_void);

    // Once grace key is removed (revoked), fallback returns primary active key + newest cert
    // so admit() decides FORBIDDEN_CAPABILITY deterministically.
    let picked_after_revoke = select_cert_for_action(
        &certs,
        &[new_owner.verifying_key().to_bytes()],
        &tenant_id,
        &actor_id,
        "void",
        500,
    )
    .expect("fallback");
    assert_eq!(picked_after_revoke.0, new_owner.verifying_key().to_bytes());
    assert_eq!(picked_after_revoke.1, newest_sale_only);
}

#[test]
fn verify_release_command_with_keys_accepts_grace_key_and_rejects_after_removal() {
    let tenant_id = [0x11; 16];
    let actor_bytes = [0x55; 16];
    let actor_sk = signing_key(0x61);
    let old_owner = signing_key(0x71);
    let new_owner = signing_key(0x72);
    let actor_record = ActorRecord {
        actor_id: ActorId::from_bytes(actor_bytes),
        ed25519_pub: actor_sk.verifying_key().to_bytes(),
        status: ActorStatus::Active,
    };
    let grace_cert = signed_cert(
        &old_owner,
        tenant_id,
        actor_bytes,
        &[RELEASE_QUARANTINE_ACTION],
        100,
        10_000,
        false,
    );
    let release_id = [0x99; 16];
    let event_id = [0x88; 16];
    let issued_at_micros = 500i64;
    let cmd_actor = ActorId::from_bytes(actor_bytes);
    let cmd_events = [EventId::from_bytes(event_id)];
    let cmd = QuarantineReleaseCommand {
        tenant_id: &tenant_id,
        release_id: &release_id,
        actor_id: &cmd_actor,
        issued_at_micros,
        event_ids: &cmd_events,
    };
    let msg = quarantine_release_preimage(&cmd).expect("preimage");
    let actor_sig: [u8; 64] = actor_sk.sign(&msg).to_bytes();

    let req = SignedQuarantineRelease {
        release_id,
        actor_id: actor_bytes,
        issued_at_micros,
        event_ids: vec![event_id],
        owner_sig_ed25519: actor_sig,
    };

    assert_eq!(
        verify_release_command_with_keys(
            &tenant_id,
            &[
                new_owner.verifying_key().to_bytes(),
                old_owner.verifying_key().to_bytes(),
            ],
            &actor_record,
            std::slice::from_ref(&grace_cert),
            550,
            &req,
        ),
        Ok(())
    );
    assert_eq!(
        verify_release_command_with_keys(
            &tenant_id,
            &[new_owner.verifying_key().to_bytes()],
            &actor_record,
            &[grace_cert],
            550,
            &req,
        ),
        Err(ReleaseAuthError::ForbiddenOrBadSignature)
    );
}

fn quiet_batch_report(unknown_actor_rejects: u64) -> BatchReport {
    BatchReport {
        claimed: usize::from(unknown_actor_rejects > 0),
        events: Vec::new(),
        sweep: SweepReport {
            reports: Vec::new(),
            sweep_error: None,
        },
        pending_stats: Ok(PendingStats {
            count: 0,
            oldest_age_micros: None,
        }),
        stuck_stats: Ok(StuckStats {
            count: 0,
            oldest_age_micros: None,
        }),
        unknown_actor_rejects,
    }
}

#[test]
fn tenant_error_policy_quarantine_isolates_tenant_errors_and_preserves_infra_fatals() {
    let default_cfg = parse_worker_config(&base_worker_config("")).expect("default config");
    assert_eq!(default_cfg.tenant_error_policy, TenantErrorPolicy::HaltAll);

    assert_eq!(
        parse_worker_config(&base_worker_config("tenant_error_policy = nope\n")),
        Err(ConfigError::InvalidValue { line: 10 })
    );

    let iso_cfg = parse_worker_config(&base_worker_config(
        "tenant_error_policy = quarantine_tenant\n",
    ))
    .expect("quarantine config");
    assert_eq!(
        iso_cfg.tenant_error_policy,
        TenantErrorPolicy::QuarantineTenant
    );

    assert!(is_tenant_isolatable(
        &WorkerError::OwnerKeyUnavailable,
        TenantErrorPolicy::QuarantineTenant
    ));
    assert!(!is_tenant_isolatable(
        &WorkerError::OwnerKeyUnavailable,
        TenantErrorPolicy::HaltAll
    ));
    for infra in [
        WorkerError::DatabaseUnavailable,
        WorkerError::DatabasePermissionDenied,
        WorkerError::DatabaseOther {
            sqlstate: "40001".to_owned(),
        },
        WorkerError::ClockUnavailable,
        WorkerError::SealSignerUnavailable,
        WorkerError::RejectLogFailed,
    ] {
        assert!(!is_tenant_isolatable(
            &infra,
            TenantErrorPolicy::QuarantineTenant
        ));
    }

    let mut runner = TenantLoopRunner::from_config(&iso_cfg).expect("runner");
    let fail_tenant_1 = AtomicBool::new(true);
    let round1 = runner
        .run_round(|session, _| {
            if session.tenant_id == [0x11; 16] && fail_tenant_1.load(Ordering::Relaxed) {
                Err(WorkerError::OwnerKeyUnavailable)
            } else {
                Ok(quiet_batch_report(0))
            }
        })
        .expect("quarantine policy continues round");
    assert_eq!(round1.evicted.len(), 1);
    assert_eq!(round1.processed.len(), 1);
    assert_eq!(
        round1.processed.first().map(|p| p.tenant_id),
        Some([0x22; 16])
    );
    assert_eq!(runner.active_count(), 1);

    // Infrastructure error STILL halts immediately even under QuarantineTenant.
    let fatal = runner.run_round(|_, _| Err(WorkerError::RejectLogFailed));
    assert_eq!(
        fatal,
        Err(LoopStopError::Fatal {
            tenant_id: [0x22; 16],
            error: WorkerError::RejectLogFailed,
        })
    );
}

#[test]
fn unknown_actor_rejects_telemetry_formats_only_when_nonzero() {
    assert!(is_unknown_actor_reject(true, RejectCode::BadActorSig));
    assert!(!is_unknown_actor_reject(false, RejectCode::BadActorSig));
    assert!(!is_unknown_actor_reject(true, RejectCode::Malformed));

    let quiet = RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: [0x11; 16],
            report: quiet_batch_report(0),
        }],
        evicted: Vec::new(),
    };
    assert!(format_round_lines(&quiet).is_empty());

    let flagged = RoundReport {
        processed: vec![TenantBatchOutcome {
            tenant_id: [0x11; 16],
            report: quiet_batch_report(3),
        }],
        evicted: Vec::new(),
    };
    let lines = format_round_lines(&flagged);
    assert_eq!(lines.len(), 1);
    assert!(lines
        .first()
        .is_some_and(|l| l.contains("unknown_actor_rejects=3")));

    let mut sink = Vec::new();
    let mut logger = RoundLogger::new(
        &mut sink,
        PendingAlarmTracker::new(atago_admit::worker_config::PendingAlarmThresholds {
            max_count: 10,
            max_age_secs: 60,
        }),
        StuckAlarmTracker::new(atago_admit::worker_config::StuckAlarmThresholds {
            max_age_secs: 300,
        }),
    );
    logger.log_round(&flagged).expect("log");
    let text = String::from_utf8(sink).expect("utf8");
    assert!(text.contains("unknown_actor_rejects=3"));
    let _unused: BTreeSet<u8> = BTreeSet::new();
}
