//! Pure tests for sequential multi-tenant loop, type registry builder, and eviction policy
//! (Step 6G-3, ADR-0100 items 1, 4, and 5).

use std::time::Duration;

use atago_admit::config_error::ConfigError;
use atago_admit::constants::POLL_INTERVAL_MS;
use atago_admit::error::WorkerError;
use atago_admit::pending_alarm::PendingStats;
use atago_admit::pending_sweep::SweepReport;
use atago_admit::process_batch::BatchReport;
use atago_admit::tenant_loop::{
    build_type_registry, is_tenant_evictable, LoopStopError, RoundReport, TenantBatchOutcome,
    TenantEviction, TenantLoopRunner,
};
use atago_admit::worker_config::{parse_worker_config, EventTypeEntry, TenantEntry, WorkerConfig};
use atago_core::ap_settlement::EVENT_TYPE_AP_SETTLEMENT;
use atago_core::ar_ap_adjustment::EVENT_TYPE_AR_AP_ADJUSTMENT;
use atago_core::customer_credit_policy_upsert::EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT;
use atago_core::customer_deposit_in::EVENT_TYPE_CUSTOMER_DEPOSIT_IN;
use atago_core::debt_settlement::EVENT_TYPE_DEBT_SETTLEMENT;
use atago_core::decision::RejectCode;
use atago_core::ids::ActorId;
use atago_core::payload_shape::PayloadView;
use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy};

fn sample_config() -> Result<WorkerConfig, ConfigError> {
    parse_worker_config(
        "\
worker_id = worker-01
seal_key_id = seal-k1
pending_alarm_max_count = 10
pending_alarm_max_age_secs = 60
max_pending_per_tenant = 1000
stuck_alarm_max_age_secs = 300
tenant = 11111111111111111111111111111111 a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1
tenant = 22222222222222222222222222222222 b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2
tenant = 33333333333333333333333333333333 c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3
event_type = sale schemas=1,2 step_up=no
event_type = void schemas=1 step_up=yes
",
    )
}

fn empty_report(claimed: usize) -> BatchReport {
    BatchReport {
        claimed,
        events: Vec::new(),
        sweep: SweepReport {
            reports: Vec::new(),
            sweep_error: None,
        },
        pending_stats: Ok(PendingStats {
            count: 0,
            oldest_age_micros: None,
        }),
        stuck_stats: Ok(atago_admit::stuck_alarm::StuckStats {
            count: 0,
            oldest_age_micros: None,
        }),
        unknown_actor_rejects: 0,
    }
}

#[test]
fn build_type_registry_registers_schemas_and_step_up_policy() {
    let cfg_res = sample_config();
    assert!(cfg_res.is_ok());
    let Ok(config) = cfg_res else {
        return;
    };
    let reg_res = build_type_registry(&config);
    assert!(reg_res.is_ok());
    let Ok(registry) = reg_res else {
        return;
    };

    assert!(!registry.requires_step_up("sale"));
    assert!(registry.requires_step_up("void"));
    assert!(!registry.requires_step_up("unknown"));

    let sale_v2 = PayloadView {
        schema: 2,
        event_type: "sale",
        actor_id: ActorId::from_bytes([0xaa; 16]),
    };
    let sale_v3 = PayloadView {
        schema: 3,
        event_type: "sale",
        actor_id: ActorId::from_bytes([0xaa; 16]),
    };
    assert_eq!(check_known_type(&sale_v2, &registry), Ok(()));
    assert_eq!(
        check_known_type(&sale_v3, &registry),
        Err(RejectCode::UnknownType)
    );
}

#[test]
fn build_type_registry_refuses_empty_or_invalid_config() {
    let cfg_res = sample_config();
    assert!(cfg_res.is_ok());
    let Ok(mut config) = cfg_res else {
        return;
    };
    config.event_types.clear();
    assert_eq!(
        build_type_registry(&config).err(),
        Some(ConfigError::NoEventTypes)
    );

    config.event_types.push(EventTypeEntry {
        name: "approve".to_owned(),
        schemas: vec![1],
        step_up: false,
    });
    assert_eq!(
        build_type_registry(&config).err(),
        Some(ConfigError::ReservedEventTypeName { line: 0 })
    );

    config.event_types = vec![EventTypeEntry {
        name: "sale".to_owned(),
        schemas: vec![0],
        step_up: false,
    }];
    assert_eq!(
        build_type_registry(&config).err(),
        Some(ConfigError::InvalidEventType { line: 0 })
    );

    config.event_types = vec![
        EventTypeEntry {
            name: "sale".to_owned(),
            schemas: vec![1],
            step_up: false,
        },
        EventTypeEntry {
            name: "sale".to_owned(),
            schemas: vec![2],
            step_up: false,
        },
    ];
    assert_eq!(
        build_type_registry(&config).err(),
        Some(ConfigError::DuplicateEventType { line: 0 })
    );
}

#[test]
fn runner_from_config_refuses_empty_or_duplicate_tenants() {
    let Ok(mut config) = sample_config() else {
        return;
    };
    config.tenants.clear();
    assert_eq!(
        TenantLoopRunner::from_config(&config),
        Err(ConfigError::NoTenants)
    );

    config.tenants.push(TenantEntry {
        tenant_id: [0x11; 16],
        session_id: [0xa1; 16],
    });
    config.tenants.push(TenantEntry {
        tenant_id: [0x11; 16],
        session_id: [0xa2; 16],
    });
    assert_eq!(
        TenantLoopRunner::from_config(&config),
        Err(ConfigError::DuplicateTenant { line: 0 })
    );
}

#[test]
fn run_round_processes_tenants_sequentially_in_config_order() {
    let Ok(config) = sample_config() else {
        return;
    };
    let Ok(mut runner) = TenantLoopRunner::from_config(&config) else {
        return;
    };

    let mut seen = Vec::new();
    let result = runner.run_round(|session, worker_id| {
        assert_eq!(worker_id, "worker-01");
        seen.push((session.tenant_id, session.session_id));
        Ok(empty_report(usize::from(session.tenant_id[0])))
    });

    assert_eq!(
        seen,
        vec![
            ([0x11; 16], [0xa1; 16]),
            ([0x22; 16], [0xb2; 16]),
            ([0x33; 16], [0xc3; 16]),
        ]
    );
    assert_eq!(
        result,
        Ok(RoundReport {
            processed: vec![
                TenantBatchOutcome {
                    tenant_id: [0x11; 16],
                    report: empty_report(0x11),
                },
                TenantBatchOutcome {
                    tenant_id: [0x22; 16],
                    report: empty_report(0x22),
                },
                TenantBatchOutcome {
                    tenant_id: [0x33; 16],
                    report: empty_report(0x33),
                },
            ],
            evicted: Vec::new(),
        })
    );
    assert_eq!(runner.active_count(), 3);
}

#[test]
fn evictable_errors_remove_only_failing_tenant_and_never_retry_in_later_rounds() {
    assert!(is_tenant_evictable(&WorkerError::SessionNotActive));
    assert!(is_tenant_evictable(&WorkerError::SessionTenantMismatch));
    assert!(is_tenant_evictable(&WorkerError::InvalidWorkerId));

    let Ok(config) = sample_config() else {
        return;
    };
    let Ok(mut runner) = TenantLoopRunner::from_config(&config) else {
        return;
    };

    let round1 = runner.run_round(|session, _| match session.tenant_id[0] {
        0x11 => Err(WorkerError::SessionNotActive),
        0x22 => Err(WorkerError::SessionTenantMismatch),
        _ => Ok(empty_report(1)),
    });

    assert_eq!(
        round1,
        Ok(RoundReport {
            processed: vec![TenantBatchOutcome {
                tenant_id: [0x33; 16],
                report: empty_report(1),
            }],
            evicted: vec![
                TenantEviction {
                    tenant_id: [0x11; 16],
                    session_id: [0xa1; 16],
                    error: WorkerError::SessionNotActive,
                },
                TenantEviction {
                    tenant_id: [0x22; 16],
                    session_id: [0xb2; 16],
                    error: WorkerError::SessionTenantMismatch,
                },
            ],
        })
    );
    assert_eq!(runner.active_count(), 1);

    let mut round2_seen = Vec::new();
    let round2 = runner.run_round(|session, _| {
        round2_seen.push(session.tenant_id);
        Ok(empty_report(2))
    });
    assert_eq!(round2_seen, vec![[0x33; 16]]);
    assert!(round2.is_ok());
}

#[test]
fn non_evictable_errors_halt_round_immediately_without_running_remaining_tenants() {
    let non_evictable = [
        WorkerError::DatabaseUnavailable,
        WorkerError::DatabasePermissionDenied,
        WorkerError::ClockUnavailable,
        WorkerError::DatabaseOther {
            sqlstate: "40001".to_owned(),
        },
        WorkerError::InvalidDatabaseValue,
        WorkerError::SealSignerUnavailable,
        WorkerError::OwnerKeyUnavailable,
        WorkerError::AdmissionInconsistent,
        WorkerError::ReprocessDepthExceeded,
        WorkerError::RejectLogFailed,
    ];

    for fatal_err in non_evictable {
        assert!(!is_tenant_evictable(&fatal_err));

        let Ok(config) = sample_config() else {
            return;
        };
        let Ok(mut runner) = TenantLoopRunner::from_config(&config) else {
            return;
        };

        let mut called = Vec::new();
        let outcome = runner.run_round(|session, _| {
            called.push(session.tenant_id);
            if session.tenant_id == [0x22; 16] {
                Err(fatal_err.clone())
            } else {
                Ok(empty_report(0))
            }
        });

        assert_eq!(called, vec![[0x11; 16], [0x22; 16]]);
        assert_eq!(
            outcome,
            Err(LoopStopError::Fatal {
                tenant_id: [0x22; 16],
                error: fatal_err,
            })
        );
    }
}

#[test]
fn run_once_returns_ok_when_no_tenant_evicted_and_err_when_any_evicted() {
    let Ok(config) = sample_config() else {
        return;
    };

    let Ok(mut healthy_runner) = TenantLoopRunner::from_config(&config) else {
        return;
    };
    let ok_res = healthy_runner.run_once(|_, _| Ok(empty_report(0)));
    assert!(ok_res.is_ok());

    let Ok(mut partial_runner) = TenantLoopRunner::from_config(&config) else {
        return;
    };
    let err_res = partial_runner.run_once(|session, _| {
        if session.tenant_id == [0x22; 16] {
            Err(WorkerError::InvalidWorkerId)
        } else {
            Ok(empty_report(1))
        }
    });
    assert!(matches!(
        err_res,
        Err(LoopStopError::EvictedInOnceMode { .. })
    ));
}

#[test]
fn run_loop_sleeps_poll_interval_observes_rounds_and_stops_when_all_tenants_evicted() {
    let cfg_res = sample_config();
    assert!(cfg_res.is_ok());
    let Ok(config) = cfg_res else {
        return;
    };
    let runner_res = TenantLoopRunner::from_config(&config);
    assert!(runner_res.is_ok());
    let Ok(mut runner) = runner_res else {
        return;
    };

    let round_num = std::cell::Cell::new(1usize);
    let mut observed_evictions = Vec::new();
    let mut sleeps = Vec::new();

    let stop = runner.run_loop(
        |session, _| match (round_num.get(), session.tenant_id[0]) {
            (1, 0x11) => Err(WorkerError::SessionNotActive),
            (2, 0x22) => Err(WorkerError::SessionTenantMismatch),
            (2, 0x33) => Err(WorkerError::InvalidWorkerId),
            _ => Ok(empty_report(0)),
        },
        |round| {
            observed_evictions.push(round.evicted.len());
            round_num.set(round_num.get().saturating_add(1));
            Ok(())
        },
        |duration| {
            sleeps.push(duration);
        },
    );

    assert_eq!(observed_evictions, vec![1, 2]);
    assert_eq!(sleeps, vec![Duration::from_millis(POLL_INTERVAL_MS)]);
    assert_eq!(runner.active_count(), 0);
    assert!(matches!(stop, LoopStopError::AllTenantsEvicted { .. }));
}

#[test]
fn loop_stop_error_display_is_neutral_indonesian() {
    let fatal_msg = LoopStopError::Fatal {
        tenant_id: [0x11; 16],
        error: WorkerError::DatabaseUnavailable,
    }
    .to_string();
    assert!(fatal_msg.contains("Proses dihentikan"));

    let once_msg = LoopStopError::EvictedInOnceMode {
        round: RoundReport {
            processed: Vec::new(),
            evicted: vec![TenantEviction {
                tenant_id: [0x11; 16],
                session_id: [0xa1; 16],
                error: WorkerError::SessionNotActive,
            }],
        },
    }
    .to_string();
    assert!(once_msg.contains("dikeluarkan"));

    let all_msg = LoopStopError::AllTenantsEvicted {
        last_round: RoundReport {
            processed: Vec::new(),
            evicted: Vec::new(),
        },
    }
    .to_string();
    assert!(all_msg.contains("Semua tenant"));
}

#[test]
fn build_type_registry_registers_all_five_3f_types_with_exact_policies() {
    let Ok(config) = sample_config() else {
        return;
    };
    let Ok(registry) = build_type_registry(&config) else {
        return;
    };
    let actor = ActorId::from_bytes([0xaa; 16]);
    let cases = [
        (
            EVENT_TYPE_CUSTOMER_CREDIT_POLICY_UPSERT,
            true,
            TimePolicy::StrictLww,
            JournalPolicy::Forbidden,
        ),
        (
            EVENT_TYPE_CUSTOMER_DEPOSIT_IN,
            false,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            EVENT_TYPE_DEBT_SETTLEMENT,
            false,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            EVENT_TYPE_AP_SETTLEMENT,
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            EVENT_TYPE_AR_AP_ADJUSTMENT,
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
    ];
    for (event_type, step_up, time_pol, journal_pol) in cases {
        let v1 = PayloadView {
            schema: 1,
            event_type,
            actor_id: actor,
        };
        let v2 = PayloadView {
            schema: 2,
            event_type,
            actor_id: actor,
        };
        assert_eq!(check_known_type(&v1, &registry), Ok(()));
        assert_eq!(
            check_known_type(&v2, &registry),
            Err(RejectCode::UnknownType)
        );
        assert_eq!(registry.requires_step_up(event_type), step_up);
        assert_eq!(registry.time_policy(event_type), time_pol);
        assert_eq!(registry.journal_policy(event_type), journal_pol);
    }
}

#[test]
fn build_type_registry_registers_all_three_3h_types_with_exact_policies(
) -> Result<(), Box<dyn std::error::Error>> {
    use atago_core::cbor::{encode, CborValue};
    use atago_core::constants::{KEY_ACTOR_ID, KEY_BODY, KEY_SCHEMA, KEY_TYPE};
    use atago_core::container_deposit_refund::EVENT_TYPE_CONTAINER_DEPOSIT_REFUND;
    use atago_core::container_loan_return::EVENT_TYPE_CONTAINER_LOAN_RETURN;
    use atago_core::payload_shape::decode_payload;
    use atago_core::supplier_container_exchange::EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE;
    use atago_core::type_registry::{check_known_type, JournalPolicy, TimePolicy};

    let config = sample_config().map_err(|e| format!("{e:?}"))?;
    let registry = build_type_registry(&config).map_err(|e| format!("{e:?}"))?;
    let actor = [0xaa_u8; 16];
    let cases = [
        (
            EVENT_TYPE_CONTAINER_LOAN_RETURN,
            false,
            TimePolicy::OfflinePos,
            JournalPolicy::Forbidden,
        ),
        (
            EVENT_TYPE_CONTAINER_DEPOSIT_REFUND,
            true,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
        (
            EVENT_TYPE_SUPPLIER_CONTAINER_EXCHANGE,
            false,
            TimePolicy::OfflinePos,
            JournalPolicy::Required,
        ),
    ];
    for (event_type, step_up, time_policy, journal_policy) in cases {
        let payload_v1 = encode(&CborValue::Map(vec![
            (
                KEY_BODY,
                CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(&actor))]),
            ),
            (KEY_SCHEMA, CborValue::Uint(1)),
            (KEY_TYPE, CborValue::Text(event_type)),
        ]))
        .map_err(|e| format!("{e:?}"))?;
        let (_root, view_v1) = decode_payload(&payload_v1).map_err(|e| format!("{e:?}"))?;
        assert_eq!(check_known_type(&view_v1, &registry), Ok(()));

        let payload_v2 = encode(&CborValue::Map(vec![
            (
                KEY_BODY,
                CborValue::Map(vec![(KEY_ACTOR_ID, CborValue::Bytes(&actor))]),
            ),
            (KEY_SCHEMA, CborValue::Uint(2)),
            (KEY_TYPE, CborValue::Text(event_type)),
        ]))
        .map_err(|e| format!("{e:?}"))?;
        let (_root2, view_v2) = decode_payload(&payload_v2).map_err(|e| format!("{e:?}"))?;
        assert!(check_known_type(&view_v2, &registry).is_err());

        assert_eq!(registry.requires_step_up(event_type), step_up);
        assert_eq!(registry.time_policy(event_type), time_policy);
        assert_eq!(registry.journal_policy(event_type), journal_policy);
    }
    Ok(())
}

#[test]
fn build_type_registry_registers_digital_payment_settled_with_exact_policies(
) -> Result<(), Box<dyn std::error::Error>> {
    use atago_core::digital_payment_common::EVENT_TYPE_DIGITAL_PAYMENT_SETTLED;

    let config = sample_config().map_err(|e| format!("{e:?}"))?;
    let registry = build_type_registry(&config).map_err(|e| format!("{e:?}"))?;
    let view = |schema| PayloadView {
        schema,
        event_type: EVENT_TYPE_DIGITAL_PAYMENT_SETTLED,
        actor_id: ActorId::from_bytes([0xaa; 16]),
    };
    assert_eq!(check_known_type(&view(1), &registry), Ok(()));
    assert_eq!(
        check_known_type(&view(2), &registry),
        Err(RejectCode::UnknownType)
    );
    assert!(!registry.requires_step_up(EVENT_TYPE_DIGITAL_PAYMENT_SETTLED));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_DIGITAL_PAYMENT_SETTLED),
        TimePolicy::StrictLww
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_DIGITAL_PAYMENT_SETTLED),
        JournalPolicy::Required
    );
    Ok(())
}

#[test]
fn build_type_registry_registers_all_four_ppob_types_with_exact_policies(
) -> Result<(), Box<dyn std::error::Error>> {
    use atago_core::ppob_common::{
        EVENT_TYPE_PPOB_DEPOSIT_TOPUP, EVENT_TYPE_PPOB_REFUND, EVENT_TYPE_PPOB_SALE,
        EVENT_TYPE_PPOB_SETTLED,
    };

    let config = sample_config().map_err(|e| format!("{e:?}"))?;
    let registry = build_type_registry(&config).map_err(|e| format!("{e:?}"))?;
    let cases = [
        (EVENT_TYPE_PPOB_DEPOSIT_TOPUP, true),
        (EVENT_TYPE_PPOB_SALE, false),
        (EVENT_TYPE_PPOB_SETTLED, false),
        (EVENT_TYPE_PPOB_REFUND, true),
    ];
    for (event_type, step_up) in cases {
        let view = |schema| PayloadView {
            schema,
            event_type,
            actor_id: ActorId::from_bytes([0xaa; 16]),
        };
        assert_eq!(check_known_type(&view(1), &registry), Ok(()));
        assert_eq!(
            check_known_type(&view(2), &registry),
            Err(RejectCode::UnknownType)
        );
        assert_eq!(registry.requires_step_up(event_type), step_up);
        assert_eq!(registry.time_policy(event_type), TimePolicy::StrictLww);
        assert_eq!(registry.journal_policy(event_type), JournalPolicy::Required);
    }
    Ok(())
}

#[test]
fn build_type_registry_registers_quick_sku_create_with_offline_zero_hpp_policies(
) -> Result<(), Box<dyn std::error::Error>> {
    use atago_core::quick_sku_create::EVENT_TYPE_QUICK_SKU_CREATE;

    let mut config = sample_config().map_err(|e| format!("{e:?}"))?;
    config.event_types.push(EventTypeEntry {
        name: "catalog_item_upsert".to_owned(),
        schemas: vec![1],
        step_up: false,
    });
    config
        .event_time_policies
        .insert("catalog_item_upsert".to_owned(), TimePolicy::StrictLww);
    let registry = build_type_registry(&config).map_err(|e| format!("{e:?}"))?;
    let view = |schema| PayloadView {
        schema,
        event_type: EVENT_TYPE_QUICK_SKU_CREATE,
        actor_id: ActorId::from_bytes([0xaa; 16]),
    };
    assert_eq!(check_known_type(&view(1), &registry), Ok(()));
    assert_eq!(
        check_known_type(&view(2), &registry),
        Err(RejectCode::UnknownType)
    );
    assert!(!registry.requires_step_up(EVENT_TYPE_QUICK_SKU_CREATE));
    assert_eq!(
        registry.time_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        TimePolicy::OfflinePos
    );
    assert_eq!(
        registry.journal_policy(EVENT_TYPE_QUICK_SKU_CREATE),
        JournalPolicy::Forbidden
    );
    assert_eq!(
        registry.time_policy("catalog_item_upsert"),
        TimePolicy::StrictLww
    );
    Ok(())
}
