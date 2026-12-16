//! End-to-end PostgreSQL tests for `tender_saga_takeover` projection & anti-reversal guard
//! (Fase 12B-4 gamma4; errata E-258). Executed via `scripts/test_db_projector.sh`.
#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented,
    clippy::float_arithmetic,
    clippy::indexing_slicing,
    clippy::fallible_impl_from
)]

use atago_core::cbor::{encode, CborValue};
use atago_core::constants::{
    KEY_ACTOR_ID, KEY_BODY, KEY_ENTRIES, KEY_EXT, KEY_REVERSAL_OF, KEY_SCHEMA, KEY_TYPE,
};
use atago_core::ext_step_up::{StepUpEvidence, StepUpReasonCode};
use atago_core::ids::{ActorId, ItemId, LocationId};
use atago_core::sale_pricing::{RoundingDirection, TaxMode};
use atago_core::sale_v2::PriceBookCode;
use atago_core::tender_saga_takeover::{
    compute_bill_snapshot_digest, encode_tender_saga_takeover, BillSnapshotInput,
    BillSnapshotLineInput, TenderSagaTakeoverOutcome, TenderSagaTakeoverSpec,
    EVENT_TYPE_TENDER_SAGA_TAKEOVER, EXT_NS_TENDER_SAGA,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const BASE_US: i64 = 1_798_600_000_000_000;

fn id(scope: u8, tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x4b, 0x44, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, scope, 0x00, tag, n,
    ]
}

fn connect_su() -> Result<Client, Box<dyn std::error::Error>> {
    let url = std::env::var("ATAGO_TEST_DATABASE_URL")
        .map_err(|_| "ATAGO_TEST_DATABASE_URL tidak disetel; jalankan test_db_projector.sh")?;
    Ok(url.parse::<Config>()?.connect(NoTls)?)
}

fn connect_as(role: &str) -> Result<Client, Box<dyn std::error::Error>> {
    let mut client = connect_su()?;
    client.batch_execute(&format!("SET ROLE {role};"))?;
    Ok(client)
}

struct TestTenant {
    id: Bytes16,
    device: Bytes16,
    session: Bytes16,
    seq: u8,
    last_hash: [u8; 32],
}

fn seed_tenant(su: &mut Client, scope: u8) -> Result<TestTenant, Box<dyn std::error::Error>> {
    let tenant_id = id(scope, 0x10, 1);
    let device_id = id(scope, 0x20, 1);
    let actor_id = id(scope, 0x30, 1);
    let session_id = id(scope, 0x40, 1);
    let (tb, db, ab, sb): (&[u8], &[u8], &[u8], &[u8]) =
        (&tenant_id, &device_id, &actor_id, &session_id);
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Takeover {scope}");
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)",
        &[&tb, &name],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active)
         VALUES ('seal-takeover-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, mldsa65_pub, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, $4, now() + interval '1 day')",
        &[&tb, &db, &pub32, &vec![0x22u8; 1952]],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')
         ON CONFLICT DO NOTHING",
        &[&tb, &ab, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
             encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 'WORKER',
             now() + interval '1 hour')",
        &[&sb, &tb, &db, &ab],
    )?;
    Ok(TestTenant {
        id: tenant_id,
        device: device_id,
        session: session_id,
        seq: 0,
        last_hash: [0u8; 32],
    })
}

fn append_ledger_event(
    su: &mut Client,
    tn: &mut TestTenant,
    event_id: &Bytes16,
    _event_type: &str,
    journal_policy: &str,
    payload: &[u8],
) -> TestResult {
    tn.seq = tn.seq.saturating_add(1);
    let mut next_hash = [0u8; 32];
    next_hash[0] = tn.seq;
    next_hash[31] = tn.id[12];
    let (tb, db, eb): (&[u8], &[u8], &[u8]) = (&tn.id, &tn.device, event_id);
    let prev_slice: &[u8] = &tn.last_hash;
    let next_slice: &[u8] = &next_hash;
    let sig64 = vec![0x33u8; 64];
    let occurred_at = BASE_US + i64::from(tn.seq) * 1_000_000;
    su.execute(
        "INSERT INTO atago.append_only_ledger (
             tenant_id, event_id, device_id, prev_event_hash, event_hash,
             occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
         ) VALUES (
             encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
             encode($3::bytea, 'hex')::uuid, $4, $5,
             $6, $7, NULL, 'seal-takeover-test', $8, $9
         )",
        &[
            &tb,
            &eb,
            &db,
            &prev_slice,
            &next_slice,
            &occurred_at,
            &payload,
            &sig64,
            &journal_policy,
        ],
    )?;
    tn.last_hash = next_hash;
    Ok(())
}

fn valid_takeover_payload() -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let digest = compute_bill_snapshot_digest(&BillSnapshotInput {
        location_id: id(1, 0x70, 1),
        price_book_code: PriceBookCode::WalkIn,
        customer_id: None,
        order_label: String::new(),
        tax_mode: TaxMode::None,
        service_charge_bps: 0,
        service_charge_minor: 0,
        tax_bps: 0,
        tax_minor: 0,
        manual_discount_minor: 0,
        rounding_direction: RoundingDirection::None,
        rounding_minor: 0,
        container_sales_minor: 0,
        container_deposit_minor: 0,
        net_payable_minor: 50_000,
        lines: vec![BillSnapshotLineInput {
            item_id: ItemId::from_bytes(id(1, 0x80, 1)),
            uom_code: "PCS".to_owned(),
            qty_scaled: 10_000,
            base_qty_scaled: 10_000,
            unit_price_minor: 50_000,
            line_subtotal_minor: 50_000,
            line_discount_minor: 0,
            line_net_minor: 50_000,
            serial_numbers: Vec::new(),
        }],
        containers: Vec::new(),
    })?;
    Ok(encode_tender_saga_takeover(&TenderSagaTakeoverSpec {
        actor_id: ActorId::from_bytes(id(1, 0x30, 2)),
        saga_id: id(1, 0x55, 1),
        location_id: LocationId::from_bytes(id(1, 0x70, 1)),
        from_actor_id: ActorId::from_bytes(id(1, 0x30, 1)),
        bill_snapshot_digest: digest,
        net_payable_minor: 50_000,
        captured_total_minor: 25_000,
        captured_external_legs_count: 1,
        outcome: TenderSagaTakeoverOutcome::ClaimedForCompletion,
        note: "Ambil alih shift".to_owned(),
        step_up: StepUpEvidence {
            reason_code: StepUpReasonCode::TenderSagaTakeover,
            threshold_value: 0,
            observed_value: 25_000,
        },
    })?)
}

#[test]
#[ignore]
fn projector_accepts_valid_takeover_and_rejects_malformed_and_general_reversal() -> TestResult {
    let mut su = connect_su()?;
    let mut proj = connect_as("atago_projector")?;

    // Tenant 1: valid takeover -> recorded in projected_events, idempotent on re-run,
    // and cannot be reversed by general_reversal.
    let mut t1 = seed_tenant(&mut su, 1)?;
    let ev1 = id(1, 0xe1, 1);
    let payload = valid_takeover_payload()?;
    append_ledger_event(
        &mut su,
        &mut t1,
        &ev1,
        EVENT_TYPE_TENDER_SAGA_TAKEOVER,
        "FORBIDDEN",
        &payload,
    )?;

    let rep1 = run_projection_batch(
        &mut proj,
        &t1.session,
        &t1.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    )?;
    assert_eq!(rep1.events_skipped_or_ignored, 1);
    let (tb1, eb1): (&[u8], &[u8]) = (&t1.id, &ev1);
    let status: String = su
        .query_one(
            "SELECT status FROM atago.projected_events
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND event_id = encode($2::bytea, 'hex')::uuid",
            &[&tb1, &eb1],
        )?
        .get(0);
    assert_eq!(status, "ACTIVE");

    // Attempt general_reversal targeting `tender_saga_takeover` -> rejected.
    let ev2 = id(1, 0xe1, 2);
    let rev_payload = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text("general_reversal")),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&id(1, 0x30, 2))),
                (KEY_REVERSAL_OF, CborValue::Bytes(&ev1)),
                (
                    KEY_ENTRIES,
                    CborValue::MapList(vec![
                        vec![
                            ("account_code", CborValue::Text("CASH_DRAWER")),
                            ("amount_minor", CborValue::Uint(100)),
                            ("direction", CborValue::Text("DEBIT")),
                            ("entry_id", CborValue::Bytes(&id(1, 0x99, 1))),
                        ],
                        vec![
                            ("account_code", CborValue::Text("SALES")),
                            ("amount_minor", CborValue::Uint(100)),
                            ("direction", CborValue::Text("CREDIT")),
                            ("entry_id", CborValue::Bytes(&id(1, 0x99, 2))),
                        ],
                    ]),
                ),
            ]),
        ),
    ]))?;
    {
        let mut tx = su.transaction()?;
        t1.seq = t1.seq.saturating_add(1);
        let mut next_hash = [0u8; 32];
        next_hash[0] = t1.seq;
        next_hash[31] = t1.id[12];
        let (tb, db, eb): (&[u8], &[u8], &[u8]) = (&t1.id, &t1.device, &ev2);
        let prev_slice: &[u8] = &t1.last_hash;
        let next_slice: &[u8] = &next_hash;
        let sig64 = vec![0x33u8; 64];
        let occurred_at = BASE_US + i64::from(t1.seq) * 1_000_000;
        let payload_slice: &[u8] = &rev_payload;
        tx.execute(
            "INSERT INTO atago.append_only_ledger (
                 tenant_id, event_id, device_id, prev_event_hash, event_hash,
                 occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
             ) VALUES (
                 encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                 encode($3::bytea, 'hex')::uuid, $4, $5,
                 $6, $7, NULL, 'seal-takeover-test', $8, 'REQUIRED'
             )",
            &[
                &tb,
                &eb,
                &db,
                &prev_slice,
                &next_slice,
                &occurred_at,
                &payload_slice,
                &sig64,
            ],
        )?;
        let (e1, e2): (&[u8], &[u8]) = (&id(1, 0x99, 1), &id(1, 0x99, 2));
        tx.execute(
            "INSERT INTO atago.ledger_entries (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor)
             VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($3::bytea, 'hex')::uuid, 1, 'CASH_DRAWER', 'DEBIT', 100),
                    (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, 2, 'SALES', 'CREDIT', 100)",
            &[&tb, &eb, &e1, &e2],
        )?;
        tx.commit()?;
        t1.last_hash = next_hash;
    }
    let rev_err = run_projection_batch(
        &mut proj,
        &t1.session,
        &t1.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert_eq!(rev_err, Err(ProjectorError::InvalidReversalTarget));

    // Tenant 2: malformed inner CBOR on `tender_saga_takeover` -> rejected.
    let mut t2 = seed_tenant(&mut su, 2)?;
    let bad_ev = id(2, 0xe1, 1);
    let bad_payload = encode(&CborValue::Map(vec![
        (KEY_SCHEMA, CborValue::Uint(1)),
        (KEY_TYPE, CborValue::Text(EVENT_TYPE_TENDER_SAGA_TAKEOVER)),
        (
            KEY_BODY,
            CborValue::Map(vec![
                (KEY_ACTOR_ID, CborValue::Bytes(&id(2, 0x30, 1))),
                (
                    KEY_EXT,
                    CborValue::Map(vec![(EXT_NS_TENDER_SAGA, CborValue::Map(Vec::new()))]),
                ),
            ]),
        ),
    ]))?;
    append_ledger_event(
        &mut su,
        &mut t2,
        &bad_ev,
        EVENT_TYPE_TENDER_SAGA_TAKEOVER,
        "FORBIDDEN",
        &bad_payload,
    )?;
    let bad_err = run_projection_batch(
        &mut proj,
        &t2.session,
        &t2.id,
        DEFAULT_PROJECTION_BATCH_SIZE,
    );
    assert_eq!(bad_err, Err(ProjectorError::MalformedEventPayload));
    Ok(())
}
