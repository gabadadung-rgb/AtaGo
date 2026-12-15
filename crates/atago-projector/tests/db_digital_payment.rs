//! End-to-end PostgreSQL tests for `digital_payment_settled` projection (Fase 12B-4 beta;
//! RFC 12B-4 sections 4.2, 6.2, and 7.3). Executed via `scripts/test_db_projector.sh`.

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
use atago_core::constants::{QUARANTINE_TTL_MICROS, SALE_V2_SCHEMA_VERSION};
use atago_core::digital_payment::DigitalPaymentSettled;
use atago_core::digital_payment_common::{
    encode_digital_payment_payload, ClearingChannel, SettlementBankAccount, SettlementMode,
};
use atago_core::digital_payment_journal_match::{
    build_digital_payment_journal_rows, encode_digital_payment_settled,
    expected_digital_payment_journal_row_count,
};
use atago_core::ids::ActorId;
use atago_core::journal_rows::{JournalRow, JournalSide};
use atago_core::pos_m1::POS_M1_SCHEMA_VERSION;
use atago_core::sale_journal_match::{
    ACCOUNT_CLEARING_DIGITAL_PAYMENT, ACCOUNT_CLEARING_EDC_DEBIT, ACCOUNT_SALES,
};
use atago_projector::checkpoint_v6_seal::{
    load_latest_epoch_checkpoint_v6, seal_projection_epoch_checkpoint_v6,
};
use atago_projector::error::ProjectorError;
use atago_projector::worker::{run_projection_batch, DEFAULT_PROJECTION_BATCH_SIZE};
use postgres::{Client, Config, NoTls};

type TestResult = Result<(), Box<dyn std::error::Error>>;
type Bytes16 = [u8; 16];

const LOW: Bytes16 = [0x11; 16];
const NIL: Bytes16 = [0; 16];
const BASE_US: i64 = 1_798_500_000_000_000;
const DAY_US: i64 = 86_400_000_000;
const UNIT: u64 = 10_000;

fn id(scope: u8, tag: u8, n: u8) -> Bytes16 {
    [
        0x01, 0x9a, 0x4b, 0x04, 0x00, 0x00, 0x70, 0x00, 0x80, 0x00, 0x00, 0x00, scope, 0x00, tag, n,
    ]
}

fn event_id(no: u8, ev: u8) -> Bytes16 {
    id(no, 0xe1, ev)
}

fn entry_id(no: u8, ev: u8, k: u8) -> Bytes16 {
    let mut out = id(no, 0x99, k);
    out[13] = ev;
    out
}

fn branch() -> Bytes16 {
    id(0, 0x70, 1)
}

struct Tenant {
    no: u8,
    id: Bytes16,
    device: Bytes16,
    session: Bytes16,
    owner_session: Bytes16,
    counter: u8,
    last_hash: [u8; 32],
}

struct Prepared {
    payload: Vec<u8>,
    rows: Vec<JournalRow>,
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

fn insert_session(su: &mut Client, tn: &Tenant, session: &Bytes16, role: &str) -> TestResult {
    let actor = id(tn.no, 0xa4, 1);
    let (sb, tb, db, ab): (&[u8], &[u8], &[u8], &[u8]) = (session, &tn.id, &tn.device, &actor);
    su.execute(
        "INSERT INTO atago.sessions (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
             encode($3::bytea, 'hex')::uuid, encode($4::bytea, 'hex')::uuid, $5,
             now() + interval '1 hour')",
        &[&sb, &tb, &db, &ab, &role],
    )?;
    Ok(())
}

fn seed_identity(su: &mut Client, tn: &Tenant) -> TestResult {
    let actor = id(tn.no, 0xa4, 1);
    let (tb, db, ab): (&[u8], &[u8], &[u8]) = (&tn.id, &tn.device, &actor);
    let pub32 = vec![0x11u8; 32];
    let name = format!("Warung Digital {}", tn.no);
    su.execute(
        "INSERT INTO atago.tenants (tenant_id, name) VALUES (encode($1::bytea, 'hex')::uuid, $2)",
        &[&tb, &name],
    )?;
    su.execute(
        "INSERT INTO atago.server_seal_keys (key_id, ed25519_pub, is_active)
         VALUES ('seal-proj-test', $1, true) ON CONFLICT DO NOTHING",
        &[&pub32],
    )?;
    su.execute(
        "INSERT INTO atago.tenant_devices (tenant_id, device_id, ed25519_pub, status, lease_expires_at)
         VALUES (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE',
             now() + interval '30 days')",
        &[&tb, &db, &pub32],
    )?;
    su.execute(
        "INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, status) VALUES
         (encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid, $3, 'ACTIVE')",
        &[&tb, &ab, &pub32],
    )?;
    Ok(())
}

fn setup(no: u8) -> Result<(Client, Tenant, Client), Box<dyn std::error::Error>> {
    let mut su = connect_su()?;
    let tn = Tenant {
        no,
        id: id(no, 0x34, 1),
        device: id(no, 0xd4, 1),
        session: id(no, 0x54, 1),
        owner_session: id(no, 0x5a, 1),
        counter: 0,
        last_hash: [0u8; 32],
    };
    seed_identity(&mut su, &tn)?;
    insert_session(&mut su, &tn, &tn.session, "WORKER")?;
    insert_session(&mut su, &tn, &tn.owner_session, "OWNER")?;
    let proj = connect_as("atago_projector")?;
    Ok((su, tn, proj))
}

fn append(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    p: &Prepared,
    reversal_of: Option<Bytes16>,
) -> TestResult {
    tn.counter = tn.counter.saturating_add(1);
    let (no, counter) = (tn.no, tn.counter);
    let next: [u8; 32] = std::array::from_fn(|i| match i {
        0 => 0x4b,
        1 => no,
        _ => counter,
    });
    let prev = tn.last_hash;
    tn.last_hash = next;
    let event = event_id(no, ev);
    let occurred = BASE_US + i64::from(ev) * 10;
    let [tb, db, eb, pb, nb]: [&[u8]; 5] = [&tn.id, &tn.device, &event, &prev, &next];
    let rev: Option<&[u8]> = reversal_of.as_ref().map(|r| r.as_slice());
    let payload: &[u8] = &p.payload;
    let zero_sig = vec![0u8; 64];
    let mut tx = su.transaction()?;
    tx.execute(
        "INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
        ) VALUES (
            encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
            encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7,
            encode($9::bytea, 'hex')::uuid, 'seal-proj-test', $8, 'REQUIRED'
        )",
        &[
            &tb, &eb, &db, &pb, &nb, &occurred, &payload, &zero_sig, &rev,
        ],
    )?;
    for (idx, row) in p.rows.iter().enumerate() {
        let line_no = i32::try_from(idx)?;
        let entry: &[u8] = &row.entry_id;
        tx.execute(
            "INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                encode($1::bytea, 'hex')::uuid, encode($2::bytea, 'hex')::uuid,
                encode($3::bytea, 'hex')::uuid, $4, $5, $6, $7
            )",
            &[
                &tb,
                &eb,
                &entry,
                &line_no,
                &row.account_code,
                &row.side.label(),
                &row.amount_minor,
            ],
        )?;
    }
    tx.commit()?;
    Ok(())
}

fn project(proj: &mut Client, tn: &Tenant) -> Result<(), ProjectorError> {
    run_projection_batch(proj, &tn.session, &tn.id, DEFAULT_PROJECTION_BATCH_SIZE).map(|_| ())
}

// ------------------------------------------------------------------ payload builders

fn cbor_map<'a>(mut entries: Vec<(&'a str, CborValue<'a>)>) -> CborValue<'a> {
    entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    CborValue::Map(entries)
}

fn cbor_map_list<'a>(mut rows: Vec<Vec<(&'a str, CborValue<'a>)>>) -> CborValue<'a> {
    for row in &mut rows {
        row.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
    }
    CborValue::MapList(rows)
}

fn entry_list(rows: &[JournalRow]) -> CborValue<'_> {
    let list = rows
        .iter()
        .map(|r| {
            vec![
                ("entry_id", CborValue::Bytes(&r.entry_id)),
                ("account_code", CborValue::Text(&r.account_code)),
                ("direction", CborValue::Text(r.side.label())),
                (
                    "amount_minor",
                    CborValue::Uint(r.amount_minor.unsigned_abs()),
                ),
            ]
        })
        .collect();
    cbor_map_list(list)
}

fn pair(no: u8, ev: u8, debit: &str, credit: &str, amount: i64) -> Vec<JournalRow> {
    let row = |k: u8, account: &str, side: JournalSide| JournalRow {
        entry_id: entry_id(no, ev, k),
        account_code: account.to_owned(),
        side,
        amount_minor: amount,
    };
    vec![
        row(1, debit, JournalSide::Debit),
        row(2, credit, JournalSide::Credit),
    ]
}

fn spec(
    channel: ClearingChannel,
    bank: SettlementBankAccount,
    mode: SettlementMode,
    reference: &str,
    gross: u64,
    mdr: u64,
    intent: Option<Bytes16>,
) -> DigitalPaymentSettled {
    DigitalPaymentSettled {
        location_id: branch(),
        clearing_channel: channel,
        settlement_bank_account: bank,
        settlement_mode: mode,
        external_ref: reference.to_owned(),
        gross_minor: gross,
        mdr_fee_minor: mdr,
        net_settled_minor: gross - mdr,
        intent_id: intent,
        note: String::new(),
    }
}

fn edc_spec(reference: &str, gross: u64) -> DigitalPaymentSettled {
    spec(
        ClearingChannel::EdcDebit,
        SettlementBankAccount::BankTransfer,
        SettlementMode::ClearingSettlement,
        reference,
        gross,
        0,
        None,
    )
}

fn settlement(
    no: u8,
    ev: u8,
    s: &DigitalPaymentSettled,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let count = expected_digital_payment_journal_row_count(s).map_err(|e| format!("{e:?}"))?;
    let mut ids = Vec::with_capacity(count);
    for k in 1..=count {
        ids.push(entry_id(no, ev, u8::try_from(k)?));
    }
    let rows = build_digital_payment_journal_rows(s, &ids).map_err(|e| format!("{e:?}"))?;
    let payload = encode_digital_payment_settled(LOW, s, &ids).map_err(|e| format!("{e:?}"))?;
    Ok(Prepared { payload, rows })
}

fn append_settlement(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    s: &DigitalPaymentSettled,
) -> TestResult {
    let prepared = settlement(tn.no, ev, s)?;
    append(su, tn, ev, &prepared, None)
}

/// Hand-built EDC settlement that bypasses the official builder's validation.
fn raw_edc_settlement(
    location: &Bytes16,
    gross: u64,
    rows: Vec<JournalRow>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let inner = cbor_map(vec![
        ("location_id", CborValue::Bytes(location)),
        ("clearing_channel", CborValue::Text("EDC_DEBIT")),
        ("settlement_bank_account", CborValue::Text("BANK_TRANSFER")),
        ("settlement_mode", CborValue::Text("CLEARING_SETTLEMENT")),
        ("external_ref", CborValue::Text("RAW-1")),
        ("gross_minor", CborValue::Uint(gross)),
        ("mdr_fee_minor", CborValue::Uint(0)),
        ("net_settled_minor", CborValue::Uint(gross)),
        ("note", CborValue::Text("")),
    ]);
    let payload = encode_digital_payment_payload(&ActorId::from_bytes(LOW), inner, &rows)
        .map_err(|e| format!("{e:?}"))?;
    Ok(Prepared { payload, rows })
}

fn sale(
    no: u8,
    ev: u8,
    method: &str,
    account: &str,
    amount: u64,
    reference: &str,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let (intent, location, item) = (id(no, 0x61, ev), branch(), id(no, 0x50, 1));
    let rows = pair(no, ev, account, ACCOUNT_SALES, i64::try_from(amount)?);
    let line = vec![
        ("item_id", CborValue::Bytes(&item)),
        ("uom_code", CborValue::Text("PCS")),
        ("qty_scaled", CborValue::Uint(UNIT)),
        ("base_qty_scaled", CborValue::Uint(UNIT)),
        ("unit_price_minor", CborValue::Uint(amount)),
        ("line_subtotal_minor", CborValue::Uint(amount)),
        ("line_discount_minor", CborValue::Uint(0)),
        ("line_net_minor", CborValue::Uint(amount)),
        ("serial_numbers", CborValue::TextList(Vec::new())),
    ];
    let leg = vec![
        ("method_code", CborValue::Text(method)),
        ("amount_minor", CborValue::Uint(amount)),
        ("external_ref", CborValue::Text(reference)),
    ];
    let pack = cbor_map(vec![
        ("client_intent_id", CborValue::Bytes(&intent)),
        ("location_id", CborValue::Bytes(&location)),
        ("receipt_seq", CborValue::Uint(1)),
        ("order_label", CborValue::Text("")),
        ("policy_epoch", CborValue::Uint(1)),
        ("price_book_code", CborValue::Text("WALK_IN")),
        ("tax_mode", CborValue::Text("NONE")),
        ("service_charge_bps", CborValue::Uint(0)),
        ("service_charge_minor", CborValue::Uint(0)),
        ("tax_bps", CborValue::Uint(0)),
        ("tax_minor", CborValue::Uint(0)),
        ("lines", cbor_map_list(vec![line])),
        ("manual_discount_minor", CborValue::Uint(0)),
        ("rounding_direction", CborValue::Text("NONE")),
        ("rounding_minor", CborValue::Uint(0)),
        ("payment_legs", cbor_map_list(vec![leg])),
    ]);
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("ext", cbor_map(vec![("sembako_pack", pack)])),
        ("entries", entry_list(&rows)),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(SALE_V2_SCHEMA_VERSION)),
        ("type", CborValue::Text("sale")),
        ("body", body),
    ]);
    let payload = encode(&root).map_err(|e| format!("{e:?}"))?;
    Ok(Prepared {
        payload,
        rows: rows.clone(),
    })
}

fn reversing(
    event_type: &str,
    parent: &Bytes16,
    rows: Vec<JournalRow>,
) -> Result<Prepared, Box<dyn std::error::Error>> {
    let body = cbor_map(vec![
        ("actor_id", CborValue::Bytes(&LOW)),
        ("reversal_of", CborValue::Bytes(parent)),
        ("entries", entry_list(&rows)),
    ]);
    let root = cbor_map(vec![
        ("schema", CborValue::Uint(POS_M1_SCHEMA_VERSION)),
        ("type", CborValue::Text(event_type)),
        ("body", body),
    ]);
    let payload = encode(&root).map_err(|e| format!("{e:?}"))?;
    Ok(Prepared {
        payload,
        rows: rows.clone(),
    })
}

fn append_sale_reversal(
    su: &mut Client,
    tn: &mut Tenant,
    ev: u8,
    parent_ev: u8,
    account: &str,
    amount: i64,
) -> TestResult {
    let parent = event_id(tn.no, parent_ev);
    let rows = pair(tn.no, ev, ACCOUNT_SALES, account, amount);
    let prepared = reversing("sale_reversal", &parent, rows)?;
    append(su, tn, ev, &prepared, Some(parent))
}

// ------------------------------------------------------------------------- readers

fn text(su: &mut Client, tn: &Tenant, sql: &str) -> Result<String, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    Ok(su.query_one(sql, &[&tb])?.try_get(0)?)
}

fn flags(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    text(
        su,
        tn,
        "SELECT COALESCE(string_agg(external_ref || ':' || clearing_channel || ':' ||
             needs_review::text, ',' ORDER BY event_id), '')
         FROM atago.digital_payment_settlements
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
    )
}

fn count(su: &mut Client, tn: &Tenant, table: &str) -> Result<i64, Box<dyn std::error::Error>> {
    let tb: &[u8] = &tn.id;
    let sql = format!(
        "SELECT count(*) FROM atago.{table} WHERE tenant_id = encode($1::bytea, 'hex')::uuid"
    );
    Ok(su.query_one(sql.as_str(), &[&tb])?.try_get(0)?)
}

fn branch_rollups(su: &mut Client, tn: &Tenant) -> Result<String, Box<dyn std::error::Error>> {
    let (tb, loc) = (tn.id, branch());
    let (tb, loc): (&[u8], &[u8]) = (&tb, &loc);
    let row = su.query_one(
        "SELECT COALESCE(string_agg(account_code || ':' || debit_minor || ':' || credit_minor,
             ',' ORDER BY account_code COLLATE \"C\"), '')
         FROM atago.daily_account_rollups
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid
           AND location_id = encode($2::bytea, 'hex')::uuid",
        &[&tb, &loc],
    )?;
    Ok(row.try_get(0)?)
}

fn owner_visible(su_tn: &Tenant) -> Result<i64, Box<dyn std::error::Error>> {
    let mut owner = connect_as("atago_owner_reader")?;
    let mut tx = owner.transaction()?;
    let session: &[u8] = &su_tn.owner_session;
    tx.query_one(
        "SELECT set_config('app.current_session_id', encode($1::bytea, 'hex'), true)",
        &[&session],
    )?;
    let seen: i64 = tx
        .query_one(
            "SELECT count(*) FROM atago.digital_payment_settlements",
            &[],
        )?
        .try_get(0)?;
    tx.commit()?;
    Ok(seen)
}

fn expect_rejected_without_trace(
    su: &mut Client,
    tn: &Tenant,
    proj: &mut Client,
    expected: ProjectorError,
) -> TestResult {
    assert_eq!(project(proj, tn), Err(expected));
    assert_eq!(count(su, tn, "digital_payment_settlements")?, 0);
    assert_eq!(count(su, tn, "projected_events")?, 0);
    assert_eq!(count(su, tn, "daily_account_rollups")?, 0);
    Ok(())
}

// --------------------------------------------------------------------------- tests

fn append_all_three_modes(su: &mut Client, tn: &mut Tenant) -> TestResult {
    let qris = spec(
        ClearingChannel::QrisDynamic,
        SettlementBankAccount::BankQris,
        SettlementMode::ClearingSettlement,
        "QD-1",
        100_000,
        700,
        None,
    );
    let fixed = spec(
        ClearingChannel::QrisStatic,
        SettlementBankAccount::BankQris,
        SettlementMode::StaticMdrDeduction,
        "BATCH-S",
        200_000,
        1_400,
        None,
    );
    let orphan = spec(
        ClearingChannel::VirtualAccount,
        SettlementBankAccount::BankTransfer,
        SettlementMode::OrphanOverpayment,
        "VA-1",
        30_000,
        300,
        Some(id(tn.no, 0x1d, 1)),
    );
    append_settlement(su, tn, 1, &qris)?;
    append_settlement(su, tn, 2, &edc_spec("ED-1", 50_000))?;
    append_settlement(su, tn, 3, &fixed)?;
    append_settlement(su, tn, 4, &orphan)
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn settlements_project_all_modes_with_exact_branch_rollups() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(1)?;
    append_all_three_modes(&mut su, &mut tn)?;
    project(&mut proj, &tn)?;
    let expected_flags = "QD-1:QRIS_DYNAMIC:false,ED-1:EDC_DEBIT:false,\
                          BATCH-S:QRIS_STATIC:false,VA-1:VIRTUAL_ACCOUNT:true";
    let expected_rollups = "BANK_QRIS:99300:1400,BANK_TRANSFER:79700:0,\
                            CLEARING_DIGITAL_PAYMENT:0:100000,CLEARING_EDC_DEBIT:0:50000,\
                            CUSTOMER_OVERPAYMENT_LIABILITY:0:30000,PAYMENT_GATEWAY_FEE:2400:0";
    assert_eq!(flags(&mut su, &tn)?, expected_flags);
    assert_eq!(branch_rollups(&mut su, &tn)?, expected_rollups);
    // Replaying from the start must not double anything.
    let tb: &[u8] = &tn.id;
    su.execute(
        "UPDATE atago.projection_offsets SET last_ledger_seq = 0
         WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
        &[&tb],
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(branch_rollups(&mut su, &tn)?, expected_rollups);
    assert_eq!(count(&mut su, &tn, "digital_payment_settlements")?, 4);
    assert_eq!(count(&mut su, &tn, "projected_events")?, 4);
    assert_eq!(count(&mut su, &tn, "treasury_account_balances")?, 0);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn duplicate_reference_on_same_channel_flags_only_the_later_row() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(2)?;
    let credit = spec(
        ClearingChannel::EdcCredit,
        SettlementBankAccount::BankTransfer,
        SettlementMode::ClearingSettlement,
        "BATCH-1",
        10_000,
        0,
        None,
    );
    append_settlement(&mut su, &mut tn, 1, &edc_spec("BATCH-1", 10_000))?;
    append_settlement(&mut su, &mut tn, 2, &edc_spec("BATCH-1", 10_000))?;
    append_settlement(&mut su, &mut tn, 3, &credit)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flags(&mut su, &tn)?,
        "BATCH-1:EDC_DEBIT:false,BATCH-1:EDC_DEBIT:true,BATCH-1:EDC_CREDIT:false"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn disagreeing_journal_is_rejected_and_persists_nothing() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(3)?;
    let mut tampered = settlement(tn.no, 1, &edc_spec("ED-9", 1_000))?;
    for row in &mut tampered.rows {
        row.amount_minor += 1;
    }
    append(&mut su, &mut tn, 1, &tampered, None)?;
    expect_rejected_without_trace(
        &mut su,
        &tn,
        &mut proj,
        ProjectorError::JournalEntriesMismatch,
    )?;

    let (mut su, mut tn, mut proj) = setup(4)?;
    let rows = pair(tn.no, 1, "BANK_TRANSFER", ACCOUNT_CLEARING_EDC_DEBIT, 999);
    let wrong = raw_edc_settlement(&branch(), 1_000, rows)?;
    append(&mut su, &mut tn, 1, &wrong, None)?;
    expect_rejected_without_trace(
        &mut su,
        &tn,
        &mut proj,
        ProjectorError::JournalEntriesMismatch,
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn nil_location_is_rejected_fail_closed() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(5)?;
    let rows = pair(tn.no, 1, "BANK_TRANSFER", ACCOUNT_CLEARING_EDC_DEBIT, 1_000);
    let nil = raw_edc_settlement(&NIL, 1_000, rows)?;
    append(&mut su, &mut tn, 1, &nil, None)?;
    expect_rejected_without_trace(
        &mut su,
        &tn,
        &mut proj,
        ProjectorError::MalformedEventPayload,
    )
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn general_reversal_cannot_target_a_settlement() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(6)?;
    append_settlement(&mut su, &mut tn, 1, &edc_spec("ED-2", 1_000))?;
    project(&mut proj, &tn)?;
    let parent = event_id(tn.no, 1);
    let mirror = pair(tn.no, 2, ACCOUNT_CLEARING_EDC_DEBIT, "BANK_TRANSFER", 1_000);
    let reversal = reversing("general_reversal", &parent, mirror)?;
    append(&mut su, &mut tn, 2, &reversal, Some(parent))?;
    assert_eq!(
        project(&mut proj, &tn),
        Err(ProjectorError::InvalidReversalTarget)
    );
    assert_eq!(count(&mut su, &tn, "projected_events")?, 1);
    assert_eq!(count(&mut su, &tn, "digital_payment_settlements")?, 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn sale_reversal_after_settlement_is_flagged() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(7)?;
    let no = tn.no;
    let edc = sale(
        no,
        1,
        "EDC_DEBIT",
        ACCOUNT_CLEARING_EDC_DEBIT,
        40_000,
        "ACQ:111",
    )?;
    let qr = sale(
        no,
        2,
        "DIGITAL_CLEARING",
        ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        60_000,
        "INT-222",
    )?;
    let qr_paid = spec(
        ClearingChannel::QrisDynamic,
        SettlementBankAccount::BankQris,
        SettlementMode::ClearingSettlement,
        "INT-222",
        60_000,
        0,
        None,
    );
    append(&mut su, &mut tn, 1, &edc, None)?;
    append(&mut su, &mut tn, 2, &qr, None)?;
    append_settlement(&mut su, &mut tn, 3, &edc_spec("ACQ:111", 40_000))?;
    append_settlement(&mut su, &mut tn, 4, &qr_paid)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flags(&mut su, &tn)?,
        "ACQ:111:EDC_DEBIT:false,INT-222:QRIS_DYNAMIC:false"
    );
    append_sale_reversal(&mut su, &mut tn, 5, 1, ACCOUNT_CLEARING_EDC_DEBIT, 40_000)?;
    append_sale_reversal(
        &mut su,
        &mut tn,
        6,
        2,
        ACCOUNT_CLEARING_DIGITAL_PAYMENT,
        60_000,
    )?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flags(&mut su, &tn)?,
        "ACQ:111:EDC_DEBIT:true,INT-222:QRIS_DYNAMIC:true"
    );
    Ok(())
}

/// Documents the accepted limits (K4): only an exact reference that is already settled is flagged.
#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn early_reversal_and_batch_reference_are_not_flagged() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(8)?;
    let no = tn.no;
    let first = sale(
        no,
        1,
        "EDC_DEBIT",
        ACCOUNT_CLEARING_EDC_DEBIT,
        5_000,
        "ACQ:333",
    )?;
    let second = sale(
        no,
        4,
        "EDC_DEBIT",
        ACCOUNT_CLEARING_EDC_DEBIT,
        7_000,
        "ACQ:444",
    )?;
    append(&mut su, &mut tn, 1, &first, None)?;
    append_sale_reversal(&mut su, &mut tn, 2, 1, ACCOUNT_CLEARING_EDC_DEBIT, 5_000)?;
    append_settlement(&mut su, &mut tn, 3, &edc_spec("ACQ:333", 5_000))?;
    append(&mut su, &mut tn, 4, &second, None)?;
    append_settlement(&mut su, &mut tn, 5, &edc_spec("BATCH-9", 7_000))?;
    append_sale_reversal(&mut su, &mut tn, 6, 4, ACCOUNT_CLEARING_EDC_DEBIT, 7_000)?;
    project(&mut proj, &tn)?;
    assert_eq!(
        flags(&mut su, &tn)?,
        "ACQ:333:EDC_DEBIT:false,BATCH-9:EDC_DEBIT:false"
    );
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn settlements_are_isolated_per_tenant() -> TestResult {
    let (mut su, mut first, mut proj) = setup(9)?;
    let (_su2, mut second, _proj2) = setup(10)?;
    append_settlement(&mut su, &mut first, 1, &edc_spec("SAME-REF", 1_000))?;
    append_settlement(&mut su, &mut second, 1, &edc_spec("SAME-REF", 1_000))?;
    project(&mut proj, &first)?;
    project(&mut proj, &second)?;
    assert_eq!(flags(&mut su, &first)?, "SAME-REF:EDC_DEBIT:false");
    assert_eq!(flags(&mut su, &second)?, "SAME-REF:EDC_DEBIT:false");
    assert_eq!(owner_visible(&first)?, 1);
    assert_eq!(owner_visible(&second)?, 1);
    Ok(())
}

#[test]
#[ignore = "requires temporary PostgreSQL; run scripts/test_db_projector.sh"]
fn checkpoint_v6_seals_and_reloads_after_settlements() -> TestResult {
    let (mut su, mut tn, mut proj) = setup(11)?;
    append_all_three_modes(&mut su, &mut tn)?;
    project(&mut proj, &tn)?;
    let sealed_at = BASE_US + QUARANTINE_TTL_MICROS + 10_000_000;
    let sealed =
        seal_projection_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id, sealed_at, DAY_US)?
            .ok_or("checkpoint V6 seharusnya tersegel")?;
    let loaded = load_latest_epoch_checkpoint_v6(&mut proj, &tn.session, &tn.id)?;
    assert_eq!(loaded, Some(sealed));
    assert_eq!(count(&mut su, &tn, "digital_payment_settlements")?, 4);
    Ok(())
}
