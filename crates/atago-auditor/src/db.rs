//! PostgreSQL `atago_auditor` snapshot loader (read-only + FORCE RLS; SAD 7.5, ADR-0130).

use atago_core::constants::{ED25519_PUBKEY_LEN, ED25519_SIG_LEN, HASH_LEN, UUID_LEN};
use postgres::{Client, Config, NoTls, Row};

use crate::error::AuditorError;
use crate::session::{begin_auditor_readonly_tx, AuditorSession};
use crate::tls_config::{
    build_postgres_verify_full_connector_with_mtls, check_db_host_for_mode, validate_db_tls_params,
    DbSslMode, DbTlsCliParams, MtlsCrlParams, TlsConfigError,
};
use std::str::FromStr;

use atago_core::epoch_checkpoint::{
    EpochCheckpointItem, EpochCheckpointSale, EpochCheckpointSaleState,
};
use atago_core::ids::{EventId, ItemId};

use crate::verifier::{
    AuditActor, AuditChainHead, AuditDevice, AuditEpochCheckpoint, AuditExpirationRecord,
    AuditInboxRow, AuditInput, AuditJournalEntry, AuditLedgerRow, AuditParkedEvent,
    AuditParkedTimestamp, AuditSealKey, AuditWebAuthnCred, AuditWitness, DeviceKind,
    JournalPolicyKind, WitnessRole,
};

#[derive(Debug, Clone)]
pub struct DbConnectParams {
    pub host: String,
    pub port: u16,
    pub db_name: String,
    pub user: String,
    pub password: Option<String>,
    pub tls: DbTlsCliParams,
}

/// Connects to PostgreSQL enforcing `--db-ssl-mode` + host rules (`ADR-0103`).
pub fn connect_auditor_postgres(params: &DbConnectParams) -> Result<Client, AuditorError> {
    connect_auditor_postgres_with_mtls(params, &MtlsCrlParams::default())
}

/// Connects to PostgreSQL enforcing `--db-ssl-mode`, optional CRL, and optional mTLS identity.
pub fn connect_auditor_postgres_with_mtls(
    params: &DbConnectParams,
    mtls_crl: &MtlsCrlParams,
) -> Result<Client, AuditorError> {
    validate_db_tls_params(params.tls.mode, params.tls.root_cert.as_deref())
        .map_err(AuditorError::TlsConfig)?;
    check_db_host_for_mode(&params.host, params.tls.mode).map_err(AuditorError::TlsConfig)?;
    if params.tls.mode == DbSslMode::Disable
        && (mtls_crl.crl_path.is_some() || mtls_crl.client_identity.is_some())
    {
        return Err(AuditorError::TlsConfig(
            TlsConfigError::UnexpectedCrlOrClientIdentityWhenDisabled,
        ));
    }

    let mut cfg = Config::new();
    cfg.host(&params.host);
    cfg.port(params.port);
    cfg.dbname(&params.db_name);
    cfg.user(&params.user);
    if let Some(ref pw) = params.password {
        cfg.password(pw);
    }

    match params.tls.mode {
        DbSslMode::Disable => cfg.connect(NoTls).map_err(|e| AuditorError::DatabaseError {
            detail: e.to_string(),
        }),
        DbSslMode::VerifyFull => {
            let root_cert = params
                .tls
                .root_cert
                .as_deref()
                .ok_or(AuditorError::TlsConfig(
                    TlsConfigError::MissingDbSslRootCert,
                ))?;
            let connector = build_postgres_verify_full_connector_with_mtls(root_cert, mtls_crl)
                .map_err(AuditorError::TlsConfig)?;
            cfg.connect(connector)
                .map_err(|e| AuditorError::DatabaseError {
                    detail: e.to_string(),
                })
        }
    }
}

/// Loads an entire tenant audit snapshot under a `READ ONLY`, `FORCE RLS` transaction.
pub fn load_tenant_audit_snapshot(
    client: &mut Client,
    session: &AuditorSession,
) -> Result<AuditInput, AuditorError> {
    let mut verified_tx = begin_auditor_readonly_tx(client, session)?;
    let tenant_id = *verified_tx.tenant_id();
    let tenant_bytes: &[u8] = &tenant_id;
    let tx = verified_tx.transaction();

    let chain_head = tx
        .query_opt(
            "SELECT uuid_send(head_event_id), head_event_hash \
             FROM atago.tenant_chain_heads \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?
        .map(|row| -> Result<AuditChainHead, AuditorError> {
            Ok(AuditChainHead {
                head_event_id: row_fixed::<UUID_LEN>(&row, 0)?,
                head_event_hash: row_fixed::<HASH_LEN>(&row, 1)?,
            })
        })
        .transpose()?;

    let ledger_rows = tx
        .query(
            "SELECT seq, uuid_send(event_id), uuid_send(device_id), prev_event_hash, \
                    event_hash, occurred_at_us, payload, uuid_send(reversal_of), \
                    seal_key_id, seal_sig, journal_policy \
             FROM atago.append_only_ledger \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY seq ASC",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut ledger = Vec::with_capacity(ledger_rows.len());
    for row in &ledger_rows {
        let policy_str: String = row.try_get(10).map_err(db_err)?;
        ledger.push(AuditLedgerRow {
            seq: row.try_get(0).map_err(db_err)?,
            event_id: row_fixed::<UUID_LEN>(row, 1)?,
            device_id: row_fixed::<UUID_LEN>(row, 2)?,
            prev_event_hash: row_fixed::<HASH_LEN>(row, 3)?,
            event_hash: row_fixed::<HASH_LEN>(row, 4)?,
            occurred_at_us: row.try_get(5).map_err(db_err)?,
            payload: row.try_get(6).map_err(db_err)?,
            reversal_of: row_opt_fixed::<UUID_LEN>(row, 7)?,
            seal_key_id: row.try_get(8).map_err(db_err)?,
            seal_sig: row_fixed::<ED25519_SIG_LEN>(row, 9)?,
            journal_policy: JournalPolicyKind::parse(&policy_str)?,
        });
    }

    let inbox_db = tx
        .query(
            "SELECT uuid_send(event_id), uuid_send(device_id), device_prev_hash, \
                    occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, \
                    uuid_send(approver_actor_id), sig_approver_ed25519 \
             FROM atago.sync_inbox \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut inbox_rows = Vec::with_capacity(inbox_db.len());
    for row in &inbox_db {
        inbox_rows.push(AuditInboxRow {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            device_id: row_fixed::<UUID_LEN>(row, 1)?,
            device_prev_hash: row_fixed::<HASH_LEN>(row, 2)?,
            occurred_at_us: row.try_get(3).map_err(db_err)?,
            payload: row.try_get(4).map_err(db_err)?,
            sig_ed25519: row_fixed::<ED25519_SIG_LEN>(row, 5)?,
            sig_mldsa65: row.try_get(6).map_err(db_err)?,
            sig_actor_ed25519: row_fixed::<ED25519_SIG_LEN>(row, 7)?,
            approver_actor_id: row_opt_fixed::<UUID_LEN>(row, 8)?,
            sig_approver_ed25519: row_opt_fixed::<ED25519_SIG_LEN>(row, 9)?,
        });
    }

    let entry_db = tx
        .query(
            "SELECT uuid_send(event_id), uuid_send(entry_id), line_no, account_code, side, amount_minor \
             FROM atago.ledger_entries \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid \
             ORDER BY event_id ASC, line_no ASC",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut journal_entries = Vec::with_capacity(entry_db.len());
    for row in &entry_db {
        journal_entries.push(AuditJournalEntry {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            entry_id: row_fixed::<UUID_LEN>(row, 1)?,
            line_no: row.try_get(2).map_err(db_err)?,
            account_code: row.try_get(3).map_err(db_err)?,
            side: row.try_get(4).map_err(db_err)?,
            amount_minor: row.try_get(5).map_err(db_err)?,
        });
    }

    let seal_db = tx
        .query(
            "SELECT key_id, ed25519_pub, is_active FROM atago.server_seal_keys",
            &[],
        )
        .map_err(db_err)?;
    let mut seal_keys = Vec::with_capacity(seal_db.len());
    for row in &seal_db {
        seal_keys.push(AuditSealKey {
            key_id: row.try_get(0).map_err(db_err)?,
            ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(row, 1)?,
            is_active: row.try_get(2).map_err(db_err)?,
        });
    }

    let dev_db = tx
        .query(
            "SELECT uuid_send(device_id), ed25519_pub, mldsa65_pub, device_head_hash, device_kind \
             FROM atago.tenant_devices \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut devices = Vec::with_capacity(dev_db.len());
    for row in &dev_db {
        let kind_str: String = row.try_get(4).map_err(db_err)?;
        devices.push(AuditDevice {
            device_id: row_fixed::<UUID_LEN>(row, 0)?,
            ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(row, 1)?,
            mldsa65_pub: row.try_get(2).map_err(db_err)?,
            device_head_hash: row_fixed::<HASH_LEN>(row, 3)?,
            device_kind: DeviceKind::parse(&kind_str)?,
        });
    }

    let actor_db = tx
        .query(
            "SELECT uuid_send(actor_id), ed25519_pub \
             FROM atago.actors \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut actors = Vec::with_capacity(actor_db.len());
    for row in &actor_db {
        actors.push(AuditActor {
            actor_id: row_fixed::<UUID_LEN>(row, 0)?,
            ed25519_pub: row_fixed::<ED25519_PUBKEY_LEN>(row, 1)?,
        });
    }

    let cred_db = tx
        .query(
            "SELECT credential_id, uuid_send(actor_id), rp_id, cose_pubkey, cose_alg, sign_count \
             FROM atago.actor_webauthn_credentials \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut webauthn_creds = Vec::with_capacity(cred_db.len());
    for row in &cred_db {
        let sc_i64: i64 = row.try_get(5).map_err(db_err)?;
        let sign_count = u32::try_from(sc_i64).map_err(|_| AuditorError::DatabaseError {
            detail: "sign_count kredensial di luar jangkauan u32".to_owned(),
        })?;
        webauthn_creds.push(AuditWebAuthnCred {
            credential_id: row.try_get(0).map_err(db_err)?,
            actor_id: row_fixed::<UUID_LEN>(row, 1)?,
            rp_id: row.try_get(2).map_err(db_err)?,
            cose_pubkey: row.try_get(3).map_err(db_err)?,
            cose_alg: row.try_get(4).map_err(db_err)?,
            sign_count,
        });
    }

    let wit_db = tx
        .query(
            "SELECT uuid_send(witness_id), uuid_send(event_id), uuid_send(device_id), \
                    uuid_send(actor_id), witness_role, credential_id, rp_id, \
                    uuid_send(challenge_id), challenge_bytes, authenticator_data, \
                    client_data_json, signature, sign_count_after, user_verified \
             FROM atago.webauthn_assertion_witnesses \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut witnesses = Vec::with_capacity(wit_db.len());
    for row in &wit_db {
        let role_str: String = row.try_get(4).map_err(db_err)?;
        let sc_i64: i64 = row.try_get(12).map_err(db_err)?;
        let sign_count_after = u32::try_from(sc_i64).map_err(|_| AuditorError::DatabaseError {
            detail: "sign_count_after witness di luar jangkauan u32".to_owned(),
        })?;
        witnesses.push(AuditWitness {
            witness_id: row_fixed::<UUID_LEN>(row, 0)?,
            event_id: row_fixed::<UUID_LEN>(row, 1)?,
            device_id: row_fixed::<UUID_LEN>(row, 2)?,
            actor_id: row_fixed::<UUID_LEN>(row, 3)?,
            witness_role: WitnessRole::parse(&role_str)?,
            credential_id: row.try_get(5).map_err(db_err)?,
            rp_id: row.try_get(6).map_err(db_err)?,
            challenge_id: row_fixed::<UUID_LEN>(row, 7)?,
            challenge_bytes: row_fixed::<HASH_LEN>(row, 8)?,
            authenticator_data: row.try_get(9).map_err(db_err)?,
            client_data_json: row.try_get(10).map_err(db_err)?,
            signature: row.try_get(11).map_err(db_err)?,
            sign_count_after,
            user_verified: row.try_get(13).map_err(db_err)?,
        });
    }

    let pending_db = tx
        .query(
            "SELECT uuid_send(event_id), uuid_send(device_id), occurred_at_us, payload \
             FROM atago.pending_causal_events \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let quar_db = tx
        .query(
            "SELECT uuid_send(event_id), uuid_send(device_id), occurred_at_us, payload \
             FROM atago.quarantined_deltas \
             WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;

    let pending_exp_db = tx
        .query(
            "SELECT uuid_send(event_id), uuid_send(device_id), occurred_at_us, payload, expired_at_us              FROM atago.pending_causal_expirations              WHERE tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;

    let mut parked_events = Vec::with_capacity(
        pending_db
            .len()
            .saturating_add(quar_db.len())
            .saturating_add(pending_exp_db.len()),
    );
    for row in pending_db
        .iter()
        .chain(quar_db.iter())
        .chain(pending_exp_db.iter())
    {
        parked_events.push(AuditParkedEvent {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            device_id: row_fixed::<UUID_LEN>(row, 1)?,
            occurred_at_us: row.try_get(2).map_err(db_err)?,
            payload: row.try_get(3).map_err(db_err)?,
        });
    }

    let mut active_pending_timestamps = Vec::with_capacity(pending_db.len());
    for row in &pending_db {
        active_pending_timestamps.push(AuditParkedTimestamp {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            occurred_at_us: row.try_get(2).map_err(db_err)?,
        });
    }

    let mut pending_expirations = Vec::with_capacity(pending_exp_db.len());
    for row in &pending_exp_db {
        pending_expirations.push(AuditExpirationRecord {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            occurred_at_us: row.try_get(2).map_err(db_err)?,
            expired_at_us: row.try_get(4).map_err(db_err)?,
        });
    }

    let active_quar_rel_db = tx
        .query(
            "SELECT uuid_send(q.event_id), q.occurred_at_us              FROM atago.quarantined_deltas q              WHERE q.tenant_id = encode($1::bytea, 'hex')::uuid                AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED')                AND NOT EXISTS (                    SELECT 1 FROM atago.quarantine_resolutions r                    WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id                )                AND NOT EXISTS (                    SELECT 1 FROM atago.quarantine_expirations e                    WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id                )                AND NOT EXISTS (                    SELECT 1 FROM atago.append_only_ledger l                    WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id                )",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut active_releasable_quarantine_timestamps = Vec::with_capacity(active_quar_rel_db.len());
    for row in &active_quar_rel_db {
        active_releasable_quarantine_timestamps.push(AuditParkedTimestamp {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            occurred_at_us: row.try_get(1).map_err(db_err)?,
        });
    }

    let quar_exp_db = tx
        .query(
            "SELECT uuid_send(e.event_id), q.occurred_at_us, e.expired_at_us              FROM atago.quarantine_expirations e              JOIN atago.quarantined_deltas q                ON q.tenant_id = e.tenant_id AND q.event_id = e.event_id              WHERE e.tenant_id = encode($1::bytea, 'hex')::uuid",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;
    let mut quarantine_expirations = Vec::with_capacity(quar_exp_db.len());
    for row in &quar_exp_db {
        quarantine_expirations.push(AuditExpirationRecord {
            event_id: row_fixed::<UUID_LEN>(row, 0)?,
            occurred_at_us: row.try_get(1).map_err(db_err)?,
            expired_at_us: row.try_get(2).map_err(db_err)?,
        });
    }

    let cp_db = tx
        .query(
            "SELECT projector_name, epoch_seq, frontier_us, offline_window_us,                     last_server_seq, snapshot_hash, sealed_at_us              FROM atago.projection_epoch_checkpoints              WHERE tenant_id = encode($1::bytea, 'hex')::uuid              ORDER BY projector_name ASC, epoch_seq ASC",
            &[&tenant_bytes],
        )
        .map_err(db_err)?;

    let mut epoch_checkpoints = Vec::with_capacity(cp_db.len());
    for cp_row in &cp_db {
        let projector_name: String = cp_row.try_get(0).map_err(db_err)?;
        let epoch_seq_i64: i64 = cp_row.try_get(1).map_err(db_err)?;
        let epoch_seq = u64::try_from(epoch_seq_i64).map_err(|_| AuditorError::DatabaseError {
            detail: "epoch_seq di luar jangkauan u64".to_owned(),
        })?;
        let frontier_us: i64 = cp_row.try_get(2).map_err(db_err)?;
        let offline_window_us: i64 = cp_row.try_get(3).map_err(db_err)?;
        let last_server_seq: i64 = cp_row.try_get(4).map_err(db_err)?;
        let snapshot_hash = row_fixed::<HASH_LEN>(cp_row, 5)?;
        let sealed_at_us: i64 = cp_row.try_get(6).map_err(db_err)?;

        let item_rows = tx
            .query(
                "SELECT uuid_send(item_id), positive_scaled::text, negative_scaled::text,                         net_stock_scaled, oversell_flag                  FROM atago.projection_epoch_checkpoint_items                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND projector_name = $2                    AND epoch_seq = $3                  ORDER BY item_id ASC",
                &[&tenant_bytes, &projector_name, &epoch_seq_i64],
            )
            .map_err(db_err)?;
        let mut items = Vec::with_capacity(item_rows.len());
        for ir in &item_rows {
            let pos_s: String = ir.try_get(1).map_err(db_err)?;
            let neg_s: String = ir.try_get(2).map_err(db_err)?;
            let positive_scaled =
                u128::from_str(&pos_s).map_err(|_| AuditorError::DatabaseError {
                    detail: "positive_scaled checkpoint tidak valid".to_owned(),
                })?;
            let negative_scaled =
                u128::from_str(&neg_s).map_err(|_| AuditorError::DatabaseError {
                    detail: "negative_scaled checkpoint tidak valid".to_owned(),
                })?;
            items.push(EpochCheckpointItem {
                item_id: ItemId::from_bytes(row_fixed::<UUID_LEN>(ir, 0)?),
                positive_scaled,
                negative_scaled,
                net_stock_scaled: ir.try_get(3).map_err(db_err)?,
                oversell_flag: ir.try_get(4).map_err(db_err)?,
            });
        }

        let sale_rows = tx
            .query(
                "SELECT uuid_send(sale_event_id), sale_state, sale_payload                  FROM atago.projection_epoch_checkpoint_sales                  WHERE tenant_id = encode($1::bytea, 'hex')::uuid                    AND projector_name = $2                    AND epoch_seq = $3                  ORDER BY sale_event_id ASC",
                &[&tenant_bytes, &projector_name, &epoch_seq_i64],
            )
            .map_err(db_err)?;
        let mut sales = Vec::with_capacity(sale_rows.len());
        for sr in &sale_rows {
            let state_s: String = sr.try_get(1).map_err(db_err)?;
            let state = EpochCheckpointSaleState::parse(&state_s).ok_or_else(|| {
                AuditorError::DatabaseError {
                    detail: format!("sale_state checkpoint tidak valid: {state_s}"),
                }
            })?;
            sales.push(EpochCheckpointSale {
                sale_event_id: EventId::from_bytes(row_fixed::<UUID_LEN>(sr, 0)?),
                state,
                sale_payload: sr.try_get(2).map_err(db_err)?,
            });
        }

        epoch_checkpoints.push(AuditEpochCheckpoint {
            projector_name,
            epoch_seq,
            frontier_us,
            offline_window_us,
            last_server_seq,
            snapshot_hash,
            sealed_at_us,
            items,
            sales,
        });
    }

    verified_tx.commit()?;

    Ok(AuditInput {
        tenant_id,
        chain_head,
        ledger,
        inbox_rows,
        journal_entries,
        seal_keys,
        devices,
        actors,
        webauthn_creds,
        witnesses,
        parked_events,
        epoch_checkpoints,
        quarantine_expirations,
        pending_expirations,
        active_pending_timestamps,
        active_releasable_quarantine_timestamps,
    })
}

fn db_err(err: postgres::Error) -> AuditorError {
    AuditorError::DatabaseError {
        detail: err.to_string(),
    }
}

fn row_fixed<const N: usize>(row: &Row, idx: usize) -> Result<[u8; N], AuditorError> {
    let raw: Vec<u8> = row.try_get(idx).map_err(db_err)?;
    <[u8; N]>::try_from(raw).map_err(|_| AuditorError::DatabaseError {
        detail: format!("panjang bytea kolom {idx} bukan {N} byte"),
    })
}

fn row_opt_fixed<const N: usize>(row: &Row, idx: usize) -> Result<Option<[u8; N]>, AuditorError> {
    let opt: Option<Vec<u8>> = row.try_get(idx).map_err(db_err)?;
    opt.map(|raw| {
        <[u8; N]>::try_from(raw).map_err(|_| AuditorError::DatabaseError {
            detail: format!("panjang bytea opsional kolom {idx} bukan {N} byte"),
        })
    })
    .transpose()
}
