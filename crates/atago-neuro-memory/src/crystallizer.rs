//! Vanishing AI Crystallizer with replay verification and single-miss auto-demote (ADR-0172).

use atago_neuro_core::constants::{HASH_BYTES, UUID_BYTES};
use atago_neuro_core::{
    route_cashier_document, route_owner_document, CancelFlag, CashierScope, CatalogMatcher,
    CriticConfig, OwnerScope, RoleScopedNeuroBridge, RouteOutcome, RouteRequest, SessionEpochToken,
};
use rusqlite::{params, Connection, OptionalExtension};

use crate::dag::{execute_bounded_dag, BoundedDagRule, DagEvalInput, DagRowInput, DagRuleStatus};
use crate::dag_codec::{decode_and_verify_dag_blob, encode_dag_blob};
use crate::error::NeuroMemoryError;
use crate::sqlcipher_store::{CashierMemoryStore, OwnerMemoryStore};

/// Hard cap on stored crystallized DAG rules per tenant and role file.
pub const MAX_DAG_RULES_PER_TENANT: i64 = 256;

/// Stored metadata for one crystallized DAG rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredDagRuleMeta {
    pub rule_id: [u8; UUID_BYTES],
    pub layout_signature: [u8; HASH_BYTES],
    pub status: DagRuleStatus,
    pub hit_count: u64,
    pub miss_count: u64,
    pub created_epoch_gen: u64,
}

/// Replay sample used to gate crystallization (zero regression required).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplaySample {
    pub layout_signature: [u8; HASH_BYTES],
    pub request: RouteRequest,
}

/// Reason why the Self-Invalidating Guard demoted a rule from `Active` to `Suspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DemoteReason {
    LayoutSignatureDrift,
    DagRuntimeFailed,
    MathOrCriticFailed,
    RuleAlreadySuspect,
}

/// Result of executing a crystallized rule under the Self-Invalidating Guard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardEvalOutcome {
    Applied {
        outcome: Box<RouteOutcome>,
        steps_used: u32,
    },
    DemotedToSuspect {
        reason: DemoteReason,
    },
}

fn build_dag_input(layout_sig: [u8; HASH_BYTES], req: &RouteRequest) -> DagEvalInput {
    let rows = req
        .raw_lines
        .iter()
        .map(|line| {
            let x_center = line.bbox.x().saturating_add(line.bbox.w() / 2);
            DagRowInput {
                x_center,
                item_text: line.item_text.clone(),
                uom_text: line.uom_text.clone(),
            }
        })
        .collect();
    DagEvalInput {
        layout_signature: layout_sig,
        rows,
    }
}

fn apply_dag_to_request(
    rule: &BoundedDagRule,
    layout_sig: [u8; HASH_BYTES],
    req: &RouteRequest,
) -> Result<(RouteRequest, Vec<atago_neuro_core::AliasHint>, u32), NeuroMemoryError> {
    let dag_in = build_dag_input(layout_sig, req);
    let dag_out = execute_bounded_dag(rule, &dag_in)?;
    let mut rewritten = req.clone();
    for (line, out_row) in rewritten.raw_lines.iter_mut().zip(dag_out.rows.into_iter()) {
        line.item_text = out_row.item_text;
        line.uom_text = out_row.uom_text;
    }
    Ok((rewritten, dag_out.alias_hints, dag_out.steps_used))
}

fn save_rule_blob(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    rule: &BoundedDagRule,
    blob: &[u8],
) -> Result<(), NeuroMemoryError> {
    let exists_sql = format!("SELECT 1 FROM {table} WHERE tenant_id = ?1 AND rule_id = ?2;");
    let exists: Option<i64> = conn
        .query_row(
            &exists_sql,
            params![token.tenant_id().as_slice(), rule.rule_id.as_slice()],
            |r| r.get(0),
        )
        .optional()
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    if exists.is_none() {
        let count_sql = format!("SELECT count(*) FROM {table} WHERE tenant_id = ?1;");
        let count: i64 = conn
            .query_row(&count_sql, params![token.tenant_id().as_slice()], |r| {
                r.get(0)
            })
            .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
        if count >= MAX_DAG_RULES_PER_TENANT {
            return Err(NeuroMemoryError::CapacityExceeded);
        }
    }
    let epoch_i64 = i64::try_from(token.epoch_session_gen())
        .map_err(|_| NeuroMemoryError::InvalidDagStructure)?;
    let sql = format!(
        "INSERT INTO {table} (
            tenant_id, rule_id, layout_signature, status, blob, hit_count, miss_count, created_epoch_gen
         ) VALUES (?1, ?2, ?3, 'ACTIVE', ?4, 0, 0, ?5)
         ON CONFLICT(tenant_id, rule_id) DO UPDATE SET
           layout_signature = excluded.layout_signature,
           status = 'ACTIVE',
           blob = excluded.blob,
           hit_count = 0,
           miss_count = 0,
           created_epoch_gen = excluded.created_epoch_gen;"
    );
    conn.execute(
        &sql,
        params![
            token.tenant_id().as_slice(),
            rule.rule_id.as_slice(),
            rule.layout_signature.as_slice(),
            blob,
            epoch_i64,
        ],
    )
    .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(())
}

fn load_rule_row(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
) -> Result<(StoredDagRuleMeta, Vec<u8>), NeuroMemoryError> {
    let sql = format!(
        "SELECT layout_signature, status, blob, hit_count, miss_count, created_epoch_gen
         FROM {table}
         WHERE tenant_id = ?1 AND rule_id = ?2;"
    );
    let row_opt = conn
        .query_row(
            &sql,
            params![token.tenant_id().as_slice(), rule_id.as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, i64>(5)?,
                ))
            },
        )
        .optional()
        .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;

    let Some((sig_vec, status_s, blob, hits, misses, gen)) = row_opt else {
        return Err(NeuroMemoryError::RuleNotFound);
    };
    let layout_signature: [u8; HASH_BYTES] = sig_vec
        .try_into()
        .map_err(|_| NeuroMemoryError::BlobCorrupt)?;
    let meta = StoredDagRuleMeta {
        rule_id: *rule_id,
        layout_signature,
        status: DagRuleStatus::from_db_str(&status_s)?,
        hit_count: u64::try_from(hits).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
        miss_count: u64::try_from(misses).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
        created_epoch_gen: u64::try_from(gen).map_err(|_| NeuroMemoryError::BlobCorrupt)?,
    };
    Ok((meta, blob))
}

fn mark_hit(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
) -> Result<(), NeuroMemoryError> {
    let sql = format!(
        "UPDATE {table} SET hit_count = hit_count + 1 WHERE tenant_id = ?1 AND rule_id = ?2;"
    );
    conn.execute(
        &sql,
        params![token.tenant_id().as_slice(), rule_id.as_slice()],
    )
    .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(())
}

fn demote_rule_to_suspect(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
) -> Result<(), NeuroMemoryError> {
    let sql = format!(
        "UPDATE {table}
         SET status = 'SUSPECT', miss_count = miss_count + 1
         WHERE tenant_id = ?1 AND rule_id = ?2;"
    );
    conn.execute(
        &sql,
        params![token.tenant_id().as_slice(), rule_id.as_slice()],
    )
    .map_err(|_| NeuroMemoryError::DatabaseQueryFailed)?;
    Ok(())
}

fn verify_replay_and_encode(
    rule: &BoundedDagRule,
    positive_samples: &[ReplaySample],
    negative_samples: &[ReplaySample],
    mut eval_sample: impl FnMut(&ReplaySample) -> Result<bool, NeuroMemoryError>,
) -> Result<Vec<u8>, NeuroMemoryError> {
    if positive_samples.is_empty() {
        return Err(NeuroMemoryError::ReplayRegression);
    }
    let blob = encode_dag_blob(rule)?;
    let _verified = decode_and_verify_dag_blob(&blob)?;
    for pos in positive_samples {
        if !eval_sample(pos)? {
            return Err(NeuroMemoryError::ReplayRegression);
        }
    }
    for neg in negative_samples {
        if eval_sample(neg).unwrap_or(false) {
            return Err(NeuroMemoryError::ReplayRegression);
        }
    }
    Ok(blob)
}

/// Crystallizes a cashier DAG rule into `neuro_cashier.db` only after zero-regression replay.
pub fn crystallize_cashier_rule(
    store: &CashierMemoryStore,
    bridge: &RoleScopedNeuroBridge<CashierScope>,
    rule: &BoundedDagRule,
    positive_samples: &[ReplaySample],
    negative_samples: &[ReplaySample],
    cfg: &CriticConfig,
) -> Result<(), NeuroMemoryError> {
    let cashier = bridge.cashier_context()?;
    let token = cashier.token();
    let conn = store.conn_for(token)?;
    let base_aliases = store.list_aliases(token)?;
    let cancel = CancelFlag::new();

    let blob = verify_replay_and_encode(rule, positive_samples, negative_samples, |sample| {
        let Ok((rewritten, dag_aliases, _)) =
            apply_dag_to_request(rule, sample.layout_signature, &sample.request)
        else {
            return Ok(false);
        };
        let mut combined = base_aliases.clone();
        combined.extend(dag_aliases);
        let matcher = CatalogMatcher::build(cashier.catalog(), &combined)?;
        match route_cashier_document(bridge, &matcher, &rewritten, cfg, &cancel) {
            Ok(RouteOutcome::ReadyOffline { verdict, .. }) => Ok(verdict.math_exact),
            _ => Ok(false),
        }
    })?;

    save_rule_blob(conn, "cashier_dag_rules", token, rule, &blob)
}

/// Crystallizes an owner DAG rule into `neuro_owner.db` only after zero-regression replay.
pub fn crystallize_owner_rule(
    store: &OwnerMemoryStore,
    bridge: &RoleScopedNeuroBridge<OwnerScope>,
    rule: &BoundedDagRule,
    positive_samples: &[ReplaySample],
    negative_samples: &[ReplaySample],
    cfg: &CriticConfig,
) -> Result<(), NeuroMemoryError> {
    let cashier = bridge.cashier_context()?;
    let token = cashier.token();
    let conn = store.conn_for(token)?;
    let base_aliases = store.list_aliases(token)?;
    let cancel = CancelFlag::new();

    let blob = verify_replay_and_encode(rule, positive_samples, negative_samples, |sample| {
        let Ok((rewritten, dag_aliases, _)) =
            apply_dag_to_request(rule, sample.layout_signature, &sample.request)
        else {
            return Ok(false);
        };
        let mut combined = base_aliases.clone();
        combined.extend(dag_aliases);
        let matcher = CatalogMatcher::build(cashier.catalog(), &combined)?;
        match route_owner_document(bridge, &matcher, &rewritten, cfg, &cancel) {
            Ok(RouteOutcome::ReadyOffline { verdict, .. }) => Ok(verdict.math_exact),
            _ => Ok(false),
        }
    })?;

    save_rule_blob(conn, "owner_dag_rules", token, rule, &blob)
}

/// Reads stored metadata for a cashier DAG rule.
pub fn get_cashier_rule_meta(
    store: &CashierMemoryStore,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
) -> Result<StoredDagRuleMeta, NeuroMemoryError> {
    let conn = store.conn_for(token)?;
    let (meta, _) = load_rule_row(conn, "cashier_dag_rules", token, rule_id)?;
    Ok(meta)
}

/// Reads stored metadata for an owner DAG rule.
pub fn get_owner_rule_meta(
    store: &OwnerMemoryStore,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
) -> Result<StoredDagRuleMeta, NeuroMemoryError> {
    let conn = store.conn_for(token)?;
    let (meta, _) = load_rule_row(conn, "owner_dag_rules", token, rule_id)?;
    Ok(meta)
}

fn evaluate_guarded_in_table(
    conn: &Connection,
    table: &str,
    token: &SessionEpochToken,
    rule_id: &[u8; UUID_BYTES],
    observed_layout_sig: [u8; HASH_BYTES],
    req: &RouteRequest,
    route_with: impl FnOnce(
        &RouteRequest,
        Vec<atago_neuro_core::AliasHint>,
    ) -> Result<RouteOutcome, NeuroMemoryError>,
) -> Result<GuardEvalOutcome, NeuroMemoryError> {
    let (meta, raw_blob) = load_rule_row(conn, table, token, rule_id)?;
    if meta.status != DagRuleStatus::Active {
        return Ok(GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::RuleAlreadySuspect,
        });
    }
    if meta.layout_signature != observed_layout_sig {
        demote_rule_to_suspect(conn, table, token, rule_id)?;
        return Ok(GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::LayoutSignatureDrift,
        });
    }
    let validated = decode_and_verify_dag_blob(&raw_blob)?;
    let rule = validated.to_rule()?;
    let Ok((rewritten, dag_aliases, steps_used)) =
        apply_dag_to_request(&rule, observed_layout_sig, req)
    else {
        demote_rule_to_suspect(conn, table, token, rule_id)?;
        return Ok(GuardEvalOutcome::DemotedToSuspect {
            reason: DemoteReason::DagRuntimeFailed,
        });
    };
    match route_with(&rewritten, dag_aliases) {
        Ok(outcome @ RouteOutcome::ReadyOffline { .. }) => {
            mark_hit(conn, table, token, rule_id)?;
            Ok(GuardEvalOutcome::Applied {
                outcome: Box::new(outcome),
                steps_used,
            })
        }
        _ => {
            demote_rule_to_suspect(conn, table, token, rule_id)?;
            Ok(GuardEvalOutcome::DemotedToSuspect {
                reason: DemoteReason::MathOrCriticFailed,
            })
        }
    }
}

/// Evaluates a cashier DAG rule; demotes `ACTIVE -> SUSPECT` immediately on first drift or miss.
pub fn evaluate_and_guard_cashier_rule(
    store: &CashierMemoryStore,
    bridge: &RoleScopedNeuroBridge<CashierScope>,
    rule_id: &[u8; UUID_BYTES],
    observed_layout_sig: [u8; HASH_BYTES],
    req: &RouteRequest,
    cfg: &CriticConfig,
    cancel: &CancelFlag,
) -> Result<GuardEvalOutcome, NeuroMemoryError> {
    let cashier = bridge.cashier_context()?;
    let token = cashier.token();
    let conn = store.conn_for(token)?;
    let base_aliases = store.list_aliases(token)?;
    evaluate_guarded_in_table(
        conn,
        "cashier_dag_rules",
        token,
        rule_id,
        observed_layout_sig,
        req,
        |rewritten, dag_aliases| {
            let mut combined = base_aliases;
            combined.extend(dag_aliases);
            let matcher = CatalogMatcher::build(cashier.catalog(), &combined)?;
            route_cashier_document(bridge, &matcher, rewritten, cfg, cancel)
                .map_err(NeuroMemoryError::from)
        },
    )
}

/// Evaluates an owner DAG rule; demotes `ACTIVE -> SUSPECT` immediately on first drift or miss.
pub fn evaluate_and_guard_owner_rule(
    store: &OwnerMemoryStore,
    bridge: &RoleScopedNeuroBridge<OwnerScope>,
    rule_id: &[u8; UUID_BYTES],
    observed_layout_sig: [u8; HASH_BYTES],
    req: &RouteRequest,
    cfg: &CriticConfig,
    cancel: &CancelFlag,
) -> Result<GuardEvalOutcome, NeuroMemoryError> {
    let cashier = bridge.cashier_context()?;
    let token = cashier.token();
    let conn = store.conn_for(token)?;
    let base_aliases = store.list_aliases(token)?;
    evaluate_guarded_in_table(
        conn,
        "owner_dag_rules",
        token,
        rule_id,
        observed_layout_sig,
        req,
        |rewritten, dag_aliases| {
            let mut combined = base_aliases;
            combined.extend(dag_aliases);
            let matcher = CatalogMatcher::build(cashier.catalog(), &combined)?;
            route_owner_document(bridge, &matcher, rewritten, cfg, cancel)
                .map_err(NeuroMemoryError::from)
        },
    )
}
