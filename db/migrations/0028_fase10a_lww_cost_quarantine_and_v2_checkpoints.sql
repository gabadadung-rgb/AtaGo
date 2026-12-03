SET ROLE atago_migrator;

-- ADR-0135 (Fase 10A):
--   1. item_cost_projections LWW per-field (selling_price_minor + margin_minor negatif/NULL + watermark).
--   2. Projection epoch checkpoints v2 (snapshot_hash_v2 + tabel catalog, costs, journals).
--   3. Opsi A REVOKED_OR_STALE_DEVICE: hanya boleh dirilis bila status device sudah kembali 'ACTIVE'.
--   4. Quarantine dismiss untuk DUPLICATE_REVERSAL pada quarantine_resolutions + antrean Jalur B.

ALTER TABLE atago.item_cost_projections
    DROP CONSTRAINT IF EXISTS item_cost_projections_cost_price_minor_check;

ALTER TABLE atago.item_cost_projections
    ALTER COLUMN cost_price_minor DROP NOT NULL,
    ALTER COLUMN margin_minor DROP NOT NULL;

ALTER TABLE atago.item_cost_projections
    ADD COLUMN selling_price_minor bigint  NULL,
    ADD COLUMN cost_hlc_us         bigint  NOT NULL DEFAULT 0,
    ADD COLUMN cost_event_id       bytea   NOT NULL DEFAULT decode('00000000000000000000000000000000', 'hex'),
    ADD COLUMN price_hlc_us        bigint  NOT NULL DEFAULT 0,
    ADD COLUMN price_event_id      bytea   NOT NULL DEFAULT decode('00000000000000000000000000000000', 'hex'),
    ADD COLUMN payout_hlc_us       bigint  NOT NULL DEFAULT 0,
    ADD COLUMN payout_event_id     bytea   NOT NULL DEFAULT decode('00000000000000000000000000000000', 'hex'),
    ADD CONSTRAINT chk_item_cost_price_non_neg
        CHECK (cost_price_minor IS NULL OR cost_price_minor >= 0),
    ADD CONSTRAINT chk_item_cost_selling_price_non_neg
        CHECK (selling_price_minor IS NULL OR selling_price_minor >= 0),
    ADD CONSTRAINT chk_item_cost_payout_non_neg
        CHECK (payout_minor >= 0),
    ADD CONSTRAINT chk_item_cost_hlc_non_neg
        CHECK (cost_hlc_us >= 0 AND price_hlc_us >= 0 AND payout_hlc_us >= 0),
    ADD CONSTRAINT chk_item_cost_event_ids_len
        CHECK (
            octet_length(cost_event_id) = 16
            AND octet_length(price_event_id) = 16
            AND octet_length(payout_event_id) = 16
        );

ALTER TABLE atago.projection_epoch_checkpoints
    ADD COLUMN snapshot_hash_v2 bytea NULL
    CONSTRAINT chk_projection_epoch_snapshot_hash_v2_len
    CHECK (snapshot_hash_v2 IS NULL OR octet_length(snapshot_hash_v2) = 32);

CREATE TABLE atago.projection_epoch_checkpoint_catalog (
    tenant_id           uuid    NOT NULL,
    projector_name      text    NOT NULL,
    epoch_seq           bigint  NOT NULL,
    item_id             uuid    NOT NULL,
    sku                 text    NULL CHECK (sku IS NULL OR (length(trim(sku)) > 0 AND octet_length(sku) <= 128)),
    sku_hlc_us          bigint  NOT NULL CHECK (sku_hlc_us >= 0),
    sku_event_id        bytea   NOT NULL CHECK (octet_length(sku_event_id) = 16),
    item_name           text    NULL CHECK (item_name IS NULL OR length(trim(item_name)) > 0),
    item_name_hlc_us    bigint  NOT NULL CHECK (item_name_hlc_us >= 0),
    item_name_event_id  bytea   NOT NULL CHECK (octet_length(item_name_event_id) = 16),
    selling_price_minor bigint  NULL CHECK (selling_price_minor IS NULL OR selling_price_minor >= 0),
    price_hlc_us        bigint  NOT NULL CHECK (price_hlc_us >= 0),
    price_event_id      bytea   NOT NULL CHECK (octet_length(price_event_id) = 16),
    is_active           boolean NOT NULL DEFAULT true,
    is_active_hlc_us    bigint  NOT NULL CHECK (is_active_hlc_us >= 0),
    is_active_event_id  bytea   NOT NULL CHECK (octet_length(is_active_event_id) = 16),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, item_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_costs (
    tenant_id           uuid   NOT NULL,
    projector_name      text   NOT NULL,
    epoch_seq           bigint NOT NULL,
    item_id             uuid   NOT NULL,
    cost_price_minor    bigint NULL CHECK (cost_price_minor IS NULL OR cost_price_minor >= 0),
    selling_price_minor bigint NULL CHECK (selling_price_minor IS NULL OR selling_price_minor >= 0),
    margin_minor        bigint NULL,
    payout_minor        bigint NOT NULL DEFAULT 0 CHECK (payout_minor >= 0),
    cost_hlc_us         bigint NOT NULL CHECK (cost_hlc_us >= 0),
    cost_event_id       bytea  NOT NULL CHECK (octet_length(cost_event_id) = 16),
    price_hlc_us        bigint NOT NULL CHECK (price_hlc_us >= 0),
    price_event_id      bytea  NOT NULL CHECK (octet_length(price_event_id) = 16),
    payout_hlc_us       bigint NOT NULL CHECK (payout_hlc_us >= 0),
    payout_event_id     bytea  NOT NULL CHECK (octet_length(payout_event_id) = 16),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, item_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_journals (
    tenant_id      uuid   NOT NULL,
    projector_name text   NOT NULL,
    epoch_seq      bigint NOT NULL,
    event_id       uuid   NOT NULL,
    journal_state  text   NOT NULL CHECK (journal_state IN ('ACTIVE', 'REVERSED')),
    entries        jsonb  NOT NULL CHECK (jsonb_typeof(entries) = 'array'),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, event_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq),
    CONSTRAINT chk_epoch_journal_entries_state CHECK (
        (journal_state = 'REVERSED' AND jsonb_array_length(entries) = 0)
        OR journal_state = 'ACTIVE'
    )
);

ALTER TABLE atago.projection_epoch_checkpoint_catalog ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_catalog FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_catalog
    FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.projection_epoch_checkpoint_costs ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_costs FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_costs
    FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.projection_epoch_checkpoint_journals ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_journals FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_journals
    FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_projection_epoch_checkpoint_catalog_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_catalog
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_projection_epoch_checkpoint_costs_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_costs
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_projection_epoch_checkpoint_journals_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_journals
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

ALTER TABLE atago.quarantine_resolutions
    DROP CONSTRAINT IF EXISTS quarantine_resolutions_resolution_check;

ALTER TABLE atago.quarantine_resolutions
    ADD COLUMN dismiss_reason text NULL,
    ADD CONSTRAINT quarantine_resolutions_resolution_check
        CHECK (resolution IN ('RELEASED', 'DISMISSED')),
    ADD CONSTRAINT chk_quarantine_resolutions_mode CHECK (
        (resolution = 'RELEASED' AND dismiss_reason IS NULL)
        OR (resolution = 'DISMISSED' AND dismiss_reason = 'DUPLICATE_REVERSAL')
    );

CREATE OR REPLACE FUNCTION atago.release_quarantined_to_ledger(
    p_tenant_id            uuid,
    p_event_id             uuid,
    p_release_id           uuid,
    p_release_actor_id     uuid,
    p_release_issued_at_us bigint,
    p_release_owner_sig    bytea,
    p_prev_event_hash      bytea,
    p_event_hash           bytea,
    p_entries              jsonb,
    p_seal_key_id          text,
    p_seal_sig             bytea,
    p_journal_policy       text DEFAULT 'REQUIRED'
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_device_id      uuid;
    v_dev_status     text;
    v_quar_reason    text;
    v_reversal_of    uuid;
    v_occurred_at_us bigint;
    v_payload        bytea;
    v_existing_res   text;
    v_seal_pub       bytea;
    v_seal_msg       bytea;
    v_elem           jsonb;
    v_idx            integer := 0;
    v_side           text;
    v_amount         bigint;
    v_debit          numeric := 0;
    v_credit         numeric := 0;
BEGIN
    IF p_tenant_id IS NULL OR p_event_id IS NULL
       OR p_release_id IS NULL OR p_release_actor_id IS NULL
       OR p_release_issued_at_us IS NULL OR p_release_issued_at_us < 0 THEN
        RAISE EXCEPTION 'release arguments must be non-negative with non-null ids' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session' USING ERRCODE = 'P0001';
    END IF;
    IF p_journal_policy IS NULL OR p_journal_policy NOT IN ('REQUIRED', 'FORBIDDEN') THEN
        RAISE EXCEPTION 'journal policy % is not recognised', COALESCE(p_journal_policy, '<NULL>') USING ERRCODE = 'P0001';
    END IF;
    IF p_release_owner_sig IS NULL OR octet_length(p_release_owner_sig) <> 64 THEN
        RAISE EXCEPTION 'owner release signature must be exactly 64 bytes' USING ERRCODE = 'P0001';
    END IF;
    IF p_seal_sig IS NULL OR octet_length(p_seal_sig) <> 64 THEN
        RAISE EXCEPTION 'seal signature must be exactly 64 bytes' USING ERRCODE = 'P0001';
    END IF;
    IF p_prev_event_hash IS NULL OR octet_length(p_prev_event_hash) <> 32
       OR p_event_hash IS NULL OR octet_length(p_event_hash) <> 32 THEN
        RAISE EXCEPTION 'chain hashes must be 32 bytes' USING ERRCODE = 'P0001';
    END IF;

    SELECT r.resolution INTO v_existing_res
    FROM atago.quarantine_resolutions r
    WHERE r.tenant_id = p_tenant_id AND r.event_id = p_event_id;

    IF v_existing_res = 'DISMISSED' THEN
        RAISE EXCEPTION 'quarantined event % has already been dismissed', p_event_id USING ERRCODE = 'P0001';
    END IF;

    SELECT q.device_id, q.quarantine_reason, q.reversal_of, q.occurred_at_us, q.payload
    INTO v_device_id, v_quar_reason, v_reversal_of, v_occurred_at_us, v_payload
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id AND q.event_id = p_event_id;

    IF v_device_id IS NULL THEN
        RAISE EXCEPTION 'quarantined event % not found in tenant %', p_event_id, p_tenant_id USING ERRCODE = 'P0001';
    END IF;

    IF v_quar_reason NOT IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED', 'REVOKED_OR_STALE_DEVICE') THEN
        RAISE EXCEPTION 'quarantine reason % cannot be released', v_quar_reason USING ERRCODE = 'P0001';
    END IF;

    IF v_quar_reason = 'REVOKED_OR_STALE_DEVICE' THEN
        SELECT d.status INTO v_dev_status
        FROM atago.tenant_devices d
        WHERE d.tenant_id = p_tenant_id AND d.device_id = v_device_id;

        IF v_dev_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'quarantine reason % cannot be released while device status is %',
                v_quar_reason, COALESCE(v_dev_status, '<MISSING>') USING ERRCODE = 'P0001';
        END IF;
    END IF;

    SELECT s.ed25519_pub INTO v_seal_pub
    FROM atago.server_seal_keys s
    WHERE s.key_id = p_seal_key_id AND s.is_active = true;

    IF v_seal_pub IS NULL THEN
        RAISE EXCEPTION 'unknown or inactive seal key %', COALESCE(p_seal_key_id, '<NULL>') USING ERRCODE = 'P0001';
    END IF;

    v_seal_msg := convert_to('ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:', 'UTF8')
               || uuid_send(p_tenant_id) || uuid_send(v_device_id) || uuid_send(p_event_id)
               || p_prev_event_hash || p_event_hash;

    IF NOT atago.atago_ed25519_verify(p_seal_sig, v_seal_msg, v_seal_pub) THEN
        RAISE EXCEPTION 'invalid Ed25519 process seal signature' USING ERRCODE = 'P0001';
    END IF;

    IF EXISTS (
        SELECT 1 FROM atago.append_only_ledger l
        WHERE l.tenant_id = p_tenant_id AND l.event_id = p_event_id
    ) AND v_existing_res = 'RELEASED' THEN
        RETURN 'ALREADY_APPLIED';
    END IF;

    IF p_journal_policy = 'REQUIRED' THEN
        IF p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) < 2 THEN
            RAISE EXCEPTION 'ADMIT_LEDGER requires at least 2 journal entries' USING ERRCODE = '23514';
        END IF;
    ELSIF p_entries IS NOT NULL AND (jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) <> 0) THEN
        RAISE EXCEPTION 'ADMIT_LEDGER with a forbidden journal policy must not carry journal entries' USING ERRCODE = '23514';
    END IF;

    INSERT INTO atago.append_only_ledger (
        tenant_id, event_id, device_id, prev_event_hash, event_hash,
        occurred_at_us, payload, reversal_of, seal_key_id, seal_sig, journal_policy
    ) VALUES (
        p_tenant_id, p_event_id, v_device_id, p_prev_event_hash, p_event_hash,
        v_occurred_at_us, v_payload, v_reversal_of, p_seal_key_id, p_seal_sig, p_journal_policy
    );

    FOR v_elem IN SELECT value FROM jsonb_array_elements(COALESCE(p_entries, '[]'::jsonb))
    LOOP
        v_side := v_elem->>'side';
        v_amount := (v_elem->>'amount_minor')::bigint;
        IF v_amount IS NULL OR v_amount <= 0 OR v_side NOT IN ('DEBIT', 'CREDIT') THEN
            RAISE EXCEPTION 'invalid journal entry line at index %', v_idx USING ERRCODE = '23514';
        END IF;
        IF v_side = 'DEBIT' THEN v_debit := v_debit + v_amount; ELSE v_credit := v_credit + v_amount; END IF;
        INSERT INTO atago.ledger_entries (tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor)
        VALUES (p_tenant_id, p_event_id, (v_elem->>'entry_id')::uuid, v_idx, v_elem->>'account_code', v_side, v_amount);
        v_idx := v_idx + 1;
    END LOOP;

    IF p_journal_policy = 'REQUIRED' AND (v_debit <= 0 OR v_debit <> v_credit) THEN
        RAISE EXCEPTION 'unbalanced journal entries (debit=%, credit=%)', v_debit, v_credit USING ERRCODE = '23514';
    END IF;

    INSERT INTO atago.tenant_chain_heads (tenant_id, head_event_id, head_event_hash, updated_at)
    VALUES (p_tenant_id, p_event_id, p_event_hash, now())
    ON CONFLICT (tenant_id) DO UPDATE
        SET head_event_id = EXCLUDED.head_event_id, head_event_hash = EXCLUDED.head_event_hash, updated_at = now();

    INSERT INTO atago.quarantine_resolutions (
        tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519
    ) VALUES (
        p_tenant_id, p_event_id, 'RELEASED', p_release_id, p_release_actor_id, p_release_issued_at_us, p_release_owner_sig
    );

    RETURN 'RELEASED';
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_enqueue_quarantine_release(
    p_tenant_id         uuid,
    p_release_id        uuid,
    p_actor_id          uuid,
    p_issued_at_us      bigint,
    p_event_ids         uuid[],
    p_owner_sig_ed25519 bytea
) RETURNS TABLE (
    request_status   text,
    auth_error       text,
    enqueued_at      timestamptz,
    item_ord         integer,
    item_event_id    uuid,
    item_status      text,
    item_reject_code text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now          timestamptz := now();
    v_sess_tenant  uuid;
    v_sess_actor   uuid;
    v_total_events integer;
    v_distinct_cnt integer;
    v_pending_reqs integer := 0;
    v_existing     record;
    v_ev           uuid;
    v_ord          integer;
    v_reason       text;
    v_dev_status   text;
    v_res_mode     text;
    v_in_ledger    boolean;
    v_all_applied  boolean := true;
    v_req_status   text;
    v_completed_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_release_id IS NULL OR p_actor_id IS NULL
       OR p_issued_at_us IS NULL OR p_event_ids IS NULL OR p_owner_sig_ed25519 IS NULL THEN
        RAISE EXCEPTION 'quarantine release arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;
    SELECT s.tenant_id, s.actor_id INTO v_sess_tenant, v_sess_actor FROM atago.current_lane_b_session() s;
    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS DISTINCT FROM v_sess_actor THEN
        RAISE EXCEPTION 'actor_id does not match active Jalur B OWNER session' USING ERRCODE = 'P0001';
    END IF;
    IF p_issued_at_us < 0 THEN
        RAISE EXCEPTION 'issued_at_us must be non-negative' USING ERRCODE = 'P0001';
    END IF;
    IF octet_length(p_owner_sig_ed25519) <> 64 THEN
        RAISE EXCEPTION 'owner_sig_ed25519 must be 64 bytes' USING ERRCODE = 'P0001';
    END IF;
    v_total_events := cardinality(p_event_ids);
    IF v_total_events < 1 OR v_total_events > 64 THEN
        RAISE EXCEPTION 'event_ids count must be between 1 and 64' USING ERRCODE = 'P0001';
    END IF;
    IF array_position(p_event_ids, NULL::uuid) IS NOT NULL THEN
        RAISE EXCEPTION 'event_ids must not contain null entries' USING ERRCODE = 'P0001';
    END IF;
    SELECT count(DISTINCT x)::integer INTO v_distinct_cnt FROM unnest(p_event_ids) AS x;
    IF v_distinct_cnt <> v_total_events THEN
        RAISE EXCEPTION 'event_ids must not contain duplicates' USING ERRCODE = 'P0001';
    END IF;

    PERFORM 1 FROM atago.tenants t WHERE t.tenant_id = p_tenant_id FOR UPDATE;

    SELECT r.actor_id, r.issued_at_us, r.event_ids, r.owner_sig_ed25519, r.status, r.auth_error, r.enqueued_at
    INTO v_existing
    FROM atago.lane_b_quarantine_release_requests r
    WHERE r.tenant_id = p_tenant_id AND r.release_id = p_release_id
    FOR SHARE;

    IF FOUND THEN
        IF v_existing.actor_id <> p_actor_id OR v_existing.issued_at_us <> p_issued_at_us
           OR v_existing.event_ids <> p_event_ids OR v_existing.owner_sig_ed25519 <> p_owner_sig_ed25519 THEN
            RAISE EXCEPTION 'release_id % already exists with conflicting payload', p_release_id USING ERRCODE = '23505';
        END IF;
        RETURN QUERY
        SELECT v_existing.status, v_existing.auth_error, v_existing.enqueued_at,
               i.ord, i.event_id, i.status, i.reject_code
        FROM atago.lane_b_quarantine_release_items i
        WHERE i.tenant_id = p_tenant_id AND i.release_id = p_release_id
        ORDER BY i.ord ASC;
        RETURN;
    END IF;

    SELECT count(*)::integer INTO v_pending_reqs
    FROM atago.lane_b_quarantine_release_requests r
    WHERE r.tenant_id = p_tenant_id AND r.status = 'PENDING';
    IF v_pending_reqs >= 64 THEN
        RAISE EXCEPTION 'pending quarantine release queue full for tenant %', p_tenant_id USING ERRCODE = 'P0001';
    END IF;

    FOR v_ev, v_ord IN
        SELECT u.ev, (u.pos - 1)::integer FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos) ORDER BY u.pos
    LOOP
        SELECT q.quarantine_reason, d.status,
               (SELECT qr.resolution FROM atago.quarantine_resolutions qr WHERE qr.tenant_id = p_tenant_id AND qr.event_id = v_ev),
               EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = p_tenant_id AND l.event_id = v_ev)
        INTO v_reason, v_dev_status, v_res_mode, v_in_ledger
        FROM atago.quarantined_deltas q
        LEFT JOIN atago.tenant_devices d ON d.tenant_id = q.tenant_id AND d.device_id = q.device_id
        WHERE q.tenant_id = p_tenant_id AND q.event_id = v_ev;

        IF v_reason IS NULL THEN
            RAISE EXCEPTION 'quarantined event % not found in tenant %', v_ev, p_tenant_id USING ERRCODE = 'P0002';
        END IF;
        IF v_res_mode = 'DISMISSED' THEN
            RAISE EXCEPTION 'quarantined event % has already been dismissed', v_ev USING ERRCODE = 'P0001';
        END IF;
        IF (v_res_mode = 'RELEASED') <> v_in_ledger THEN
            RAISE EXCEPTION 'inconsistent quarantine resolution state for event %', v_ev USING ERRCODE = 'P0001';
        END IF;
        IF v_reason NOT IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED', 'REVOKED_OR_STALE_DEVICE') THEN
            RAISE EXCEPTION 'quarantine reason % cannot be released', v_reason USING ERRCODE = 'P0001';
        END IF;
        IF v_reason = 'REVOKED_OR_STALE_DEVICE' AND v_dev_status IS DISTINCT FROM 'ACTIVE' THEN
            RAISE EXCEPTION 'quarantine reason % cannot be released while device status is %',
                v_reason, COALESCE(v_dev_status, '<MISSING>') USING ERRCODE = 'P0001';
        END IF;
        IF NOT (v_res_mode = 'RELEASED' AND v_in_ledger) THEN
            v_all_applied := false;
        END IF;
    END LOOP;

    IF v_all_applied THEN v_req_status := 'COMPLETED'; v_completed_at := v_now;
    ELSE v_req_status := 'PENDING'; v_completed_at := NULL; END IF;

    INSERT INTO atago.lane_b_quarantine_release_requests (
        tenant_id, release_id, actor_id, issued_at_us, event_ids, owner_sig_ed25519, status, enqueued_at, updated_at, completed_at
    ) VALUES (
        p_tenant_id, p_release_id, p_actor_id, p_issued_at_us, p_event_ids, p_owner_sig_ed25519, v_req_status, v_now, v_now, v_completed_at
    );

    INSERT INTO atago.lane_b_quarantine_release_items (tenant_id, release_id, ord, event_id, status, updated_at)
    SELECT p_tenant_id, p_release_id, (u.pos - 1)::integer, u.ev,
           CASE
               WHEN EXISTS (SELECT 1 FROM atago.quarantine_resolutions qr WHERE qr.tenant_id = p_tenant_id AND qr.event_id = u.ev AND qr.resolution = 'RELEASED')
                AND EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = p_tenant_id AND l.event_id = u.ev)
               THEN 'ALREADY_APPLIED' ELSE 'PENDING'
           END,
           v_now
    FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos);

    RETURN QUERY
    SELECT v_req_status, NULL::text, v_now, i.ord, i.event_id, i.status, i.reject_code
    FROM atago.lane_b_quarantine_release_items i
    WHERE i.tenant_id = p_tenant_id AND i.release_id = p_release_id
    ORDER BY i.ord ASC;
END;
$$;

CREATE OR REPLACE FUNCTION atago.expire_quarantined_deltas_beyond_ttl(p_tenant_id uuid, p_now_us bigint) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
DECLARE v_ttl_us CONSTANT bigint := 7776000000000; v_cutoff bigint; v_count integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch in expire_quarantined_deltas_beyond_ttl' USING ERRCODE = '42501';
    END IF;
    IF p_now_us < 0 THEN RAISE EXCEPTION 'negative clock timestamp in expire_quarantined_deltas_beyond_ttl' USING ERRCODE = 'P0001'; END IF;
    IF p_now_us < v_ttl_us THEN RETURN 0; END IF;
    v_cutoff := p_now_us - v_ttl_us;
    INSERT INTO atago.quarantine_expirations (tenant_id, event_id, expired_at_us, expire_reason)
    SELECT q.tenant_id, q.event_id, p_now_us, 'QUARANTINE_EXPIRED'
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id
      AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED', 'REVOKED_OR_STALE_DEVICE', 'DUPLICATE_REVERSAL')
      AND q.occurred_at_us <= v_cutoff
      AND NOT EXISTS (SELECT 1 FROM atago.quarantine_resolutions r WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id)
      AND NOT EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id)
      AND NOT EXISTS (SELECT 1 FROM atago.quarantine_expirations e WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id)
    ON CONFLICT (tenant_id, event_id) DO NOTHING;
    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;

CREATE OR REPLACE FUNCTION atago.validate_projection_epoch_checkpoint() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
DECLARE
    v_ttl_us CONSTANT bigint := 7776000000000;
    v_prev_epoch bigint; v_prev_f bigint; v_prev_seq bigint; v_max_seq bigint; v_eff_win bigint; v_base_bound bigint;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch on projection_epoch_checkpoints insert' USING ERRCODE = '42501';
    END IF;
    SELECT c.epoch_seq, c.frontier_us, c.last_server_seq INTO v_prev_epoch, v_prev_f, v_prev_seq
    FROM atago.projection_epoch_checkpoints c
    WHERE c.tenant_id = NEW.tenant_id AND c.projector_name = NEW.projector_name
    ORDER BY c.epoch_seq DESC LIMIT 1;
    IF NOT FOUND THEN
        IF NEW.epoch_seq <> 1 THEN RAISE EXCEPTION 'first checkpoint epoch_seq must equal 1' USING ERRCODE = 'P0001'; END IF;
    ELSE
        IF NEW.epoch_seq <> v_prev_epoch + 1 THEN RAISE EXCEPTION 'checkpoint epoch_seq must increment sequentially' USING ERRCODE = 'P0001'; END IF;
        IF NEW.frontier_us < v_prev_f OR NEW.last_server_seq < v_prev_seq THEN RAISE EXCEPTION 'checkpoint frontier_us and last_server_seq must be monotonic' USING ERRCODE = 'P0001'; END IF;
        IF NEW.frontier_us = v_prev_f AND NEW.last_server_seq = v_prev_seq THEN RAISE EXCEPTION 'checkpoint must strictly advance frontier_us or last_server_seq' USING ERRCODE = 'P0001'; END IF;
    END IF;
    SELECT COALESCE(MAX(l.seq), 0) INTO v_max_seq FROM atago.append_only_ledger l WHERE l.tenant_id = NEW.tenant_id;
    IF NEW.last_server_seq > v_max_seq THEN RAISE EXCEPTION 'checkpoint last_server_seq exceeds append_only_ledger head' USING ERRCODE = 'P0001'; END IF;
    v_eff_win := GREATEST(NEW.offline_window_us, v_ttl_us);
    v_base_bound := CASE WHEN NEW.sealed_at_us >= v_eff_win THEN NEW.sealed_at_us - v_eff_win ELSE 0 END;
    IF NEW.frontier_us > v_base_bound THEN RAISE EXCEPTION 'checkpoint frontier_us exceeds safe offline compaction bound' USING ERRCODE = 'P0001'; END IF;
    IF EXISTS (SELECT 1 FROM atago.pending_causal_events p WHERE p.tenant_id = NEW.tenant_id AND p.occurred_at_us < NEW.frontier_us) THEN
        RAISE EXCEPTION 'DualCoordinateConsistency violated: active pending below frontier_us' USING ERRCODE = 'P0001';
    END IF;
    IF EXISTS (
        SELECT 1 FROM atago.quarantined_deltas q
        WHERE q.tenant_id = NEW.tenant_id
          AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED', 'REVOKED_OR_STALE_DEVICE')
          AND q.occurred_at_us < NEW.frontier_us
          AND NOT EXISTS (SELECT 1 FROM atago.quarantine_resolutions r WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id)
          AND NOT EXISTS (SELECT 1 FROM atago.quarantine_expirations e WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id)
          AND NOT EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id)
    ) THEN
        RAISE EXCEPTION 'DualCoordinateConsistency violated: active releasable quarantine below frontier_us' USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION atago.read_frontier_bounds(p_tenant_id uuid)
RETURNS TABLE (min_pending_occurred_at_us bigint, min_releasable_quarantine_occurred_at_us bigint, max_ledger_seq bigint)
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch in read_frontier_bounds' USING ERRCODE = '42501';
    END IF;
    RETURN QUERY SELECT
        (SELECT MIN(p.occurred_at_us) FROM atago.pending_causal_events p WHERE p.tenant_id = p_tenant_id),
        (SELECT MIN(q.occurred_at_us) FROM atago.quarantined_deltas q
         WHERE q.tenant_id = p_tenant_id
           AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED', 'REVOKED_OR_STALE_DEVICE')
           AND NOT EXISTS (SELECT 1 FROM atago.quarantine_resolutions r WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id)
           AND NOT EXISTS (SELECT 1 FROM atago.quarantine_expirations e WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id)
           AND NOT EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id)),
        (SELECT COALESCE(MAX(l.seq), 0)::bigint FROM atago.append_only_ledger l WHERE l.tenant_id = p_tenant_id);
END;
$$;

CREATE OR REPLACE FUNCTION atago.dismiss_quarantined_delta(
    p_tenant_id            uuid,
    p_event_id             uuid,
    p_dismiss_id           uuid,
    p_dismiss_actor_id     uuid,
    p_dismiss_issued_at_us bigint,
    p_dismiss_reason       text,
    p_dismiss_owner_sig    bytea
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
DECLARE v_quar_reason text; v_existing_res text;
BEGIN
    IF p_tenant_id IS NULL OR p_event_id IS NULL OR p_dismiss_id IS NULL OR p_dismiss_actor_id IS NULL
       OR p_dismiss_issued_at_us IS NULL OR p_dismiss_issued_at_us < 0 THEN
        RAISE EXCEPTION 'dismiss arguments must be non-negative with non-null ids' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session' USING ERRCODE = 'P0001';
    END IF;
    IF p_dismiss_reason IS DISTINCT FROM 'DUPLICATE_REVERSAL' THEN
        RAISE EXCEPTION 'dismiss reason % is not allowed', COALESCE(p_dismiss_reason, '<NULL>') USING ERRCODE = 'P0001';
    END IF;
    IF p_dismiss_owner_sig IS NULL OR octet_length(p_dismiss_owner_sig) <> 64 THEN
        RAISE EXCEPTION 'owner dismiss signature must be exactly 64 bytes' USING ERRCODE = 'P0001';
    END IF;

    SELECT q.quarantine_reason INTO v_quar_reason FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id AND q.event_id = p_event_id;
    IF v_quar_reason IS NULL THEN
        RAISE EXCEPTION 'quarantined event % not found in tenant %', p_event_id, p_tenant_id USING ERRCODE = 'P0001';
    END IF;
    IF v_quar_reason <> 'DUPLICATE_REVERSAL' THEN
        RAISE EXCEPTION 'quarantine reason % cannot be dismissed', v_quar_reason USING ERRCODE = 'P0001';
    END IF;

    SELECT r.resolution INTO v_existing_res FROM atago.quarantine_resolutions r
    WHERE r.tenant_id = p_tenant_id AND r.event_id = p_event_id;
    IF v_existing_res = 'DISMISSED' THEN RETURN 'ALREADY_DISMISSED'; END IF;
    IF v_existing_res IS NOT NULL THEN
        RAISE EXCEPTION 'quarantined event % already has resolution %', p_event_id, v_existing_res USING ERRCODE = 'P0001';
    END IF;
    IF EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = p_tenant_id AND l.event_id = p_event_id) THEN
        RAISE EXCEPTION 'event % already present in append_only_ledger', p_event_id USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.quarantine_resolutions (
        tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519, dismiss_reason
    ) VALUES (
        p_tenant_id, p_event_id, 'DISMISSED', p_dismiss_id, p_dismiss_actor_id,
        p_dismiss_issued_at_us, p_dismiss_owner_sig, p_dismiss_reason
    );
    RETURN 'DISMISSED';
END;
$$;

CREATE TABLE atago.lane_b_quarantine_dismiss_requests (
    tenant_id         uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    dismiss_id        uuid        NOT NULL,
    actor_id          uuid        NOT NULL,
    issued_at_us      bigint      NOT NULL CHECK (issued_at_us >= 0),
    reason            text        NOT NULL CHECK (reason = 'DUPLICATE_REVERSAL'),
    event_ids         uuid[]      NOT NULL CHECK (cardinality(event_ids) >= 1 AND cardinality(event_ids) <= 64),
    owner_sig_ed25519 bytea       NOT NULL CHECK (octet_length(owner_sig_ed25519) = 64),
    status            text        NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'REJECTED')),
    auth_error        text        NULL,
    claimed_at        timestamptz NULL,
    claimed_by        text        NULL,
    enqueued_at       timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    completed_at      timestamptz NULL,
    PRIMARY KEY (tenant_id, dismiss_id),
    CONSTRAINT fk_lane_b_qd_actor FOREIGN KEY (tenant_id, actor_id) REFERENCES atago.actors (tenant_id, actor_id),
    CONSTRAINT chk_lane_b_qd_completion CHECK (
        (status = 'PENDING' AND auth_error IS NULL AND completed_at IS NULL)
        OR (status = 'COMPLETED' AND auth_error IS NULL AND completed_at IS NOT NULL)
        OR (status = 'REJECTED' AND auth_error IS NOT NULL AND completed_at IS NOT NULL)
    )
);

CREATE INDEX idx_lane_b_qd_pending
    ON atago.lane_b_quarantine_dismiss_requests (tenant_id, enqueued_at, dismiss_id)
    WHERE status = 'PENDING';

ALTER TABLE atago.lane_b_quarantine_dismiss_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_quarantine_dismiss_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.lane_b_quarantine_dismiss_requests
    FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

CREATE TABLE atago.lane_b_quarantine_dismiss_items (
    tenant_id  uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    dismiss_id uuid        NOT NULL,
    ord        integer     NOT NULL CHECK (ord >= 0),
    event_id   uuid        NOT NULL,
    status     text        NOT NULL CHECK (status IN (
        'PENDING', 'DISMISSED', 'ALREADY_DISMISSED', 'QUARANTINE_EXPIRED',
        'NOT_FOUND', 'NON_DISMISSIBLE_REASON', 'ALREADY_IN_LEDGER', 'INVALID_DATABASE_STATE'
    )),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, dismiss_id, event_id),
    UNIQUE (tenant_id, dismiss_id, ord),
    CONSTRAINT fk_lane_b_qdi_request FOREIGN KEY (tenant_id, dismiss_id) REFERENCES atago.lane_b_quarantine_dismiss_requests (tenant_id, dismiss_id),
    CONSTRAINT fk_lane_b_qdi_delta FOREIGN KEY (tenant_id, event_id) REFERENCES atago.quarantined_deltas (tenant_id, event_id)
);

ALTER TABLE atago.lane_b_quarantine_dismiss_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_quarantine_dismiss_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.lane_b_quarantine_dismiss_items
    FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

CREATE OR REPLACE FUNCTION atago.forbid_lane_b_dismiss_expired_quarantine()
RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM atago.quarantine_expirations e WHERE e.tenant_id = NEW.tenant_id AND e.event_id = NEW.event_id) THEN
        RAISE EXCEPTION 'lane_b dismiss request contains QUARANTINE_EXPIRED event' USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION atago.forbid_lane_b_dismiss_expired_quarantine() FROM PUBLIC;

CREATE TRIGGER trg_lane_b_dismiss_queue_block_expired
    BEFORE INSERT ON atago.lane_b_quarantine_dismiss_items
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_lane_b_dismiss_expired_quarantine();

CREATE OR REPLACE FUNCTION atago.lane_b_enqueue_quarantine_dismiss(
    p_tenant_id         uuid,
    p_dismiss_id        uuid,
    p_actor_id          uuid,
    p_issued_at_us      bigint,
    p_reason            text,
    p_event_ids         uuid[],
    p_owner_sig_ed25519 bytea
) RETURNS TABLE (
    request_status text, auth_error text, enqueued_at timestamptz,
    item_ord integer, item_event_id uuid, item_status text
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE
    v_now timestamptz := now(); v_sess_tenant uuid; v_sess_actor uuid;
    v_total_events integer; v_distinct_cnt integer; v_pending_reqs integer := 0;
    v_existing record; v_ev uuid; v_ord integer; v_reason text; v_res_mode text;
    v_in_ledger boolean; v_all_dismissed boolean := true; v_req_status text; v_completed_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_dismiss_id IS NULL OR p_actor_id IS NULL OR p_issued_at_us IS NULL
       OR p_reason IS NULL OR p_event_ids IS NULL OR p_owner_sig_ed25519 IS NULL THEN
        RAISE EXCEPTION 'quarantine dismiss arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;
    SELECT s.tenant_id, s.actor_id INTO v_sess_tenant, v_sess_actor FROM atago.current_lane_b_session() s;
    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;
    IF p_actor_id IS DISTINCT FROM v_sess_actor THEN
        RAISE EXCEPTION 'actor_id does not match active Jalur B OWNER session' USING ERRCODE = 'P0001';
    END IF;
    IF p_issued_at_us < 0 THEN RAISE EXCEPTION 'issued_at_us must be non-negative' USING ERRCODE = 'P0001'; END IF;
    IF p_reason IS DISTINCT FROM 'DUPLICATE_REVERSAL' THEN RAISE EXCEPTION 'dismiss reason % cannot be enqueued', p_reason USING ERRCODE = 'P0001'; END IF;
    IF octet_length(p_owner_sig_ed25519) <> 64 THEN RAISE EXCEPTION 'owner_sig_ed25519 must be 64 bytes' USING ERRCODE = 'P0001'; END IF;
    v_total_events := cardinality(p_event_ids);
    IF v_total_events < 1 OR v_total_events > 64 THEN RAISE EXCEPTION 'event_ids count must be between 1 and 64' USING ERRCODE = 'P0001'; END IF;
    IF array_position(p_event_ids, NULL::uuid) IS NOT NULL THEN RAISE EXCEPTION 'event_ids must not contain null entries' USING ERRCODE = 'P0001'; END IF;
    SELECT count(DISTINCT x)::integer INTO v_distinct_cnt FROM unnest(p_event_ids) AS x;
    IF v_distinct_cnt <> v_total_events THEN RAISE EXCEPTION 'event_ids must not contain duplicates' USING ERRCODE = 'P0001'; END IF;

    PERFORM 1 FROM atago.tenants t WHERE t.tenant_id = p_tenant_id FOR UPDATE;

    SELECT r.actor_id, r.issued_at_us, r.reason, r.event_ids, r.owner_sig_ed25519, r.status, r.auth_error, r.enqueued_at
    INTO v_existing FROM atago.lane_b_quarantine_dismiss_requests r
    WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id FOR SHARE;
    IF FOUND THEN
        IF v_existing.actor_id <> p_actor_id OR v_existing.issued_at_us <> p_issued_at_us
           OR v_existing.reason <> p_reason OR v_existing.event_ids <> p_event_ids
           OR v_existing.owner_sig_ed25519 <> p_owner_sig_ed25519 THEN
            RAISE EXCEPTION 'dismiss_id % already exists with conflicting payload', p_dismiss_id USING ERRCODE = '23505';
        END IF;
        RETURN QUERY SELECT v_existing.status, v_existing.auth_error, v_existing.enqueued_at, i.ord, i.event_id, i.status
        FROM atago.lane_b_quarantine_dismiss_items i WHERE i.tenant_id = p_tenant_id AND i.dismiss_id = p_dismiss_id ORDER BY i.ord ASC;
        RETURN;
    END IF;

    SELECT count(*)::integer INTO v_pending_reqs FROM atago.lane_b_quarantine_dismiss_requests r
    WHERE r.tenant_id = p_tenant_id AND r.status = 'PENDING';
    IF v_pending_reqs >= 64 THEN RAISE EXCEPTION 'pending quarantine dismiss queue full for tenant %', p_tenant_id USING ERRCODE = 'P0001'; END IF;

    FOR v_ev, v_ord IN SELECT u.ev, (u.pos - 1)::integer FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos) ORDER BY u.pos
    LOOP
        SELECT q.quarantine_reason,
               (SELECT qr.resolution FROM atago.quarantine_resolutions qr WHERE qr.tenant_id = p_tenant_id AND qr.event_id = v_ev),
               EXISTS (SELECT 1 FROM atago.append_only_ledger l WHERE l.tenant_id = p_tenant_id AND l.event_id = v_ev)
        INTO v_reason, v_res_mode, v_in_ledger FROM atago.quarantined_deltas q WHERE q.tenant_id = p_tenant_id AND q.event_id = v_ev;
        IF v_reason IS NULL THEN RAISE EXCEPTION 'quarantined event % not found in tenant %', v_ev, p_tenant_id USING ERRCODE = 'P0002'; END IF;
        IF v_reason <> 'DUPLICATE_REVERSAL' THEN RAISE EXCEPTION 'quarantine reason % cannot be dismissed', v_reason USING ERRCODE = 'P0001'; END IF;
        IF v_in_ledger OR (v_res_mode IS NOT NULL AND v_res_mode <> 'DISMISSED') THEN
            RAISE EXCEPTION 'quarantined event % cannot be dismissed because it was released', v_ev USING ERRCODE = 'P0001';
        END IF;
        IF v_res_mode IS DISTINCT FROM 'DISMISSED' THEN v_all_dismissed := false; END IF;
    END LOOP;

    IF v_all_dismissed THEN v_req_status := 'COMPLETED'; v_completed_at := v_now;
    ELSE v_req_status := 'PENDING'; v_completed_at := NULL; END IF;

    INSERT INTO atago.lane_b_quarantine_dismiss_requests (
        tenant_id, dismiss_id, actor_id, issued_at_us, reason, event_ids, owner_sig_ed25519, status, enqueued_at, updated_at, completed_at
    ) VALUES (
        p_tenant_id, p_dismiss_id, p_actor_id, p_issued_at_us, p_reason, p_event_ids, p_owner_sig_ed25519, v_req_status, v_now, v_now, v_completed_at
    );

    INSERT INTO atago.lane_b_quarantine_dismiss_items (tenant_id, dismiss_id, ord, event_id, status, updated_at)
    SELECT p_tenant_id, p_dismiss_id, (u.pos - 1)::integer, u.ev,
           CASE WHEN EXISTS (SELECT 1 FROM atago.quarantine_resolutions qr WHERE qr.tenant_id = p_tenant_id AND qr.event_id = u.ev AND qr.resolution = 'DISMISSED')
                THEN 'ALREADY_DISMISSED' ELSE 'PENDING' END,
           v_now
    FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos);

    RETURN QUERY SELECT v_req_status, NULL::text, v_now, i.ord, i.event_id, i.status
    FROM atago.lane_b_quarantine_dismiss_items i WHERE i.tenant_id = p_tenant_id AND i.dismiss_id = p_dismiss_id ORDER BY i.ord ASC;
END;
$$;

CREATE OR REPLACE FUNCTION atago.worker_claim_quarantine_dismisses(
    p_tenant_id uuid, p_worker_id text, p_limit integer DEFAULT 16, p_stale_secs integer DEFAULT 120
) RETURNS TABLE (
    dismiss_id uuid, actor_id uuid, issued_at_us bigint, reason text,
    event_ids uuid[], owner_sig_ed25519 bytea, pending_event_ids uuid[]
)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_now timestamptz := now(); v_stale_before timestamptz; v_frozen_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_worker_id IS NULL OR length(trim(p_worker_id)) = 0
       OR p_limit IS NULL OR p_limit < 1 OR p_limit > 64 OR p_stale_secs IS NULL OR p_stale_secs < 1 OR p_stale_secs > 3600 THEN
        RAISE EXCEPTION 'worker claim quarantine dismiss arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN RAISE EXCEPTION 'tenant does not match the session' USING ERRCODE = 'P0001'; END IF;
    SELECT t.lane_b_frozen_at INTO v_frozen_at FROM atago.tenants t WHERE t.tenant_id = p_tenant_id;
    IF v_frozen_at IS NOT NULL THEN RETURN; END IF;
    v_stale_before := v_now - make_interval(secs => p_stale_secs);
    RETURN QUERY
    WITH picked AS (
        SELECT r.tenant_id, r.dismiss_id FROM atago.lane_b_quarantine_dismiss_requests r
        WHERE r.tenant_id = p_tenant_id AND r.status = 'PENDING' AND (r.claimed_at IS NULL OR r.claimed_at <= v_stale_before)
        ORDER BY r.enqueued_at ASC, r.dismiss_id ASC LIMIT p_limit FOR UPDATE OF r SKIP LOCKED
    ),
    claimed AS (
        UPDATE atago.lane_b_quarantine_dismiss_requests r SET claimed_at = v_now, claimed_by = p_worker_id, updated_at = v_now
        FROM picked p WHERE r.tenant_id = p.tenant_id AND r.dismiss_id = p.dismiss_id
        RETURNING r.tenant_id, r.dismiss_id, r.actor_id, r.issued_at_us, r.reason, r.event_ids, r.owner_sig_ed25519, r.enqueued_at
    )
    SELECT c.dismiss_id, c.actor_id, c.issued_at_us, c.reason, c.event_ids, c.owner_sig_ed25519,
           COALESCE((SELECT array_agg(i.event_id ORDER BY i.ord ASC) FROM atago.lane_b_quarantine_dismiss_items i
                     WHERE i.tenant_id = c.tenant_id AND i.dismiss_id = c.dismiss_id AND i.status = 'PENDING'), ARRAY[]::uuid[])
    FROM claimed c ORDER BY c.enqueued_at ASC, c.dismiss_id ASC;
END;
$$;

CREATE OR REPLACE FUNCTION atago.worker_record_quarantine_dismiss_outcome(
    p_tenant_id uuid, p_dismiss_id uuid, p_worker_id text, p_auth_error text, p_item_outcomes jsonb
) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_now timestamptz := now(); v_req_status text; v_claimed_by text; v_elem jsonb; v_ev uuid; v_item_status text; v_has_pending boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_dismiss_id IS NULL OR p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
        RAISE EXCEPTION 'worker record quarantine dismiss arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN RAISE EXCEPTION 'tenant does not match the session' USING ERRCODE = 'P0001'; END IF;
    SELECT r.status, r.claimed_by INTO v_req_status, v_claimed_by FROM atago.lane_b_quarantine_dismiss_requests r
    WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'dismiss request % not found in tenant %', p_dismiss_id, p_tenant_id USING ERRCODE = 'P0002'; END IF;
    IF v_req_status <> 'PENDING' THEN RETURN v_req_status; END IF;
    IF v_claimed_by IS DISTINCT FROM p_worker_id THEN RAISE EXCEPTION 'dismiss request % is claimed by another worker', p_dismiss_id USING ERRCODE = 'P0001'; END IF;
    IF p_auth_error IS NOT NULL THEN
        UPDATE atago.lane_b_quarantine_dismiss_requests r SET status = 'REJECTED', auth_error = p_auth_error,
            claimed_at = NULL, claimed_by = NULL, updated_at = v_now, completed_at = v_now
        WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id;
        RETURN 'REJECTED';
    END IF;
    IF p_item_outcomes IS NULL THEN
        UPDATE atago.lane_b_quarantine_dismiss_requests r SET claimed_at = NULL, claimed_by = NULL, updated_at = v_now
        WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id;
        RETURN 'PENDING';
    END IF;
    IF jsonb_typeof(p_item_outcomes) <> 'array' THEN RAISE EXCEPTION 'p_item_outcomes must be a JSON array or null' USING ERRCODE = 'P0001'; END IF;
    FOR v_elem IN SELECT value FROM jsonb_array_elements(p_item_outcomes)
    LOOP
        v_ev := (v_elem->>'event_id')::uuid;
        v_item_status := v_elem->>'status';
        IF v_ev IS NULL OR v_item_status IS NULL OR v_item_status NOT IN (
            'DISMISSED', 'ALREADY_DISMISSED', 'QUARANTINE_EXPIRED', 'NOT_FOUND',
            'NON_DISMISSIBLE_REASON', 'ALREADY_IN_LEDGER', 'INVALID_DATABASE_STATE'
        ) THEN
            RAISE EXCEPTION 'invalid quarantine dismiss item outcome status %', COALESCE(v_item_status, '<NULL>') USING ERRCODE = 'P0001';
        END IF;
        UPDATE atago.lane_b_quarantine_dismiss_items i SET status = v_item_status, updated_at = v_now
        WHERE i.tenant_id = p_tenant_id AND i.dismiss_id = p_dismiss_id AND i.event_id = v_ev AND i.status = 'PENDING';
    END LOOP;
    SELECT EXISTS (SELECT 1 FROM atago.lane_b_quarantine_dismiss_items i
        WHERE i.tenant_id = p_tenant_id AND i.dismiss_id = p_dismiss_id AND i.status = 'PENDING') INTO v_has_pending;
    IF v_has_pending THEN
        UPDATE atago.lane_b_quarantine_dismiss_requests r SET claimed_at = NULL, claimed_by = NULL, updated_at = v_now
        WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id;
        RETURN 'PENDING';
    END IF;
    UPDATE atago.lane_b_quarantine_dismiss_requests r SET status = 'COMPLETED', claimed_at = NULL, claimed_by = NULL, updated_at = v_now, completed_at = v_now
    WHERE r.tenant_id = p_tenant_id AND r.dismiss_id = p_dismiss_id;
    RETURN 'COMPLETED';
END;
$$;

REVOKE ALL ON TABLE
    atago.projection_epoch_checkpoint_catalog,
    atago.projection_epoch_checkpoint_costs,
    atago.projection_epoch_checkpoint_journals,
    atago.lane_b_quarantine_dismiss_requests,
    atago.lane_b_quarantine_dismiss_items
FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE
    atago.projection_epoch_checkpoint_catalog,
    atago.projection_epoch_checkpoint_costs,
    atago.projection_epoch_checkpoint_journals
TO atago_projector;

GRANT SELECT ON TABLE
    atago.projection_epoch_checkpoint_catalog,
    atago.projection_epoch_checkpoint_costs,
    atago.projection_epoch_checkpoint_journals,
    atago.lane_b_quarantine_dismiss_requests,
    atago.lane_b_quarantine_dismiss_items
TO atago_auditor, atago_owner_reader;

REVOKE ALL ON FUNCTION atago.dismiss_quarantined_delta(uuid, uuid, uuid, uuid, bigint, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dismiss_quarantined_delta(uuid, uuid, uuid, uuid, bigint, text, bytea) TO atago_admit;

REVOKE ALL ON FUNCTION atago.lane_b_enqueue_quarantine_dismiss(uuid, uuid, uuid, bigint, text, uuid[], bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_enqueue_quarantine_dismiss(uuid, uuid, uuid, bigint, text, uuid[], bytea) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.worker_claim_quarantine_dismisses(uuid, text, integer, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.worker_claim_quarantine_dismisses(uuid, text, integer, integer) TO atago_admit;

REVOKE ALL ON FUNCTION atago.worker_record_quarantine_dismiss_outcome(uuid, uuid, text, text, jsonb) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.worker_record_quarantine_dismiss_outcome(uuid, uuid, text, text, jsonb) TO atago_admit;

RESET ROLE;

ALTER FUNCTION atago.forbid_lane_b_dismiss_expired_quarantine() OWNER TO atago_rls_resolver;
