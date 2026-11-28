SET ROLE atago_migrator;

-- ADR-0118 (Butir 1.2):
-- 1. Alasan karantina baru PENDING_CAPACITY_EXCEEDED saat antrean pending_causal_events penuh.
-- 2. Batas horizon perangkat STALE (Opsi A): masa tenggang 90 hari setelah lease_expires_at
--    sebelum promosi permanen menjadi REVOKED.
-- 3. Pagar keras tingkat basis data (10.000 baris pending per tenant) di apply_admitted()
--    sebagai pertahanan lapisan kedua di luar batas worker.conf (max_pending_per_tenant).

ALTER TABLE atago.quarantined_deltas
    DROP CONSTRAINT IF EXISTS chk_quarantined_deltas_reason;

ALTER TABLE atago.quarantined_deltas
    ADD CONSTRAINT chk_quarantined_deltas_reason
    CHECK (quarantine_reason IN (
        'REVOKED_OR_STALE_DEVICE',
        'DUPLICATE_REVERSAL',
        'CLOCK_ROLLBACK_SUSPECTED',
        'OFFLINE_WINDOW_EXCEEDED',
        'ENTRY_ID_COLLISION',
        'NO_JOURNAL_ROWS',
        'PENDING_CAPACITY_EXCEEDED'
    ));

CREATE OR REPLACE FUNCTION atago.expire_stale_devices_beyond_horizon(
    p_tenant_id uuid,
    p_now_us    bigint
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_now_ts       timestamptz;
    v_updated_rows integer := 0;
BEGIN
    IF p_tenant_id IS NULL OR p_now_us IS NULL OR p_now_us < 0 THEN
        RAISE EXCEPTION 'tenant_id and non-negative now_us are required'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    v_now_ts := to_timestamp(p_now_us::numeric / 1000000.0);

    UPDATE atago.tenant_devices
    SET status     = 'REVOKED',
        revoked_at = COALESCE(revoked_at, v_now_ts)
    WHERE tenant_id = p_tenant_id
      AND status = 'STALE'
      AND lease_expires_at + interval '90 days' <= v_now_ts;

    GET DIAGNOSTICS v_updated_rows = ROW_COUNT;
    RETURN v_updated_rows;
END;
$$;

REVOKE ALL ON FUNCTION atago.expire_stale_devices_beyond_horizon(uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.expire_stale_devices_beyond_horizon(uuid, bigint) TO atago_admit;

CREATE OR REPLACE FUNCTION atago.apply_admitted(
    p_tenant_id         uuid,
    p_device_id         uuid,
    p_event_id          uuid,
    p_decision          text,
    p_prev_event_hash   bytea,
    p_event_hash        bytea,
    p_new_device_head   bytea,
    p_occurred_at_us    bigint,
    p_payload           bytea,
    p_reversal_of       uuid,
    p_quarantine_reason text,
    p_entries           jsonb,
    p_seal_key_id       text,
    p_seal_sig          bytea
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_seal_pub         bytea;
    v_seal_msg         bytea;
    v_elem             jsonb;
    v_idx              integer := 0;
    v_side             text;
    v_amount           bigint;
    v_debit            numeric := 0;
    v_credit           numeric := 0;
    v_pending_count    bigint := 0;
    v_pending_rows     bigint := 0;
    v_quarantine_rows  bigint := 0;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL OR p_event_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id, device_id, and event_id must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_occurred_at_us IS NULL OR p_occurred_at_us < 0 THEN
        RAISE EXCEPTION 'occurred_at_us must be non-negative'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_decision NOT IN ('ADMIT_LEDGER', 'PENDING_CAUSAL', 'QUARANTINE') THEN
        RAISE EXCEPTION 'decision % cannot be sealed or applied', COALESCE(p_decision, '<NULL>')
            USING ERRCODE = 'P0001';
    END IF;

    IF p_seal_sig IS NULL OR octet_length(p_seal_sig) <> 64 THEN
        RAISE EXCEPTION 'seal signature must be exactly 64 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_prev_event_hash IS NULL OR octet_length(p_prev_event_hash) <> 32
       OR p_event_hash IS NULL OR octet_length(p_event_hash) <> 32
       OR (p_new_device_head IS NOT NULL AND octet_length(p_new_device_head) <> 32) THEN
        RAISE EXCEPTION 'chain hashes must be 32 bytes and device head must be null or 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT s.ed25519_pub
    INTO v_seal_pub
    FROM atago.server_seal_keys s
    WHERE s.key_id = p_seal_key_id
      AND s.is_active = true;

    IF v_seal_pub IS NULL THEN
        RAISE EXCEPTION 'unknown or inactive seal key %', COALESCE(p_seal_key_id, '<NULL>')
            USING ERRCODE = 'P0001';
    END IF;

    -- Seal preimage (SAD 4.4, frozen contract):
    -- UTF-8 "ATAGO_ADMIT_SEAL_V1:" || decision || ":" || tenant_id(16) || device_id(16)
    --   || event_id(16) || prev_event_hash(32) || event_hash(32)
    v_seal_msg := convert_to('ATAGO_ADMIT_SEAL_V1:' || p_decision || ':', 'UTF8')
               || uuid_send(p_tenant_id)
               || uuid_send(p_device_id)
               || uuid_send(p_event_id)
               || p_prev_event_hash
               || p_event_hash;

    IF NOT atago.atago_ed25519_verify(p_seal_sig, v_seal_msg, v_seal_pub) THEN
        RAISE EXCEPTION 'invalid Ed25519 process seal signature'
            USING ERRCODE = 'P0001';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM atago.tenant_devices d
        WHERE d.tenant_id = p_tenant_id AND d.device_id = p_device_id
    ) THEN
        RAISE EXCEPTION 'device % does not belong to tenant %', p_device_id, p_tenant_id
            USING ERRCODE = 'P0001';
    END IF;

    -- Idempotent on event_id (SAD 7.3 item 5 and 7.5)
    IF EXISTS (
        SELECT 1 FROM atago.append_only_ledger l
        WHERE l.tenant_id = p_tenant_id AND l.event_id = p_event_id
    ) THEN
        RETURN 'ALREADY_APPLIED';
    END IF;

    -- ADR-0078: a NULL device head is valid only for an event parked as pending, and never for
    -- a new PENDING_CAUSAL (which must move the head, ADR-0083).
    IF p_new_device_head IS NULL AND (
        p_decision = 'PENDING_CAUSAL'
        OR NOT EXISTS (
            SELECT 1 FROM atago.pending_causal_events q
            WHERE q.tenant_id = p_tenant_id AND q.event_id = p_event_id
        )
    ) THEN
        RAISE EXCEPTION 'device head may be null only when reprocessing a pending event'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_decision = 'ADMIT_LEDGER' THEN
        IF p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) < 2 THEN
            RAISE EXCEPTION 'ADMIT_LEDGER requires at least 2 journal entries'
                USING ERRCODE = '23514';
        END IF;

        INSERT INTO atago.append_only_ledger (
            tenant_id, event_id, device_id, prev_event_hash, event_hash,
            occurred_at_us, payload, reversal_of, seal_key_id, seal_sig
        ) VALUES (
            p_tenant_id, p_event_id, p_device_id, p_prev_event_hash, p_event_hash,
            p_occurred_at_us, p_payload, p_reversal_of, p_seal_key_id, p_seal_sig
        );

        FOR v_elem IN SELECT value FROM jsonb_array_elements(p_entries)
        LOOP
            v_side := v_elem->>'side';
            v_amount := (v_elem->>'amount_minor')::bigint;

            IF v_amount IS NULL OR v_amount <= 0 OR v_side NOT IN ('DEBIT', 'CREDIT') THEN
                RAISE EXCEPTION 'invalid journal entry line at index %', v_idx
                    USING ERRCODE = '23514';
            END IF;

            IF v_side = 'DEBIT' THEN v_debit := v_debit + v_amount;
            ELSE v_credit := v_credit + v_amount; END IF;

            INSERT INTO atago.ledger_entries (
                tenant_id, event_id, entry_id, line_no, account_code, side, amount_minor
            ) VALUES (
                p_tenant_id, p_event_id, (v_elem->>'entry_id')::uuid, v_idx,
                v_elem->>'account_code', v_side, v_amount
            );

            v_idx := v_idx + 1;
        END LOOP;

        IF v_debit <= 0 OR v_debit <> v_credit THEN
            RAISE EXCEPTION 'unbalanced journal entries (debit=%, credit=%)', v_debit, v_credit
                USING ERRCODE = '23514';
        END IF;

        INSERT INTO atago.tenant_chain_heads (tenant_id, head_event_id, head_event_hash, updated_at)
        VALUES (p_tenant_id, p_event_id, p_event_hash, now())
        ON CONFLICT (tenant_id) DO UPDATE
            SET head_event_id   = EXCLUDED.head_event_id,
                head_event_hash = EXCLUDED.head_event_hash,
                updated_at      = now();

        UPDATE atago.tenant_devices
        SET device_head_hash = COALESCE(p_new_device_head, device_head_hash),
            last_accepted_occurred_at = CASE
                WHEN p_new_device_head IS NULL THEN last_accepted_occurred_at
                ELSE GREATEST(
                    COALESCE(last_accepted_occurred_at, p_occurred_at_us),
                    p_occurred_at_us
                )
            END,
            last_seen_at = now()
        WHERE tenant_id = p_tenant_id AND device_id = p_device_id;

        DELETE FROM atago.pending_causal_events
        WHERE tenant_id = p_tenant_id AND event_id = p_event_id;

        RETURN 'APPLIED';

    ELSIF p_decision = 'PENDING_CAUSAL' THEN
        IF p_reversal_of IS NULL THEN
            RAISE EXCEPTION 'PENDING_CAUSAL requires reversal_of parent id'
                USING ERRCODE = 'P0001';
        END IF;

        SELECT COUNT(*)
        INTO v_pending_count
        FROM atago.pending_causal_events q
        WHERE q.tenant_id = p_tenant_id
          AND q.event_id <> p_event_id;

        IF v_pending_count >= 10000 THEN
            RAISE EXCEPTION 'pending_causal_events hard capacity exceeded for tenant %', p_tenant_id
                USING ERRCODE = 'P0001';
        END IF;

        INSERT INTO atago.pending_causal_events (
            tenant_id, event_id, device_id, reversal_of, occurred_at_us,
            payload, seal_key_id, seal_sig
        ) VALUES (
            p_tenant_id, p_event_id, p_device_id, p_reversal_of, p_occurred_at_us,
            p_payload, p_seal_key_id, p_seal_sig
        )
        ON CONFLICT (tenant_id, event_id) DO NOTHING;

        GET DIAGNOSTICS v_pending_rows = ROW_COUNT;
        IF v_pending_rows = 1 THEN
            UPDATE atago.tenant_devices
            SET device_head_hash = p_new_device_head,
                last_accepted_occurred_at = GREATEST(
                    COALESCE(last_accepted_occurred_at, p_occurred_at_us),
                    p_occurred_at_us
                )
            WHERE tenant_id = p_tenant_id AND device_id = p_device_id;
        END IF;

        RETURN 'PENDING_RECORDED';

    ELSE
        -- QUARANTINE
        IF p_quarantine_reason IS NULL THEN
            RAISE EXCEPTION 'QUARANTINE requires quarantine_reason'
                USING ERRCODE = 'P0001';
        END IF;

        INSERT INTO atago.quarantined_deltas (
            tenant_id, event_id, device_id, quarantine_reason, reversal_of,
            occurred_at_us, payload, seal_key_id, seal_sig
        ) VALUES (
            p_tenant_id, p_event_id, p_device_id, p_quarantine_reason, p_reversal_of,
            p_occurred_at_us, p_payload, p_seal_key_id, p_seal_sig
        )
        ON CONFLICT (tenant_id, event_id) DO NOTHING;

        GET DIAGNOSTICS v_quarantine_rows = ROW_COUNT;
        IF v_quarantine_rows = 1 AND p_new_device_head IS NOT NULL THEN
            UPDATE atago.tenant_devices
            SET device_head_hash = p_new_device_head,
                last_accepted_occurred_at = GREATEST(
                    COALESCE(last_accepted_occurred_at, p_occurred_at_us),
                    p_occurred_at_us
                )
            WHERE tenant_id = p_tenant_id AND device_id = p_device_id;
        END IF;

        DELETE FROM atago.pending_causal_events
        WHERE tenant_id = p_tenant_id AND event_id = p_event_id;

        RETURN 'QUARANTINED';
    END IF;
END;
$$;

RESET ROLE;
