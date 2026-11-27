SET ROLE atago_migrator;

-- ADR-0111 A4.2: high-water mark timestamp perangkat untuk deteksi jam dimundurkan (#14b).
ALTER TABLE atago.tenant_devices
    ADD COLUMN last_accepted_occurred_at bigint NULL
    CHECK (last_accepted_occurred_at IS NULL OR last_accepted_occurred_at >= 0);

-- ADR-0111 A4.1: perluas alasan karantina pada quarantined_deltas tanpa menghapus immutability.
ALTER TABLE atago.quarantined_deltas
    DROP CONSTRAINT IF EXISTS quarantined_deltas_quarantine_reason_check;

ALTER TABLE atago.quarantined_deltas
    ADD CONSTRAINT chk_quarantined_deltas_reason
    CHECK (quarantine_reason IN (
        'REVOKED_OR_STALE_DEVICE',
        'DUPLICATE_REVERSAL',
        'CLOCK_ROLLBACK_SUSPECTED',
        'OFFLINE_WINDOW_EXCEEDED'
    ));

-- ADR-0111 A4.5: catat resolusi pelepasan karantina secara append-only & FORCE RLS.
CREATE TABLE atago.quarantine_resolutions (
    tenant_id         uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id          uuid NOT NULL,
    resolution        text NOT NULL CHECK (resolution IN ('RELEASED')),
    release_id        uuid NOT NULL,
    actor_id          uuid NOT NULL,
    issued_at_us      bigint NOT NULL CHECK (issued_at_us >= 0),
    owner_sig_ed25519 bytea NOT NULL CHECK (octet_length(owner_sig_ed25519) = 64),
    resolved_at       timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT fk_quarantine_resolutions_delta
        FOREIGN KEY (tenant_id, event_id)
        REFERENCES atago.quarantined_deltas (tenant_id, event_id)
);

CREATE INDEX idx_quarantine_resolutions_tenant_release
    ON atago.quarantine_resolutions (tenant_id, release_id);

CREATE OR REPLACE FUNCTION atago.reject_quarantine_resolution_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'quarantine_resolutions is append-only'
        USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_quarantine_resolutions_append_only
    BEFORE UPDATE OR DELETE ON atago.quarantine_resolutions
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_quarantine_resolution_mutation();

ALTER TABLE atago.quarantine_resolutions ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.quarantine_resolutions FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.quarantine_resolutions
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.quarantine_resolutions FROM PUBLIC;
GRANT SELECT ON atago.quarantine_resolutions TO
    atago_admit,
    atago_auditor,
    atago_owner_reader;
GRANT SELECT ON atago.quarantined_deltas TO atago_owner_reader;

-- Pembaruan apply_admitted(): pertahankan seluruh kontrak ADR-0078/0083/0109 dan
-- perbarui last_accepted_occurred_at secara monoton saat kepala perangkat bergerak.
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

        -- When p_new_device_head IS NULL (pending reprocess), preserve last_accepted_occurred_at
        -- so an older pending child cannot roll back the high-water mark.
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

-- ADR-0111 A4.5: pelepasan atomik event karantina waktu/rollback ke buku besar tanpa mengubah
-- kepala perangkat atau memodifikasi baris quarantined_deltas.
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
    p_seal_sig             bytea
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_device_id      uuid;
    v_quar_reason    text;
    v_reversal_of    uuid;
    v_occurred_at_us bigint;
    v_payload        bytea;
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
        RAISE EXCEPTION 'release arguments must be non-null with non-negative issued_at'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_release_owner_sig IS NULL OR octet_length(p_release_owner_sig) <> 64 THEN
        RAISE EXCEPTION 'owner release signature must be exactly 64 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_seal_sig IS NULL OR octet_length(p_seal_sig) <> 64 THEN
        RAISE EXCEPTION 'seal signature must be exactly 64 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_prev_event_hash IS NULL OR octet_length(p_prev_event_hash) <> 32
       OR p_event_hash IS NULL OR octet_length(p_event_hash) <> 32 THEN
        RAISE EXCEPTION 'chain hashes must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT q.device_id, q.quarantine_reason, q.reversal_of, q.occurred_at_us, q.payload
    INTO v_device_id, v_quar_reason, v_reversal_of, v_occurred_at_us, v_payload
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id
      AND q.event_id = p_event_id;

    IF v_device_id IS NULL THEN
        RAISE EXCEPTION 'quarantined event % not found in tenant %', p_event_id, p_tenant_id
            USING ERRCODE = 'P0001';
    END IF;

    IF v_quar_reason NOT IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED') THEN
        RAISE EXCEPTION 'quarantine reason % cannot be released', v_quar_reason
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

    v_seal_msg := convert_to('ATAGO_ADMIT_SEAL_V1:ADMIT_LEDGER:', 'UTF8')
               || uuid_send(p_tenant_id)
               || uuid_send(v_device_id)
               || uuid_send(p_event_id)
               || p_prev_event_hash
               || p_event_hash;

    IF NOT atago.atago_ed25519_verify(p_seal_sig, v_seal_msg, v_seal_pub) THEN
        RAISE EXCEPTION 'invalid Ed25519 process seal signature'
            USING ERRCODE = 'P0001';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM atago.append_only_ledger l
        WHERE l.tenant_id = p_tenant_id
          AND l.event_id = p_event_id
    ) AND EXISTS (
        SELECT 1
        FROM atago.quarantine_resolutions r
        WHERE r.tenant_id = p_tenant_id
          AND r.event_id = p_event_id
    ) THEN
        RETURN 'ALREADY_APPLIED';
    END IF;

    IF p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) < 2 THEN
        RAISE EXCEPTION 'ADMIT_LEDGER requires at least 2 journal entries'
            USING ERRCODE = '23514';
    END IF;

    INSERT INTO atago.append_only_ledger (
        tenant_id, event_id, device_id, prev_event_hash, event_hash,
        occurred_at_us, payload, reversal_of, seal_key_id, seal_sig
    ) VALUES (
        p_tenant_id, p_event_id, v_device_id, p_prev_event_hash, p_event_hash,
        v_occurred_at_us, v_payload, v_reversal_of, p_seal_key_id, p_seal_sig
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

    INSERT INTO atago.quarantine_resolutions (
        tenant_id, event_id, resolution, release_id, actor_id, issued_at_us, owner_sig_ed25519
    ) VALUES (
        p_tenant_id, p_event_id, 'RELEASED', p_release_id, p_release_actor_id,
        p_release_issued_at_us, p_release_owner_sig
    );

    RETURN 'RELEASED';
END;
$$;

REVOKE ALL ON FUNCTION atago.release_quarantined_to_ledger(
    uuid, uuid, uuid, uuid, bigint, bytea, bytea, bytea, jsonb, text, bytea
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.release_quarantined_to_ledger(
    uuid, uuid, uuid, uuid, bigint, bytea, bytea, bytea, jsonb, text, bytea
) TO atago_admit;

RESET ROLE;
