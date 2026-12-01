SET ROLE atago_migrator;

-- Fase 9A-3 (ADR-0127): perluas release_quarantined_to_ledger dengan p_journal_policy
-- (DEFAULT 'REQUIRED' agar pemanggilan 11 argumen lama tetap kompatibel) untuk mendukung
-- rilis karantina waktu/rollback atas event ber-JournalPolicy::Forbidden (0 baris jurnal).
DROP FUNCTION IF EXISTS atago.release_quarantined_to_ledger(
    uuid, uuid, uuid, uuid, bigint, bytea, bytea, bytea, jsonb, text, bytea
);

CREATE FUNCTION atago.release_quarantined_to_ledger(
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
        RAISE EXCEPTION 'release arguments must be non-negative with non-null ids'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_journal_policy IS NULL OR p_journal_policy NOT IN ('REQUIRED', 'FORBIDDEN') THEN
        RAISE EXCEPTION 'journal policy % is not recognised', COALESCE(p_journal_policy, '<NULL>')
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

    IF p_journal_policy = 'REQUIRED' THEN
        IF p_entries IS NULL OR jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) < 2 THEN
            RAISE EXCEPTION 'ADMIT_LEDGER requires at least 2 journal entries'
                USING ERRCODE = '23514';
        END IF;
    ELSIF p_entries IS NOT NULL
          AND (jsonb_typeof(p_entries) <> 'array' OR jsonb_array_length(p_entries) <> 0) THEN
        RAISE EXCEPTION 'ADMIT_LEDGER with a forbidden journal policy must not carry journal entries'
            USING ERRCODE = '23514';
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

    IF p_journal_policy = 'REQUIRED' AND (v_debit <= 0 OR v_debit <> v_credit) THEN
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
    uuid, uuid, uuid, uuid, bigint, bytea, bytea, bytea, jsonb, text, bytea, text
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.release_quarantined_to_ledger(
    uuid, uuid, uuid, uuid, bigint, bytea, bytea, bytea, jsonb, text, bytea, text
) TO atago_admit;

-- Antrean perintah rilis karantina Jalur B -> atago-admit (ber-FORCE RLS dan RBAC RPC ketat).
CREATE TABLE atago.lane_b_quarantine_release_requests (
    tenant_id         uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    release_id        uuid        NOT NULL,
    actor_id          uuid        NOT NULL,
    issued_at_us      bigint      NOT NULL CHECK (issued_at_us >= 0),
    event_ids         uuid[]      NOT NULL CHECK (cardinality(event_ids) >= 1 AND cardinality(event_ids) <= 64),
    owner_sig_ed25519 bytea       NOT NULL CHECK (octet_length(owner_sig_ed25519) = 64),
    status            text        NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'REJECTED')),
    auth_error        text        NULL,
    claimed_at        timestamptz NULL,
    claimed_by        text        NULL,
    enqueued_at       timestamptz NOT NULL DEFAULT now(),
    updated_at        timestamptz NOT NULL DEFAULT now(),
    completed_at      timestamptz NULL,
    PRIMARY KEY (tenant_id, release_id),
    CONSTRAINT fk_lane_b_qr_actor
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors (tenant_id, actor_id),
    CONSTRAINT chk_lane_b_qr_completion CHECK (
        (status = 'PENDING' AND auth_error IS NULL AND completed_at IS NULL)
        OR (status = 'COMPLETED' AND auth_error IS NULL AND completed_at IS NOT NULL)
        OR (status = 'REJECTED' AND auth_error IS NOT NULL AND completed_at IS NOT NULL)
    )
);

CREATE INDEX idx_lane_b_qr_pending
    ON atago.lane_b_quarantine_release_requests (tenant_id, enqueued_at, release_id)
    WHERE status = 'PENDING';

ALTER TABLE atago.lane_b_quarantine_release_requests ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_quarantine_release_requests FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.lane_b_quarantine_release_requests
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.lane_b_quarantine_release_requests FROM PUBLIC;
GRANT SELECT ON atago.lane_b_quarantine_release_requests TO
    atago_auditor,
    atago_owner_reader;

CREATE TABLE atago.lane_b_quarantine_release_items (
    tenant_id   uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    release_id  uuid        NOT NULL,
    ord         integer     NOT NULL CHECK (ord >= 0),
    event_id    uuid        NOT NULL,
    status      text        NOT NULL CHECK (status IN (
        'PENDING',
        'RELEASED',
        'ALREADY_APPLIED',
        'DEFERRED_LIMIT_EXCEEDED',
        'NOT_FOUND',
        'NON_RELEASABLE_REASON',
        'DEVICE_NOT_ACTIVE',
        'PENDING_PARENT_MISSING',
        'REVALIDATION_REJECTED',
        'DUPLICATE_REVERSAL_CONFLICT',
        'ENTRY_ID_COLLISION',
        'RETRIES_EXHAUSTED',
        'INVALID_DATABASE_STATE'
    )),
    reject_code text        NULL,
    updated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, release_id, event_id),
    UNIQUE (tenant_id, release_id, ord),
    CONSTRAINT fk_lane_b_qri_request
        FOREIGN KEY (tenant_id, release_id)
        REFERENCES atago.lane_b_quarantine_release_requests (tenant_id, release_id),
    CONSTRAINT fk_lane_b_qri_delta
        FOREIGN KEY (tenant_id, event_id)
        REFERENCES atago.quarantined_deltas (tenant_id, event_id),
    CONSTRAINT chk_lane_b_qri_reject_code CHECK (
        (status = 'REVALIDATION_REJECTED' AND reject_code IS NOT NULL)
        OR (status <> 'REVALIDATION_REJECTED' AND reject_code IS NULL)
    )
);

ALTER TABLE atago.lane_b_quarantine_release_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_quarantine_release_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.lane_b_quarantine_release_items
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.lane_b_quarantine_release_items FROM PUBLIC;
GRANT SELECT ON atago.lane_b_quarantine_release_items TO
    atago_auditor,
    atago_owner_reader;

-- RPC baca material verifikasi rilis untuk atago_auth_user (tanpa SELECT langsung tabel).
CREATE OR REPLACE FUNCTION atago.lane_b_read_actor_release_material(
    p_tenant_id uuid,
    p_actor_id  uuid
) RETURNS TABLE (
    actor_status      text,
    actor_ed25519_pub bytea,
    cert_cbor         bytea,
    owner_sig_ed25519 bytea
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_sess_actor  uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_actor_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id and actor_id are required'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id, s.actor_id
    INTO v_sess_tenant, v_sess_actor
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    IF p_actor_id IS DISTINCT FROM v_sess_actor THEN
        RAISE EXCEPTION 'actor_id does not match active Jalur B OWNER session'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN QUERY
    SELECT a.status, a.ed25519_pub, c.cert_cbor, c.owner_sig_ed25519
    FROM atago.actors a
    LEFT JOIN atago.capability_certs c
      ON c.tenant_id = a.tenant_id
     AND c.subject_actor_id = a.actor_id
     AND NOT EXISTS (
         SELECT 1
         FROM atago.capability_cert_revocations r
         WHERE r.tenant_id = c.tenant_id
           AND r.cert_id = c.cert_id
     )
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id
    ORDER BY c.issued_at ASC NULLS LAST, c.cert_id ASC NULLS LAST;
END;
$$;

REVOKE ALL ON FUNCTION atago.lane_b_read_actor_release_material(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_read_actor_release_material(uuid, uuid) TO atago_auth_user;

-- RPC Jalur B: validasi dan antrekan perintah rilis karantina secara idempoten per (tenant_id, release_id).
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
    v_now            timestamptz := now();
    v_sess_tenant    uuid;
    v_sess_actor     uuid;
    v_total_events   integer;
    v_distinct_cnt   integer;
    v_pending_reqs   integer := 0;
    v_existing       record;
    v_ev             uuid;
    v_ord            integer;
    v_reason         text;
    v_in_res         boolean;
    v_in_ledger      boolean;
    v_all_applied    boolean := true;
    v_req_status     text;
    v_completed_at   timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_release_id IS NULL OR p_actor_id IS NULL
       OR p_issued_at_us IS NULL OR p_event_ids IS NULL OR p_owner_sig_ed25519 IS NULL THEN
        RAISE EXCEPTION 'quarantine release arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id, s.actor_id
    INTO v_sess_tenant, v_sess_actor
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    IF p_actor_id IS DISTINCT FROM v_sess_actor THEN
        RAISE EXCEPTION 'actor_id does not match active Jalur B OWNER session'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_issued_at_us < 0 THEN
        RAISE EXCEPTION 'issued_at_us must be non-negative'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_owner_sig_ed25519) <> 64 THEN
        RAISE EXCEPTION 'owner_sig_ed25519 must be 64 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    v_total_events := cardinality(p_event_ids);
    IF v_total_events < 1 OR v_total_events > 64 THEN
        RAISE EXCEPTION 'event_ids count must be between 1 and 64'
            USING ERRCODE = 'P0001';
    END IF;

    IF array_position(p_event_ids, NULL::uuid) IS NOT NULL THEN
        RAISE EXCEPTION 'event_ids must not contain null entries'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT count(DISTINCT x)::integer
    INTO v_distinct_cnt
    FROM unnest(p_event_ids) AS x;

    IF v_distinct_cnt <> v_total_events THEN
        RAISE EXCEPTION 'event_ids must not contain duplicates'
            USING ERRCODE = 'P0001';
    END IF;

    -- Serialisasi per tenant agar batas antrean PENDING=64 bebas balapan TOCTOU.
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended('atago.lane_b_quarantine_release:' || p_tenant_id::text, 0)
    );

    SELECT r.actor_id, r.issued_at_us, r.event_ids, r.owner_sig_ed25519,
           r.status, r.auth_error, r.enqueued_at
    INTO v_existing
    FROM atago.lane_b_quarantine_release_requests r
    WHERE r.tenant_id = p_tenant_id
      AND r.release_id = p_release_id
    FOR SHARE;

    IF FOUND THEN
        IF v_existing.actor_id <> p_actor_id
           OR v_existing.issued_at_us <> p_issued_at_us
           OR v_existing.event_ids <> p_event_ids
           OR v_existing.owner_sig_ed25519 <> p_owner_sig_ed25519 THEN
            RAISE EXCEPTION 'release_id % already exists with conflicting payload', p_release_id
                USING ERRCODE = '23505';
        END IF;

        RETURN QUERY
        SELECT v_existing.status, v_existing.auth_error, v_existing.enqueued_at,
               i.ord, i.event_id, i.status, i.reject_code
        FROM atago.lane_b_quarantine_release_items i
        WHERE i.tenant_id = p_tenant_id
          AND i.release_id = p_release_id
        ORDER BY i.ord ASC;
        RETURN;
    END IF;

    SELECT count(*)::integer
    INTO v_pending_reqs
    FROM atago.lane_b_quarantine_release_requests r
    WHERE r.tenant_id = p_tenant_id
      AND r.status = 'PENDING';

    IF v_pending_reqs >= 64 THEN
        RAISE EXCEPTION 'pending quarantine release queue full for tenant %', p_tenant_id
            USING ERRCODE = 'P0001';
    END IF;

    FOR v_ev, v_ord IN
        SELECT u.ev, (u.pos - 1)::integer
        FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos)
        ORDER BY u.pos
    LOOP
        SELECT q.quarantine_reason,
               EXISTS (
                   SELECT 1 FROM atago.quarantine_resolutions qr
                   WHERE qr.tenant_id = p_tenant_id AND qr.event_id = v_ev
               ),
               EXISTS (
                   SELECT 1 FROM atago.append_only_ledger l
                   WHERE l.tenant_id = p_tenant_id AND l.event_id = v_ev
               )
        INTO v_reason, v_in_res, v_in_ledger
        FROM atago.quarantined_deltas q
        WHERE q.tenant_id = p_tenant_id
          AND q.event_id = v_ev;

        IF v_reason IS NULL THEN
            RAISE EXCEPTION 'quarantined event % not found in tenant %', v_ev, p_tenant_id
                USING ERRCODE = 'P0002';
        END IF;

        IF v_in_res <> v_in_ledger THEN
            RAISE EXCEPTION 'inconsistent quarantine resolution state for event %', v_ev
                USING ERRCODE = 'P0001';
        END IF;

        IF v_reason NOT IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED') THEN
            RAISE EXCEPTION 'quarantine reason % cannot be released', v_reason
                USING ERRCODE = 'P0001';
        END IF;

        IF NOT (v_in_res AND v_in_ledger) THEN
            v_all_applied := false;
        END IF;
    END LOOP;

    IF v_all_applied THEN
        v_req_status := 'COMPLETED';
        v_completed_at := v_now;
    ELSE
        v_req_status := 'PENDING';
        v_completed_at := NULL;
    END IF;

    INSERT INTO atago.lane_b_quarantine_release_requests (
        tenant_id, release_id, actor_id, issued_at_us, event_ids,
        owner_sig_ed25519, status, enqueued_at, updated_at, completed_at
    ) VALUES (
        p_tenant_id, p_release_id, p_actor_id, p_issued_at_us, p_event_ids,
        p_owner_sig_ed25519, v_req_status, v_now, v_now, v_completed_at
    );

    INSERT INTO atago.lane_b_quarantine_release_items (
        tenant_id, release_id, ord, event_id, status, updated_at
    )
    SELECT p_tenant_id,
           p_release_id,
           (u.pos - 1)::integer,
           u.ev,
           CASE
               WHEN EXISTS (
                   SELECT 1 FROM atago.quarantine_resolutions qr
                   WHERE qr.tenant_id = p_tenant_id AND qr.event_id = u.ev
               ) AND EXISTS (
                   SELECT 1 FROM atago.append_only_ledger l
                   WHERE l.tenant_id = p_tenant_id AND l.event_id = u.ev
               ) THEN 'ALREADY_APPLIED'
               ELSE 'PENDING'
           END,
           v_now
    FROM unnest(p_event_ids) WITH ORDINALITY AS u(ev, pos);

    RETURN QUERY
    SELECT v_req_status, NULL::text, v_now, i.ord, i.event_id, i.status, i.reject_code
    FROM atago.lane_b_quarantine_release_items i
    WHERE i.tenant_id = p_tenant_id
      AND i.release_id = p_release_id
    ORDER BY i.ord ASC;
END;
$$;

REVOKE ALL ON FUNCTION atago.lane_b_enqueue_quarantine_release(
    uuid, uuid, uuid, bigint, uuid[], bytea
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_enqueue_quarantine_release(
    uuid, uuid, uuid, bigint, uuid[], bytea
) TO atago_auth_user;

-- RPC worker (atago_admit): klaim antrean rilis karantina PENDING (skip jika tenant dibekukan).
CREATE OR REPLACE FUNCTION atago.worker_claim_quarantine_releases(
    p_tenant_id  uuid,
    p_worker_id  text,
    p_limit      integer DEFAULT 16,
    p_stale_secs integer DEFAULT 120
) RETURNS TABLE (
    release_id        uuid,
    actor_id          uuid,
    issued_at_us      bigint,
    event_ids         uuid[],
    owner_sig_ed25519 bytea,
    pending_event_ids uuid[]
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now          timestamptz := now();
    v_stale_before timestamptz;
    v_frozen_at    timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_worker_id IS NULL OR length(trim(p_worker_id)) = 0
       OR p_limit IS NULL OR p_limit < 1 OR p_limit > 64
       OR p_stale_secs IS NULL OR p_stale_secs < 1 OR p_stale_secs > 3600 THEN
        RAISE EXCEPTION 'worker claim quarantine release arguments are invalid'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT t.lane_b_frozen_at
    INTO v_frozen_at
    FROM atago.tenants t
    WHERE t.tenant_id = p_tenant_id;

    IF v_frozen_at IS NOT NULL THEN
        RETURN;
    END IF;

    v_stale_before := v_now - make_interval(secs => p_stale_secs);

    RETURN QUERY
    WITH picked AS (
        SELECT r.tenant_id, r.release_id
        FROM atago.lane_b_quarantine_release_requests r
        WHERE r.tenant_id = p_tenant_id
          AND r.status = 'PENDING'
          AND (r.claimed_at IS NULL OR r.claimed_at <= v_stale_before)
        ORDER BY r.enqueued_at ASC, r.release_id ASC
        LIMIT p_limit
        FOR UPDATE OF r SKIP LOCKED
    ),
    claimed AS (
        UPDATE atago.lane_b_quarantine_release_requests r
        SET claimed_at = v_now,
            claimed_by = p_worker_id,
            updated_at = v_now
        FROM picked p
        WHERE r.tenant_id = p.tenant_id
          AND r.release_id = p.release_id
        RETURNING r.tenant_id, r.release_id, r.actor_id, r.issued_at_us, r.event_ids,
                  r.owner_sig_ed25519, r.enqueued_at
    )
    SELECT c.release_id,
           c.actor_id,
           c.issued_at_us,
           c.event_ids,
           c.owner_sig_ed25519,
           COALESCE(
               (
                   SELECT array_agg(i.event_id ORDER BY i.ord ASC)
                   FROM atago.lane_b_quarantine_release_items i
                   WHERE i.tenant_id = c.tenant_id
                     AND i.release_id = c.release_id
                     AND i.status IN ('PENDING', 'DEFERRED_LIMIT_EXCEEDED')
               ),
               ARRAY[]::uuid[]
           ) AS pending_event_ids
    FROM claimed c
    ORDER BY c.enqueued_at ASC, c.release_id ASC;
END;
$$;

REVOKE ALL ON FUNCTION atago.worker_claim_quarantine_releases(uuid, text, integer, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.worker_claim_quarantine_releases(uuid, text, integer, integer)
    TO atago_admit;

-- RPC worker (atago_admit): catat hasil rilis karantina atau lepas klaim jika gagal sementara.
CREATE OR REPLACE FUNCTION atago.worker_record_quarantine_release_outcome(
    p_tenant_id     uuid,
    p_release_id    uuid,
    p_worker_id     text,
    p_auth_error    text,
    p_item_outcomes jsonb
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now          timestamptz := now();
    v_req_status   text;
    v_claimed_by   text;
    v_elem         jsonb;
    v_ev           uuid;
    v_item_status  text;
    v_reject_code  text;
    v_has_pending  boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_release_id IS NULL
       OR p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
        RAISE EXCEPTION 'worker record quarantine release arguments are invalid'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT r.status, r.claimed_by
    INTO v_req_status, v_claimed_by
    FROM atago.lane_b_quarantine_release_requests r
    WHERE r.tenant_id = p_tenant_id
      AND r.release_id = p_release_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'release request % not found in tenant %', p_release_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_req_status <> 'PENDING' THEN
        RETURN v_req_status;
    END IF;

    IF v_claimed_by IS DISTINCT FROM p_worker_id THEN
        RAISE EXCEPTION 'release request % is claimed by another worker', p_release_id
            USING ERRCODE = 'P0001';
    END IF;

    IF p_auth_error IS NOT NULL THEN
        UPDATE atago.lane_b_quarantine_release_requests r
        SET status       = 'REJECTED',
            auth_error   = p_auth_error,
            claimed_at   = NULL,
            claimed_by   = NULL,
            updated_at   = v_now,
            completed_at = v_now
        WHERE r.tenant_id = p_tenant_id
          AND r.release_id = p_release_id;
        RETURN 'REJECTED';
    END IF;

    IF p_item_outcomes IS NULL THEN
        UPDATE atago.lane_b_quarantine_release_requests r
        SET claimed_at = NULL,
            claimed_by = NULL,
            updated_at = v_now
        WHERE r.tenant_id = p_tenant_id
          AND r.release_id = p_release_id;
        RETURN 'PENDING';
    END IF;

    IF jsonb_typeof(p_item_outcomes) <> 'array' THEN
        RAISE EXCEPTION 'p_item_outcomes must be a JSON array or null'
            USING ERRCODE = 'P0001';
    END IF;

    FOR v_elem IN SELECT value FROM jsonb_array_elements(p_item_outcomes)
    LOOP
        v_ev := (v_elem->>'event_id')::uuid;
        v_item_status := v_elem->>'status';
        v_reject_code := v_elem->>'reject_code';

        IF v_ev IS NULL OR v_item_status IS NULL OR v_item_status NOT IN (
            'RELEASED',
            'ALREADY_APPLIED',
            'DEFERRED_LIMIT_EXCEEDED',
            'NOT_FOUND',
            'NON_RELEASABLE_REASON',
            'DEVICE_NOT_ACTIVE',
            'PENDING_PARENT_MISSING',
            'REVALIDATION_REJECTED',
            'DUPLICATE_REVERSAL_CONFLICT',
            'ENTRY_ID_COLLISION',
            'RETRIES_EXHAUSTED',
            'INVALID_DATABASE_STATE'
        ) THEN
            RAISE EXCEPTION 'invalid quarantine release item outcome status %', COALESCE(v_item_status, '<NULL>')
                USING ERRCODE = 'P0001';
        END IF;

        IF (v_item_status = 'REVALIDATION_REJECTED' AND (v_reject_code IS NULL OR length(trim(v_reject_code)) = 0))
           OR (v_item_status <> 'REVALIDATION_REJECTED' AND v_reject_code IS NOT NULL) THEN
            RAISE EXCEPTION 'reject_code is required iff status is REVALIDATION_REJECTED'
                USING ERRCODE = 'P0001';
        END IF;

        UPDATE atago.lane_b_quarantine_release_items i
        SET status      = v_item_status,
            reject_code = v_reject_code,
            updated_at  = v_now
        WHERE i.tenant_id = p_tenant_id
          AND i.release_id = p_release_id
          AND i.event_id = v_ev
          AND i.status IN ('PENDING', 'DEFERRED_LIMIT_EXCEEDED');
    END LOOP;

    SELECT EXISTS (
        SELECT 1
        FROM atago.lane_b_quarantine_release_items i
        WHERE i.tenant_id = p_tenant_id
          AND i.release_id = p_release_id
          AND i.status IN ('PENDING', 'DEFERRED_LIMIT_EXCEEDED')
    ) INTO v_has_pending;

    IF v_has_pending THEN
        UPDATE atago.lane_b_quarantine_release_requests r
        SET claimed_at = NULL,
            claimed_by = NULL,
            updated_at = v_now
        WHERE r.tenant_id = p_tenant_id
          AND r.release_id = p_release_id;
        RETURN 'PENDING';
    END IF;

    UPDATE atago.lane_b_quarantine_release_requests r
    SET status       = 'COMPLETED',
        claimed_at   = NULL,
        claimed_by   = NULL,
        updated_at   = v_now,
        completed_at = v_now
    WHERE r.tenant_id = p_tenant_id
      AND r.release_id = p_release_id;

    RETURN 'COMPLETED';
END;
$$;

REVOKE ALL ON FUNCTION atago.worker_record_quarantine_release_outcome(uuid, uuid, text, text, jsonb)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.worker_record_quarantine_release_outcome(uuid, uuid, text, text, jsonb)
    TO atago_admit;

RESET ROLE;
