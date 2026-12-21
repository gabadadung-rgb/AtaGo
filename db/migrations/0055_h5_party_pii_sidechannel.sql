SET ROLE atago_migrator;

-- Irisan H5-epsilon (RFC party-pii-sidechannel-v1, Addendum H5-beta §B.3, §B.4):
-- Side-channel PII pihak (CUSTOMER saja, U-11) di luar rantai append_only_ledger:
-- (1) atago.tenant_party_pii: menyimpan byte envelope utuh (atau NULL + tombstone saat Erased).
-- (2) atago.pii_audit_log: jejak audit append-only bebas PII mentah (envelope_hash saja).
-- (3) atago.pii_sync_heads: counter watermark monotonik berkunci baris (bukan SEQUENCE).
-- (4) atago.party_hold_guard: baris kunci anti-write-skew READ COMMITTED & audit late_obligation_at_us.
--
-- Seluruh 4 tabel mengaktifkan ENABLE + FORCE ROW LEVEL SECURITY berbasis atago.current_tenant().
-- Tidak ada indeks SQL atas kolom envelope/tombstone (K-2).

CREATE TABLE atago.tenant_party_pii (
    tenant_id              uuid     NOT NULL,
    party_ref              uuid     NOT NULL,
    party_kind             smallint NOT NULL CHECK (party_kind = 1),
    version_occurred_at_us bigint   NULL CHECK (version_occurred_at_us IS NULL OR version_occurred_at_us >= 0),
    version_hash           bytea    NULL CHECK (version_hash IS NULL OR octet_length(version_hash) = 32),
    envelope               bytea    NULL CHECK (envelope IS NULL OR (octet_length(envelope) > 0 AND octet_length(envelope) <= 4096)),
    erased_at_us           bigint   NULL CHECK (erased_at_us IS NULL OR erased_at_us >= 0),
    tombstone              bytea    NULL CHECK (tombstone IS NULL OR (octet_length(tombstone) > 0 AND octet_length(tombstone) <= 8192)),
    sync_seq               bigint   NOT NULL CHECK (sync_seq >= 1),
    PRIMARY KEY (tenant_id, party_ref),
    CONSTRAINT chk_tenant_party_pii_tenant_not_nil
        CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_tenant_party_pii_party_not_nil
        CHECK (party_ref <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_tenant_party_pii_state CHECK (
        (erased_at_us IS NULL
            AND envelope IS NOT NULL
            AND tombstone IS NULL
            AND version_occurred_at_us IS NOT NULL
            AND version_hash IS NOT NULL)
        OR
        (erased_at_us IS NOT NULL
            AND envelope IS NULL
            AND tombstone IS NOT NULL)
    )
);

CREATE INDEX idx_tenant_party_pii_sync_seq
    ON atago.tenant_party_pii (tenant_id, sync_seq);

CREATE TABLE atago.pii_audit_log (
    tenant_id      uuid   NOT NULL,
    party_ref      uuid   NOT NULL,
    envelope_hash  bytea  NOT NULL CHECK (octet_length(envelope_hash) = 32),
    actor_id       uuid   NOT NULL,
    device_id      uuid   NOT NULL,
    occurred_at_us bigint NOT NULL CHECK (occurred_at_us >= 0),
    op_kind        text   NOT NULL CHECK (op_kind IN ('UPSERT', 'ERASE')),
    PRIMARY KEY (tenant_id, envelope_hash),
    CONSTRAINT chk_pii_audit_log_tenant_not_nil
        CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_pii_audit_log_party_not_nil
        CHECK (party_ref <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_pii_audit_log_actor_not_nil
        CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_pii_audit_log_device_not_nil
        CHECK (device_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TRIGGER trg_pii_audit_log_immutable
    BEFORE UPDATE OR DELETE ON atago.pii_audit_log
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TABLE atago.pii_sync_heads (
    tenant_id uuid   PRIMARY KEY,
    last_seq  bigint NOT NULL CHECK (last_seq >= 0),
    CONSTRAINT chk_pii_sync_heads_tenant_not_nil
        CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.party_hold_guard (
    tenant_id             uuid   NOT NULL,
    party_ref             uuid   NOT NULL,
    guard_epoch           bigint NOT NULL DEFAULT 0 CHECK (guard_epoch >= 0),
    late_obligation_at_us bigint NULL CHECK (late_obligation_at_us IS NULL OR late_obligation_at_us >= 0),
    PRIMARY KEY (tenant_id, party_ref),
    CONSTRAINT chk_party_hold_guard_tenant_not_nil
        CHECK (tenant_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_party_hold_guard_party_not_nil
        CHECK (party_ref <> '00000000-0000-0000-0000-000000000000'::uuid)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tenant_party_pii',
        'pii_audit_log',
        'pii_sync_heads',
        'party_hold_guard'
    ] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())',
            t
        );
    END LOOP;
END
$$;

REVOKE ALL ON TABLE
    atago.tenant_party_pii,
    atago.pii_audit_log,
    atago.pii_sync_heads,
    atago.party_hold_guard
FROM PUBLIC, atago_cashier_reader, atago_api_user, atago_auth_user, atago_projector;

GRANT SELECT, INSERT, UPDATE ON TABLE
    atago.tenant_party_pii,
    atago.pii_sync_heads,
    atago.party_hold_guard
TO atago_rls_resolver;

GRANT SELECT, INSERT ON TABLE atago.pii_audit_log TO atago_rls_resolver;

GRANT SELECT (tenant_id, customer_id, remaining_minor, status)
    ON TABLE atago.ar_open_invoices TO atago_rls_resolver;
GRANT SELECT (tenant_id, customer_id, balance_minor)
    ON TABLE atago.customer_advance_balances TO atago_rls_resolver;
GRANT SELECT (tenant_id, customer_id, loaned_qty, deposit_qty, deposit_minor)
    ON TABLE atago.customer_container_balances TO atago_rls_resolver;
GRANT SELECT (tenant_id, processed_at)
    ON TABLE atago.sync_inbox TO atago_rls_resolver;
GRANT SELECT (tenant_id, projector_name, last_ledger_seq)
    ON TABLE atago.projection_offsets TO atago_rls_resolver;
GRANT SELECT (tenant_id, seq)
    ON TABLE atago.append_only_ledger TO atago_rls_resolver;

RESET ROLE;

-- Pembantu internal (tidak diberi EXECUTE ke peran mana pun; dipanggil dari trigger & RPC milik atago_rls_resolver).
CREATE OR REPLACE FUNCTION atago.pii_internal_touch_party_hold_guard(
    p_tenant_id   uuid,
    p_party_ref   uuid,
    p_event_at_us bigint
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_erased_at_us bigint;
    v_ts_us        bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_party_ref IS NULL THEN
        RETURN;
    END IF;

    INSERT INTO atago.party_hold_guard (tenant_id, party_ref, guard_epoch)
    VALUES (p_tenant_id, p_party_ref, 1)
    ON CONFLICT (tenant_id, party_ref) DO UPDATE
        SET guard_epoch = atago.party_hold_guard.guard_epoch + 1;

    SELECT p.erased_at_us
    INTO v_erased_at_us
    FROM atago.tenant_party_pii p
    WHERE p.tenant_id = p_tenant_id
      AND p.party_ref = p_party_ref;

    IF v_erased_at_us IS NOT NULL THEN
        v_ts_us := GREATEST(0::bigint, COALESCE(p_event_at_us, 0::bigint));
        UPDATE atago.party_hold_guard g
        SET late_obligation_at_us = COALESCE(g.late_obligation_at_us, v_ts_us)
        WHERE g.tenant_id = p_tenant_id
          AND g.party_ref = p_party_ref;
    END IF;
END;
$$;

ALTER FUNCTION atago.pii_internal_touch_party_hold_guard(uuid, uuid, bigint) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_internal_touch_party_hold_guard(uuid, uuid, bigint) FROM PUBLIC;

CREATE OR REPLACE FUNCTION atago.pii_trg_ar_open_invoices()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_new_pos boolean;
    v_old_pos boolean;
BEGIN
    v_new_pos := (NEW.remaining_minor > 0 AND NEW.status IN ('OPEN', 'PARTIAL'));
    IF TG_OP = 'INSERT' THEN
        IF v_new_pos THEN
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, NEW.occurred_at_us
            );
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old_pos := (OLD.remaining_minor > 0 AND OLD.status IN ('OPEN', 'PARTIAL'));
        IF v_new_pos AND (NOT v_old_pos OR NEW.remaining_minor > OLD.remaining_minor) THEN
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, NEW.occurred_at_us
            );
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

ALTER FUNCTION atago.pii_trg_ar_open_invoices() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_trg_ar_open_invoices() FROM PUBLIC;

CREATE TRIGGER trg_pii_guard_ar_open_invoices
    AFTER INSERT OR UPDATE ON atago.ar_open_invoices
    FOR EACH ROW EXECUTE FUNCTION atago.pii_trg_ar_open_invoices();

CREATE OR REPLACE FUNCTION atago.pii_trg_customer_advance_balances()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_now_us bigint;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.balance_minor <> 0 THEN
            v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, v_now_us
            );
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        IF NEW.balance_minor <> 0 AND (OLD.balance_minor = 0 OR abs(NEW.balance_minor) > abs(OLD.balance_minor)) THEN
            v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, v_now_us
            );
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

ALTER FUNCTION atago.pii_trg_customer_advance_balances() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_trg_customer_advance_balances() FROM PUBLIC;

CREATE TRIGGER trg_pii_guard_customer_advance_balances
    AFTER INSERT OR UPDATE ON atago.customer_advance_balances
    FOR EACH ROW EXECUTE FUNCTION atago.pii_trg_customer_advance_balances();

CREATE OR REPLACE FUNCTION atago.pii_trg_customer_container_balances()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_new_pos boolean;
    v_old_pos boolean;
    v_now_us  bigint;
BEGIN
    v_new_pos := (NEW.loaned_qty > 0 OR NEW.deposit_qty > 0 OR NEW.deposit_minor > 0);
    IF TG_OP = 'INSERT' THEN
        IF v_new_pos THEN
            v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, v_now_us
            );
        END IF;
    ELSIF TG_OP = 'UPDATE' THEN
        v_old_pos := (OLD.loaned_qty > 0 OR OLD.deposit_qty > 0 OR OLD.deposit_minor > 0);
        IF v_new_pos AND (
            NOT v_old_pos
            OR NEW.loaned_qty > OLD.loaned_qty
            OR NEW.deposit_qty > OLD.deposit_qty
            OR NEW.deposit_minor > OLD.deposit_minor
        ) THEN
            v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
            PERFORM atago.pii_internal_touch_party_hold_guard(
                NEW.tenant_id, NEW.customer_id, v_now_us
            );
        END IF;
    END IF;
    RETURN NEW;
END;
$$;

ALTER FUNCTION atago.pii_trg_customer_container_balances() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_trg_customer_container_balances() FROM PUBLIC;

CREATE TRIGGER trg_pii_guard_customer_container_balances
    AFTER INSERT OR UPDATE ON atago.customer_container_balances
    FOR EACH ROW EXECUTE FUNCTION atago.pii_trg_customer_container_balances();

-- RPC 1: pii_api_upsert (Jalur A; atago_api_user saja).
CREATE OR REPLACE FUNCTION atago.pii_api_upsert(
    p_tenant_id      uuid,
    p_party_ref      uuid,
    p_party_kind     smallint,
    p_actor_id       uuid,
    p_device_id      uuid,
    p_occurred_at_us bigint,
    p_envelope_hash  bytea,
    p_envelope       bytea
) RETURNS TABLE (
    outcome  text,
    sync_seq bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
    v_existing_seq          bigint;
    v_existing_occurred_at  bigint;
    v_existing_hash         bytea;
    v_existing_erased_at    bigint;
    v_new_seq               bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_party_ref IS NULL OR p_party_ref = c_nil_uuid
       OR p_actor_id IS NULL OR p_actor_id = c_nil_uuid
       OR p_device_id IS NULL OR p_device_id = c_nil_uuid THEN
        RAISE EXCEPTION 'PII_INVALID_ID' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_party_kind IS NULL OR p_party_kind <> 1 THEN
        RAISE EXCEPTION 'PII_UNSUPPORTED_PARTY_KIND' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_occurred_at_us IS NULL OR p_occurred_at_us < 0 THEN
        RAISE EXCEPTION 'PII_INVALID_TIMESTAMP' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_envelope_hash IS NULL OR octet_length(p_envelope_hash) <> 32 THEN
        RAISE EXCEPTION 'PII_INVALID_ENVELOPE_HASH' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_envelope IS NULL OR octet_length(p_envelope) = 0 OR octet_length(p_envelope) > 4096 THEN
        RAISE EXCEPTION 'PII_INVALID_ENVELOPE_SIZE' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    -- Urutan lock konsisten (anti-deadlock): party_hold_guard -> tenant_party_pii -> pii_sync_heads.
    INSERT INTO atago.party_hold_guard (tenant_id, party_ref, guard_epoch)
    VALUES (p_tenant_id, p_party_ref, 1)
    ON CONFLICT (tenant_id, party_ref) DO UPDATE
        SET guard_epoch = atago.party_hold_guard.guard_epoch + 1;

    SELECT p.sync_seq, p.version_occurred_at_us, p.version_hash, p.erased_at_us
    INTO v_existing_seq, v_existing_occurred_at, v_existing_hash, v_existing_erased_at
    FROM atago.tenant_party_pii p
    WHERE p.tenant_id = p_tenant_id
      AND p.party_ref = p_party_ref
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_erased_at IS NOT NULL THEN
            RETURN QUERY SELECT 'PARTY_REF_ERASED'::text, v_existing_seq;
            RETURN;
        END IF;

        IF p_occurred_at_us = v_existing_occurred_at AND p_envelope_hash = v_existing_hash THEN
            RETURN QUERY SELECT 'NOOP'::text, v_existing_seq;
            RETURN;
        END IF;

        IF (p_occurred_at_us, p_envelope_hash) < (v_existing_occurred_at, v_existing_hash) THEN
            RETURN QUERY SELECT 'STALE_VERSION'::text, v_existing_seq;
            RETURN;
        END IF;
    END IF;

    BEGIN
        INSERT INTO atago.pii_sync_heads (tenant_id, last_seq)
        VALUES (p_tenant_id, 1)
        ON CONFLICT (tenant_id) DO UPDATE
            SET last_seq = atago.pii_sync_heads.last_seq + 1
        RETURNING last_seq INTO v_new_seq;

        IF v_existing_seq IS NOT NULL THEN
            UPDATE atago.tenant_party_pii p
            SET party_kind             = p_party_kind,
                version_occurred_at_us = p_occurred_at_us,
                version_hash           = p_envelope_hash,
                envelope               = p_envelope,
                erased_at_us           = NULL,
                tombstone              = NULL,
                sync_seq               = v_new_seq
            WHERE p.tenant_id = p_tenant_id
              AND p.party_ref = p_party_ref;
        ELSE
            INSERT INTO atago.tenant_party_pii (
                tenant_id, party_ref, party_kind,
                version_occurred_at_us, version_hash, envelope,
                erased_at_us, tombstone, sync_seq
            ) VALUES (
                p_tenant_id, p_party_ref, p_party_kind,
                p_occurred_at_us, p_envelope_hash, p_envelope,
                NULL, NULL, v_new_seq
            );
        END IF;

        INSERT INTO atago.pii_audit_log (
            tenant_id, party_ref, envelope_hash,
            actor_id, device_id, occurred_at_us, op_kind
        ) VALUES (
            p_tenant_id, p_party_ref, p_envelope_hash,
            p_actor_id, p_device_id, p_occurred_at_us, 'UPSERT'
        );
    EXCEPTION
        WHEN check_violation OR string_data_right_truncation OR data_exception OR unique_violation THEN
            RAISE EXCEPTION 'PII_UPSERT_REJECTED' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END;

    RETURN QUERY SELECT 'APPLIED'::text, v_new_seq;
END;
$$;

ALTER FUNCTION atago.pii_api_upsert(uuid, uuid, smallint, uuid, uuid, bigint, bytea, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_upsert(uuid, uuid, smallint, uuid, uuid, bigint, bytea, bytea) FROM PUBLIC, atago_cashier_reader, atago_auth_user;
GRANT EXECUTE ON FUNCTION atago.pii_api_upsert(uuid, uuid, smallint, uuid, uuid, bigint, bytea, bytea) TO atago_api_user;

-- RPC 2: pii_api_pull (Jalur A; atago_api_user saja).
CREATE OR REPLACE FUNCTION atago.pii_api_pull(
    p_tenant_id uuid,
    p_after_seq bigint,
    p_limit     integer
) RETURNS TABLE (
    party_ref              uuid,
    party_kind             smallint,
    version_occurred_at_us bigint,
    version_hash           bytea,
    envelope               bytea,
    erased_at_us           bigint,
    tombstone              bytea,
    sync_seq               bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_after_seq IS NULL OR p_after_seq < 0 THEN
        RAISE EXCEPTION 'PII_INVALID_AFTER_SEQ' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 64 THEN
        RAISE EXCEPTION 'PII_INVALID_LIMIT' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    RETURN QUERY
    SELECT p.party_ref,
           p.party_kind,
           p.version_occurred_at_us,
           p.version_hash,
           p.envelope,
           p.erased_at_us,
           p.tombstone,
           p.sync_seq
    FROM atago.tenant_party_pii p
    WHERE p.tenant_id = p_tenant_id
      AND p.sync_seq > p_after_seq
    ORDER BY p.sync_seq ASC
    LIMIT p_limit;
END;
$$;

ALTER FUNCTION atago.pii_api_pull(uuid, bigint, integer) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_pull(uuid, bigint, integer) FROM PUBLIC, atago_cashier_reader, atago_auth_user;
GRANT EXECUTE ON FUNCTION atago.pii_api_pull(uuid, bigint, integer) TO atago_api_user;

-- RPC 3: pii_api_erase (Jalur B Owner-eksklusif; atago_auth_user saja, EVID-H5-13).
CREATE OR REPLACE FUNCTION atago.pii_api_erase(
    p_tenant_id           uuid,
    p_party_ref           uuid,
    p_actor_id            uuid,
    p_device_id           uuid,
    p_occurred_at_us      bigint,
    p_erase_envelope_hash bytea,
    p_erased_at_us        bigint,
    p_tombstone           bytea
) RETURNS TABLE (
    outcome      text,
    sync_seq     bigint,
    erased_at_us bigint,
    tombstone    bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
    c_projector_name CONSTANT text := 'pos_m1_catalog';
    v_sess_tenant        uuid;
    v_sess_device        uuid;
    v_sess_actor         uuid;
    v_existing_seq       bigint;
    v_existing_erased_at bigint;
    v_existing_tombstone bytea;
    v_max_ledger_seq     bigint;
    v_proj_seq           bigint;
    v_new_seq            bigint;
BEGIN
    -- Wajib sesi Jalur B OWNER aktif (current_tenant() saja menerima sesi Kasir; 0022 & 0049).
    SELECT s.tenant_id, s.device_id, s.actor_id
    INTO v_sess_tenant, v_sess_device, v_sess_actor
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS NULL THEN
        RAISE EXCEPTION 'PII_OWNER_SESSION_REQUIRED' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM v_sess_tenant THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_party_ref IS NULL OR p_party_ref = c_nil_uuid
       OR p_actor_id IS NULL OR p_actor_id = c_nil_uuid
       OR p_device_id IS NULL OR p_device_id = c_nil_uuid THEN
        RAISE EXCEPTION 'PII_INVALID_ID' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_device_id IS DISTINCT FROM v_sess_device
       OR p_actor_id IS DISTINCT FROM v_sess_actor THEN
        RAISE EXCEPTION 'PII_OWNER_SESSION_REQUIRED' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_occurred_at_us IS NULL OR p_occurred_at_us < 0
       OR p_erased_at_us IS NULL OR p_erased_at_us < 0 THEN
        RAISE EXCEPTION 'PII_INVALID_TIMESTAMP' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_erase_envelope_hash IS NULL OR octet_length(p_erase_envelope_hash) <> 32 THEN
        RAISE EXCEPTION 'PII_INVALID_ENVELOPE_HASH' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    IF p_tombstone IS NULL OR octet_length(p_tombstone) = 0 OR octet_length(p_tombstone) > 8192 THEN
        RAISE EXCEPTION 'PII_INVALID_TOMBSTONE_SIZE' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END IF;

    -- Langkah 1: locking upsert anti-write-skew SEBELUM seluruh cek hold (READ COMMITTED).
    INSERT INTO atago.party_hold_guard (tenant_id, party_ref, guard_epoch)
    VALUES (p_tenant_id, p_party_ref, 1)
    ON CONFLICT (tenant_id, party_ref) DO UPDATE
        SET guard_epoch = atago.party_hold_guard.guard_epoch + 1;

    -- Langkah 2: idempotensi jika sudah berstatus Erased.
    SELECT p.sync_seq, p.erased_at_us, p.tombstone
    INTO v_existing_seq, v_existing_erased_at, v_existing_tombstone
    FROM atago.tenant_party_pii p
    WHERE p.tenant_id = p_tenant_id
      AND p.party_ref = p_party_ref
    FOR UPDATE;

    IF FOUND AND v_existing_erased_at IS NOT NULL THEN
        RETURN QUERY SELECT 'NOOP'::text, v_existing_seq, v_existing_erased_at, v_existing_tombstone;
        RETURN;
    END IF;

    -- Langkah 3: cek cepat SyncNotSettled (sync_inbox & lag projection_offsets).
    IF EXISTS (
        SELECT 1
        FROM atago.sync_inbox s
        WHERE s.tenant_id = p_tenant_id
          AND s.processed_at IS NULL
    ) THEN
        RAISE EXCEPTION 'SYNC_NOT_SETTLED' USING ERRCODE = 'P0001', DETAIL = '', HINT = '';
    END IF;

    SELECT COALESCE(max(l.seq), 0)
    INTO v_max_ledger_seq
    FROM atago.append_only_ledger l
    WHERE l.tenant_id = p_tenant_id;

    IF v_max_ledger_seq > 0 THEN
        SELECT COALESCE(o.last_ledger_seq, 0)
        INTO v_proj_seq
        FROM atago.projection_offsets o
        WHERE o.tenant_id = p_tenant_id
          AND o.projector_name = c_projector_name;

        IF COALESCE(v_proj_seq, 0) < v_max_ledger_seq THEN
            RAISE EXCEPTION 'SYNC_NOT_SETTLED' USING ERRCODE = 'P0001', DETAIL = '', HINT = '';
        END IF;
    END IF;

    -- Langkah 4: 3 legal hold aktual (U-07; price_books bukan legal hold, N-02).
    IF EXISTS (
        SELECT 1
        FROM atago.ar_open_invoices i
        WHERE i.tenant_id = p_tenant_id
          AND i.customer_id = p_party_ref
          AND i.remaining_minor > 0
          AND i.status IN ('OPEN', 'PARTIAL')
    ) THEN
        RAISE EXCEPTION 'PII_ERASE_BLOCKED_ACTIVE_AR' USING ERRCODE = 'P0001', DETAIL = '', HINT = '';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM atago.customer_advance_balances b
        WHERE b.tenant_id = p_tenant_id
          AND b.customer_id = p_party_ref
          AND b.balance_minor <> 0
    ) THEN
        RAISE EXCEPTION 'PII_ERASE_BLOCKED_ADVANCE_BALANCE' USING ERRCODE = 'P0001', DETAIL = '', HINT = '';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM atago.customer_container_balances c
        WHERE c.tenant_id = p_tenant_id
          AND c.customer_id = p_party_ref
          AND (c.loaned_qty > 0 OR c.deposit_qty > 0 OR c.deposit_minor > 0)
    ) THEN
        RAISE EXCEPTION 'PII_ERASE_BLOCKED_ACTIVE_CONTAINER' USING ERRCODE = 'P0001', DETAIL = '', HINT = '';
    END IF;

    -- Langkah 5: eksekusi atomik (watermark bebas celah + kosongkan envelope + audit).
    BEGIN
        INSERT INTO atago.pii_sync_heads (tenant_id, last_seq)
        VALUES (p_tenant_id, 1)
        ON CONFLICT (tenant_id) DO UPDATE
            SET last_seq = atago.pii_sync_heads.last_seq + 1
        RETURNING last_seq INTO v_new_seq;

        IF v_existing_seq IS NOT NULL THEN
            UPDATE atago.tenant_party_pii p
            SET envelope     = NULL,
                erased_at_us = p_erased_at_us,
                tombstone    = p_tombstone,
                sync_seq     = v_new_seq
            WHERE p.tenant_id = p_tenant_id
              AND p.party_ref = p_party_ref;
        ELSE
            INSERT INTO atago.tenant_party_pii (
                tenant_id, party_ref, party_kind,
                version_occurred_at_us, version_hash, envelope,
                erased_at_us, tombstone, sync_seq
            ) VALUES (
                p_tenant_id, p_party_ref, 1,
                NULL, NULL, NULL,
                p_erased_at_us, p_tombstone, v_new_seq
            );
        END IF;

        INSERT INTO atago.pii_audit_log (
            tenant_id, party_ref, envelope_hash,
            actor_id, device_id, occurred_at_us, op_kind
        ) VALUES (
            p_tenant_id, p_party_ref, p_erase_envelope_hash,
            p_actor_id, p_device_id, p_occurred_at_us, 'ERASE'
        );
    EXCEPTION
        WHEN check_violation OR string_data_right_truncation OR data_exception OR unique_violation THEN
            RAISE EXCEPTION 'PII_ERASE_REJECTED' USING ERRCODE = '22023', DETAIL = '', HINT = '';
    END;

    RETURN QUERY SELECT 'APPLIED'::text, v_new_seq, p_erased_at_us, p_tombstone;
END;
$$;

ALTER FUNCTION atago.pii_api_erase(uuid, uuid, uuid, uuid, bigint, bytea, bigint, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_erase(uuid, uuid, uuid, uuid, bigint, bytea, bigint, bytea) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.pii_api_erase(uuid, uuid, uuid, uuid, bigint, bytea, bigint, bytea) TO atago_auth_user;
