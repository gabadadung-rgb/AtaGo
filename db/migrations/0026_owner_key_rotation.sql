SET ROLE atago_migrator;

-- Phase 9C-3 (ADR-0133, ADR-0099): rotasi kunci publik owner per tenant dengan
-- siklus hidup ACTIVE -> GRACE -> REVOKED, RLS ketat, anti-replay versi monotonik,
-- dan pembeda otoritas bootstrap awal vs rotasi Jalur B.
CREATE TABLE atago.tenant_owner_keys (
    tenant_id             uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    key_id                uuid        NOT NULL,
    key_version           bigint      NOT NULL CHECK (key_version >= 1),
    ed25519_pub           bytea       NOT NULL CHECK (octet_length(ed25519_pub) = 32),
    status                text        NOT NULL CHECK (status IN ('ACTIVE', 'GRACE', 'REVOKED')),
    rotated_by_key_id     uuid        NULL,
    rotation_sig_ed25519  bytea       NULL CHECK (rotation_sig_ed25519 IS NULL OR octet_length(rotation_sig_ed25519) = 64),
    created_at            timestamptz NOT NULL DEFAULT now(),
    grace_started_at      timestamptz NULL,
    revoked_at            timestamptz NULL,
    PRIMARY KEY (tenant_id, key_id),
    UNIQUE (tenant_id, key_version),
    UNIQUE (tenant_id, ed25519_pub),
    CONSTRAINT chk_tenant_owner_keys_status_timestamps CHECK (
        (status = 'ACTIVE'  AND grace_started_at IS NULL     AND revoked_at IS NULL)
        OR (status = 'GRACE'   AND grace_started_at IS NOT NULL AND revoked_at IS NULL)
        OR (status = 'REVOKED' AND revoked_at IS NOT NULL)
    ),
    CONSTRAINT chk_tenant_owner_keys_v1_bootstrap CHECK (
        (key_version = 1 AND rotated_by_key_id IS NULL AND rotation_sig_ed25519 IS NULL)
        OR (key_version > 1 AND rotated_by_key_id IS NOT NULL AND rotation_sig_ed25519 IS NOT NULL)
    )
);

CREATE UNIQUE INDEX uq_tenant_owner_keys_single_active
    ON atago.tenant_owner_keys (tenant_id)
    WHERE status = 'ACTIVE';

CREATE OR REPLACE FUNCTION atago.enforce_tenant_owner_key_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'tenant_owner_keys records cannot be deleted'
            USING ERRCODE = '55000';
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.key_id IS DISTINCT FROM OLD.key_id
       OR NEW.key_version IS DISTINCT FROM OLD.key_version
       OR NEW.ed25519_pub IS DISTINCT FROM OLD.ed25519_pub
       OR NEW.rotated_by_key_id IS DISTINCT FROM OLD.rotated_by_key_id
       OR NEW.rotation_sig_ed25519 IS DISTINCT FROM OLD.rotation_sig_ed25519
       OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'tenant_owner_keys immutable columns cannot be modified'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.status = 'REVOKED' THEN
        RAISE EXCEPTION 'REVOKED owner key transition is forbidden'
            USING ERRCODE = '55000';
    ELSIF OLD.status = 'ACTIVE' AND NEW.status NOT IN ('GRACE', 'REVOKED') THEN
        RAISE EXCEPTION 'ACTIVE owner key may only transition to GRACE or REVOKED'
            USING ERRCODE = '55000';
    ELSIF OLD.status = 'GRACE' AND NEW.status <> 'REVOKED' THEN
        RAISE EXCEPTION 'GRACE owner key may only transition to REVOKED'
            USING ERRCODE = '55000';
    END IF;

    IF OLD.grace_started_at IS NOT NULL AND NEW.grace_started_at IS DISTINCT FROM OLD.grace_started_at THEN
        RAISE EXCEPTION 'grace_started_at cannot be modified once set'
            USING ERRCODE = '55000';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_tenant_owner_keys_lifecycle
    BEFORE UPDATE OR DELETE ON atago.tenant_owner_keys
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_tenant_owner_key_lifecycle();

ALTER TABLE atago.tenant_owner_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_owner_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.tenant_owner_keys
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

RESET ROLE;

REVOKE ALL ON atago.tenant_owner_keys FROM PUBLIC;
GRANT SELECT ON atago.tenant_owner_keys
    TO atago_admit, atago_auth_user, atago_auditor, atago_owner_reader;
GRANT SELECT, INSERT, UPDATE ON atago.tenant_owner_keys
    TO atago_rls_resolver;
GRANT EXECUTE ON FUNCTION atago.atago_ed25519_verify(bytea, bytea, bytea)
    TO atago_rls_resolver;

CREATE OR REPLACE FUNCTION atago.admin_register_initial_owner_key(
    p_tenant_id   uuid,
    p_key_id      uuid,
    p_ed25519_pub bytea
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_exists boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_key_id IS NULL OR p_ed25519_pub IS NULL THEN
        RAISE EXCEPTION 'initial owner key arguments cannot be null'
            USING ERRCODE = '22004';
    END IF;
    IF octet_length(p_ed25519_pub) <> 32 THEN
        RAISE EXCEPTION 'ed25519_pub must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.tenant_owner_keys k
        WHERE k.tenant_id = p_tenant_id
    ) INTO v_exists;

    IF v_exists THEN
        RAISE EXCEPTION 'initial owner key already registered for tenant'
            USING ERRCODE = '23505';
    END IF;

    INSERT INTO atago.tenant_owner_keys (
        tenant_id, key_id, key_version, ed25519_pub, status
    ) VALUES (
        p_tenant_id, p_key_id, 1, p_ed25519_pub, 'ACTIVE'
    );

    RETURN 1;
END;
$$;

ALTER FUNCTION atago.admin_register_initial_owner_key(uuid, uuid, bytea)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.admin_register_initial_owner_key(uuid, uuid, bytea)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.admin_register_initial_owner_key(uuid, uuid, bytea)
    TO atago_migrator;

CREATE OR REPLACE FUNCTION atago.lane_b_rotate_owner_key(
    p_tenant_id             uuid,
    p_new_key_id            uuid,
    p_new_ed25519_pub       bytea,
    p_old_to_grace          boolean,
    p_sig_by_current_active bytea
)
RETURNS TABLE (
    new_key_id      uuid,
    new_key_version bigint,
    previous_key_id uuid,
    previous_status text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_session_tenant  uuid;
    v_cur_key_id      uuid;
    v_cur_version     bigint;
    v_cur_pub         bytea;
    v_next_version    bigint;
    v_prev_status     text;
    v_now             timestamptz := clock_timestamp();
    v_msg             bytea;
BEGIN
    SELECT s.tenant_id INTO v_session_tenant
    FROM atago.current_lane_b_session() s
    LIMIT 1;

    IF v_session_tenant IS NULL OR v_session_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active lane B owner session does not match tenant'
            USING ERRCODE = '42501';
    END IF;

    IF p_new_key_id IS NULL OR p_new_ed25519_pub IS NULL
       OR p_old_to_grace IS NULL OR p_sig_by_current_active IS NULL THEN
        RAISE EXCEPTION 'rotate owner key arguments cannot be null'
            USING ERRCODE = '22004';
    END IF;
    IF octet_length(p_new_ed25519_pub) <> 32 THEN
        RAISE EXCEPTION 'new ed25519_pub must be 32 bytes'
            USING ERRCODE = '22023';
    END IF;
    IF octet_length(p_sig_by_current_active) <> 64 THEN
        RAISE EXCEPTION 'rotation signature must be 64 bytes'
            USING ERRCODE = '22023';
    END IF;

    SELECT k.key_id, k.key_version, k.ed25519_pub
      INTO v_cur_key_id, v_cur_version, v_cur_pub
    FROM atago.tenant_owner_keys k
    WHERE k.tenant_id = p_tenant_id
      AND k.status = 'ACTIVE'
    FOR UPDATE;

    IF v_cur_key_id IS NULL THEN
        RAISE EXCEPTION 'tenant has no ACTIVE owner key to authorize rotation'
            USING ERRCODE = 'P0002';
    END IF;

    IF EXISTS (
        SELECT 1
        FROM atago.tenant_owner_keys k
        WHERE k.tenant_id = p_tenant_id
          AND k.ed25519_pub = p_new_ed25519_pub
    ) THEN
        RAISE EXCEPTION 'new owner public key was already used for this tenant'
            USING ERRCODE = '23505';
    END IF;

    SELECT COALESCE(MAX(k.key_version), 0) + 1
      INTO v_next_version
    FROM atago.tenant_owner_keys k
    WHERE k.tenant_id = p_tenant_id;

    v_msg := convert_to('ATAGO_OWNER_KEY_ROTATE_V1:', 'UTF8')
        || uuid_send(p_tenant_id)
        || uuid_send(v_cur_key_id)
        || int8send(v_next_version)
        || uuid_send(p_new_key_id)
        || p_new_ed25519_pub
        || CASE WHEN p_old_to_grace THEN E'\\x01'::bytea ELSE E'\\x00'::bytea END;

    IF NOT atago.atago_ed25519_verify(p_sig_by_current_active, v_msg, v_cur_pub) THEN
        RAISE EXCEPTION 'invalid owner key rotation signature'
            USING ERRCODE = '42501';
    END IF;

    IF p_old_to_grace THEN
        v_prev_status := 'GRACE';
        UPDATE atago.tenant_owner_keys k
        SET status = 'GRACE',
            grace_started_at = v_now
        WHERE k.tenant_id = p_tenant_id
          AND k.key_id = v_cur_key_id;
    ELSE
        v_prev_status := 'REVOKED';
        UPDATE atago.tenant_owner_keys k
        SET status = 'REVOKED',
            revoked_at = v_now
        WHERE k.tenant_id = p_tenant_id
          AND k.key_id = v_cur_key_id;
    END IF;

    INSERT INTO atago.tenant_owner_keys (
        tenant_id, key_id, key_version, ed25519_pub, status,
        rotated_by_key_id, rotation_sig_ed25519, created_at
    ) VALUES (
        p_tenant_id, p_new_key_id, v_next_version, p_new_ed25519_pub, 'ACTIVE',
        v_cur_key_id, p_sig_by_current_active, v_now
    );

    RETURN QUERY SELECT p_new_key_id, v_next_version, v_cur_key_id, v_prev_status;
END;
$$;

ALTER FUNCTION atago.lane_b_rotate_owner_key(uuid, uuid, bytea, boolean, bytea)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_rotate_owner_key(uuid, uuid, bytea, boolean, bytea)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_rotate_owner_key(uuid, uuid, bytea, boolean, bytea)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.lane_b_revoke_owner_key(
    p_tenant_id             uuid,
    p_target_key_id         uuid,
    p_sig_by_current_active bytea
)
RETURNS TABLE (
    revoked_key_id uuid,
    new_status     text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_session_tenant  uuid;
    v_active_key_id   uuid;
    v_active_pub      bytea;
    v_target_version  bigint;
    v_target_status   text;
    v_msg             bytea;
BEGIN
    SELECT s.tenant_id INTO v_session_tenant
    FROM atago.current_lane_b_session() s
    LIMIT 1;

    IF v_session_tenant IS NULL OR v_session_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active lane B owner session does not match tenant'
            USING ERRCODE = '42501';
    END IF;

    IF p_target_key_id IS NULL OR p_sig_by_current_active IS NULL THEN
        RAISE EXCEPTION 'revoke owner key arguments cannot be null'
            USING ERRCODE = '22004';
    END IF;
    IF octet_length(p_sig_by_current_active) <> 64 THEN
        RAISE EXCEPTION 'revoke signature must be 64 bytes'
            USING ERRCODE = '22023';
    END IF;

    SELECT k.key_id, k.ed25519_pub
      INTO v_active_key_id, v_active_pub
    FROM atago.tenant_owner_keys k
    WHERE k.tenant_id = p_tenant_id
      AND k.status = 'ACTIVE'
    FOR UPDATE;

    IF v_active_key_id IS NULL THEN
        RAISE EXCEPTION 'tenant has no ACTIVE owner key'
            USING ERRCODE = 'P0002';
    END IF;

    SELECT k.key_version, k.status
      INTO v_target_version, v_target_status
    FROM atago.tenant_owner_keys k
    WHERE k.tenant_id = p_tenant_id
      AND k.key_id = p_target_key_id
    FOR UPDATE;

    IF v_target_status IS NULL THEN
        RAISE EXCEPTION 'target owner key not found'
            USING ERRCODE = 'P0002';
    END IF;
    IF v_target_status = 'REVOKED' THEN
        RAISE EXCEPTION 'target owner key is already REVOKED'
            USING ERRCODE = '55000';
    END IF;

    v_msg := convert_to('ATAGO_OWNER_KEY_REVOKE_V1:', 'UTF8')
        || uuid_send(p_tenant_id)
        || uuid_send(v_active_key_id)
        || uuid_send(p_target_key_id)
        || int8send(v_target_version);

    IF NOT atago.atago_ed25519_verify(p_sig_by_current_active, v_msg, v_active_pub) THEN
        RAISE EXCEPTION 'invalid owner key revoke signature'
            USING ERRCODE = '42501';
    END IF;

    UPDATE atago.tenant_owner_keys k
    SET status = 'REVOKED',
        revoked_at = clock_timestamp()
    WHERE k.tenant_id = p_tenant_id
      AND k.key_id = p_target_key_id;

    RETURN QUERY SELECT p_target_key_id, 'REVOKED'::text;
END;
$$;

ALTER FUNCTION atago.lane_b_revoke_owner_key(uuid, uuid, bytea)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_revoke_owner_key(uuid, uuid, bytea)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_owner_key(uuid, uuid, bytea)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.lane_b_list_owner_keys(
    p_tenant_id uuid
)
RETURNS TABLE (
    key_id      uuid,
    key_version bigint,
    ed25519_pub bytea,
    status      text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_session_tenant uuid;
BEGIN
    SELECT s.tenant_id INTO v_session_tenant
    FROM atago.current_lane_b_session() s
    LIMIT 1;

    IF v_session_tenant IS NULL OR v_session_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active lane B owner session does not match tenant'
            USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT k.key_id, k.key_version, k.ed25519_pub, k.status
    FROM atago.tenant_owner_keys k
    WHERE k.tenant_id = p_tenant_id
    ORDER BY
        CASE k.status
            WHEN 'ACTIVE' THEN 0
            WHEN 'GRACE' THEN 1
            ELSE 2
        END,
        k.key_version DESC;
END;
$$;

ALTER FUNCTION atago.lane_b_list_owner_keys(uuid)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_list_owner_keys(uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_list_owner_keys(uuid)
    TO atago_auth_user;
