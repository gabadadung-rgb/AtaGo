SET ROLE atago_migrator;

-- ADR-0035 butir 7 / ADR-0125: tolak kunci ML-DSA-65 degenerate (t1 byte 33..1952 seluruhnya nol)
-- di lapisan skema. Kolom tetap boleh NULL hanya agar fixture uji 0002..0020 yang lama tidak patah.
ALTER TABLE atago.tenant_devices
    DROP CONSTRAINT IF EXISTS chk_tenant_devices_mldsa65_non_degenerate;

ALTER TABLE atago.tenant_devices
    ADD CONSTRAINT chk_tenant_devices_mldsa65_non_degenerate
    CHECK (
        mldsa65_pub IS NULL
        OR (
            octet_length(mldsa65_pub) = 1952
            AND substring(mldsa65_pub FROM 33 FOR 1920) <> decode(repeat('00', 1920), 'hex')
        )
    );

-- Perketat hak atago_auth_user: cabut UPDATE(lane_b_frozen_at) langsung pada sessions.
REVOKE INSERT, UPDATE ON atago.sessions FROM atago_auth_user;
GRANT INSERT, UPDATE (revoked_at, expires_at) ON atago.sessions TO atago_auth_user;

-- Hak baca minimal kolom bagi atago_rls_resolver untuk memverifikasi sesi aktif Jalur B.
GRANT SELECT (actor_id, lane_b_frozen_at) ON atago.sessions TO atago_rls_resolver;
GRANT SELECT (tenant_id, device_id, status, lease_expires_at) ON atago.tenant_devices TO atago_rls_resolver;
GRANT SELECT (tenant_id, actor_id, status) ON atago.actors TO atago_rls_resolver;

RESET ROLE;

-- Resolver sesi Jalur B otoritatif (role OWNER, tidak dibekukan, serta perangkat & aktor ACTIVE).
CREATE OR REPLACE FUNCTION atago.current_lane_b_session()
RETURNS TABLE (tenant_id uuid, device_id uuid, actor_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_raw text;
    v_sid uuid;
BEGIN
    v_raw := NULLIF(current_setting('app.current_session_id', true), '');
    IF v_raw IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        v_sid := v_raw::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN;
    END;

    RETURN QUERY
    SELECT s.tenant_id, s.device_id, s.actor_id
    FROM atago.sessions s
    JOIN atago.tenant_devices td
      ON td.tenant_id = s.tenant_id
     AND td.device_id = s.device_id
    JOIN atago.actors a
      ON a.tenant_id = s.tenant_id
     AND a.actor_id = s.actor_id
    WHERE s.session_id = v_sid
      AND s.role_name = 'OWNER'
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND s.lane_b_frozen_at IS NULL
      AND td.status = 'ACTIVE'
      AND a.status = 'ACTIVE';
END;
$$;

ALTER FUNCTION atago.current_lane_b_session() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.current_lane_b_session() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.current_lane_b_session() TO atago_auth_user, atago_migrator;

SET ROLE atago_migrator;

CREATE OR REPLACE FUNCTION atago.lane_b_enroll_device(
    p_tenant_id        uuid,
    p_device_id        uuid,
    p_ed25519_pub      bytea,
    p_mldsa65_pub      bytea,
    p_lease_expires_at timestamptz
) RETURNS TABLE (
    tenant_id        uuid,
    device_id        uuid,
    status           text,
    lease_expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant      uuid;
    v_status           text;
    v_lease_expires_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL
       OR p_ed25519_pub IS NULL OR p_mldsa65_pub IS NULL
       OR p_lease_expires_at IS NULL THEN
        RAISE EXCEPTION 'device enrollment arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_ed25519_pub) <> 32 THEN
        RAISE EXCEPTION 'ed25519_pub must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_mldsa65_pub) <> 1952 THEN
        RAISE EXCEPTION 'mldsa65_pub must be 1952 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF substring(p_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
        RAISE EXCEPTION 'degenerate mldsa65_pub is rejected'
            USING ERRCODE = '23514';
    END IF;

    IF p_lease_expires_at <= now() THEN
        RAISE EXCEPTION 'lease_expires_at must be in the future'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO atago.tenant_devices AS td (
        tenant_id, device_id, ed25519_pub, mldsa65_pub, status, lease_expires_at
    ) VALUES (
        p_tenant_id, p_device_id, p_ed25519_pub, p_mldsa65_pub, 'ACTIVE', p_lease_expires_at
    )
    RETURNING td.status, td.lease_expires_at
    INTO v_status, v_lease_expires_at;

    RETURN QUERY SELECT p_tenant_id, p_device_id, v_status, v_lease_expires_at;
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_revoke_device(
    p_tenant_id uuid,
    p_device_id uuid
) RETURNS TABLE (
    tenant_id  uuid,
    device_id  uuid,
    status     text,
    revoked_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_status      text;
    v_revoked_at  timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id and device_id are required'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    SELECT td.status, td.revoked_at
    INTO v_status, v_revoked_at
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'device % not found in tenant %', p_device_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_status <> 'REVOKED' THEN
        UPDATE atago.tenant_devices td
        SET status = 'REVOKED',
            revoked_at = COALESCE(td.revoked_at, now())
        WHERE td.tenant_id = p_tenant_id
          AND td.device_id = p_device_id
        RETURNING td.status, td.revoked_at
        INTO v_status, v_revoked_at;
    END IF;

    UPDATE atago.sessions s
    SET revoked_at = COALESCE(s.revoked_at, now())
    WHERE s.tenant_id = p_tenant_id
      AND s.device_id = p_device_id
      AND s.revoked_at IS NULL;

    RETURN QUERY SELECT p_tenant_id, p_device_id, v_status, v_revoked_at;
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_enroll_actor(
    p_tenant_id   uuid,
    p_actor_id    uuid,
    p_ed25519_pub bytea
) RETURNS TABLE (
    tenant_id  uuid,
    actor_id   uuid,
    status     text,
    created_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_status      text;
    v_created_at  timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_actor_id IS NULL OR p_ed25519_pub IS NULL THEN
        RAISE EXCEPTION 'actor enrollment arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_ed25519_pub) <> 32 THEN
        RAISE EXCEPTION 'ed25519_pub must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    INSERT INTO atago.actors AS a (
        tenant_id, actor_id, ed25519_pub, status
    ) VALUES (
        p_tenant_id, p_actor_id, p_ed25519_pub, 'ACTIVE'
    )
    RETURNING a.status, a.created_at
    INTO v_status, v_created_at;

    RETURN QUERY SELECT p_tenant_id, p_actor_id, v_status, v_created_at;
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_revoke_actor(
    p_tenant_id uuid,
    p_actor_id  uuid
) RETURNS TABLE (
    tenant_id uuid,
    actor_id  uuid,
    status    text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_sess_actor  uuid;
    v_status      text;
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

    IF p_actor_id = v_sess_actor THEN
        RAISE EXCEPTION 'cannot revoke actor of active Jalur B session'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT a.status
    INTO v_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'actor % not found in tenant %', p_actor_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_status <> 'REVOKED' THEN
        UPDATE atago.actors a
        SET status = 'REVOKED'
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = p_actor_id
        RETURNING a.status
        INTO v_status;
    END IF;

    UPDATE atago.sessions s
    SET revoked_at = COALESCE(s.revoked_at, now())
    WHERE s.tenant_id = p_tenant_id
      AND s.actor_id = p_actor_id
      AND s.revoked_at IS NULL;

    RETURN QUERY SELECT p_tenant_id, p_actor_id, v_status;
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_issue_capability_cert(
    p_tenant_id         uuid,
    p_cert_id           uuid,
    p_subject_actor_id  uuid,
    p_cert_cbor         bytea,
    p_owner_sig_ed25519 bytea
) RETURNS TABLE (
    tenant_id        uuid,
    cert_id          uuid,
    subject_actor_id uuid,
    issued_at        timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant  uuid;
    v_actor_status text;
    v_issued_at    timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_cert_id IS NULL OR p_subject_actor_id IS NULL
       OR p_cert_cbor IS NULL OR p_owner_sig_ed25519 IS NULL THEN
        RAISE EXCEPTION 'capability cert issuance arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_cert_cbor) < 1 OR octet_length(p_cert_cbor) > 4096 THEN
        RAISE EXCEPTION 'cert_cbor length must be between 1 and 4096 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_owner_sig_ed25519) <> 64 THEN
        RAISE EXCEPTION 'owner_sig_ed25519 must be 64 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    SELECT a.status INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_subject_actor_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'subject actor % not found in tenant %', p_subject_actor_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'subject actor % is not ACTIVE (%)', p_subject_actor_id, v_actor_status
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.capability_certs AS c (
        tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519
    ) VALUES (
        p_tenant_id, p_cert_id, p_subject_actor_id, p_cert_cbor, p_owner_sig_ed25519
    )
    RETURNING c.issued_at
    INTO v_issued_at;

    RETURN QUERY SELECT p_tenant_id, p_cert_id, p_subject_actor_id, v_issued_at;
END;
$$;

CREATE OR REPLACE FUNCTION atago.lane_b_revoke_capability_cert(
    p_tenant_id uuid,
    p_cert_id   uuid
) RETURNS TABLE (
    tenant_id           uuid,
    cert_id             uuid,
    revoked_by_actor_id uuid,
    revoked_at          timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_sess_actor  uuid;
    v_revoked_at  timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_cert_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id and cert_id are required'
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

    IF NOT EXISTS (
        SELECT 1
        FROM atago.capability_certs c
        WHERE c.tenant_id = p_tenant_id
          AND c.cert_id = p_cert_id
    ) THEN
        RAISE EXCEPTION 'capability cert % not found in tenant %', p_cert_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    INSERT INTO atago.capability_cert_revocations AS r (
        tenant_id, cert_id, revoked_by_actor_id
    ) VALUES (
        p_tenant_id, p_cert_id, v_sess_actor
    )
    RETURNING r.revoked_at
    INTO v_revoked_at;

    RETURN QUERY SELECT p_tenant_id, p_cert_id, v_sess_actor, v_revoked_at;
END;
$$;

REVOKE ALL ON FUNCTION atago.lane_b_enroll_device(uuid, uuid, bytea, bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_enroll_device(uuid, uuid, bytea, bytea, timestamptz) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_revoke_device(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_device(uuid, uuid) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_enroll_actor(uuid, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_enroll_actor(uuid, uuid, bytea) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_revoke_actor(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_actor(uuid, uuid) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_issue_capability_cert(uuid, uuid, uuid, bytea, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_issue_capability_cert(uuid, uuid, uuid, bytea, bytea) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_revoke_capability_cert(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_capability_cert(uuid, uuid) TO atago_auth_user;

RESET ROLE;
