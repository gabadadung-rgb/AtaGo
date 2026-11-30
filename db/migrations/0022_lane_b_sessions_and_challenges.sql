SET ROLE atago_migrator;

-- Fase 9A-2 (ADR-0126): kolom pembekuan Jalur B per tenant dan peran eksplisit aktor.
ALTER TABLE atago.tenants
    ADD COLUMN IF NOT EXISTS lane_b_frozen_at timestamptz NULL;

ALTER TABLE atago.actors
    ADD COLUMN IF NOT EXISTS role_name text NOT NULL DEFAULT 'CASHIER'
    CONSTRAINT chk_actors_role_name CHECK (role_name IN ('CASHIER', 'OWNER'));

-- Tabel tantangan pra-login sekali pakai Jalur B (TTL 60 detik, dibatasi 16 aktif per tupel).
CREATE TABLE atago.lane_b_challenges (
    challenge_id    uuid PRIMARY KEY,
    tenant_id       uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    device_id       uuid NOT NULL,
    actor_id        uuid NOT NULL,
    challenge_bytes bytea NOT NULL CHECK (octet_length(challenge_bytes) = 32),
    created_at      timestamptz NOT NULL DEFAULT now(),
    expires_at      timestamptz NOT NULL,
    consumed_at     timestamptz NULL,
    FOREIGN KEY (tenant_id, device_id)
        REFERENCES atago.tenant_devices(tenant_id, device_id),
    FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors(tenant_id, actor_id)
);

CREATE INDEX idx_lane_b_challenges_tuple_active
    ON atago.lane_b_challenges (tenant_id, device_id, actor_id, expires_at)
    WHERE consumed_at IS NULL;

ALTER TABLE atago.lane_b_challenges ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_challenges FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.lane_b_challenges;
CREATE POLICY tenant_isolation ON atago.lane_b_challenges
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.lane_b_challenges FROM PUBLIC;

-- Tabel pencatatan gagal login dan lockout sementara per (tenant_id, actor_id).
CREATE TABLE atago.lane_b_actor_lockouts (
    tenant_id       uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    actor_id        uuid NOT NULL,
    failed_attempts integer NOT NULL DEFAULT 0 CHECK (failed_attempts >= 0),
    last_failed_at  timestamptz NULL,
    locked_until    timestamptz NULL,
    PRIMARY KEY (tenant_id, actor_id),
    FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors(tenant_id, actor_id)
);

ALTER TABLE atago.lane_b_actor_lockouts ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.lane_b_actor_lockouts FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.lane_b_actor_lockouts;
CREATE POLICY tenant_isolation ON atago.lane_b_actor_lockouts
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.lane_b_actor_lockouts FROM PUBLIC;

-- Cabut INSERT/UPDATE langsung atas atago.sessions dari atago_auth_user;
-- pembuatan dan pencabutan sesi OWNER wajib melewati RPC SECURITY DEFINER.
REVOKE INSERT, UPDATE ON atago.sessions FROM atago_auth_user;

-- Hak minimal bagi atago_rls_resolver untuk resolver sesi serta RPC pra-login Jalur B.
GRANT SELECT (tenant_id, lane_b_frozen_at) ON atago.tenants TO atago_rls_resolver;
GRANT SELECT (ed25519_pub) ON atago.tenant_devices TO atago_rls_resolver;
GRANT SELECT (ed25519_pub, role_name) ON atago.actors TO atago_rls_resolver;
GRANT INSERT (session_id, tenant_id, device_id, actor_id, role_name, expires_at)
    ON atago.sessions TO atago_rls_resolver;
GRANT SELECT, INSERT, UPDATE, DELETE ON atago.lane_b_challenges TO atago_rls_resolver;
GRANT SELECT, INSERT, UPDATE ON atago.lane_b_actor_lockouts TO atago_rls_resolver;

RESET ROLE;

-- Perketat resolver sesi Jalur B: wajib tenant tidak beku, lease perangkat masih berlaku,
-- dan peran aktor eksplisit OWNER.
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
    JOIN atago.tenants t
      ON t.tenant_id = s.tenant_id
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
      AND t.lane_b_frozen_at IS NULL
      AND td.status = 'ACTIVE'
      AND td.lease_expires_at > now()
      AND a.status = 'ACTIVE'
      AND a.role_name = 'OWNER';
END;
$$;

ALTER FUNCTION atago.current_lane_b_session() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.current_lane_b_session() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.current_lane_b_session() TO atago_auth_user, atago_migrator;

-- RPC pra-login 1: terbitkan tantangan 32 byte untuk tupel sah tanpa oracle enum/flood.
CREATE OR REPLACE FUNCTION atago.lane_b_issue_challenge(
    p_tenant_id       uuid,
    p_device_id       uuid,
    p_actor_id        uuid,
    p_challenge_id    uuid,
    p_challenge_bytes bytea,
    p_ttl_seconds     integer DEFAULT 60
) RETURNS TABLE (stored boolean, expires_at timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now          timestamptz := now();
    v_expires_at   timestamptz;
    v_eligible     boolean := false;
    v_active_count integer := 0;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL OR p_actor_id IS NULL
       OR p_challenge_id IS NULL OR p_challenge_bytes IS NULL
       OR p_ttl_seconds IS NULL THEN
        RAISE EXCEPTION 'challenge arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_challenge_bytes) <> 32 THEN
        RAISE EXCEPTION 'challenge_bytes must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_ttl_seconds < 1 OR p_ttl_seconds > 300 THEN
        RAISE EXCEPTION 'challenge ttl_seconds must be between 1 and 300'
            USING ERRCODE = 'P0001';
    END IF;

    v_expires_at := v_now + make_interval(secs => p_ttl_seconds);

    SELECT EXISTS (
        SELECT 1
        FROM atago.tenants t
        JOIN atago.tenant_devices td
          ON td.tenant_id = t.tenant_id
        JOIN atago.actors a
          ON a.tenant_id = t.tenant_id
        WHERE t.tenant_id = p_tenant_id
          AND t.lane_b_frozen_at IS NULL
          AND td.device_id = p_device_id
          AND td.status = 'ACTIVE'
          AND td.lease_expires_at > v_now
          AND a.actor_id = p_actor_id
          AND a.status = 'ACTIVE'
          AND a.role_name = 'OWNER'
          AND NOT EXISTS (
              SELECT 1
              FROM atago.sessions s
              WHERE s.tenant_id = p_tenant_id
                AND s.actor_id = p_actor_id
                AND s.role_name = 'OWNER'
                AND s.revoked_at IS NULL
                AND s.expires_at > v_now
                AND s.lane_b_frozen_at IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1
              FROM atago.lane_b_actor_lockouts l
              WHERE l.tenant_id = p_tenant_id
                AND l.actor_id = p_actor_id
                AND l.locked_until IS NOT NULL
                AND l.locked_until > v_now
          )
    ) INTO v_eligible;

    IF NOT v_eligible THEN
        RETURN QUERY SELECT false, v_expires_at;
        RETURN;
    END IF;

    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtextextended(
            'atago.lane_b_challenges:' || p_tenant_id::text || ':' || p_actor_id::text,
            0
        )
    );

    DELETE FROM atago.lane_b_challenges c
    WHERE c.tenant_id = p_tenant_id
      AND c.device_id = p_device_id
      AND c.actor_id = p_actor_id
      AND (c.consumed_at IS NOT NULL OR c.expires_at <= v_now);

    SELECT count(*)::integer
    INTO v_active_count
    FROM atago.lane_b_challenges c
    WHERE c.tenant_id = p_tenant_id
      AND c.device_id = p_device_id
      AND c.actor_id = p_actor_id
      AND c.consumed_at IS NULL
      AND c.expires_at > v_now;

    IF v_active_count >= 16 THEN
        RETURN QUERY SELECT false, v_expires_at;
        RETURN;
    END IF;

    INSERT INTO atago.lane_b_challenges (
        challenge_id, tenant_id, device_id, actor_id, challenge_bytes, created_at, expires_at
    ) VALUES (
        p_challenge_id, p_tenant_id, p_device_id, p_actor_id, p_challenge_bytes, v_now, v_expires_at
    );

    RETURN QUERY SELECT true, v_expires_at;
END;
$$;

ALTER FUNCTION atago.lane_b_issue_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_issue_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_issue_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    TO atago_auth_user;

-- RPC pra-login 2: konsumsi tantangan secara atomik sebelum verifikasi kriptografi.
CREATE OR REPLACE FUNCTION atago.lane_b_consume_login_challenge(
    p_tenant_id    uuid,
    p_device_id    uuid,
    p_actor_id     uuid,
    p_challenge_id uuid
) RETURNS TABLE (
    outcome            text,
    challenge_bytes    bytea,
    device_ed25519_pub bytea,
    actor_ed25519_pub  bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now             timestamptz := now();
    v_challenge_bytes bytea;
    v_locked_until    timestamptz;
    v_device_pub      bytea;
    v_actor_pub       bytea;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL
       OR p_actor_id IS NULL OR p_challenge_id IS NULL THEN
        RAISE EXCEPTION 'login consume arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    UPDATE atago.lane_b_challenges AS c
    SET consumed_at = v_now
    WHERE c.challenge_id = p_challenge_id
      AND c.tenant_id = p_tenant_id
      AND c.device_id = p_device_id
      AND c.actor_id = p_actor_id
      AND c.consumed_at IS NULL
      AND c.expires_at > v_now
    RETURNING c.challenge_bytes
    INTO v_challenge_bytes;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NO_CHALLENGE'::text, NULL::bytea, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    SELECT l.locked_until
    INTO v_locked_until
    FROM atago.lane_b_actor_lockouts l
    WHERE l.tenant_id = p_tenant_id
      AND l.actor_id = p_actor_id;

    IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
        RETURN QUERY SELECT 'LOCKED'::text, NULL::bytea, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    SELECT td.ed25519_pub, a.ed25519_pub
    INTO v_device_pub, v_actor_pub
    FROM atago.tenants t
    JOIN atago.tenant_devices td
      ON td.tenant_id = t.tenant_id
    JOIN atago.actors a
      ON a.tenant_id = t.tenant_id
    WHERE t.tenant_id = p_tenant_id
      AND t.lane_b_frozen_at IS NULL
      AND td.device_id = p_device_id
      AND td.status = 'ACTIVE'
      AND td.lease_expires_at > v_now
      AND a.actor_id = p_actor_id
      AND a.status = 'ACTIVE'
      AND a.role_name = 'OWNER'
      AND NOT EXISTS (
          SELECT 1
          FROM atago.sessions s
          WHERE s.tenant_id = p_tenant_id
            AND s.actor_id = p_actor_id
            AND s.role_name = 'OWNER'
            AND s.revoked_at IS NULL
            AND s.expires_at > v_now
            AND s.lane_b_frozen_at IS NOT NULL
      );

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'DENIED'::text, NULL::bytea, NULL::bytea, NULL::bytea;
        RETURN;
    END IF;

    RETURN QUERY SELECT 'OK'::text, v_challenge_bytes, v_device_pub, v_actor_pub;
END;
$$;

ALTER FUNCTION atago.lane_b_consume_login_challenge(uuid, uuid, uuid, uuid)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_consume_login_challenge(uuid, uuid, uuid, uuid)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_consume_login_challenge(uuid, uuid, uuid, uuid)
    TO atago_auth_user;

-- RPC pra-login 3: catat gagal verifikasi tanda tangan dan aktifkan lockout sementara.
CREATE OR REPLACE FUNCTION atago.lane_b_record_login_failure(
    p_tenant_id       uuid,
    p_actor_id        uuid,
    p_max_attempts    integer DEFAULT 5,
    p_lockout_seconds integer DEFAULT 900
) RETURNS TABLE (failed_attempts integer, locked_until timestamptz)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now          timestamptz := now();
    v_attempts     integer;
    v_locked_until timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_actor_id IS NULL
       OR p_max_attempts IS NULL OR p_lockout_seconds IS NULL THEN
        RAISE EXCEPTION 'record login failure arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_max_attempts < 1 OR p_max_attempts > 100
       OR p_lockout_seconds < 1 OR p_lockout_seconds > 86400 THEN
        RAISE EXCEPTION 'lockout parameters out of range'
            USING ERRCODE = 'P0001';
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM atago.actors a
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = p_actor_id
    ) THEN
        RETURN;
    END IF;

    INSERT INTO atago.lane_b_actor_lockouts AS l (
        tenant_id, actor_id, failed_attempts, last_failed_at, locked_until
    ) VALUES (
        p_tenant_id,
        p_actor_id,
        1,
        v_now,
        CASE
            WHEN 1 >= p_max_attempts THEN v_now + make_interval(secs => p_lockout_seconds)
            ELSE NULL
        END
    )
    ON CONFLICT (tenant_id, actor_id) DO UPDATE
    SET failed_attempts = CASE
            WHEN l.locked_until IS NOT NULL AND l.locked_until > v_now THEN l.failed_attempts
            WHEN l.locked_until IS NOT NULL AND l.locked_until <= v_now THEN 1
            ELSE l.failed_attempts + 1
        END,
        last_failed_at = v_now,
        locked_until = CASE
            WHEN l.locked_until IS NOT NULL AND l.locked_until > v_now THEN l.locked_until
            WHEN (
                CASE
                    WHEN l.locked_until IS NOT NULL AND l.locked_until <= v_now THEN 1
                    ELSE l.failed_attempts + 1
                END
            ) >= p_max_attempts THEN v_now + make_interval(secs => p_lockout_seconds)
            ELSE NULL
        END
    RETURNING l.failed_attempts, l.locked_until
    INTO v_attempts, v_locked_until;

    RETURN QUERY SELECT v_attempts, v_locked_until;
END;
$$;

ALTER FUNCTION atago.lane_b_record_login_failure(uuid, uuid, integer, integer)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_record_login_failure(uuid, uuid, integer, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_record_login_failure(uuid, uuid, integer, integer)
    TO atago_auth_user;

-- RPC pra-login 4: terbitkan sesi OWNER baru (15 menit) setelah tanda tangan diverifikasi.
CREATE OR REPLACE FUNCTION atago.lane_b_create_owner_session(
    p_session_id  uuid,
    p_tenant_id   uuid,
    p_device_id   uuid,
    p_actor_id    uuid,
    p_ttl_seconds integer DEFAULT 900
) RETURNS TABLE (
    session_id uuid,
    tenant_id  uuid,
    device_id  uuid,
    actor_id   uuid,
    expires_at timestamptz,
    server_now timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now        timestamptz := now();
    v_expires_at timestamptz;
    v_eligible   boolean := false;
BEGIN
    IF p_session_id IS NULL OR p_tenant_id IS NULL OR p_device_id IS NULL
       OR p_actor_id IS NULL OR p_ttl_seconds IS NULL THEN
        RAISE EXCEPTION 'create session arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_ttl_seconds < 60 OR p_ttl_seconds > 900 THEN
        RAISE EXCEPTION 'session ttl_seconds must be between 60 and 900'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.tenants t
        JOIN atago.tenant_devices td
          ON td.tenant_id = t.tenant_id
        JOIN atago.actors a
          ON a.tenant_id = t.tenant_id
        WHERE t.tenant_id = p_tenant_id
          AND t.lane_b_frozen_at IS NULL
          AND td.device_id = p_device_id
          AND td.status = 'ACTIVE'
          AND td.lease_expires_at > v_now
          AND a.actor_id = p_actor_id
          AND a.status = 'ACTIVE'
          AND a.role_name = 'OWNER'
          AND NOT EXISTS (
              SELECT 1
              FROM atago.sessions s
              WHERE s.tenant_id = p_tenant_id
                AND s.actor_id = p_actor_id
                AND s.role_name = 'OWNER'
                AND s.revoked_at IS NULL
                AND s.expires_at > v_now
                AND s.lane_b_frozen_at IS NOT NULL
          )
          AND NOT EXISTS (
              SELECT 1
              FROM atago.lane_b_actor_lockouts l
              WHERE l.tenant_id = p_tenant_id
                AND l.actor_id = p_actor_id
                AND l.locked_until IS NOT NULL
                AND l.locked_until > v_now
          )
    ) INTO v_eligible;

    IF NOT v_eligible THEN
        RETURN;
    END IF;

    UPDATE atago.lane_b_actor_lockouts AS l
    SET failed_attempts = 0,
        locked_until    = NULL
    WHERE l.tenant_id = p_tenant_id
      AND l.actor_id = p_actor_id;

    v_expires_at := v_now + make_interval(secs => p_ttl_seconds);

    INSERT INTO atago.sessions (
        session_id, tenant_id, device_id, actor_id, role_name, expires_at
    ) VALUES (
        p_session_id, p_tenant_id, p_device_id, p_actor_id, 'OWNER', v_expires_at
    );

    RETURN QUERY SELECT p_session_id, p_tenant_id, p_device_id, p_actor_id, v_expires_at, clock_timestamp();
END;
$$;

ALTER FUNCTION atago.lane_b_create_owner_session(uuid, uuid, uuid, uuid, integer)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_create_owner_session(uuid, uuid, uuid, uuid, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_create_owner_session(uuid, uuid, uuid, uuid, integer)
    TO atago_auth_user;

-- RPC sesi terautentikasi: cabut sesi Jalur B OWNER yang sedang aktif.
SET ROLE atago_migrator;

CREATE OR REPLACE FUNCTION atago.lane_b_revoke_current_session(
    p_tenant_id uuid
) RETURNS TABLE (
    session_id uuid,
    tenant_id  uuid,
    device_id  uuid,
    actor_id   uuid,
    revoked_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_sid         uuid;
    v_device_id   uuid;
    v_actor_id    uuid;
    v_revoked_at  timestamptz;
BEGIN
    IF p_tenant_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id is required'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id
    INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    v_sid := NULLIF(current_setting('app.current_session_id', true), '')::uuid;

    UPDATE atago.sessions AS s
    SET revoked_at = COALESCE(s.revoked_at, now())
    WHERE s.session_id = v_sid
      AND s.tenant_id = p_tenant_id
      AND s.role_name = 'OWNER'
    RETURNING s.device_id, s.actor_id, s.revoked_at
    INTO v_device_id, v_actor_id, v_revoked_at;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    RETURN QUERY SELECT v_sid, p_tenant_id, v_device_id, v_actor_id, v_revoked_at;
END;
$$;

REVOKE ALL ON FUNCTION atago.lane_b_revoke_current_session(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_current_session(uuid) TO atago_auth_user;

RESET ROLE;
