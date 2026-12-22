SET ROLE atago_migrator;

-- Irisan 2a (ADR-0182, RFC tenant-genesis-and-enrollment-v1 §5-§6):
-- Skema pendaftaran tenant otomatis (DirectGenesis / PendingGenesis -> ClaimGenesis),
-- enrollment perangkat & aktor zero-hex, trigger kuota atomik anti-bypass,
-- serta RPC SECURITY DEFINER milik atago_rls_resolver.
--
-- Seluruh tabel PII kontak tagihan dan tabel pra-tenant tertutup dari
-- atago_cashier_reader, atago_api_user, dan PUBLIC. Tabel pra-tenant juga
-- tertutup dari akses langsung atago_auth_user (eksklusif via RPC).

-- =========================================================================
-- 1. Tabel Terikat Tenant (ENABLE + FORCE ROW LEVEL SECURITY)
-- =========================================================================

CREATE TABLE atago.tenant_billing_contacts (
    tenant_id     uuid        PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    whatsapp_e164 text        NOT NULL CHECK (whatsapp_e164 ~ '^\+[0-9]{8,15}$'),
    email         text        NULL CHECK (
        email IS NULL
        OR (char_length(email) <= 254 AND octet_length(email) <= 254 AND email !~ '[[:cntrl:]]')
    ),
    verified_at   timestamptz NULL,
    created_at    timestamptz NOT NULL DEFAULT now(),
    updated_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE atago.tenant_profiles (
    tenant_id          uuid        PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    industry_preset_id text        NOT NULL CHECK (length(trim(industry_preset_id)) > 0),
    plan_tier          text        NOT NULL DEFAULT 'STANDARD' CHECK (plan_tier IN ('STANDARD')),
    max_devices        integer     NOT NULL DEFAULT 5 CHECK (max_devices >= 1),
    max_actors         integer     NOT NULL DEFAULT 10 CHECK (max_actors >= 1),
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE atago.enrollment_join_codes (
    join_code_id        uuid        PRIMARY KEY,
    tenant_id           uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    lookup_code         text        NOT NULL CHECK (lookup_code ~ '^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$'),
    join_secret_hash    bytea       NOT NULL CHECK (octet_length(join_secret_hash) = 32),
    status              text        NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'CONSUMED', 'REVOKED', 'EXPIRED')),
    failed_attempts     smallint    NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    expires_at          timestamptz NOT NULL,
    created_by_actor_id uuid        NOT NULL,
    created_at          timestamptz NOT NULL DEFAULT now(),
    updated_at          timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_enrollment_join_codes_pending_lookup
    ON atago.enrollment_join_codes (lookup_code)
    WHERE status = 'PENDING';

CREATE INDEX idx_enrollment_join_codes_expires_at
    ON atago.enrollment_join_codes (expires_at);

CREATE TABLE atago.enrollment_cert_requests (
    request_id         uuid        PRIMARY KEY,
    tenant_id          uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    kind               text        NOT NULL CHECK (kind IN ('INITIAL', 'RENEWAL')),
    device_id          uuid        NOT NULL,
    device_ed25519_pub bytea       NOT NULL CHECK (octet_length(device_ed25519_pub) = 32),
    device_mldsa65_pub bytea       NOT NULL CHECK (octet_length(device_mldsa65_pub) = 1952),
    actor_id           uuid        NOT NULL,
    actor_ed25519_pub  bytea       NOT NULL CHECK (octet_length(actor_ed25519_pub) = 32),
    display_name       text        NOT NULL CHECK (
        char_length(display_name) BETWEEN 1 AND 32
        AND octet_length(display_name) <= 128
        AND display_name !~ '[[:cntrl:]]'
    ),
    role_name          text        NOT NULL DEFAULT 'CASHIER' CHECK (role_name IN ('CASHIER', 'OWNER')),
    status             text        NOT NULL DEFAULT 'PENDING_OWNER_APPROVAL'
        CHECK (status IN ('PENDING_OWNER_APPROVAL', 'APPROVED', 'REJECTED', 'EXPIRED')),
    issued_cert_id     uuid        NULL,
    reject_code        text        NULL CHECK (reject_code IS NULL OR reject_code ~ '^[A-Z0-9_]{1,64}$'),
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_enrollment_cert_requests_pending_pair
    ON atago.enrollment_cert_requests (tenant_id, device_id, actor_id)
    WHERE status = 'PENDING_OWNER_APPROVAL';

CREATE INDEX idx_enrollment_cert_requests_expires_at
    ON atago.enrollment_cert_requests (expires_at);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'tenant_billing_contacts',
        'tenant_profiles',
        'enrollment_join_codes',
        'enrollment_cert_requests'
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
    atago.tenant_billing_contacts,
    atago.tenant_profiles,
    atago.enrollment_join_codes,
    atago.enrollment_cert_requests
FROM PUBLIC, atago_cashier_reader, atago_api_user, atago_auth_user;

-- =========================================================================
-- 2. Tabel Pra-Tenant (tanpa FORCE RLS; REVOKE ALL dari peran aplikasi)
-- =========================================================================

CREATE TABLE atago.genesis_consumed_challenges (
    challenge_id uuid        PRIMARY KEY,
    expires_at   timestamptz NOT NULL,
    consumed_at  timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_genesis_consumed_challenges_expires_at
    ON atago.genesis_consumed_challenges (expires_at);

CREATE TABLE atago.genesis_idempotency (
    registration_id uuid        PRIMARY KEY,
    mode            text        NOT NULL CHECK (mode IN ('DIRECT', 'PENDING')),
    request_digest  bytea       NOT NULL CHECK (octet_length(request_digest) = 32),
    tenant_id       uuid        NULL,
    claim_id        uuid        NULL,
    response_cbor   bytea       NOT NULL CHECK (octet_length(response_cbor) <= 16384),
    expires_at      timestamptz NOT NULL,
    created_at      timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX idx_genesis_idempotency_expires_at
    ON atago.genesis_idempotency (expires_at);

CREATE TABLE atago.genesis_rate_limits (
    scope          text        NOT NULL CHECK (scope IN ('genesis', 'code_verify')),
    ip_bucket_hash bytea       NOT NULL CHECK (octet_length(ip_bucket_hash) = 32),
    window_start   timestamptz NOT NULL,
    attempt_count  integer     NOT NULL CHECK (attempt_count >= 1),
    PRIMARY KEY (scope, ip_bucket_hash, window_start)
);

CREATE INDEX idx_genesis_rate_limits_window_start
    ON atago.genesis_rate_limits (window_start);

CREATE TABLE atago.tenant_genesis_claims (
    claim_id           uuid        PRIMARY KEY,
    lookup_code        text        NOT NULL CHECK (lookup_code ~ '^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$'),
    claim_secret_hash  bytea       NOT NULL CHECK (octet_length(claim_secret_hash) = 32),
    reserved_tenant_id uuid        NOT NULL UNIQUE,
    store_name         text        NOT NULL CHECK (
        char_length(store_name) BETWEEN 1 AND 80
        AND octet_length(store_name) <= 320
        AND store_name !~ '[[:cntrl:]]'
    ),
    industry_preset_id text        NOT NULL CHECK (length(trim(industry_preset_id)) > 0),
    whatsapp_e164      text        NOT NULL CHECK (whatsapp_e164 ~ '^\+[0-9]{8,15}$'),
    email              text        NULL CHECK (
        email IS NULL
        OR (char_length(email) <= 254 AND octet_length(email) <= 254 AND email !~ '[[:cntrl:]]')
    ),
    status             text        NOT NULL DEFAULT 'PENDING'
        CHECK (status IN ('PENDING', 'CLAIMED', 'EXPIRED')),
    failed_attempts    smallint    NOT NULL DEFAULT 0 CHECK (failed_attempts BETWEEN 0 AND 5),
    expires_at         timestamptz NOT NULL,
    created_at         timestamptz NOT NULL DEFAULT now(),
    updated_at         timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX uq_tenant_genesis_claims_pending_lookup
    ON atago.tenant_genesis_claims (lookup_code)
    WHERE status = 'PENDING';

CREATE INDEX idx_tenant_genesis_claims_expires_at
    ON atago.tenant_genesis_claims (expires_at);

CREATE TABLE atago.enrollment_code_routes (
    lookup_code  text        PRIMARY KEY CHECK (lookup_code ~ '^[23456789ABCDEFGHJKMNPQRSTVWXYZ]{4}$'),
    tenant_id    uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    join_code_id uuid        NOT NULL,
    expires_at   timestamptz NOT NULL
);

CREATE INDEX idx_enrollment_code_routes_expires_at
    ON atago.enrollment_code_routes (expires_at);

CREATE TABLE atago.enrollment_request_routes (
    request_id         uuid        PRIMARY KEY,
    tenant_id          uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    device_ed25519_pub bytea       NOT NULL CHECK (octet_length(device_ed25519_pub) = 32),
    expires_at         timestamptz NOT NULL
);

CREATE INDEX idx_enrollment_request_routes_expires_at
    ON atago.enrollment_request_routes (expires_at);

REVOKE ALL ON TABLE
    atago.genesis_consumed_challenges,
    atago.genesis_idempotency,
    atago.genesis_rate_limits,
    atago.tenant_genesis_claims,
    atago.enrollment_code_routes,
    atago.enrollment_request_routes
FROM PUBLIC, atago_cashier_reader, atago_api_user, atago_auth_user;

-- =========================================================================
-- 3. Hak Minimum ke atago_rls_resolver (tanpa UPDATE/DELETE capability_certs)
-- =========================================================================

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    atago.genesis_consumed_challenges,
    atago.genesis_idempotency,
    atago.genesis_rate_limits,
    atago.tenant_genesis_claims,
    atago.enrollment_code_routes,
    atago.enrollment_request_routes,
    atago.enrollment_join_codes,
    atago.enrollment_cert_requests
TO atago_rls_resolver;

GRANT SELECT, INSERT, UPDATE ON TABLE
    atago.tenant_billing_contacts,
    atago.tenant_profiles
TO atago_rls_resolver;

GRANT SELECT, INSERT ON TABLE
    atago.tenants,
    atago.tenant_devices,
    atago.actors,
    atago.capability_certs
TO atago_rls_resolver;

GRANT EXECUTE ON FUNCTION atago.zero_hash32() TO atago_rls_resolver;

RESET ROLE;

-- =========================================================================
-- 4. Trigger Kuota Atomik Anti-Bypass (aktif hanya jika tenant_profiles ada)
-- =========================================================================

CREATE OR REPLACE FUNCTION atago.enforce_device_quota()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_max   integer;
    v_count integer;
BEGIN
    IF NEW.status = 'REVOKED' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status <> 'REVOKED' THEN
        RETURN NEW;
    END IF;

    SELECT tp.max_devices
    INTO v_max
    FROM atago.tenant_profiles tp
    WHERE tp.tenant_id = NEW.tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT count(*)::integer
    INTO v_count
    FROM atago.tenant_devices td
    WHERE td.tenant_id = NEW.tenant_id
      AND td.status <> 'REVOKED';

    IF v_count >= v_max THEN
        RAISE EXCEPTION 'QUOTA_DEVICES_EXCEEDED'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION atago.enforce_device_quota() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enforce_device_quota() FROM PUBLIC;

CREATE OR REPLACE FUNCTION atago.enforce_actor_quota()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_max   integer;
    v_count integer;
BEGIN
    IF NEW.status = 'REVOKED' THEN
        RETURN NEW;
    END IF;
    IF TG_OP = 'UPDATE' AND OLD.status <> 'REVOKED' THEN
        RETURN NEW;
    END IF;

    SELECT tp.max_actors
    INTO v_max
    FROM atago.tenant_profiles tp
    WHERE tp.tenant_id = NEW.tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN NEW;
    END IF;

    SELECT count(*)::integer
    INTO v_count
    FROM atago.actors a
    WHERE a.tenant_id = NEW.tenant_id
      AND a.status <> 'REVOKED';

    IF v_count >= v_max THEN
        RAISE EXCEPTION 'QUOTA_ACTORS_EXCEEDED'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$;

ALTER FUNCTION atago.enforce_actor_quota() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enforce_actor_quota() FROM PUBLIC;

CREATE TRIGGER trg_enforce_device_quota
    BEFORE INSERT OR UPDATE OF status ON atago.tenant_devices
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_device_quota();

CREATE TRIGGER trg_enforce_actor_quota
    BEFORE INSERT OR UPDATE OF status ON atago.actors
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_actor_quota();

-- =========================================================================
-- 5. Helper Internal (HANYA milik atago_rls_resolver; TANPA GRANT EXECUTE)
-- =========================================================================

CREATE OR REPLACE FUNCTION atago.genesis_internal_cleanup(
    p_limit integer DEFAULT 256
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_limit integer := LEAST(GREATEST(COALESCE(p_limit, 256), 1), 256);
    v_now   timestamptz := now();
BEGIN
    DELETE FROM atago.genesis_consumed_challenges
    WHERE challenge_id IN (
        SELECT c.challenge_id FROM atago.genesis_consumed_challenges c
        WHERE c.expires_at <= v_now
        ORDER BY c.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    DELETE FROM atago.genesis_idempotency
    WHERE registration_id IN (
        SELECT g.registration_id FROM atago.genesis_idempotency g
        WHERE g.expires_at <= v_now
        ORDER BY g.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    DELETE FROM atago.genesis_rate_limits
    WHERE (scope, ip_bucket_hash, window_start) IN (
        SELECT r.scope, r.ip_bucket_hash, r.window_start
        FROM atago.genesis_rate_limits r
        WHERE (r.scope = 'genesis' AND r.window_start <= v_now - interval '2 hours')
           OR (r.scope = 'code_verify' AND r.window_start <= v_now - interval '10 minutes')
        ORDER BY r.window_start ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    UPDATE atago.tenant_genesis_claims
    SET status = 'EXPIRED', updated_at = v_now
    WHERE claim_id IN (
        SELECT cl.claim_id FROM atago.tenant_genesis_claims cl
        WHERE cl.status = 'PENDING' AND cl.expires_at <= v_now
        ORDER BY cl.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    DELETE FROM atago.enrollment_code_routes
    WHERE lookup_code IN (
        SELECT cr.lookup_code FROM atago.enrollment_code_routes cr
        WHERE cr.expires_at <= v_now
        ORDER BY cr.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    DELETE FROM atago.enrollment_request_routes
    WHERE request_id IN (
        SELECT rr.request_id FROM atago.enrollment_request_routes rr
        WHERE rr.expires_at <= v_now
        ORDER BY rr.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    UPDATE atago.enrollment_join_codes
    SET status = 'EXPIRED', updated_at = v_now
    WHERE join_code_id IN (
        SELECT jc.join_code_id FROM atago.enrollment_join_codes jc
        WHERE jc.status = 'PENDING' AND jc.expires_at <= v_now
        ORDER BY jc.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );

    UPDATE atago.enrollment_cert_requests
    SET status = 'EXPIRED', updated_at = v_now
    WHERE request_id IN (
        SELECT er.request_id FROM atago.enrollment_cert_requests er
        WHERE er.status = 'PENDING_OWNER_APPROVAL' AND er.expires_at <= v_now
        ORDER BY er.expires_at ASC
        LIMIT v_limit
        FOR UPDATE SKIP LOCKED
    );
END;
$$;

ALTER FUNCTION atago.genesis_internal_cleanup(integer) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_internal_cleanup(integer)
    FROM PUBLIC, atago_cashier_reader, atago_api_user, atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_internal_check_rate_limit(
    p_scope          text,
    p_ip_bucket_hash bytea,
    p_max            integer,
    p_window_secs    integer
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_window_start timestamptz;
    v_count        integer;
BEGIN
    IF p_scope NOT IN ('genesis', 'code_verify') THEN
        RAISE EXCEPTION 'INVALID_RATE_LIMIT_SCOPE' USING ERRCODE = '22023';
    END IF;
    IF p_ip_bucket_hash IS NULL OR octet_length(p_ip_bucket_hash) <> 32 THEN
        RAISE EXCEPTION 'INVALID_IP_BUCKET_HASH' USING ERRCODE = '22023';
    END IF;
    IF p_max IS NULL OR p_max < 1 OR p_window_secs IS NULL OR p_window_secs < 1 THEN
        RAISE EXCEPTION 'INVALID_RATE_LIMIT_PARAMS' USING ERRCODE = '22023';
    END IF;

    v_window_start := to_timestamp(
        floor(extract(epoch FROM now()) / p_window_secs) * p_window_secs
    );

    INSERT INTO atago.genesis_rate_limits (scope, ip_bucket_hash, window_start, attempt_count)
    VALUES (p_scope, p_ip_bucket_hash, v_window_start, 1)
    ON CONFLICT (scope, ip_bucket_hash, window_start) DO UPDATE
        SET attempt_count = atago.genesis_rate_limits.attempt_count + 1
    RETURNING attempt_count INTO v_count;

    IF v_count > p_max THEN
        RAISE EXCEPTION 'GENESIS_RATE_LIMITED' USING ERRCODE = 'P0001';
    END IF;
END;
$$;

ALTER FUNCTION atago.genesis_internal_check_rate_limit(text, bytea, integer, integer)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_internal_check_rate_limit(text, bytea, integer, integer)
    FROM PUBLIC, atago_cashier_reader, atago_api_user, atago_auth_user;

-- =========================================================================
-- 6. RPC Genesis Pra-Tenant (GRANT EXECUTE TO atago_auth_user)
-- =========================================================================

CREATE OR REPLACE FUNCTION atago.genesis_lookup_idempotency(
    p_registration_id uuid
) RETURNS TABLE (
    mode           text,
    request_digest bytea,
    tenant_id      uuid,
    claim_id       uuid,
    response_cbor  bytea,
    expires_at     timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    IF p_registration_id IS NULL THEN
        RETURN;
    END IF;

    RETURN QUERY
    SELECT g.mode, g.request_digest, g.tenant_id, g.claim_id, g.response_cbor, g.expires_at
    FROM atago.genesis_idempotency g
    WHERE g.registration_id = p_registration_id
      AND g.expires_at > now();
END;
$$;

ALTER FUNCTION atago.genesis_lookup_idempotency(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_lookup_idempotency(uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_lookup_idempotency(uuid) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_commit_direct(
    p_registration_id     uuid,
    p_request_digest      bytea,
    p_challenge_id        uuid,
    p_challenge_expires   timestamptz,
    p_ip_bucket_hash      bytea,
    p_tenant_id           uuid,
    p_store_name          text,
    p_industry_preset_id  text,
    p_whatsapp_e164       text,
    p_email               text,
    p_owner_key_id        uuid,
    p_owner_ed25519_pub   bytea,
    p_owner_actor_id      uuid,
    p_device_id           uuid,
    p_device_ed25519_pub  bytea,
    p_device_mldsa65_pub  bytea,
    p_cert_id             uuid,
    p_cert_cbor           bytea,
    p_owner_sig_ed25519   bytea,
    p_response_cbor       bytea
) RETURNS TABLE (
    replayed      boolean,
    tenant_id     uuid,
    response_cbor bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_existing_mode   text;
    v_existing_digest bytea;
    v_existing_tenant uuid;
    v_existing_resp   bytea;
    v_now             timestamptz := now();
BEGIN
    IF p_registration_id IS NULL OR p_request_digest IS NULL
       OR p_challenge_id IS NULL OR p_challenge_expires IS NULL
       OR p_tenant_id IS NULL OR p_owner_key_id IS NULL
       OR p_owner_actor_id IS NULL OR p_device_id IS NULL
       OR p_cert_id IS NULL OR p_response_cbor IS NULL THEN
        RAISE EXCEPTION 'INVALID_INPUT_FIELD' USING ERRCODE = '22023';
    END IF;

    IF p_device_mldsa65_pub IS NULL
       OR octet_length(p_device_mldsa65_pub) <> 1952
       OR substring(p_device_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
        RAISE EXCEPTION 'degenerate mldsa65_pub is rejected' USING ERRCODE = '23514';
    END IF;

    IF p_cert_cbor IS NULL OR octet_length(p_cert_cbor) < 1 OR octet_length(p_cert_cbor) > 4096 THEN
        RAISE EXCEPTION 'cert_cbor length must be between 1 and 4096 bytes' USING ERRCODE = '22023';
    END IF;

    IF octet_length(p_owner_ed25519_pub) <> 32
       OR octet_length(p_device_ed25519_pub) <> 32
       OR octet_length(p_owner_sig_ed25519) <> 64 THEN
        RAISE EXCEPTION 'INVALID_KEY_OR_SIG_LENGTH' USING ERRCODE = '22023';
    END IF;

    SELECT g.mode, g.request_digest, g.tenant_id, g.response_cbor
    INTO v_existing_mode, v_existing_digest, v_existing_tenant, v_existing_resp
    FROM atago.genesis_idempotency g
    WHERE g.registration_id = p_registration_id
      AND g.expires_at > v_now
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_mode = 'DIRECT' AND v_existing_digest = p_request_digest THEN
            RETURN QUERY SELECT true, v_existing_tenant, v_existing_resp;
            RETURN;
        END IF;
        RAISE EXCEPTION 'GENESIS_IDEMPOTENCY_CONFLICT' USING ERRCODE = '23505';
    END IF;

    PERFORM atago.genesis_internal_check_rate_limit('genesis', p_ip_bucket_hash, 5, 3600);

    INSERT INTO atago.genesis_consumed_challenges (challenge_id, expires_at, consumed_at)
    VALUES (p_challenge_id, p_challenge_expires, v_now);

    INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled)
    VALUES (p_tenant_id, p_store_name, 'STANDARD', false);

    INSERT INTO atago.tenant_profiles (tenant_id, industry_preset_id, plan_tier, max_devices, max_actors)
    VALUES (p_tenant_id, p_industry_preset_id, 'STANDARD', 5, 10);

    INSERT INTO atago.tenant_billing_contacts (tenant_id, whatsapp_e164, email, verified_at, created_at, updated_at)
    VALUES (p_tenant_id, p_whatsapp_e164, p_email, NULL, v_now, v_now);

    INSERT INTO atago.tenant_owner_keys (
        tenant_id, key_id, key_version, ed25519_pub, status,
        rotated_by_key_id, rotation_sig_ed25519, created_at
    ) VALUES (
        p_tenant_id, p_owner_key_id, 1, p_owner_ed25519_pub, 'ACTIVE',
        NULL, NULL, v_now
    );

    INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status, created_at)
    VALUES (p_tenant_id, p_owner_actor_id, p_owner_ed25519_pub, 'OWNER', 'ACTIVE', v_now);

    INSERT INTO atago.tenant_devices (
        tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at
    ) VALUES (
        p_tenant_id, p_device_id, p_device_ed25519_pub, p_device_mldsa65_pub,
        'ACTIVE', 'OFFLINE_VAULT', v_now + interval '30 days'
    );

    INSERT INTO atago.capability_certs (
        tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at
    ) VALUES (
        p_tenant_id, p_cert_id, p_owner_actor_id, p_cert_cbor, p_owner_sig_ed25519, v_now
    );

    INSERT INTO atago.genesis_idempotency (
        registration_id, mode, request_digest, tenant_id, claim_id, response_cbor, expires_at, created_at
    ) VALUES (
        p_registration_id, 'DIRECT', p_request_digest, p_tenant_id, NULL,
        p_response_cbor, v_now + interval '24 hours', v_now
    );

    PERFORM atago.genesis_internal_cleanup(256);

    RETURN QUERY SELECT false, p_tenant_id, p_response_cbor;
END;
$$;

ALTER FUNCTION atago.genesis_commit_direct(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, text, text, text,
    uuid, bytea, uuid, uuid, bytea, bytea,
    uuid, bytea, bytea, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_commit_direct(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, text, text, text,
    uuid, bytea, uuid, uuid, bytea, bytea,
    uuid, bytea, bytea, bytea
) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_commit_direct(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, text, text, text,
    uuid, bytea, uuid, uuid, bytea, bytea,
    uuid, bytea, bytea, bytea
) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_create_pending(
    p_registration_id    uuid,
    p_request_digest     bytea,
    p_challenge_id       uuid,
    p_challenge_expires  timestamptz,
    p_ip_bucket_hash     bytea,
    p_claim_id           uuid,
    p_lookup_code        text,
    p_claim_secret_hash  bytea,
    p_reserved_tenant_id uuid,
    p_store_name         text,
    p_industry_preset_id text,
    p_whatsapp_e164      text,
    p_email              text,
    p_response_cbor      bytea
) RETURNS TABLE (
    replayed      boolean,
    claim_id      uuid,
    tenant_id     uuid,
    expires_at    timestamptz,
    response_cbor bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_existing_mode   text;
    v_existing_digest bytea;
    v_existing_tenant uuid;
    v_existing_claim  uuid;
    v_existing_resp   bytea;
    v_existing_exp    timestamptz;
    v_now             timestamptz := now();
    v_expires_at      timestamptz := v_now + interval '24 hours';
BEGIN
    IF p_registration_id IS NULL OR p_request_digest IS NULL
       OR p_challenge_id IS NULL OR p_challenge_expires IS NULL
       OR p_claim_id IS NULL OR p_lookup_code IS NULL
       OR p_claim_secret_hash IS NULL OR p_reserved_tenant_id IS NULL
       OR p_response_cbor IS NULL THEN
        RAISE EXCEPTION 'INVALID_INPUT_FIELD' USING ERRCODE = '22023';
    END IF;

    SELECT g.mode, g.request_digest, g.tenant_id, g.claim_id, g.response_cbor, g.expires_at
    INTO v_existing_mode, v_existing_digest, v_existing_tenant, v_existing_claim, v_existing_resp, v_existing_exp
    FROM atago.genesis_idempotency g
    WHERE g.registration_id = p_registration_id
      AND g.expires_at > v_now
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_mode = 'PENDING' AND v_existing_digest = p_request_digest THEN
            RETURN QUERY SELECT true, v_existing_claim, v_existing_tenant, v_existing_exp, v_existing_resp;
            RETURN;
        END IF;
        RAISE EXCEPTION 'GENESIS_IDEMPOTENCY_CONFLICT' USING ERRCODE = '23505';
    END IF;

    PERFORM atago.genesis_internal_check_rate_limit('genesis', p_ip_bucket_hash, 5, 3600);

    INSERT INTO atago.genesis_consumed_challenges (challenge_id, expires_at, consumed_at)
    VALUES (p_challenge_id, p_challenge_expires, v_now);

    INSERT INTO atago.tenant_genesis_claims (
        claim_id, lookup_code, claim_secret_hash, reserved_tenant_id,
        store_name, industry_preset_id, whatsapp_e164, email,
        status, failed_attempts, expires_at, created_at, updated_at
    ) VALUES (
        p_claim_id, p_lookup_code, p_claim_secret_hash, p_reserved_tenant_id,
        p_store_name, p_industry_preset_id, p_whatsapp_e164, p_email,
        'PENDING', 0, v_expires_at, v_now, v_now
    );

    INSERT INTO atago.genesis_idempotency (
        registration_id, mode, request_digest, tenant_id, claim_id, response_cbor, expires_at, created_at
    ) VALUES (
        p_registration_id, 'PENDING', p_request_digest, p_reserved_tenant_id, p_claim_id,
        p_response_cbor, v_expires_at, v_now
    );

    PERFORM atago.genesis_internal_cleanup(256);

    RETURN QUERY SELECT false, p_claim_id, p_reserved_tenant_id, v_expires_at, p_response_cbor;
END;
$$;

ALTER FUNCTION atago.genesis_create_pending(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, bytea, uuid, text, text, text, text, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_create_pending(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, bytea, uuid, text, text, text, text, bytea
) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_create_pending(
    uuid, bytea, uuid, timestamptz, bytea,
    uuid, text, bytea, uuid, text, text, text, text, bytea
) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_lookup_claim(
    p_lookup_code    text,
    p_ip_bucket_hash bytea
) RETURNS TABLE (
    claim_id           uuid,
    claim_secret_hash  bytea,
    reserved_tenant_id uuid,
    store_name         text,
    industry_preset_id text,
    failed_attempts    smallint,
    expires_at         timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    PERFORM atago.genesis_internal_check_rate_limit('code_verify', p_ip_bucket_hash, 15, 60);

    RETURN QUERY
    SELECT c.claim_id, c.claim_secret_hash, c.reserved_tenant_id,
           c.store_name, c.industry_preset_id, c.failed_attempts, c.expires_at
    FROM atago.tenant_genesis_claims c
    WHERE c.lookup_code = p_lookup_code
      AND c.status = 'PENDING'
      AND c.expires_at > now();
END;
$$;

ALTER FUNCTION atago.genesis_lookup_claim(text, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_lookup_claim(text, bytea)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_lookup_claim(text, bytea) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_record_claim_failure(
    p_claim_id uuid
) RETURNS TABLE (
    failed_attempts smallint,
    status          text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_attempts smallint;
    v_status   text;
BEGIN
    UPDATE atago.tenant_genesis_claims c
    SET failed_attempts = LEAST(c.failed_attempts + 1, 5)::smallint,
        status = CASE WHEN c.failed_attempts + 1 >= 5 THEN 'EXPIRED' ELSE c.status END,
        updated_at = now()
    WHERE c.claim_id = p_claim_id
      AND c.status = 'PENDING'
    RETURNING c.failed_attempts, c.status
    INTO v_attempts, v_status;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    RETURN QUERY SELECT v_attempts, v_status;
END;
$$;

ALTER FUNCTION atago.genesis_record_claim_failure(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_record_claim_failure(uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_record_claim_failure(uuid) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.genesis_commit_claim(
    p_claim_id           uuid,
    p_claim_secret_hash  bytea,
    p_ip_bucket_hash     bytea,
    p_owner_key_id       uuid,
    p_owner_ed25519_pub  bytea,
    p_owner_actor_id     uuid,
    p_device_id          uuid,
    p_device_ed25519_pub bytea,
    p_device_mldsa65_pub bytea,
    p_cert_id            uuid,
    p_cert_cbor          bytea,
    p_owner_sig_ed25519  bytea
) RETURNS TABLE (
    tenant_id          uuid,
    store_name         text,
    industry_preset_id text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_claim atago.tenant_genesis_claims%ROWTYPE;
    v_now   timestamptz := now();
BEGIN
    PERFORM atago.genesis_internal_check_rate_limit('code_verify', p_ip_bucket_hash, 15, 60);

    IF p_device_mldsa65_pub IS NULL
       OR octet_length(p_device_mldsa65_pub) <> 1952
       OR substring(p_device_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
        RAISE EXCEPTION 'degenerate mldsa65_pub is rejected' USING ERRCODE = '23514';
    END IF;

    IF p_cert_cbor IS NULL OR octet_length(p_cert_cbor) < 1 OR octet_length(p_cert_cbor) > 4096 THEN
        RAISE EXCEPTION 'cert_cbor length must be between 1 and 4096 bytes' USING ERRCODE = '22023';
    END IF;

    SELECT c.*
    INTO v_claim
    FROM atago.tenant_genesis_claims c
    WHERE c.claim_id = p_claim_id
    FOR UPDATE;

    IF NOT FOUND OR v_claim.status <> 'PENDING' OR v_claim.expires_at <= v_now THEN
        RAISE EXCEPTION 'CLAIM_CODE_INVALID_OR_EXPIRED' USING ERRCODE = 'P0002';
    END IF;

    IF v_claim.claim_secret_hash IS DISTINCT FROM p_claim_secret_hash THEN
        RAISE EXCEPTION 'CLAIM_CODE_INVALID_OR_EXPIRED' USING ERRCODE = '42501';
    END IF;

    INSERT INTO atago.tenants (tenant_id, name, vault_tier_policy, web_virtual_terminal_enabled)
    VALUES (v_claim.reserved_tenant_id, v_claim.store_name, 'STANDARD', false);

    INSERT INTO atago.tenant_profiles (tenant_id, industry_preset_id, plan_tier, max_devices, max_actors)
    VALUES (v_claim.reserved_tenant_id, v_claim.industry_preset_id, 'STANDARD', 5, 10);

    INSERT INTO atago.tenant_billing_contacts (tenant_id, whatsapp_e164, email, verified_at, created_at, updated_at)
    VALUES (v_claim.reserved_tenant_id, v_claim.whatsapp_e164, v_claim.email, NULL, v_now, v_now);

    INSERT INTO atago.tenant_owner_keys (
        tenant_id, key_id, key_version, ed25519_pub, status,
        rotated_by_key_id, rotation_sig_ed25519, created_at
    ) VALUES (
        v_claim.reserved_tenant_id, p_owner_key_id, 1, p_owner_ed25519_pub, 'ACTIVE',
        NULL, NULL, v_now
    );

    INSERT INTO atago.actors (tenant_id, actor_id, ed25519_pub, role_name, status, created_at)
    VALUES (v_claim.reserved_tenant_id, p_owner_actor_id, p_owner_ed25519_pub, 'OWNER', 'ACTIVE', v_now);

    INSERT INTO atago.tenant_devices (
        tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at
    ) VALUES (
        v_claim.reserved_tenant_id, p_device_id, p_device_ed25519_pub, p_device_mldsa65_pub,
        'ACTIVE', 'OFFLINE_VAULT', v_now + interval '30 days'
    );

    INSERT INTO atago.capability_certs (
        tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at
    ) VALUES (
        v_claim.reserved_tenant_id, p_cert_id, p_owner_actor_id, p_cert_cbor, p_owner_sig_ed25519, v_now
    );

    UPDATE atago.tenant_genesis_claims
    SET status = 'CLAIMED', updated_at = v_now
    WHERE claim_id = p_claim_id;

    PERFORM atago.genesis_internal_cleanup(256);

    RETURN QUERY SELECT v_claim.reserved_tenant_id, v_claim.store_name, v_claim.industry_preset_id;
END;
$$;

ALTER FUNCTION atago.genesis_commit_claim(
    uuid, bytea, bytea, uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.genesis_commit_claim(
    uuid, bytea, bytea, uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, bytea
) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.genesis_commit_claim(
    uuid, bytea, bytea, uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, bytea
) TO atago_auth_user;

-- =========================================================================
-- 7. RPC Enrollment Pra-Tenant (GRANT EXECUTE TO atago_auth_user)
-- =========================================================================

CREATE OR REPLACE FUNCTION atago.enrollment_lookup_join_code(
    p_lookup_code     text,
    p_ip_bucket_hash  bytea
) RETURNS TABLE (
    join_code_id      uuid,
    tenant_id         uuid,
    join_secret_hash  bytea,
    failed_attempts   smallint,
    expires_at        timestamptz,
    owner_ed25519_pub bytea
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    PERFORM atago.genesis_internal_check_rate_limit('code_verify', p_ip_bucket_hash, 15, 60);

    RETURN QUERY
    SELECT jc.join_code_id,
           jc.tenant_id,
           jc.join_secret_hash,
           jc.failed_attempts,
           jc.expires_at,
           ok.ed25519_pub
    FROM atago.enrollment_code_routes cr
    JOIN atago.enrollment_join_codes jc
      ON jc.join_code_id = cr.join_code_id
     AND jc.tenant_id = cr.tenant_id
    JOIN atago.tenant_owner_keys ok
      ON ok.tenant_id = jc.tenant_id
     AND ok.status = 'ACTIVE'
    WHERE cr.lookup_code = p_lookup_code
      AND jc.status = 'PENDING'
      AND jc.expires_at > now();
END;
$$;

ALTER FUNCTION atago.enrollment_lookup_join_code(text, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lookup_join_code(text, bytea)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lookup_join_code(text, bytea) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_record_join_code_failure(
    p_join_code_id uuid
) RETURNS TABLE (
    failed_attempts smallint,
    status          text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_attempts smallint;
    v_status   text;
    v_lookup   text;
BEGIN
    UPDATE atago.enrollment_join_codes jc
    SET failed_attempts = LEAST(jc.failed_attempts + 1, 5)::smallint,
        status = CASE WHEN jc.failed_attempts + 1 >= 5 THEN 'EXPIRED' ELSE jc.status END,
        updated_at = now()
    WHERE jc.join_code_id = p_join_code_id
      AND jc.status = 'PENDING'
    RETURNING jc.failed_attempts, jc.status, jc.lookup_code
    INTO v_attempts, v_status, v_lookup;

    IF NOT FOUND THEN
        RETURN;
    END IF;

    IF v_status = 'EXPIRED' THEN
        DELETE FROM atago.enrollment_code_routes
        WHERE lookup_code = v_lookup AND join_code_id = p_join_code_id;
    END IF;

    RETURN QUERY SELECT v_attempts, v_status;
END;
$$;

ALTER FUNCTION atago.enrollment_record_join_code_failure(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_record_join_code_failure(uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_record_join_code_failure(uuid) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_commit_initial_claim(
    p_join_code_id       uuid,
    p_join_secret_hash   bytea,
    p_request_id         uuid,
    p_device_id          uuid,
    p_device_ed25519_pub bytea,
    p_device_mldsa65_pub bytea,
    p_actor_id           uuid,
    p_actor_ed25519_pub  bytea,
    p_display_name       text
) RETURNS TABLE (
    request_id uuid,
    tenant_id  uuid,
    status     text,
    expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_jc          atago.enrollment_join_codes%ROWTYPE;
    v_max_devices integer;
    v_max_actors  integer;
    v_dev_count   integer;
    v_act_count   integer;
    v_now         timestamptz := now();
    v_expires_at  timestamptz := v_now + interval '7 days';
BEGIN
    IF p_device_mldsa65_pub IS NULL
       OR octet_length(p_device_mldsa65_pub) <> 1952
       OR substring(p_device_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
        RAISE EXCEPTION 'degenerate mldsa65_pub is rejected' USING ERRCODE = '23514';
    END IF;

    SELECT jc.*
    INTO v_jc
    FROM atago.enrollment_join_codes jc
    WHERE jc.join_code_id = p_join_code_id
    FOR UPDATE;

    IF NOT FOUND OR v_jc.status <> 'PENDING' OR v_jc.expires_at <= v_now THEN
        RAISE EXCEPTION 'JOIN_CODE_INVALID_OR_EXPIRED' USING ERRCODE = 'P0002';
    END IF;

    IF v_jc.join_secret_hash IS DISTINCT FROM p_join_secret_hash THEN
        RAISE EXCEPTION 'JOIN_CODE_INVALID_OR_EXPIRED' USING ERRCODE = '42501';
    END IF;

    IF EXISTS (
        SELECT 1 FROM atago.tenant_devices td
        WHERE td.tenant_id = v_jc.tenant_id AND td.device_id = p_device_id AND td.status <> 'REVOKED'
    ) OR EXISTS (
        SELECT 1 FROM atago.actors a
        WHERE a.tenant_id = v_jc.tenant_id AND a.actor_id = p_actor_id AND a.status <> 'REVOKED'
    ) THEN
        RAISE EXCEPTION 'DEVICE_OR_ACTOR_ALREADY_EXISTS' USING ERRCODE = '23505';
    END IF;

    SELECT tp.max_devices, tp.max_actors
    INTO v_max_devices, v_max_actors
    FROM atago.tenant_profiles tp
    WHERE tp.tenant_id = v_jc.tenant_id
    FOR UPDATE;

    IF FOUND THEN
        SELECT count(*)::integer INTO v_dev_count
        FROM atago.tenant_devices td
        WHERE td.tenant_id = v_jc.tenant_id AND td.status <> 'REVOKED';
        IF v_dev_count >= v_max_devices THEN
            RAISE EXCEPTION 'QUOTA_DEVICES_EXCEEDED' USING ERRCODE = 'P0001';
        END IF;

        SELECT count(*)::integer INTO v_act_count
        FROM atago.actors a
        WHERE a.tenant_id = v_jc.tenant_id AND a.status <> 'REVOKED';
        IF v_act_count >= v_max_actors THEN
            RAISE EXCEPTION 'QUOTA_ACTORS_EXCEEDED' USING ERRCODE = 'P0001';
        END IF;
    END IF;

    UPDATE atago.enrollment_join_codes
    SET status = 'CONSUMED', updated_at = v_now
    WHERE join_code_id = p_join_code_id;

    DELETE FROM atago.enrollment_code_routes
    WHERE lookup_code = v_jc.lookup_code AND join_code_id = p_join_code_id;

    UPDATE atago.enrollment_cert_requests
    SET status = 'EXPIRED', updated_at = v_now
    WHERE tenant_id = v_jc.tenant_id
      AND device_id = p_device_id
      AND actor_id = p_actor_id
      AND status = 'PENDING_OWNER_APPROVAL'
      AND expires_at <= v_now;

    INSERT INTO atago.enrollment_cert_requests (
        request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub,
        actor_id, actor_ed25519_pub, display_name, role_name,
        status, expires_at, created_at, updated_at
    ) VALUES (
        p_request_id, v_jc.tenant_id, 'INITIAL', p_device_id, p_device_ed25519_pub, p_device_mldsa65_pub,
        p_actor_id, p_actor_ed25519_pub, p_display_name, 'CASHIER',
        'PENDING_OWNER_APPROVAL', v_expires_at, v_now, v_now
    );

    INSERT INTO atago.enrollment_request_routes (
        request_id, tenant_id, device_ed25519_pub, expires_at
    ) VALUES (
        p_request_id, v_jc.tenant_id, p_device_ed25519_pub, v_expires_at
    );

    PERFORM atago.genesis_internal_cleanup(256);

    RETURN QUERY SELECT p_request_id, v_jc.tenant_id, 'PENDING_OWNER_APPROVAL'::text, v_expires_at;
END;
$$;

ALTER FUNCTION atago.enrollment_commit_initial_claim(
    uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, text
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_commit_initial_claim(
    uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, text
) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_commit_initial_claim(
    uuid, bytea, uuid, uuid, bytea, bytea, uuid, bytea, text
) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_lookup_request_status(
    p_request_id     uuid,
    p_ip_bucket_hash bytea
) RETURNS TABLE (
    tenant_id          uuid,
    device_ed25519_pub bytea,
    status             text,
    issued_cert_id     uuid,
    reject_code        text,
    cert_cbor          bytea,
    owner_sig_ed25519  bytea,
    expires_at         timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    PERFORM atago.genesis_internal_check_rate_limit('code_verify', p_ip_bucket_hash, 15, 60);

    RETURN QUERY
    SELECT rr.tenant_id,
           rr.device_ed25519_pub,
           er.status,
           er.issued_cert_id,
           er.reject_code,
           cc.cert_cbor,
           cc.owner_sig_ed25519,
           er.expires_at
    FROM atago.enrollment_request_routes rr
    JOIN atago.enrollment_cert_requests er
      ON er.request_id = rr.request_id
     AND er.tenant_id = rr.tenant_id
    LEFT JOIN atago.capability_certs cc
      ON cc.tenant_id = er.tenant_id
     AND cc.cert_id = er.issued_cert_id
    WHERE rr.request_id = p_request_id
      AND rr.expires_at > now();
END;
$$;

ALTER FUNCTION atago.enrollment_lookup_request_status(uuid, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lookup_request_status(uuid, bytea)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lookup_request_status(uuid, bytea) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_load_renew_keys(
    p_tenant_id      uuid,
    p_device_id      uuid,
    p_actor_id       uuid,
    p_ip_bucket_hash bytea
) RETURNS TABLE (
    device_ed25519_pub bytea,
    device_mldsa65_pub bytea,
    actor_ed25519_pub  bytea,
    role_name          text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    PERFORM atago.genesis_internal_check_rate_limit('code_verify', p_ip_bucket_hash, 15, 60);

    RETURN QUERY
    SELECT td.ed25519_pub, td.mldsa65_pub, a.ed25519_pub, a.role_name
    FROM atago.tenant_devices td
    JOIN atago.actors a
      ON a.tenant_id = td.tenant_id
     AND a.actor_id = p_actor_id
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id
      AND td.status = 'ACTIVE'
      AND td.device_kind = 'OFFLINE_VAULT'
      AND td.mldsa65_pub IS NOT NULL
      AND a.status = 'ACTIVE';
END;
$$;

ALTER FUNCTION atago.enrollment_load_renew_keys(uuid, uuid, uuid, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_load_renew_keys(uuid, uuid, uuid, bytea)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_load_renew_keys(uuid, uuid, uuid, bytea) TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_create_renew_request(
    p_request_id         uuid,
    p_tenant_id          uuid,
    p_device_id          uuid,
    p_device_ed25519_pub bytea,
    p_device_mldsa65_pub bytea,
    p_actor_id           uuid,
    p_actor_ed25519_pub  bytea,
    p_display_name       text,
    p_role_name          text
) RETURNS TABLE (
    request_id uuid,
    status     text,
    expires_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now        timestamptz := now();
    v_expires_at timestamptz := v_now + interval '7 days';
BEGIN
    IF p_device_mldsa65_pub IS NULL
       OR octet_length(p_device_mldsa65_pub) <> 1952
       OR substring(p_device_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
        RAISE EXCEPTION 'degenerate mldsa65_pub is rejected' USING ERRCODE = '23514';
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM atago.tenant_devices td
        WHERE td.tenant_id = p_tenant_id
          AND td.device_id = p_device_id
          AND td.status = 'ACTIVE'
          AND td.device_kind = 'OFFLINE_VAULT'
          AND td.ed25519_pub IS NOT DISTINCT FROM p_device_ed25519_pub
          AND td.mldsa65_pub IS NOT DISTINCT FROM p_device_mldsa65_pub
    ) OR NOT EXISTS (
        SELECT 1 FROM atago.actors a
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = p_actor_id
          AND a.status = 'ACTIVE'
          AND a.ed25519_pub IS NOT DISTINCT FROM p_actor_ed25519_pub
          AND a.role_name IS NOT DISTINCT FROM p_role_name
    ) THEN
        RAISE EXCEPTION 'DEVICE_OR_ACTOR_NOT_ACTIVE' USING ERRCODE = 'P0002';
    END IF;

    UPDATE atago.enrollment_cert_requests
    SET status = 'EXPIRED', updated_at = v_now
    WHERE tenant_id = p_tenant_id
      AND device_id = p_device_id
      AND actor_id = p_actor_id
      AND status = 'PENDING_OWNER_APPROVAL'
      AND expires_at <= v_now;

    INSERT INTO atago.enrollment_cert_requests (
        request_id, tenant_id, kind, device_id, device_ed25519_pub, device_mldsa65_pub,
        actor_id, actor_ed25519_pub, display_name, role_name,
        status, expires_at, created_at, updated_at
    ) VALUES (
        p_request_id, p_tenant_id, 'RENEWAL', p_device_id, p_device_ed25519_pub, p_device_mldsa65_pub,
        p_actor_id, p_actor_ed25519_pub, p_display_name, p_role_name,
        'PENDING_OWNER_APPROVAL', v_expires_at, v_now, v_now
    );

    INSERT INTO atago.enrollment_request_routes (
        request_id, tenant_id, device_ed25519_pub, expires_at
    ) VALUES (
        p_request_id, p_tenant_id, p_device_ed25519_pub, v_expires_at
    );

    PERFORM atago.genesis_internal_cleanup(256);

    RETURN QUERY SELECT p_request_id, 'PENDING_OWNER_APPROVAL'::text, v_expires_at;
END;
$$;

ALTER FUNCTION atago.enrollment_create_renew_request(
    uuid, uuid, uuid, bytea, bytea, uuid, bytea, text, text
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_create_renew_request(
    uuid, uuid, uuid, bytea, bytea, uuid, bytea, text, text
) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_create_renew_request(
    uuid, uuid, uuid, bytea, bytea, uuid, bytea, text, text
) TO atago_auth_user;

-- =========================================================================
-- 8. RPC Enrollment Owner (Wajib sesi Jalur B OWNER aktif)
-- =========================================================================

CREATE OR REPLACE FUNCTION atago.enrollment_lane_b_create_join_code(
    p_tenant_id        uuid,
    p_join_code_id     uuid,
    p_lookup_code      text,
    p_join_secret_hash bytea
) RETURNS TABLE (
    join_code_id uuid,
    lookup_code  text,
    expires_at   timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_sess_actor  uuid;
    v_active_cnt  integer;
    v_now         timestamptz := now();
    v_expires_at  timestamptz := v_now + interval '15 minutes';
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id, s.actor_id INTO v_sess_tenant, v_sess_actor
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;

    PERFORM atago.genesis_internal_cleanup(256);

    SELECT count(*)::integer INTO v_active_cnt
    FROM atago.enrollment_join_codes jc
    WHERE jc.tenant_id = p_tenant_id
      AND jc.status = 'PENDING'
      AND jc.expires_at > v_now;

    IF v_active_cnt >= 10 THEN
        RAISE EXCEPTION 'MAX_ACTIVE_JOIN_CODES_EXCEEDED' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.enrollment_join_codes (
        join_code_id, tenant_id, lookup_code, join_secret_hash,
        status, failed_attempts, expires_at, created_by_actor_id, created_at, updated_at
    ) VALUES (
        p_join_code_id, p_tenant_id, p_lookup_code, p_join_secret_hash,
        'PENDING', 0, v_expires_at, v_sess_actor, v_now, v_now
    );

    INSERT INTO atago.enrollment_code_routes (
        lookup_code, tenant_id, join_code_id, expires_at
    ) VALUES (
        p_lookup_code, p_tenant_id, p_join_code_id, v_expires_at
    );

    RETURN QUERY SELECT p_join_code_id, p_lookup_code, v_expires_at;
END;
$$;

ALTER FUNCTION atago.enrollment_lane_b_create_join_code(uuid, uuid, text, bytea)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lane_b_create_join_code(uuid, uuid, text, bytea)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lane_b_create_join_code(uuid, uuid, text, bytea)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_lane_b_revoke_join_code(
    p_tenant_id    uuid,
    p_join_code_id uuid
) RETURNS TABLE (
    join_code_id uuid,
    status       text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_lookup      text;
    v_status      text;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;

    UPDATE atago.enrollment_join_codes jc
    SET status = 'REVOKED', updated_at = now()
    WHERE jc.tenant_id = p_tenant_id
      AND jc.join_code_id = p_join_code_id
      AND jc.status = 'PENDING'
    RETURNING jc.lookup_code, jc.status
    INTO v_lookup, v_status;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'JOIN_CODE_INVALID_OR_EXPIRED' USING ERRCODE = 'P0002';
    END IF;

    DELETE FROM atago.enrollment_code_routes
    WHERE lookup_code = v_lookup AND join_code_id = p_join_code_id;

    RETURN QUERY SELECT p_join_code_id, v_status;
END;
$$;

ALTER FUNCTION atago.enrollment_lane_b_revoke_join_code(uuid, uuid)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lane_b_revoke_join_code(uuid, uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lane_b_revoke_join_code(uuid, uuid)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_lane_b_list_requests(
    p_tenant_id uuid
) RETURNS TABLE (
    request_id   uuid,
    kind         text,
    device_id    uuid,
    actor_id     uuid,
    display_name text,
    role_name    text,
    status       text,
    expires_at   timestamptz,
    created_at   timestamptz
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT er.request_id, er.kind, er.device_id, er.actor_id,
           er.display_name, er.role_name, er.status, er.expires_at, er.created_at
    FROM atago.enrollment_cert_requests er
    WHERE er.tenant_id = p_tenant_id
    ORDER BY (er.status = 'PENDING_OWNER_APPROVAL') DESC, er.created_at DESC
    LIMIT 50;
END;
$$;

ALTER FUNCTION atago.enrollment_lane_b_list_requests(uuid)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lane_b_list_requests(uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lane_b_list_requests(uuid)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_lane_b_approve_request(
    p_tenant_id         uuid,
    p_request_id        uuid,
    p_cert_id           uuid,
    p_cert_cbor         bytea,
    p_owner_sig_ed25519 bytea,
    p_role_name         text
) RETURNS TABLE (
    request_id     uuid,
    status         text,
    issued_cert_id uuid
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_req         atago.enrollment_cert_requests%ROWTYPE;
    v_actor_role  text;
    v_now         timestamptz := now();
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;

    IF p_role_name IS NULL OR p_role_name NOT IN ('CASHIER', 'OWNER') THEN
        RAISE EXCEPTION 'INVALID_ROLE_NAME' USING ERRCODE = '22023';
    END IF;

    IF p_cert_cbor IS NULL OR octet_length(p_cert_cbor) < 1 OR octet_length(p_cert_cbor) > 4096 THEN
        RAISE EXCEPTION 'cert_cbor length must be between 1 and 4096 bytes' USING ERRCODE = '22023';
    END IF;

    IF p_owner_sig_ed25519 IS NULL OR octet_length(p_owner_sig_ed25519) <> 64 THEN
        RAISE EXCEPTION 'owner_sig_ed25519 must be 64 bytes' USING ERRCODE = '22023';
    END IF;

    SELECT er.* INTO v_req
    FROM atago.enrollment_cert_requests er
    WHERE er.tenant_id = p_tenant_id
      AND er.request_id = p_request_id
    FOR UPDATE;

    IF NOT FOUND OR v_req.status <> 'PENDING_OWNER_APPROVAL' OR v_req.expires_at <= v_now THEN
        RAISE EXCEPTION 'ENROLLMENT_REQUEST_NOT_PENDING' USING ERRCODE = 'P0002';
    END IF;

    IF v_req.kind = 'INITIAL' THEN
        PERFORM 1 FROM atago.tenant_profiles tp
        WHERE tp.tenant_id = p_tenant_id
        FOR UPDATE;

        IF EXISTS (
            SELECT 1 FROM atago.tenant_devices td
            WHERE td.tenant_id = p_tenant_id AND td.device_id = v_req.device_id AND td.status <> 'REVOKED'
        ) OR EXISTS (
            SELECT 1 FROM atago.actors a
            WHERE a.tenant_id = p_tenant_id AND a.actor_id = v_req.actor_id AND a.status <> 'REVOKED'
        ) THEN
            RAISE EXCEPTION 'DEVICE_OR_ACTOR_ALREADY_EXISTS' USING ERRCODE = '23505';
        END IF;

        IF substring(v_req.device_mldsa65_pub FROM 33 FOR 1920) = decode(repeat('00', 1920), 'hex') THEN
            RAISE EXCEPTION 'degenerate mldsa65_pub is rejected' USING ERRCODE = '23514';
        END IF;

        INSERT INTO atago.tenant_devices (
            tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at
        ) VALUES (
            p_tenant_id, v_req.device_id, v_req.device_ed25519_pub, v_req.device_mldsa65_pub,
            'ACTIVE', 'OFFLINE_VAULT', v_now + interval '30 days'
        );

        INSERT INTO atago.actors (
            tenant_id, actor_id, ed25519_pub, role_name, status, created_at
        ) VALUES (
            p_tenant_id, v_req.actor_id, v_req.actor_ed25519_pub, p_role_name, 'ACTIVE', v_now
        );
    ELSE
        SELECT a.role_name INTO v_actor_role
        FROM atago.actors a
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = v_req.actor_id
          AND a.status = 'ACTIVE';

        IF NOT FOUND OR NOT EXISTS (
            SELECT 1 FROM atago.tenant_devices td
            WHERE td.tenant_id = p_tenant_id
              AND td.device_id = v_req.device_id
              AND td.status = 'ACTIVE'
              AND td.device_kind = 'OFFLINE_VAULT'
        ) THEN
            RAISE EXCEPTION 'DEVICE_OR_ACTOR_NOT_ACTIVE' USING ERRCODE = 'P0002';
        END IF;

        IF v_actor_role IS DISTINCT FROM p_role_name THEN
            RAISE EXCEPTION 'RENEWAL_ROLE_MISMATCH' USING ERRCODE = 'P0001';
        END IF;
    END IF;

    INSERT INTO atago.capability_certs (
        tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519, issued_at
    ) VALUES (
        p_tenant_id, p_cert_id, v_req.actor_id, p_cert_cbor, p_owner_sig_ed25519, v_now
    );

    UPDATE atago.enrollment_cert_requests
    SET status = 'APPROVED',
        role_name = p_role_name,
        issued_cert_id = p_cert_id,
        updated_at = v_now
    WHERE tenant_id = p_tenant_id
      AND request_id = p_request_id;

    RETURN QUERY SELECT p_request_id, 'APPROVED'::text, p_cert_id;
END;
$$;

ALTER FUNCTION atago.enrollment_lane_b_approve_request(uuid, uuid, uuid, bytea, bytea, text)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lane_b_approve_request(uuid, uuid, uuid, bytea, bytea, text)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lane_b_approve_request(uuid, uuid, uuid, bytea, bytea, text)
    TO atago_auth_user;

CREATE OR REPLACE FUNCTION atago.enrollment_lane_b_reject_request(
    p_tenant_id   uuid,
    p_request_id  uuid,
    p_reject_code text
) RETURNS TABLE (
    request_id  uuid,
    status      text,
    reject_code text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the active session' USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;

    UPDATE atago.enrollment_cert_requests er
    SET status = 'REJECTED',
        reject_code = p_reject_code,
        updated_at = now()
    WHERE er.tenant_id = p_tenant_id
      AND er.request_id = p_request_id
      AND er.status = 'PENDING_OWNER_APPROVAL';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'ENROLLMENT_REQUEST_NOT_PENDING' USING ERRCODE = 'P0002';
    END IF;

    RETURN QUERY SELECT p_request_id, 'REJECTED'::text, p_reject_code;
END;
$$;

ALTER FUNCTION atago.enrollment_lane_b_reject_request(uuid, uuid, text)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.enrollment_lane_b_reject_request(uuid, uuid, text)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.enrollment_lane_b_reject_request(uuid, uuid, text)
    TO atago_auth_user;
