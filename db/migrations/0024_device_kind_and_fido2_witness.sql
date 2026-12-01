SET ROLE atago_migrator;

-- Phase 9B-1 (ADR-0128, SAD v0.4.7 6.2 & 8.1): tenant tier policy, WEB_VIRTUAL_TERMINAL toggle,
-- device_kind discriminator, WebAuthn credentials, and append-only FIDO2 assertion witnesses.
ALTER TABLE atago.tenants
    ADD COLUMN IF NOT EXISTS vault_tier_policy text NOT NULL DEFAULT 'STANDARD',
    ADD COLUMN IF NOT EXISTS web_virtual_terminal_enabled boolean NOT NULL DEFAULT false;

ALTER TABLE atago.tenants
    DROP CONSTRAINT IF EXISTS chk_tenants_vault_tier_policy,
    DROP CONSTRAINT IF EXISTS chk_tenants_high_value_vt_disabled;

ALTER TABLE atago.tenants
    ADD CONSTRAINT chk_tenants_vault_tier_policy
        CHECK (vault_tier_policy IN ('STANDARD', 'HIGH_VALUE')),
    ADD CONSTRAINT chk_tenants_high_value_vt_disabled
        CHECK (vault_tier_policy <> 'HIGH_VALUE' OR web_virtual_terminal_enabled = false);

ALTER TABLE atago.tenant_devices
    ADD COLUMN IF NOT EXISTS device_kind text NOT NULL DEFAULT 'OFFLINE_VAULT';

ALTER TABLE atago.tenant_devices
    DROP CONSTRAINT IF EXISTS chk_tenant_devices_kind;

ALTER TABLE atago.tenant_devices
    ADD CONSTRAINT chk_tenant_devices_kind
        CHECK (device_kind IN ('OFFLINE_VAULT', 'WEB_VIRTUAL_TERMINAL'));

CREATE TABLE atago.actor_webauthn_credentials (
    tenant_id      uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    credential_id  bytea       NOT NULL CHECK (octet_length(credential_id) BETWEEN 16 AND 1024),
    actor_id       uuid        NOT NULL,
    rp_id          text        NOT NULL CHECK (length(trim(rp_id)) > 0 AND length(rp_id) <= 255),
    cose_pubkey    bytea       NOT NULL CHECK (octet_length(cose_pubkey) BETWEEN 16 AND 512),
    cose_alg       integer     NOT NULL CHECK (cose_alg IN (-7, -8)),
    sign_count     bigint      NOT NULL DEFAULT 0 CHECK (sign_count >= 0 AND sign_count <= 4294967295),
    created_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at     timestamptz NULL,
    PRIMARY KEY (tenant_id, credential_id),
    CONSTRAINT fk_webauthn_cred_actor
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors (tenant_id, actor_id)
);

CREATE INDEX idx_actor_webauthn_creds_active
    ON atago.actor_webauthn_credentials (tenant_id, actor_id)
    WHERE revoked_at IS NULL;

ALTER TABLE atago.actor_webauthn_credentials ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.actor_webauthn_credentials FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.actor_webauthn_credentials;
CREATE POLICY tenant_isolation ON atago.actor_webauthn_credentials
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.actor_webauthn_credentials FROM PUBLIC;
GRANT SELECT ON atago.actor_webauthn_credentials TO atago_auditor, atago_owner_reader;

CREATE TABLE atago.webauthn_assertion_witnesses (
    tenant_id          uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    witness_id         uuid        NOT NULL,
    event_id           uuid        NOT NULL,
    device_id          uuid        NOT NULL,
    actor_id           uuid        NOT NULL,
    witness_role       text        NOT NULL CHECK (witness_role IN ('ACTOR', 'APPROVER')),
    credential_id      bytea       NOT NULL,
    rp_id              text        NOT NULL CHECK (length(trim(rp_id)) > 0 AND length(rp_id) <= 255),
    challenge_id       uuid        NOT NULL,
    challenge_bytes    bytea       NOT NULL CHECK (octet_length(challenge_bytes) = 32),
    authenticator_data bytea       NOT NULL CHECK (octet_length(authenticator_data) BETWEEN 37 AND 4096),
    client_data_json   bytea       NOT NULL CHECK (octet_length(client_data_json) BETWEEN 2 AND 4096),
    signature          bytea       NOT NULL CHECK (octet_length(signature) BETWEEN 64 AND 256),
    sign_count_after   bigint      NOT NULL CHECK (sign_count_after >= 0 AND sign_count_after <= 4294967295),
    user_verified      boolean     NOT NULL CHECK (user_verified = true),
    verified_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, witness_id),
    CONSTRAINT uq_webauthn_witness_event_role UNIQUE (tenant_id, event_id, witness_role),
    CONSTRAINT uq_webauthn_witness_challenge UNIQUE (tenant_id, challenge_id),
    CONSTRAINT fk_webauthn_witness_device
        FOREIGN KEY (tenant_id, device_id)
        REFERENCES atago.tenant_devices (tenant_id, device_id),
    CONSTRAINT fk_webauthn_witness_actor
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors (tenant_id, actor_id),
    CONSTRAINT fk_webauthn_witness_cred
        FOREIGN KEY (tenant_id, credential_id)
        REFERENCES atago.actor_webauthn_credentials (tenant_id, credential_id)
);

CREATE OR REPLACE FUNCTION atago.reject_webauthn_witness_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'webauthn_assertion_witnesses is append-only' USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_webauthn_assertion_witnesses_append_only
    BEFORE UPDATE OR DELETE ON atago.webauthn_assertion_witnesses
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_webauthn_witness_mutation();

ALTER TABLE atago.webauthn_assertion_witnesses ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.webauthn_assertion_witnesses FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.webauthn_assertion_witnesses;
CREATE POLICY tenant_isolation ON atago.webauthn_assertion_witnesses
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.webauthn_assertion_witnesses FROM PUBLIC;
GRANT SELECT ON atago.webauthn_assertion_witnesses TO atago_auditor, atago_owner_reader;

-- Minimal resolver privileges for VT FIDO2 challenge issuance.
GRANT SELECT (vault_tier_policy, web_virtual_terminal_enabled) ON atago.tenants TO atago_rls_resolver;
GRANT SELECT (device_kind) ON atago.tenant_devices TO atago_rls_resolver;
GRANT SELECT ON atago.actor_webauthn_credentials TO atago_rls_resolver;

-- Owner RPC 1: enable/disable WEB_VIRTUAL_TERMINAL for STANDARD tenants (HIGH_VALUE stays disabled).
CREATE OR REPLACE FUNCTION atago.lane_b_set_tenant_vt_policy(
    p_tenant_id uuid,
    p_enabled   boolean
) RETURNS TABLE (
    tenant_id                    uuid,
    vault_tier_policy            text,
    web_virtual_terminal_enabled boolean
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_tier        text;
    v_enabled     boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_enabled IS NULL THEN
        RAISE EXCEPTION 'tenant_id and enabled flag are required'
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

    SELECT t.vault_tier_policy INTO v_tier
    FROM atago.tenants t
    WHERE t.tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant % not found', p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_tier = 'HIGH_VALUE' AND p_enabled THEN
        RAISE EXCEPTION 'WEB_VIRTUAL_TERMINAL cannot be enabled for HIGH_VALUE tenant'
            USING ERRCODE = 'P0001';
    END IF;

    UPDATE atago.tenants t
    SET web_virtual_terminal_enabled = p_enabled
    WHERE t.tenant_id = p_tenant_id
    RETURNING t.vault_tier_policy, t.web_virtual_terminal_enabled
    INTO v_tier, v_enabled;

    RETURN QUERY SELECT p_tenant_id, v_tier, v_enabled;
END;
$$;

-- Owner RPC 2: enroll a KMS-backed WEB_VIRTUAL_TERMINAL device (only when tenant policy allows it).
CREATE OR REPLACE FUNCTION atago.lane_b_enroll_virtual_terminal(
    p_tenant_id        uuid,
    p_device_id        uuid,
    p_ed25519_pub      bytea,
    p_mldsa65_pub      bytea,
    p_lease_expires_at timestamptz
) RETURNS TABLE (
    tenant_id        uuid,
    device_id        uuid,
    device_kind      text,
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
    v_tier             text;
    v_vt_enabled       boolean;
    v_kind             text;
    v_status           text;
    v_lease_expires_at timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL
       OR p_ed25519_pub IS NULL OR p_mldsa65_pub IS NULL
       OR p_lease_expires_at IS NULL THEN
        RAISE EXCEPTION 'virtual terminal enrollment arguments must not be null'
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

    SELECT t.vault_tier_policy, t.web_virtual_terminal_enabled
    INTO v_tier, v_vt_enabled
    FROM atago.tenants t
    WHERE t.tenant_id = p_tenant_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant % not found', p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_tier = 'HIGH_VALUE' OR NOT v_vt_enabled THEN
        RAISE EXCEPTION 'WEB_VIRTUAL_TERMINAL is disabled for this tenant'
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.tenant_devices AS td (
        tenant_id, device_id, ed25519_pub, mldsa65_pub, status, device_kind, lease_expires_at
    ) VALUES (
        p_tenant_id, p_device_id, p_ed25519_pub, p_mldsa65_pub, 'ACTIVE', 'WEB_VIRTUAL_TERMINAL', p_lease_expires_at
    )
    RETURNING td.device_kind, td.status, td.lease_expires_at
    INTO v_kind, v_status, v_lease_expires_at;

    RETURN QUERY SELECT p_tenant_id, p_device_id, v_kind, v_status, v_lease_expires_at;
END;
$$;

-- Owner RPC 3: register a FIDO2/WebAuthn credential for an ACTIVE actor.
CREATE OR REPLACE FUNCTION atago.lane_b_register_webauthn_credential(
    p_tenant_id     uuid,
    p_actor_id      uuid,
    p_credential_id bytea,
    p_rp_id         text,
    p_cose_pubkey   bytea,
    p_cose_alg      integer
) RETURNS TABLE (
    tenant_id     uuid,
    actor_id      uuid,
    credential_id bytea,
    rp_id         text,
    cose_alg      integer,
    created_at    timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant  uuid;
    v_actor_status text;
    v_created_at   timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_actor_id IS NULL OR p_credential_id IS NULL
       OR p_rp_id IS NULL OR p_cose_pubkey IS NULL OR p_cose_alg IS NULL THEN
        RAISE EXCEPTION 'webauthn credential arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_credential_id) < 16 OR octet_length(p_credential_id) > 1024 THEN
        RAISE EXCEPTION 'credential_id length must be between 16 and 1024 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF length(trim(p_rp_id)) = 0 OR length(p_rp_id) > 255 THEN
        RAISE EXCEPTION 'rp_id must be between 1 and 255 characters'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_cose_pubkey) < 16 OR octet_length(p_cose_pubkey) > 512 THEN
        RAISE EXCEPTION 'cose_pubkey length must be between 16 and 512 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_cose_alg NOT IN (-7, -8) THEN
        RAISE EXCEPTION 'unsupported COSE algorithm %', p_cose_alg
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
      AND a.actor_id = p_actor_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'actor % not found in tenant %', p_actor_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'actor % is not ACTIVE (%)', p_actor_id, v_actor_status
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.actor_webauthn_credentials AS c (
        tenant_id, credential_id, actor_id, rp_id, cose_pubkey, cose_alg
    ) VALUES (
        p_tenant_id, p_credential_id, p_actor_id, trim(p_rp_id), p_cose_pubkey, p_cose_alg
    )
    RETURNING c.created_at
    INTO v_created_at;

    RETURN QUERY SELECT p_tenant_id, p_actor_id, p_credential_id, trim(p_rp_id), p_cose_alg, v_created_at;
END;
$$;

-- Owner RPC 4: revoke an actor WebAuthn credential idempotently.
CREATE OR REPLACE FUNCTION atago.lane_b_revoke_webauthn_credential(
    p_tenant_id     uuid,
    p_credential_id bytea
) RETURNS TABLE (
    tenant_id     uuid,
    credential_id bytea,
    revoked_at    timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_revoked_at  timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_credential_id IS NULL THEN
        RAISE EXCEPTION 'tenant_id and credential_id are required'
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

    UPDATE atago.actor_webauthn_credentials c
    SET revoked_at = COALESCE(c.revoked_at, now())
    WHERE c.tenant_id = p_tenant_id
      AND c.credential_id = p_credential_id
    RETURNING c.revoked_at
    INTO v_revoked_at;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'webauthn credential not found in tenant %', p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    RETURN QUERY SELECT p_tenant_id, p_credential_id, v_revoked_at;
END;
$$;

REVOKE ALL ON FUNCTION atago.lane_b_set_tenant_vt_policy(uuid, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_set_tenant_vt_policy(uuid, boolean) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_enroll_virtual_terminal(uuid, uuid, bytea, bytea, timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_enroll_virtual_terminal(uuid, uuid, bytea, bytea, timestamptz) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_register_webauthn_credential(uuid, uuid, bytea, text, bytea, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_register_webauthn_credential(uuid, uuid, bytea, text, bytea, integer) TO atago_auth_user;

REVOKE ALL ON FUNCTION atago.lane_b_revoke_webauthn_credential(uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_revoke_webauthn_credential(uuid, bytea) TO atago_auth_user;

RESET ROLE;

-- Pre-auth RPC (owned by atago_rls_resolver): issue a single-use FIDO2 challenge for
-- an eligible ACTIVE WEB_VIRTUAL_TERMINAL device and ACTIVE actor with an active passkey.
CREATE OR REPLACE FUNCTION atago.lane_b_issue_vt_fido2_challenge(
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
        RAISE EXCEPTION 'vt challenge arguments must not be null'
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
          AND t.vault_tier_policy = 'STANDARD'
          AND t.web_virtual_terminal_enabled = true
          AND t.lane_b_frozen_at IS NULL
          AND td.device_id = p_device_id
          AND td.device_kind = 'WEB_VIRTUAL_TERMINAL'
          AND td.status = 'ACTIVE'
          AND td.lease_expires_at > v_now
          AND a.actor_id = p_actor_id
          AND a.status = 'ACTIVE'
          AND EXISTS (
              SELECT 1
              FROM atago.actor_webauthn_credentials c
              WHERE c.tenant_id = p_tenant_id
                AND c.actor_id = p_actor_id
                AND c.revoked_at IS NULL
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
            'atago.lane_b_vt_challenges:' || p_tenant_id::text || ':' || p_actor_id::text,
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

ALTER FUNCTION atago.lane_b_issue_vt_fido2_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_issue_vt_fido2_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_issue_vt_fido2_challenge(uuid, uuid, uuid, uuid, bytea, integer)
    TO atago_auth_user;
