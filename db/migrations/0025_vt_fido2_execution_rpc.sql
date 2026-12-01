-- Phase 9B-2 (ADR-0129, SAD v0.4.7 6.2 & 8.1): WEB_VIRTUAL_TERMINAL FIDO2 execution RPCs,
-- monotonic sign_count updates, append-only witness capture, and linear queued VT head chaining.

ALTER TABLE atago.tenant_devices
    ADD COLUMN IF NOT EXISTS vt_queued_head_hash bytea NULL;

ALTER TABLE atago.tenant_devices
    DROP CONSTRAINT IF EXISTS chk_tenant_devices_vt_queued_head_hash;

ALTER TABLE atago.tenant_devices
    ADD CONSTRAINT chk_tenant_devices_vt_queued_head_hash
        CHECK (vt_queued_head_hash IS NULL OR octet_length(vt_queued_head_hash) = 32);

-- Minimal resolver privileges for SECURITY DEFINER VT execution functions (atago_rls_resolver).
GRANT UPDATE (web_virtual_terminal_enabled)
    ON atago.tenants TO atago_rls_resolver;
GRANT SELECT (device_head_hash, vt_queued_head_hash, status, lease_expires_at, device_kind)
    ON atago.tenant_devices TO atago_rls_resolver;
GRANT UPDATE (vt_queued_head_hash)
    ON atago.tenant_devices TO atago_rls_resolver;
GRANT UPDATE (sign_count)
    ON atago.actor_webauthn_credentials TO atago_rls_resolver;
GRANT SELECT, INSERT
    ON atago.webauthn_assertion_witnesses TO atago_rls_resolver;
GRANT SELECT, INSERT
    ON atago.sync_inbox TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON atago.append_only_ledger TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON atago.pending_causal_events TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON atago.quarantined_deltas TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON atago.inbox_rejections TO atago_rls_resolver;

-- Phase 1: atomically consume 1 or 2 FIDO2 challenges and return credential/device head material.
CREATE OR REPLACE FUNCTION atago.lane_b_consume_vt_fido2_assertions(
    p_tenant_id              uuid,
    p_device_id              uuid,
    p_event_id               uuid,
    p_actor_id               uuid,
    p_actor_challenge_id     uuid,
    p_actor_credential_id    bytea,
    p_approver_actor_id      uuid DEFAULT NULL,
    p_approver_challenge_id  uuid DEFAULT NULL,
    p_approver_credential_id bytea DEFAULT NULL
) RETURNS TABLE (
    outcome                  text,
    actor_challenge_bytes    bytea,
    actor_rp_id              text,
    actor_cose_pubkey        bytea,
    actor_cose_alg           integer,
    actor_sign_count         bigint,
    approver_challenge_bytes bytea,
    approver_rp_id           text,
    approver_cose_pubkey     bytea,
    approver_cose_alg        integer,
    approver_sign_count      bigint,
    device_prev_hash         bytea,
    server_now               timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now                timestamptz := now();
    v_has_approver       boolean;
    v_actor_ch_bytes     bytea;
    v_approver_ch_bytes  bytea;
    v_locked_until       timestamptz;
    v_tier               text;
    v_vt_enabled         boolean;
    v_frozen_at          timestamptz;
    v_device_kind        text;
    v_device_status      text;
    v_lease_expires_at   timestamptz;
    v_device_head        bytea;
    v_vt_queued_head     bytea;
    v_has_queued_inbox   boolean;
    v_eff_prev_hash      bytea;
    v_actor_status       text;
    v_actor_rp_id        text;
    v_actor_cose_pub     bytea;
    v_actor_cose_alg     integer;
    v_actor_sign_cnt     bigint;
    v_approver_status    text;
    v_approver_rp_id     text;
    v_approver_cose_pub  bytea;
    v_approver_cose_alg  integer;
    v_approver_sign_cnt  bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL OR p_event_id IS NULL
       OR p_actor_id IS NULL OR p_actor_challenge_id IS NULL
       OR p_actor_credential_id IS NULL THEN
        RAISE EXCEPTION 'vt consume actor arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    v_has_approver := p_approver_actor_id IS NOT NULL
                   OR p_approver_challenge_id IS NOT NULL
                   OR p_approver_credential_id IS NOT NULL;

    IF v_has_approver AND (
       p_approver_actor_id IS NULL
       OR p_approver_challenge_id IS NULL
       OR p_approver_credential_id IS NULL
    ) THEN
        RAISE EXCEPTION 'approver arguments must be all present or all null'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_has_approver AND p_approver_actor_id = p_actor_id THEN
        RAISE EXCEPTION 'approver_actor_id must differ from actor_id'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_has_approver AND p_approver_challenge_id = p_actor_challenge_id THEN
        RAISE EXCEPTION 'approver_challenge_id must differ from actor_challenge_id'
            USING ERRCODE = 'P0001';
    END IF;

    UPDATE atago.lane_b_challenges AS c
    SET consumed_at = v_now
    WHERE c.challenge_id = p_actor_challenge_id
      AND c.tenant_id = p_tenant_id
      AND c.device_id = p_device_id
      AND c.actor_id = p_actor_id
      AND c.consumed_at IS NULL
      AND c.expires_at > v_now
    RETURNING c.challenge_bytes
    INTO v_actor_ch_bytes;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'NO_CHALLENGE'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    IF v_has_approver THEN
        UPDATE atago.lane_b_challenges AS c
        SET consumed_at = v_now
        WHERE c.challenge_id = p_approver_challenge_id
          AND c.tenant_id = p_tenant_id
          AND c.device_id = p_device_id
          AND c.actor_id = p_approver_actor_id
          AND c.consumed_at IS NULL
          AND c.expires_at > v_now
        RETURNING c.challenge_bytes
        INTO v_approver_ch_bytes;

        IF NOT FOUND THEN
            RETURN QUERY SELECT 'NO_CHALLENGE'::text,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, clock_timestamp();
            RETURN;
        END IF;
    END IF;

    SELECT l.locked_until
    INTO v_locked_until
    FROM atago.lane_b_actor_lockouts l
    WHERE l.tenant_id = p_tenant_id
      AND l.actor_id = p_actor_id;

    IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
        RETURN QUERY SELECT 'LOCKED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    IF v_has_approver THEN
        SELECT l.locked_until
        INTO v_locked_until
        FROM atago.lane_b_actor_lockouts l
        WHERE l.tenant_id = p_tenant_id
          AND l.actor_id = p_approver_actor_id;

        IF v_locked_until IS NOT NULL AND v_locked_until > v_now THEN
            RETURN QUERY SELECT 'LOCKED'::text,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, clock_timestamp();
            RETURN;
        END IF;
    END IF;

    SELECT t.vault_tier_policy, t.web_virtual_terminal_enabled, t.lane_b_frozen_at
    INTO v_tier, v_vt_enabled, v_frozen_at
    FROM atago.tenants t
    WHERE t.tenant_id = p_tenant_id;

    IF NOT FOUND OR v_frozen_at IS NOT NULL THEN
        RETURN QUERY SELECT 'DENIED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    IF v_tier = 'HIGH_VALUE' OR NOT v_vt_enabled THEN
        RETURN QUERY SELECT 'VT_DISABLED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    SELECT td.device_kind, td.status, td.lease_expires_at,
           td.device_head_hash, td.vt_queued_head_hash
    INTO v_device_kind, v_device_status, v_lease_expires_at,
         v_device_head, v_vt_queued_head
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id;

    IF NOT FOUND
       OR v_device_kind <> 'WEB_VIRTUAL_TERMINAL'
       OR v_device_status <> 'ACTIVE'
       OR v_lease_expires_at <= v_now THEN
        RETURN QUERY SELECT 'DENIED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    SELECT a.status
    INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id;

    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN
        RETURN QUERY SELECT 'DENIED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    SELECT c.rp_id, c.cose_pubkey, c.cose_alg, c.sign_count
    INTO v_actor_rp_id, v_actor_cose_pub, v_actor_cose_alg, v_actor_sign_cnt
    FROM atago.actor_webauthn_credentials c
    WHERE c.tenant_id = p_tenant_id
      AND c.actor_id = p_actor_id
      AND c.credential_id = p_actor_credential_id
      AND c.revoked_at IS NULL;

    IF NOT FOUND THEN
        RETURN QUERY SELECT 'DENIED'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    IF v_has_approver THEN
        SELECT a.status
        INTO v_approver_status
        FROM atago.actors a
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = p_approver_actor_id;

        IF NOT FOUND OR v_approver_status <> 'ACTIVE' THEN
            RETURN QUERY SELECT 'DENIED'::text,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, clock_timestamp();
            RETURN;
        END IF;

        SELECT c.rp_id, c.cose_pubkey, c.cose_alg, c.sign_count
        INTO v_approver_rp_id, v_approver_cose_pub, v_approver_cose_alg, v_approver_sign_cnt
        FROM atago.actor_webauthn_credentials c
        WHERE c.tenant_id = p_tenant_id
          AND c.actor_id = p_approver_actor_id
          AND c.credential_id = p_approver_credential_id
          AND c.revoked_at IS NULL;

        IF NOT FOUND THEN
            RETURN QUERY SELECT 'DENIED'::text,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
                NULL::bytea, clock_timestamp();
            RETURN;
        END IF;
    END IF;

    IF EXISTS (SELECT 1 FROM atago.sync_inbox si WHERE si.tenant_id = p_tenant_id AND si.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.append_only_ledger al WHERE al.tenant_id = p_tenant_id AND al.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.pending_causal_events pc WHERE pc.tenant_id = p_tenant_id AND pc.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.quarantined_deltas qd WHERE qd.tenant_id = p_tenant_id AND qd.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.inbox_rejections ir WHERE ir.tenant_id = p_tenant_id AND ir.event_id = p_event_id) THEN
        RETURN QUERY SELECT 'CONFLICT'::text,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, NULL::text, NULL::bytea, NULL::integer, NULL::bigint,
            NULL::bytea, clock_timestamp();
        RETURN;
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.sync_inbox si
        WHERE si.tenant_id = p_tenant_id
          AND si.device_id = p_device_id
          AND si.processed_at IS NULL
    ) INTO v_has_queued_inbox;

    IF v_has_queued_inbox AND v_vt_queued_head IS NOT NULL THEN
        v_eff_prev_hash := v_vt_queued_head;
    ELSE
        v_eff_prev_hash := v_device_head;
    END IF;

    RETURN QUERY SELECT
        'OK'::text,
        v_actor_ch_bytes,
        v_actor_rp_id,
        v_actor_cose_pub,
        v_actor_cose_alg,
        v_actor_sign_cnt,
        v_approver_ch_bytes,
        v_approver_rp_id,
        v_approver_cose_pub,
        v_approver_cose_alg,
        v_approver_sign_cnt,
        v_eff_prev_hash,
        clock_timestamp();
END;
$$;

ALTER FUNCTION atago.lane_b_consume_vt_fido2_assertions(
    uuid, uuid, uuid, uuid, uuid, bytea, uuid, uuid, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_consume_vt_fido2_assertions(
    uuid, uuid, uuid, uuid, uuid, bytea, uuid, uuid, bytea
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_consume_vt_fido2_assertions(
    uuid, uuid, uuid, uuid, uuid, bytea, uuid, uuid, bytea
) TO atago_auth_user;

-- Phase 2: atomically update WebAuthn sign_count, append FIDO2 witness(es), advance VT queued head,
-- and enqueue the KMS-signed envelope into sync_inbox.
CREATE OR REPLACE FUNCTION atago.lane_b_commit_vt_event(
    p_tenant_id                 uuid,
    p_device_id                 uuid,
    p_event_id                  uuid,
    p_expected_prev_hash        bytea,
    p_new_vt_queued_head_hash   bytea,
    p_occurred_at_us            bigint,
    p_payload                   bytea,
    p_sig_ed25519               bytea,
    p_sig_mldsa65               bytea,
    p_sig_actor_ed25519         bytea,
    p_actor_id                  uuid,
    p_actor_witness_id          uuid,
    p_actor_credential_id       bytea,
    p_actor_rp_id               text,
    p_actor_challenge_id        uuid,
    p_actor_challenge_bytes     bytea,
    p_actor_auth_data           bytea,
    p_actor_client_data_json    bytea,
    p_actor_signature           bytea,
    p_actor_sign_count_after    bigint,
    p_approver_actor_id         uuid    DEFAULT NULL,
    p_approver_witness_id       uuid    DEFAULT NULL,
    p_approver_credential_id    bytea   DEFAULT NULL,
    p_approver_rp_id            text    DEFAULT NULL,
    p_approver_challenge_id     uuid    DEFAULT NULL,
    p_approver_challenge_bytes  bytea   DEFAULT NULL,
    p_approver_auth_data        bytea   DEFAULT NULL,
    p_approver_client_data_json bytea   DEFAULT NULL,
    p_approver_signature        bytea   DEFAULT NULL,
    p_approver_sign_count_after bigint  DEFAULT NULL,
    p_sig_approver_ed25519      bytea   DEFAULT NULL
) RETURNS timestamptz
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_now              timestamptz := now();
    v_has_approver     boolean;
    v_tier             text;
    v_vt_enabled       boolean;
    v_frozen_at        timestamptz;
    v_device_kind      text;
    v_device_status    text;
    v_lease_expires_at timestamptz;
    v_device_head      bytea;
    v_vt_queued_head   bytea;
    v_has_queued_inbox boolean;
    v_eff_prev_hash    bytea;
    v_actor_status     text;
    v_actor_sc         bigint;
    v_actor_revoked    timestamptz;
    v_approver_status  text;
    v_approver_sc      bigint;
    v_approver_revoked timestamptz;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL OR p_event_id IS NULL
       OR p_expected_prev_hash IS NULL OR p_new_vt_queued_head_hash IS NULL
       OR p_occurred_at_us IS NULL OR p_occurred_at_us < 0
       OR p_payload IS NULL OR p_sig_ed25519 IS NULL OR p_sig_mldsa65 IS NULL
       OR p_sig_actor_ed25519 IS NULL OR p_actor_id IS NULL
       OR p_actor_witness_id IS NULL OR p_actor_credential_id IS NULL
       OR p_actor_rp_id IS NULL OR p_actor_challenge_id IS NULL
       OR p_actor_challenge_bytes IS NULL OR p_actor_auth_data IS NULL
       OR p_actor_client_data_json IS NULL OR p_actor_signature IS NULL
       OR p_actor_sign_count_after IS NULL THEN
        RAISE EXCEPTION 'vt commit required arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_expected_prev_hash) <> 32
       OR octet_length(p_new_vt_queued_head_hash) <> 32 THEN
        RAISE EXCEPTION 'device chain hashes must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_payload) < 1 OR octet_length(p_payload) > 65536 THEN
        RAISE EXCEPTION 'payload length out of bounds'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_sig_ed25519) <> 64
       OR octet_length(p_sig_mldsa65) <> 3309
       OR octet_length(p_sig_actor_ed25519) <> 64 THEN
        RAISE EXCEPTION 'KMS signature lengths are invalid'
            USING ERRCODE = 'P0001';
    END IF;

    v_has_approver := p_approver_actor_id IS NOT NULL
                   OR p_approver_witness_id IS NOT NULL
                   OR p_approver_credential_id IS NOT NULL
                   OR p_approver_rp_id IS NOT NULL
                   OR p_approver_challenge_id IS NOT NULL
                   OR p_approver_challenge_bytes IS NOT NULL
                   OR p_approver_auth_data IS NOT NULL
                   OR p_approver_client_data_json IS NOT NULL
                   OR p_approver_signature IS NOT NULL
                   OR p_approver_sign_count_after IS NOT NULL
                   OR p_sig_approver_ed25519 IS NOT NULL;

    IF v_has_approver AND (
       p_approver_actor_id IS NULL
       OR p_approver_witness_id IS NULL
       OR p_approver_credential_id IS NULL
       OR p_approver_rp_id IS NULL
       OR p_approver_challenge_id IS NULL
       OR p_approver_challenge_bytes IS NULL
       OR p_approver_auth_data IS NULL
       OR p_approver_client_data_json IS NULL
       OR p_approver_signature IS NULL
       OR p_approver_sign_count_after IS NULL
       OR p_sig_approver_ed25519 IS NULL
    ) THEN
        RAISE EXCEPTION 'approver commit fields must be all present or all null'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_has_approver THEN
        IF p_approver_actor_id = p_actor_id THEN
            RAISE EXCEPTION 'approver_actor_id must differ from actor_id'
                USING ERRCODE = 'P0001';
        END IF;
        IF p_approver_challenge_id = p_actor_challenge_id
           OR p_approver_witness_id = p_actor_witness_id THEN
            RAISE EXCEPTION 'approver witness/challenge ids must differ from actor'
                USING ERRCODE = 'P0001';
        END IF;
        IF octet_length(p_sig_approver_ed25519) <> 64 THEN
            RAISE EXCEPTION 'approver Ed25519 signature must be 64 bytes'
                USING ERRCODE = 'P0001';
        END IF;
    END IF;

    SELECT t.vault_tier_policy, t.web_virtual_terminal_enabled, t.lane_b_frozen_at
    INTO v_tier, v_vt_enabled, v_frozen_at
    FROM atago.tenants t
    WHERE t.tenant_id = p_tenant_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'tenant % not found', p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_frozen_at IS NOT NULL THEN
        RAISE EXCEPTION 'tenant % Jalur B is frozen', p_tenant_id
            USING ERRCODE = 'P0001';
    END IF;

    IF v_tier = 'HIGH_VALUE' OR NOT v_vt_enabled THEN
        RAISE EXCEPTION 'WEB_VIRTUAL_TERMINAL is disabled for this tenant'
            USING ERRCODE = 'P0001';
    END IF;

    -- Serialize concurrent VT commits per (tenant_id, device_id) via row lock on tenant_devices.
    SELECT td.device_kind, td.status, td.lease_expires_at,
           td.device_head_hash, td.vt_queued_head_hash
    INTO v_device_kind, v_device_status, v_lease_expires_at,
         v_device_head, v_vt_queued_head
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'device % not found in tenant %', p_device_id, p_tenant_id
            USING ERRCODE = 'P0002';
    END IF;

    IF v_device_kind <> 'WEB_VIRTUAL_TERMINAL'
       OR v_device_status <> 'ACTIVE'
       OR v_lease_expires_at <= v_now THEN
        RAISE EXCEPTION 'virtual terminal device % is not eligible', p_device_id
            USING ERRCODE = 'P0001';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.sync_inbox si
        WHERE si.tenant_id = p_tenant_id
          AND si.device_id = p_device_id
          AND si.processed_at IS NULL
    ) INTO v_has_queued_inbox;

    IF v_has_queued_inbox AND v_vt_queued_head IS NOT NULL THEN
        v_eff_prev_hash := v_vt_queued_head;
    ELSE
        v_eff_prev_hash := v_device_head;
    END IF;

    IF v_eff_prev_hash IS DISTINCT FROM p_expected_prev_hash THEN
        RAISE EXCEPTION 'concurrent virtual terminal device head mismatch'
            USING ERRCODE = '23505';
    END IF;

    IF EXISTS (SELECT 1 FROM atago.sync_inbox si WHERE si.tenant_id = p_tenant_id AND si.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.append_only_ledger al WHERE al.tenant_id = p_tenant_id AND al.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.pending_causal_events pc WHERE pc.tenant_id = p_tenant_id AND pc.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.quarantined_deltas qd WHERE qd.tenant_id = p_tenant_id AND qd.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.inbox_rejections ir WHERE ir.tenant_id = p_tenant_id AND ir.event_id = p_event_id) THEN
        RAISE EXCEPTION 'event_id % already exists in tenant %', p_event_id, p_tenant_id
            USING ERRCODE = '23505';
    END IF;

    SELECT a.status
    INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id;

    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'actor % is not ACTIVE', p_actor_id
            USING ERRCODE = 'P0001';
    END IF;

    SELECT c.sign_count, c.revoked_at
    INTO v_actor_sc, v_actor_revoked
    FROM atago.actor_webauthn_credentials c
    WHERE c.tenant_id = p_tenant_id
      AND c.actor_id = p_actor_id
      AND c.credential_id = p_actor_credential_id
    FOR UPDATE;

    IF NOT FOUND OR v_actor_revoked IS NOT NULL THEN
        RAISE EXCEPTION 'actor webauthn credential not active'
            USING ERRCODE = 'P0001';
    END IF;

    IF (v_actor_sc > 0 OR p_actor_sign_count_after > 0)
       AND p_actor_sign_count_after <= v_actor_sc THEN
        RAISE EXCEPTION 'stale actor webauthn sign_count'
            USING ERRCODE = 'P0001';
    END IF;

    UPDATE atago.actor_webauthn_credentials c
    SET sign_count = p_actor_sign_count_after
    WHERE c.tenant_id = p_tenant_id
      AND c.credential_id = p_actor_credential_id;

    INSERT INTO atago.webauthn_assertion_witnesses (
        tenant_id, witness_id, event_id, device_id, actor_id, witness_role,
        credential_id, rp_id, challenge_id, challenge_bytes,
        authenticator_data, client_data_json, signature, sign_count_after, user_verified
    ) VALUES (
        p_tenant_id, p_actor_witness_id, p_event_id, p_device_id, p_actor_id, 'ACTOR',
        p_actor_credential_id, p_actor_rp_id, p_actor_challenge_id, p_actor_challenge_bytes,
        p_actor_auth_data, p_actor_client_data_json, p_actor_signature, p_actor_sign_count_after, true
    );

    IF v_has_approver THEN
        SELECT a.status
        INTO v_approver_status
        FROM atago.actors a
        WHERE a.tenant_id = p_tenant_id
          AND a.actor_id = p_approver_actor_id;

        IF NOT FOUND OR v_approver_status <> 'ACTIVE' THEN
            RAISE EXCEPTION 'approver actor % is not ACTIVE', p_approver_actor_id
                USING ERRCODE = 'P0001';
        END IF;

        SELECT c.sign_count, c.revoked_at
        INTO v_approver_sc, v_approver_revoked
        FROM atago.actor_webauthn_credentials c
        WHERE c.tenant_id = p_tenant_id
          AND c.actor_id = p_approver_actor_id
          AND c.credential_id = p_approver_credential_id
        FOR UPDATE;

        IF NOT FOUND OR v_approver_revoked IS NOT NULL THEN
            RAISE EXCEPTION 'approver webauthn credential not active'
                USING ERRCODE = 'P0001';
        END IF;

        IF (v_approver_sc > 0 OR p_approver_sign_count_after > 0)
           AND p_approver_sign_count_after <= v_approver_sc THEN
            RAISE EXCEPTION 'stale approver webauthn sign_count'
                USING ERRCODE = 'P0001';
        END IF;

        UPDATE atago.actor_webauthn_credentials c
        SET sign_count = p_approver_sign_count_after
        WHERE c.tenant_id = p_tenant_id
          AND c.credential_id = p_approver_credential_id;

        INSERT INTO atago.webauthn_assertion_witnesses (
            tenant_id, witness_id, event_id, device_id, actor_id, witness_role,
            credential_id, rp_id, challenge_id, challenge_bytes,
            authenticator_data, client_data_json, signature, sign_count_after, user_verified
        ) VALUES (
            p_tenant_id, p_approver_witness_id, p_event_id, p_device_id, p_approver_actor_id, 'APPROVER',
            p_approver_credential_id, p_approver_rp_id, p_approver_challenge_id, p_approver_challenge_bytes,
            p_approver_auth_data, p_approver_client_data_json, p_approver_signature, p_approver_sign_count_after, true
        );
    END IF;

    INSERT INTO atago.sync_inbox (
        tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
        payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519,
        approver_actor_id, sig_approver_ed25519
    ) VALUES (
        p_tenant_id, p_event_id, p_device_id, p_expected_prev_hash, p_occurred_at_us,
        p_payload, p_sig_ed25519, p_sig_mldsa65, p_sig_actor_ed25519,
        p_approver_actor_id, p_sig_approver_ed25519
    );

    UPDATE atago.tenant_devices td
    SET vt_queued_head_hash = p_new_vt_queued_head_hash
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id;

    RETURN clock_timestamp();
END;
$$;

ALTER FUNCTION atago.lane_b_commit_vt_event(
    uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.lane_b_commit_vt_event(
    uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint, bytea
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.lane_b_commit_vt_event(
    uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint,
    uuid, uuid, bytea, text, uuid, bytea, bytea, bytea, bytea, bigint, bytea
) TO atago_auth_user;
