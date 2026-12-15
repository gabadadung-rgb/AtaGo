SET ROLE atago_migrator;

-- Fase 12B-4 irisan gamma 3 (ADR-0170 §11-§12; RFC 12B-4 §3-§4; errata E-250..E-257, E-260).
-- 1) Menambahkan settlement_bank_account pada tenant_payment_profiles (tetap menyembunyikan
--    encrypted_credentials_blob dari peran pembaca).
-- 2) Menambahkan keunikan lintas vendor UNIQUE (tenant_id, external_ref) (E-252) serta kolom
--    status penahanan (needs_review, hold_reason) pada digital_payment_intents.
-- 3) Menambahkan tabel tenant_gateway_settlers (D1: perangkat OFFLINE_VAULT + aktor ber-sertifikat
--    Jalur B + queued_head_hash, kompatibel penuh dengan atago-auditor).
-- 4) Menambahkan 9 RPC SECURITY DEFINER (milik atago_rls_resolver) agar atago_auth_user dan
--    atago_api_user tetap tidak memiliki hak DML langsung pada tabel pembayaran digital (E-251).

ALTER TABLE atago.tenant_payment_profiles
    ADD COLUMN settlement_bank_account text NOT NULL DEFAULT 'BANK_TRANSFER'
        CHECK (settlement_bank_account IN ('BANK_QRIS', 'BANK_TRANSFER'));

GRANT SELECT (settlement_bank_account)
    ON atago.tenant_payment_profiles TO atago_owner_reader, atago_auditor;

ALTER TABLE atago.digital_payment_intents
    ADD CONSTRAINT uq_digital_payment_intents_tenant_external_ref
        UNIQUE (tenant_id, external_ref),
    ADD COLUMN needs_review boolean NOT NULL DEFAULT false,
    ADD COLUMN hold_reason text NULL
        CHECK (hold_reason IS NULL
               OR hold_reason IN ('PENDING_SALE', 'AMOUNT_MISMATCH', 'PROJECTOR_LAG')),
    ADD CONSTRAINT chk_digital_payment_intents_hold_review
        CHECK (hold_reason IS NULL OR needs_review);

CREATE INDEX idx_digital_payment_intents_provider_ref
    ON atago.digital_payment_intents (provider_code, external_ref);

CREATE TABLE atago.tenant_gateway_settlers (
    tenant_id        uuid        PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    device_id        uuid        NOT NULL
        CHECK (device_id <> '00000000-0000-0000-0000-000000000000'),
    actor_id         uuid        NOT NULL
        CHECK (actor_id <> '00000000-0000-0000-0000-000000000000'),
    queued_head_hash bytea       NULL
        CHECK (queued_head_hash IS NULL OR octet_length(queued_head_hash) = 32),
    status           text        NOT NULL DEFAULT 'ACTIVE'
        CHECK (status IN ('ACTIVE', 'DISABLED')),
    updated_at       timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT fk_gateway_settler_device
        FOREIGN KEY (tenant_id, device_id)
        REFERENCES atago.tenant_devices (tenant_id, device_id),
    CONSTRAINT fk_gateway_settler_actor
        FOREIGN KEY (tenant_id, actor_id)
        REFERENCES atago.actors (tenant_id, actor_id)
);

ALTER TABLE atago.tenant_gateway_settlers ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_gateway_settlers FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.tenant_gateway_settlers FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.tenant_gateway_settlers
    FROM atago_cashier_reader, atago_api_user, atago_projector, PUBLIC;
GRANT SELECT ON atago.tenant_gateway_settlers TO atago_owner_reader, atago_auditor;

-- Hak minimal bagi atago_rls_resolver untuk menjalankan RPC SECURITY DEFINER pembayaran digital.
GRANT SELECT, INSERT, UPDATE ON atago.tenant_payment_profiles TO atago_rls_resolver;
GRANT SELECT, INSERT, UPDATE ON atago.digital_payment_intents TO atago_rls_resolver;
GRANT SELECT, INSERT, UPDATE (processing_status)
    ON atago.payment_webhook_deliveries TO atago_rls_resolver;
GRANT SELECT, INSERT, UPDATE ON atago.tenant_gateway_settlers TO atago_rls_resolver;
GRANT SELECT (tenant_id, sale_event_id, leg_no, method_code, amount_minor, external_ref, status)
    ON atago.sale_payment_legs TO atago_rls_resolver;
GRANT SELECT (tenant_id, seq)
    ON atago.append_only_ledger TO atago_rls_resolver;
GRANT SELECT (tenant_id, projector_name, last_ledger_seq)
    ON atago.projection_offsets TO atago_rls_resolver;
GRANT SELECT (tenant_id, subject_actor_id)
    ON atago.capability_certs TO atago_rls_resolver;

RESET ROLE;

-- RPC 1 (Owner Jalur B): upsert profil pembayaran tenant (E-250, E-251, E-257).
CREATE OR REPLACE FUNCTION atago.dp_lane_b_upsert_profile(
    p_tenant_id                uuid,
    p_profile_id               uuid,
    p_location_id              uuid,
    p_routing_mode             text,
    p_provider_code            text,
    p_provider_sub_account_id  text,
    p_masked_payout_account    text,
    p_settlement_bank_account  text,
    p_lifecycle_status         text,
    p_encrypted_credentials_blob bytea DEFAULT NULL
) RETURNS TABLE (
    tenant_id                uuid,
    profile_id               uuid,
    location_id              uuid,
    routing_mode             text,
    provider_code            text,
    provider_sub_account_id  text,
    masked_payout_account    text,
    settlement_bank_account  text,
    lifecycle_status         text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant  uuid;
    v_existing_rec record;
BEGIN
    IF p_tenant_id IS NULL OR p_profile_id IS NULL
       OR p_routing_mode IS NULL OR p_provider_code IS NULL
       OR p_settlement_bank_account IS NULL OR p_lifecycle_status IS NULL THEN
        RAISE EXCEPTION 'payment profile required arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    IF p_routing_mode <> 'PLATFORM_SUB_ACCOUNT' OR p_encrypted_credentials_blob IS NOT NULL THEN
        RAISE EXCEPTION 'TENANT_OWNED_CREDENTIALS is not supported in Fase 12B-4'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_provider_sub_account_id IS NULL
       OR btrim(p_provider_sub_account_id) = ''
       OR octet_length(p_provider_sub_account_id) > 128
       OR p_provider_sub_account_id ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'provider_sub_account_id is invalid'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_masked_payout_account IS NULL
       OR btrim(p_masked_payout_account) = ''
       OR octet_length(p_masked_payout_account) > 64
       OR p_masked_payout_account ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'masked_payout_account is invalid'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT p.provider_code, p.routing_mode
    INTO v_existing_rec
    FROM atago.tenant_payment_profiles p
    WHERE p.tenant_id = p_tenant_id
      AND p.profile_id = p_profile_id
    FOR UPDATE;

    IF FOUND THEN
        IF v_existing_rec.provider_code <> p_provider_code
           OR v_existing_rec.routing_mode <> p_routing_mode THEN
            RAISE EXCEPTION 'provider_code and routing_mode of an existing profile are immutable'
                USING ERRCODE = 'P0001';
        END IF;

        UPDATE atago.tenant_payment_profiles p
        SET location_id             = p_location_id,
            provider_sub_account_id = p_provider_sub_account_id,
            masked_payout_account   = p_masked_payout_account,
            settlement_bank_account = p_settlement_bank_account,
            lifecycle_status        = p_lifecycle_status
        WHERE p.tenant_id = p_tenant_id
          AND p.profile_id = p_profile_id;
    ELSE
        INSERT INTO atago.tenant_payment_profiles (
            tenant_id, profile_id, location_id, routing_mode, provider_code,
            provider_sub_account_id, masked_payout_account, settlement_bank_account,
            lifecycle_status, encrypted_credentials_blob
        ) VALUES (
            p_tenant_id, p_profile_id, p_location_id, p_routing_mode, p_provider_code,
            p_provider_sub_account_id, p_masked_payout_account, p_settlement_bank_account,
            p_lifecycle_status, NULL
        );
    END IF;

    RETURN QUERY
    SELECT p.tenant_id, p.profile_id, p.location_id, p.routing_mode, p.provider_code,
           p.provider_sub_account_id, p.masked_payout_account, p.settlement_bank_account,
           p.lifecycle_status
    FROM atago.tenant_payment_profiles p
    WHERE p.tenant_id = p_tenant_id
      AND p.profile_id = p_profile_id;
END;
$$;

ALTER FUNCTION atago.dp_lane_b_upsert_profile(
    uuid, uuid, uuid, text, text, text, text, text, text, bytea
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_lane_b_upsert_profile(
    uuid, uuid, uuid, text, text, text, text, text, text, bytea
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_lane_b_upsert_profile(
    uuid, uuid, uuid, text, text, text, text, text, text, bytea
) TO atago_auth_user;

-- RPC 2 (Owner Jalur B): ikat perangkat OFFLINE_VAULT + aktor GATEWAY_SETTLER (D1, E-256).
CREATE OR REPLACE FUNCTION atago.dp_lane_b_configure_gateway_settler(
    p_tenant_id uuid,
    p_device_id uuid,
    p_actor_id  uuid,
    p_status    text
) RETURNS TABLE (
    tenant_id  uuid,
    device_id  uuid,
    actor_id   uuid,
    status     text,
    updated_at timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant    uuid;
    v_device_kind    text;
    v_device_status  text;
    v_lease_expires  timestamptz;
    v_actor_status   text;
    v_has_cert       boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_device_id IS NULL OR p_actor_id IS NULL OR p_status IS NULL THEN
        RAISE EXCEPTION 'gateway settler configuration arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_status NOT IN ('ACTIVE', 'DISABLED') THEN
        RAISE EXCEPTION 'gateway settler status must be ACTIVE or DISABLED'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required'
            USING ERRCODE = '42501';
    END IF;

    SELECT td.device_kind, td.status, td.lease_expires_at
    INTO v_device_kind, v_device_status, v_lease_expires
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id
    FOR SHARE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'settler device not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_device_kind <> 'OFFLINE_VAULT' THEN
        RAISE EXCEPTION 'gateway settler device must use OFFLINE_VAULT device_kind'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_status = 'ACTIVE' AND (v_device_status <> 'ACTIVE' OR v_lease_expires <= now()) THEN
        RAISE EXCEPTION 'gateway settler device is not ACTIVE or lease expired'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT a.status
    INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'settler actor not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF p_status = 'ACTIVE' AND v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'gateway settler actor is not ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.capability_certs c
        WHERE c.tenant_id = p_tenant_id
          AND c.subject_actor_id = p_actor_id
    ) INTO v_has_cert;

    IF NOT v_has_cert THEN
        RAISE EXCEPTION 'gateway settler actor requires an Owner-issued capability certificate'
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.tenant_gateway_settlers AS gs (
        tenant_id, device_id, actor_id, queued_head_hash, status, updated_at
    ) VALUES (
        p_tenant_id, p_device_id, p_actor_id, NULL, p_status, now()
    )
    ON CONFLICT (tenant_id) DO UPDATE SET
        device_id        = EXCLUDED.device_id,
        actor_id         = EXCLUDED.actor_id,
        queued_head_hash = CASE
            WHEN gs.device_id IS DISTINCT FROM EXCLUDED.device_id THEN NULL
            ELSE gs.queued_head_hash
        END,
        status           = EXCLUDED.status,
        updated_at       = now();

    RETURN QUERY
    SELECT gs.tenant_id, gs.device_id, gs.actor_id, gs.status, gs.updated_at
    FROM atago.tenant_gateway_settlers gs
    WHERE gs.tenant_id = p_tenant_id;
END;
$$;

ALTER FUNCTION atago.dp_lane_b_configure_gateway_settler(uuid, uuid, uuid, text)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_lane_b_configure_gateway_settler(uuid, uuid, uuid, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_lane_b_configure_gateway_settler(uuid, uuid, uuid, text)
    TO atago_auth_user;

-- RPC 3 (Perangkat API): siapkan pembuatan intent sebelum memanggil adaptor vendor (E-250, E-251).
CREATE OR REPLACE FUNCTION atago.dp_api_prepare_intent(
    p_tenant_id    uuid,
    p_intent_id    uuid,
    p_profile_id   uuid,
    p_location_id  uuid,
    p_channel_kind text,
    p_gross_minor  bigint
) RETURNS TABLE (
    already_exists          boolean,
    provider_code           text,
    provider_sub_account_id text,
    masked_payout_account   text,
    profile_location_id     uuid,
    profile_lifecycle       text,
    method_code             text,
    external_ref            text,
    payment_instruction     text,
    status                  text,
    expires_at_us           bigint,
    paid_at_us              bigint,
    settled_event_id        uuid,
    needs_review            boolean,
    hold_reason             text,
    server_now_us           bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_intent      record;
    v_profile     record;
    v_method      text;
    v_now_us      bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_profile_id IS NULL
       OR p_location_id IS NULL OR p_channel_kind IS NULL OR p_gross_minor IS NULL THEN
        RAISE EXCEPTION 'prepare intent arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_api_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active API session required'
            USING ERRCODE = '42501';
    END IF;

    IF p_channel_kind NOT IN ('DYNAMIC_QRIS', 'VIRTUAL_ACCOUNT') OR p_gross_minor < 1 THEN
        RAISE EXCEPTION 'invalid intent channel_kind or gross_minor'
            USING ERRCODE = 'P0001';
    END IF;

    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;

    SELECT i.profile_id, i.location_id, i.provider_code, i.external_ref, i.channel_kind,
           i.method_code, i.gross_minor, i.provider_sub_account_id, i.payment_instruction,
           i.status, i.expires_at_us, i.paid_at_us, i.settled_event_id,
           i.needs_review, i.hold_reason
    INTO v_intent
    FROM atago.digital_payment_intents i
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id;

    IF FOUND THEN
        IF v_intent.profile_id <> p_profile_id
           OR v_intent.location_id <> p_location_id
           OR v_intent.channel_kind <> p_channel_kind
           OR v_intent.gross_minor <> p_gross_minor THEN
            RAISE EXCEPTION 'intent_id already exists with different parameters'
                USING ERRCODE = '23505';
        END IF;

        SELECT p.location_id, p.masked_payout_account, p.lifecycle_status
        INTO v_profile
        FROM atago.tenant_payment_profiles p
        WHERE p.tenant_id = p_tenant_id
          AND p.profile_id = v_intent.profile_id;

        RETURN QUERY SELECT
            true,
            v_intent.provider_code,
            v_intent.provider_sub_account_id,
            v_profile.masked_payout_account,
            v_profile.location_id,
            v_profile.lifecycle_status,
            v_intent.method_code,
            v_intent.external_ref,
            v_intent.payment_instruction,
            v_intent.status,
            v_intent.expires_at_us,
            v_intent.paid_at_us,
            v_intent.settled_event_id,
            v_intent.needs_review,
            v_intent.hold_reason,
            v_now_us;
        RETURN;
    END IF;

    SELECT p.location_id, p.routing_mode, p.provider_code, p.provider_sub_account_id,
           p.masked_payout_account, p.settlement_bank_account, p.lifecycle_status
    INTO v_profile
    FROM atago.tenant_payment_profiles p
    WHERE p.tenant_id = p_tenant_id
      AND p.profile_id = p_profile_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment profile not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_profile.routing_mode <> 'PLATFORM_SUB_ACCOUNT' THEN
        RAISE EXCEPTION 'TENANT_OWNED_CREDENTIALS is not supported'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_profile.lifecycle_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'payment profile is not ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_profile.location_id IS NOT NULL AND v_profile.location_id IS DISTINCT FROM p_location_id THEN
        RAISE EXCEPTION 'payment profile is bound to a different location'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_channel_kind = 'VIRTUAL_ACCOUNT' THEN
        v_method := 'BANK_TRANSFER';
    ELSE
        v_method := v_profile.settlement_bank_account;
    END IF;

    RETURN QUERY SELECT
        false,
        v_profile.provider_code,
        v_profile.provider_sub_account_id,
        v_profile.masked_payout_account,
        v_profile.location_id,
        v_profile.lifecycle_status,
        v_method,
        NULL::text,
        NULL::text,
        NULL::text,
        NULL::bigint,
        NULL::bigint,
        NULL::uuid,
        false,
        NULL::text,
        v_now_us;
END;
$$;

ALTER FUNCTION atago.dp_api_prepare_intent(uuid, uuid, uuid, uuid, text, bigint)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_api_prepare_intent(uuid, uuid, uuid, uuid, text, bigint)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_api_prepare_intent(uuid, uuid, uuid, uuid, text, bigint)
    TO atago_api_user;

-- RPC 4 (Perangkat API): simpan intent hasil adaptor vendor (E-250, E-252, D5).
CREATE OR REPLACE FUNCTION atago.dp_api_persist_intent(
    p_tenant_id               uuid,
    p_intent_id               uuid,
    p_profile_id              uuid,
    p_location_id             uuid,
    p_provider_code           text,
    p_external_ref            text,
    p_channel_kind            text,
    p_method_code             text,
    p_gross_minor             bigint,
    p_provider_sub_account_id text,
    p_payment_instruction     text,
    p_expires_at_us           bigint
) RETURNS TABLE (
    intent_id               uuid,
    profile_id              uuid,
    location_id             uuid,
    provider_code           text,
    external_ref            text,
    channel_kind            text,
    method_code             text,
    gross_minor             bigint,
    provider_sub_account_id text,
    payment_instruction     text,
    status                  text,
    expires_at_us           bigint,
    paid_at_us              bigint,
    settled_event_id        uuid,
    needs_review            boolean,
    hold_reason             text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_existing    record;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_profile_id IS NULL
       OR p_location_id IS NULL OR p_provider_code IS NULL OR p_external_ref IS NULL
       OR p_channel_kind IS NULL OR p_method_code IS NULL OR p_gross_minor IS NULL
       OR p_payment_instruction IS NULL OR p_expires_at_us IS NULL THEN
        RAISE EXCEPTION 'persist intent arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_api_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active API session required'
            USING ERRCODE = '42501';
    END IF;

    -- D5: selaraskan batas payment_instruction dengan CHECK 0048 (1..=1024 byte).
    IF octet_length(p_payment_instruction) < 1 OR octet_length(p_payment_instruction) > 1024 THEN
        RAISE EXCEPTION 'payment_instruction must be 1..=1024 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.digital_payment_intents (
        tenant_id, intent_id, profile_id, location_id, provider_code, external_ref,
        channel_kind, method_code, gross_minor, provider_sub_account_id,
        payment_instruction, status, expires_at_us
    ) VALUES (
        p_tenant_id, p_intent_id, p_profile_id, p_location_id, p_provider_code, p_external_ref,
        p_channel_kind, p_method_code, p_gross_minor, p_provider_sub_account_id,
        p_payment_instruction, 'PENDING', p_expires_at_us
    )
    ON CONFLICT (tenant_id, intent_id) DO NOTHING;

    SELECT i.intent_id, i.profile_id, i.location_id, i.provider_code, i.external_ref,
           i.channel_kind, i.method_code, i.gross_minor, i.provider_sub_account_id,
           i.payment_instruction, i.status, i.expires_at_us, i.paid_at_us,
           i.settled_event_id, i.needs_review, i.hold_reason
    INTO v_existing
    FROM atago.digital_payment_intents i
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id;

    IF NOT FOUND
       OR v_existing.profile_id <> p_profile_id
       OR v_existing.location_id <> p_location_id
       OR v_existing.channel_kind <> p_channel_kind
       OR v_existing.gross_minor <> p_gross_minor THEN
        RAISE EXCEPTION 'intent_id conflict with different parameters'
            USING ERRCODE = '23505';
    END IF;

    RETURN QUERY SELECT
        v_existing.intent_id, v_existing.profile_id, v_existing.location_id,
        v_existing.provider_code, v_existing.external_ref, v_existing.channel_kind,
        v_existing.method_code, v_existing.gross_minor, v_existing.provider_sub_account_id,
        v_existing.payment_instruction, v_existing.status, v_existing.expires_at_us,
        v_existing.paid_at_us, v_existing.settled_event_id, v_existing.needs_review,
        v_existing.hold_reason;
END;
$$;

ALTER FUNCTION atago.dp_api_persist_intent(
    uuid, uuid, uuid, uuid, text, text, text, text, bigint, text, text, bigint
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_api_persist_intent(
    uuid, uuid, uuid, uuid, text, text, text, text, bigint, text, text, bigint
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_api_persist_intent(
    uuid, uuid, uuid, uuid, text, text, text, text, bigint, text, text, bigint
) TO atago_api_user;

-- RPC 5 (Perangkat API): baca intent beserta profil untuk status / active pull (E-250, E-251).
CREATE OR REPLACE FUNCTION atago.dp_api_get_intent(
    p_tenant_id uuid,
    p_intent_id uuid
) RETURNS TABLE (
    intent_id               uuid,
    profile_id              uuid,
    location_id             uuid,
    profile_location_id     uuid,
    routing_mode            text,
    provider_code           text,
    provider_sub_account_id text,
    masked_payout_account   text,
    settlement_bank_account text,
    profile_lifecycle       text,
    external_ref            text,
    channel_kind            text,
    method_code             text,
    gross_minor             bigint,
    payment_instruction     text,
    status                  text,
    expires_at_us           bigint,
    paid_at_us              bigint,
    settled_event_id        uuid,
    needs_review            boolean,
    hold_reason             text,
    server_now_us           bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_now_us      bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL THEN
        RAISE EXCEPTION 'get intent arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_api_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active API session required'
            USING ERRCODE = '42501';
    END IF;

    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;

    RETURN QUERY
    SELECT i.intent_id, i.profile_id, i.location_id, p.location_id,
           p.routing_mode, i.provider_code,
           COALESCE(i.provider_sub_account_id, p.provider_sub_account_id),
           p.masked_payout_account, p.settlement_bank_account, p.lifecycle_status,
           i.external_ref, i.channel_kind, i.method_code, i.gross_minor,
           i.payment_instruction, i.status, i.expires_at_us, i.paid_at_us,
           i.settled_event_id, i.needs_review, i.hold_reason, v_now_us
    FROM atago.digital_payment_intents i
    JOIN atago.tenant_payment_profiles p
      ON p.tenant_id = i.tenant_id
     AND p.profile_id = i.profile_id
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment intent not found'
            USING ERRCODE = 'P0002';
    END IF;
END;
$$;

ALTER FUNCTION atago.dp_api_get_intent(uuid, uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_api_get_intent(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_api_get_intent(uuid, uuid) TO atago_api_user;

-- RPC 6 (Perangkat API): batalkan intent PENDING; tolak PAID/SETTLED (E-250, E-252).
CREATE OR REPLACE FUNCTION atago.dp_api_cancel_intent(
    p_tenant_id uuid,
    p_intent_id uuid
) RETURNS TABLE (
    did_cancel              boolean,
    intent_id               uuid,
    external_ref            text,
    provider_code           text,
    status                  text,
    paid_at_us              bigint,
    settled_event_id        uuid,
    needs_review            boolean,
    hold_reason             text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_sess_tenant uuid;
    v_row         record;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL THEN
        RAISE EXCEPTION 'cancel intent arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session'
            USING ERRCODE = '42501';
    END IF;

    SELECT s.tenant_id INTO v_sess_tenant
    FROM atago.current_api_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active API session required'
            USING ERRCODE = '42501';
    END IF;

    SELECT i.intent_id, i.external_ref, i.provider_code, i.status,
           i.paid_at_us, i.settled_event_id, i.needs_review, i.hold_reason
    INTO v_row
    FROM atago.digital_payment_intents i
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment intent not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_row.status IN ('PAID', 'SETTLED', 'ORPHAN_OVERPAID') THEN
        RAISE EXCEPTION 'cannot cancel PAID or SETTLED payment intent'
            USING ERRCODE = '23505';
    END IF;

    IF v_row.status = 'EXPIRED' THEN
        RAISE EXCEPTION 'payment intent already EXPIRED'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_row.status = 'CANCELLED' THEN
        RETURN QUERY SELECT
            false, v_row.intent_id, v_row.external_ref, v_row.provider_code,
            v_row.status, v_row.paid_at_us, v_row.settled_event_id,
            v_row.needs_review, v_row.hold_reason;
        RETURN;
    END IF;

    UPDATE atago.digital_payment_intents i
    SET status = 'CANCELLED'
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id;

    RETURN QUERY SELECT
        true, v_row.intent_id, v_row.external_ref, v_row.provider_code,
        'CANCELLED'::text, v_row.paid_at_us, v_row.settled_event_id,
        v_row.needs_review, v_row.hold_reason;
END;
$$;

ALTER FUNCTION atago.dp_api_cancel_intent(uuid, uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_api_cancel_intent(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_api_cancel_intent(uuid, uuid) TO atago_api_user;

-- RPC 7 (Webhook auth): resolusi unik (provider_code, provider_sub_account_id, external_ref)
-- sesudah tanda tangan webhook terverifikasi waktu-konstan.
CREATE OR REPLACE FUNCTION atago.dp_resolve_intent_by_external_ref(
    p_provider_code           text,
    p_external_ref            text,
    p_provider_sub_account_id text DEFAULT NULL
) RETURNS TABLE (
    tenant_id               uuid,
    intent_id               uuid,
    profile_id              uuid,
    location_id             uuid,
    channel_kind            text,
    method_code             text,
    gross_minor             bigint,
    status                  text,
    profile_lifecycle       text,
    settlement_bank_account text
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_count integer;
BEGIN
    IF p_provider_code IS NULL OR p_external_ref IS NULL THEN
        RAISE EXCEPTION 'resolve intent arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT count(*)
    INTO v_count
    FROM atago.digital_payment_intents i
    WHERE i.provider_code = p_provider_code
      AND i.external_ref = p_external_ref
      AND (p_provider_sub_account_id IS NULL
           OR i.provider_sub_account_id IS NOT DISTINCT FROM p_provider_sub_account_id);

    IF v_count = 0 THEN
        RAISE EXCEPTION 'payment intent not found for external_ref'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_count > 1 THEN
        RAISE EXCEPTION 'ambiguous external_ref across tenants'
            USING ERRCODE = '23505';
    END IF;

    RETURN QUERY
    SELECT i.tenant_id, i.intent_id, i.profile_id, i.location_id,
           i.channel_kind, i.method_code, i.gross_minor, i.status,
           p.lifecycle_status, p.settlement_bank_account
    FROM atago.digital_payment_intents i
    JOIN atago.tenant_payment_profiles p
      ON p.tenant_id = i.tenant_id
     AND p.profile_id = i.profile_id
    WHERE i.provider_code = p_provider_code
      AND i.external_ref = p_external_ref
      AND (p_provider_sub_account_id IS NULL
           OR i.provider_sub_account_id IS NOT DISTINCT FROM p_provider_sub_account_id);
END;
$$;

ALTER FUNCTION atago.dp_resolve_intent_by_external_ref(text, text, text)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_resolve_intent_by_external_ref(text, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_resolve_intent_by_external_ref(text, text, text)
    TO atago_auth_user;

-- RPC 8 (Webhook & Active Pull): pagar idempotensi bersama + evaluasi aturan E-253..E-255 +
-- persiapan materi penandatanganan KMS GATEWAY_SETTLER (tanpa menahan transaksi saat panggilan KMS).
CREATE OR REPLACE FUNCTION atago.dp_evaluate_gateway_delivery(
    p_tenant_id               uuid,
    p_intent_id               uuid,
    p_provider_code           text,
    p_delivery_key            text,
    p_payload_sha256          bytea,
    p_source_kind             text,
    p_reported_status         text,
    p_observed_at_us          bigint,
    p_clearing_channel        text DEFAULT NULL,
    p_settlement_bank_account text DEFAULT NULL,
    p_gross_minor             bigint DEFAULT NULL,
    p_mdr_fee_minor           bigint DEFAULT NULL,
    p_net_settled_minor       bigint DEFAULT NULL
) RETURNS TABLE (
    action                  text,
    intent_status           text,
    settled_event_id        uuid,
    needs_review            boolean,
    hold_reason             text,
    settler_device_id       uuid,
    settler_actor_id        uuid,
    device_prev_hash        bytea,
    location_id             uuid,
    clearing_channel        text,
    settlement_bank_account text,
    settlement_mode         text,
    external_ref            text,
    server_now_us           bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_intent            record;
    v_profile           record;
    v_delivery          record;
    v_settler           record;
    v_device            record;
    v_actor_status      text;
    v_leg_count         integer;
    v_leg_amount        bigint;
    v_has_unprocessed   boolean;
    v_max_ledger_seq    bigint;
    v_proj_seq          bigint;
    v_settlement_mode   text;
    v_needs_review      boolean;
    v_has_settler_queue boolean;
    v_eff_prev_hash     bytea;
    v_expected_channel  text;
    v_now_us            bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_provider_code IS NULL
       OR p_delivery_key IS NULL OR p_payload_sha256 IS NULL
       OR p_source_kind IS NULL OR p_reported_status IS NULL OR p_observed_at_us IS NULL THEN
        RAISE EXCEPTION 'evaluate delivery required arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_payload_sha256) <> 32 THEN
        RAISE EXCEPTION 'payload_sha256 must be 32 bytes'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_source_kind NOT IN ('WEBHOOK', 'ACTIVE_PULL') THEN
        RAISE EXCEPTION 'invalid source_kind'
            USING ERRCODE = 'P0001';
    END IF;

    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;

    -- Kunci baris intent terlebih dahulu untuk menyerialisasi webhook vs active pull.
    SELECT i.intent_id, i.profile_id, i.location_id, i.provider_code, i.external_ref,
           i.channel_kind, i.method_code, i.gross_minor, i.status,
           i.paid_at_us, i.settled_event_id, i.needs_review, i.hold_reason
    INTO v_intent
    FROM atago.digital_payment_intents i
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment intent not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_intent.provider_code <> p_provider_code THEN
        RAISE EXCEPTION 'provider_code does not match intent'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT p.lifecycle_status, p.routing_mode, p.settlement_bank_account
    INTO v_profile
    FROM atago.tenant_payment_profiles p
    WHERE p.tenant_id = p_tenant_id
      AND p.profile_id = v_intent.profile_id;

    IF NOT FOUND OR v_profile.routing_mode <> 'PLATFORM_SUB_ACCOUNT'
       OR v_profile.lifecycle_status NOT IN ('ACTIVE', 'DRAINING_ONLY') THEN
        RAISE EXCEPTION 'payment profile is not eligible for reconciliation'
            USING ERRCODE = 'P0001';
    END IF;

    -- Pagar idempotensi bersama di payment_webhook_deliveries (E-252, RFC §3.2).
    SELECT d.payload_sha256, d.processing_status
    INTO v_delivery
    FROM atago.payment_webhook_deliveries d
    WHERE d.tenant_id = p_tenant_id
      AND d.provider_code = p_provider_code
      AND d.delivery_key = p_delivery_key
    FOR UPDATE;

    IF FOUND THEN
        IF v_delivery.payload_sha256 IS DISTINCT FROM p_payload_sha256 THEN
            RAISE EXCEPTION 'delivery_key already recorded with different payload_sha256'
                USING ERRCODE = '23505';
        END IF;

        IF v_delivery.processing_status IN (
            'SETTLED_ENQUEUED', 'APPLIED_PAID', 'APPLIED_CANCELLED',
            'APPLIED_EXPIRED', 'ALREADY_SETTLED'
        ) OR v_intent.settled_event_id IS NOT NULL THEN
            RETURN QUERY SELECT
                'ALREADY_PROCESSED'::text, v_intent.status, v_intent.settled_event_id,
                v_intent.needs_review, v_intent.hold_reason,
                NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
                NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
            RETURN;
        END IF;
    ELSE
        INSERT INTO atago.payment_webhook_deliveries (
            tenant_id, provider_code, delivery_key, payload_sha256,
            source_kind, external_ref, received_at_us, processing_status
        ) VALUES (
            p_tenant_id, p_provider_code, p_delivery_key, p_payload_sha256,
            p_source_kind, v_intent.external_ref, p_observed_at_us, 'RECEIVED'
        );
    END IF;

    IF p_reported_status = 'PENDING' THEN
        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'IGNORED_PENDING'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'NOOP'::text, v_intent.status, v_intent.settled_event_id,
            v_intent.needs_review, v_intent.hold_reason,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    END IF;

    IF p_reported_status = 'PAID' THEN
        -- E-253: PAID hanya memutakhirkan status intent, tidak pernah menerbitkan settlement.
        IF v_intent.status = 'PENDING' THEN
            UPDATE atago.digital_payment_intents i
            SET status = 'PAID',
                paid_at_us = COALESCE(i.paid_at_us, p_observed_at_us)
            WHERE i.tenant_id = p_tenant_id
              AND i.intent_id = p_intent_id;
            v_intent.status := 'PAID';
        END IF;

        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'APPLIED_PAID'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'STATUS_UPDATED'::text, v_intent.status, v_intent.settled_event_id,
            v_intent.needs_review, v_intent.hold_reason,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    END IF;

    IF p_reported_status IN ('CANCELLED', 'EXPIRED') THEN
        IF v_intent.status = 'PENDING' THEN
            UPDATE atago.digital_payment_intents i
            SET status = p_reported_status
            WHERE i.tenant_id = p_tenant_id
              AND i.intent_id = p_intent_id;
            v_intent.status := p_reported_status;
        END IF;

        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = CASE
            WHEN p_reported_status = 'CANCELLED' THEN 'APPLIED_CANCELLED'
            ELSE 'APPLIED_EXPIRED'
        END
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'STATUS_UPDATED'::text, v_intent.status, v_intent.settled_event_id,
            v_intent.needs_review, v_intent.hold_reason,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    END IF;

    IF p_reported_status <> 'SETTLED' THEN
        RAISE EXCEPTION 'unsupported reported_status'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_intent.settled_event_id IS NOT NULL THEN
        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'ALREADY_SETTLED'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'ALREADY_PROCESSED'::text, v_intent.status, v_intent.settled_event_id,
            v_intent.needs_review, v_intent.hold_reason,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    END IF;

    -- Validasi nominal & kanal settlement dari vendor (E-255).
    IF p_clearing_channel IS NULL OR p_settlement_bank_account IS NULL
       OR p_gross_minor IS NULL OR p_mdr_fee_minor IS NULL OR p_net_settled_minor IS NULL
       OR p_gross_minor < 1 OR p_mdr_fee_minor < 0 OR p_net_settled_minor < 1
       OR p_gross_minor <> p_net_settled_minor + p_mdr_fee_minor THEN
        RAISE EXCEPTION 'invalid vendor settlement amounts or channel'
            USING ERRCODE = 'P0001';
    END IF;

    v_expected_channel := CASE
        WHEN v_intent.channel_kind = 'DYNAMIC_QRIS' THEN 'QRIS_DYNAMIC'
        ELSE 'VIRTUAL_ACCOUNT'
    END;

    IF p_clearing_channel <> v_expected_channel THEN
        RAISE EXCEPTION 'clearing_channel does not match intent channel_kind'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_clearing_channel = 'VIRTUAL_ACCOUNT' AND p_settlement_bank_account <> 'BANK_TRANSFER' THEN
        RAISE EXCEPTION 'VIRTUAL_ACCOUNT settlement must target BANK_TRANSFER'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_settlement_bank_account <> v_intent.method_code THEN
        RAISE EXCEPTION 'settlement_bank_account does not match intent method_code'
            USING ERRCODE = 'P0001';
    END IF;

    -- Pencocokan E-253..E-255 terhadap sale_payment_legs aktif berkanal DIGITAL_CLEARING.
    SELECT count(*), COALESCE(min(l.amount_minor), 0)
    INTO v_leg_count, v_leg_amount
    FROM atago.sale_payment_legs l
    WHERE l.tenant_id = p_tenant_id
      AND l.method_code = 'DIGITAL_CLEARING'
      AND l.status = 'ACTIVE'
      AND l.external_ref = v_intent.external_ref;

    IF v_leg_count = 1 AND v_leg_amount = p_gross_minor THEN
        v_settlement_mode := 'CLEARING_SETTLEMENT';
        v_needs_review := false;
    ELSIF v_leg_count > 1 OR (v_leg_count = 1 AND v_leg_amount <> p_gross_minor) THEN
        UPDATE atago.digital_payment_intents i
        SET status = CASE WHEN i.status = 'PENDING' THEN 'PAID' ELSE i.status END,
            paid_at_us = COALESCE(i.paid_at_us, p_observed_at_us),
            needs_review = true,
            hold_reason = 'AMOUNT_MISMATCH'
        WHERE i.tenant_id = p_tenant_id
          AND i.intent_id = p_intent_id;

        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'HELD_AMOUNT_MISMATCH'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'HELD_AMOUNT_MISMATCH'::text,
            CASE WHEN v_intent.status = 'PENDING' THEN 'PAID'::text ELSE v_intent.status END,
            NULL::uuid, true, 'AMOUNT_MISMATCH'::text,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    ELSIF v_intent.status IN ('PENDING', 'PAID') THEN
        -- E-254: intent masih PENDING/PAID tanpa kaki sale aktif -> tahan hingga sale tiba.
        UPDATE atago.digital_payment_intents i
        SET status = 'PAID',
            paid_at_us = COALESCE(i.paid_at_us, p_observed_at_us),
            needs_review = true,
            hold_reason = 'PENDING_SALE'
        WHERE i.tenant_id = p_tenant_id
          AND i.intent_id = p_intent_id;

        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'HELD_PENDING_SALE'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            'HELD_PENDING_SALE'::text, 'PAID'::text, NULL::uuid, true, 'PENDING_SALE'::text,
            NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
            NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
        RETURN;
    ELSIF v_intent.status IN ('CANCELLED', 'EXPIRED') THEN
        -- E-255: pastikan antrean proyektor kosong sebelum memutuskan ORPHAN_OVERPAYMENT.
        SELECT EXISTS (
            SELECT 1
            FROM atago.sync_inbox si
            WHERE si.tenant_id = p_tenant_id
              AND si.processed_at IS NULL
        ) INTO v_has_unprocessed;

        SELECT COALESCE(max(al.seq), 0)
        INTO v_max_ledger_seq
        FROM atago.append_only_ledger al
        WHERE al.tenant_id = p_tenant_id;

        SELECT COALESCE(po.last_ledger_seq, 0)
        INTO v_proj_seq
        FROM atago.projection_offsets po
        WHERE po.tenant_id = p_tenant_id
          AND po.projector_name = 'pos_m1_catalog';

        IF NOT FOUND THEN
            v_proj_seq := 0;
        END IF;

        IF v_has_unprocessed OR v_max_ledger_seq > v_proj_seq THEN
            UPDATE atago.digital_payment_intents i
            SET needs_review = true,
                hold_reason = 'PROJECTOR_LAG'
            WHERE i.tenant_id = p_tenant_id
              AND i.intent_id = p_intent_id;

            UPDATE atago.payment_webhook_deliveries d
            SET processing_status = 'HELD_PROJECTOR_LAG'
            WHERE d.tenant_id = p_tenant_id
              AND d.provider_code = p_provider_code
              AND d.delivery_key = p_delivery_key;

            RETURN QUERY SELECT
                'HELD_PROJECTOR_LAG'::text, v_intent.status, NULL::uuid, true, 'PROJECTOR_LAG'::text,
                NULL::uuid, NULL::uuid, NULL::bytea, v_intent.location_id,
                NULL::text, NULL::text, NULL::text, v_intent.external_ref, v_now_us;
            RETURN;
        END IF;

        v_settlement_mode := 'ORPHAN_OVERPAYMENT';
        v_needs_review := true;
    ELSE
        RAISE EXCEPTION 'unexpected intent status for settlement'
            USING ERRCODE = 'P0001';
    END IF;

    -- Verifikasi konfigurasi GATEWAY_SETTLER aktif dan hitung effective prev head.
    SELECT gs.device_id, gs.actor_id, gs.queued_head_hash, gs.status
    INTO v_settler
    FROM atago.tenant_gateway_settlers gs
    WHERE gs.tenant_id = p_tenant_id
    FOR SHARE;

    IF NOT FOUND OR v_settler.status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'gateway settler is not configured or ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT td.device_kind, td.status, td.lease_expires_at, td.device_head_hash
    INTO v_device
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = v_settler.device_id;

    IF NOT FOUND OR v_device.device_kind <> 'OFFLINE_VAULT'
       OR v_device.status <> 'ACTIVE' OR v_device.lease_expires_at <= now() THEN
        RAISE EXCEPTION 'gateway settler device is not eligible'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT a.status
    INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = v_settler.actor_id;

    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'gateway settler actor is not ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.sync_inbox si
        WHERE si.tenant_id = p_tenant_id
          AND si.device_id = v_settler.device_id
          AND si.processed_at IS NULL
    ) INTO v_has_settler_queue;

    IF v_has_settler_queue AND v_settler.queued_head_hash IS NOT NULL THEN
        v_eff_prev_hash := v_settler.queued_head_hash;
    ELSE
        v_eff_prev_hash := v_device.device_head_hash;
    END IF;

    UPDATE atago.payment_webhook_deliveries d
    SET processing_status = 'PENDING_SETTLER_COMMIT'
    WHERE d.tenant_id = p_tenant_id
      AND d.provider_code = p_provider_code
      AND d.delivery_key = p_delivery_key;

    RETURN QUERY SELECT
        'READY_TO_SETTLE'::text, v_intent.status, NULL::uuid, v_needs_review, NULL::text,
        v_settler.device_id, v_settler.actor_id, v_eff_prev_hash, v_intent.location_id,
        p_clearing_channel, p_settlement_bank_account, v_settlement_mode,
        v_intent.external_ref, v_now_us;
END;
$$;

ALTER FUNCTION atago.dp_evaluate_gateway_delivery(
    uuid, uuid, text, text, bytea, text, text, bigint, text, text, bigint, bigint, bigint
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_evaluate_gateway_delivery(
    uuid, uuid, text, text, bytea, text, text, bigint, text, text, bigint, bigint, bigint
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_evaluate_gateway_delivery(
    uuid, uuid, text, text, bytea, text, text, bigint, text, text, bigint, bigint, bigint
) TO atago_auth_user;

-- RPC 9 (GATEWAY_SETTLER commit): kunci perangkat + settler + intent + delivery, verifikasi ulang
-- head & aturan E-253..E-255, sisipkan ke sync_inbox, majukan queued_head_hash, dan tandai SETTLED.
-- Tidak pernah menulis langsung ke append_only_ledger (E-256).
CREATE OR REPLACE FUNCTION atago.dp_settler_commit_event(
    p_tenant_id            uuid,
    p_intent_id            uuid,
    p_provider_code        text,
    p_delivery_key         text,
    p_event_id             uuid,
    p_device_id            uuid,
    p_actor_id             uuid,
    p_expected_prev_hash   bytea,
    p_new_queued_head_hash bytea,
    p_occurred_at_us       bigint,
    p_payload              bytea,
    p_sig_ed25519          bytea,
    p_sig_mldsa65          bytea,
    p_sig_actor_ed25519    bytea,
    p_settlement_mode      text,
    p_gross_minor          bigint,
    p_observed_at_us       bigint
) RETURNS TABLE (
    already_settled  boolean,
    final_status     text,
    settled_event_id uuid,
    needs_review     boolean,
    received_at      timestamptz
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_device            record;
    v_settler           record;
    v_intent            record;
    v_actor_status      text;
    v_has_settler_queue boolean;
    v_eff_prev_hash     bytea;
    v_leg_count         integer;
    v_leg_amount        bigint;
    v_has_unprocessed   boolean;
    v_max_ledger_seq    bigint;
    v_proj_seq          bigint;
    v_final_status      text;
    v_needs_review      boolean;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_provider_code IS NULL
       OR p_delivery_key IS NULL OR p_event_id IS NULL OR p_device_id IS NULL
       OR p_actor_id IS NULL OR p_expected_prev_hash IS NULL
       OR p_new_queued_head_hash IS NULL OR p_occurred_at_us IS NULL
       OR p_payload IS NULL OR p_sig_ed25519 IS NULL OR p_sig_mldsa65 IS NULL
       OR p_sig_actor_ed25519 IS NULL OR p_settlement_mode IS NULL
       OR p_gross_minor IS NULL OR p_observed_at_us IS NULL THEN
        RAISE EXCEPTION 'settler commit arguments must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    IF octet_length(p_expected_prev_hash) <> 32
       OR octet_length(p_new_queued_head_hash) <> 32
       OR octet_length(p_payload) = 0
       OR octet_length(p_sig_ed25519) <> 64
       OR octet_length(p_sig_mldsa65) <> 3309
       OR octet_length(p_sig_actor_ed25519) <> 64
       OR p_settlement_mode NOT IN ('CLEARING_SETTLEMENT', 'ORPHAN_OVERPAYMENT')
       OR p_gross_minor < 1 THEN
        RAISE EXCEPTION 'invalid settler commit cryptographic or domain field lengths'
            USING ERRCODE = 'P0001';
    END IF;

    -- Urutan kunci deterministik: tenant_devices -> tenant_gateway_settlers -> intents -> deliveries.
    SELECT td.device_kind, td.status, td.lease_expires_at, td.device_head_hash
    INTO v_device
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id
    FOR UPDATE;

    IF NOT FOUND OR v_device.device_kind <> 'OFFLINE_VAULT'
       OR v_device.status <> 'ACTIVE' OR v_device.lease_expires_at <= now() THEN
        RAISE EXCEPTION 'gateway settler device is not eligible'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT gs.device_id, gs.actor_id, gs.queued_head_hash, gs.status
    INTO v_settler
    FROM atago.tenant_gateway_settlers gs
    WHERE gs.tenant_id = p_tenant_id
    FOR UPDATE;

    IF NOT FOUND OR v_settler.status <> 'ACTIVE'
       OR v_settler.device_id <> p_device_id
       OR v_settler.actor_id <> p_actor_id THEN
        RAISE EXCEPTION 'gateway settler binding changed or is not ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT i.external_ref, i.status, i.settled_event_id, i.needs_review
    INTO v_intent
    FROM atago.digital_payment_intents i
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment intent not found'
            USING ERRCODE = 'P0002';
    END IF;

    PERFORM 1
    FROM atago.payment_webhook_deliveries d
    WHERE d.tenant_id = p_tenant_id
      AND d.provider_code = p_provider_code
      AND d.delivery_key = p_delivery_key
    FOR UPDATE;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'payment webhook delivery record not found'
            USING ERRCODE = 'P0002';
    END IF;

    IF v_intent.settled_event_id IS NOT NULL THEN
        UPDATE atago.payment_webhook_deliveries d
        SET processing_status = 'ALREADY_SETTLED'
        WHERE d.tenant_id = p_tenant_id
          AND d.provider_code = p_provider_code
          AND d.delivery_key = p_delivery_key;

        RETURN QUERY SELECT
            true, v_intent.status, v_intent.settled_event_id, v_intent.needs_review,
            clock_timestamp();
        RETURN;
    END IF;

    SELECT a.status
    INTO v_actor_status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
      AND a.actor_id = p_actor_id;

    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'gateway settler actor is not ACTIVE'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT EXISTS (
        SELECT 1
        FROM atago.sync_inbox si
        WHERE si.tenant_id = p_tenant_id
          AND si.device_id = p_device_id
          AND si.processed_at IS NULL
    ) INTO v_has_settler_queue;

    IF v_has_settler_queue AND v_settler.queued_head_hash IS NOT NULL THEN
        v_eff_prev_hash := v_settler.queued_head_hash;
    ELSE
        v_eff_prev_hash := v_device.device_head_hash;
    END IF;

    IF v_eff_prev_hash IS DISTINCT FROM p_expected_prev_hash THEN
        RAISE EXCEPTION 'concurrent gateway settler device head mismatch'
            USING ERRCODE = '23505';
    END IF;

    IF EXISTS (SELECT 1 FROM atago.sync_inbox si WHERE si.tenant_id = p_tenant_id AND si.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.append_only_ledger al WHERE al.tenant_id = p_tenant_id AND al.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.pending_causal_events pc WHERE pc.tenant_id = p_tenant_id AND pc.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.quarantined_deltas qd WHERE qd.tenant_id = p_tenant_id AND qd.event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.inbox_rejections ir WHERE ir.tenant_id = p_tenant_id AND ir.event_id = p_event_id) THEN
        RAISE EXCEPTION 'event_id already exists in tenant'
            USING ERRCODE = '23505';
    END IF;

    -- Verifikasi ulang anti-TOCTOU untuk aturan pencocokan E-253..E-255 tepat sebelum commit.
    SELECT count(*), COALESCE(min(l.amount_minor), 0)
    INTO v_leg_count, v_leg_amount
    FROM atago.sale_payment_legs l
    WHERE l.tenant_id = p_tenant_id
      AND l.method_code = 'DIGITAL_CLEARING'
      AND l.status = 'ACTIVE'
      AND l.external_ref = v_intent.external_ref;

    IF p_settlement_mode = 'CLEARING_SETTLEMENT' THEN
        IF v_leg_count <> 1 OR v_leg_amount <> p_gross_minor THEN
            RAISE EXCEPTION 'sale_payment_legs state changed before settler commit'
                USING ERRCODE = '40001';
        END IF;
        v_final_status := 'SETTLED';
        v_needs_review := false;
    ELSE
        SELECT EXISTS (
            SELECT 1
            FROM atago.sync_inbox si
            WHERE si.tenant_id = p_tenant_id
              AND si.processed_at IS NULL
        ) INTO v_has_unprocessed;

        SELECT COALESCE(max(al.seq), 0)
        INTO v_max_ledger_seq
        FROM atago.append_only_ledger al
        WHERE al.tenant_id = p_tenant_id;

        SELECT COALESCE(po.last_ledger_seq, 0)
        INTO v_proj_seq
        FROM atago.projection_offsets po
        WHERE po.tenant_id = p_tenant_id
          AND po.projector_name = 'pos_m1_catalog';

        IF NOT FOUND THEN
            v_proj_seq := 0;
        END IF;

        IF v_leg_count <> 0 OR v_intent.status NOT IN ('CANCELLED', 'EXPIRED')
           OR v_has_unprocessed OR v_max_ledger_seq > v_proj_seq THEN
            RAISE EXCEPTION 'orphan settlement preconditions changed before settler commit'
                USING ERRCODE = '40001';
        END IF;
        v_final_status := 'ORPHAN_OVERPAID';
        v_needs_review := true;
    END IF;

    INSERT INTO atago.sync_inbox (
        tenant_id, event_id, device_id, device_prev_hash, occurred_at_us,
        payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519,
        approver_actor_id, sig_approver_ed25519
    ) VALUES (
        p_tenant_id, p_event_id, p_device_id, p_expected_prev_hash, p_occurred_at_us,
        p_payload, p_sig_ed25519, p_sig_mldsa65, p_sig_actor_ed25519,
        NULL, NULL
    );

    UPDATE atago.tenant_gateway_settlers gs
    SET queued_head_hash = p_new_queued_head_hash,
        updated_at       = now()
    WHERE gs.tenant_id = p_tenant_id;

    UPDATE atago.digital_payment_intents i
    SET status           = v_final_status,
        paid_at_us       = COALESCE(i.paid_at_us, p_observed_at_us),
        settled_event_id = p_event_id,
        needs_review     = v_needs_review,
        hold_reason      = NULL
    WHERE i.tenant_id = p_tenant_id
      AND i.intent_id = p_intent_id;

    UPDATE atago.payment_webhook_deliveries d
    SET processing_status = 'SETTLED_ENQUEUED'
    WHERE d.tenant_id = p_tenant_id
      AND d.provider_code = p_provider_code
      AND d.delivery_key = p_delivery_key;

    RETURN QUERY SELECT
        false, v_final_status, p_event_id, v_needs_review, clock_timestamp();
END;
$$;

ALTER FUNCTION atago.dp_settler_commit_event(
    uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea,
    bytea, bytea, bytea, text, bigint, bigint
) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.dp_settler_commit_event(
    uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea,
    bytea, bytea, bytea, text, bigint, bigint
) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.dp_settler_commit_event(
    uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea,
    bytea, bytea, bytea, text, bigint, bigint
) TO atago_auth_user;
