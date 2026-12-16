SET ROLE atago_migrator;

-- Fase 12B-4 delta-1 (ADR-0170; RFC 12B-4 §5.4, §6.2, §7.3; errata E-250, E-257, E-259, Q2-2a).
-- 4 tabel PPOB Non-Custodial (FORCE RLS, REVOKE ALL kasir/API/PUBLIC, Zero-HPP) + 8 RPC
-- SECURITY DEFINER terbatas peran (milik atago_rls_resolver) agar 0052 final tanpa migrasi 0053.

CREATE TABLE atago.tenant_ppob_profiles (
    tenant_id uuid NOT NULL,
    profile_id uuid NOT NULL CHECK (profile_id <> '00000000-0000-0000-0000-000000000000'),
    location_id uuid NULL CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    routing_mode text NOT NULL CHECK (routing_mode IN ('PLATFORM_SUB_ACCOUNT', 'TENANT_OWNED_CREDENTIALS')),
    biller_provider_code text NOT NULL CHECK (biller_provider_code ~ '^[a-z0-9_]{1,32}$'),
    provider_sub_agent_id text NULL CHECK (octet_length(provider_sub_agent_id) BETWEEN 1 AND 128 AND provider_sub_agent_id !~ '[[:cntrl:]]'),
    topup_va_display text NULL CHECK (octet_length(topup_va_display) BETWEEN 1 AND 64 AND topup_va_display !~ '[[:cntrl:]]'),
    lifecycle_status text NOT NULL CHECK (lifecycle_status IN ('PENDING_KYC', 'ACTIVE', 'DRAINING_ONLY', 'SUSPENDED')),
    encrypted_credentials_blob bytea NULL CHECK (octet_length(encrypted_credentials_blob) BETWEEN 1 AND 8192),
    PRIMARY KEY (tenant_id, profile_id),
    CONSTRAINT chk_ppob_profiles_platform_no_blob CHECK (routing_mode <> 'PLATFORM_SUB_ACCOUNT' OR encrypted_credentials_blob IS NULL)
);

CREATE TABLE atago.ppob_provider_sku_map (
    tenant_id uuid NOT NULL,
    product_code text NOT NULL CHECK (product_code ~ '^[A-Z0-9_-]{1,32}$'),
    product_kind text NOT NULL CHECK (product_kind IN ('PREPAID', 'POSTPAID')),
    biller_provider_code text NOT NULL CHECK (biller_provider_code ~ '^[a-z0-9_]{1,32}$'),
    vendor_sku_code text NOT NULL CHECK (octet_length(vendor_sku_code) BETWEEN 1 AND 64 AND btrim(vendor_sku_code) <> '' AND vendor_sku_code !~ '[[:cntrl:]]'),
    latest_biller_cost_minor bigint NOT NULL CHECK (latest_biller_cost_minor >= 1),
    sell_price_minor bigint NULL CHECK (sell_price_minor >= 1),
    customer_admin_minor bigint NOT NULL DEFAULT 0 CHECK (customer_admin_minor >= 0),
    is_active boolean NOT NULL DEFAULT true,
    PRIMARY KEY (tenant_id, product_code, biller_provider_code),
    CONSTRAINT chk_ppob_sku_prepaid_price CHECK (product_kind <> 'PREPAID' OR (sell_price_minor IS NOT NULL AND customer_admin_minor < sell_price_minor))
);

CREATE TABLE atago.ppob_intents (
    tenant_id uuid NOT NULL,
    intent_id uuid NOT NULL CHECK (intent_id <> '00000000-0000-0000-0000-000000000000'),
    profile_id uuid NOT NULL,
    location_id uuid NOT NULL CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    biller_provider_code text NOT NULL CHECK (biller_provider_code ~ '^[a-z0-9_]{1,32}$'),
    provider_sub_agent_id text NULL CHECK (octet_length(provider_sub_agent_id) BETWEEN 1 AND 128 AND provider_sub_agent_id !~ '[[:cntrl:]]'),
    external_ref text NOT NULL CHECK (octet_length(external_ref) BETWEEN 1 AND 64 AND btrim(external_ref) <> '' AND external_ref !~ '[[:cntrl:]]'),
    product_code text NOT NULL CHECK (product_code ~ '^[A-Z0-9_-]{1,32}$'),
    product_kind text NOT NULL CHECK (product_kind IN ('PREPAID', 'POSTPAID')),
    customer_target_masked text NOT NULL CHECK (octet_length(customer_target_masked) BETWEEN 1 AND 64 AND btrim(customer_target_masked) <> '' AND customer_target_masked !~ '[[:cntrl:]]'),
    target_hash bytea NOT NULL CHECK (octet_length(target_hash) = 32 AND target_hash <> pg_catalog.decode(pg_catalog.repeat('00', 32), 'hex')),
    bill_amount_minor bigint NOT NULL CHECK (bill_amount_minor >= 0),
    customer_admin_minor bigint NOT NULL CHECK (customer_admin_minor >= 0),
    sell_price_minor bigint NOT NULL CHECK (sell_price_minor >= 1),
    quoted_biller_cost_minor bigint NOT NULL CHECK (quoted_biller_cost_minor >= 1),
    inquiry_ref text NULL CHECK (octet_length(inquiry_ref) BETWEEN 1 AND 64 AND btrim(inquiry_ref) <> '' AND inquiry_ref !~ '[[:cntrl:]]'),
    biller_status text NOT NULL CHECK (biller_status IN ('PENDING', 'SUCCESS', 'FAILED', 'NEEDS_REFUND')),
    serial_or_token text NULL CHECK (octet_length(serial_or_token) BETWEEN 1 AND 128 AND serial_or_token !~ '[[:cntrl:]]'),
    expires_at_us bigint NOT NULL CHECK (expires_at_us >= 0),
    settled_event_id uuid NULL CHECK (settled_event_id <> '00000000-0000-0000-0000-000000000000'),
    needs_review boolean NOT NULL DEFAULT false,
    hold_reason text NULL CHECK (hold_reason IS NULL OR hold_reason IN ('PENDING_SALE', 'PROJECTOR_LAG', 'COST_EXCEEDS_SELL')),
    PRIMARY KEY (tenant_id, intent_id),
    CONSTRAINT uq_ppob_intents_tenant_external_ref UNIQUE (tenant_id, external_ref),
    FOREIGN KEY (tenant_id, profile_id) REFERENCES atago.tenant_ppob_profiles (tenant_id, profile_id),
    CONSTRAINT chk_ppob_intents_price_split CHECK (customer_admin_minor < sell_price_minor AND sell_price_minor = bill_amount_minor + customer_admin_minor),
    CONSTRAINT chk_ppob_intents_postpaid_inquiry CHECK (product_kind <> 'POSTPAID' OR inquiry_ref IS NOT NULL),
    CONSTRAINT chk_ppob_intents_hold_review CHECK (hold_reason IS NULL OR needs_review)
);
CREATE INDEX idx_ppob_intents_provider_ref ON atago.ppob_intents (biller_provider_code, external_ref);

CREATE TABLE atago.ppob_transactions (
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL CHECK (event_id <> '00000000-0000-0000-0000-000000000000'),
    intent_id uuid NOT NULL CHECK (intent_id <> '00000000-0000-0000-0000-000000000000'),
    location_id uuid NOT NULL CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    product_code text NULL CHECK (product_code ~ '^[A-Z0-9_-]{1,32}$'),
    product_kind text NULL CHECK (product_kind IN ('PREPAID', 'POSTPAID')),
    sell_price_minor bigint NULL CHECK (sell_price_minor >= 1),
    biller_cost_minor bigint NULL CHECK (biller_cost_minor >= 1),
    biller_status text NOT NULL CHECK (biller_status IN ('PENDING', 'SUCCESS', 'FAILED', 'NEEDS_REFUND')),
    settled_event_id uuid NULL CHECK (settled_event_id <> '00000000-0000-0000-0000-000000000000' AND settled_event_id <> event_id),
    refunded_by_event_id uuid NULL CHECK (refunded_by_event_id <> '00000000-0000-0000-0000-000000000000' AND refunded_by_event_id <> event_id),
    occurred_at_us bigint NOT NULL CHECK (occurred_at_us >= 0),
    needs_review boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_ppob_tx_complete_unless_review CHECK (needs_review OR (product_code IS NOT NULL AND product_kind IS NOT NULL AND sell_price_minor IS NOT NULL)),
    CONSTRAINT chk_ppob_tx_settled_cost CHECK (settled_event_id IS NULL OR biller_cost_minor IS NOT NULL),
    CONSTRAINT chk_ppob_tx_double_terminal_review CHECK (settled_event_id IS NULL OR refunded_by_event_id IS NULL OR needs_review)
);
CREATE INDEX idx_ppob_transactions_intent ON atago.ppob_transactions (tenant_id, intent_id);
CREATE INDEX idx_ppob_transactions_loc_time ON atago.ppob_transactions (tenant_id, occurred_at_us, location_id);

CREATE FUNCTION atago.guard_ppob_transactions_mutation() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN RAISE EXCEPTION 'ppob_transactions forbids DELETE' USING ERRCODE = '42501'; END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.intent_id IS DISTINCT FROM OLD.intent_id OR NEW.location_id IS DISTINCT FROM OLD.location_id
       OR NEW.occurred_at_us IS DISTINCT FROM OLD.occurred_at_us THEN
        RAISE EXCEPTION 'ppob_transactions immutable columns cannot be modified' USING ERRCODE = '42501';
    END IF;
    IF OLD.needs_review AND NOT NEW.needs_review THEN
        RAISE EXCEPTION 'ppob_transactions needs_review cannot be cleared' USING ERRCODE = '42501';
    END IF;
    IF (OLD.settled_event_id IS NOT NULL AND NEW.settled_event_id IS DISTINCT FROM OLD.settled_event_id)
       OR (OLD.refunded_by_event_id IS NOT NULL AND NEW.refunded_by_event_id IS DISTINCT FROM OLD.refunded_by_event_id) THEN
        RAISE EXCEPTION 'ppob_transactions terminal event links are immutable' USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION atago.guard_ppob_transactions_mutation() FROM PUBLIC;
CREATE TRIGGER trg_ppob_transactions_guard BEFORE UPDATE OR DELETE ON atago.ppob_transactions FOR EACH ROW EXECUTE FUNCTION atago.guard_ppob_transactions_mutation();

CREATE FUNCTION atago.require_active_ppob_profile() RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
DECLARE v_status text;
BEGIN
    SELECT p.lifecycle_status INTO v_status FROM atago.tenant_ppob_profiles p WHERE p.tenant_id = NEW.tenant_id AND p.profile_id = NEW.profile_id;
    IF FOUND AND v_status <> 'ACTIVE' THEN RAISE EXCEPTION 'ppob_intents requires an ACTIVE PPOB profile' USING ERRCODE = '23514'; END IF;
    RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION atago.require_active_ppob_profile() FROM PUBLIC;
CREATE TRIGGER trg_ppob_intents_active_profile BEFORE INSERT ON atago.ppob_intents FOR EACH ROW EXECUTE FUNCTION atago.require_active_ppob_profile();

ALTER TABLE atago.tenant_ppob_profiles ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.ppob_provider_sku_map ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.ppob_intents ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.ppob_transactions ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.tenant_ppob_profiles FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.ppob_provider_sku_map FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.ppob_intents FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.ppob_transactions FOR ALL USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());

GRANT SELECT (tenant_id, profile_id, location_id, routing_mode, biller_provider_code, provider_sub_agent_id, topup_va_display, lifecycle_status)
    ON atago.tenant_ppob_profiles TO atago_owner_reader, atago_auditor;
GRANT SELECT ON atago.ppob_provider_sku_map, atago.ppob_intents, atago.ppob_transactions TO atago_owner_reader, atago_auditor;
GRANT SELECT, INSERT ON atago.ppob_transactions TO atago_projector;
GRANT UPDATE (product_code, product_kind, sell_price_minor, biller_cost_minor, biller_status, settled_event_id, refunded_by_event_id, needs_review) ON atago.ppob_transactions TO atago_projector;
REVOKE ALL ON atago.tenant_ppob_profiles, atago.ppob_provider_sku_map, atago.ppob_intents, atago.ppob_transactions FROM atago_cashier_reader, atago_api_user, PUBLIC;
REVOKE ALL ON atago.tenant_ppob_profiles, atago.ppob_provider_sku_map, atago.ppob_intents FROM atago_projector;
GRANT SELECT, INSERT, UPDATE ON atago.tenant_ppob_profiles, atago.ppob_provider_sku_map, atago.ppob_intents TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id, intent_id, location_id, product_code, sell_price_minor, biller_status, settled_event_id, refunded_by_event_id, occurred_at_us) ON atago.ppob_transactions TO atago_rls_resolver;

RESET ROLE;

-- Pembantu internal (tidak diberi EXECUTE ke peran mana pun; dipanggil dari RPC milik atago_rls_resolver).
CREATE OR REPLACE FUNCTION atago.ppob_internal_require_session(p_tenant_id uuid, p_require_owner boolean) RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, atago AS $$
DECLARE v_sess_tenant uuid;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN RAISE EXCEPTION 'tenant does not match active session' USING ERRCODE = '42501'; END IF;
    IF p_require_owner THEN
        SELECT s.tenant_id INTO v_sess_tenant FROM atago.current_lane_b_session() s;
        IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501'; END IF;
    ELSE
        SELECT s.tenant_id INTO v_sess_tenant FROM atago.current_api_session() s;
        IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN RAISE EXCEPTION 'active API session required' USING ERRCODE = '42501'; END IF;
    END IF;
END;
$$;
ALTER FUNCTION atago.ppob_internal_require_session(uuid, boolean) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_internal_require_session(uuid, boolean) FROM PUBLIC;

-- RPC 1 (Owner Jalur B): upsert profil PPOB non-custodial (E-250, E-257).
CREATE OR REPLACE FUNCTION atago.ppob_lane_b_upsert_profile(
    p_tenant_id uuid, p_profile_id uuid, p_location_id uuid, p_routing_mode text,
    p_biller_provider_code text, p_provider_sub_agent_id text, p_topup_va_display text,
    p_lifecycle_status text, p_encrypted_credentials_blob bytea DEFAULT NULL
) RETURNS TABLE (
    tenant_id uuid, profile_id uuid, location_id uuid, routing_mode text,
    biller_provider_code text, provider_sub_agent_id text, topup_va_display text, lifecycle_status text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_existing record;
BEGIN
    IF p_tenant_id IS NULL OR p_profile_id IS NULL OR p_routing_mode IS NULL OR p_biller_provider_code IS NULL OR p_lifecycle_status IS NULL THEN
        RAISE EXCEPTION 'ppob profile required arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, true);
    IF p_routing_mode <> 'PLATFORM_SUB_ACCOUNT' OR p_encrypted_credentials_blob IS NOT NULL THEN
        RAISE EXCEPTION 'TENANT_OWNED_CREDENTIALS is not supported in Fase 12B-4' USING ERRCODE = 'P0001';
    END IF;
    IF p_provider_sub_agent_id IS NULL OR btrim(p_provider_sub_agent_id) = '' OR octet_length(p_provider_sub_agent_id) > 128 OR p_provider_sub_agent_id ~ '[[:cntrl:]]'
       OR p_topup_va_display IS NULL OR btrim(p_topup_va_display) = '' OR octet_length(p_topup_va_display) > 64 OR p_topup_va_display ~ '[[:cntrl:]]' THEN
        RAISE EXCEPTION 'ppob sub-agent or topup_va_display is invalid' USING ERRCODE = 'P0001';
    END IF;
    SELECT p.biller_provider_code, p.routing_mode INTO v_existing FROM atago.tenant_ppob_profiles p WHERE p.tenant_id = p_tenant_id AND p.profile_id = p_profile_id FOR UPDATE;
    IF FOUND THEN
        IF v_existing.biller_provider_code <> p_biller_provider_code OR v_existing.routing_mode <> p_routing_mode THEN
            RAISE EXCEPTION 'biller_provider_code and routing_mode of an existing PPOB profile are immutable' USING ERRCODE = 'P0001';
        END IF;
        UPDATE atago.tenant_ppob_profiles SET location_id = p_location_id, provider_sub_agent_id = p_provider_sub_agent_id,
            topup_va_display = p_topup_va_display, lifecycle_status = p_lifecycle_status WHERE tenant_id = p_tenant_id AND profile_id = p_profile_id;
    ELSE
        INSERT INTO atago.tenant_ppob_profiles VALUES (p_tenant_id, p_profile_id, p_location_id, p_routing_mode,
            p_biller_provider_code, p_provider_sub_agent_id, p_topup_va_display, p_lifecycle_status, NULL);
    END IF;
    RETURN QUERY SELECT p.tenant_id, p.profile_id, p.location_id, p.routing_mode, p.biller_provider_code, p.provider_sub_agent_id, p.topup_va_display, p.lifecycle_status
    FROM atago.tenant_ppob_profiles p WHERE p.tenant_id = p_tenant_id AND p.profile_id = p_profile_id;
END;
$$;
ALTER FUNCTION atago.ppob_lane_b_upsert_profile(uuid, uuid, uuid, text, text, text, text, text, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_lane_b_upsert_profile(uuid, uuid, uuid, text, text, text, text, text, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_lane_b_upsert_profile(uuid, uuid, uuid, text, text, text, text, text, bytea) TO atago_auth_user;

-- RPC 2 (Owner Jalur B): upsert peta SKU kanonik <-> vendor & harga otoritatif Owner (Q2-2a).
CREATE OR REPLACE FUNCTION atago.ppob_lane_b_upsert_sku_map(
    p_tenant_id uuid, p_product_code text, p_product_kind text, p_biller_provider_code text,
    p_vendor_sku_code text, p_latest_biller_cost_minor bigint, p_sell_price_minor bigint,
    p_customer_admin_minor bigint, p_is_active boolean
) RETURNS TABLE (
    tenant_id uuid, product_code text, product_kind text, biller_provider_code text,
    vendor_sku_code text, latest_biller_cost_minor bigint, sell_price_minor bigint, customer_admin_minor bigint, is_active boolean
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
BEGIN
    IF p_tenant_id IS NULL OR p_product_code IS NULL OR p_product_kind IS NULL OR p_biller_provider_code IS NULL
       OR p_vendor_sku_code IS NULL OR p_latest_biller_cost_minor IS NULL OR p_customer_admin_minor IS NULL OR p_is_active IS NULL THEN
        RAISE EXCEPTION 'ppob sku map required arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, true);
    INSERT INTO atago.ppob_provider_sku_map VALUES (p_tenant_id, p_product_code, p_product_kind, p_biller_provider_code,
        p_vendor_sku_code, p_latest_biller_cost_minor, p_sell_price_minor, p_customer_admin_minor, p_is_active)
    ON CONFLICT (tenant_id, product_code, biller_provider_code) DO UPDATE SET
        product_kind = EXCLUDED.product_kind, vendor_sku_code = EXCLUDED.vendor_sku_code, latest_biller_cost_minor = EXCLUDED.latest_biller_cost_minor,
        sell_price_minor = EXCLUDED.sell_price_minor, customer_admin_minor = EXCLUDED.customer_admin_minor, is_active = EXCLUDED.is_active;
    RETURN QUERY SELECT m.tenant_id, m.product_code, m.product_kind, m.biller_provider_code, m.vendor_sku_code,
        m.latest_biller_cost_minor, m.sell_price_minor, m.customer_admin_minor, m.is_active
    FROM atago.ppob_provider_sku_map m WHERE m.tenant_id = p_tenant_id AND m.product_code = p_product_code AND m.biller_provider_code = p_biller_provider_code;
END;
$$;
ALTER FUNCTION atago.ppob_lane_b_upsert_sku_map(uuid, text, text, text, text, bigint, bigint, bigint, boolean) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_lane_b_upsert_sku_map(uuid, text, text, text, text, bigint, bigint, bigint, boolean) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_lane_b_upsert_sku_map(uuid, text, text, text, text, bigint, bigint, bigint, boolean) TO atago_auth_user;

-- RPC 3 (Perangkat API): siapkan intent PPOB + pagar below-cost PREPAID tanpa membocorkan modal.
CREATE OR REPLACE FUNCTION atago.ppob_api_prepare_intent(
    p_tenant_id uuid, p_intent_id uuid, p_profile_id uuid, p_location_id uuid, p_product_code text, p_product_kind text
) RETURNS TABLE (
    already_exists boolean, biller_provider_code text, provider_sub_agent_id text, vendor_sku_code text, external_ref text,
    customer_target_masked text, bill_amount_minor bigint, customer_admin_minor bigint, sell_price_minor bigint, inquiry_ref text,
    biller_status text, serial_or_token text, expires_at_us bigint, settled_event_id uuid, needs_review boolean, hold_reason text, server_now_us bigint
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_intent record; v_profile record; v_sku record; v_now_us bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_profile_id IS NULL OR p_location_id IS NULL OR p_product_code IS NULL OR p_product_kind IS NULL THEN
        RAISE EXCEPTION 'prepare ppob intent arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, false);
    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    SELECT i.* INTO v_intent FROM atago.ppob_intents i WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id;
    IF FOUND THEN
        IF v_intent.profile_id <> p_profile_id OR v_intent.location_id <> p_location_id OR v_intent.product_code <> p_product_code OR v_intent.product_kind <> p_product_kind THEN
            RAISE EXCEPTION 'ppob intent_id already exists with different parameters' USING ERRCODE = '23505';
        END IF;
    RETURN QUERY SELECT true, v_intent.biller_provider_code, v_intent.provider_sub_agent_id, NULL::text, v_intent.external_ref, v_intent.customer_target_masked, v_intent.bill_amount_minor, v_intent.customer_admin_minor, v_intent.sell_price_minor, v_intent.inquiry_ref, v_intent.biller_status, v_intent.serial_or_token, v_intent.expires_at_us, v_intent.settled_event_id, v_intent.needs_review, v_intent.hold_reason, v_now_us;
    RETURN;
    END IF;
    SELECT p.* INTO v_profile FROM atago.tenant_ppob_profiles p WHERE p.tenant_id = p_tenant_id AND p.profile_id = p_profile_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob profile not found' USING ERRCODE = 'P0002'; END IF;
    IF v_profile.routing_mode <> 'PLATFORM_SUB_ACCOUNT' THEN RAISE EXCEPTION 'TENANT_OWNED_CREDENTIALS is not supported' USING ERRCODE = 'P0001'; END IF;
    IF v_profile.lifecycle_status <> 'ACTIVE' THEN RAISE EXCEPTION 'ppob profile is not ACTIVE' USING ERRCODE = 'P0001'; END IF;
    IF v_profile.location_id IS NOT NULL AND v_profile.location_id IS DISTINCT FROM p_location_id THEN RAISE EXCEPTION 'ppob profile is bound to a different location' USING ERRCODE = 'P0001'; END IF;
    SELECT m.* INTO v_sku FROM atago.ppob_provider_sku_map m
    WHERE m.tenant_id = p_tenant_id AND m.product_code = p_product_code AND m.biller_provider_code = v_profile.biller_provider_code;
    IF NOT FOUND OR NOT v_sku.is_active OR v_sku.product_kind <> p_product_kind THEN RAISE EXCEPTION 'ppob product sku is not active or kind mismatch' USING ERRCODE = 'P0002'; END IF;
    IF p_product_kind = 'PREPAID' AND (v_sku.sell_price_minor IS NULL OR v_sku.latest_biller_cost_minor > v_sku.sell_price_minor) THEN RAISE EXCEPTION 'below_cost_guard' USING ERRCODE = 'P0001'; END IF;
    RETURN QUERY SELECT false, v_profile.biller_provider_code, v_profile.provider_sub_agent_id, v_sku.vendor_sku_code, NULL::text, NULL::text,
        CASE WHEN p_product_kind = 'PREPAID' THEN v_sku.sell_price_minor - v_sku.customer_admin_minor ELSE NULL::bigint END,
        v_sku.customer_admin_minor, v_sku.sell_price_minor, NULL::text, NULL::text, NULL::text, NULL::bigint, NULL::uuid, false, NULL::text, v_now_us;
END;
$$;
ALTER FUNCTION atago.ppob_api_prepare_intent(uuid, uuid, uuid, uuid, text, text) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_api_prepare_intent(uuid, uuid, uuid, uuid, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_api_prepare_intent(uuid, uuid, uuid, uuid, text, text) TO atago_api_user;

-- RPC 4 (Perangkat API): simpan intent PPOB (penegakan below-cost keras; 0% HPP pada balasan).
CREATE OR REPLACE FUNCTION atago.ppob_api_persist_intent(
    p_tenant_id uuid, p_intent_id uuid, p_profile_id uuid, p_location_id uuid, p_biller_provider_code text,
    p_provider_sub_agent_id text, p_external_ref text, p_product_code text, p_product_kind text,
    p_customer_target_masked text, p_target_hash bytea, p_bill_amount_minor bigint, p_customer_admin_minor bigint,
    p_sell_price_minor bigint, p_quoted_biller_cost_minor bigint, p_inquiry_ref text, p_expires_at_us bigint
) RETURNS TABLE (
    intent_id uuid, profile_id uuid, location_id uuid, biller_provider_code text, external_ref text, product_code text,
    product_kind text, customer_target_masked text, bill_amount_minor bigint, customer_admin_minor bigint, sell_price_minor bigint,
    inquiry_ref text, biller_status text, serial_or_token text, expires_at_us bigint, settled_event_id uuid, needs_review boolean, hold_reason text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_row record; v_sku_cost bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_profile_id IS NULL OR p_location_id IS NULL OR p_biller_provider_code IS NULL
       OR p_external_ref IS NULL OR p_product_code IS NULL OR p_product_kind IS NULL OR p_customer_target_masked IS NULL OR p_target_hash IS NULL
       OR p_bill_amount_minor IS NULL OR p_customer_admin_minor IS NULL OR p_sell_price_minor IS NULL OR p_expires_at_us IS NULL THEN
        RAISE EXCEPTION 'persist ppob intent arguments must not be null' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, false);
    SELECT m.latest_biller_cost_minor INTO v_sku_cost FROM atago.ppob_provider_sku_map m
    WHERE m.tenant_id = p_tenant_id AND m.product_code = p_product_code AND m.biller_provider_code = p_biller_provider_code AND m.is_active;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob product sku not found or inactive' USING ERRCODE = 'P0002'; END IF;
    v_sku_cost := COALESCE(p_quoted_biller_cost_minor, v_sku_cost);
    IF v_sku_cost < 1 OR v_sku_cost > p_sell_price_minor THEN RAISE EXCEPTION 'below_cost_guard' USING ERRCODE = 'P0001'; END IF;
    INSERT INTO atago.ppob_intents (tenant_id, intent_id, profile_id, location_id, biller_provider_code, provider_sub_agent_id, external_ref, product_code, product_kind, customer_target_masked, target_hash, bill_amount_minor, customer_admin_minor, sell_price_minor, quoted_biller_cost_minor, inquiry_ref, biller_status, expires_at_us)
    VALUES (p_tenant_id, p_intent_id, p_profile_id, p_location_id, p_biller_provider_code, p_provider_sub_agent_id, p_external_ref, p_product_code, p_product_kind, p_customer_target_masked, p_target_hash, p_bill_amount_minor, p_customer_admin_minor, p_sell_price_minor, v_sku_cost, p_inquiry_ref, 'PENDING', p_expires_at_us)
    ON CONFLICT (tenant_id, intent_id) DO NOTHING;
    SELECT i.* INTO v_row FROM atago.ppob_intents i WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id;
    IF NOT FOUND OR v_row.profile_id <> p_profile_id OR v_row.location_id <> p_location_id OR v_row.product_code <> p_product_code OR v_row.sell_price_minor <> p_sell_price_minor THEN
        RAISE EXCEPTION 'ppob intent_id conflict with different parameters' USING ERRCODE = '23505';
    END IF;
    RETURN QUERY SELECT v_row.intent_id, v_row.profile_id, v_row.location_id, v_row.biller_provider_code, v_row.external_ref, v_row.product_code, v_row.product_kind, v_row.customer_target_masked, v_row.bill_amount_minor, v_row.customer_admin_minor, v_row.sell_price_minor, v_row.inquiry_ref, v_row.biller_status, v_row.serial_or_token, v_row.expires_at_us, v_row.settled_event_id, v_row.needs_review, v_row.hold_reason;
END;
$$;
ALTER FUNCTION atago.ppob_api_persist_intent(uuid, uuid, uuid, uuid, text, text, text, text, text, text, bytea, bigint, bigint, bigint, bigint, text, bigint) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_api_persist_intent(uuid, uuid, uuid, uuid, text, text, text, text, text, text, bytea, bigint, bigint, bigint, bigint, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_api_persist_intent(uuid, uuid, uuid, uuid, text, text, text, text, text, text, bytea, bigint, bigint, bigint, bigint, text, bigint) TO atago_api_user;

-- RPC 5 (Perangkat API): baca intent PPOB + bendera below_cost_blocked (0% HPP bocor ke POS).
CREATE OR REPLACE FUNCTION atago.ppob_api_get_intent(p_tenant_id uuid, p_intent_id uuid)
RETURNS TABLE (
    intent_id uuid, profile_id uuid, location_id uuid, biller_provider_code text, provider_sub_agent_id text,
    profile_lifecycle text, external_ref text, product_code text, product_kind text, vendor_sku_code text,
    customer_target_masked text, bill_amount_minor bigint, customer_admin_minor bigint, sell_price_minor bigint,
    inquiry_ref text, biller_status text, serial_or_token text, expires_at_us bigint, settled_event_id uuid,
    below_cost_blocked boolean, needs_review boolean, hold_reason text, server_now_us bigint
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_now_us bigint;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL THEN RAISE EXCEPTION 'get ppob intent arguments must not be null' USING ERRCODE = 'P0001'; END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, false);
    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    RETURN QUERY SELECT i.intent_id, i.profile_id, i.location_id, i.biller_provider_code,
        COALESCE(i.provider_sub_agent_id, p.provider_sub_agent_id), p.lifecycle_status, i.external_ref, i.product_code,
        i.product_kind, m.vendor_sku_code, i.customer_target_masked, i.bill_amount_minor, i.customer_admin_minor,
        i.sell_price_minor, i.inquiry_ref, i.biller_status, i.serial_or_token, i.expires_at_us, i.settled_event_id,
        (i.quoted_biller_cost_minor > i.sell_price_minor OR (m.latest_biller_cost_minor IS NOT NULL AND i.product_kind = 'PREPAID' AND m.latest_biller_cost_minor > i.sell_price_minor)),
        i.needs_review, i.hold_reason, v_now_us
    FROM atago.ppob_intents i
    JOIN atago.tenant_ppob_profiles p ON p.tenant_id = i.tenant_id AND p.profile_id = i.profile_id
    LEFT JOIN atago.ppob_provider_sku_map m ON m.tenant_id = i.tenant_id AND m.product_code = i.product_code AND m.biller_provider_code = i.biller_provider_code
    WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob intent not found' USING ERRCODE = 'P0002'; END IF;
END;
$$;
ALTER FUNCTION atago.ppob_api_get_intent(uuid, uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_api_get_intent(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_api_get_intent(uuid, uuid) TO atago_api_user;

-- RPC 6 (Webhook auth): resolusi unik (biller_provider_code, external_ref, provider_sub_agent_id).
CREATE OR REPLACE FUNCTION atago.ppob_resolve_intent_by_external_ref(
    p_biller_provider_code text, p_external_ref text, p_provider_sub_agent_id text DEFAULT NULL
) RETURNS TABLE (
    tenant_id uuid, intent_id uuid, profile_id uuid, location_id uuid, product_code text, sell_price_minor bigint, biller_status text, profile_lifecycle text
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_count integer;
BEGIN
    IF p_biller_provider_code IS NULL OR p_external_ref IS NULL THEN RAISE EXCEPTION 'resolve ppob intent arguments must not be null' USING ERRCODE = 'P0001'; END IF;
    SELECT count(*) INTO v_count FROM atago.ppob_intents i
    WHERE i.biller_provider_code = p_biller_provider_code AND i.external_ref = p_external_ref
      AND (p_provider_sub_agent_id IS NULL OR i.provider_sub_agent_id IS NOT DISTINCT FROM p_provider_sub_agent_id);
    IF v_count = 0 THEN RAISE EXCEPTION 'ppob intent not found for external_ref' USING ERRCODE = 'P0002'; END IF;
    IF v_count > 1 THEN RAISE EXCEPTION 'ambiguous ppob external_ref across tenants' USING ERRCODE = '23505'; END IF;
    RETURN QUERY SELECT i.tenant_id, i.intent_id, i.profile_id, i.location_id, i.product_code, i.sell_price_minor, i.biller_status, p.lifecycle_status
    FROM atago.ppob_intents i JOIN atago.tenant_ppob_profiles p ON p.tenant_id = i.tenant_id AND p.profile_id = i.profile_id
    WHERE i.biller_provider_code = p_biller_provider_code AND i.external_ref = p_external_ref
      AND (p_provider_sub_agent_id IS NULL OR i.provider_sub_agent_id IS NOT DISTINCT FROM p_provider_sub_agent_id);
END;
$$;
ALTER FUNCTION atago.ppob_resolve_intent_by_external_ref(text, text, text) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_resolve_intent_by_external_ref(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_resolve_intent_by_external_ref(text, text, text) TO atago_auth_user;

-- RPC 7 (Webhook & Active Pull): pagar idempotensi bersama + persiapan penandatanganan ppob_settled.
CREATE OR REPLACE FUNCTION atago.ppob_evaluate_biller_delivery(
    p_tenant_id uuid, p_intent_id uuid, p_biller_provider_code text, p_delivery_key text, p_payload_sha256 bytea,
    p_source_kind text, p_reported_status text, p_observed_at_us bigint, p_biller_cost_minor bigint DEFAULT NULL, p_serial_or_token text DEFAULT NULL
) RETURNS TABLE (
    action text, biller_status text, settled_event_id uuid, needs_review boolean, hold_reason text,
    settler_device_id uuid, settler_actor_id uuid, device_prev_hash bytea, sale_event_id uuid, location_id uuid, product_code text, server_now_us bigint
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_intent record; v_profile record; v_delivery record; v_settler record; v_device record;
        v_sale_id uuid; v_actor_status text; v_has_queue boolean; v_eff_prev bytea; v_now_us bigint; v_next_status text;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_biller_provider_code IS NULL OR p_delivery_key IS NULL OR p_payload_sha256 IS NULL
       OR p_source_kind IS NULL OR p_reported_status IS NULL OR p_observed_at_us IS NULL OR octet_length(p_payload_sha256) <> 32 OR p_source_kind NOT IN ('WEBHOOK', 'ACTIVE_PULL') THEN
        RAISE EXCEPTION 'invalid evaluate ppob delivery arguments' USING ERRCODE = 'P0001';
    END IF;
    v_now_us := floor(extract(epoch FROM clock_timestamp()) * 1000000)::bigint;
    SELECT i.* INTO v_intent FROM atago.ppob_intents i WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob intent not found' USING ERRCODE = 'P0002'; END IF;
    IF v_intent.biller_provider_code <> p_biller_provider_code THEN RAISE EXCEPTION 'biller_provider_code mismatch' USING ERRCODE = 'P0001'; END IF;
    SELECT p.lifecycle_status, p.routing_mode INTO v_profile FROM atago.tenant_ppob_profiles p WHERE p.tenant_id = p_tenant_id AND p.profile_id = v_intent.profile_id;
    IF NOT FOUND OR v_profile.routing_mode <> 'PLATFORM_SUB_ACCOUNT' OR v_profile.lifecycle_status NOT IN ('ACTIVE', 'DRAINING_ONLY') THEN
        RAISE EXCEPTION 'ppob profile is not eligible for reconciliation' USING ERRCODE = 'P0001';
    END IF;
    SELECT d.payload_sha256, d.processing_status INTO v_delivery FROM atago.payment_webhook_deliveries d
    WHERE d.tenant_id = p_tenant_id AND d.provider_code = p_biller_provider_code AND d.delivery_key = p_delivery_key FOR UPDATE;
    IF FOUND THEN
        IF v_delivery.payload_sha256 IS DISTINCT FROM p_payload_sha256 THEN RAISE EXCEPTION 'delivery_key already recorded with different payload_sha256' USING ERRCODE = '23505'; END IF;
        IF v_delivery.processing_status IN ('SETTLED_ENQUEUED', 'APPLIED_FAILED', 'ALREADY_SETTLED') OR v_intent.settled_event_id IS NOT NULL THEN
            RETURN QUERY SELECT 'ALREADY_PROCESSED'::text, v_intent.biller_status, v_intent.settled_event_id, v_intent.needs_review, v_intent.hold_reason, NULL::uuid, NULL::uuid, NULL::bytea, NULL::uuid, v_intent.location_id, v_intent.product_code, v_now_us; RETURN;
        END IF;
    ELSE
        INSERT INTO atago.payment_webhook_deliveries VALUES (p_tenant_id, p_biller_provider_code, p_delivery_key, p_payload_sha256, p_source_kind, v_intent.external_ref, p_observed_at_us, 'RECEIVED');
    END IF;
    IF p_reported_status = 'PENDING' THEN
        UPDATE atago.payment_webhook_deliveries SET processing_status = 'IGNORED_PENDING' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
        RETURN QUERY SELECT 'NOOP'::text, v_intent.biller_status, v_intent.settled_event_id, v_intent.needs_review, v_intent.hold_reason, NULL::uuid, NULL::uuid, NULL::bytea, NULL::uuid, v_intent.location_id, v_intent.product_code, v_now_us; RETURN;
    END IF;
    SELECT t.event_id INTO v_sale_id FROM atago.ppob_transactions t WHERE t.tenant_id = p_tenant_id AND t.intent_id = p_intent_id AND t.sell_price_minor IS NOT NULL ORDER BY t.occurred_at_us ASC, t.event_id ASC LIMIT 1;
    IF p_reported_status = 'FAILED' THEN
        v_next_status := CASE WHEN v_sale_id IS NOT NULL THEN 'NEEDS_REFUND' ELSE 'FAILED' END;
        UPDATE atago.ppob_intents SET biller_status = v_next_status WHERE tenant_id = p_tenant_id AND intent_id = p_intent_id AND settled_event_id IS NULL;
        UPDATE atago.payment_webhook_deliveries SET processing_status = 'APPLIED_FAILED' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
        RETURN QUERY SELECT 'STATUS_UPDATED'::text, v_next_status, v_intent.settled_event_id, v_intent.needs_review, v_intent.hold_reason, NULL::uuid, NULL::uuid, NULL::bytea, v_sale_id, v_intent.location_id, v_intent.product_code, v_now_us; RETURN;
    END IF;
    IF p_reported_status <> 'SUCCESS' OR p_biller_cost_minor IS NULL OR p_biller_cost_minor < 1 THEN RAISE EXCEPTION 'unsupported ppob reported_status or invalid biller_cost_minor' USING ERRCODE = 'P0001'; END IF;
    IF v_intent.settled_event_id IS NOT NULL THEN
        UPDATE atago.payment_webhook_deliveries SET processing_status = 'ALREADY_SETTLED' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
        RETURN QUERY SELECT 'ALREADY_PROCESSED'::text, v_intent.biller_status, v_intent.settled_event_id, v_intent.needs_review, v_intent.hold_reason, NULL::uuid, NULL::uuid, NULL::bytea, v_sale_id, v_intent.location_id, v_intent.product_code, v_now_us; RETURN;
    END IF;
    IF v_sale_id IS NULL THEN
        UPDATE atago.ppob_intents SET serial_or_token = COALESCE(p_serial_or_token, serial_or_token), needs_review = true, hold_reason = 'PENDING_SALE' WHERE tenant_id = p_tenant_id AND intent_id = p_intent_id;
        UPDATE atago.payment_webhook_deliveries SET processing_status = 'HELD_PENDING_SALE' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
        RETURN QUERY SELECT 'HELD_PENDING_SALE'::text, v_intent.biller_status, NULL::uuid, true, 'PENDING_SALE'::text, NULL::uuid, NULL::uuid, NULL::bytea, NULL::uuid, v_intent.location_id, v_intent.product_code, v_now_us; RETURN;
    END IF;
    SELECT gs.* INTO v_settler FROM atago.tenant_gateway_settlers gs WHERE gs.tenant_id = p_tenant_id FOR SHARE;
    IF NOT FOUND OR v_settler.status <> 'ACTIVE' THEN RAISE EXCEPTION 'gateway settler is not configured or ACTIVE' USING ERRCODE = 'P0001'; END IF;
    SELECT td.device_kind, td.status, td.lease_expires_at, td.device_head_hash INTO v_device FROM atago.tenant_devices td WHERE td.tenant_id = p_tenant_id AND td.device_id = v_settler.device_id;
    IF NOT FOUND OR v_device.device_kind <> 'OFFLINE_VAULT' OR v_device.status <> 'ACTIVE' OR v_device.lease_expires_at <= now() THEN RAISE EXCEPTION 'gateway settler device is not eligible' USING ERRCODE = 'P0001'; END IF;
    SELECT a.status INTO v_actor_status FROM atago.actors a WHERE a.tenant_id = p_tenant_id AND a.actor_id = v_settler.actor_id;
    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN RAISE EXCEPTION 'gateway settler actor is not ACTIVE' USING ERRCODE = 'P0001'; END IF;
    SELECT EXISTS (SELECT 1 FROM atago.sync_inbox si WHERE si.tenant_id = p_tenant_id AND si.device_id = v_settler.device_id AND si.processed_at IS NULL) INTO v_has_queue;
    v_eff_prev := CASE WHEN v_has_queue AND v_settler.queued_head_hash IS NOT NULL THEN v_settler.queued_head_hash ELSE v_device.device_head_hash END;
    UPDATE atago.payment_webhook_deliveries SET processing_status = 'PENDING_SETTLER_COMMIT' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
    RETURN QUERY SELECT 'READY_TO_SETTLE'::text, v_intent.biller_status, NULL::uuid, (p_biller_cost_minor > v_intent.sell_price_minor),
        CASE WHEN p_biller_cost_minor > v_intent.sell_price_minor THEN 'COST_EXCEEDS_SELL'::text ELSE NULL::text END,
        v_settler.device_id, v_settler.actor_id, v_eff_prev, v_sale_id, v_intent.location_id, v_intent.product_code, v_now_us;
END;
$$;
ALTER FUNCTION atago.ppob_evaluate_biller_delivery(uuid, uuid, text, text, bytea, text, text, bigint, bigint, text) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_evaluate_biller_delivery(uuid, uuid, text, text, bytea, text, text, bigint, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_evaluate_biller_delivery(uuid, uuid, text, text, bytea, text, text, bigint, bigint, text) TO atago_auth_user;

-- RPC 8 (GATEWAY_SETTLER commit): antrekan ppob_settled ke sync_inbox (tidak pernah ke ledger langsung).
CREATE OR REPLACE FUNCTION atago.ppob_settler_commit_event(
    p_tenant_id uuid, p_intent_id uuid, p_biller_provider_code text, p_delivery_key text,
    p_event_id uuid, p_device_id uuid, p_actor_id uuid, p_expected_prev_hash bytea, p_new_queued_head_hash bytea,
    p_occurred_at_us bigint, p_payload bytea, p_sig_ed25519 bytea, p_sig_mldsa65 bytea, p_sig_actor_ed25519 bytea, p_serial_or_token text DEFAULT NULL
) RETURNS TABLE (
    already_settled boolean, biller_status text, settled_event_id uuid, needs_review boolean, received_at timestamptz
) LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, atago AS $$
#variable_conflict use_column
DECLARE v_device record; v_settler record; v_intent record; v_actor_status text; v_has_queue boolean; v_eff_prev bytea;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_biller_provider_code IS NULL OR p_delivery_key IS NULL OR p_event_id IS NULL
       OR p_device_id IS NULL OR p_actor_id IS NULL OR p_expected_prev_hash IS NULL OR p_new_queued_head_hash IS NULL OR p_occurred_at_us IS NULL
       OR p_payload IS NULL OR p_sig_ed25519 IS NULL OR p_sig_mldsa65 IS NULL OR p_sig_actor_ed25519 IS NULL
       OR octet_length(p_expected_prev_hash) <> 32 OR octet_length(p_new_queued_head_hash) <> 32 OR octet_length(p_payload) = 0
       OR octet_length(p_sig_ed25519) <> 64 OR octet_length(p_sig_mldsa65) <> 3309 OR octet_length(p_sig_actor_ed25519) <> 64 THEN
        RAISE EXCEPTION 'invalid ppob settler commit arguments' USING ERRCODE = 'P0001';
    END IF;
    SELECT td.device_kind, td.status, td.lease_expires_at, td.device_head_hash INTO v_device FROM atago.tenant_devices td WHERE td.tenant_id = p_tenant_id AND td.device_id = p_device_id FOR UPDATE;
    IF NOT FOUND OR v_device.device_kind <> 'OFFLINE_VAULT' OR v_device.status <> 'ACTIVE' OR v_device.lease_expires_at <= now() THEN RAISE EXCEPTION 'gateway settler device is not eligible' USING ERRCODE = 'P0001'; END IF;
    SELECT gs.* INTO v_settler FROM atago.tenant_gateway_settlers gs WHERE gs.tenant_id = p_tenant_id FOR UPDATE;
    IF NOT FOUND OR v_settler.status <> 'ACTIVE' OR v_settler.device_id <> p_device_id OR v_settler.actor_id <> p_actor_id THEN RAISE EXCEPTION 'gateway settler binding changed or is not ACTIVE' USING ERRCODE = 'P0001'; END IF;
    SELECT i.biller_status, i.settled_event_id, i.needs_review INTO v_intent FROM atago.ppob_intents i WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob intent not found' USING ERRCODE = 'P0002'; END IF;
    PERFORM 1 FROM atago.payment_webhook_deliveries d WHERE d.tenant_id = p_tenant_id AND d.provider_code = p_biller_provider_code AND d.delivery_key = p_delivery_key FOR UPDATE;
    IF NOT FOUND THEN RAISE EXCEPTION 'ppob webhook delivery record not found' USING ERRCODE = 'P0002'; END IF;
    IF v_intent.settled_event_id IS NOT NULL THEN
        UPDATE atago.payment_webhook_deliveries SET processing_status = 'ALREADY_SETTLED' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
        RETURN QUERY SELECT true, v_intent.biller_status, v_intent.settled_event_id, v_intent.needs_review, clock_timestamp();
        RETURN;
    END IF;
    SELECT a.status INTO v_actor_status FROM atago.actors a WHERE a.tenant_id = p_tenant_id AND a.actor_id = p_actor_id;
    IF NOT FOUND OR v_actor_status <> 'ACTIVE' THEN RAISE EXCEPTION 'gateway settler actor is not ACTIVE' USING ERRCODE = 'P0001'; END IF;
    SELECT EXISTS (SELECT 1 FROM atago.sync_inbox si WHERE si.tenant_id = p_tenant_id AND si.device_id = p_device_id AND si.processed_at IS NULL) INTO v_has_queue;
    v_eff_prev := CASE WHEN v_has_queue AND v_settler.queued_head_hash IS NOT NULL THEN v_settler.queued_head_hash ELSE v_device.device_head_hash END;
    IF v_eff_prev IS DISTINCT FROM p_expected_prev_hash THEN RAISE EXCEPTION 'concurrent gateway settler device head mismatch' USING ERRCODE = '23505'; END IF;
    IF EXISTS (SELECT 1 FROM atago.sync_inbox WHERE tenant_id = p_tenant_id AND event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.append_only_ledger WHERE tenant_id = p_tenant_id AND event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.pending_causal_events WHERE tenant_id = p_tenant_id AND event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.quarantined_deltas WHERE tenant_id = p_tenant_id AND event_id = p_event_id)
       OR EXISTS (SELECT 1 FROM atago.inbox_rejections WHERE tenant_id = p_tenant_id AND event_id = p_event_id) THEN
        RAISE EXCEPTION 'event_id already exists in tenant' USING ERRCODE = '23505';
    END IF;
    INSERT INTO atago.sync_inbox (tenant_id, event_id, device_id, device_prev_hash, occurred_at_us, payload, sig_ed25519, sig_mldsa65, sig_actor_ed25519, approver_actor_id, sig_approver_ed25519)
    VALUES (p_tenant_id, p_event_id, p_device_id, p_expected_prev_hash, p_occurred_at_us, p_payload, p_sig_ed25519, p_sig_mldsa65, p_sig_actor_ed25519, NULL, NULL);
    UPDATE atago.tenant_gateway_settlers SET queued_head_hash = p_new_queued_head_hash, updated_at = now() WHERE tenant_id = p_tenant_id;
    UPDATE atago.ppob_intents SET biller_status = 'SUCCESS', settled_event_id = p_event_id, serial_or_token = COALESCE(p_serial_or_token, serial_or_token), hold_reason = NULL
    WHERE tenant_id = p_tenant_id AND intent_id = p_intent_id;
    UPDATE atago.payment_webhook_deliveries SET processing_status = 'SETTLED_ENQUEUED' WHERE tenant_id = p_tenant_id AND provider_code = p_biller_provider_code AND delivery_key = p_delivery_key;
    RETURN QUERY SELECT false, 'SUCCESS'::text, p_event_id, v_intent.needs_review, clock_timestamp();
END;
$$;
ALTER FUNCTION atago.ppob_settler_commit_event(uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea, text) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_settler_commit_event(uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_settler_commit_event(uuid, uuid, text, text, uuid, uuid, uuid, bytea, bytea, bigint, bytea, bytea, bytea, bytea, text) TO atago_auth_user;
