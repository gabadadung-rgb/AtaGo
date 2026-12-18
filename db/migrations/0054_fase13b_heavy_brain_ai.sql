-- Fase 13B-gamma (ADR-0173; docs/rfc/atago-neuro-v1.md §2.2, §4.1 #7):
-- Kebijakan opt-in AI per tenant (bawaan MATI), kuota harian atomik, dan cache dedup
-- komposit (tenant_id, provider_id, schema_version, request_blake3) anti cross-tenant probing.
-- Seluruh tabel dilindungi FORCE RLS; seluruh RPC SECURITY DEFINER memakai
-- SET search_path = pg_catalog, atago dan REVOKE ALL dari PUBLIC/atago_cashier_reader/atago_api_user.

CREATE TABLE atago.tenant_ai_policies (
    tenant_id uuid PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    enabled boolean NOT NULL DEFAULT false,
    provider_code text NOT NULL CHECK (
        btrim(provider_code) <> ''
        AND octet_length(provider_code) <= 32
        AND provider_code ~ '^[a-z0-9_]+$'
    ),
    daily_request_quota integer NOT NULL DEFAULT 100 CHECK (
        daily_request_quota >= 1 AND daily_request_quota <= 10000
    ),
    max_output_tokens integer NOT NULL DEFAULT 1024 CHECK (
        max_output_tokens >= 64 AND max_output_tokens <= 4096
    ),
    dedup_ttl_secs integer NOT NULL DEFAULT 3600 CHECK (
        dedup_ttl_secs >= 60 AND dedup_ttl_secs <= 86400
    ),
    updated_at_us bigint NOT NULL CHECK (updated_at_us >= 0)
);

CREATE TABLE atago.tenant_ai_usage_daily (
    tenant_id uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    business_date_utc date NOT NULL,
    requests_used integer NOT NULL DEFAULT 0 CHECK (requests_used >= 0),
    cache_hits integer NOT NULL DEFAULT 0 CHECK (cache_hits >= 0),
    tokens_used bigint NOT NULL DEFAULT 0 CHECK (tokens_used >= 0),
    updated_at_us bigint NOT NULL CHECK (updated_at_us >= 0),
    PRIMARY KEY (tenant_id, business_date_utc)
);

CREATE TABLE atago.tenant_ai_dedup_cache (
    tenant_id uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    provider_id text NOT NULL CHECK (
        btrim(provider_id) <> ''
        AND octet_length(provider_id) <= 32
        AND provider_id ~ '^[a-z0-9_]+$'
    ),
    schema_version integer NOT NULL CHECK (schema_version >= 1),
    request_blake3 bytea NOT NULL CHECK (octet_length(request_blake3) = 32),
    reply_cbor bytea NOT NULL CHECK (
        octet_length(reply_cbor) > 0 AND octet_length(reply_cbor) <= 262144
    ),
    output_tokens integer NOT NULL CHECK (output_tokens >= 0 AND output_tokens <= 4096),
    created_at_us bigint NOT NULL CHECK (created_at_us >= 0),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, provider_id, schema_version, request_blake3)
);

CREATE INDEX idx_tenant_ai_dedup_cache_expires
    ON atago.tenant_ai_dedup_cache (tenant_id, expires_at);

ALTER TABLE atago.tenant_ai_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_ai_policies FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_ai_policies_isolation ON atago.tenant_ai_policies
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.tenant_ai_usage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_ai_usage_daily FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_ai_usage_daily_isolation ON atago.tenant_ai_usage_daily
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.tenant_ai_dedup_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_ai_dedup_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_ai_dedup_cache_isolation ON atago.tenant_ai_dedup_cache
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON TABLE
    atago.tenant_ai_policies,
    atago.tenant_ai_usage_daily,
    atago.tenant_ai_dedup_cache
FROM PUBLIC, atago_cashier_reader, atago_api_user;

GRANT SELECT, INSERT, UPDATE ON TABLE
    atago.tenant_ai_policies,
    atago.tenant_ai_usage_daily,
    atago.tenant_ai_dedup_cache
TO atago_rls_resolver;

CREATE OR REPLACE FUNCTION atago.ai_internal_require_owner_session(p_tenant_id uuid)
RETURNS void
LANGUAGE plpgsql
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_sess_tenant uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match active session' USING ERRCODE = '42501';
    END IF;
    SELECT s.tenant_id INTO v_sess_tenant FROM atago.current_lane_b_session() s;
    IF v_sess_tenant IS DISTINCT FROM p_tenant_id THEN
        RAISE EXCEPTION 'active Jalur B OWNER session required' USING ERRCODE = '42501';
    END IF;
END;
$$;
ALTER FUNCTION atago.ai_internal_require_owner_session(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ai_internal_require_owner_session(uuid)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;

-- RPC 1 (Owner Jalur B): upsert kebijakan AI opt-in, kuota harian, batas token, dan TTL dedup.
CREATE OR REPLACE FUNCTION atago.ai_lane_b_upsert_policy(
    p_tenant_id uuid,
    p_enabled boolean,
    p_provider_code text,
    p_daily_request_quota integer,
    p_max_output_tokens integer,
    p_dedup_ttl_secs integer,
    p_now_us bigint
) RETURNS TABLE (
    tenant_id uuid,
    enabled boolean,
    provider_code text,
    daily_request_quota integer,
    max_output_tokens integer,
    dedup_ttl_secs integer,
    updated_at_us bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
BEGIN
    IF p_tenant_id IS NULL OR p_enabled IS NULL OR p_provider_code IS NULL
       OR p_daily_request_quota IS NULL OR p_max_output_tokens IS NULL
       OR p_dedup_ttl_secs IS NULL OR p_now_us IS NULL OR p_now_us < 0 THEN
        RAISE EXCEPTION 'ai policy required arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ai_internal_require_owner_session(p_tenant_id);
    IF btrim(p_provider_code) = '' OR octet_length(p_provider_code) > 32
       OR p_provider_code !~ '^[a-z0-9_]+$' THEN
        RAISE EXCEPTION 'ai provider_code is invalid' USING ERRCODE = 'P0001';
    END IF;
    IF p_daily_request_quota < 1 OR p_daily_request_quota > 10000 THEN
        RAISE EXCEPTION 'ai daily_request_quota out of bounds' USING ERRCODE = 'P0001';
    END IF;
    IF p_max_output_tokens < 64 OR p_max_output_tokens > 4096 THEN
        RAISE EXCEPTION 'ai max_output_tokens out of bounds' USING ERRCODE = 'P0001';
    END IF;
    IF p_dedup_ttl_secs < 60 OR p_dedup_ttl_secs > 86400 THEN
        RAISE EXCEPTION 'ai dedup_ttl_secs out of bounds' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.tenant_ai_policies (
        tenant_id, enabled, provider_code, daily_request_quota,
        max_output_tokens, dedup_ttl_secs, updated_at_us
    ) VALUES (
        p_tenant_id, p_enabled, p_provider_code, p_daily_request_quota,
        p_max_output_tokens, p_dedup_ttl_secs, p_now_us
    )
    ON CONFLICT (tenant_id) DO UPDATE SET
        enabled = EXCLUDED.enabled,
        provider_code = EXCLUDED.provider_code,
        daily_request_quota = EXCLUDED.daily_request_quota,
        max_output_tokens = EXCLUDED.max_output_tokens,
        dedup_ttl_secs = EXCLUDED.dedup_ttl_secs,
        updated_at_us = EXCLUDED.updated_at_us;

    RETURN QUERY
    SELECT p.tenant_id, p.enabled, p.provider_code, p.daily_request_quota,
           p.max_output_tokens, p.dedup_ttl_secs, p.updated_at_us
    FROM atago.tenant_ai_policies p
    WHERE p.tenant_id = p_tenant_id;
END;
$$;
ALTER FUNCTION atago.ai_lane_b_upsert_policy(uuid, boolean, text, integer, integer, integer, bigint)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ai_lane_b_upsert_policy(uuid, boolean, text, integer, integer, integer, bigint)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.ai_lane_b_upsert_policy(uuid, boolean, text, integer, integer, integer, bigint)
    TO atago_auth_user;

-- RPC 2 (Owner Jalur B): baca status kebijakan & pemakaian kuota harian tenant.
CREATE OR REPLACE FUNCTION atago.ai_lane_b_get_usage_status(
    p_tenant_id uuid,
    p_business_date_utc date
) RETURNS TABLE (
    enabled boolean,
    provider_code text,
    daily_request_quota integer,
    max_output_tokens integer,
    dedup_ttl_secs integer,
    requests_used integer,
    cache_hits integer,
    tokens_used bigint
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_pol record;
    v_use record;
BEGIN
    IF p_tenant_id IS NULL OR p_business_date_utc IS NULL THEN
        RAISE EXCEPTION 'ai usage status arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ai_internal_require_owner_session(p_tenant_id);

    SELECT p.enabled, p.provider_code, p.daily_request_quota,
           p.max_output_tokens, p.dedup_ttl_secs
    INTO v_pol
    FROM atago.tenant_ai_policies p
    WHERE p.tenant_id = p_tenant_id;

    SELECT u.requests_used, u.cache_hits, u.tokens_used
    INTO v_use
    FROM atago.tenant_ai_usage_daily u
    WHERE u.tenant_id = p_tenant_id AND u.business_date_utc = p_business_date_utc;

    RETURN QUERY SELECT
        COALESCE(v_pol.enabled, false),
        COALESCE(v_pol.provider_code, ''),
        COALESCE(v_pol.daily_request_quota, 100),
        COALESCE(v_pol.max_output_tokens, 1024),
        COALESCE(v_pol.dedup_ttl_secs, 3600),
        COALESCE(v_use.requests_used, 0),
        COALESCE(v_use.cache_hits, 0),
        COALESCE(v_use.tokens_used, 0::bigint);
END;
$$;
ALTER FUNCTION atago.ai_lane_b_get_usage_status(uuid, date) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ai_lane_b_get_usage_status(uuid, date)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.ai_lane_b_get_usage_status(uuid, date) TO atago_auth_user;

-- RPC 3 (Owner Jalur B): cek opt-in, cek hit dedup aktif (expires_at > now()), atau reservasi kuota harian atomik.
CREATE OR REPLACE FUNCTION atago.ai_lane_b_begin_extract(
    p_tenant_id uuid,
    p_schema_version integer,
    p_request_blake3 bytea,
    p_business_date_utc date,
    p_now_us bigint
) RETURNS TABLE (
    cache_hit boolean,
    provider_id text,
    max_output_tokens integer,
    dedup_ttl_secs integer,
    requests_used integer,
    daily_request_quota integer,
    cached_reply_cbor bytea,
    cached_output_tokens integer
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_pol record;
    v_cache record;
    v_used integer;
BEGIN
    IF p_tenant_id IS NULL OR p_schema_version IS NULL OR p_schema_version < 1
       OR p_request_blake3 IS NULL OR octet_length(p_request_blake3) <> 32
       OR p_business_date_utc IS NULL OR p_now_us IS NULL OR p_now_us < 0 THEN
        RAISE EXCEPTION 'ai begin_extract arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ai_internal_require_owner_session(p_tenant_id);

    SELECT p.enabled, p.provider_code, p.daily_request_quota,
           p.max_output_tokens, p.dedup_ttl_secs
    INTO v_pol
    FROM atago.tenant_ai_policies p
    WHERE p.tenant_id = p_tenant_id
    FOR SHARE;

    IF NOT FOUND OR NOT v_pol.enabled THEN
        RAISE EXCEPTION 'tenant AI opt-in is disabled' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.tenant_ai_usage_daily (
        tenant_id, business_date_utc, requests_used, cache_hits, tokens_used, updated_at_us
    ) VALUES (p_tenant_id, p_business_date_utc, 0, 0, 0, p_now_us)
    ON CONFLICT (tenant_id, business_date_utc) DO NOTHING;

    SELECT u.requests_used INTO v_used
    FROM atago.tenant_ai_usage_daily u
    WHERE u.tenant_id = p_tenant_id AND u.business_date_utc = p_business_date_utc
    FOR UPDATE;

    SELECT c.reply_cbor, c.output_tokens
    INTO v_cache
    FROM atago.tenant_ai_dedup_cache c
    WHERE c.tenant_id = p_tenant_id
      AND c.provider_id = v_pol.provider_code
      AND c.schema_version = p_schema_version
      AND c.request_blake3 = p_request_blake3
      AND c.expires_at > now();

    IF FOUND THEN
        UPDATE atago.tenant_ai_usage_daily
        SET cache_hits = cache_hits + 1,
            updated_at_us = p_now_us
        WHERE tenant_id = p_tenant_id AND business_date_utc = p_business_date_utc;

        RETURN QUERY SELECT
            true,
            v_pol.provider_code,
            v_pol.max_output_tokens,
            v_pol.dedup_ttl_secs,
            v_used,
            v_pol.daily_request_quota,
            v_cache.reply_cbor,
            v_cache.output_tokens;
        RETURN;
    END IF;

    IF v_used >= v_pol.daily_request_quota THEN
        RAISE EXCEPTION 'tenant AI daily quota exceeded' USING ERRCODE = 'P0001';
    END IF;

    v_used := v_used + 1;
    UPDATE atago.tenant_ai_usage_daily
    SET requests_used = v_used,
        updated_at_us = p_now_us
    WHERE tenant_id = p_tenant_id AND business_date_utc = p_business_date_utc;

    RETURN QUERY SELECT
        false,
        v_pol.provider_code,
        v_pol.max_output_tokens,
        v_pol.dedup_ttl_secs,
        v_used,
        v_pol.daily_request_quota,
        NULL::bytea,
        0;
END;
$$;
ALTER FUNCTION atago.ai_lane_b_begin_extract(uuid, integer, bytea, date, bigint)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ai_lane_b_begin_extract(uuid, integer, bytea, date, bigint)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.ai_lane_b_begin_extract(uuid, integer, bytea, date, bigint)
    TO atago_auth_user;

-- RPC 4 (Owner Jalur B): simpan hasil ekstraksi ke dedup cache (ON CONFLICT DO UPDATE anti-23505)
-- dan verifikasi fail-closed output_tokens <= policy.max_output_tokens sebelum commit.
CREATE OR REPLACE FUNCTION atago.ai_lane_b_commit_extract(
    p_tenant_id uuid,
    p_provider_id text,
    p_schema_version integer,
    p_request_blake3 bytea,
    p_reply_cbor bytea,
    p_output_tokens integer,
    p_business_date_utc date,
    p_now_us bigint
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_pol record;
BEGIN
    IF p_tenant_id IS NULL OR p_provider_id IS NULL OR p_schema_version IS NULL OR p_schema_version < 1
       OR p_request_blake3 IS NULL OR octet_length(p_request_blake3) <> 32
       OR p_reply_cbor IS NULL OR octet_length(p_reply_cbor) = 0 OR octet_length(p_reply_cbor) > 262144
       OR p_output_tokens IS NULL OR p_output_tokens < 0
       OR p_business_date_utc IS NULL OR p_now_us IS NULL OR p_now_us < 0 THEN
        RAISE EXCEPTION 'ai commit_extract arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ai_internal_require_owner_session(p_tenant_id);

    SELECT p.enabled, p.provider_code, p.max_output_tokens, p.dedup_ttl_secs
    INTO v_pol
    FROM atago.tenant_ai_policies p
    WHERE p.tenant_id = p_tenant_id
    FOR SHARE;

    IF NOT FOUND OR NOT v_pol.enabled THEN
        RAISE EXCEPTION 'tenant AI opt-in is disabled' USING ERRCODE = 'P0001';
    END IF;
    IF p_provider_id <> v_pol.provider_code THEN
        RAISE EXCEPTION 'ai provider_id does not match active tenant policy' USING ERRCODE = 'P0001';
    END IF;
    IF p_output_tokens > v_pol.max_output_tokens THEN
        RAISE EXCEPTION 'ai output_tokens exceeds policy max_output_tokens' USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.tenant_ai_dedup_cache (
        tenant_id, provider_id, schema_version, request_blake3,
        reply_cbor, output_tokens, created_at_us, expires_at
    ) VALUES (
        p_tenant_id, p_provider_id, p_schema_version, p_request_blake3,
        p_reply_cbor, p_output_tokens, p_now_us,
        now() + make_interval(secs => v_pol.dedup_ttl_secs)
    )
    ON CONFLICT (tenant_id, provider_id, schema_version, request_blake3) DO UPDATE SET
        reply_cbor = EXCLUDED.reply_cbor,
        output_tokens = EXCLUDED.output_tokens,
        created_at_us = EXCLUDED.created_at_us,
        expires_at = EXCLUDED.expires_at;

    UPDATE atago.tenant_ai_usage_daily
    SET tokens_used = tokens_used + p_output_tokens,
        updated_at_us = p_now_us
    WHERE tenant_id = p_tenant_id AND business_date_utc = p_business_date_utc;
END;
$$;
ALTER FUNCTION atago.ai_lane_b_commit_extract(uuid, text, integer, bytea, bytea, integer, date, bigint)
    OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ai_lane_b_commit_extract(uuid, text, integer, bytea, bytea, integer, date, bigint)
    FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.ai_lane_b_commit_extract(uuid, text, integer, bytea, bytea, integer, date, bigint)
    TO atago_auth_user;
