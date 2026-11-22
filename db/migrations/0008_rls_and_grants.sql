-- Fungsi pemecah tenant dari app.current_session_id (SAD 7.5).
-- Dimiliki oleh atago_rls_resolver (BYPASSRLS + NOLOGIN) agar tidak memicu rekursi RLS pada sessions.
CREATE OR REPLACE FUNCTION atago.current_tenant()
RETURNS uuid
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_raw text;
    v_sid uuid;
    v_tid uuid;
BEGIN
    v_raw := NULLIF(current_setting('app.current_session_id', true), '');
    IF v_raw IS NULL THEN
        RETURN NULL;
    END IF;

    BEGIN
        v_sid := v_raw::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN NULL;
    END;

    SELECT s.tenant_id
    INTO v_tid
    FROM atago.sessions s
    WHERE s.session_id = v_sid
      AND s.revoked_at IS NULL
      AND s.expires_at > now();

    RETURN v_tid;
END;
$$;

ALTER FUNCTION atago.current_tenant() OWNER TO atago_rls_resolver;

-- Aktifkan & paksa RLS pada seluruh tabel tenant (SAD 7.5)
DO $$
DECLARE
    t text;
    tenant_tables text[] := ARRAY[
        'tenants',
        'tenant_devices',
        'actors',
        'capability_certs',
        'sessions',
        'sync_inbox',
        'tenant_chain_heads',
        'append_only_ledger',
        'ledger_entries',
        'quarantined_deltas',
        'pending_causal_events',
        'projection_offsets'
    ];
BEGIN
    FOREACH t IN ARRAY tenant_tables
    LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY;', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY;', t);
        EXECUTE format('DROP POLICY IF EXISTS tenant_isolation ON atago.%I;', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I USING (tenant_id = atago.current_tenant()) WITH CHECK (tenant_id = atago.current_tenant());',
            t
        );
    END LOOP;
END
$$;

-- Cabut seluruh hak baku PUBLIC dan terapkan hak minimal per role
REVOKE ALL ON SCHEMA atago FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA atago FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA atago FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA atago FROM PUBLIC;

-- Resolver RLS: hanya membaca atago.sessions
GRANT USAGE ON SCHEMA atago TO atago_rls_resolver;
GRANT SELECT (session_id, tenant_id, expires_at, revoked_at) ON atago.sessions TO atago_rls_resolver;

-- atago_api_user: hanya menulis sync_inbox (SAD 7.1 & 7.5)
GRANT USAGE ON SCHEMA atago TO atago_api_user;
GRANT INSERT, SELECT (tenant_id, event_id) ON atago.sync_inbox TO atago_api_user;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_api_user;

-- atago_admit: klaim inbox, baca referensi, tulis buku besar HANYA lewat apply_admitted()
GRANT USAGE ON SCHEMA atago TO atago_admit;
GRANT SELECT, UPDATE (claimed_at, claimed_by, processed_at) ON atago.sync_inbox TO atago_admit;
GRANT SELECT ON
    atago.tenant_devices,
    atago.actors,
    atago.capability_certs,
    atago.tenant_chain_heads,
    atago.append_only_ledger,
    atago.pending_causal_events,
    atago.quarantined_deltas
TO atago_admit;
GRANT EXECUTE ON FUNCTION atago.apply_admitted(
    uuid, uuid, uuid, text, bytea, bytea, bytea, bigint, bytea, uuid, text, jsonb, text, bytea
) TO atago_admit;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_admit;

-- atago_auth_user: manajemen sesi
GRANT USAGE ON SCHEMA atago TO atago_auth_user;
GRANT SELECT, INSERT, UPDATE (revoked_at, expires_at, lane_b_frozen_at) ON atago.sessions TO atago_auth_user;
GRANT SELECT ON atago.tenants, atago.tenant_devices, atago.actors TO atago_auth_user;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_auth_user;

-- atago_auditor: hanya SELECT (SAD 7.5)
GRANT USAGE ON SCHEMA atago TO atago_auditor;
GRANT SELECT ON ALL TABLES IN SCHEMA atago TO atago_auditor;
GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_auditor;

GRANT EXECUTE ON FUNCTION atago.atago_ed25519_verify(bytea, bytea, bytea) TO atago_migrator;
GRANT EXECUTE ON FUNCTION atago.zero_hash32() TO
    atago_migrator,
    atago_api_user,
    atago_admit,
    atago_auth_user,
    atago_auditor,
    atago_cashier_reader,
    atago_owner_reader;

GRANT EXECUTE ON FUNCTION atago.current_tenant() TO atago_migrator;
