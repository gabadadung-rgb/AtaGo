SET ROLE atago_migrator;

-- Irisan H5-zeta: hak baca kolom minimal untuk atago_rls_resolver (BUKAN api/auth/PUBLIC)
-- agar RPC SECURITY DEFINER dapat memuat PiiTrust dan memeriksa SyncNotSettled terarah (U-08).

GRANT SELECT (tenant_id, device_id, ed25519_pub, status)
    ON TABLE atago.tenant_devices TO atago_rls_resolver;
GRANT SELECT (tenant_id, actor_id, ed25519_pub, role_name, status)
    ON TABLE atago.actors TO atago_rls_resolver;
GRANT SELECT (tenant_id, cert_id, subject_actor_id, cert_cbor, owner_sig_ed25519)
    ON TABLE atago.capability_certs TO atago_rls_resolver;
GRANT SELECT (tenant_id, cert_id)
    ON TABLE atago.capability_cert_revocations TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id, payload)
    ON TABLE atago.pending_causal_events TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id, payload)
    ON TABLE atago.quarantined_deltas TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON TABLE atago.quarantine_resolutions TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON TABLE atago.quarantine_expirations TO atago_rls_resolver;
GRANT SELECT (tenant_id, event_id)
    ON TABLE atago.append_only_ledger TO atago_rls_resolver;

RESET ROLE;

-- RPC 1a: daftar perangkat untuk PiiTrust (Jalur A & B; atago_api_user, atago_auth_user).
CREATE OR REPLACE FUNCTION atago.pii_api_load_devices(
    p_tenant_id uuid
) RETURNS TABLE (
    device_id   uuid,
    ed25519_pub bytea,
    status      text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    RETURN QUERY
    SELECT d.device_id, d.ed25519_pub, d.status
    FROM atago.tenant_devices d
    WHERE d.tenant_id = p_tenant_id
    ORDER BY d.device_id ASC;
END;
$$;

ALTER FUNCTION atago.pii_api_load_devices(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_load_devices(uuid) FROM PUBLIC, atago_cashier_reader;
GRANT EXECUTE ON FUNCTION atago.pii_api_load_devices(uuid) TO atago_api_user, atago_auth_user;

-- RPC 1b: daftar aktor untuk PiiTrust (Jalur A & B; atago_api_user, atago_auth_user).
CREATE OR REPLACE FUNCTION atago.pii_api_load_actors(
    p_tenant_id uuid
) RETURNS TABLE (
    actor_id    uuid,
    ed25519_pub bytea,
    role_name   text,
    status      text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    RETURN QUERY
    SELECT a.actor_id, a.ed25519_pub, a.role_name, a.status
    FROM atago.actors a
    WHERE a.tenant_id = p_tenant_id
    ORDER BY a.actor_id ASC;
END;
$$;

ALTER FUNCTION atago.pii_api_load_actors(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_load_actors(uuid) FROM PUBLIC, atago_cashier_reader;
GRANT EXECUTE ON FUNCTION atago.pii_api_load_actors(uuid) TO atago_api_user, atago_auth_user;

-- RPC 1c: daftar sertifikat kapabilitas + status pencabutan (Jalur A & B).
CREATE OR REPLACE FUNCTION atago.pii_api_load_certs(
    p_tenant_id uuid
) RETURNS TABLE (
    subject_actor_id  uuid,
    cert_cbor         bytea,
    owner_sig_ed25519 bytea,
    revoked           boolean
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
BEGIN
    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    RETURN QUERY
    SELECT c.subject_actor_id,
           c.cert_cbor,
           c.owner_sig_ed25519,
           EXISTS (
               SELECT 1
               FROM atago.capability_cert_revocations r
               WHERE r.tenant_id = c.tenant_id
                 AND r.cert_id = c.cert_id
           ) AS revoked
    FROM atago.capability_certs c
    WHERE c.tenant_id = p_tenant_id
    ORDER BY c.cert_id ASC;
END;
$$;

ALTER FUNCTION atago.pii_api_load_certs(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_api_load_certs(uuid) FROM PUBLIC, atago_cashier_reader;
GRANT EXECUTE ON FUNCTION atago.pii_api_load_certs(uuid) TO atago_api_user, atago_auth_user;

-- RPC 2: payload pending_causal_events dan quarantined_deltas yang belum selesai (Jalur B OWNER saja).
-- Selaras definisi kanonik crates/atago-auditor/src/db.rs:405-419.
CREATE OR REPLACE FUNCTION atago.pii_lane_b_list_unsettled_payloads(
    p_tenant_id uuid
) RETURNS TABLE (
    source_kind text,
    event_id    uuid,
    payload     bytea
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    c_nil_uuid CONSTANT uuid := '00000000-0000-0000-0000-000000000000'::uuid;
    v_sess_tenant uuid;
BEGIN
    SELECT s.tenant_id
    INTO v_sess_tenant
    FROM atago.current_lane_b_session() s;

    IF v_sess_tenant IS NULL THEN
        RAISE EXCEPTION 'PII_OWNER_SESSION_REQUIRED' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    IF p_tenant_id IS NULL OR p_tenant_id = c_nil_uuid
       OR p_tenant_id IS DISTINCT FROM v_sess_tenant THEN
        RAISE EXCEPTION 'PII_TENANT_MISMATCH' USING ERRCODE = '42501', DETAIL = '', HINT = '';
    END IF;

    RETURN QUERY
    SELECT 'PENDING_CAUSAL'::text, p.event_id, p.payload
    FROM atago.pending_causal_events p
    WHERE p.tenant_id = p_tenant_id
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_resolutions r
          WHERE r.tenant_id = p.tenant_id AND r.event_id = p.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_expirations e
          WHERE e.tenant_id = p.tenant_id AND e.event_id = p.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.append_only_ledger l
          WHERE l.tenant_id = p.tenant_id AND l.event_id = p.event_id
      )
    UNION ALL
    SELECT 'QUARANTINED_DELTA'::text, q.event_id, q.payload
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_resolutions r
          WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_expirations e
          WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.append_only_ledger l
          WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id
      )
    ORDER BY 1 ASC, 2 ASC;
END;
$$;

ALTER FUNCTION atago.pii_lane_b_list_unsettled_payloads(uuid) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.pii_lane_b_list_unsettled_payloads(uuid) FROM PUBLIC, atago_cashier_reader, atago_api_user;
GRANT EXECUTE ON FUNCTION atago.pii_lane_b_list_unsettled_payloads(uuid) TO atago_auth_user;
