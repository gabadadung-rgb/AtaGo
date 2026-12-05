SET ROLE atago_migrator;

-- Fase 12A Tahap B3-Server: nomor urut roster per tenant dan penerbitan snapshot roster toko.
-- Isi snapshot dibaca dalam SATU perintah SELECT agar konsisten (tidak ada sertifikat tanpa aktornya).
-- Penandatanganan Ed25519 dilakukan di atago-server lewat KMS; database tidak memegang kunci privat.

CREATE TABLE atago.tenant_roster_sequences (
    tenant_id   uuid        PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    current_seq bigint      NOT NULL DEFAULT 0 CHECK (current_seq >= 0),
    updated_at  timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE atago.tenant_roster_sequences ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_roster_sequences FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.tenant_roster_sequences;
CREATE POLICY tenant_isolation ON atago.tenant_roster_sequences
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.tenant_roster_sequences FROM PUBLIC;
GRANT SELECT ON atago.tenant_roster_sequences TO atago_auditor;

-- Urutan kolom hasil (dipakai berdasarkan indeks oleh atago-server):
-- 0 seq, 1 issued_at_micros, 2 store_tier,
-- 3-5 owner_keys (id, pub, status), 6-10 devices (id, ed_pub, mldsa_pub, status, head_hash),
-- 11-13 actors (id, pub, status), 14-18 certs (id, subject, cbor, owner_sig, revoked).
CREATE OR REPLACE FUNCTION atago.issue_store_roster_snapshot(
    p_tenant_id uuid,
    p_device_id uuid
) RETURNS TABLE (
    r_roster_seq        bigint,
    r_issued_at_micros  bigint,
    r_store_tier        text,
    r_owner_key_ids     bytea[],
    r_owner_key_pubs    bytea[],
    r_owner_key_status  text[],
    r_device_ids        bytea[],
    r_device_ed_pubs    bytea[],
    r_device_mldsa_pubs bytea[],
    r_device_status     text[],
    r_device_heads      bytea[],
    r_actor_ids         bytea[],
    r_actor_pubs        bytea[],
    r_actor_status      text[],
    r_cert_ids          bytea[],
    r_cert_subjects     bytea[],
    r_cert_cbor         bytea[],
    r_cert_owner_sigs   bytea[],
    r_cert_revoked      boolean[]
)
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    c_micros_per_second CONSTANT bigint := 1000000;
    v_sess_tenant   uuid;
    v_sess_device   uuid;
    v_device_status text;
    v_seq           bigint;
    v_issued        bigint;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT s.tenant_id, s.device_id
    INTO v_sess_tenant, v_sess_device
    FROM atago.current_api_session() s;

    IF v_sess_tenant IS DISTINCT FROM p_tenant_id OR v_sess_device IS DISTINCT FROM p_device_id THEN
        RAISE EXCEPTION 'active API session does not match device'
            USING ERRCODE = '42501';
    END IF;

    SELECT d.status INTO v_device_status
    FROM atago.tenant_devices d
    WHERE d.tenant_id = p_tenant_id AND d.device_id = p_device_id;

    IF v_device_status IS NULL OR v_device_status = 'REVOKED' THEN
        RAISE EXCEPTION 'device is not eligible to receive the store roster'
            USING ERRCODE = '42501';
    END IF;

    -- Menaikkan seq mengunci baris tenant sampai commit: permintaan serentak antre, urutan tidak terbalik.
    INSERT INTO atago.tenant_roster_sequences AS q (tenant_id, current_seq)
    VALUES (p_tenant_id, 1)
    ON CONFLICT (tenant_id) DO UPDATE
        SET current_seq = q.current_seq + 1, updated_at = now()
    RETURNING q.current_seq INTO v_seq;

    v_issued := (EXTRACT(EPOCH FROM clock_timestamp()) * c_micros_per_second)::bigint;

    RETURN QUERY
    SELECT
        v_seq,
        v_issued,
        (SELECT t.vault_tier_policy FROM atago.tenants t WHERE t.tenant_id = p_tenant_id),
        COALESCE((SELECT array_agg(uuid_send(k.key_id) ORDER BY k.key_version, k.key_id)
                  FROM atago.tenant_owner_keys k WHERE k.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(k.ed25519_pub ORDER BY k.key_version, k.key_id)
                  FROM atago.tenant_owner_keys k WHERE k.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(k.status ORDER BY k.key_version, k.key_id)
                  FROM atago.tenant_owner_keys k WHERE k.tenant_id = p_tenant_id), ARRAY[]::text[]),
        COALESCE((SELECT array_agg(uuid_send(d.device_id) ORDER BY d.device_id)
                  FROM atago.tenant_devices d WHERE d.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(d.ed25519_pub ORDER BY d.device_id)
                  FROM atago.tenant_devices d WHERE d.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(d.mldsa65_pub ORDER BY d.device_id)
                  FROM atago.tenant_devices d WHERE d.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(d.status ORDER BY d.device_id)
                  FROM atago.tenant_devices d WHERE d.tenant_id = p_tenant_id), ARRAY[]::text[]),
        COALESCE((SELECT array_agg(d.device_head_hash ORDER BY d.device_id)
                  FROM atago.tenant_devices d WHERE d.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(uuid_send(a.actor_id) ORDER BY a.actor_id)
                  FROM atago.actors a WHERE a.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(a.ed25519_pub ORDER BY a.actor_id)
                  FROM atago.actors a WHERE a.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(a.status ORDER BY a.actor_id)
                  FROM atago.actors a WHERE a.tenant_id = p_tenant_id), ARRAY[]::text[]),
        COALESCE((SELECT array_agg(uuid_send(c.cert_id) ORDER BY c.cert_id)
                  FROM atago.capability_certs c WHERE c.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(uuid_send(c.subject_actor_id) ORDER BY c.cert_id)
                  FROM atago.capability_certs c WHERE c.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(c.cert_cbor ORDER BY c.cert_id)
                  FROM atago.capability_certs c WHERE c.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(c.owner_sig_ed25519 ORDER BY c.cert_id)
                  FROM atago.capability_certs c WHERE c.tenant_id = p_tenant_id), ARRAY[]::bytea[]),
        COALESCE((SELECT array_agg(EXISTS (
                      SELECT 1 FROM atago.capability_cert_revocations r
                      WHERE r.tenant_id = c.tenant_id AND r.cert_id = c.cert_id
                  ) ORDER BY c.cert_id)
                  FROM atago.capability_certs c WHERE c.tenant_id = p_tenant_id), ARRAY[]::boolean[]);
END;
$$;

REVOKE ALL ON FUNCTION atago.issue_store_roster_snapshot(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.issue_store_roster_snapshot(uuid, uuid) TO atago_api_user;

RESET ROLE;
