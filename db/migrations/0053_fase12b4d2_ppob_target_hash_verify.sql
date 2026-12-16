-- Fase 12B-4 delta-2 (ADR-0170; RFC 12B-4 §5.4; Opsi B ratifikasi pemilik 2026-12-16).
-- Menambahkan 1 RPC SECURITY DEFINER aditif tanpa mengubah 0001..0052 agar
-- POST /v1/ppob/execute (POSTPAID) dapat memverifikasi target_hash terhadap
-- atago.ppob_intents.target_hash secara fail-closed dari sesi API.

CREATE OR REPLACE FUNCTION atago.ppob_api_verify_intent_target_hash(
    p_tenant_id uuid,
    p_intent_id uuid,
    p_target_hash bytea
) RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
#variable_conflict use_column
DECLARE
    v_stored_hash bytea;
BEGIN
    IF p_tenant_id IS NULL OR p_intent_id IS NULL OR p_target_hash IS NULL
       OR octet_length(p_target_hash) <> 32 THEN
        RAISE EXCEPTION 'verify ppob target_hash arguments are invalid' USING ERRCODE = 'P0001';
    END IF;
    PERFORM atago.ppob_internal_require_session(p_tenant_id, false);
    SELECT i.target_hash INTO v_stored_hash
    FROM atago.ppob_intents i
    WHERE i.tenant_id = p_tenant_id AND i.intent_id = p_intent_id;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'ppob intent not found' USING ERRCODE = 'P0002';
    END IF;
    RETURN v_stored_hash = p_target_hash;
END;
$$;

ALTER FUNCTION atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea) OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.ppob_api_verify_intent_target_hash(uuid, uuid, bytea) TO atago_api_user;
