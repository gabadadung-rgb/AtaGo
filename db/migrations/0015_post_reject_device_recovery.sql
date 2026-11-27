SET ROLE atago_migrator;

-- ADR-0112 B2: immutable terminal reject log per (tenant_id, event_id) for Jalur A recovery.
-- No FK to tenant_devices because UNKNOWN_DEVICE (#7) legitimately rejects unregistered device IDs.
CREATE TABLE atago.inbox_rejections (
    tenant_id   uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id    uuid NOT NULL,
    device_id   uuid NOT NULL,
    reject_code text NOT NULL CHECK (reject_code IN (
        'MALFORMED',
        'UNKNOWN_TYPE',
        'BAD_DEVICE_SIG',
        'BAD_ACTOR_SIG',
        'UNKNOWN_DEVICE',
        'DEVICE_CHAIN_GAP',
        'CLOCK_DRIFT',
        'UNBALANCED',
        'FORBIDDEN_CAPABILITY',
        'STEP_UP_REQUIRED'
    )),
    rejected_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX idx_inbox_rejections_tenant_device
    ON atago.inbox_rejections (tenant_id, device_id, rejected_at);

CREATE OR REPLACE FUNCTION atago.reject_inbox_rejection_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'inbox_rejections is append-only' USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_inbox_rejections_append_only
    BEFORE UPDATE OR DELETE ON atago.inbox_rejections
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_inbox_rejection_mutation();

ALTER TABLE atago.inbox_rejections ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.inbox_rejections FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.inbox_rejections;
CREATE POLICY tenant_isolation ON atago.inbox_rejections
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

GRANT SELECT ON atago.inbox_rejections TO atago_auditor;

-- Atomic REJECT recorder for atago_admit: inserts inbox_rejections and sets sync_inbox.processed_at together.
CREATE OR REPLACE FUNCTION atago.record_inbox_reject(
    p_tenant_id       uuid,
    p_event_id        uuid,
    p_device_id       uuid,
    p_reject_code     text,
    p_worker_id       text,
    p_processed_at_us bigint
) RETURNS text
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_device_id    uuid;
    v_claimed_by   text;
    v_processed_at timestamptz;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_worker_id IS NULL OR length(trim(p_worker_id)) = 0 THEN
        RAISE EXCEPTION 'worker_id must not be empty'
            USING ERRCODE = 'P0001';
    END IF;

    IF p_reject_code IS NULL THEN
        RAISE EXCEPTION 'reject_code must not be null'
            USING ERRCODE = 'P0001';
    END IF;

    SELECT i.device_id, i.claimed_by, i.processed_at
    INTO v_device_id, v_claimed_by, v_processed_at
    FROM atago.sync_inbox i
    WHERE i.tenant_id = p_tenant_id
      AND i.event_id = p_event_id
    FOR UPDATE;

    IF NOT FOUND THEN
        RETURN 'NOT_UPDATED';
    END IF;

    IF v_device_id IS DISTINCT FROM p_device_id THEN
        RAISE EXCEPTION 'device_id does not match sync_inbox row'
            USING ERRCODE = 'P0001';
    END IF;

    IF v_processed_at IS NOT NULL OR v_claimed_by IS DISTINCT FROM p_worker_id THEN
        RETURN 'NOT_UPDATED';
    END IF;

    IF EXISTS (
        SELECT 1 FROM atago.append_only_ledger l
        WHERE l.tenant_id = p_tenant_id AND l.event_id = p_event_id
    ) OR EXISTS (
        SELECT 1 FROM atago.pending_causal_events p
        WHERE p.tenant_id = p_tenant_id AND p.event_id = p_event_id
    ) OR EXISTS (
        SELECT 1 FROM atago.quarantined_deltas q
        WHERE q.tenant_id = p_tenant_id AND q.event_id = p_event_id
    ) THEN
        RAISE EXCEPTION 'cannot record reject for already admitted event'
            USING ERRCODE = 'P0001';
    END IF;

    INSERT INTO atago.inbox_rejections (tenant_id, event_id, device_id, reject_code)
    VALUES (p_tenant_id, p_event_id, p_device_id, p_reject_code)
    ON CONFLICT (tenant_id, event_id) DO NOTHING;

    UPDATE atago.sync_inbox
    SET processed_at = timestamptz 'epoch' + p_processed_at_us * interval '1 microsecond'
    WHERE tenant_id = p_tenant_id
      AND event_id = p_event_id
      AND processed_at IS NULL
      AND claimed_by = p_worker_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'sync_inbox update lost row lock'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN 'MARKED';
END;
$$;

REVOKE ALL ON FUNCTION atago.record_inbox_reject(uuid, uuid, uuid, text, text, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.record_inbox_reject(uuid, uuid, uuid, text, text, bigint) TO atago_admit;

RESET ROLE;

-- Active API session resolver bound to role_name = 'API' and device_id (ADR-0112).
GRANT SELECT (device_id, role_name) ON atago.sessions TO atago_rls_resolver;

CREATE OR REPLACE FUNCTION atago.current_api_session()
RETURNS TABLE (tenant_id uuid, device_id uuid)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_raw text;
    v_sid uuid;
BEGIN
    v_raw := NULLIF(current_setting('app.current_session_id', true), '');
    IF v_raw IS NULL THEN
        RETURN;
    END IF;

    BEGIN
        v_sid := v_raw::uuid;
    EXCEPTION WHEN invalid_text_representation THEN
        RETURN;
    END;

    RETURN QUERY
    SELECT s.tenant_id, s.device_id
    FROM atago.sessions s
    WHERE s.session_id = v_sid
      AND s.revoked_at IS NULL
      AND s.expires_at > now()
      AND s.role_name = 'API';
END;
$$;

ALTER FUNCTION atago.current_api_session() OWNER TO atago_rls_resolver;
REVOKE ALL ON FUNCTION atago.current_api_session() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.current_api_session() TO atago_api_user, atago_migrator;

SET ROLE atago_migrator;

-- Authoritative device chain horizon for Jalur A recovery without exposing table SELECT to atago_api_user.
CREATE OR REPLACE FUNCTION atago.read_device_horizon(
    p_tenant_id uuid,
    p_device_id uuid
) RETURNS TABLE (device_head_hash bytea, last_accepted_occurred_at bigint)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_sess_tenant uuid;
    v_sess_device uuid;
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

    RETURN QUERY
    SELECT td.device_head_hash, td.last_accepted_occurred_at
    FROM atago.tenant_devices td
    WHERE td.tenant_id = p_tenant_id
      AND td.device_id = p_device_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'device not registered for tenant'
            USING ERRCODE = 'P0001';
    END IF;
END;
$$;

REVOKE ALL ON FUNCTION atago.read_device_horizon(uuid, uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.read_device_horizon(uuid, uuid) TO atago_api_user;

-- Per-event terminal/pending status scoped to the active API session's tenant and device_id.
CREATE OR REPLACE FUNCTION atago.read_device_event_statuses(
    p_tenant_id uuid,
    p_device_id uuid,
    p_event_ids uuid[]
) RETURNS TABLE (event_id uuid, status text, reject_code text)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_sess_tenant uuid;
    v_sess_device uuid;
    v_ids         uuid[];
    v_eid         uuid;
    v_code        text;
    v_processed   timestamptz;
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

    v_ids := COALESCE(p_event_ids, ARRAY[]::uuid[]);
    IF COALESCE(array_length(v_ids, 1), 0) > 250 THEN
        RAISE EXCEPTION 'event status query exceeds batch limit 250'
            USING ERRCODE = 'P0001';
    END IF;

    FOR v_eid IN
        SELECT DISTINCT u FROM unnest(v_ids) AS u
    LOOP
        IF v_eid IS NULL THEN
            RAISE EXCEPTION 'event_id in query must not be null'
                USING ERRCODE = 'P0001';
        END IF;

        IF EXISTS (
            SELECT 1 FROM atago.append_only_ledger l
            WHERE l.tenant_id = p_tenant_id AND l.device_id = p_device_id AND l.event_id = v_eid
        ) OR EXISTS (
            SELECT 1 FROM atago.pending_causal_events p
            WHERE p.tenant_id = p_tenant_id AND p.device_id = p_device_id AND p.event_id = v_eid
        ) OR EXISTS (
            SELECT 1 FROM atago.quarantined_deltas q
            WHERE q.tenant_id = p_tenant_id AND q.device_id = p_device_id AND q.event_id = v_eid
        ) THEN
            event_id := v_eid;
            status := 'ACKED';
            reject_code := NULL;
            RETURN NEXT;
            CONTINUE;
        END IF;

        SELECT r.reject_code INTO v_code
        FROM atago.inbox_rejections r
        WHERE r.tenant_id = p_tenant_id AND r.device_id = p_device_id AND r.event_id = v_eid;

        IF FOUND THEN
            event_id := v_eid;
            status := 'REJECTED';
            reject_code := v_code;
            RETURN NEXT;
            CONTINUE;
        END IF;

        SELECT i.processed_at INTO v_processed
        FROM atago.sync_inbox i
        WHERE i.tenant_id = p_tenant_id AND i.device_id = p_device_id AND i.event_id = v_eid;

        IF FOUND THEN
            IF v_processed IS NULL THEN
                event_id := v_eid;
                status := 'PENDING';
                reject_code := NULL;
                RETURN NEXT;
            ELSE
                RAISE EXCEPTION 'processed inbox row missing terminal outcome'
                    USING ERRCODE = 'P0001';
            END IF;
        ELSE
            event_id := v_eid;
            status := 'MISSING';
            reject_code := NULL;
            RETURN NEXT;
        END IF;
    END LOOP;
END;
$$;

REVOKE ALL ON FUNCTION atago.read_device_event_statuses(uuid, uuid, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.read_device_event_statuses(uuid, uuid, uuid[]) TO atago_api_user;

RESET ROLE;
