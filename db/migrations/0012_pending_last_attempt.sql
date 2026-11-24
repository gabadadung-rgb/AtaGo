SET ROLE atago_migrator;

-- ADR-0087: when a pending was last reprocessed without success. NULL = never attempted.
ALTER TABLE atago.pending_causal_events ADD COLUMN last_attempt_at_us bigint NULL;

-- Only writer of last_attempt_at_us. atago_admit has SELECT only on the table (SAD 7.5),
-- so this procedure is the single way to move the mark.
CREATE OR REPLACE FUNCTION atago.note_pending_attempt(
    p_tenant_id       uuid,
    p_event_id        uuid,
    p_attempted_at_us bigint
) RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
BEGIN
    IF p_tenant_id IS NULL OR p_event_id IS NULL
       OR p_attempted_at_us IS NULL OR p_attempted_at_us < 0 THEN
        RAISE EXCEPTION 'invalid arguments' USING ERRCODE = 'P0001';
    END IF;

    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant does not match the session' USING ERRCODE = 'P0001';
    END IF;

    -- GREATEST: a late or stale worker can never move the mark backwards.
    UPDATE atago.pending_causal_events
    SET last_attempt_at_us = GREATEST(
        COALESCE(last_attempt_at_us, p_attempted_at_us), p_attempted_at_us)
    WHERE tenant_id = p_tenant_id AND event_id = p_event_id;
    -- A row already gone (applied or quarantined meanwhile) is not an error.
END;
$$;

REVOKE ALL ON FUNCTION atago.note_pending_attempt(uuid, uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.note_pending_attempt(uuid, uuid, bigint) TO atago_admit;

RESET ROLE;
