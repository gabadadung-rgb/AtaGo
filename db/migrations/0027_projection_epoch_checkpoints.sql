SET ROLE atago_migrator;

-- ADR-0134 (Fase 9D-2):
--   1. Quarantine 90-day absolute TTL dari occurred_at_us (QUARANTINE_EXPIRED, non-releasable).
--   2. Pending causal stale horizon (REJECTED_STALE_HORIZON) dengan arsip payload agar rantai
--      perangkat tetap utuh diverifikasi oleh atago_auditor tanpa menyentuh tabel ledger mentah.
--   3. Projection epoch checkpoints append-only + DualCoordinateConsistency + read_frontier_bounds.
--
-- Inv. NO_RAW_LEDGER_DELETE: nol DELETE/UPDATE/TRUNCATE pada append_only_ledger, ledger_entries,
-- projected_events, quarantined_deltas, maupun quarantine_resolutions.

CREATE OR REPLACE FUNCTION atago.forbid_epoch_append_only_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'epoch compaction and expiration tables are append-only'
        USING ERRCODE = '42501';
END;
$$;

REVOKE ALL ON FUNCTION atago.forbid_epoch_append_only_mutation() FROM PUBLIC;

-- ---------------------------------------------------------------------------
-- 1. Quarantine 90-day absolute TTL (7_776_000_000_000 us dari occurred_at_us)
-- ---------------------------------------------------------------------------
CREATE TABLE atago.quarantine_expirations (
    tenant_id     uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id      uuid NOT NULL,
    expired_at_us bigint NOT NULL CHECK (expired_at_us >= 0),
    expire_reason text NOT NULL CHECK (expire_reason = 'QUARANTINE_EXPIRED'),
    recorded_at   timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, event_id)
        REFERENCES atago.quarantined_deltas(tenant_id, event_id)
);

ALTER TABLE atago.quarantine_expirations ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.quarantine_expirations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.quarantine_expirations
    FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_quarantine_expirations_immutable
    BEFORE UPDATE OR DELETE ON atago.quarantine_expirations
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE OR REPLACE FUNCTION atago.validate_quarantine_expiration()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_occurred_at_us bigint;
    v_ttl_us CONSTANT bigint := 7776000000000;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch on quarantine_expirations insert'
            USING ERRCODE = '42501';
    END IF;

    SELECT q.occurred_at_us
    INTO v_occurred_at_us
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = NEW.tenant_id
      AND q.event_id = NEW.event_id;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'quarantined delta not found for expiration'
            USING ERRCODE = 'P0001';
    END IF;

    IF NEW.expired_at_us < v_ttl_us OR (NEW.expired_at_us - v_ttl_us) < v_occurred_at_us THEN
        RAISE EXCEPTION 'quarantine event has not reached 90-day TTL from occurred_at_us'
            USING ERRCODE = 'P0001';
    END IF;

    IF EXISTS (
        SELECT 1 FROM atago.quarantine_resolutions r
        WHERE r.tenant_id = NEW.tenant_id AND r.event_id = NEW.event_id
    ) OR EXISTS (
        SELECT 1 FROM atago.append_only_ledger l
        WHERE l.tenant_id = NEW.tenant_id AND l.event_id = NEW.event_id
    ) THEN
        RAISE EXCEPTION 'already released quarantine event cannot expire'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.validate_quarantine_expiration() FROM PUBLIC;

CREATE TRIGGER trg_quarantine_expirations_validate
    BEFORE INSERT ON atago.quarantine_expirations
    FOR EACH ROW
    EXECUTE FUNCTION atago.validate_quarantine_expiration();

-- Hard guard: blokir rilis langsung maupun antrean Lane B untuk event yang sudah expired TTL.
CREATE OR REPLACE FUNCTION atago.forbid_release_of_expired_quarantine()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM atago.quarantine_expirations e
        WHERE e.tenant_id = NEW.tenant_id
          AND e.event_id = NEW.event_id
    ) THEN
        RAISE EXCEPTION 'quarantined event expired beyond 90-day TTL (QUARANTINE_EXPIRED)'
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.forbid_release_of_expired_quarantine() FROM PUBLIC;

CREATE TRIGGER trg_quarantine_resolutions_block_expired
    BEFORE INSERT ON atago.quarantine_resolutions
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_release_of_expired_quarantine();

CREATE OR REPLACE FUNCTION atago.forbid_lane_b_enqueue_expired_quarantine()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM atago.quarantine_expirations e
        WHERE e.tenant_id = NEW.tenant_id
          AND e.event_id = NEW.event_id
    ) THEN
        RAISE EXCEPTION 'lane_b release request contains QUARANTINE_EXPIRED event'
            USING ERRCODE = 'P0001';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.forbid_lane_b_enqueue_expired_quarantine() FROM PUBLIC;

CREATE TRIGGER trg_lane_b_queue_block_expired
    BEFORE INSERT ON atago.lane_b_quarantine_release_items
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_lane_b_enqueue_expired_quarantine();

CREATE OR REPLACE FUNCTION atago.expire_quarantined_deltas_beyond_ttl(
    p_tenant_id uuid,
    p_now_us    bigint
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_ttl_us  CONSTANT bigint := 7776000000000;
    v_cutoff  bigint;
    v_count   integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch in expire_quarantined_deltas_beyond_ttl'
            USING ERRCODE = '42501';
    END IF;
    IF p_now_us < 0 THEN
        RAISE EXCEPTION 'negative clock timestamp in expire_quarantined_deltas_beyond_ttl'
            USING ERRCODE = 'P0001';
    END IF;
    IF p_now_us < v_ttl_us THEN
        RETURN 0;
    END IF;

    v_cutoff := p_now_us - v_ttl_us;

    INSERT INTO atago.quarantine_expirations (
        tenant_id, event_id, expired_at_us, expire_reason
    )
    SELECT q.tenant_id, q.event_id, p_now_us, 'QUARANTINE_EXPIRED'
    FROM atago.quarantined_deltas q
    WHERE q.tenant_id = p_tenant_id
      AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED')
      AND q.occurred_at_us <= v_cutoff
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_resolutions r
          WHERE r.tenant_id = q.tenant_id AND r.event_id = q.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.append_only_ledger l
          WHERE l.tenant_id = q.tenant_id AND l.event_id = q.event_id
      )
      AND NOT EXISTS (
          SELECT 1 FROM atago.quarantine_expirations e
          WHERE e.tenant_id = q.tenant_id AND e.event_id = q.event_id
      )
    ON CONFLICT (tenant_id, event_id) DO NOTHING;

    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;

-- ---------------------------------------------------------------------------
-- 2. Pending causal stale horizon (REJECTED_STALE_HORIZON)
-- ---------------------------------------------------------------------------
CREATE TABLE atago.pending_causal_expirations (
    tenant_id      uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id       uuid NOT NULL,
    device_id      uuid NOT NULL,
    reversal_of    uuid NOT NULL,
    occurred_at_us bigint NOT NULL CHECK (occurred_at_us >= 0),
    payload        bytea NOT NULL CHECK (octet_length(payload) > 0),
    seal_key_id    text NOT NULL REFERENCES atago.server_seal_keys(key_id),
    seal_sig       bytea NOT NULL CHECK (octet_length(seal_sig) = 64),
    parked_at      timestamptz NOT NULL,
    expired_at_us  bigint NOT NULL CHECK (expired_at_us >= 0),
    expire_reason  text NOT NULL CHECK (expire_reason = 'REJECTED_STALE_HORIZON'),
    recorded_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);

ALTER TABLE atago.pending_causal_expirations ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.pending_causal_expirations FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.pending_causal_expirations
    FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_pending_causal_expirations_immutable
    BEFORE UPDATE OR DELETE ON atago.pending_causal_expirations
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE OR REPLACE FUNCTION atago.expire_pending_causal_beyond_ttl(
    p_tenant_id uuid,
    p_now_us    bigint
) RETURNS integer
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_ttl_us  CONSTANT bigint := 7776000000000;
    v_cutoff  bigint;
    v_count   integer;
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch in expire_pending_causal_beyond_ttl'
            USING ERRCODE = '42501';
    END IF;
    IF p_now_us < 0 THEN
        RAISE EXCEPTION 'negative clock timestamp in expire_pending_causal_beyond_ttl'
            USING ERRCODE = 'P0001';
    END IF;
    IF p_now_us < v_ttl_us THEN
        RETURN 0;
    END IF;

    v_cutoff := p_now_us - v_ttl_us;

    WITH moved AS (
        DELETE FROM atago.pending_causal_events p
        WHERE p.tenant_id = p_tenant_id
          AND p.occurred_at_us <= v_cutoff
          AND NOT EXISTS (
              SELECT 1 FROM atago.pending_causal_expirations e
              WHERE e.tenant_id = p.tenant_id AND e.event_id = p.event_id
          )
        RETURNING
            p.tenant_id, p.event_id, p.device_id, p.reversal_of,
            p.occurred_at_us, p.payload, p.seal_key_id, p.seal_sig, p.parked_at
    )
    INSERT INTO atago.pending_causal_expirations (
        tenant_id, event_id, device_id, reversal_of, occurred_at_us,
        payload, seal_key_id, seal_sig, parked_at, expired_at_us, expire_reason
    )
    SELECT
        tenant_id, event_id, device_id, reversal_of, occurred_at_us,
        payload, seal_key_id, seal_sig, parked_at, p_now_us, 'REJECTED_STALE_HORIZON'
    FROM moved;

    GET DIAGNOSTICS v_count = ROW_COUNT;
    RETURN v_count;
END;
$$;

-- Perbarui read_device_event_statuses (0015) agar event pending yang kedaluwarsa melaporkan REJECTED_STALE_HORIZON.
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

        IF EXISTS (
            SELECT 1 FROM atago.pending_causal_expirations e
            WHERE e.tenant_id = p_tenant_id AND e.device_id = p_device_id AND e.event_id = v_eid
        ) THEN
            event_id := v_eid;
            status := 'REJECTED';
            reject_code := 'REJECTED_STALE_HORIZON';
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

-- ---------------------------------------------------------------------------
-- 3. Sealed Epoch Checkpoints + DualCoordinateConsistency
-- ---------------------------------------------------------------------------
CREATE TABLE atago.projection_epoch_checkpoints (
    tenant_id         uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    projector_name    text NOT NULL CHECK (length(trim(projector_name)) > 0),
    epoch_seq         bigint NOT NULL CHECK (epoch_seq >= 1),
    frontier_us       bigint NOT NULL CHECK (frontier_us >= 0),
    offline_window_us bigint NOT NULL CHECK (offline_window_us >= 0),
    last_server_seq   bigint NOT NULL CHECK (last_server_seq >= 0),
    snapshot_hash     bytea NOT NULL CHECK (octet_length(snapshot_hash) = 32),
    sealed_at_us      bigint NOT NULL CHECK (sealed_at_us >= 0),
    created_at        timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_items (
    tenant_id        uuid NOT NULL,
    projector_name   text NOT NULL,
    epoch_seq        bigint NOT NULL,
    item_id          uuid NOT NULL,
    positive_scaled  numeric(39,0) NOT NULL CHECK (positive_scaled >= 0),
    negative_scaled  numeric(39,0) NOT NULL CHECK (negative_scaled >= 0),
    net_stock_scaled bigint NOT NULL,
    oversell_flag    boolean NOT NULL,
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, item_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints(tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_sales (
    tenant_id      uuid NOT NULL,
    projector_name text NOT NULL,
    epoch_seq      bigint NOT NULL,
    sale_event_id  uuid NOT NULL,
    sale_state     text NOT NULL CHECK (sale_state IN ('ACTIVE', 'REVERSED')),
    sale_payload   bytea NULL,
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, sale_event_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints(tenant_id, projector_name, epoch_seq),
    CHECK (
        (sale_state = 'ACTIVE' AND sale_payload IS NOT NULL AND octet_length(sale_payload) > 0)
        OR (sale_state = 'REVERSED' AND sale_payload IS NULL)
    )
);

ALTER TABLE atago.projection_epoch_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoints
    FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.projection_epoch_checkpoint_items ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_items FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_items
    FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

ALTER TABLE atago.projection_epoch_checkpoint_sales ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_sales FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_sales
    FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_projection_epoch_checkpoints_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoints
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_projection_epoch_checkpoint_items_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_items
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE TRIGGER trg_projection_epoch_checkpoint_sales_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_sales
    FOR EACH ROW
    EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

CREATE OR REPLACE FUNCTION atago.validate_projection_epoch_checkpoint()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
DECLARE
    v_ttl_us       CONSTANT bigint := 7776000000000;
    v_prev_epoch   bigint;
    v_prev_f       bigint;
    v_prev_seq     bigint;
    v_max_seq      bigint;
    v_eff_win      bigint;
    v_base_bound   bigint;
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch on projection_epoch_checkpoints insert'
            USING ERRCODE = '42501';
    END IF;

    SELECT c.epoch_seq, c.frontier_us, c.last_server_seq
    INTO v_prev_epoch, v_prev_f, v_prev_seq
    FROM atago.projection_epoch_checkpoints c
    WHERE c.tenant_id = NEW.tenant_id
      AND c.projector_name = NEW.projector_name
    ORDER BY c.epoch_seq DESC
    LIMIT 1;

    IF NOT FOUND THEN
        IF NEW.epoch_seq <> 1 THEN
            RAISE EXCEPTION 'first checkpoint epoch_seq must equal 1'
                USING ERRCODE = 'P0001';
        END IF;
    ELSE
        IF NEW.epoch_seq <> v_prev_epoch + 1 THEN
            RAISE EXCEPTION 'checkpoint epoch_seq must increment sequentially'
                USING ERRCODE = 'P0001';
        END IF;
        IF NEW.frontier_us < v_prev_f OR NEW.last_server_seq < v_prev_seq THEN
            RAISE EXCEPTION 'checkpoint frontier_us and last_server_seq must be monotonic'
                USING ERRCODE = 'P0001';
        END IF;
        IF NEW.frontier_us = v_prev_f AND NEW.last_server_seq = v_prev_seq THEN
            RAISE EXCEPTION 'checkpoint must strictly advance frontier_us or last_server_seq'
                USING ERRCODE = 'P0001';
        END IF;
    END IF;

    SELECT COALESCE(MAX(l.seq), 0)
    INTO v_max_seq
    FROM atago.append_only_ledger l
    WHERE l.tenant_id = NEW.tenant_id;

    IF NEW.last_server_seq > v_max_seq THEN
        RAISE EXCEPTION 'checkpoint last_server_seq exceeds append_only_ledger head'
            USING ERRCODE = 'P0001';
    END IF;

    v_eff_win := GREATEST(NEW.offline_window_us, v_ttl_us);
    IF NEW.sealed_at_us >= v_eff_win THEN
        v_base_bound := NEW.sealed_at_us - v_eff_win;
    ELSE
        v_base_bound := 0;
    END IF;

    IF NEW.frontier_us > v_base_bound THEN
        RAISE EXCEPTION 'checkpoint frontier_us exceeds safe offline compaction bound'
            USING ERRCODE = 'P0001';
    END IF;

    -- DualCoordinateConsistency: tidak boleh ada pending aktif atau karantina releasable aktif
    -- dengan occurred_at_us < frontier_us.
    IF EXISTS (
        SELECT 1 FROM atago.pending_causal_events p
        WHERE p.tenant_id = NEW.tenant_id
          AND p.occurred_at_us < NEW.frontier_us
    ) THEN
        RAISE EXCEPTION 'DualCoordinateConsistency violated: active pending below frontier_us'
            USING ERRCODE = 'P0001';
    END IF;

    IF EXISTS (
        SELECT 1 FROM atago.quarantined_deltas q
        WHERE q.tenant_id = NEW.tenant_id
          AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED')
          AND q.occurred_at_us < NEW.frontier_us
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
    ) THEN
        RAISE EXCEPTION 'DualCoordinateConsistency violated: active releasable quarantine below frontier_us'
            USING ERRCODE = 'P0001';
    END IF;

    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.validate_projection_epoch_checkpoint() FROM PUBLIC;

CREATE TRIGGER trg_projection_epoch_checkpoints_validate
    BEFORE INSERT ON atago.projection_epoch_checkpoints
    FOR EACH ROW
    EXECUTE FUNCTION atago.validate_projection_epoch_checkpoint();

-- Helper read-only agar atago_projector dapat membaca batas frontier aman tanpa SELECT pada payload mentah.
CREATE OR REPLACE FUNCTION atago.read_frontier_bounds(p_tenant_id uuid)
RETURNS TABLE (
    min_pending_occurred_at_us               bigint,
    min_releasable_quarantine_occurred_at_us bigint,
    max_ledger_seq                           bigint
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, atago
AS $$
BEGIN
    IF p_tenant_id IS DISTINCT FROM atago.current_tenant() THEN
        RAISE EXCEPTION 'tenant mismatch in read_frontier_bounds'
            USING ERRCODE = '42501';
    END IF;

    RETURN QUERY
    SELECT
        (SELECT MIN(p.occurred_at_us)
         FROM atago.pending_causal_events p
         WHERE p.tenant_id = p_tenant_id),
        (SELECT MIN(q.occurred_at_us)
         FROM atago.quarantined_deltas q
         WHERE q.tenant_id = p_tenant_id
           AND q.quarantine_reason IN ('CLOCK_ROLLBACK_SUSPECTED', 'OFFLINE_WINDOW_EXCEEDED')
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
           )),
        (SELECT COALESCE(MAX(l.seq), 0)::bigint
         FROM atago.append_only_ledger l
         WHERE l.tenant_id = p_tenant_id);
END;
$$;

-- Least-privilege table & function grants
REVOKE ALL ON TABLE
    atago.quarantine_expirations,
    atago.pending_causal_expirations,
    atago.projection_epoch_checkpoints,
    atago.projection_epoch_checkpoint_items,
    atago.projection_epoch_checkpoint_sales
FROM PUBLIC;

GRANT SELECT, INSERT ON TABLE
    atago.quarantine_expirations,
    atago.pending_causal_expirations
TO atago_admit;

GRANT SELECT, INSERT ON TABLE
    atago.projection_epoch_checkpoints,
    atago.projection_epoch_checkpoint_items,
    atago.projection_epoch_checkpoint_sales
TO atago_projector;

GRANT SELECT ON TABLE
    atago.quarantine_expirations,
    atago.pending_causal_expirations,
    atago.projection_epoch_checkpoints,
    atago.projection_epoch_checkpoint_items,
    atago.projection_epoch_checkpoint_sales
TO atago_auditor, atago_owner_reader;

REVOKE ALL ON FUNCTION atago.expire_quarantined_deltas_beyond_ttl(uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.expire_quarantined_deltas_beyond_ttl(uuid, bigint) TO atago_admit;

REVOKE ALL ON FUNCTION atago.expire_pending_causal_beyond_ttl(uuid, bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.expire_pending_causal_beyond_ttl(uuid, bigint) TO atago_admit;

REVOKE ALL ON FUNCTION atago.read_frontier_bounds(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.read_frontier_bounds(uuid) TO atago_projector, atago_admit, atago_auditor, atago_owner_reader;

REVOKE ALL ON FUNCTION atago.read_device_event_statuses(uuid, uuid, uuid[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION atago.read_device_event_statuses(uuid, uuid, uuid[]) TO atago_api_user;

GRANT SELECT (tenant_id, event_id) ON atago.quarantine_expirations TO atago_rls_resolver;

RESET ROLE;

ALTER FUNCTION atago.forbid_release_of_expired_quarantine()
    OWNER TO atago_rls_resolver;
ALTER FUNCTION atago.forbid_lane_b_enqueue_expired_quarantine()
    OWNER TO atago_rls_resolver;
