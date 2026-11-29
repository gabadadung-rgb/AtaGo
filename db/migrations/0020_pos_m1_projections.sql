SET ROLE atago_migrator;

-- ADR-0121 Irisan B: tabel siklus hidup proyeksi event & view katalog kasir lengkap.

CREATE TABLE atago.projected_events (
    tenant_id            uuid        NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id             uuid        NOT NULL,
    event_type           text        NOT NULL CHECK (length(trim(event_type)) > 0),
    status               text        NOT NULL CHECK (status IN ('ACTIVE', 'REVERSED')),
    reversed_by_event_id uuid        NULL,
    projected_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_projected_events_reversal_consistency CHECK (
        (status = 'ACTIVE' AND reversed_by_event_id IS NULL)
        OR (
            status = 'REVERSED'
            AND reversed_by_event_id IS NOT NULL
            AND reversed_by_event_id <> event_id
        )
    )
);

CREATE OR REPLACE FUNCTION atago.enforce_projected_event_transition()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'projected_events cannot be deleted'
            USING ERRCODE = '42501';
    END IF;

    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.event_type IS DISTINCT FROM OLD.event_type THEN
        RAISE EXCEPTION 'projected_events identity columns are immutable'
            USING ERRCODE = '42501';
    END IF;

    IF OLD.status = 'ACTIVE'
       AND NEW.status = 'REVERSED'
       AND NEW.reversed_by_event_id IS NOT NULL
       AND NEW.reversed_by_event_id <> OLD.event_id THEN
        RETURN NEW;
    END IF;

    RAISE EXCEPTION 'invalid projected_events status transition (% -> %)', OLD.status, NEW.status
        USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_projected_events_guard
    BEFORE UPDATE OR DELETE ON atago.projected_events
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_projected_event_transition();

ALTER TABLE atago.projected_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projected_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON atago.projected_events
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE OR REPLACE VIEW atago.v_active_cashier_catalog
WITH (security_invoker = true)
AS
SELECT
    tenant_id,
    item_id,
    sku,
    item_name,
    selling_price_minor,
    stock_qty,
    oversell_flag,
    is_active,
    updated_at
FROM atago.cashier_catalog_projections
WHERE sku IS NOT NULL
  AND item_name IS NOT NULL
  AND selling_price_minor IS NOT NULL
  AND is_active = true;

RESET ROLE;

REVOKE ALL ON atago.projected_events FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON atago.projected_events TO atago_projector;
GRANT SELECT ON atago.projected_events TO
    atago_owner_reader,
    atago_auditor;

REVOKE ALL ON atago.v_active_cashier_catalog FROM PUBLIC;
GRANT SELECT ON atago.v_active_cashier_catalog TO
    atago_cashier_reader,
    atago_owner_reader,
    atago_auditor;
