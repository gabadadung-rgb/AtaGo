SET ROLE atago_migrator;

-- Fase 12B-1B, slice E1-b: item bill-of-materials projection (SPEC-12B1B-001..003, -007, -009).
-- Same whole-record latest-wins rule as 0030 (E-046): the parent row stores the winner key
-- (occurred_at_us, actor_id, event_id) and its components are replaced together with it.
-- One BOM per parent item, tenant-wide (the payload carries no location_id).
-- No foreign keys to the catalog: offline events may arrive out of order.
-- atago_cashier_reader receives no privilege on these tables (same rule as E-051).

CREATE TABLE atago.item_boms (
    tenant_id          uuid   NOT NULL,
    parent_item_id     uuid   NOT NULL,
    win_occurred_at_us bigint NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id       bytea  NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id       bytea  NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, parent_item_id),
    CONSTRAINT chk_item_boms_parent_not_nil
        CHECK (parent_item_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.item_bom_components (
    tenant_id                 uuid   NOT NULL,
    parent_item_id            uuid   NOT NULL,
    component_item_id         uuid   NOT NULL,
    component_base_qty_scaled bigint NOT NULL CHECK (component_base_qty_scaled >= 1),
    PRIMARY KEY (tenant_id, parent_item_id, component_item_id),
    CONSTRAINT chk_item_bom_components_not_self
        CHECK (component_item_id <> parent_item_id),
    CONSTRAINT chk_item_bom_components_not_nil
        CHECK (component_item_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    FOREIGN KEY (tenant_id, parent_item_id)
        REFERENCES atago.item_boms (tenant_id, parent_item_id)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['item_boms', 'item_bom_components'] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())', t);
    END LOOP;
END
$$;

-- Projector: write the parent; components may also be deleted (replaced with their parent).
GRANT SELECT, INSERT, UPDATE ON atago.item_boms TO atago_projector;
GRANT SELECT, INSERT, UPDATE, DELETE ON atago.item_bom_components TO atago_projector;

GRANT SELECT ON atago.item_boms, atago.item_bom_components TO atago_owner_reader, atago_auditor;

RESET ROLE;
