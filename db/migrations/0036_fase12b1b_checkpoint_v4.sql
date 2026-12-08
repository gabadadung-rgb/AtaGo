SET ROLE atago_migrator;

-- Fase 12B-1B E4 (SPEC-12B1B-008): V4 epoch checkpoint. V4 wraps V3 and additionally binds the
-- item BOM, BOM component, and serial number projection state. Historical checkpoints keep
-- snapshot_hash_v4 = NULL (V3-level). A V4 hash cannot exist without a V3 hash.
ALTER TABLE atago.projection_epoch_checkpoints
    ADD COLUMN snapshot_hash_v4 bytea NULL,
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v4_len
        CHECK (snapshot_hash_v4 IS NULL OR octet_length(snapshot_hash_v4) = 32),
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v4_requires_v3
        CHECK (snapshot_hash_v4 IS NULL OR snapshot_hash_v3 IS NOT NULL);

CREATE TABLE atago.projection_epoch_checkpoint_v4_rows (
    tenant_id      uuid   NOT NULL,
    projector_name text   NOT NULL,
    epoch_seq      bigint NOT NULL,
    table_name     text   NOT NULL CHECK (table_name IN (
        'item_boms', 'item_bom_components', 'serial_numbers'
    )),
    row_key        bytea  NOT NULL CHECK (octet_length(row_key) BETWEEN 1 AND 256),
    canonical_row  bytea  NOT NULL CHECK (octet_length(canonical_row) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, table_name, row_key),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

ALTER TABLE atago.projection_epoch_checkpoint_v4_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_v4_rows FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_v4_rows FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_projection_epoch_checkpoint_v4_rows_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_v4_rows
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT ON atago.projection_epoch_checkpoint_v4_rows TO atago_projector;
GRANT SELECT ON atago.projection_epoch_checkpoint_v4_rows TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.projection_epoch_checkpoint_v4_rows FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
