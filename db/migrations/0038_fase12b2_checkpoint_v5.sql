SET ROLE atago_migrator;

-- Fase 12B-2 (SPEC-12B2-005): V5 epoch checkpoint. V5 wraps V4 and additionally binds the
-- cashier shift, treasury balance, treasury movement, and daily close projection state.
-- Historical checkpoints keep snapshot_hash_v5 = NULL (V4-level). A V5 hash cannot exist
-- without a V4 hash.
ALTER TABLE atago.projection_epoch_checkpoints
    ADD COLUMN snapshot_hash_v5 bytea NULL,
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v5_len
        CHECK (snapshot_hash_v5 IS NULL OR octet_length(snapshot_hash_v5) = 32),
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v5_requires_v4
        CHECK (snapshot_hash_v5 IS NULL OR snapshot_hash_v4 IS NOT NULL);

CREATE TABLE atago.projection_epoch_checkpoint_v5_rows (
    tenant_id      uuid   NOT NULL,
    projector_name text   NOT NULL,
    epoch_seq      bigint NOT NULL,
    table_name     text   NOT NULL CHECK (table_name IN (
        'cashier_shifts', 'treasury_account_balances', 'treasury_movements', 'daily_closes'
    )),
    row_key        bytea  NOT NULL CHECK (octet_length(row_key) BETWEEN 1 AND 256),
    canonical_row  bytea  NOT NULL CHECK (octet_length(canonical_row) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, table_name, row_key),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

ALTER TABLE atago.projection_epoch_checkpoint_v5_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_v5_rows FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_v5_rows FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_projection_epoch_checkpoint_v5_rows_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_v5_rows
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT ON atago.projection_epoch_checkpoint_v5_rows TO atago_projector;
GRANT SELECT ON atago.projection_epoch_checkpoint_v5_rows TO atago_owner_reader, atago_auditor;
REVOKE ALL ON atago.projection_epoch_checkpoint_v5_rows FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
