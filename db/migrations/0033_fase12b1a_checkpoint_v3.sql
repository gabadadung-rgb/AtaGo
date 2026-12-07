SET ROLE atago_migrator;

-- Fase 12B-1A D4: immutable V3 checkpoint rows for master, per-batch stock, and MAC balances.
ALTER TABLE atago.projection_epoch_checkpoints
    ADD COLUMN snapshot_hash_v3 bytea NULL
    CONSTRAINT chk_projection_epoch_snapshot_hash_v3_len
    CHECK (snapshot_hash_v3 IS NULL OR octet_length(snapshot_hash_v3) = 32);

CREATE TABLE atago.projection_epoch_checkpoint_master (
    tenant_id      uuid NOT NULL,
    projector_name text NOT NULL,
    epoch_seq      bigint NOT NULL,
    table_name     text NOT NULL CHECK (table_name IN (
        'locations', 'catalog_uoms', 'catalog_uom_options', 'catalog_uom_price_tiers',
        'price_books', 'price_book_entries', 'promos', 'promo_targets'
    )),
    row_key        bytea NOT NULL CHECK (octet_length(row_key) BETWEEN 1 AND 256),
    canonical_row bytea NOT NULL CHECK (octet_length(canonical_row) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, table_name, row_key),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_stock (
    tenant_id     uuid NOT NULL,
    projector_name text NOT NULL,
    epoch_seq      bigint NOT NULL,
    location_id    uuid NOT NULL,
    item_id        uuid NOT NULL,
    batch_code     text NOT NULL CHECK (octet_length(batch_code) <= 32),
    expiry_date    date NOT NULL,
    qty            numeric(18,4) NOT NULL,
    needs_review   boolean NOT NULL,
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, location_id, item_id, batch_code, expiry_date),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

CREATE TABLE atago.projection_epoch_checkpoint_stock_cost (
    tenant_id           uuid NOT NULL,
    projector_name      text NOT NULL,
    epoch_seq           bigint NOT NULL,
    location_id         uuid NOT NULL,
    item_id             uuid NOT NULL,
    owned_qty           numeric(18,4) NOT NULL,
    total_cost_minor    bigint NOT NULL CHECK (total_cost_minor >= 0),
    avg_unit_cost_minor bigint NOT NULL CHECK (avg_unit_cost_minor >= 0),
    needs_review        boolean NOT NULL,
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, location_id, item_id),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'projection_epoch_checkpoint_master',
        'projection_epoch_checkpoint_stock',
        'projection_epoch_checkpoint_stock_cost'
    ] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())', t);
        EXECUTE format(
            'CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON atago.%I '
            'FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation()',
            'trg_' || t || '_immutable', t);
    END LOOP;
END
$$;

GRANT SELECT, INSERT ON
    atago.projection_epoch_checkpoint_master,
    atago.projection_epoch_checkpoint_stock,
    atago.projection_epoch_checkpoint_stock_cost
TO atago_projector;
GRANT SELECT ON
    atago.projection_epoch_checkpoint_master,
    atago.projection_epoch_checkpoint_stock,
    atago.projection_epoch_checkpoint_stock_cost
TO atago_owner_reader, atago_auditor;
REVOKE ALL ON
    atago.projection_epoch_checkpoint_master,
    atago.projection_epoch_checkpoint_stock,
    atago.projection_epoch_checkpoint_stock_cost
FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
