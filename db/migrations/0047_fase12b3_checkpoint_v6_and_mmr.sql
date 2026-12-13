SET ROLE atago_migrator;

-- Fase 12B-3, irisan V6-beta (ADR-0168 D1..D5, D11, D13; SPEC-12B3-009, SPEC-12B3-035):
-- Checkpoint Epoch V6 membungkus V5, menyegel 7 tabel mutable 12B-3 pada
-- projection_epoch_checkpoint_v6_rows, menyegel 7 tabel append-only 12B-3 lewat digest
-- streaming O(1), dan mengikat rantai event tenant lewat MMR Peaks (mmr_leaf_count,
-- mmr_root, mmr_peaks).
-- Setelah satu epoch V6 tersegel untuk suatu (tenant_id, projector_name), pemicu basis data
-- menolak pembuatan epoch baru tanpa V6 (larangan turun versi).

ALTER TABLE atago.projection_epoch_checkpoints
    ADD COLUMN snapshot_hash_v6 bytea  NULL,
    ADD COLUMN mmr_leaf_count   bigint NULL,
    ADD COLUMN mmr_root         bytea  NULL,
    ADD COLUMN mmr_peaks        bytea  NULL,
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v6_len
        CHECK (snapshot_hash_v6 IS NULL OR octet_length(snapshot_hash_v6) = 32),
    ADD CONSTRAINT chk_projection_epoch_snapshot_hash_v6_requires_v5
        CHECK (snapshot_hash_v6 IS NULL OR snapshot_hash_v5 IS NOT NULL),
    ADD CONSTRAINT chk_projection_epoch_v6_mmr_all_or_none
        CHECK (
            (snapshot_hash_v6 IS NULL AND mmr_leaf_count IS NULL AND mmr_root IS NULL AND mmr_peaks IS NULL)
            OR (snapshot_hash_v6 IS NOT NULL AND mmr_leaf_count IS NOT NULL AND mmr_root IS NOT NULL AND mmr_peaks IS NOT NULL)
        ),
    ADD CONSTRAINT chk_projection_epoch_mmr_leaf_count_nonneg
        CHECK (mmr_leaf_count IS NULL OR mmr_leaf_count >= 0),
    ADD CONSTRAINT chk_projection_epoch_mmr_root_len
        CHECK (mmr_root IS NULL OR octet_length(mmr_root) = 32),
    ADD CONSTRAINT chk_projection_epoch_mmr_peaks_len
        CHECK (
            mmr_peaks IS NULL OR (
                octet_length(mmr_peaks) <= 2048
                AND octet_length(mmr_peaks) % 32 = 0
                AND octet_length(mmr_peaks) = bit_count(mmr_leaf_count::bit(64)) * 32
            )
        );

CREATE TABLE atago.projection_epoch_checkpoint_v6_rows (
    tenant_id      uuid   NOT NULL,
    projector_name text   NOT NULL,
    epoch_seq      bigint NOT NULL,
    table_name     text   NOT NULL CHECK (table_name IN (
        'customer_credit_policies',
        'customer_advance_balances',
        'ar_open_invoices',
        'container_location_balances',
        'customer_container_balances',
        'supplier_container_balances',
        'daily_account_rollups'
    )),
    row_key        bytea  NOT NULL CHECK (octet_length(row_key) BETWEEN 1 AND 256),
    canonical_row  bytea  NOT NULL CHECK (octet_length(canonical_row) BETWEEN 1 AND 65536),
    PRIMARY KEY (tenant_id, projector_name, epoch_seq, table_name, row_key),
    FOREIGN KEY (tenant_id, projector_name, epoch_seq)
        REFERENCES atago.projection_epoch_checkpoints (tenant_id, projector_name, epoch_seq)
);

ALTER TABLE atago.projection_epoch_checkpoint_v6_rows ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.projection_epoch_checkpoint_v6_rows FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.projection_epoch_checkpoint_v6_rows FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE TRIGGER trg_projection_epoch_checkpoint_v6_rows_immutable
    BEFORE UPDATE OR DELETE ON atago.projection_epoch_checkpoint_v6_rows
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_epoch_append_only_mutation();

GRANT SELECT, INSERT
    ON atago.projection_epoch_checkpoint_v6_rows
    TO atago_projector;

GRANT SELECT
    ON atago.projection_epoch_checkpoint_v6_rows
    TO atago_owner_reader, atago_auditor;

REVOKE ALL
    ON atago.projection_epoch_checkpoint_v6_rows
    FROM atago_cashier_reader, atago_api_user, PUBLIC;

CREATE OR REPLACE FUNCTION atago.forbid_checkpoint_v6_downgrade()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF NEW.snapshot_hash_v6 IS NULL AND EXISTS (
        SELECT 1
        FROM atago.projection_epoch_checkpoints
        WHERE tenant_id = NEW.tenant_id
          AND projector_name = NEW.projector_name
          AND snapshot_hash_v6 IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'cannot downgrade epoch checkpoint after V6 has been sealed'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.forbid_checkpoint_v6_downgrade() FROM PUBLIC;

CREATE TRIGGER trg_projection_epoch_checkpoints_no_v6_downgrade
    BEFORE INSERT ON atago.projection_epoch_checkpoints
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_checkpoint_v6_downgrade();

RESET ROLE;
