SET ROLE atago_migrator;

-- Fase 12B-3, irisan V6-beta (ADR-0168 D6, D7-B1, D8):
-- Tabel agregat harian per (tenant_id, location_id, business_date_utc, account_code).
-- location_id mengizinkan UUID nol khusus 3 jalur lama/umum (LEGACY_UNSCOPED_LOCATION_ID);
-- 19 jalur modern wajib location_id non-nol yang ditegakkan fail-closed oleh proyektor Rust.
-- Tanpa foreign key lintas tabel proyeksi (selaras E-054, 0040..0045).
-- Zero-HPP: atago_cashier_reader, atago_api_user, dan PUBLIC ditolak seluruhnya (REVOKE ALL).

CREATE TABLE atago.daily_account_rollups (
    tenant_id         uuid   NOT NULL,
    location_id       uuid   NOT NULL,
    business_date_utc date   NOT NULL CHECK (
        business_date_utc >= DATE '1970-01-01'
        AND business_date_utc <= DATE '9999-12-31'
    ),
    account_code      text   NOT NULL CHECK (
        octet_length(account_code) BETWEEN 1 AND 64
        AND btrim(account_code) <> ''
        AND account_code !~ '[[:cntrl:]]'
    ),
    debit_minor       bigint NOT NULL DEFAULT 0 CHECK (debit_minor >= 0),
    credit_minor      bigint NOT NULL DEFAULT 0 CHECK (credit_minor >= 0),
    entry_count       bigint NOT NULL DEFAULT 0 CHECK (entry_count >= 0),
    PRIMARY KEY (tenant_id, location_id, business_date_utc, account_code)
);

CREATE INDEX idx_daily_account_rollups_date
    ON atago.daily_account_rollups (tenant_id, business_date_utc, location_id);

ALTER TABLE atago.daily_account_rollups ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.daily_account_rollups FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.daily_account_rollups FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

CREATE OR REPLACE FUNCTION atago.forbid_daily_account_rollups_delete()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'daily_account_rollups forbids DELETE'
        USING ERRCODE = '42501';
END;
$$;

REVOKE ALL ON FUNCTION atago.forbid_daily_account_rollups_delete() FROM PUBLIC;

CREATE TRIGGER trg_daily_account_rollups_no_delete
    BEFORE DELETE ON atago.daily_account_rollups
    FOR EACH ROW EXECUTE FUNCTION atago.forbid_daily_account_rollups_delete();

GRANT SELECT, INSERT, UPDATE
    ON atago.daily_account_rollups
    TO atago_projector;

GRANT SELECT
    ON atago.daily_account_rollups
    TO atago_owner_reader, atago_auditor;

REVOKE ALL
    ON atago.daily_account_rollups
    FROM atago_cashier_reader, atago_api_user, PUBLIC;

RESET ROLE;
