SET ROLE atago_migrator;

-- Fase 12B-1A, slice D1 (errata E-040..E-053): master data projections.
-- Whole-record latest-wins (E-046): each parent row stores the winner key
-- (occurred_at_us, actor_id, event_id); children are replaced together with the parent.
-- A zero uuid in location_id means "central / all locations" (E-049).
-- No foreign keys between master tables: offline events may arrive out of order.
-- atago_cashier_reader receives no privilege on these tables (E-051).

CREATE TABLE atago.locations (
    tenant_id          uuid    NOT NULL,
    location_id        uuid    NOT NULL,
    location_code      text    NOT NULL CHECK (length(trim(location_code)) > 0 AND octet_length(location_code) <= 64),
    location_name      text    NOT NULL CHECK (length(trim(location_name)) > 0 AND octet_length(location_name) <= 256),
    location_type      text    NOT NULL CHECK (location_type IN ('STORE', 'WAREHOUSE')),
    is_active          boolean NOT NULL,
    default_tax_mode   text    NOT NULL CHECK (default_tax_mode IN ('NONE', 'EXCLUSIVE', 'INCLUSIVE')),
    default_tax_bps    bigint  NOT NULL CHECK (default_tax_bps >= 0),
    win_occurred_at_us bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id       bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id       bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, location_id)
);

CREATE TABLE atago.catalog_uoms (
    tenant_id                  uuid    NOT NULL,
    item_id                    uuid    NOT NULL,
    location_id                uuid    NOT NULL,
    base_uom_code              text    NOT NULL CHECK (length(trim(base_uom_code)) > 0 AND octet_length(base_uom_code) <= 32),
    parent_product_id          uuid    NULL,
    variant_attributes         jsonb   NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(variant_attributes) = 'object'),
    allow_open_price           boolean NOT NULL,
    min_unit_price_minor       bigint  NOT NULL CHECK (min_unit_price_minor >= 0),
    track_inventory            boolean NOT NULL,
    is_consignment             boolean NOT NULL,
    require_serial             boolean NOT NULL,
    tax_mode                   text    NOT NULL CHECK (tax_mode IN ('NONE', 'EXCLUSIVE', 'INCLUSIVE')),
    tax_bps                    bigint  NOT NULL CHECK (tax_bps >= 0),
    container_is_returnable    boolean NOT NULL DEFAULT false,
    container_deposit_minor    bigint  NOT NULL DEFAULT 0 CHECK (container_deposit_minor >= 0),
    container_sale_price_minor bigint  NOT NULL DEFAULT 0 CHECK (container_sale_price_minor >= 0),
    win_occurred_at_us         bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id               bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id               bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, item_id, location_id),
    CONSTRAINT chk_catalog_uoms_consignment_tracks_stock
        CHECK (NOT is_consignment OR track_inventory),
    CONSTRAINT chk_catalog_uoms_locked_price_has_no_floor
        CHECK (allow_open_price OR min_unit_price_minor = 0),
    CONSTRAINT chk_catalog_uoms_unreturnable_has_no_deposit
        CHECK (container_is_returnable OR (container_deposit_minor = 0 AND container_sale_price_minor = 0))
);

CREATE TABLE atago.catalog_uom_options (
    tenant_id                  uuid    NOT NULL,
    item_id                    uuid    NOT NULL,
    location_id                uuid    NOT NULL,
    uom_code                   text    NOT NULL CHECK (length(trim(uom_code)) > 0 AND octet_length(uom_code) <= 32),
    barcode                    text    NOT NULL DEFAULT '' CHECK (octet_length(barcode) <= 64),
    base_units_per_unit_scaled bigint  NOT NULL CHECK (base_units_per_unit_scaled > 0),
    is_fractional              boolean NOT NULL,
    min_step_scaled            bigint  NOT NULL CHECK (min_step_scaled >= 0),
    unit_price_minor           bigint  NOT NULL CHECK (unit_price_minor >= 0),
    auto_unpack                boolean NOT NULL,
    duplicate_barcode_warning  boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, item_id, location_id, uom_code),
    FOREIGN KEY (tenant_id, item_id, location_id)
        REFERENCES atago.catalog_uoms (tenant_id, item_id, location_id)
);

CREATE INDEX idx_catalog_uom_options_barcode
    ON atago.catalog_uom_options (tenant_id, barcode)
    WHERE barcode <> '';

CREATE TABLE atago.catalog_uom_price_tiers (
    tenant_id          uuid   NOT NULL,
    item_id            uuid   NOT NULL,
    location_id        uuid   NOT NULL,
    uom_code           text   NOT NULL,
    customer_tier_code text   NOT NULL CHECK (length(trim(customer_tier_code)) > 0 AND octet_length(customer_tier_code) <= 32),
    min_qty_scaled     bigint NOT NULL CHECK (min_qty_scaled >= 1),
    unit_price_minor   bigint NOT NULL CHECK (unit_price_minor >= 0),
    PRIMARY KEY (tenant_id, item_id, location_id, uom_code, customer_tier_code, min_qty_scaled),
    FOREIGN KEY (tenant_id, item_id, location_id, uom_code)
        REFERENCES atago.catalog_uom_options (tenant_id, item_id, location_id, uom_code)
);

CREATE TABLE atago.price_books (
    tenant_id          uuid    NOT NULL,
    price_book_id      uuid    NOT NULL,
    price_book_code    text    NOT NULL CHECK (price_book_code IN ('WALK_IN', 'GOFOOD', 'GRABFOOD', 'RESELLER', 'CONTRACT')),
    location_id        uuid    NOT NULL,
    customer_id        uuid    NULL,
    is_active          boolean NOT NULL,
    win_occurred_at_us bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id       bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id       bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, price_book_id),
    CONSTRAINT chk_price_books_customer_iff_contract
        CHECK ((price_book_code = 'CONTRACT') = (customer_id IS NOT NULL))
);

CREATE TABLE atago.price_book_entries (
    tenant_id        uuid   NOT NULL,
    price_book_id    uuid   NOT NULL,
    item_id          uuid   NOT NULL,
    uom_code         text   NOT NULL CHECK (length(trim(uom_code)) > 0 AND octet_length(uom_code) <= 32),
    unit_price_minor bigint NOT NULL CHECK (unit_price_minor >= 0),
    PRIMARY KEY (tenant_id, price_book_id, item_id, uom_code),
    FOREIGN KEY (tenant_id, price_book_id)
        REFERENCES atago.price_books (tenant_id, price_book_id)
);

CREATE TABLE atago.promos (
    tenant_id          uuid    NOT NULL,
    promo_id           uuid    NOT NULL,
    promo_code         text    NOT NULL CHECK (length(trim(promo_code)) > 0 AND octet_length(promo_code) <= 32),
    location_id        uuid    NOT NULL,
    start_at_utc       bigint  NOT NULL CHECK (start_at_utc >= 0),
    end_at_utc         bigint  NOT NULL CHECK (end_at_utc >= 0),
    discount_type      text    NOT NULL CHECK (discount_type IN ('PERCENT_BPS', 'FIXED_MINOR')),
    discount_value     bigint  NOT NULL CHECK (discount_value >= 1),
    stackable          boolean NOT NULL,
    is_active          boolean NOT NULL,
    win_occurred_at_us bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id       bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id       bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, promo_id),
    CONSTRAINT chk_promos_schedule_order CHECK (end_at_utc > start_at_utc),
    CONSTRAINT chk_promos_percent_within_hundred
        CHECK (discount_type <> 'PERCENT_BPS' OR discount_value <= 10000)
);

CREATE TABLE atago.promo_targets (
    tenant_id      uuid   NOT NULL,
    promo_id       uuid   NOT NULL,
    item_id        uuid   NOT NULL,
    uom_code       text   NOT NULL CHECK (length(trim(uom_code)) > 0 AND octet_length(uom_code) <= 32),
    min_qty_scaled bigint NOT NULL CHECK (min_qty_scaled >= 0),
    PRIMARY KEY (tenant_id, promo_id, item_id, uom_code),
    FOREIGN KEY (tenant_id, promo_id)
        REFERENCES atago.promos (tenant_id, promo_id)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'locations', 'catalog_uoms', 'catalog_uom_options', 'catalog_uom_price_tiers',
        'price_books', 'price_book_entries', 'promos', 'promo_targets'
    ] LOOP
        EXECUTE format('ALTER TABLE atago.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE atago.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON atago.%I FOR ALL '
            'USING (tenant_id = atago.current_tenant()) '
            'WITH CHECK (tenant_id = atago.current_tenant())', t);
    END LOOP;
END
$$;

-- Projector: write parents; children may also be deleted (replaced with their parent).
-- Ledger and projected_events keep their no-DELETE rule (CLAUDE.md section 5.4).
GRANT SELECT, INSERT, UPDATE ON
    atago.locations,
    atago.catalog_uoms,
    atago.price_books,
    atago.promos
TO atago_projector;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    atago.catalog_uom_options,
    atago.catalog_uom_price_tiers,
    atago.price_book_entries,
    atago.promo_targets
TO atago_projector;

GRANT SELECT ON
    atago.locations,
    atago.catalog_uoms,
    atago.catalog_uom_options,
    atago.catalog_uom_price_tiers,
    atago.price_books,
    atago.price_book_entries,
    atago.promos,
    atago.promo_targets
TO atago_owner_reader, atago_auditor;

RESET ROLE;
