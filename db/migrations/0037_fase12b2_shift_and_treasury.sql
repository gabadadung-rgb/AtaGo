SET ROLE atago_migrator;

-- Fase 12B-2: Cashier shift, petty cash payout, treasury, equity, and daily close
-- (RFC 12B-0 v5, §9, §10.5, §11).

CREATE TABLE atago.cashier_shifts (
    tenant_id           uuid   NOT NULL,
    shift_id            uuid   NOT NULL,
    location_id         uuid   NOT NULL,
    opened_by_actor_id  uuid   NULL,
    opening_cash_minor  bigint NULL CHECK (opening_cash_minor IS NULL OR opening_cash_minor >= 1),
    status              text   NOT NULL CHECK (status IN ('OPEN', 'CLOSED')),
    expected_cash_minor bigint NULL CHECK (expected_cash_minor IS NULL OR expected_cash_minor >= 0),
    counted_cash_minor  bigint NULL CHECK (counted_cash_minor IS NULL OR counted_cash_minor >= 0),
    variance_direction  text   NULL CHECK (variance_direction IS NULL OR variance_direction IN ('NONE', 'OVER', 'SHORT')),
    variance_minor      bigint NULL CHECK (variance_minor IS NULL OR variance_minor >= 0),
    total_payout_minor  bigint NOT NULL DEFAULT 0 CHECK (total_payout_minor >= 0),
    needs_review        boolean NOT NULL DEFAULT false,
    opened_event_id     uuid   NULL,
    closed_event_id     uuid   NULL,
    opened_at_us        bigint NULL CHECK (opened_at_us IS NULL OR opened_at_us >= 0),
    closed_at_us        bigint NULL CHECK (closed_at_us IS NULL OR closed_at_us >= 0),
    PRIMARY KEY (tenant_id, shift_id),
    CONSTRAINT chk_cashier_shifts_shift_not_nil
        CHECK (shift_id <> '00000000-0000-0000-0000-000000000000'::uuid),
    CONSTRAINT chk_cashier_shifts_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.treasury_account_balances (
    tenant_id     uuid    NOT NULL,
    location_id   uuid    NOT NULL,
    account_code  text    NOT NULL CHECK (account_code IN (
        'CASH_VAULT', 'BANK_TRANSFER', 'CASH_OVER_SHORT',
        'OPERATING_EXPENSE', 'OWNER_EQUITY', 'OWNER_DRAW'
    )),
    balance_minor bigint  NOT NULL DEFAULT 0,
    needs_review  boolean NOT NULL DEFAULT false,
    last_event_id uuid    NOT NULL,
    PRIMARY KEY (tenant_id, location_id, account_code),
    CONSTRAINT chk_treasury_balances_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

CREATE TABLE atago.treasury_movements (
    tenant_id        uuid   NOT NULL,
    event_id         uuid   NOT NULL,
    event_type       text   NOT NULL CHECK (event_type IN (
        'cash_payout', 'treasury_expense', 'treasury_transfer', 'equity_movement'
    )),
    location_id      uuid   NOT NULL,
    ref_id           uuid   NOT NULL,
    debit_account    text   NOT NULL,
    credit_account   text   NOT NULL,
    amount_minor     bigint NOT NULL CHECK (amount_minor >= 1),
    expense_category text   NOT NULL DEFAULT '',
    external_ref     text   NOT NULL DEFAULT '',
    note             text   NOT NULL DEFAULT '',
    occurred_at_us   bigint NOT NULL CHECK (occurred_at_us >= 0),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE TABLE atago.daily_closes (
    tenant_id             uuid    NOT NULL,
    location_id           uuid    NOT NULL,
    business_date_utc     date    NOT NULL,
    closed_shift_ids      uuid[]  NOT NULL,
    total_net_sales_minor bigint  NOT NULL CHECK (total_net_sales_minor >= 0),
    needs_review          boolean NOT NULL DEFAULT false,
    win_occurred_at_us    bigint  NOT NULL CHECK (win_occurred_at_us >= 0),
    win_actor_id          bytea   NOT NULL CHECK (octet_length(win_actor_id) = 16),
    win_event_id          bytea   NOT NULL CHECK (octet_length(win_event_id) = 16),
    PRIMARY KEY (tenant_id, location_id, business_date_utc),
    CONSTRAINT chk_daily_closes_location_not_nil
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'::uuid)
);

DO $$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'cashier_shifts', 'treasury_account_balances', 'treasury_movements', 'daily_closes'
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

GRANT SELECT, INSERT, UPDATE ON atago.cashier_shifts, atago.treasury_account_balances, atago.daily_closes TO atago_projector;
GRANT SELECT, INSERT ON atago.treasury_movements TO atago_projector;

GRANT SELECT ON atago.cashier_shifts, atago.treasury_account_balances, atago.treasury_movements, atago.daily_closes
    TO atago_owner_reader, atago_auditor;
GRANT SELECT ON atago.cashier_shifts TO atago_cashier_reader;
REVOKE ALL ON atago.treasury_account_balances, atago.treasury_movements, atago.daily_closes
    FROM atago_cashier_reader, PUBLIC;

RESET ROLE;
