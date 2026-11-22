SET ROLE atago_migrator;

-- 1. Trigger induk rantai: prev_event_hash harus 32 byte nol (genesis) atau ada di ledger tenant
CREATE OR REPLACE FUNCTION atago.enforce_ledger_parent_exists()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.prev_event_hash = atago.zero_hash32() THEN
        RETURN NEW;
    END IF;

    IF NOT EXISTS (
        SELECT 1
        FROM atago.append_only_ledger l
        WHERE l.tenant_id = NEW.tenant_id
          AND l.event_hash = NEW.prev_event_hash
    ) THEN
        RAISE EXCEPTION 'parent prev_event_hash does not exist in tenant ledger'
            USING ERRCODE = '23503';
    END IF;

    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_ledger_parent_exists
    BEFORE INSERT ON atago.append_only_ledger
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_ledger_parent_exists();

-- 2. Trigger immutability: dilarang keras UPDATE atau DELETE pada buku besar (SAD 13)
CREATE OR REPLACE FUNCTION atago.reject_ledger_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'append_only_ledger and ledger_entries are strictly append-only'
        USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_append_only_ledger_immutable
    BEFORE UPDATE OR DELETE ON atago.append_only_ledger
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_ledger_mutation();

CREATE TRIGGER trg_ledger_entries_immutable
    BEFORE UPDATE OR DELETE ON atago.ledger_entries
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_ledger_mutation();

-- 3. Trigger saldo double-entry (DEFERRABLE INITIALLY DEFERRED)
CREATE OR REPLACE FUNCTION atago.enforce_ledger_double_entry_balance()
RETURNS trigger
LANGUAGE plpgsql
AS $$
DECLARE
    v_count       bigint;
    v_debit_sum   numeric;
    v_credit_sum  numeric;
BEGIN
    SELECT
        COUNT(*),
        COALESCE(SUM(CASE WHEN side = 'DEBIT' THEN amount_minor ELSE 0 END), 0),
        COALESCE(SUM(CASE WHEN side = 'CREDIT' THEN amount_minor ELSE 0 END), 0)
    INTO v_count, v_debit_sum, v_credit_sum
    FROM atago.ledger_entries
    WHERE tenant_id = NEW.tenant_id
      AND event_id = NEW.event_id;

    IF v_count < 2 OR v_debit_sum <= 0 OR v_debit_sum <> v_credit_sum THEN
        RAISE EXCEPTION 'unbalanced or incomplete ledger entries for event % (count=%, debit=%, credit=%)',
            NEW.event_id, v_count, v_debit_sum, v_credit_sum
            USING ERRCODE = '23514';
    END IF;

    RETURN NULL;
END;
$$;

CREATE CONSTRAINT TRIGGER trg_ledger_balanced_entries
    AFTER INSERT ON atago.append_only_ledger
    DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_ledger_double_entry_balance();

RESET ROLE;
