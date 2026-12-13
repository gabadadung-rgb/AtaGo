SET ROLE atago_migrator;

-- Fase 12B-3F, irisan 3F-epsilon (errata E-191 / ADR-0166 D8):
-- Selaraskan constraint counter_account pada atago.supplier_ap_settlements dengan
-- kontrak domain ap_settlement.rs (TreasuryAccount: CASH_VAULT | BANK_TRANSFER)
-- dan ar_ap_adjustment.rs (SUPPLIER_REBATE: OTHER_INCOME).
-- Migrasi 0042 tetap immutable; pembetulan constraint diterapkan secara append-only.

ALTER TABLE atago.supplier_ap_settlements
    DROP CONSTRAINT IF EXISTS supplier_ap_settlements_counter_account_check;

ALTER TABLE atago.supplier_ap_settlements
    ADD CONSTRAINT supplier_ap_settlements_counter_account_check
    CHECK (counter_account IN ('CASH_VAULT', 'BANK_TRANSFER', 'OTHER_INCOME'));

RESET ROLE;
