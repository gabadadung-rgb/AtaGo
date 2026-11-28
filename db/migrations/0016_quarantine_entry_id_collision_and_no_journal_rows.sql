SET ROLE atago_migrator;

-- ADR-0114: arahkan ENTRY_ID_COLLISION dan NO_JOURNAL_ROWS ke karantina permanen
-- pada quarantined_deltas tanpa mengubah fungsi apply_admitted() maupun
-- release_quarantined_to_ledger() (yang tetap menolak alasan di luar waktu/rollback).
ALTER TABLE atago.quarantined_deltas
    DROP CONSTRAINT IF EXISTS chk_quarantined_deltas_reason;

ALTER TABLE atago.quarantined_deltas
    ADD CONSTRAINT chk_quarantined_deltas_reason
    CHECK (quarantine_reason IN (
        'REVOKED_OR_STALE_DEVICE',
        'DUPLICATE_REVERSAL',
        'CLOCK_ROLLBACK_SUSPECTED',
        'OFFLINE_WINDOW_EXCEEDED',
        'ENTRY_ID_COLLISION',
        'NO_JOURNAL_ROWS'
    ));

RESET ROLE;
