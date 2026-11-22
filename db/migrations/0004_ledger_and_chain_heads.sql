SET ROLE atago_migrator;

CREATE TABLE atago.tenant_chain_heads (
    tenant_id       uuid PRIMARY KEY REFERENCES atago.tenants(tenant_id),
    head_event_id   uuid NOT NULL,
    head_event_hash bytea NOT NULL CHECK (octet_length(head_event_hash) = 32),
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE atago.append_only_ledger (
    seq             bigint GENERATED ALWAYS AS IDENTITY,
    tenant_id       uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id        uuid NOT NULL,
    device_id       uuid NOT NULL,
    prev_event_hash bytea NOT NULL CHECK (octet_length(prev_event_hash) = 32),
    event_hash      bytea NOT NULL CHECK (octet_length(event_hash) = 32),
    occurred_at_us  bigint NOT NULL,
    payload         bytea NOT NULL CHECK (octet_length(payload) > 0),
    reversal_of     uuid NULL,
    seal_key_id     text NOT NULL REFERENCES atago.server_seal_keys(key_id),
    seal_sig        bytea NOT NULL CHECK (octet_length(seal_sig) = 64),
    applied_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT uq_append_only_ledger_tenant_prev_hash UNIQUE (tenant_id, prev_event_hash),
    CONSTRAINT uq_append_only_ledger_tenant_event_hash UNIQUE (tenant_id, event_hash),
    CONSTRAINT chk_append_only_ledger_prev_ne_event CHECK (prev_event_hash <> event_hash)
);

-- ADR-0041: maksimal satu reversal per induk dalam satu tenant
CREATE UNIQUE INDEX uq_ledger_single_reversal_per_parent
    ON atago.append_only_ledger (tenant_id, reversal_of)
    WHERE reversal_of IS NOT NULL;

CREATE TABLE atago.ledger_entries (
    tenant_id    uuid NOT NULL,
    event_id     uuid NOT NULL,
    entry_id     uuid NOT NULL,
    line_no      integer NOT NULL CHECK (line_no >= 0),
    account_code text NOT NULL CHECK (length(trim(account_code)) > 0),
    side         text NOT NULL CHECK (side IN ('DEBIT', 'CREDIT')),
    amount_minor bigint NOT NULL CHECK (amount_minor > 0),
    PRIMARY KEY (tenant_id, event_id, line_no),
    -- ADR-0040: unik antar-event dalam satu tenant, terpisah dari uq_append_only_ledger_tenant_prev_hash
    CONSTRAINT uq_ledger_entries_tenant_entry_id UNIQUE (tenant_id, entry_id),
    CONSTRAINT fk_ledger_entries_event
        FOREIGN KEY (tenant_id, event_id)
        REFERENCES atago.append_only_ledger (tenant_id, event_id)
);

RESET ROLE;
