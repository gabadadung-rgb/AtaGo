SET ROLE atago_migrator;

CREATE TABLE atago.quarantined_deltas (
    tenant_id         uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id          uuid NOT NULL,
    device_id         uuid NOT NULL,
    quarantine_reason text NOT NULL CHECK (quarantine_reason IN ('REVOKED_OR_STALE_DEVICE', 'DUPLICATE_REVERSAL')),
    reversal_of       uuid NULL,
    occurred_at_us    bigint NOT NULL,
    payload           bytea NOT NULL CHECK (octet_length(payload) > 0),
    seal_key_id       text NOT NULL REFERENCES atago.server_seal_keys(key_id),
    seal_sig          bytea NOT NULL CHECK (octet_length(seal_sig) = 64),
    quarantined_at    timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX idx_quarantined_deltas_tenant_reversal_of
    ON atago.quarantined_deltas (tenant_id, reversal_of)
    WHERE reversal_of IS NOT NULL;

CREATE TABLE atago.pending_causal_events (
    tenant_id      uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id       uuid NOT NULL,
    device_id      uuid NOT NULL,
    reversal_of    uuid NOT NULL,
    occurred_at_us bigint NOT NULL,
    payload        bytea NOT NULL CHECK (octet_length(payload) > 0),
    seal_key_id    text NOT NULL REFERENCES atago.server_seal_keys(key_id),
    seal_sig       bytea NOT NULL CHECK (octet_length(seal_sig) = 64),
    parked_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX idx_pending_causal_tenant_parent
    ON atago.pending_causal_events (tenant_id, reversal_of);

CREATE TABLE atago.projection_offsets (
    tenant_id       uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    projector_name  text NOT NULL CHECK (length(trim(projector_name)) > 0),
    last_ledger_seq bigint NOT NULL DEFAULT 0 CHECK (last_ledger_seq >= 0),
    updated_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, projector_name)
);

RESET ROLE;
