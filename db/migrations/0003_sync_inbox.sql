SET ROLE atago_migrator;

CREATE TABLE atago.sync_inbox (
    tenant_id            uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    event_id             uuid NOT NULL,
    device_id            uuid NOT NULL,
    device_prev_hash     bytea NOT NULL CHECK (octet_length(device_prev_hash) = 32),
    occurred_at_us       bigint NOT NULL,
    payload              bytea NOT NULL CHECK (octet_length(payload) > 0),
    sig_ed25519          bytea NOT NULL CHECK (octet_length(sig_ed25519) = 64),
    sig_mldsa65          bytea NOT NULL CHECK (octet_length(sig_mldsa65) = 3309),
    sig_actor_ed25519    bytea NOT NULL CHECK (octet_length(sig_actor_ed25519) = 64),
    approver_actor_id    uuid NULL,
    sig_approver_ed25519 bytea NULL CHECK (sig_approver_ed25519 IS NULL OR octet_length(sig_approver_ed25519) = 64),
    received_at          timestamptz NOT NULL DEFAULT now(),
    claimed_at           timestamptz NULL,
    claimed_by           text NULL,
    processed_at         timestamptz NULL,
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX idx_sync_inbox_unprocessed
    ON atago.sync_inbox (tenant_id, received_at)
    WHERE processed_at IS NULL;

CREATE OR REPLACE FUNCTION atago.enforce_sync_inbox_update_columns()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
       OR NEW.event_id IS DISTINCT FROM OLD.event_id
       OR NEW.device_id IS DISTINCT FROM OLD.device_id
       OR NEW.device_prev_hash IS DISTINCT FROM OLD.device_prev_hash
       OR NEW.occurred_at_us IS DISTINCT FROM OLD.occurred_at_us
       OR NEW.payload IS DISTINCT FROM OLD.payload
       OR NEW.sig_ed25519 IS DISTINCT FROM OLD.sig_ed25519
       OR NEW.sig_mldsa65 IS DISTINCT FROM OLD.sig_mldsa65
       OR NEW.sig_actor_ed25519 IS DISTINCT FROM OLD.sig_actor_ed25519
       OR NEW.approver_actor_id IS DISTINCT FROM OLD.approver_actor_id
       OR NEW.sig_approver_ed25519 IS DISTINCT FROM OLD.sig_approver_ed25519
       OR NEW.received_at IS DISTINCT FROM OLD.received_at THEN
        RAISE EXCEPTION 'sync_inbox UPDATE may only modify claimed_at, claimed_by, and processed_at'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

CREATE TRIGGER trg_sync_inbox_immutable_payload
    BEFORE UPDATE ON atago.sync_inbox
    FOR EACH ROW
    EXECUTE FUNCTION atago.enforce_sync_inbox_update_columns();

RESET ROLE;
