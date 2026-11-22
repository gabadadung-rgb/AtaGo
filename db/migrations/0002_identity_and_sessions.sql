SET ROLE atago_migrator;

CREATE TABLE atago.tenants (
    tenant_id  uuid PRIMARY KEY,
    name       text NOT NULL CHECK (length(trim(name)) > 0),
    created_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE atago.tenant_devices (
    tenant_id        uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    device_id        uuid NOT NULL,
    ed25519_pub      bytea NOT NULL CHECK (octet_length(ed25519_pub) = 32),
    mldsa65_pub      bytea NULL CHECK (mldsa65_pub IS NULL OR octet_length(mldsa65_pub) = 1952),
    status           text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'STALE', 'REVOKED')),
    device_head_hash bytea NOT NULL DEFAULT atago.zero_hash32() CHECK (octet_length(device_head_hash) = 32),
    last_seen_at     timestamptz NOT NULL DEFAULT now(),
    revoked_at       timestamptz NULL,
    lease_expires_at timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, device_id)
);

CREATE TABLE atago.actors (
    tenant_id   uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    actor_id    uuid NOT NULL,
    ed25519_pub bytea NOT NULL CHECK (octet_length(ed25519_pub) = 32),
    status      text NOT NULL DEFAULT 'ACTIVE' CHECK (status IN ('ACTIVE', 'SUSPENDED', 'REVOKED')),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, actor_id)
);

CREATE TABLE atago.capability_certs (
    tenant_id         uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    cert_id           uuid NOT NULL,
    subject_actor_id  uuid NOT NULL,
    cert_cbor         bytea NOT NULL CHECK (octet_length(cert_cbor) > 0),
    owner_sig_ed25519 bytea NOT NULL CHECK (octet_length(owner_sig_ed25519) = 64),
    issued_at         timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, cert_id)
);

CREATE OR REPLACE FUNCTION atago.reject_capability_cert_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'capability_certs is append-only' USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_capability_certs_append_only
    BEFORE UPDATE OR DELETE ON atago.capability_certs
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_capability_cert_mutation();

CREATE TABLE atago.sessions (
    session_id     uuid PRIMARY KEY,
    tenant_id      uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    device_id      uuid NOT NULL,
    actor_id       uuid NOT NULL,
    role_name      text NOT NULL CHECK (role_name IN ('CASHIER', 'OWNER', 'API', 'WORKER', 'AUDITOR')),
    expires_at     timestamptz NOT NULL,
    revoked_at     timestamptz NULL,
    lane_b_frozen_at timestamptz NULL
);

CREATE TABLE atago.server_seal_keys (
    key_id      text PRIMARY KEY CHECK (length(trim(key_id)) > 0),
    ed25519_pub bytea NOT NULL CHECK (octet_length(ed25519_pub) = 32),
    is_active   boolean NOT NULL DEFAULT true,
    created_at  timestamptz NOT NULL DEFAULT now(),
    retired_at  timestamptz NULL
);

RESET ROLE;
