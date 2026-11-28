SET ROLE atago_migrator;

-- ADR-0117 (SAD §14 #4): pencabutan sertifikat kapabilitas sebelum not_after bersifat append-only.
CREATE TABLE atago.capability_cert_revocations (
    tenant_id           uuid NOT NULL REFERENCES atago.tenants(tenant_id),
    cert_id             uuid NOT NULL,
    revoked_by_actor_id uuid NULL,
    revoked_at          timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, cert_id),
    FOREIGN KEY (tenant_id, cert_id)
        REFERENCES atago.capability_certs(tenant_id, cert_id),
    FOREIGN KEY (tenant_id, revoked_by_actor_id)
        REFERENCES atago.actors(tenant_id, actor_id)
);

CREATE INDEX idx_capability_cert_revocations_tenant_revoked_at
    ON atago.capability_cert_revocations (tenant_id, revoked_at);

CREATE OR REPLACE FUNCTION atago.reject_capability_cert_revocation_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'capability_cert_revocations is append-only' USING ERRCODE = '42501';
END;
$$;

CREATE TRIGGER trg_capability_cert_revocations_append_only
    BEFORE UPDATE OR DELETE ON atago.capability_cert_revocations
    FOR EACH ROW
    EXECUTE FUNCTION atago.reject_capability_cert_revocation_mutation();

ALTER TABLE atago.capability_cert_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.capability_cert_revocations FORCE ROW LEVEL SECURITY;
DROP POLICY IF EXISTS tenant_isolation ON atago.capability_cert_revocations;
CREATE POLICY tenant_isolation ON atago.capability_cert_revocations
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

REVOKE ALL ON atago.capability_cert_revocations FROM PUBLIC;
GRANT SELECT ON atago.capability_cert_revocations TO atago_admit, atago_auditor;

RESET ROLE;
