SET ROLE atago_migrator;

-- Fase 12B-4 irisan beta (ADR-0170 D5/R3/R5; RFC 12B-4 bagian 3.1, 4.2, 6.2; errata E-229).
-- Empat tabel pembayaran digital: profil pembayaran, intent, pagar idempotensi webhook, dan
-- proyeksi settlement (rebuildable dari event digital_payment_settled).
-- Belum ada penulis untuk profil, intent, dan webhook pada irisan beta (dikerjakan irisan gamma);
-- hanya atago_projector yang menulis ke digital_payment_settlements.
-- Tidak ada PII mentah: nomor rekening hanya dalam bentuk tersamar (masked_payout_account),
-- kredensial vendor hanya dalam bentuk blob terenkripsi dan tertutup bagi peran pembaca.

CREATE TABLE atago.tenant_payment_profiles (
    tenant_id uuid NOT NULL,
    profile_id uuid NOT NULL
        CHECK (profile_id <> '00000000-0000-0000-0000-000000000000'),
    location_id uuid NULL
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    routing_mode text NOT NULL
        CHECK (routing_mode IN ('PLATFORM_SUB_ACCOUNT', 'TENANT_OWNED_CREDENTIALS')),
    provider_code text NOT NULL
        CHECK (provider_code ~ '^[a-z0-9_]{1,32}$'),
    provider_sub_account_id text NULL
        CHECK (octet_length(provider_sub_account_id) BETWEEN 1 AND 128
               AND provider_sub_account_id !~ '[[:cntrl:]]'),
    masked_payout_account text NULL
        CHECK (octet_length(masked_payout_account) BETWEEN 1 AND 64
               AND masked_payout_account !~ '[[:cntrl:]]'),
    lifecycle_status text NOT NULL
        CHECK (lifecycle_status IN ('PENDING_KYC', 'ACTIVE', 'DRAINING_ONLY', 'SUSPENDED')),
    encrypted_credentials_blob bytea NULL
        CHECK (octet_length(encrypted_credentials_blob) BETWEEN 1 AND 8192),
    PRIMARY KEY (tenant_id, profile_id),
    CONSTRAINT chk_payment_profiles_platform_no_blob
        CHECK (routing_mode <> 'PLATFORM_SUB_ACCOUNT' OR encrypted_credentials_blob IS NULL)
);

CREATE TABLE atago.digital_payment_intents (
    tenant_id uuid NOT NULL,
    intent_id uuid NOT NULL
        CHECK (intent_id <> '00000000-0000-0000-0000-000000000000'),
    profile_id uuid NOT NULL,
    location_id uuid NOT NULL
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    provider_code text NOT NULL
        CHECK (provider_code ~ '^[a-z0-9_]{1,32}$'),
    external_ref text NOT NULL
        CHECK (octet_length(external_ref) BETWEEN 1 AND 64
               AND btrim(external_ref) <> ''
               AND external_ref !~ '[[:cntrl:]]'),
    channel_kind text NOT NULL
        CHECK (channel_kind IN ('DYNAMIC_QRIS', 'VIRTUAL_ACCOUNT')),
    method_code text NOT NULL
        CHECK (method_code IN ('BANK_QRIS', 'BANK_TRANSFER')),
    gross_minor bigint NOT NULL
        CHECK (gross_minor >= 1),
    provider_sub_account_id text NULL
        CHECK (octet_length(provider_sub_account_id) BETWEEN 1 AND 128
               AND provider_sub_account_id !~ '[[:cntrl:]]'),
    payment_instruction text NOT NULL
        CHECK (octet_length(payment_instruction) BETWEEN 1 AND 1024),
    status text NOT NULL
        CHECK (status IN ('PENDING', 'PAID', 'SETTLED', 'EXPIRED', 'CANCELLED', 'ORPHAN_OVERPAID')),
    expires_at_us bigint NOT NULL
        CHECK (expires_at_us >= 0),
    paid_at_us bigint NULL
        CHECK (paid_at_us >= 0),
    settled_event_id uuid NULL
        CHECK (settled_event_id <> '00000000-0000-0000-0000-000000000000'),
    PRIMARY KEY (tenant_id, intent_id),
    UNIQUE (tenant_id, provider_code, external_ref),
    FOREIGN KEY (tenant_id, profile_id)
        REFERENCES atago.tenant_payment_profiles (tenant_id, profile_id),
    CONSTRAINT chk_payment_intents_va_bank
        CHECK (channel_kind <> 'VIRTUAL_ACCOUNT' OR method_code = 'BANK_TRANSFER')
);

CREATE TABLE atago.payment_webhook_deliveries (
    tenant_id uuid NOT NULL,
    provider_code text NOT NULL
        CHECK (provider_code ~ '^[a-z0-9_]{1,32}$'),
    delivery_key text NOT NULL
        CHECK (octet_length(delivery_key) BETWEEN 1 AND 128
               AND delivery_key !~ '[[:cntrl:]]'),
    payload_sha256 bytea NOT NULL
        CHECK (octet_length(payload_sha256) = 32),
    source_kind text NOT NULL
        CHECK (source_kind IN ('WEBHOOK', 'ACTIVE_PULL')),
    external_ref text NOT NULL
        CHECK (octet_length(external_ref) BETWEEN 1 AND 64
               AND external_ref !~ '[[:cntrl:]]'),
    received_at_us bigint NOT NULL
        CHECK (received_at_us >= 0),
    processing_status text NOT NULL
        CHECK (processing_status ~ '^[A-Z_]{1,32}$'),
    PRIMARY KEY (tenant_id, provider_code, delivery_key)
);

CREATE TABLE atago.digital_payment_settlements (
    tenant_id uuid NOT NULL,
    event_id uuid NOT NULL,
    location_id uuid NOT NULL
        CHECK (location_id <> '00000000-0000-0000-0000-000000000000'),
    clearing_channel text NOT NULL
        CHECK (clearing_channel IN
               ('QRIS_STATIC', 'QRIS_DYNAMIC', 'VIRTUAL_ACCOUNT', 'EDC_DEBIT', 'EDC_CREDIT')),
    settlement_bank_account text NOT NULL
        CHECK (settlement_bank_account IN ('BANK_QRIS', 'BANK_TRANSFER')),
    settlement_mode text NOT NULL
        CHECK (settlement_mode IN
               ('CLEARING_SETTLEMENT', 'STATIC_MDR_DEDUCTION', 'ORPHAN_OVERPAYMENT')),
    external_ref text NOT NULL
        CHECK (octet_length(external_ref) BETWEEN 1 AND 64
               AND btrim(external_ref) <> ''
               AND external_ref !~ '[[:cntrl:]]'),
    gross_minor bigint NOT NULL
        CHECK (gross_minor >= 1),
    mdr_fee_minor bigint NOT NULL
        CHECK (mdr_fee_minor >= 0),
    net_settled_minor bigint NOT NULL
        CHECK (net_settled_minor >= 1),
    intent_id uuid NULL
        CHECK (intent_id <> '00000000-0000-0000-0000-000000000000'),
    note text NOT NULL
        CHECK (octet_length(note) <= 256 AND note !~ '[[:cntrl:]]'),
    occurred_at_us bigint NOT NULL
        CHECK (occurred_at_us >= 0),
    needs_review boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, event_id),
    CONSTRAINT chk_digital_settlements_gross_split
        CHECK (gross_minor = net_settled_minor + mdr_fee_minor),
    -- Matriks sah mode x kanal x bank sama persis dengan validator atago-core (RFC 4.2, E-229).
    CONSTRAINT chk_digital_settlements_matrix CHECK (
        (settlement_mode = 'STATIC_MDR_DEDUCTION'
            AND clearing_channel = 'QRIS_STATIC'
            AND settlement_bank_account = 'BANK_QRIS'
            AND mdr_fee_minor >= 1
            AND intent_id IS NULL)
        OR (settlement_mode = 'CLEARING_SETTLEMENT'
            AND (clearing_channel = 'QRIS_DYNAMIC'
                 OR (clearing_channel IN ('VIRTUAL_ACCOUNT', 'EDC_DEBIT', 'EDC_CREDIT')
                     AND settlement_bank_account = 'BANK_TRANSFER')))
        OR (settlement_mode = 'ORPHAN_OVERPAYMENT'
            AND intent_id IS NOT NULL
            AND (clearing_channel = 'QRIS_DYNAMIC'
                 OR (clearing_channel = 'VIRTUAL_ACCOUNT'
                     AND settlement_bank_account = 'BANK_TRANSFER')))
    ),
    -- RFC 3.2 butir 5: pembayaran yatim wajib ditandai untuk ditinjau Owner.
    CONSTRAINT chk_digital_settlements_orphan_review
        CHECK (settlement_mode <> 'ORPHAN_OVERPAYMENT' OR needs_review)
);

CREATE INDEX idx_digital_payment_settlements_ref
    ON atago.digital_payment_settlements (tenant_id, clearing_channel, external_ref);

-- Pemicu: settlement hanya boleh dibaca dan ditambah; satu-satunya perubahan sah adalah
-- menyalakan needs_review (Opsi A, RFC 4.2 dan 6.2). DELETE selalu ditolak.
CREATE FUNCTION atago.guard_digital_payment_settlements_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'digital_payment_settlements forbids DELETE'
            USING ERRCODE = '42501';
    END IF;
    IF NEW.needs_review IS NOT TRUE
       OR (pg_catalog.to_jsonb(NEW) - 'needs_review')
          IS DISTINCT FROM (pg_catalog.to_jsonb(OLD) - 'needs_review') THEN
        RAISE EXCEPTION 'digital_payment_settlements only allows setting needs_review to true'
            USING ERRCODE = '42501';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.guard_digital_payment_settlements_mutation() FROM PUBLIC;

CREATE TRIGGER trg_digital_payment_settlements_guard
    BEFORE UPDATE OR DELETE ON atago.digital_payment_settlements
    FOR EACH ROW EXECUTE FUNCTION atago.guard_digital_payment_settlements_mutation();

-- Pemicu: profil yang tidak ACTIVE (termasuk DRAINING_ONLY) tidak boleh membuat intent baru
-- (RFC 3.1). Profil yang tidak ada ditolak oleh FOREIGN KEY, bukan oleh pemicu ini.
CREATE FUNCTION atago.require_active_payment_profile()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
DECLARE
    profile_status text;
BEGIN
    SELECT p.lifecycle_status INTO profile_status
    FROM atago.tenant_payment_profiles p
    WHERE p.tenant_id = NEW.tenant_id
      AND p.profile_id = NEW.profile_id;
    IF FOUND AND profile_status <> 'ACTIVE' THEN
        RAISE EXCEPTION 'digital_payment_intents requires an ACTIVE payment profile'
            USING ERRCODE = '23514';
    END IF;
    RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION atago.require_active_payment_profile() FROM PUBLIC;

CREATE TRIGGER trg_digital_payment_intents_active_profile
    BEFORE INSERT ON atago.digital_payment_intents
    FOR EACH ROW EXECUTE FUNCTION atago.require_active_payment_profile();

-- Isolasi tenant: ENABLE + FORCE ROW LEVEL SECURITY pada keempat tabel.
ALTER TABLE atago.tenant_payment_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.tenant_payment_profiles FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.digital_payment_intents ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.digital_payment_intents FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.payment_webhook_deliveries ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.payment_webhook_deliveries FORCE ROW LEVEL SECURITY;
ALTER TABLE atago.digital_payment_settlements ENABLE ROW LEVEL SECURITY;
ALTER TABLE atago.digital_payment_settlements FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON atago.tenant_payment_profiles FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.digital_payment_intents FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.payment_webhook_deliveries FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());
CREATE POLICY tenant_isolation ON atago.digital_payment_settlements FOR ALL
    USING (tenant_id = atago.current_tenant())
    WITH CHECK (tenant_id = atago.current_tenant());

-- Hak akses (least privilege). Kredensial terenkripsi tidak pernah terbaca peran pembaca.
GRANT SELECT (
    tenant_id, profile_id, location_id, routing_mode, provider_code,
    provider_sub_account_id, masked_payout_account, lifecycle_status
) ON atago.tenant_payment_profiles TO atago_owner_reader, atago_auditor;

GRANT SELECT ON atago.digital_payment_intents TO atago_owner_reader, atago_auditor;
GRANT SELECT ON atago.payment_webhook_deliveries TO atago_owner_reader, atago_auditor;
GRANT SELECT ON atago.digital_payment_settlements TO atago_owner_reader, atago_auditor;

GRANT SELECT, INSERT ON atago.digital_payment_settlements TO atago_projector;
GRANT UPDATE (needs_review) ON atago.digital_payment_settlements TO atago_projector;

REVOKE ALL ON atago.tenant_payment_profiles
    FROM atago_cashier_reader, atago_api_user, PUBLIC;
REVOKE ALL ON atago.digital_payment_intents
    FROM atago_cashier_reader, atago_api_user, PUBLIC;
REVOKE ALL ON atago.payment_webhook_deliveries
    FROM atago_cashier_reader, atago_api_user, PUBLIC;
REVOKE ALL ON atago.digital_payment_settlements
    FROM atago_cashier_reader, atago_api_user, PUBLIC;

RESET ROLE;
