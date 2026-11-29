-- Bootstrap role AtaGO (SAD v0.4.4 Bagian 7.5, 8.2, 13; ADR-0073, ADR-0074)
-- Idempoten: aman dijalankan ulang pada klaster uji.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_migrator') THEN
        CREATE ROLE atago_migrator NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_rls_resolver') THEN
        CREATE ROLE atago_rls_resolver NOSUPERUSER NOCREATEDB NOCREATEROLE NOLOGIN BYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_auth_user') THEN
        CREATE ROLE atago_auth_user NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_api_user') THEN
        CREATE ROLE atago_api_user NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_admit') THEN
        CREATE ROLE atago_admit NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_auditor') THEN
        CREATE ROLE atago_auditor NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_cashier_reader') THEN
        CREATE ROLE atago_cashier_reader NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_owner_reader') THEN
        CREATE ROLE atago_owner_reader NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'atago_projector') THEN
        CREATE ROLE atago_projector NOSUPERUSER NOCREATEDB NOCREATEROLE LOGIN;
    END IF;
END
$$;
