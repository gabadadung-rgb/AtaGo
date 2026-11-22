\echo Use "CREATE EXTENSION atago_ed25519" to load this file. \quit

CREATE FUNCTION atago_ed25519_verify(
    sig bytea,
    msg bytea,
    pubkey bytea
) RETURNS boolean
AS 'MODULE_PATHNAME', 'atago_ed25519_verify'
LANGUAGE C IMMUTABLE STRICT PARALLEL SAFE;
