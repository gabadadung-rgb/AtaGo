#include "postgres.h"
#include "fmgr.h"
#include "varatt.h"
#include <sodium.h>

PG_MODULE_MAGIC;

PG_FUNCTION_INFO_V1(atago_ed25519_verify);

Datum
atago_ed25519_verify(PG_FUNCTION_ARGS)
{
    bytea *sig = PG_GETARG_BYTEA_PP(0);
    bytea *msg = PG_GETARG_BYTEA_PP(1);
    bytea *pub = PG_GETARG_BYTEA_PP(2);
    size_t sig_len = VARSIZE_ANY_EXHDR(sig);
    size_t msg_len = VARSIZE_ANY_EXHDR(msg);
    size_t pub_len = VARSIZE_ANY_EXHDR(pub);
    int rc;

    if (sig_len != crypto_sign_BYTES || pub_len != crypto_sign_PUBLICKEYBYTES)
        PG_RETURN_BOOL(false);

    if (sodium_init() < 0)
        ereport(ERROR, (errmsg("libsodium initialization failed")));

    rc = crypto_sign_verify_detached(
        (const unsigned char *) VARDATA_ANY(sig),
        (const unsigned char *) VARDATA_ANY(msg),
        (unsigned long long) msg_len,
        (const unsigned char *) VARDATA_ANY(pub)
    );

    PG_RETURN_BOOL(rc == 0);
}
