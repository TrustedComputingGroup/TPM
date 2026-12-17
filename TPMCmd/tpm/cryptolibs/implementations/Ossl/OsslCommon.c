// Common helper functions shared across OpenSSL-backed TPM crypto implementations.

#include <Ossl/OsslCommon.h>

#include <stddef.h>

// Map a TPM hash algorithm ID to its OpenSSL EVP_MD singleton.
const EVP_MD* OsslGetMD(TPM_ALG_ID hashAlg)
{
    switch(hashAlg)
    {
#if ALG_SHA1
        case TPM_ALG_SHA1:
            return EVP_sha1();
#endif
#if ALG_SHA256
        case TPM_ALG_SHA256:
            return EVP_sha256();
#endif
#if ALG_SHA384
        case TPM_ALG_SHA384:
            return EVP_sha384();
#endif
#if ALG_SHA512
        case TPM_ALG_SHA512:
            return EVP_sha512();
#endif
#if ALG_SM3_256
        case TPM_ALG_SM3_256:
            return EVP_sm3();
#endif
#if ALG_SHA3_256
        case TPM_ALG_SHA3_256:
            return EVP_sha3_256();
#endif
#if ALG_SHA3_384
        case TPM_ALG_SHA3_384:
            return EVP_sha3_384();
#endif
#if ALG_SHA3_512
        case TPM_ALG_SHA3_512:
            return EVP_sha3_512();
#endif
        default:
            return NULL;
    }
}

// Allocate a BIGNUM from 'bnCtx' and mark it with BN_FLG_CONSTTIME.
BIGNUM* OsslGetConstTimeBN(BN_CTX* bnCtx)
{
    BIGNUM* bn = BN_CTX_get(bnCtx);
    if(bn != NULL)
    {
        BN_set_flags(bn, BN_FLG_CONSTTIME);
    }
    return bn;
}

// See declaration in OsslCommon.h.
BOOL OsslBlindedModInverse(
    BIGNUM* ret, const BIGNUM* a, const BIGNUM* n, BN_CTX* bnCtx)
{
    BOOL ok = FALSE;

    if(ret == NULL || a == NULL || n == NULL || bnCtx == NULL || BN_is_negative(n)
       || BN_is_zero(n) || BN_is_one(n))
    {
        return FALSE;
    }

    BN_CTX_start(bnCtx);

    BIGNUM* e   = OsslGetConstTimeBN(bnCtx);
    BIGNUM* g   = OsslGetConstTimeBN(bnCtx);
    BIGNUM* res = OsslGetConstTimeBN(bnCtx);

    // Once BN_CTX_get() has failed, all subsequent calls return NULL as well,
    // so it is sufficient to check only the last one.
    if(res == NULL)
    {
        goto Cleanup;
    }

    // Choose a random non-zero blinding factor e in [1, n - 1] coprime to n
    // so that (a * e) is invertible mod n iff a is invertible mod n.
    do
    {
        if(!BN_priv_rand_range_ex(e, n, 0, bnCtx))
        {
            goto Cleanup;
        }
        if(BN_is_zero(e))
        {
            continue;
        }
        if(!BN_gcd(g, e, n, bnCtx))
        {
            goto Cleanup;
        }
    } while(!BN_is_one(g));

    // Multiply a by the blinding factor e:
    // res := a * e (mod n)
    if(!BN_mod_mul(res, a, e, n, bnCtx))
    {
        goto Cleanup;
    }
    // Find the multiplicative inverse of (a * e) mod n:
    // res := (a * e)^-1 (mod n)
    // This operation is not constant-time, despite BN_FLG_CONSTTIME,
    // thus, the blinding.
    if(BN_mod_inverse(res, res, n, bnCtx) == NULL)
    {
        goto Cleanup;
    }
    // Multiply the result by the blinding factor e (again).
    // Because we took the multiplicative inverse above, in order to cancel out
    // e, we just do another multiplication by e.
    // res := e * (a * e)^-1 (mod n)
    //   = e / (a * e) (mod n)
    //   = a^-1 (mod n)
    if(!BN_mod_mul(res, res, e, n, bnCtx))
    {
        goto Cleanup;
    }

    if(BN_copy(ret, res) != NULL)
    {
        ok = TRUE;
    }

Cleanup:
    BN_CTX_end(bnCtx);
    return ok;
}
