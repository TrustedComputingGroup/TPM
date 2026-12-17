// Common helper declarations for OpenSSL-backed TPM crypto implementations.

#ifndef _CRYPTOLIBS_OSSL_OSSLCOMMON_H_
#define _CRYPTOLIBS_OSSL_OSSLCOMMON_H_

#include <tpm_public/tpm_public.h>

#include <openssl/bn.h>
#include <openssl/evp.h>

// Map a TPM hash algorithm ID to its OpenSSL EVP_MD singleton.
// Returns NULL if 'hashAlg' is not supported or not enabled.
const EVP_MD* OsslGetMD(TPM_ALG_ID hashAlg);

// Allocate a BIGNUM from 'bnCtx' and mark it with BN_FLG_CONSTTIME.
// Must be called within an active BN_CTX_start(bnCtx) frame.
BIGNUM* OsslGetConstTimeBN(BN_CTX* bnCtx);

// Compute the modular multiplicative inverse of 'a' modulo 'n' using blinding
// (ret := a^-1 mod n), in the style of OpenSSL's ossl_ec_GFp_simple_field_inv.
//
// This is useful because OpenSSL doesn't provide a constant-time mod-inverse
// function. See https://github.com/openssl/openssl/issues/6640, which describes
// this issue generally. In particular, the CONSTTIME flag tells OpenSSL to use
// bn_mod_inverse_no_branch, which still uses bn_correct_top.
//
// 'ret' and 'bnCtx' must be non-NULL, and 'n' must be > 1.
// Returns TRUE on success, or FALSE on error or if no inverse exists.
BOOL OsslBlindedModInverse(
    BIGNUM* ret, const BIGNUM* a, const BIGNUM* n, BN_CTX* bnCtx);

#endif  // _CRYPTOLIBS_OSSL_OSSLCOMMON_H_
