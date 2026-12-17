// OpenSSL-backed implementation of the CryptoRsa_* surface declared in
// CryptoRsa_Interface.h.

#include "Tpm.h"
#include <CryptoRsa_Interface.h>
#include "Ossl/DeterministicRsa.h"
#include "Ossl/OsslCommon.h"

#if ALG_RSA

#  include <openssl/bn.h>
#  include <openssl/core_names.h>
#  include <openssl/crypto.h>
#  include <openssl/evp.h>
#  include <openssl/param_build.h>
#  include <openssl/rsa.h>

// ============================================================================
// Internal helpers
// ============================================================================

// Validate that 'publicArea' uses the supported default public exponent
// (0 means RSA_DEFAULT_PUBLIC_EXPONENT).
static TPM_RC OsslRsaCheckPublicExponent(const TPMT_PUBLIC* publicArea)
{
    UINT32 expVal = publicArea->parameters.rsaDetail.exponent;
    if(expVal != 0 && expVal != RSA_DEFAULT_PUBLIC_EXPONENT)
    {
        return TPM_RC_RANGE;
    }
    return TPM_RC_SUCCESS;
}

// Validate that 'publicArea' has a valid modulus size and uses the supported
// default public exponent.
static TPM_RC OsslRsaCheckPublicKey(const TPMT_PUBLIC* publicArea)
{
    pAssert_RC(publicArea->unique.rsa.t.size <= MAX_RSA_KEY_BYTES);

    TPM_RC rc = OsslRsaCheckPublicExponent(publicArea);
    if(rc != TPM_RC_SUCCESS)
    {
        return rc;
    }

    if(publicArea->unique.rsa.t.size == 0)
    {
        return TPM_RC_BINDING;
    }

    return TPM_RC_SUCCESS;
}

// Validate that 'scheme' is a supported RSA encryption/decryption scheme.
static TPM_RC OsslRsaCheckCryptScheme(TPM_ALG_ID scheme)
{
    switch(scheme)
    {
        case TPM_ALG_NULL:
        case TPM_ALG_RSAES:
        case TPM_ALG_OAEP:
            return TPM_RC_SUCCESS;
        default:
            return TPM_RC_SCHEME;
    }
}

// The most entropy that can be needed for deterministic RSA keygen.
#  define MAX_DETERMINISTIC_RSA_ENTROPY 48

// Return the number of entropy bytes (3/2 of SP 800-57 security strength)
// required by DeterministicRsa_GenerateKeypair for 'keyBits'.
static UINT16 OsslRsaGetEntropySize(TPMI_RSA_KEY_BITS keyBits)
{
    if(keyBits >= 15360)
    {
        return 48;
    }
    if(keyBits >= 7680)
    {
        return 36;
    }
    if(keyBits >= 3072)
    {
        return 24;
    }
    return 21;
}

// Validate that public modulus N, exponent e, and stored prime P form a valid
// RSA keypair, and optionally push the private CRT parameters into 'bld'
// (if not NULL).
// Caller must keep 'bnCtx' open (with BN_CTX_start) until after
// OSSL_PARAM_BLD_to_param(bld) completes.
// Returns TPM_RC_SUCCESS, TPM_RC_BINDING, or TPM_RC_FAILURE.
static TPM_RC OsslRsaComputePrivateParams(OSSL_PARAM_BLD*       bld,
                                          BN_CTX*               bnCtx,
                                          const BIGNUM*         n,
                                          const BIGNUM*         e,
                                          const TPMT_SENSITIVE* sensitive,
                                          UINT16                modBytes)
{
    UINT16 primeBytes = sensitive->sensitive.rsa.t.size;
    if((primeBytes * 2) != modBytes)
    {
        // Not a valid private key, based on the size.
        return TPM_RC_BINDING;
    }

    BIGNUM* p       = OsslGetConstTimeBN(bnCtx);
    BIGNUM* q       = OsslGetConstTimeBN(bnCtx);
    BIGNUM* rem     = OsslGetConstTimeBN(bnCtx);
    BIGNUM* pMinus1 = OsslGetConstTimeBN(bnCtx);
    BIGNUM* qMinus1 = OsslGetConstTimeBN(bnCtx);
    BIGNUM* gcd     = OsslGetConstTimeBN(bnCtx);
    BIGNUM* lcm     = OsslGetConstTimeBN(bnCtx);
    BIGNUM* d       = OsslGetConstTimeBN(bnCtx);
    BIGNUM* dp      = OsslGetConstTimeBN(bnCtx);
    BIGNUM* dq      = OsslGetConstTimeBN(bnCtx);
    BIGNUM* qInv    = OsslGetConstTimeBN(bnCtx);

    // https://docs.openssl.org/3.6/man3/BN_CTX_start/
    // Once BN_CTX_get() has failed, the subsequent calls will return NULL as
    // well, so it is sufficient to check the return value of the last
    // BN_CTX_get() call.
    if(qInv == NULL)
    {
        return TPM_RC_FAILURE;
    }

    // Load the prime into an OpenSSL BIGNUM.
    if(BN_bin2bn(sensitive->sensitive.rsa.t.buffer, primeBytes, p) == NULL)
    {
        return TPM_RC_FAILURE;
    }

    // Avoid division by zero and trivial factor of 1.
    if(BN_is_zero(p) || BN_is_one(p))
    {
        return TPM_RC_BINDING;
    }

    // Compute q from p and N.
    if(!BN_div(q, rem, n, p, bnCtx))
    {
        return TPM_RC_FAILURE;
    }

    // Check the remainder was 0, as well as avoiding division by zero and
    // a trivial factor of 1.
    if(!BN_is_zero(rem) || BN_is_zero(q) || BN_is_one(q))
    {
        return TPM_RC_BINDING;
    }

    // Compute gcd(p - 1, q - 1) and lcm(p - 1, q - 1) = (p - 1)(q - 1) / gcd.
    if(!BN_sub(pMinus1, p, BN_value_one()) || !BN_sub(qMinus1, q, BN_value_one())
       || !BN_gcd(gcd, pMinus1, qMinus1, bnCtx))
    {
        return TPM_RC_FAILURE;
    }
    // BN_gcd() clears BN_FLG_CONSTTIME on its output; restore it before dividing.
    BN_set_flags(gcd, BN_FLG_CONSTTIME);

    if(!BN_mul(lcm, pMinus1, qMinus1, bnCtx) || !BN_div(lcm, NULL, lcm, gcd, bnCtx))
    {
        return TPM_RC_FAILURE;
    }

    // Compute the private exponent d = e^-1 mod lcm(p - 1, q - 1).
    if(!OsslBlindedModInverse(d, e, lcm, bnCtx))
    {
        return TPM_RC_BINDING;
    }

    //
    // Compute/validate the CRT parameters (dp, dq, and qInv)
    //

    // Computing dp and dq will only fail if OpenSSL encountered an internal
    // error.
    if(!BN_mod(dp, d, pMinus1, bnCtx) || !BN_mod(dq, d, qMinus1, bnCtx))
    {
        return TPM_RC_FAILURE;
    }
    // Computing q⁻¹ mod p can fail because of bad key material.
    // Prior checks verify only (primeBytes * 2) == modBytes, p > 1, n % p == 0,
    // q > 1, and invertibility of e mod lcm(p - 1, q - 1).
    // In particular, they do not verify primality, p != q, or gcd(p, q) == 1.
    // For a bad key where p == q (N = p²) or p and q are composite and share a
    // factor (gcd(q, p) > 1), BN_div and OsslBlindedModInverse(d, e, lcm, bnCtx)
    // can still succeed, and OsslBlindedModInverse(qInv, q, p, bnCtx) is where
    // the malformed key fails because q⁻¹ mod p does not exist.
    if(!OsslBlindedModInverse(qInv, q, p, bnCtx))
    {
        return TPM_RC_BINDING;
    }

    // Populate the CRT parameters into bld if requested.
    if(bld != NULL)
    {
        if(!OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, d)
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p)
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q)
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT1, dp)
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_EXPONENT2, dq)
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_COEFFICIENT1, qInv))
        {
            return TPM_RC_FAILURE;
        }
    }

    return TPM_RC_SUCCESS;
}

// Build an OpenSSL RSA EVP_PKEY from 'publicArea' (and 'sensitive' when non-NULL).
// On success, caller must free '*pkeyOut' with EVP_PKEY_free().
static TPM_RC OsslRsaBuildKey(const TPMT_PUBLIC*    publicArea,
                              const TPMT_SENSITIVE* sensitive,
                              EVP_PKEY**            pkeyOut)
{
    TPM_RC          rc      = TPM_RC_SUCCESS;
    UINT16          modSize = publicArea->unique.rsa.t.size;
    BN_CTX*         bnCtx   = NULL;
    BIGNUM*         n       = NULL;
    BIGNUM*         e       = NULL;
    OSSL_PARAM_BLD* bld     = NULL;
    OSSL_PARAM*     params  = NULL;
    EVP_PKEY_CTX*   ctx     = NULL;

    *pkeyOut                = NULL;

    pAssert_RC(modSize > 0);

    bnCtx = BN_CTX_secure_new();
    if(bnCtx == NULL)
    {
        return TPM_RC_FAILURE;
    }
    BN_CTX_start(bnCtx);

    // Initialize a parameter builder with the public key.
    n   = OsslGetConstTimeBN(bnCtx);
    e   = OsslGetConstTimeBN(bnCtx);
    bld = OSSL_PARAM_BLD_new();
    if(n == NULL || e == NULL || bld == NULL
       || BN_bin2bn(publicArea->unique.rsa.t.buffer, modSize, n) == NULL
       || !BN_set_word(e, RSA_DEFAULT_PUBLIC_EXPONENT)
       || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n)
       || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e))
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

    // Inflate the sensitive area (if present) into the builder.
    if(sensitive != NULL)
    {
        rc = OsslRsaComputePrivateParams(bld, bnCtx, n, e, sensitive, modSize);
        if(rc != TPM_RC_SUCCESS)
        {
            goto Cleanup;
        }
    }

    // Build the key.
    params = OSSL_PARAM_BLD_to_param(bld);
    ctx    = EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL);
    if(params == NULL || ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
       || EVP_PKEY_fromdata(
              ctx,
              pkeyOut,
              (sensitive != NULL) ? EVP_PKEY_KEYPAIR : EVP_PKEY_PUBLIC_KEY,
              params)
              <= 0)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

Cleanup:
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    BN_CTX_end(bnCtx);
    BN_CTX_free(bnCtx);
    return rc;
}

// Configure padding parameters on an initialized encrypt/decrypt EVP_PKEY_CTX.
// Note: `label` is ignored if the padding scheme is not OAEP. This is
// consistent with the Part 3 description of the TPM2_RSA_Decrypt command.
static TPM_RC OsslRsaConfigureEncryptionCtx(
    EVP_PKEY_CTX* ctx, const TPMT_RSA_DECRYPT* scheme, const TPM2B* label)
{
    switch(scheme->scheme)
    {
        case TPM_ALG_NULL:
            if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_NO_PADDING) <= 0)
            {
                return TPM_RC_FAILURE;
            }
            return TPM_RC_SUCCESS;

        case TPM_ALG_RSAES:
            if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0)
            {
                return TPM_RC_FAILURE;
            }
#  ifdef OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION
            // OpenSSL 3.2 introduced new default behavior to return a
            // deterministic pseudorandom value on padding failure during
            // decryption instead of an error. We disable this feature to be
            // consistent with rfc8017 (cited by the TPM spec Part 1) which does
            // not allow for this implicit rejection behavior, instead expecting
            // a padding failure signal,
            {
                unsigned int zero     = 0;
                OSSL_PARAM   params[] = {OSSL_PARAM_construct_uint(
                                           OSSL_ASYM_CIPHER_PARAM_IMPLICIT_REJECTION,
                                           &zero),
                                         OSSL_PARAM_END};
                if(EVP_PKEY_CTX_set_params(ctx, params) <= 0)
                {
                    return TPM_RC_FAILURE;
                }
            }
#  else
            NOT_REFERENCED(isDecrypt);
#  endif
            return TPM_RC_SUCCESS;

        case TPM_ALG_OAEP:
        {
            const EVP_MD* oaepMd = OsslGetMD(scheme->details.oaep.hashAlg);
            if(oaepMd == NULL)
            {
                return TPM_RC_SCHEME;
            }
            if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0
               || EVP_PKEY_CTX_set_rsa_oaep_md(ctx, oaepMd) <= 0
               || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, oaepMd) <= 0)
            {
                return TPM_RC_SCHEME;
            }
            if(label != NULL && label->size > 0)
            {
                OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(
                                           OSSL_ASYM_CIPHER_PARAM_OAEP_LABEL,
                                           (void*)label->buffer,
                                           label->size),
                                       OSSL_PARAM_END};
                if(EVP_PKEY_CTX_set_params(ctx, params) <= 0)
                {
                    return TPM_RC_FAILURE;
                }
            }
            return TPM_RC_SUCCESS;
        }

        default:
            return TPM_RC_SCHEME;
    }
}

// Configure digest, padding, and PSS options on an initialized sign/verify
// EVP_PKEY_CTX.
static TPM_RC OsslRsaConfigureSignatureCtx(EVP_PKEY_CTX* ctx,
                                           TPM_ALG_ID    sigAlg,
                                           const EVP_MD* md,
                                           int           digestSize,
                                           UINT16        modSize)
{
    if(modSize < (UINT16)(digestSize + 2))
    {
        return TPM_RC_VALUE;
    }
    // Use the salt size specified by FIPS 186-5.
    int pssSaltLen = CryptoRsa_GetPssSaltSize((INT16)digestSize, (INT16)modSize);
    if(pssSaltLen == 0)
    {
        return TPM_RC_VALUE;
    }

    if(EVP_PKEY_CTX_set_signature_md(ctx, md) <= 0)
    {
        return TPM_RC_SCHEME;
    }

    switch(sigAlg)
    {
        case TPM_ALG_RSAPSS:
        {
            if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) <= 0
               || EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0
               || EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, pssSaltLen) <= 0)
            {
                return TPM_RC_SCHEME;
            }
            return TPM_RC_SUCCESS;
        }

        case TPM_ALG_RSASSA:
            if(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PADDING) <= 0)
            {
                return TPM_RC_SCHEME;
            }
            return TPM_RC_SUCCESS;

        default:
            return TPM_RC_SCHEME;
    }
}

// Left-pad 'dIn' with zeros into 'paddedOut' so its length equals 'modSize'
// for RSA_NO_PADDING.
static TPM_RC OsslRsaLeftPadInput(
    BYTE paddedOut[MAX_RSA_KEY_BYTES], UINT16 modSize, const TPM2B* dIn)
{
    pAssert_RC(paddedOut != NULL && dIn != NULL && modSize <= MAX_RSA_KEY_BYTES);

    if(dIn->size > modSize)
    {
        return TPM_RC_VALUE;
    }

    UINT16 padLen = modSize - dIn->size;
    memset(paddedOut, 0, padLen);
    memcpy(paddedOut + padLen, dIn->buffer, dIn->size);
    return TPM_RC_SUCCESS;
}

// ============================================================================
// Library lifecycle
// ============================================================================

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT BOOL CryptoRsa_LibInit(void)
{
    return TRUE;
}

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT BOOL CryptoRsa_LibStartup(void)
{
    return TRUE;
}

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT void CryptoRsa_LibSimulationEnd(void)
{
}

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT INT16 CryptoRsa_GetPssSaltSize(INT16 hashSize, INT16 outSize)
{
    pAssert(hashSize >= 0 && outSize >= 0);

    // The mathematical upper bound is outSize - hashSize - 2, which in some
    // edge cases may be less than hLen (e.g., RSA-1024 with SHA-512).
    INT32 saltSize = (INT32)outSize - hashSize - 2;
    // FIPS 186-5:
    // For RSASSA-PSS, the length (in bytes) of the salt (sLen) shall satisfy
    //   0 ≤ sLen ≤ hLen
    if(saltSize > hashSize)
    {
        saltSize = hashSize;
    }
    return (INT16)(saltSize > 0 ? saltSize : 0);
}

// ============================================================================
// Encrypt / decrypt
// ============================================================================

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT TPM_RC CryptoRsa_Encrypt(TPM2B_PUBLIC_KEY_RSA* cOut,
                                    TPM2B*                dIn,
                                    OBJECT*               key,
                                    TPMT_RSA_DECRYPT*     scheme,
                                    const TPM2B*          label,
                                    RAND_STATE*           rand)
{
    TPM_RC        retVal = TPM_RC_SUCCESS;
    EVP_PKEY*     pkey   = NULL;
    EVP_PKEY_CTX* ctx    = NULL;
    UINT16        modSize;
    BYTE          paddedIn[MAX_RSA_KEY_BYTES];
    const BYTE*   inPtr  = NULL;
    size_t        inLen  = 0;
    size_t        outLen = sizeof(cOut->t.buffer);

    pAssert_RC(cOut != NULL && dIn != NULL && key != NULL && scheme != NULL);

    // We use OpenSSL's internal randomness instead of providing our own.
    pAssert_RC(rand == NULL);

    retVal = OsslRsaCheckPublicKey(&key->publicArea);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    retVal = OsslRsaCheckCryptScheme(scheme->scheme);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    TPM_DO_SELF_TEST(scheme->scheme);

    modSize = key->publicArea.unique.rsa.t.size;

    if(scheme->scheme == TPM_ALG_NULL)
    {
        // Part 3, TPM2_RSA_Encrypt:
        // TPM_ALG_NULL - Data is not padded by the TPM and the TPM will treat
        // `message` as an unsigned integer and perform a modular exponentiation
        // of `message` using the public exponent of the key referenced by
        // `keyHandle`. [...] The input value cannot be larger than the public
        // modulus of the key referenced by keyHandle.
        //
        // Thus, we left-pad the input with zeros to make it the same number
        // of bytes as the public modulus. If the input is the right length but
        // numerically larger than the public modulus, EVP_PKEY_encrypt will
        // fail.
        retVal = OsslRsaLeftPadInput(paddedIn, modSize, dIn);
        if(retVal != TPM_RC_SUCCESS)
        {
            goto Exit;
        }
        inPtr = paddedIn;
        inLen = modSize;
    }
    else
    {
        inPtr = dIn->buffer;
        inLen = dIn->size;
    }

    retVal = OsslRsaBuildKey(&key->publicArea, NULL, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL || EVP_PKEY_encrypt_init(ctx) <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    retVal = OsslRsaConfigureEncryptionCtx(ctx, scheme, label);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    if(EVP_PKEY_encrypt(ctx, cOut->t.buffer, &outLen, inPtr, inLen) <= 0)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }
    cOut->t.size = (UINT16)outLen;

Exit:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return retVal;
}

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT TPM_RC CryptoRsa_Decrypt(TPM2B*            dOut,
                                    TPM2B*            cIn,
                                    OBJECT*           key,
                                    TPMT_RSA_DECRYPT* scheme,
                                    const TPM2B*      label)
{
    TPM_RC        retVal = TPM_RC_SUCCESS;
    EVP_PKEY*     pkey   = NULL;
    EVP_PKEY_CTX* ctx    = NULL;
    UINT16        modSize;
    UINT16        outCapacity;
    BYTE          plainBuf[MAX_RSA_KEY_BYTES];
    size_t        plainLen = sizeof(plainBuf);

    pAssert_RC(cIn != NULL && dOut != NULL && key != NULL && scheme != NULL);

    retVal = OsslRsaCheckPublicKey(&key->publicArea);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    modSize     = key->publicArea.unique.rsa.t.size;
    outCapacity = dOut->size;

    if(cIn->size != modSize)
    {
        ERROR_EXIT(TPM_RC_SIZE);
    }

    retVal = OsslRsaCheckCryptScheme(scheme->scheme);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    TPM_DO_SELF_TEST(scheme->scheme);

    retVal = OsslRsaBuildKey(&key->publicArea, &key->sensitive, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL || EVP_PKEY_decrypt_init(ctx) <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    retVal = OsslRsaConfigureEncryptionCtx(ctx, scheme, label);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    if(EVP_PKEY_decrypt(ctx, plainBuf, &plainLen, cIn->buffer, cIn->size) <= 0)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    if(plainLen > outCapacity)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    memcpy(dOut->buffer, plainBuf, plainLen);
    dOut->size = (UINT16)plainLen;

Exit:
    OPENSSL_cleanse(plainBuf, sizeof(plainBuf));
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return retVal;
}

// ============================================================================
// Sign / verify
// ============================================================================

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT TPM_RC CryptoRsa_Sign(
    TPMT_SIGNATURE* sigOut, OBJECT* key, TPM2B_DIGEST* hIn, RAND_STATE* rand)
{
    TPM_RC                retVal = TPM_RC_SUCCESS;
    EVP_PKEY*             pkey   = NULL;
    EVP_PKEY_CTX*         ctx    = NULL;
    TPM2B_PUBLIC_KEY_RSA* sigBuf = NULL;
    TPM_ALG_ID            hashAlg;
    UINT16                modSize;

    pAssert_RC(sigOut != NULL && key != NULL && hIn != NULL);

    // We use OpenSSL's internal randomness instead of providing our own.
    pAssert_RC(rand == NULL);

    retVal = OsslRsaCheckPublicKey(&key->publicArea);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    modSize = key->publicArea.unique.rsa.t.size;
    pAssert_RC(hIn->t.size <= sizeof(hIn->t.buffer));

    switch(sigOut->sigAlg)
    {
        case TPM_ALG_RSAPSS:
            hashAlg = sigOut->signature.rsapss.hash;
            sigBuf  = &sigOut->signature.rsapss.sig;
            break;
        case TPM_ALG_RSASSA:
            hashAlg = sigOut->signature.rsassa.hash;
            sigBuf  = &sigOut->signature.rsassa.sig;
            break;
        default:
            ERROR_EXIT(TPM_RC_SCHEME);
    }

    TPM_DO_SELF_TEST(sigOut->sigAlg);

    const EVP_MD* md = OsslGetMD(hashAlg);
    if(md == NULL)
    {
        ERROR_EXIT(TPM_RC_SCHEME);
    }
    int digestSize = EVP_MD_get_size(md);
    if(digestSize <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    if(hIn->t.size != (UINT16)digestSize)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    retVal = OsslRsaBuildKey(&key->publicArea, &key->sensitive, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL || EVP_PKEY_sign_init(ctx) <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    retVal =
        OsslRsaConfigureSignatureCtx(ctx, sigOut->sigAlg, md, digestSize, modSize);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    size_t sigLen = sizeof(sigBuf->t.buffer);
    if(EVP_PKEY_sign(ctx, sigBuf->t.buffer, &sigLen, hIn->t.buffer, hIn->t.size) <= 0)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }
    sigBuf->t.size = (UINT16)sigLen;

Exit:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return retVal;
}

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT TPM_RC CryptoRsa_ValidateSignature(
    TPMT_SIGNATURE* sig, OBJECT* key, TPM2B_DIGEST* digest)
{
    TPM_RC                      retVal = TPM_RC_SUCCESS;
    EVP_PKEY*                   pkey   = NULL;
    EVP_PKEY_CTX*               ctx    = NULL;
    const TPM2B_PUBLIC_KEY_RSA* sigBuf = NULL;
    TPM_ALG_ID                  hashAlg;
    UINT16                      modSize;

    pAssert_RC(key != NULL && sig != NULL && digest != NULL);

    modSize = key->publicArea.unique.rsa.t.size;
    pAssert_RC(modSize > 0);
    pAssert_RC(digest->t.size <= sizeof(digest->t.buffer));

    retVal = OsslRsaCheckPublicKey(&key->publicArea);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    switch(sig->sigAlg)
    {
        case TPM_ALG_RSAPSS:
            hashAlg = sig->signature.rsapss.hash;
            sigBuf  = &sig->signature.rsapss.sig;
            break;
        case TPM_ALG_RSASSA:
            hashAlg = sig->signature.rsassa.hash;
            sigBuf  = &sig->signature.rsassa.sig;
            break;
        default:
            ERROR_EXIT(TPM_RC_SCHEME);
    }

    if(sigBuf->t.size != modSize)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    TPM_DO_SELF_TEST(sig->sigAlg);

    const EVP_MD* md = OsslGetMD(hashAlg);
    if(md == NULL)
    {
        ERROR_EXIT(TPM_RC_SCHEME);
    }
    int digestSize = EVP_MD_get_size(md);
    if(digestSize <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    if(digest->t.size != (UINT16)digestSize)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    retVal = OsslRsaBuildKey(&key->publicArea, NULL, &pkey);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    ctx = EVP_PKEY_CTX_new(pkey, NULL);
    if(ctx == NULL || EVP_PKEY_verify_init(ctx) <= 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    retVal = OsslRsaConfigureSignatureCtx(ctx, sig->sigAlg, md, digestSize, modSize);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    if(EVP_PKEY_verify(
           ctx, sigBuf->t.buffer, sigBuf->t.size, digest->t.buffer, digest->t.size)
       != 1)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

Exit:
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return retVal;
}

// ============================================================================
// Key generation and loading
// ============================================================================

// See definition in CryptoRsa_Interface.h.
LIB_EXPORT TPM_RC CryptoRsa_GenerateKey(
    TPMT_PUBLIC* publicArea, TPMT_SENSITIVE* sensitive, RAND_STATE* rand)
{
    TPM2B_TYPE(RSA_ENTROPY, MAX_DETERMINISTIC_RSA_ENTROPY);
    TPM2B_RSA_ENTROPY entropy;
    TPMI_RSA_KEY_BITS keyBits;
    UINT16            entropySize;
    TPM_RC            retVal = TPM_RC_SUCCESS;

    pAssert_RC(publicArea != NULL && sensitive != NULL);

    retVal = OsslRsaCheckPublicExponent(publicArea);
    if(retVal != TPM_RC_SUCCESS)
    {
        goto Exit;
    }

    keyBits = publicArea->parameters.rsaDetail.keyBits;
    // Support multiples of 1024 bits between 2048 and MAX_RSA_KEY_BITS.
    if(keyBits < 2048 || keyBits > MAX_RSA_KEY_BITS || (keyBits % 1024) != 0)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    TPM_DO_SELF_TEST(TPM_ALG_NULL);

    entropySize = OsslRsaGetEntropySize(keyBits);
    CryptoRand_DRBG_Generate(rand, entropy.t.buffer, entropySize);
    // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
    if(_plat__InFailureMode())
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    entropy.t.size = entropySize;

    retVal         = DeterministicRsa_GenerateKeypair(
        &entropy.b, keyBits, &publicArea->unique.rsa, &sensitive->sensitive.rsa);

Exit:
    OPENSSL_cleanse(entropy.t.buffer, sizeof(entropy.t.buffer));
    return retVal;
}

// See definition in CryptoRsa_Interface.h.
// Because this implementation does not expand a larger internal
// implementation-specific TPM2B_PRIVATE_KEY_RSA, it does not modify `sensitive`
// and instead only performs the prescribed validity checks.
TPM_RC CryptoRsa_LoadPrivateExponent(TPMT_PUBLIC*    publicArea,
                                     TPMT_SENSITIVE* sensitive)
{
    pAssert_RC(publicArea != NULL && sensitive != NULL);

    TPM_RC rc = OsslRsaCheckPublicKey(publicArea);
    if(rc != TPM_RC_SUCCESS)
    {
        return rc;
    }

    UINT16 modSize = publicArea->unique.rsa.t.size;

    TPM_DO_SELF_TEST(TPM_ALG_NULL);

    BN_CTX* bnCtx = BN_CTX_secure_new();
    if(bnCtx == NULL)
    {
        return TPM_RC_FAILURE;
    }
    BN_CTX_start(bnCtx);

    BIGNUM* n = OsslGetConstTimeBN(bnCtx);
    BIGNUM* e = OsslGetConstTimeBN(bnCtx);
    rc        = TPM_RC_FAILURE;
    if(e != NULL && BN_bin2bn(publicArea->unique.rsa.t.buffer, modSize, n) != NULL
       && BN_set_word(e, RSA_DEFAULT_PUBLIC_EXPONENT))
    {
        rc = OsslRsaComputePrivateParams(NULL, bnCtx, n, e, sensitive, modSize);
    }

    BN_CTX_end(bnCtx);
    BN_CTX_free(bnCtx);
    return rc;
}

#endif  // ALG_RSA
