// OpenSSL-backed implementation of deterministic RSA according to https://c2sp.org/det-keygen#rsa

#include "Tpm.h"
#include "Ossl/DeterministicRsa.h"
#include "Ossl/OsslCommon.h"

#if ALG_RSA

// 185TODO: This implementation requires the HMAC-DRBG-KDF feature introduced in OpenSSL 3.2.0+.
// Upgrade the minimum OpenSSL version and build infrastructure to ensure this version is available during CI.

#  include <openssl/bn.h>
#  include <openssl/evp.h>
#  include <openssl/kdf.h>
#  include <openssl/core_names.h>
#  include <string.h>

// Instantiates the HMAC-DRBG with SHA-256 per C2SP det-keygen (Steps 1–7)
// and NIST SP 800-90A §10.1.2.3 using OpenSSL's EVP_KDF API.
//  Return Type: EVP_KDF_CTX*
//      non-NULL        instantiation succeeded
//      NULL            OpenSSL allocation or initialization failed
static EVP_KDF_CTX* DrbgInit(
    const BYTE* seed,     // IN: random seed buffer (at least 16 bytes)
    size_t      seedLen,  // IN: length of 'seed' in bytes
    UINT32      bits      // IN: target RSA modulus size in bits
)
{
    EVP_KDF* kdf = EVP_KDF_fetch(NULL, OSSL_KDF_NAME_HMACDRBGKDF, NULL);
    if(kdf == NULL)
    {
        return NULL;
    }

    EVP_KDF_CTX* drbgCtx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if(drbgCtx == NULL)
    {
        return NULL;
    }

    // Step 1: personalization_string = `det RSA key gen` || I2OSP(bits, 2)
    BYTE personalization[17];
    memcpy(personalization, "det RSA key gen", 15);
    personalization[15] = (BYTE)((bits >> 8) & 0xFF);
    personalization[16] = (BYTE)(bits & 0xFF);

    // Steps 2-7: Instantiation of HMAC-DRBG with SHA-256, seed, and personalization.
    // In NIST SP 800-90A, seed_material = entropy || nonce || personalization.
    // HMAC-DRBG-KDF accepts entropy and nonce parameters, concatenating them
    // to form seed_material.
    OSSL_PARAM params[] = {OSSL_PARAM_utf8_string(
                               OSSL_KDF_PARAM_DIGEST, (char*)"SHA256", 0),
                           OSSL_PARAM_octet_string(
                               OSSL_KDF_PARAM_HMACDRBG_ENTROPY, (void*)seed, seedLen),
                           OSSL_PARAM_octet_string(OSSL_KDF_PARAM_HMACDRBG_NONCE,
                                                   personalization,
                                                   sizeof(personalization)),
                           OSSL_PARAM_END};

    if(EVP_KDF_CTX_set_params(drbgCtx, params) <= 0)
    {
        EVP_KDF_CTX_free(drbgCtx);
        return NULL;
    }

    return drbgCtx;
}

// Generates a candidate prime p or q per C2SP det-keygen (Steps 8-12, which are
// repeated several times throughout the keygen algorithm) into 'candidate'.
static BIGNUM* GenerateCandidate(EVP_KDF_CTX* drbgCtx, UINT32 bits, BIGNUM* candidate)
{
    size_t targetLen = bits / 16;
    BYTE   temp[RSA_MAX_PRIME];

    if(targetLen > sizeof(temp) || candidate == NULL)
    {
        return NULL;
    }

    // Step 8: temp = ""

    // Step 9: append bits to temp from the HMAC DRBG.
    // EVP_KDF_derive generates targetLen bytes and performs the NIST SP 800-90A
    // generate update (Steps 15-16), maintaining state for the next candidate.
    if(EVP_KDF_derive(drbgCtx, temp, targetLen, NULL) <= 0)
    {
        return NULL;
    }

    // Step 10: set the two most significant bits of temp, ensuring the bit
    // length of the product of two candidates is always `bits` many bits
    temp[0] |= 0xC0;

    // Step 11: set the three least significant bits of temp, for several
    // reasons outlined in C2SP det-keygen
    temp[targetLen - 1] |= 0x07;

    // Step 12: t = OS2IP(temp[:bits/16])
    return BN_bin2bn(temp, (int)targetLen, candidate);
}

// See declaration in DeterministicRsa.h.
TPM_RC DeterministicRsa_GenerateKeypair(TPM2B*                 entropy,
                                        TPMI_RSA_KEY_BITS      keyBits,
                                        TPM2B_PUBLIC_KEY_RSA*  publicKey,
                                        TPM2B_PRIVATE_KEY_RSA* privateKey)
{
    TPM_RC       rc      = TPM_RC_SUCCESS;
    EVP_KDF_CTX* drbgCtx = NULL;
    BN_CTX*      ctx     = NULL;

    if(entropy == NULL || publicKey == NULL || privateKey == NULL)
    {
        rc = TPM_RC_VALUE;
        goto Cleanup;
    }

    if(entropy->size < 16)
    {
        rc = TPM_RC_SIZE;
        goto Cleanup;
    }

    if(keyBits < 2048 || keyBits > 65520 || (keyBits % 16) != 0)
    {
        rc = TPM_RC_RANGE;
        goto Cleanup;
    }

    if((keyBits / 8) > sizeof(publicKey->t.buffer)
       || (keyBits / 16) > sizeof(privateKey->t.buffer))
    {
        rc = TPM_RC_RANGE;
        goto Cleanup;
    }

    // Steps 1-7: initialize the DRBG
    drbgCtx = DrbgInit(entropy->buffer, entropy->size, (UINT32)keyBits);
    if(drbgCtx == NULL)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

    ctx = BN_CTX_secure_new();
    if(ctx == NULL)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }
    BN_CTX_start(ctx);

    BIGNUM* p       = OsslGetConstTimeBN(ctx);
    BIGNUM* q       = OsslGetConstTimeBN(ctx);
    BIGNUM* pMinus1 = OsslGetConstTimeBN(ctx);
    BIGNUM* qMinus1 = OsslGetConstTimeBN(ctx);
    BIGNUM* ratio   = OsslGetConstTimeBN(ctx);
    BIGNUM* lcm     = OsslGetConstTimeBN(ctx);
    BIGNUM* e       = OsslGetConstTimeBN(ctx);
    BIGNUM* d       = OsslGetConstTimeBN(ctx);
    BIGNUM* n       = OsslGetConstTimeBN(ctx);

    // Once BN_CTX_get() has failed, all subsequent calls return NULL as well,
    // so it is sufficient to check only the last one.
    if(n == NULL)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

    // 65537 is the default TPM RSA exponent and the only one supported by this algorithm.
    // Mandated in step 22 in C2SP det-keygen.
    if(!BN_set_word(e, 65537))
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

    while(TRUE)
    {
        // Steps 8-16: Generate prime p
        while(TRUE)
        {
            if(_plat__IsCanceled())
            {
                rc = TPM_RC_CANCELED;
                goto Cleanup;
            }

            // Steps 8-12: generate a candidate
            if(GenerateCandidate(drbgCtx, (UINT32)keyBits, p) == NULL)
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
            // Step 13-14: check primality
            int isPrime = BN_check_prime(p, ctx, NULL);
            // BN_check_prime returns 1 for "probably prime"
            if(isPrime == 1)
            {
                break;
            }
            // BN_check_prime returns 0 for composite, and -1 for internal errors
            if(isPrime < 0)
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
        }

        // Steps 15-16 (extending a 0x00 into the DRBG) are performed automatically at the end of GenerateCandidate.

        // Steps 17-18: Generate prime q
        while(TRUE)
        {
            if(_plat__IsCanceled())
            {
                rc = TPM_RC_CANCELED;
                goto Cleanup;
            }

            if(GenerateCandidate(drbgCtx, (UINT32)keyBits, q) == NULL)
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
            int isPrime = BN_check_prime(q, ctx, NULL);
            if(isPrime == 1)
            {
                break;
            }
            if(isPrime < 0)
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
        }

        // Step 19: ratio = GCD(p - 1, q - 1)
        if(!BN_sub(pMinus1, p, BN_value_one()) || !BN_sub(qMinus1, q, BN_value_one())
           || !BN_gcd(ratio, pMinus1, qMinus1, ctx))
        {
            rc = TPM_RC_FAILURE;
            goto Cleanup;
        }

        // Step 20: If ratio >= 2^32, reject both primes and repeat
        if(BN_num_bits(ratio) > 32)
        {
            continue;
        }

        // Step 21: lcm = (p - 1) * (q - 1) / ratio
        if(!BN_mul(lcm, pMinus1, qMinus1, ctx) || !BN_div(lcm, NULL, lcm, ratio, ctx))
        {
            rc = TPM_RC_FAILURE;
            goto Cleanup;
        }

        // Step 22: set e = 65537 was already done at the beginning of this function

        // Step 23: d = e^-1 mod lcm. If inverse does not exist, reject and repeat
        if(!OsslBlindedModInverse(d, e, lcm, ctx))
        {
            continue;
        }

        // Step 24: N = p * q
        if(!BN_mul(n, p, q, ctx))
        {
            rc = TPM_RC_FAILURE;
            goto Cleanup;
        }

        break;

        // FIPS 186-5 checks: |p - q| > 2^(bits/2 - 100)
        // Reuses ratio for |p - q| and lcm for the power-of-two threshold limit.
        // The probability of these occurring is cryptographically negligible (see
        // discussion in https://c2sp.org/det-keygen#rsa), so we only check here for
        // completeness, and start over if those checks fail.
        if(BN_cmp(p, q) >= 0)
        {
            if(!BN_sub(ratio, p, q))
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
        }
        else
        {
            if(!BN_sub(ratio, q, p))
            {
                rc = TPM_RC_FAILURE;
                goto Cleanup;
            }
        }
        BN_zero(lcm);
        if(!BN_set_bit(lcm, (keyBits / 2) - 100))
        {
            rc = TPM_RC_FAILURE;
            goto Cleanup;
        }

        // Per https://c2sp.org/det-keygen#rsa,
        // the probability of failure is approximately 2^(-97)
        // which is cryptographically negligible.
        // It would be fine to fail with a fatal error here, but we opt to continue
        // and just create another key instead.
        if(BN_cmp(ratio, lcm) <= 0)
        {
            continue;
        }

        // FIPS 186-5 checks: d > 2^(bits/2).
        // Reuses lcm for the power-of-two threshold limit.
        BN_zero(lcm);
        if(!BN_set_bit(lcm, keyBits / 2))
        {
            rc = TPM_RC_FAILURE;
            goto Cleanup;
        }

        // Per https://c2sp.org/det-keygen#rsa,
        // the probability of failure is less than 2^(-1022) (for RSA-2048 and larger).
        // It would be fine to fail with a fatal error here, but we opt to continue
        // and just create another key instead.
        if(BN_cmp(d, lcm) <= 0)
        {
            continue;
        }
    }

    // Step 25: Populate outputs and return the key
    publicKey->t.size = (UINT16)(keyBits / 8);
    if(BN_bn2binpad(n, publicKey->t.buffer, (int)publicKey->t.size) < 0)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }
    privateKey->t.size = (UINT16)(keyBits / 16);
    if(BN_bn2binpad(p, privateKey->t.buffer, (int)privateKey->t.size) < 0)
    {
        rc = TPM_RC_FAILURE;
        goto Cleanup;
    }

Cleanup:
    if(ctx != NULL)
    {
        BN_CTX_end(ctx);
        BN_CTX_free(ctx);
    }
    EVP_KDF_CTX_free(drbgCtx);

    return rc;
}

#endif  // ALG_RSA
