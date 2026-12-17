#include "Tpm.h"
#include "Ossl/OsslCommon.h"

#if ALG_ECC

#  include <openssl/bn.h>
#  include <openssl/core_names.h>
#  include <openssl/crypto.h>
#  include <openssl/ec.h>
#  include <openssl/ecdsa.h>
#  include <openssl/evp.h>
#  include <openssl/obj_mac.h>
#  include <openssl/opensslv.h>
#  include <openssl/param_build.h>
#  include <openssl/params.h>
#  include <stdio.h>

// Max ECDSA DER signature (valid for MAX_ECC_KEY_BYTES <= around 32KB, which
// greatly exceeds every ECC curve size):
//   SEQUENCE header: up to 4 bytes (0x30 + up-to-3-byte length)
//   INTEGER r, s:    each up to MAX_ECC_KEY_BYTES + 5 bytes
//                    (0x02 + up-to-3-byte length + optional 0x00 sign byte + value)
// Total worst-case: 4 + 2 * (MAX_ECC_KEY_BYTES + 5) = (MAX_ECC_KEY_BYTES * 2) + 14.
#  define MAX_ECDSA_DER_SIG_SIZE ((MAX_ECC_KEY_BYTES * 2) + 14)

// SEC 1 / ANSI X9.62 uncompressed EC point encoding: 0x04 || X || Y
#  define OSSL_ECC_UNCOMPRESSED_POINT_SIZE(coordBytes) \
      (1 + ((size_t)(coordBytes) * 2))

// ============================================================================
// Curve Table and Lookup
// ============================================================================

typedef struct
{
    TPM_ECC_CURVE_METADATA metadata;
    int                    nid;
} OSSL_ECC_CURVE;

// Curves must remain ordered by ascending curveId for CryptoEcc_CapGetCurve().
static const OSSL_ECC_CURVE eccCurves[] = {
#  if ECC_NIST_P192
    {{TPM_ECC_NIST_P192, 192, {TPM_ALG_NULL, {{TPM_ALG_NULL}}}},
     NID_X9_62_prime192v1},
#  endif
#  if ECC_NIST_P224
    {{TPM_ECC_NIST_P224, 224, {TPM_ALG_NULL, {{TPM_ALG_NULL}}}}, NID_secp224r1},
#  endif
#  if ECC_NIST_P256
    {{TPM_ECC_NIST_P256, 256, {TPM_ALG_NULL, {{TPM_ALG_NULL}}}},
     NID_X9_62_prime256v1},
#  endif
#  if ECC_NIST_P384
    {{TPM_ECC_NIST_P384, 384, {TPM_ALG_NULL, {{TPM_ALG_NULL}}}}, NID_secp384r1},
#  endif
#  if ECC_NIST_P521
    {{TPM_ECC_NIST_P521, 521, {TPM_ALG_NULL, {{TPM_ALG_NULL}}}}, NID_secp521r1},
#  endif
};

static const OSSL_ECC_CURVE* OsslEccFindCurve(TPM_ECC_CURVE curveId)
{
    for(size_t i = 0; i < ARRAYSIZE(eccCurves); i++)
    {
        if(eccCurves[i].metadata.curveId == curveId)
        {
            return &eccCurves[i];
        }
    }
    return NULL;
}

static UINT16 OsslEccCurveKeyBytes(const OSSL_ECC_CURVE* curve)
{
    pAssert_ZERO(curve != NULL && curve->metadata.keySizeBits > 0
                 && curve->metadata.keySizeBits <= MAX_ECC_KEY_BITS);
    return (UINT16)BITS_TO_BYTES(curve->metadata.keySizeBits);
}

// ============================================================================
// BIGNUM, Point, and EVP_PKEY Conversion Helpers
// ============================================================================

// Given a bignum and an associated curve, left-pads the bignum to the target
// TPM2B, to the correct number of bytes for the curve.
static BOOL OsslEccLeftPadBignumTo2B(
    const OSSL_ECC_CURVE* curve, const BIGNUM* bn, TPM2B* out, size_t outCapacity)
{
    pAssert_BOOL(curve != NULL && bn != NULL && out != NULL);

    UINT16 targetBytes = OsslEccCurveKeyBytes(curve);
    if(targetBytes == 0 || targetBytes > outCapacity
       || BN_bn2binpad(bn, out->buffer, (int)targetBytes) != (int)targetBytes)
    {
        return FALSE;
    }

    out->size = targetBytes;
    return TRUE;
}

// Converts a bignum to a TPM2B without left-padding (zero is encoded as a
// single zero byte).
static BOOL OsslEccBignumTo2B(const BIGNUM* bn, TPM2B* out, size_t outCapacity)
{
    pAssert_BOOL(bn != NULL && out != NULL);

    size_t targetBytes = BN_is_zero(bn) ? 1 : (size_t)BN_num_bytes(bn);
    if(targetBytes > outCapacity || targetBytes > UINT16_MAX
       || BN_bn2binpad(bn, out->buffer, (int)targetBytes) != (int)targetBytes)
    {
        return FALSE;
    }

    out->size = (UINT16)targetBytes;
    return TRUE;
}

// Given a TPM2B_ECC_PARAMETER scalar, converts it to a const-time BIGNUM
// allocated from bnCtx and verifies 0 < scalar < order.
// Must be called within an active BN_CTX_start(bnCtx) frame.
static BIGNUM* OsslEccScalarFromTpmParameter(
    const OSSL_ECC_CURVE* curve, BN_CTX* bnCtx, const TPM2B_ECC_PARAMETER* param)
{
    EC_GROUP*     group = NULL;
    const BIGNUM* order = NULL;
    BIGNUM*       bn    = NULL;
    BIGNUM*       res   = NULL;

    pAssert_NULL(curve != NULL && bnCtx != NULL && param != NULL);

    // Reasonableness check on the buffer (allow left-0-padded inputs up to MAX_ECC_PARAMETER_BYTES).
    if(param->t.size == 0 || param->t.size > MAX_ECC_PARAMETER_BYTES)
    {
        goto Exit;
    }

    // Fetch the curve and get its order.
    group = EC_GROUP_new_by_curve_name(curve->nid);
    if(group == NULL)
    {
        goto Exit;
    }
    order = EC_GROUP_get0_order(group);
    if(order == NULL)
    {
        goto Exit;
    }

    // Initialize the result and convert it from the input value.
    bn = OsslGetConstTimeBN(bnCtx);
    if(bn == NULL || BN_bin2bn(param->t.buffer, param->t.size, bn) == NULL)
    {
        goto Exit;
    }

    // Ensure the result is nonzero and less than the curve order.
    if(BN_is_zero(bn) || BN_cmp(bn, order) >= 0)
    {
        goto Exit;
    }

    // Success. Transfer the pointer to the caller.
    res = bn;

Exit:
    EC_GROUP_free(group);
    return res;
}

// Copies a TPM2B value into 'out', left-padding with zeros (or stripping
// leading zeros) to match the curve's key byte width.
static BOOL OsslEccLeftPad2BToBuffer(const OSSL_ECC_CURVE* curve,
                                     const TPM2B*          in,
                                     size_t                inCapacity,
                                     BYTE*                 out,
                                     size_t                outCapacity)
{
    pAssert_BOOL(curve != NULL && in != NULL && out != NULL);

    UINT16 targetBytes = OsslEccCurveKeyBytes(curve);
    if(targetBytes == 0 || targetBytes > outCapacity || in->size == 0
       || in->size > inCapacity)
    {
        return FALSE;
    }

    UINT16 copyBytes = MIN(in->size, targetBytes);
    UINT16 excess    = in->size - copyBytes;
    UINT16 pad       = targetBytes - copyBytes;

    // It's OK for the input to be bigger than needed, as long as the excess
    // bytes are all 0x00.
    for(UINT16 i = 0; i < excess; i++)
    {
        if(in->buffer[i] != 0)
        {
            return FALSE;
        }
    }

    memset(out, 0, pad);
    memcpy(out + pad, in->buffer + excess, copyBytes);
    return TRUE;
}

// Given a TPMS_ECC_POINT, encodes it in the expected SEC/ANSI (0x04 || x || y)
// format.
static size_t OsslEccAnsiUncompressedFromTpmPoint(const OSSL_ECC_CURVE* curve,
                                                  const TPMS_ECC_POINT* pt,
                                                  BYTE*                 out,
                                                  size_t                outCapacity)
{
    pAssert_ZERO(curve != NULL && pt != NULL && out != NULL);

    UINT16 coordBytes = OsslEccCurveKeyBytes(curve);
    size_t pointSize  = OSSL_ECC_UNCOMPRESSED_POINT_SIZE(coordBytes);
    if(coordBytes == 0 || pointSize > outCapacity)
    {
        return 0;
    }

    // Set the first byte to 0x04, indicating an uncompressed X/Y point
    out[0] = 0x04;

    // Copy the X and Y values, adjusting to coordBytes (left-0-padded inputs
    // up to MAX_ECC_PARAMETER_BYTES are allowed).
    if(!OsslEccLeftPad2BToBuffer(
           curve, &pt->x.b, sizeof(pt->x.t.buffer), &out[1], coordBytes)
       || !OsslEccLeftPad2BToBuffer(
           curve, &pt->y.b, sizeof(pt->y.t.buffer), &out[1 + coordBytes], coordBytes))
    {
        return 0;
    }

    return pointSize;
}

// Given a SEC/ANSI (0x04 || x || y) uncompressed ECC point, converts it to the
// equivalent TPMS_ECC_POINT.
static BOOL OsslEccTpmPointFromAnsiUncompressed(
    const OSSL_ECC_CURVE* curve, const BYTE* in, size_t inLen, TPMS_ECC_POINT* out)
{
    pAssert_BOOL(curve != NULL && in != NULL && out != NULL);

    UINT16 coordBytes = OsslEccCurveKeyBytes(curve);
    if(coordBytes == 0 || coordBytes > sizeof(out->x.t.buffer)
       || coordBytes > sizeof(out->y.t.buffer)
       || inLen != OSSL_ECC_UNCOMPRESSED_POINT_SIZE(coordBytes) || in[0] != 0x04)
    {
        return FALSE;
    }

    // Extract the X and Y coordinates out of the uncompressed point buffer.
    out->x.t.size = coordBytes;
    memcpy(out->x.t.buffer, &in[1], coordBytes);
    out->y.t.size = coordBytes;
    memcpy(out->y.t.buffer, &in[1 + coordBytes], coordBytes);
    return TRUE;
}

// Given a TPMS_ECC_POINT, validates and returns the equivalent EC_POINT.
// Returns an EC_POINT* that must be freed later by EC_POINT_free().
static EC_POINT* OsslEccEcPointFromTpmPoint(
    const OSSL_ECC_CURVE* curve, const TPMS_ECC_POINT* pt, BN_CTX* bnCtx)
{
    BYTE      uncompressed[OSSL_ECC_UNCOMPRESSED_POINT_SIZE(MAX_ECC_KEY_BYTES)];
    size_t    pubLen;
    EC_GROUP* group = NULL;
    EC_POINT* ecPt  = NULL;
    EC_POINT* res   = NULL;

    pAssert_NULL(curve != NULL && pt != NULL && bnCtx != NULL);

    // Load the curve information.
    group = EC_GROUP_new_by_curve_name(curve->nid);
    if(group == NULL)
    {
        goto Exit;
    }

    // Encode the point into SEC/ANSI format.
    pubLen = OsslEccAnsiUncompressedFromTpmPoint(
        curve, pt, uncompressed, sizeof(uncompressed));
    if(pubLen != OSSL_ECC_UNCOMPRESSED_POINT_SIZE(OsslEccCurveKeyBytes(curve)))
    {
        goto Exit;
    }

    // Convert the point from the SEC/ANSI format and check it.
    ecPt = EC_POINT_new(group);
    if(ecPt == NULL
       || EC_POINT_oct2point(group, ecPt, uncompressed, pubLen, bnCtx) != 1
       || EC_POINT_is_at_infinity(group, ecPt)
       || EC_POINT_is_on_curve(group, ecPt, bnCtx) != 1)
    {
        goto Exit;
    }

    // Success: transfer the resulting EC_POINT pointer to the caller.
    res  = ecPt;
    ecPt = NULL;

Exit:
    EC_POINT_free(ecPt);
    EC_GROUP_free(group);
    return res;
}

// Given an OpenSSL EC_POINT, converts it to the equivalent TPMS_ECC_POINT.
// Returns FALSE if the point is the point at infinity or if the decoding fails.
static BOOL OsslEccTpmPointFromEcPoint(const OSSL_ECC_CURVE* curve,
                                       const EC_GROUP*       group,
                                       const EC_POINT*       pt,
                                       TPMS_ECC_POINT*       out,
                                       BN_CTX*               bnCtx)
{
    BYTE   uncompressed[OSSL_ECC_UNCOMPRESSED_POINT_SIZE(MAX_ECC_KEY_BYTES)];
    size_t octLen;

    pAssert_BOOL(
        curve != NULL && group != NULL && pt != NULL && out != NULL && bnCtx != NULL);

    // While the point at infinity has a valid TPM encoding, this backend
    // (like the others) rejects the point at infinity for this helper, which is
    // called by callers that require the point not to be the point at infinity.
    if(EC_POINT_is_at_infinity(group, pt))
    {
        return FALSE;
    }

    // Get the SEC/ANSI uncompressed encoding of the point.
    octLen = EC_POINT_point2oct(group,
                                pt,
                                POINT_CONVERSION_UNCOMPRESSED,
                                uncompressed,
                                sizeof(uncompressed),
                                bnCtx);
    if(octLen == 0)
    {
        return FALSE;
    }

    return OsslEccTpmPointFromAnsiUncompressed(curve, uncompressed, octLen, out);
}

// Given a TPM-format key, assembles the OpenSSL EVP_PKEY.
// If privKey is non-NULL, assembles the private key. Otherwise, assembles the
// public key.
// Returns an EVP_PKEY* that must be freed later by EVP_PKEY_free().
static EVP_PKEY* OsslEccBuildKey(const OSSL_ECC_CURVE*      curve,
                                 const TPMS_ECC_POINT*      pubPoint,
                                 const TPM2B_ECC_PARAMETER* privKey)
{
    EVP_PKEY_CTX*   ctx    = NULL;
    EVP_PKEY*       pkey   = NULL;
    EVP_PKEY*       result = NULL;
    OSSL_PARAM_BLD* bld    = NULL;
    OSSL_PARAM*     params = NULL;
    BN_CTX*         bnCtx  = NULL;
    BIGNUM*         bnD    = NULL;
    BYTE            uncompressed[OSSL_ECC_UNCOMPRESSED_POINT_SIZE(MAX_ECC_KEY_BYTES)];
    size_t          pubLen;
    int             selection;

    pAssert_NULL(curve != NULL && pubPoint != NULL);

    // Get the uncompressed encoding of the public point for loading.
    pubLen = OsslEccAnsiUncompressedFromTpmPoint(
        curve, pubPoint, uncompressed, sizeof(uncompressed));
    if(pubLen != OSSL_ECC_UNCOMPRESSED_POINT_SIZE(OsslEccCurveKeyBytes(curve)))
    {
        return NULL;
    }

    // Initialize the builder.
    bld = OSSL_PARAM_BLD_new();
    if(bld == NULL)
    {
        goto Exit;
    }

    // Add the curve by name.
    // Note on using OSSL_PARAM_BLD_push_utf8_string together with OBJ_nid2sn:
    // - bsize == 0 implies using strlen on the string returned from OBJ_nid2sn.
    // - If OBJ_nid2sn returns NULL, OSSL_PARAM_BLD_push_utf8_string aborts.
    if(!OSSL_PARAM_BLD_push_utf8_string(
           bld, OSSL_PKEY_PARAM_GROUP_NAME, OBJ_nid2sn(curve->nid), /* bsize = */ 0))
    {
        goto Exit;
    }

    // Add the public key.
    if(!OSSL_PARAM_BLD_push_octet_string(
           bld, OSSL_PKEY_PARAM_PUB_KEY, uncompressed, pubLen))
    {
        goto Exit;
    }

    if(privKey != NULL)
    {
        // If provided, add the private key.
        bnCtx = BN_CTX_secure_new();
        if(bnCtx == NULL)
        {
            goto Exit;
        }
        BN_CTX_start(bnCtx);
        bnD = OsslGetConstTimeBN(bnCtx);
        if(bnD == NULL || BN_bin2bn(privKey->t.buffer, privKey->t.size, bnD) == NULL
           || !OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, bnD))
        {
            goto Exit;
        }
        selection = EVP_PKEY_KEYPAIR;
    }
    else
    {
        // Otherwise, this is a public key.
        selection = EVP_PKEY_PUBLIC_KEY;
    }

    // Finish the builder to get the parameters.
    params = OSSL_PARAM_BLD_to_param(bld);
    if(params == NULL)
    {
        goto Exit;
    }

    // Build the actual key.
    ctx = EVP_PKEY_CTX_new_from_name(NULL, "EC", NULL);
    if(ctx == NULL || EVP_PKEY_fromdata_init(ctx) <= 0
       || EVP_PKEY_fromdata(ctx, &pkey, selection, params) <= 0)
    {
        goto Exit;
    }

    // Success: transfer the resulting EVP_PKEY pointer to the caller.
    result = pkey;
    pkey   = NULL;

Exit:
    if(bnCtx != NULL)
    {
        BN_CTX_end(bnCtx);
        BN_CTX_free(bnCtx);
    }
    EVP_PKEY_free(pkey);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    EVP_PKEY_CTX_free(ctx);
    return result;
}

// ============================================================================
// Private Key Generation and Internal ECDSA Helpers
// ============================================================================

// Generates an ECC key pair using the same FIPS 186-5 extra-bits modular
// reduction method as EccRef: d = (random(orderBytes + 8) mod (n - 1)) + 1.
static TPM_RC OsslEccGenerateKeyPair(const OSSL_ECC_CURVE* curve,
                                     TPMS_ECC_POINT*       Qout,
                                     TPM2B_ECC_PARAMETER*  dOut,
                                     RAND_STATE*           rand)
{
    EC_GROUP*     group   = NULL;
    const BIGNUM* order   = NULL;
    BN_CTX*       bnCtx   = NULL;
    BIGNUM*       bnExtra = NULL;
    BIGNUM*       bnLimit = NULL;
    BIGNUM*       bnD     = NULL;
    EC_POINT*     ptQ     = NULL;
    // We are going to generate 64 extra random bits, per FIPS 186-5.
    BYTE   randomBytes[MAX_ECC_KEY_BYTES + 8];
    UINT16 randomBytesLength;
    TPM_RC retVal = TPM_RC_NO_RESULT;

    pAssert_RC(curve != NULL && Qout != NULL && dOut != NULL);

    // Load the group and fetch its order for the modulo-reduction step.
    group = EC_GROUP_new_by_curve_name(curve->nid);
    if(group == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }
    order = EC_GROUP_get0_order(group);
    if(order == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // We are going to generate 64 extra random bits, per FIPS 186-5.
    randomBytesLength = (UINT16)(BN_num_bytes(order) + 8);
    if(randomBytesLength > sizeof(randomBytes))
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // Initialize the output public point.
    ptQ = EC_POINT_new(group);
    if(ptQ == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // Initialize the bignums.
    bnCtx = BN_CTX_secure_new();
    if(bnCtx == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }
    BN_CTX_start(bnCtx);
    bnExtra = OsslGetConstTimeBN(bnCtx);
    bnLimit = OsslGetConstTimeBN(bnCtx);
    bnD     = OsslGetConstTimeBN(bnCtx);
    // https://docs.openssl.org/3.6/man3/BN_CTX_start/
    // Once BN_CTX_get() has failed, the subsequent calls will return NULL as
    // well, so it is sufficient to check the return value of the last
    // BN_CTX_get() call.
    if(bnD == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // Compute the modulus for reduction (curve order minus 1).
    if(BN_copy(bnLimit, order) == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }
    if(BN_sub_word(bnLimit, 1) != 1 || BN_is_zero(bnLimit))
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    do
    {
        if(_plat__IsCanceled())
        {
            ERROR_EXIT(TPM_RC_CANCELED);
        }

        // Extract returned_bits from the DRBG of the required length.
        // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
        CryptoRand_DRBG_Generate(rand, randomBytes, randomBytesLength);
        if(_plat__InFailureMode())
        {
            ERROR_EXIT(TPM_RC_FAILURE);
        }

        // Convert this value to a bignum.
        if(BN_bin2bn(randomBytes, randomBytesLength, bnExtra) == NULL)
        {
            FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
        }

        // FIPS 186-5, Appendix A.4.1:
        // Reduce it (mod n-1) and add 1, to bring it into the range [1, n-1]
        // This is our candidate private key d.
        if(BN_mod(bnD, bnExtra, bnLimit, bnCtx) != 1 || BN_add_word(bnD, 1) != 1)
        {
            FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
        }

        // Multiply d by the group generator to get the candidate public key Q.
        // If Q is the point at infinity, try again.
        if(EC_POINT_mul(group, ptQ, bnD, NULL, NULL, bnCtx) != 1)
        {
            ERROR_EXIT(TPM_RC_NO_RESULT);
        }
    } while(EC_POINT_is_at_infinity(group, ptQ));

    // Return the result: d as a 2B (left-padded to the proper length) and Q.
    if(!OsslEccLeftPadBignumTo2B(curve, bnD, &dOut->b, sizeof(dOut->t.buffer))
       || !OsslEccTpmPointFromEcPoint(curve, group, ptQ, Qout, bnCtx))
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    retVal = TPM_RC_SUCCESS;

Exit:
    OPENSSL_cleanse(randomBytes, sizeof(randomBytes));
    BN_CTX_end(bnCtx);
    BN_CTX_free(bnCtx);
    EC_POINT_free(ptQ);
    EC_GROUP_free(group);
    return retVal;
}

static TPM_RC OsslEccSignEcdsa(const OSSL_ECC_CURVE*      curve,
                               const TPMS_ECC_POINT*      pubPoint,
                               const TPM2B_ECC_PARAMETER* privKey,
                               const TPM2B_DIGEST*        digest,
                               TPMT_ECC_SCHEME*           scheme,
                               TPMT_SIGNATURE*            signature)
{
    EVP_PKEY*            pkey  = NULL;
    EVP_PKEY_CTX*        ctx   = NULL;
    ECDSA_SIG*           ecSig = NULL;
    const BIGNUM*        r     = NULL;
    const BIGNUM*        s     = NULL;
    BYTE                 derSig[MAX_ECDSA_DER_SIG_SIZE];
    size_t               derLen = sizeof(derSig);
    const unsigned char* p;
    TPM_RC               retVal = TPM_RC_NO_RESULT;

    pAssert_RC(curve != NULL && pubPoint != NULL && privKey != NULL && digest != NULL
               && scheme != NULL && signature != NULL);

    pkey = OsslEccBuildKey(curve, pubPoint, privKey);
    if(pkey == NULL)
    {
        // There's something wrong with the key, or the crypto engine.
        // For a private key, we assume it was already checked
        // (CryptoEcc_IsValidPrivateKey), so something has gone seriously wrong
        // here.
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if(ctx == NULL || EVP_PKEY_sign_init(ctx) <= 0
       || EVP_PKEY_sign(ctx, derSig, &derLen, digest->t.buffer, digest->t.size) <= 0)
    {
        // There's something wrong with the crypto engine.
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // EVP_PKEY_sign returns a DER-encoded signature.
    // Decompose it to get the ECDSA_SIG structure that we can fetch r and s from.
    p     = derSig;
    ecSig = d2i_ECDSA_SIG(NULL, &p, (long)derLen);
    if(ecSig == NULL)
    {
        // The signature that OpenSSL just produced was not parseable by
        // OpenSSL.
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // Decode the signature into r and s, then left-pad them to the destination
    // 2B fields.
    ECDSA_SIG_get0(ecSig, &r, &s);
    if(!OsslEccLeftPadBignumTo2B(
           curve,
           r,
           &signature->signature.ecdsa.signatureR.b,
           sizeof(signature->signature.ecdsa.signatureR.t.buffer))
       || !OsslEccLeftPadBignumTo2B(
           curve,
           s,
           &signature->signature.ecdsa.signatureS.b,
           sizeof(signature->signature.ecdsa.signatureS.t.buffer)))
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }

    // Success, return the signature.
    signature->sigAlg               = scheme->scheme;
    signature->signature.ecdsa.hash = scheme->details.ecdsa.hashAlg;
    retVal                          = TPM_RC_SUCCESS;

Exit:
    OPENSSL_cleanse(derSig, sizeof(derSig));
    ECDSA_SIG_free(ecSig);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    return retVal;
}

static TPM_RC OsslEccVerifyEcdsa(const OSSL_ECC_CURVE* curve,
                                 const TPMS_ECC_POINT* pubPoint,
                                 const TPM2B_DIGEST*   digest,
                                 const TPMT_SIGNATURE* signature)
{
    BIGNUM*        r      = NULL;
    BIGNUM*        s      = NULL;
    ECDSA_SIG*     ecSig  = NULL;
    unsigned char* derSig = NULL;
    int            derLen = 0;
    EVP_PKEY*      pkey   = NULL;
    EVP_PKEY_CTX*  ctx    = NULL;
    TPM_RC         retVal = TPM_RC_NO_RESULT;

    pAssert_RC(
        curve != NULL && pubPoint != NULL && digest != NULL && signature != NULL);

    // Initial reasonableness check on r and s values' sizes.
    if(signature->signature.ecdsa.signatureR.t.size == 0
       || signature->signature.ecdsa.signatureS.t.size == 0
       || signature->signature.ecdsa.signatureR.t.size > OsslEccCurveKeyBytes(curve)
       || signature->signature.ecdsa.signatureS.t.size > OsslEccCurveKeyBytes(curve))
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    // Convert the signature r and s values to BIGNUMs.
    r = BN_bin2bn(signature->signature.ecdsa.signatureR.t.buffer,
                  signature->signature.ecdsa.signatureR.t.size,
                  NULL);
    s = BN_bin2bn(signature->signature.ecdsa.signatureS.t.buffer,
                  signature->signature.ecdsa.signatureS.t.size,
                  NULL);
    if(r == NULL || s == NULL)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    // Initialize an ECDSA_SIG with them.
    ecSig = ECDSA_SIG_new();
    if(ecSig == NULL || ECDSA_SIG_set0(ecSig, r, s) != 1)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }
    // Ownership of r and s transferred to ecSig on success.
    r = NULL;
    s = NULL;

    // EVP_PKEY_verify requires a DER-encoded signature. Convert it.
    // OpenSSL allocates derSig here, and we need to free it later with OPENSSL_free.
    derLen = i2d_ECDSA_SIG(ecSig, &derSig);
    if(derLen <= 0 || derSig == NULL)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    // Load the key.
    pkey = OsslEccBuildKey(curve, pubPoint, NULL);
    if(pkey == NULL)
    {
        // There is something wrong with this key.
        // It may not have been validated prior to this point.
        ERROR_EXIT(TPM_RC_KEY);
    }

    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, pkey, NULL);
    if(ctx == NULL || EVP_PKEY_verify_init(ctx) <= 0)
    {
        ERROR_EXIT(TPM_RC_KEY);
    }

    // Actually check the signature.
    if(EVP_PKEY_verify(ctx, derSig, (size_t)derLen, digest->t.buffer, digest->t.size)
       != 1)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    retVal = TPM_RC_SUCCESS;

Exit:
    OPENSSL_free(derSig);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(pkey);
    ECDSA_SIG_free(ecSig);
    BN_free(r);
    BN_free(s);
    return retVal;
}

// Performs a pairwise consistency test for a newly generated ECC signing key.
// Currently only supports ECDSA, and uses ECDSA if the scheme is NULL.
static TPM_RC OsslEccPairwiseConsistencyTest(const OSSL_ECC_CURVE*      curve,
                                             const TPMS_ECC_POINT*      pubPoint,
                                             const TPM2B_ECC_PARAMETER* privKey,
                                             TPMT_ECC_SCHEME            signScheme)
{
    TPM2B_DIGEST   digest;
    TPMT_SIGNATURE signature;
    TPM_RC         result = TPM_RC_SUCCESS;

    pAssert_RC(curve != NULL && pubPoint != NULL && privKey != NULL);

    // We are using ECDSA for the pairwise consistency test.
    TPM_DO_SELF_TEST(TPM_ALG_ECDSA);

    // Use ECDSA if the scheme is NULL.
    if(signScheme.scheme == TPM_ALG_NULL)
    {
        signScheme.scheme = TPM_ALG_ECDSA;
    }

    // Come up with a random digest to sign that is both not too large for the
    // curve, and not too large for the digest buffer.
    digest.t.size = MIN(OsslEccCurveKeyBytes(curve), (UINT16)sizeof(digest.t.buffer));
    CryptoRand_DRBG_Generate(NULL, digest.t.buffer, digest.t.size);
    // CryptoRand_DRBG_Generate can enter failure mode, so we have to check here.
    if(_plat__InFailureMode())
    {
        FAIL_RC(TPM_RC_FAILURE);
    }

    // Sign the random digest.
    result =
        OsslEccSignEcdsa(curve, pubPoint, privKey, &digest, &signScheme, &signature);
    if(result == TPM_RC_SUCCESS)
    {
        // Verify the signature.
        result = OsslEccVerifyEcdsa(curve, pubPoint, &digest, &signature);
    }

    if(result != TPM_RC_SUCCESS)
    {
        // If the PWCT failed, return NO_RESULT (as EccRef does).
        result = TPM_RC_NO_RESULT;
    }

    return result;
}

// ============================================================================
// Lifecycle Functions
// ============================================================================

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT BOOL CryptoEcc_LibInit(void)
{
    return TRUE;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT BOOL CryptoEcc_LibStartup(void)
{
    return TRUE;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT void CryptoEcc_LibSimulationEnd(void)
{
}

// ============================================================================
// Curve Metadata and Capability Functions
// ============================================================================

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT const TPM_ECC_CURVE_METADATA* CryptoEcc_GetParametersByCurveId(
    TPM_ECC_CURVE curveId)
{
    const OSSL_ECC_CURVE* curve = OsslEccFindCurve(curveId);
    return (curve != NULL) ? &curve->metadata : NULL;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT UINT16 CryptoEcc_GetKeySizeForCurve(TPM_ECC_CURVE curveId)
{
    const OSSL_ECC_CURVE* curve = OsslEccFindCurve(curveId);
    return (curve != NULL) ? curve->metadata.keySizeBits : 0;
}

// See definition in CryptoEcc_Interface.h.
TPMI_YES_NO CryptoEcc_CapGetCurve(
    TPM_ECC_CURVE curveID, UINT32 maxCount, TPML_ECC_CURVE* curveList)
{
    TPMI_YES_NO more = NO;

    pAssert(curveList != NULL);
    curveList->count = 0;

    if(maxCount > MAX_ECC_CURVES)
    {
        maxCount = MAX_ECC_CURVES;
    }

    for(size_t i = 0; i < ARRAYSIZE(eccCurves); i++)
    {
        TPM_ECC_CURVE candidate = eccCurves[i].metadata.curveId;
        if(candidate >= curveID)
        {
            if(curveList->count < maxCount)
            {
                curveList->eccCurves[curveList->count++] = candidate;
            }
            else
            {
                more = YES;
                break;
            }
        }
    }

    return more;
}

// See definition in CryptoEcc_Interface.h.
BOOL CryptoEcc_CapGetOneECCCurve(TPM_ECC_CURVE curveID)
{
    return (OsslEccFindCurve(curveID) != NULL);
}

// See definition in CryptoEcc_Interface.h.
BOOL CryptoEcc_GetParameters(TPM_ECC_CURVE              curveId,
                             TPMS_ALGORITHM_DETAIL_ECC* parameters)
{
    EC_GROUP*       group = NULL;
    const EC_POINT* gen   = NULL;
    const BIGNUM*   order = NULL;
    const BIGNUM*   cof   = NULL;
    BN_CTX*         bnCtx = NULL;
    BIGNUM*         p     = NULL;
    BIGNUM*         a     = NULL;
    BIGNUM*         b     = NULL;
    BIGNUM*         gx    = NULL;
    BIGNUM*         gy    = NULL;
    BOOL            ok    = FALSE;

    // Fetch the curve from our static array above.
    // If we can't find it, we're done.
    const OSSL_ECC_CURVE* curve = OsslEccFindCurve(curveId);
    if(curve == NULL || parameters == NULL)
    {
        return FALSE;
    }

    // Note: This function does not deal with any secret values. It is only
    // to help the TPM respond to TPM2_ECC_Parameters() (which allows the caller
    // to ask the TPM about the mathematical constants associated with some
    // TPM_ECC_CURVE ID).

    // Fetch the basic attributes of the requested curve.
    group = EC_GROUP_new_by_curve_name(curve->nid);
    if(group == NULL)
    {
        goto Exit;
    }

    // Initialize all the BIGNUMs we're going to need in order to respond to the
    // request.
    bnCtx = BN_CTX_new();
    if(bnCtx == NULL)
    {
        goto Exit;
    }
    BN_CTX_start(bnCtx);

    p  = BN_CTX_get(bnCtx);
    a  = BN_CTX_get(bnCtx);
    b  = BN_CTX_get(bnCtx);
    gx = BN_CTX_get(bnCtx);
    gy = BN_CTX_get(bnCtx);

    // https://docs.openssl.org/3.6/man3/BN_CTX_start/
    // Once BN_CTX_get() has failed, the subsequent calls will return NULL as
    // well, so it is sufficient to check the return value of the last
    // BN_CTX_get() call.
    if(gy == NULL)
    {
        goto Exit;
    }

    // Get the generator, order, and cofactor of the curve.
    gen   = EC_GROUP_get0_generator(group);
    order = EC_GROUP_get0_order(group);
    cof   = EC_GROUP_get0_cofactor(group);
    if(gen == NULL || order == NULL || cof == NULL)
    {
        goto Exit;
    }

    // Get the prime p, as well as a and b values.
    if(EC_GROUP_get_curve(group, p, a, b, bnCtx) != 1
       || EC_POINT_get_affine_coordinates(group, gen, gx, gy, bnCtx) != 1)
    {
        goto Exit;
    }

    // Populate the non-bignum values.
    parameters->curveID = curve->metadata.curveId;
    parameters->keySize = curve->metadata.keySizeBits;
    // All these curves have a default NULL scheme.
    // TPMS_ALGORITHM_DETAIL_ECC.kdf was deprecated in v185, but it was always NULL before that, too.
    parameters->kdf.scheme = TPM_ALG_NULL;
    parameters->sign       = curve->metadata.sign;

    // Populate the bignum values left-padded to curve bytes (p, gX, gY, n).
    if(!OsslEccLeftPadBignumTo2B(
           curve, p, &parameters->p.b, sizeof(parameters->p.t.buffer))
       || !OsslEccLeftPadBignumTo2B(
           curve, gx, &parameters->gX.b, sizeof(parameters->gX.t.buffer))
       || !OsslEccLeftPadBignumTo2B(
           curve, gy, &parameters->gY.b, sizeof(parameters->gY.t.buffer))
       || !OsslEccLeftPadBignumTo2B(
           curve, order, &parameters->n.b, sizeof(parameters->n.t.buffer)))
    {
        goto Exit;
    }

    // Populate the minimal big-endian bignum values (a, b, h).
    if(!OsslEccBignumTo2B(a, &parameters->a.b, sizeof(parameters->a.t.buffer))
       || !OsslEccBignumTo2B(b, &parameters->b.b, sizeof(parameters->b.t.buffer))
       || !OsslEccBignumTo2B(cof, &parameters->h.b, sizeof(parameters->h.t.buffer)))
    {
        goto Exit;
    }

    ok = TRUE;

Exit:
    if(bnCtx != NULL)
    {
        BN_CTX_end(bnCtx);
        BN_CTX_free(bnCtx);
    }
    EC_GROUP_free(group);

    return ok;
}

// ============================================================================
// Key Generation and Validation Functions
// ============================================================================

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT BOOL CryptoEcc_IsValidPrivateKey(TPM2B_ECC_PARAMETER* d,
                                            TPM_ECC_CURVE        curveId)
{
    const OSSL_ECC_CURVE* curve;
    BN_CTX*               bnCtx = NULL;
    BOOL                  valid = FALSE;

    pAssert_BOOL(d != NULL);

    // Fetch the curve.
    curve = OsslEccFindCurve(curveId);
    if(curve == NULL)
    {
        goto Exit;
    }

    // Initialize a BN context for dealing with d.
    bnCtx = BN_CTX_secure_new();
    if(bnCtx == NULL)
    {
        goto Exit;
    }
    BN_CTX_start(bnCtx);

    // Load the private key and check it is nonzero and less than the order.
    if(OsslEccScalarFromTpmParameter(curve, bnCtx, d) == NULL)
    {
        goto Exit;
    }

    // Key is valid.
    valid = TRUE;

Exit:
    if(bnCtx != NULL)
    {
        BN_CTX_end(bnCtx);
        BN_CTX_free(bnCtx);
    }
    return valid;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT BOOL CryptoEcc_IsPointOnCurve(TPM_ECC_CURVE curveId, TPMS_ECC_POINT* Qin)
{
    const OSSL_ECC_CURVE* curve;
    BN_CTX*               bnCtx = NULL;
    EC_POINT*             pt    = NULL;
    BOOL                  valid = FALSE;

    pAssert_BOOL(Qin != NULL);

    // Load up the curve.
    curve = OsslEccFindCurve(curveId);
    if(curve == NULL)
    {
        goto Exit;
    }

    // Initialize a BN context for dealing with Q.
    bnCtx = BN_CTX_new();
    if(bnCtx == NULL)
    {
        goto Exit;
    }

    // Convert the point from the TPM format.
    // This function returs NULL if it is not valid.
    pt = OsslEccEcPointFromTpmPoint(curve, Qin, bnCtx);
    if(pt == NULL)
    {
        goto Exit;
    }

    // Key is valid.
    valid = TRUE;

Exit:
    EC_POINT_free(pt);
    BN_CTX_free(bnCtx);
    return valid;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_NewKeyPair(
    TPMS_ECC_POINT* Qout, TPM2B_ECC_PARAMETER* dOut, TPM_ECC_CURVE curveId)
{
    const OSSL_ECC_CURVE* curve;

    pAssert_RC(Qout != NULL && dOut != NULL);

    // Fetch the curve.
    curve = OsslEccFindCurve(curveId);
    if(curve == NULL)
    {
        return TPM_RC_CURVE;
    }

    // Generate a new random keypair using the default DRBG.
    return OsslEccGenerateKeyPair(curve, Qout, dOut, NULL);
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_GenerateKey(
    TPMT_PUBLIC* publicArea, TPMT_SENSITIVE* sensitive, RAND_STATE* rand)
{
    const OSSL_ECC_CURVE* curve;
    TPM_RC                result;

    // rand is allowed to be NULL, which indicates the default DRBG.
    pAssert_RC(publicArea != NULL && sensitive != NULL);

    // Fetch the curve.
    curve = OsslEccFindCurve(publicArea->parameters.eccDetail.curveID);
    if(curve == NULL)
    {
        return TPM_RC_CURVE;
    }

    // Generate a new random keypair using the provided DRBG.
    result = OsslEccGenerateKeyPair(
        curve, &publicArea->unique.ecc, &sensitive->sensitive.ecc, rand);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // For a signing key, do a pairwise consistency test.
    // This is needed for FIPS, and is harmless otherwise.
    if(IS_ATTRIBUTE(publicArea->objectAttributes, TPMA_OBJECT, sign))
    {
        result =
            OsslEccPairwiseConsistencyTest(curve,
                                           &publicArea->unique.ecc,
                                           &sensitive->sensitive.ecc,
                                           publicArea->parameters.eccDetail.scheme);
        if(result != TPM_RC_SUCCESS)
        {
            // If the PWCT failed, erase the key we just generated.
            OPENSSL_cleanse(&publicArea->unique.ecc, sizeof(publicArea->unique.ecc));
            OPENSSL_cleanse(&sensitive->sensitive.ecc,
                            sizeof(sensitive->sensitive.ecc));
        }
    }

    return result;
}

// ============================================================================
// Point Arithmetic and Signing / Verification Functions
// ============================================================================

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_PointMultiply(TPMS_ECC_POINT*      Rout,
                                          TPM_ECC_CURVE        curveId,
                                          TPMS_ECC_POINT*      Pin,
                                          TPM2B_ECC_PARAMETER* dIn)
{
    const OSSL_ECC_CURVE* curve;
    EC_GROUP*             group  = NULL;
    BN_CTX*               bnCtx  = NULL;
    EC_POINT*             ptP    = NULL;
    EC_POINT*             ptR    = NULL;
    BIGNUM*               bnD    = NULL;
    TPM_RC                retVal = TPM_RC_FAILURE;

    pAssert_RC(Rout != NULL && dIn != NULL);

    TPM_DO_SELF_TEST(TPM_ALG_ECDH);

    // Fetch the curve.
    curve = OsslEccFindCurve(curveId);
    if(curve == NULL)
    {
        ERROR_EXIT(TPM_RC_CURVE);
    }

    // Load up the curve.
    group = EC_GROUP_new_by_curve_name(curve->nid);
    if(group == NULL)
    {
        ERROR_EXIT(TPM_RC_CURVE);
    }

    // Initialize the result value and bignum context.
    ptR = EC_POINT_new(group);
    if(ptR == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }
    bnCtx = BN_CTX_secure_new();
    if(bnCtx == NULL)
    {
        FAIL_EXIT_RETURN_VALUE_AGNOSTIC(FATAL_ERROR_CRYPTO);
    }
    BN_CTX_start(bnCtx);

    // Load and validate d.
    bnD = OsslEccScalarFromTpmParameter(curve, bnCtx, dIn);
    if(bnD == NULL)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    // Load and validate P (if provided).
    if(Pin != NULL)
    {
        // When Pin is non-NULL, we multiply d by P.
        ptP = OsslEccEcPointFromTpmPoint(curve, Pin, bnCtx);
        if(ptP == NULL)
        {
            ERROR_EXIT(TPM_RC_ECC_POINT);
        }

        if(EC_POINT_mul(group, ptR, NULL, ptP, bnD, bnCtx) != 1)
        {
            ERROR_EXIT(TPM_RC_NO_RESULT);
        }
    }
    else
    {
        // When Pin is NULL, we multiply d by the generator point.
        if(EC_POINT_mul(group, ptR, bnD, NULL, NULL, bnCtx) != 1)
        {
            ERROR_EXIT(TPM_RC_NO_RESULT);
        }
    }

    // Convert the output point to TPM format, checking for the point at
    // infinity along the way.
    if(!OsslEccTpmPointFromEcPoint(curve, group, ptR, Rout, bnCtx))
    {
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }

    // Success!
    retVal = TPM_RC_SUCCESS;

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        Rout->x.t.size = 0;
        OPENSSL_cleanse(Rout->x.t.buffer, sizeof(Rout->x.t.buffer));
        Rout->y.t.size = 0;
        OPENSSL_cleanse(Rout->y.t.buffer, sizeof(Rout->y.t.buffer));
    }
    EC_POINT_free(ptR);
    EC_POINT_free(ptP);
    BN_CTX_end(bnCtx);
    BN_CTX_free(bnCtx);
    EC_GROUP_free(group);
    return retVal;
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_Sign(TPMT_SIGNATURE*     signature,
                                 OBJECT*             signKey,
                                 const TPM2B_DIGEST* digest,
                                 TPMT_ECC_SCHEME*    scheme,
                                 RAND_STATE*         rand)
{
    const OSSL_ECC_CURVE* curve;

    pAssert_RC(
        signature != NULL && signKey != NULL && digest != NULL && scheme != NULL);

    // We let OpenSSL generate its own randomness during signing and do not
    // support letting the caller provide its own.
    NOT_REFERENCED(rand);

    if(scheme->scheme != TPM_ALG_ECDSA)
    {
        // Only ECDSA is supported.
        return TPM_RC_SCHEME;
    }

    TPM_DO_SELF_TEST(scheme->scheme);

    // Fetch the curve.
    curve = OsslEccFindCurve(signKey->publicArea.parameters.eccDetail.curveID);
    if(curve == NULL)
    {
        return TPM_RC_CURVE;
    }

    // Compute the signature.
    return OsslEccSignEcdsa(curve,
                            &signKey->publicArea.unique.ecc,
                            &signKey->sensitive.sensitive.ecc,
                            digest,
                            scheme,
                            signature);
}

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_ValidateSignature(
    TPMT_SIGNATURE* signature, OBJECT* signKey, const TPM2B_DIGEST* digest)
{
    const OSSL_ECC_CURVE* curve;

    pAssert_RC(signature != NULL && signKey != NULL && digest != NULL);

    if(signature->sigAlg != TPM_ALG_ECDSA)
    {
        // Only ECDSA is supported.
        return TPM_RC_SCHEME;
    }

    TPM_DO_SELF_TEST(signature->sigAlg);

    // Fetch the curve.
    curve = OsslEccFindCurve(signKey->publicArea.parameters.eccDetail.curveID);
    if(curve == NULL)
    {
        return TPM_RC_CURVE;
    }

    // Verify the signature.
    return OsslEccVerifyEcdsa(
        curve, &signKey->publicArea.unique.ecc, digest, signature);
}

#endif  // ALG_ECC
