#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <CryptoHash_Interface.h>
#include <CryptoKdf_Interface.h>
#include <CryptoRand_Interface.h>
#include <CryptoUtil.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

// ============================================================================
// Signature
// ============================================================================

//*** CryptoEcc_Internal_SignEcdsa()
// Sign a digest with an ECDSA private key.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS      the signature was produced
//      TPM_RC_MEMORY       allocation failed
//      TPM_RC_FAILURE      an internal operation failed
//
static TPM_RC CryptoEcc_Internal_SignEcdsa(
    TPM2B_ECC_PARAMETER*       rOut,     // OUT: r component of the signature
    TPM2B_ECC_PARAMETER*       sOut,     // OUT: s component of the signature
    TPM_ECC_CURVE              curveId,  // IN: the curve used in signing
    const TPM2B_ECC_PARAMETER* dIn,      // IN: the private key
    const TPM2B_DIGEST*        digest    // IN: the digest to sign
)
{
    TPM_RC           retVal                          = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR   scError                         = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECURVE pCurve                          = NULL;
    PSYMCRYPT_ECKEY  pkEckey                         = NULL;
    PSYMCRYPT_INT    piD                             = NULL;
    const ECC_CURVE* curve                           = NULL;
    BYTE             abPrivateKey[MAX_ECC_KEY_BYTES] = {0};
    BYTE             abSignature[SC_ECC_POINT_BYTES] = {0};
    SIZE_T           cbPrivateKey                    = 0;
    SIZE_T           cbOrder                         = 0;

    // R and S are emitted at the width of the curve order, which is taken from
    // the curve data. The private key uses SymCrypt's scalar-multiplier width.
    curve = CryptoEcc_Internal_GetCurve(curveId);
    if(curve == NULL)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    cbOrder = curve->curveData->n->size;
    pAssert_RC(cbOrder != 0 && cbOrder <= sizeof(rOut->t.buffer)
               && cbOrder <= sizeof(sOut->t.buffer));

    scError = Sc_EccCurveAllocate(curveId, &pCurve);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    cbPrivateKey = SymCryptEcurveSizeofScalarMultiplier(pCurve);
    if(cbPrivateKey > sizeof(abPrivateKey) || dIn->t.size > cbPrivateKey)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pkEckey = SymCryptEckeyAllocate(pCurve);
    if(pkEckey == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    scError = Sc_EccScalarFromTpmParameter(pCurve, dIn, &piD);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptIntGetValue(
        piD, abPrivateKey, cbPrivateKey, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptEckeySetValue(abPrivateKey,
                                    cbPrivateKey,
                                    NULL,
                                    0,
                                    SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                    SYMCRYPT_ECPOINT_FORMAT_XY,
                                    SYMCRYPT_FLAG_ECKEY_ECDSA,
                                    pkEckey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(sizeof(abSignature) >= 2 * cbOrder);

    scError = SymCryptEcDsaSign(pkEckey,
                                digest->t.buffer,
                                digest->t.size,
                                SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                0,
                                abSignature,
                                2 * cbOrder);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(cbOrder <= UINT16_MAX);

    // SymCrypt returns R and S concatenated, so split them into TPM parameters.
    rOut->t.size = (UINT16)cbOrder;
    MemorySet(rOut->t.buffer, 0, sizeof(rOut->t.buffer));
    MemoryCopy(rOut->t.buffer, abSignature, (int)cbOrder);
    sOut->t.size = (UINT16)cbOrder;
    MemorySet(sOut->t.buffer, 0, sizeof(sOut->t.buffer));
    MemoryCopy(sOut->t.buffer, abSignature + cbOrder, (int)cbOrder);

Exit:

    if(piD != NULL)
    {
        SymCryptIntFree(piD);
    }

    if(pkEckey != NULL)
    {
        SymCryptEckeyFree(pkEckey);
    }

    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    SymCryptWipeKnownSize(abPrivateKey, sizeof(abPrivateKey));
    SymCryptWipeKnownSize(abSignature, sizeof(abSignature));

    return retVal;
}

//*** CryptoEcc_Sign()
// Sign the digest with the ECC signing key. The scheme comes from 'scheme->scheme'
// but only ECDSA is supported.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS      the signature was created
//      TPM_RC_SCHEME       'scheme->scheme' is not a supported signing scheme
//      TPM_RC_VALUE        invalid commit status or failed to generate "r" value
//      TPM_RC_MEMORY       allocation failed
//      TPM_RC_FAILURE      an internal operation failed
//
LIB_EXPORT TPM_RC CryptoEcc_Sign(TPMT_SIGNATURE*     signature,  // IN/OUT: signature
                                 OBJECT*             signKey,    // IN: signing key
                                 const TPM2B_DIGEST* digest,     // IN: digest
                                 TPMT_ECC_SCHEME*    scheme,     // IN: signing scheme
                                 RAND_STATE* rand  // IN: unused by this operation
)
{
    TPM_RC retVal = TPM_RC_SUCCESS;

    //CryptoCommon_Sign passes NULL for 'rand'.
    NOT_REFERENCED(rand);

    pAssert_RC(
        signature != NULL && signKey != NULL && digest != NULL && scheme != NULL);

    switch(scheme->scheme)
    {
        case TPM_ALG_ECDSA:
            break;
        default:
            // ECSCHNORR, SM2, and any other scheme are not supported here.
            ERROR_EXIT(TPM_RC_SCHEME);
    }

    // contract assertion: the signature algorithm must match the scheme
    pAssert_RC(signature->sigAlg == scheme->scheme);
    TPM_DO_SELF_TEST(signature->sigAlg);

    switch(scheme->scheme)
    {
        case TPM_ALG_ECDSA:
            retVal = CryptoEcc_Internal_SignEcdsa(
                &signature->signature.ecdsa.signatureR,
                &signature->signature.ecdsa.signatureS,
                signKey->publicArea.parameters.eccDetail.curveID,
                &signKey->sensitive.sensitive.ecc,
                digest);
            break;
        default:
            pAssert(FALSE);
            ERROR_EXIT(TPM_RC_SCHEME);
    }

Exit:

    return retVal;
}

// ============================================================================
// Validation
// ============================================================================

//*** CryptoEcc_Internal_ValidateSignatureEcdsa()
// Validate an ECDSA signature over 'digest' with the public key.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS      the signature is valid
//      TPM_RC_SIGNATURE    the signature is not valid
//      TPM_RC_MEMORY       allocation failed
//      TPM_RC_FAILURE      an internal operation failed
//
static TPM_RC CryptoEcc_Internal_ValidateSignatureEcdsa(
    const TPMS_SIGNATURE_ECC* signature,  // IN: ECDSA signature
    TPM_ECC_CURVE             curveId,    // IN: curve used for verification
    const TPMS_ECC_POINT*     publicKey,  // IN: public verification key
    const TPM2B_DIGEST*       digest      // IN: signed digest
)
{
    TPM_RC           retVal                          = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR   scError                         = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECURVE pCurve                          = NULL;
    PSYMCRYPT_ECKEY  pkEckey                         = NULL;
    const ECC_CURVE* curve                           = NULL;
    UINT32           cbField                         = 0;
    UINT32           cbOrder                         = 0;
    UINT32           cbPublicKey                     = 0;
    BYTE             abPublicKey[SC_ECC_POINT_BYTES] = {0};
    BYTE             abSignature[SC_ECC_POINT_BYTES] = {0};

    // R and S are reduced modulo the group order, so they are parsed at the
    // width of the curve order taken from the curve data.
    curve = CryptoEcc_Internal_GetCurve(curveId);
    if(curve == NULL)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    cbOrder = curve->curveData->n->size;
    pAssert_RC(cbOrder != 0 && cbOrder <= MAX_ECC_KEY_BYTES);

    scError = Sc_EccCurveAllocate(curveId, &pCurve);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pkEckey = SymCryptEckeyAllocate(pCurve);
    if(pkEckey == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    // Coordinates are field elements, so the public key uses the field width.
    cbField     = SymCryptEcurveSizeofFieldElement(pCurve);
    cbPublicKey = SymCryptEckeySizeofPublicKey(pkEckey, SYMCRYPT_ECPOINT_FORMAT_XY);
    if(cbField > MAX_ECC_KEY_BYTES || cbPublicKey > sizeof(abPublicKey)
       || publicKey->x.t.size > cbField || publicKey->y.t.size > cbField)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Convert the public key to a SymCrypt's fixed-width format.
    MemoryCopy(abPublicKey + (cbField - publicKey->x.t.size),
               publicKey->x.t.buffer,
               publicKey->x.t.size);
    MemoryCopy(abPublicKey + cbField + (cbField - publicKey->y.t.size),
               publicKey->y.t.buffer,
               publicKey->y.t.size);

    scError = SymCryptEckeySetValue(NULL,
                                    0,
                                    abPublicKey,
                                    cbPublicKey,
                                    SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                    SYMCRYPT_ECPOINT_FORMAT_XY,
                                    SYMCRYPT_FLAG_ECKEY_ECDSA,
                                    pkEckey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_BUFFER_TOO_SMALL
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // An out-of-range scalar cannot belong to a valid signature.
    if(signature->signatureR.t.size > cbOrder
       || signature->signatureS.t.size > cbOrder)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }
    pAssert_RC((2 * cbOrder) <= sizeof(abSignature));

    // Convert the signature to a SymCrypt's fixed-width format.
    MemoryCopy(abSignature + (cbOrder - signature->signatureR.t.size),
               signature->signatureR.t.buffer,
               signature->signatureR.t.size);
    MemoryCopy(abSignature + cbOrder + (cbOrder - signature->signatureS.t.size),
               signature->signatureS.t.buffer,
               signature->signatureS.t.size);

    scError = SymCryptEcDsaVerify(pkEckey,
                                  digest->t.buffer,
                                  digest->t.size,
                                  abSignature,
                                  2 * cbOrder,
                                  SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                  0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE)
            ERROR_EXIT(TPM_RC_SIGNATURE);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

Exit:

    if(pkEckey != NULL)
    {
        SymCryptEckeyFree(pkEckey);
    }

    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    SymCryptWipeKnownSize(abPublicKey, sizeof(abPublicKey));
    SymCryptWipeKnownSize(abSignature, sizeof(abSignature));
    return retVal;
}

//*** CryptoEcc_ValidateSignature()
// Verify an ECC signature over 'digest' with the public key.
//
// Parameters:
//   signature  IN: signature; 'signature->sigAlg' names the algorithm
//   signKey    IN: signing key (public)
//   digest     IN: digest that was signed
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS      the signature is valid
//      TPM_RC_SIGNATURE    the signature is not valid
//      TPM_RC_SCHEME       the signing scheme or hash is not supported
//      TPM_RC_MEMORY       allocation failed
//      TPM_RC_FAILURE      an internal operation failed
//
// Specification Remarks:
//  - Reached via CryptoCommon_ValidateSignature from TPM2_VerifySignature and
//    TPM2_PolicySigned.
//
LIB_EXPORT TPM_RC CryptoEcc_ValidateSignature(
    TPMT_SIGNATURE*     signature,  // IN: signature
    OBJECT*             signKey,    // IN: signing key
    const TPM2B_DIGEST* digest      // IN: digest
)
{
    TPM_RC retVal = TPM_RC_SUCCESS;

    pAssert_RC(signature != NULL && signKey != NULL && digest != NULL);

    switch(signature->sigAlg)
    {
        case TPM_ALG_ECDSA:
            TPM_DO_SELF_TEST(signature->sigAlg);
            retVal = CryptoEcc_Internal_ValidateSignatureEcdsa(
                &signature->signature.ecdsa,
                signKey->publicArea.parameters.eccDetail.curveID,
                &signKey->publicArea.unique.ecc,
                digest);
            break;
        default:
            // ECSCHNORR and SM2 are not supported by this provider.
            ERROR_EXIT(TPM_RC_SCHEME);
    }

Exit:

    return retVal;
}
#endif  // ALG_ECC
