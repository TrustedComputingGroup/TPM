#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <CryptoRand_Interface.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

// ============================================================================
// Key validation
// ============================================================================

//*** CryptoEcc_IsValidPrivateKey()
// Test whether a private scalar is in the range 0 < d < GOrd. ObjectLoad uses
// this function for the common validation path.
//
//  Return Type: BOOL
//      TRUE            the private scalar is valid
//      FALSE           the private scalar is not valid for this curve
//
// Remarks:
// - CryptoCommon_ValidateKeys returns TPM_RC_KEY_SIZE if this function
//   returns FALSE.
//
LIB_EXPORT BOOL CryptoEcc_IsValidPrivateKey(
    TPM2B_ECC_PARAMETER* d,       // IN: private scalar
    TPM_ECC_CURVE        curveId  // IN: curve
)
{
    BOOL             isValid = FALSE;
    SYMCRYPT_ERROR   scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECURVE pCurve  = NULL;
    PSYMCRYPT_INT    piD     = NULL;
    UINT32           nonZeroMask;
    UINT32           inRangeMask;

    pAssert_BOOL(d != NULL);
    pAssert_BOOL(d->t.size <= sizeof(d->t.buffer));

    if(Sc_EccCurveAllocate(curveId, &pCurve) != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    piD = SymCryptIntAllocate(SymCryptEcurveDigitsofScalarMultiplier(pCurve));
    if(piD == NULL)
    {
        goto Exit;
    }

    // Convert the private scalar into a SymCrypt integer.
    scError = SymCryptIntSetValue(
        d->t.buffer, d->t.size, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, piD);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    // The private scalar is valid if it is non-zero and less than the order of G.
    nonZeroMask = ~SymCryptIntIsEqualUint32(piD, 0);
    inRangeMask = SymCryptIntIsLessThan(piD, Sc_EccGroupOrderInt(pCurve));
    isValid     = (nonZeroMask & inRangeMask) != 0;

Exit:

    if(piD != NULL)
    {
        SymCryptIntFree(piD);
    }

    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    return isValid;
}

// ============================================================================
// Key generation
// ============================================================================

//*** Sc_EccGenerateKey()
// Derive a key pair on 'curveId' and export it into 'Qout' and 'dOut'. 'rand'
// selects the entropy source. NULL yields a random key from the default DRBG.
// A seeded state yields a key derived deterministically from that seed.
// 'flags' declares the SymCrypt usage for the key and must name at least one
// algorithm.
//
//  Return Type: TPM_RC
//    -  TPM_RC_SUCCESS    the key pair was generated
//    -  TPM_RC_NO_RESULT  key generation could not produce a valid key
//    -  TPM_RC_MEMORY     allocation failed
//    -  TPM_RC_FAILURE    an internal failure occurred
//
static TPM_RC Sc_EccGenerateKey(TPMS_ECC_POINT*      Qout,     // OUT: public point
                                TPM2B_ECC_PARAMETER* dOut,     // OUT: private scalar
                                TPM_ECC_CURVE        curveId,  // IN: curve
                                UINT32      flags,  // IN: SymCrypt key usage flags
                                RAND_STATE* rand    // IN: DRBG state, may be NULL
)
{
    TPM_RC           retVal  = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR   scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECURVE pCurve  = NULL;
    PSYMCRYPT_ECKEY  pkEckey = NULL;
    BYTE             abSeed[SC_ECC_DERIVE_SEED_SIZE];
    BYTE             abPublicKey[SC_ECC_POINT_BYTES] = {0};
    SIZE_T           cbPrivateKey                    = 0;
    SIZE_T           cbPublicKey                     = 0;
    UINT16           cbEachCoord                     = 0;
    const SIZE_T     cbSeed                          = sizeof(abSeed);

    pAssert_RC(Qout != NULL && dOut != NULL);

    // The caller decides how an unsupported curve is reported.
    scError = Sc_EccCurveAllocate(curveId, &pCurve);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_NOT_IMPLEMENTED)
            ERROR_EXIT(TPM_RC_CURVE);

        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pkEckey = SymCryptEckeyAllocate(pCurve);
    if(pkEckey == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    const UINT16 cbRandom = CryptoRand_DRBG_Generate(rand, abSeed, (UINT16)cbSeed);
    if(_plat__InFailureMode())
    {
        // CryptoRand_DRBG_Generate can enter failure mode.
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    if(cbRandom != (UINT16)cbSeed)
    {
        // not enough bytes to create a key.
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }

    scError = SymCryptEckeyDerive(pkEckey, abSeed, cbSeed, flags);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // Derivation could not find a valid key for this seed.
        if(scError == SYMCRYPT_INVALID_ARGUMENT)
            ERROR_EXIT(TPM_RC_NO_RESULT);

        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    cbPrivateKey = SymCryptEckeySizeofPrivateKey(pkEckey);
    cbPublicKey  = SymCryptEckeySizeofPublicKey(pkEckey, SYMCRYPT_ECPOINT_FORMAT_XY);
    cbEachCoord  = (UINT16)(cbPublicKey / 2);

    pAssert_RC(cbEachCoord <= MAX_ECC_KEY_BYTES);
    if(cbPrivateKey > sizeof(dOut->t.buffer) || cbPublicKey > sizeof(abPublicKey)
       || cbEachCoord > sizeof(Qout->x.t.buffer)
       || cbEachCoord > sizeof(Qout->y.t.buffer))
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Export the key pair into the TPM structures.
    scError = SymCryptEckeyGetValue(pkEckey,
                                    dOut->t.buffer,
                                    cbPrivateKey,
                                    abPublicKey,
                                    cbPublicKey,
                                    SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                    SYMCRYPT_ECPOINT_FORMAT_XY,
                                    0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    MemoryCopy(Qout->x.t.buffer, abPublicKey, cbEachCoord);
    MemoryCopy(Qout->y.t.buffer, abPublicKey + cbEachCoord, cbEachCoord);

    dOut->t.size   = (UINT16)cbPrivateKey;
    Qout->x.t.size = cbEachCoord;
    Qout->y.t.size = cbEachCoord;

Exit:

    if(pkEckey != NULL)
    {
        SymCryptEckeyFree(pkEckey);
    }

    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    SymCryptWipeKnownSize(abSeed, sizeof(abSeed));
    SymCryptWipeKnownSize(abPublicKey, sizeof(abPublicKey));
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(dOut, sizeof(*dOut));
        SymCryptWipeKnownSize(Qout, sizeof(*Qout));
    }

    return retVal;
}

//*** CryptoEcc_NewKeyPair()
// Generates an ephemeral ECC key pair on 'curveId'. Qout receives Q = [d]G and dOut
// receives the private scalar 'd'. The caller owns dOut and must discard it after use.
//
//  Return Type: TPM_RC
//    -  TPM_RC_SUCCESS    the key pair was generated
//    -  TPM_RC_NO_RESULT  key generation could not produce a valid key
//    -  TPM_RC_MEMORY     allocation failed
//    -  TPM_RC_FAILURE    an internal failure occurred
//
// Specification Remarks:
//  - TPM2_ECDH_KeyGen calls CryptoEcc_NewKeyPair directly.
//  - TPM2_MakeCredential, TPM2_Duplicate, TPM2_Rewrap
//    reaches the CryptoEcc_NewKeyPair via CryptoCommon_SecretEncrypt.
//
LIB_EXPORT TPM_RC CryptoEcc_NewKeyPair(
    TPMS_ECC_POINT*      Qout,    // OUT: public point
    TPM2B_ECC_PARAMETER* dOut,    // OUT: private scalar
    TPM_ECC_CURVE        curveId  // IN: curve
)
{
    TPM_RC retVal;

    TPM_DO_SELF_TEST(TPM_ALG_ECDH);

    // An ephemeral key is only used for ECDH and never needs to be reproduced,
    // so it is drawn from the default DRBG.
    retVal = Sc_EccGenerateKey(Qout, dOut, curveId, SYMCRYPT_FLAG_ECKEY_ECDH, NULL);

    if(retVal == TPM_RC_CURVE)
    {
        retVal = TPM_RC_FAILURE;
    }

    return retVal;
}

//*** CryptoEcc_GenerateKey()
// Generate an ECC key pair for the curve named in the public template, writing
// the public point into 'publicArea->unique.ecc' and the private scalar into
// 'sensitive->sensitive.ecc'. 'rand' selects the entropy source. NULL yields a
// random key from the default DRBG. A seeded state yields a key derived
// deterministically from that seed.
//
//  Return Type: TPM_RC
//    -  TPM_RC_SUCCESS    the key pair was generated
//    -  TPM_RC_CURVE      the curve is not supported
//    -  TPM_RC_NO_RESULT  key generation could not produce a valid key
//    -  TPM_RC_MEMORY     allocation failed
//    -  TPM_RC_FAILURE    an internal failure occurred
//
// Specification Remarks:
//  - TPM2_Create, TPM2_CreatePrimary, and TPM2_CreateLoaded reach
//    CryptoEcc_GenerateKey via CryptoCommon_CreateObject.
//  - TPM2_Create passes a NULL 'rand'. The deterministic paths pass a seeded
//    state.
//
LIB_EXPORT TPM_RC CryptoEcc_GenerateKey(
    TPMT_PUBLIC*    publicArea,  // IN/OUT: public template and generated Q
    TPMT_SENSITIVE* sensitive,   // OUT: generated sensitive area
    RAND_STATE*     rand         // IN: DRBG state, NULL for the default DRBG
)
{
    TPM_ECC_CURVE curveId;

    pAssert_RC(publicArea != NULL && sensitive != NULL);

    TPM_DO_SELF_TEST(TPM_ALG_ECDSA);

    curveId = publicArea->parameters.eccDetail.curveID;

    return Sc_EccGenerateKey(&publicArea->unique.ecc,
                             &sensitive->sensitive.ecc,
                             curveId,
                             SYMCRYPT_FLAG_ECKEY_ECDSA | SYMCRYPT_FLAG_ECKEY_ECDH,
                             rand);
}

#endif  // ALG_ECC
