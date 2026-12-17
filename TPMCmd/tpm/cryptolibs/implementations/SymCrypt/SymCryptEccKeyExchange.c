#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <CryptoHash_Interface.h>
#include <CryptoKdf_Interface.h>
#include <CryptoRand_Interface.h>
#include <CryptoUtil.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

#  if CC_ZGen_2Phase == YES
// ============================================================================
// Two-phase key exchange
// ============================================================================

//*** CryptoEcc_Internal_2PhaseKeyExchange_Ecdh()
// Perform the two-phase key exchange of SP800-56A 6.1.1.2, Full Unified Model,
// C(2, 2, ECC CDH): compute the shared secrets Zs = [dsA]QsB and Ze = [deA]QeB.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  both shared secrets were computed
//      TPM_RC_MEMORY   allocation failed
//      TPM_RC_FAILURE  an internal ECC operation failed
//
// A shared secret at infinity is returned as an Empty Point.
static TPM_RC CryptoEcc_Internal_2PhaseKeyExchange_Ecdh(
    TPMS_ECC_POINT*            outZs,    // OUT: Zs
    TPMS_ECC_POINT*            outZe,    // OUT: Ze
    TPM_ECC_CURVE              curveId,  // IN: the curve for the computations
    const TPM2B_ECC_PARAMETER* dsA,      // IN: static private TPM key
    const TPM2B_ECC_PARAMETER* deA,      // IN: ephemeral private TPM key
    const TPMS_ECC_POINT*      QsB,      // IN: static public party B key
    const TPMS_ECC_POINT*      QeB       // IN: ephemeral public party B key
)
{
    TPM_RC            retVal    = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR    scError   = SYMCRYPT_NO_ERROR;
    const ECC_CURVE*  curve     = NULL;
    const TPM2B*      cofactor  = NULL;
    PSYMCRYPT_ECURVE  pCurve    = NULL;
    PSYMCRYPT_ECPOINT poQsB     = NULL;
    PSYMCRYPT_ECPOINT poQeB     = NULL;
    PSYMCRYPT_ECPOINT poZs      = NULL;
    PSYMCRYPT_ECPOINT poZe      = NULL;
    PSYMCRYPT_INT     piDsA     = NULL;
    PSYMCRYPT_INT     piDeA     = NULL;
    PBYTE             pbScratch = NULL;
    SIZE_T            cbScratch = 0;

    // ECDH computes both Zs and Ze.
    pAssert_RC(outZs != NULL && outZe != NULL && dsA != NULL && deA != NULL
               && QsB != NULL && QeB != NULL);

    // As Z = [h*d]Q, the multiplications below omit h, so pin the assumption
    // that every supported curve has h = 1.
    curve = CryptoEcc_Internal_GetCurve(curveId);
    if(curve == NULL)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    cofactor = curve->curveData->h;
    pAssert_RC(cofactor->size == 1 && cofactor->buffer[0] == 1);

    scError = Sc_EccCurveAllocate(curveId, &pCurve);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // The scratch requirement is read from the allocated curve.
    cbScratch = SYMCRYPT_SCRATCH_BYTES_FOR_SCALAR_ECURVE_OPERATIONS(pCurve);
    pbScratch = (PBYTE)SymCryptCallbackAlloc(cbScratch);
    if(pbScratch == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    scError = Sc_EccPointFromTpmPoint(pCurve, QsB, &poQsB);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Import the peer's ephemeral public point.
    scError = Sc_EccPointFromTpmPoint(pCurve, QeB, &poQeB);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Import the static and ephemeral private scalars after validating public data.
    scError = Sc_EccScalarFromTpmParameter(pCurve, dsA, &piDsA);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = Sc_EccScalarFromTpmParameter(pCurve, deA, &piDeA);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    poZs = SymCryptEcpointAllocate(pCurve);
    poZe = SymCryptEcpointAllocate(pCurve);
    if(poZs == NULL || poZe == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    // Compute Zs = [dsA]QsB.
    scError = Sc_EccPointMultiply(
        pCurve, poQsB, piDsA, NULL, NULL, poZs, pbScratch, cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Compute Ze = [deA]QeB.
    scError = Sc_EccPointMultiply(
        pCurve, poQeB, piDeA, NULL, NULL, poZe, pbScratch, cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Infinity is encoded as an Empty Point.
    Sc_TpmPointSetEmpty(outZs);
    if(!SymCryptEcpointIsZero(pCurve, poZs, pbScratch, cbScratch))
    {
        scError = Sc_EccPointToTpmPoint(pCurve, poZs, outZs);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

    Sc_TpmPointSetEmpty(outZe);
    if(!SymCryptEcpointIsZero(pCurve, poZe, pbScratch, cbScratch))
    {
        scError = Sc_EccPointToTpmPoint(pCurve, poZe, outZe);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        if(outZs != NULL)
        {
            SymCryptWipeKnownSize(outZs, sizeof(*outZs));
        }
        if(outZe != NULL)
        {
            SymCryptWipeKnownSize(outZe, sizeof(*outZe));
        }
    }

    if(piDsA != NULL)
    {
        SymCryptIntFree(piDsA);
    }
    if(piDeA != NULL)
    {
        SymCryptIntFree(piDeA);
    }
    if(poQsB != NULL)
    {
        SymCryptEcpointFree(pCurve, poQsB);
    }
    if(poQeB != NULL)
    {
        SymCryptEcpointFree(pCurve, poQeB);
    }
    if(poZs != NULL)
    {
        SymCryptEcpointFree(pCurve, poZs);
    }
    if(poZe != NULL)
    {
        SymCryptEcpointFree(pCurve, poZe);
    }
    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    if(pbScratch != NULL)
    {
        SymCryptWipe(pbScratch, cbScratch);
        SymCryptCallbackFree(pbScratch);
    }
    return retVal;
}

//*** CryptoEcc_2PhaseKeyExchange()
// This function is the dispatch routine for the EC key exchange functions that
// use two ephemeral and two static keys (SP800-56A C(2, 2)). It computes the
// shared-secret points on 'curveId'.
//
// Parameters:
//   - outZ1    OUT: first computed shared-secret point
//   - outZ2    OUT: second computed shared-secret point (required for ECDH)
//   - curveId  IN: the curve for the computations
//   - scheme   IN: the key exchange scheme
//   - dsA      IN: static private scalar
//   - deA      IN: ephemeral private scalar
//   - QsB      IN: static public point of party B
//   - QeB      IN: ephemeral public point of party B
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  the shared secrets were computed
//      TPM_RC_SCHEME   'scheme' is not implemented by this provider
//      TPM_RC_MEMORY   allocation failed
//      TPM_RC_FAILURE  an internal ECC operation failed
//
// Specification Remarks:
//  - TPM2_ZGen_2Phase calls CryptoEcc_2PhaseKeyExchange directly.
//  - Only ECDH (C(2, 2, ECC CDH)) is implemented. ECMQV and SM2 two-phase key
//    exchange are rejected with TPM_RC_SCHEME.
//  - The command layer validates QsB and QeB. This provider validates the
//    imported native points again before multiplication.
//  - A shared secret at infinity is returned as an Empty Point.
//
LIB_EXPORT TPM_RC CryptoEcc_2PhaseKeyExchange(
    TPMS_ECC_POINT*      outZ1,    // OUT: a computed point
    TPMS_ECC_POINT*      outZ2,    // OUT: second point, required by ECDH
    TPM_ECC_CURVE        curveId,  // IN: the curve for the computations
    TPM_ALG_ID           scheme,   // IN: the key exchange scheme
    TPM2B_ECC_PARAMETER* dsA,      // IN: static private TPM key
    TPM2B_ECC_PARAMETER* deA,      // IN: ephemeral private TPM key
    TPMS_ECC_POINT*      QsB,      // IN: static public party B key
    TPMS_ECC_POINT*      QeB       // IN: ephemeral public party B key
)
{
    TPM_RC retVal = TPM_RC_SUCCESS;

    switch(scheme)
    {
        case TPM_ALG_ECDH:
            retVal = CryptoEcc_Internal_2PhaseKeyExchange_Ecdh(
                outZ1, outZ2, curveId, dsA, deA, QsB, QeB);
            break;

        default:
            ERROR_EXIT(TPM_RC_SCHEME);
    }

Exit:
    return retVal;
}

#  endif  // CC_ZGen_2Phase
#endif    // ALG_ECC
