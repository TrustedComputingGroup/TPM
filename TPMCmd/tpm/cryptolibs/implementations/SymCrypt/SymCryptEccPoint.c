#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

// ============================================================================
// ECC point validation
// ============================================================================

//*** Sc_EccPointIsValid()
// This function tests whether a SymCrypt point is a non-zero point on the
// supplied curve.
//
//  Return Type: BOOL
//      TRUE        the point is on the curve and is not the point at infinity
//      FALSE       the point is invalid
//
static BOOL Sc_EccPointIsValid(PCSYMCRYPT_ECURVE  pCurve,
                               PCSYMCRYPT_ECPOINT poPoint,
                               PBYTE              pbScratch,
                               SIZE_T             cbScratch)
{
    UINT32 nonZeroMask;
    UINT32 onCurveMask;

    pAssert_BOOL(pCurve != NULL && poPoint != NULL && pbScratch != NULL);
    pAssert_BOOL(
        cbScratch >= SYMCRYPT_SCRATCH_BYTES_FOR_COMMON_ECURVE_OPERATIONS(pCurve));

    nonZeroMask = ~SymCryptEcpointIsZero(pCurve, poPoint, pbScratch, cbScratch);
    onCurveMask = SymCryptEcpointOnCurve(pCurve, poPoint, pbScratch, cbScratch);
    return (nonZeroMask & onCurveMask) != 0;
}

// ============================================================================
// ECC point conversion
// ============================================================================

//*** Sc_EccPointFromTpmPoint()
// This function creates a SymCrypt EC point from the X and Y values in a
// TPMS_ECC_POINT. Each coordinate is right-justified and zero-padded to the
// curve field width before the point is set.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the point was built
//      SYMCRYPT_INVALID_ARGUMENT           the coordinates do not form a valid point
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  a SymCrypt allocation failed
//
SYMCRYPT_ERROR Sc_EccPointFromTpmPoint(
    PCSYMCRYPT_ECURVE pCurve, const TPMS_ECC_POINT* pPoint, PSYMCRYPT_ECPOINT* ppOut)
{
    SYMCRYPT_ERROR    scError   = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECPOINT poPoint   = NULL;
    PBYTE             pbScratch = NULL;
    SIZE_T            cbScratch = 0;
    BYTE              abXY[SC_ECC_POINT_BYTES];
    SIZE_T            cbFieldElement;
    UINT16            cbX;
    UINT16            cbY;

    pAssert(pCurve != NULL && pPoint != NULL && ppOut != NULL);

    *ppOut         = NULL;
    cbX            = pPoint->x.t.size;
    cbY            = pPoint->y.t.size;
    cbFieldElement = SymCryptEcurveSizeofFieldElement(pCurve);

    // Each coordinate must be present and no wider than the field, and the
    // field must fit abXY so both copies stay in range.
    if(cbX == 0 || cbY == 0 || cbFieldElement > MAX_ECC_KEY_BYTES
       || cbX > cbFieldElement || cbY > cbFieldElement)
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    // Right-justify each coordinate in its own field-width half of abXY.
    MemorySet(abXY, 0, sizeof(abXY));
    MemoryCopy(abXY + (cbFieldElement - cbX), pPoint->x.t.buffer, cbX);
    MemoryCopy(
        abXY + cbFieldElement + (cbFieldElement - cbY), pPoint->y.t.buffer, cbY);

    poPoint = SymCryptEcpointAllocate(pCurve);
    if(poPoint == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    // One buffer serves SetValue and the validity check, so size it for both.
    cbScratch = SYMCRYPT_MAX(
        SYMCRYPT_SCRATCH_BYTES_FOR_GETSET_VALUE_ECURVE_OPERATIONS(pCurve),
        SYMCRYPT_SCRATCH_BYTES_FOR_COMMON_ECURVE_OPERATIONS(pCurve));
    pbScratch = (PBYTE)SymCryptCallbackAlloc(cbScratch);
    if(pbScratch == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptEcpointSetValue(pCurve,
                                      abXY,
                                      cbFieldElement * 2,
                                      SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                      SYMCRYPT_ECPOINT_FORMAT_XY,
                                      poPoint,
                                      0,
                                      pbScratch,
                                      cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    if(!Sc_EccPointIsValid(pCurve, poPoint, pbScratch, cbScratch))
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    *ppOut  = poPoint;
    poPoint = NULL;

Exit:
    if(poPoint != NULL)
    {
        SymCryptEcpointFree(pCurve, poPoint);
    }

    if(pbScratch != NULL)
    {
        SymCryptWipe(pbScratch, cbScratch);
        SymCryptCallbackFree(pbScratch);
    }

    SymCryptWipeKnownSize(abXY, sizeof(abXY));
    return scError;
}

//*** Sc_EccPointToTpmPoint()
// This function converts a SymCrypt EC point into the two TPM ECC parameters
// held by a TPMS_ECC_POINT.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR          the point was converted
//      SYMCRYPT_INVALID_ARGUMENT  the point could not be converted
//
SYMCRYPT_ERROR Sc_EccPointToTpmPoint(
    PCSYMCRYPT_ECURVE pCurve, PCSYMCRYPT_ECPOINT poPoint, TPMS_ECC_POINT* pOut)
{
    SYMCRYPT_ERROR scError   = SYMCRYPT_NO_ERROR;
    PBYTE          pbScratch = NULL;
    SIZE_T         cbScratch = 0;
    BYTE           abXY[SC_ECC_POINT_BYTES];
    SIZE_T         cbFieldElement;
    UINT16         cbCoordinate;

    pAssert(pCurve != NULL && poPoint != NULL && pOut != NULL);

    // Coordinates come back at the field width, so check both buffers fit
    // before narrowing.
    cbFieldElement = SymCryptEcurveSizeofFieldElement(pCurve);
    if(cbFieldElement > sizeof(pOut->x.t.buffer)
       || cbFieldElement > sizeof(pOut->y.t.buffer))
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }
    cbCoordinate = (UINT16)cbFieldElement;

    cbScratch    = SYMCRYPT_SCRATCH_BYTES_FOR_GETSET_VALUE_ECURVE_OPERATIONS(pCurve);
    pbScratch    = (PBYTE)SymCryptCallbackAlloc(cbScratch);
    if(pbScratch == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptEcpointGetValue(pCurve,
                                      poPoint,
                                      SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                      SYMCRYPT_ECPOINT_FORMAT_XY,
                                      abXY,
                                      cbCoordinate * 2,
                                      0,
                                      pbScratch,
                                      cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    MemoryCopy(pOut->x.t.buffer, abXY, cbCoordinate);
    MemoryCopy(pOut->y.t.buffer, abXY + cbCoordinate, cbCoordinate);
    pOut->x.t.size = cbCoordinate;
    pOut->y.t.size = cbCoordinate;

Exit:
    if(pbScratch != NULL)
    {
        SymCryptWipe(pbScratch, cbScratch);
        SymCryptCallbackFree(pbScratch);
    }

    SymCryptWipeKnownSize(abXY, sizeof(abXY));
    return scError;
}

//*** Sc_TpmPointSetEmpty()
// Set a TPM point to the Empty Point, which is how the point at infinity is
// represented on the interface.
//
void Sc_TpmPointSetEmpty(TPMS_ECC_POINT* pPoint)
{
    if(pPoint != NULL)
    {
        pPoint->x.t.size = 0;
        pPoint->y.t.size = 0;
    }
}

// ============================================================================
// ECC point multiplication
// ============================================================================

//*** Sc_EccPointMultiply()
// This function computes R = [d]S + [u]Q using native SymCrypt objects. A NULL
// scalar omits its term, and only the first point defaults to the generator, so
// the accepted combinations are:
//      d, S            R = [d]S
//      d               R = [d]G
//      u, Q            R = [u]Q
//      d, S, u, Q      R = [d]S + [u]Q
//      d, u, Q         R = [d]G + [u]Q
// At least one scalar must be supplied, and a point may only be supplied with
// its own scalar. Q without u is rejected rather than defaulted.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the point multiply succeeded
//      SYMCRYPT_INVALID_ARGUMENT           the arguments violate the contract
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  a temporary point allocation failed
//      other                               an error from SymCryptEcpointScalarMul
//
SYMCRYPT_ERROR Sc_EccPointMultiply(PCSYMCRYPT_ECURVE  pCurve,
                                   PCSYMCRYPT_ECPOINT poS,
                                   PCSYMCRYPT_INT     piD,
                                   PCSYMCRYPT_ECPOINT poQ,
                                   PCSYMCRYPT_INT     piU,
                                   PSYMCRYPT_ECPOINT  poR,
                                   PBYTE              pbScratch,
                                   SIZE_T             cbScratch)
{

    SYMCRYPT_ERROR    scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_ECPOINT poTmp   = NULL;

    pAssert(pCurve != NULL && poR != NULL && pbScratch != NULL);
    pAssert(cbScratch >= SYMCRYPT_SCRATCH_BYTES_FOR_SCALAR_ECURVE_OPERATIONS(pCurve));

    if((piD == NULL && piU == NULL)        // at least one scalar term is required
       || (poS != NULL && piD == NULL)     // the base point needs its scalar
       || (poQ != NULL) != (piU != NULL))  // the second point and scalar are paired
    {
        return SYMCRYPT_INVALID_ARGUMENT;
    }

    // No first term, so R = [u]Q is the whole result.
    if(piD == NULL)
    {
        scError =
            SymCryptEcpointScalarMul(pCurve, piU, poQ, 0, poR, pbScratch, cbScratch);
        goto Exit;
    }

    // R = [d]S, or [d]G when S is NULL.
    scError =
        SymCryptEcpointScalarMul(pCurve, piD, poS, 0, poR, pbScratch, cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    // No second term, so R already holds the result.
    if(piU == NULL)
    {
        goto Exit;
    }

    // Both terms are wanted, so [u]Q needs its own point before the sum.
    poTmp = SymCryptEcpointAllocate(pCurve);
    if(poTmp == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    // Tmp = [u]Q.
    scError =
        SymCryptEcpointScalarMul(pCurve, piU, poQ, 0, poTmp, pbScratch, cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    // R = [d]S + [u]Q.
    SymCryptEcpointAdd(pCurve, poR, poTmp, poR, 0, pbScratch, cbScratch);

Exit:
    if(poTmp != NULL)
    {
        SymCryptEcpointFree(pCurve, poTmp);
    }
    return scError;
}

// ============================================================================
// TPM point operations
// ============================================================================

// See definition in CryptoEcc_Interface.h.
LIB_EXPORT TPM_RC CryptoEcc_PointMultiply(
    TPMS_ECC_POINT*      Rout,     // OUT: product point
    TPM_ECC_CURVE        curveId,  // IN: curve
    TPMS_ECC_POINT*      Pin,      // IN: base point (NULL selects the G)
    TPM2B_ECC_PARAMETER* dIn       // IN: scalar for 'Pin' (or G)
)
{
    // TODO: These are leftover parameters that have been deleted from the interface.
    // Clean up the interior of this function.
    TPMS_ECC_POINT*      Qin    = NULL;
    TPM2B_ECC_PARAMETER* uIn    = NULL;

    TPM_RC               retVal = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR       scError;
    PSYMCRYPT_ECURVE     pCurve    = NULL;
    PSYMCRYPT_ECPOINT    poPin     = NULL;
    PSYMCRYPT_INT        piDIn     = NULL;
    PSYMCRYPT_ECPOINT    poQin     = NULL;
    PSYMCRYPT_INT        piUIn     = NULL;
    PSYMCRYPT_ECPOINT    poRout    = NULL;
    TPMS_ECC_POINT       tempRout  = {0};
    PBYTE                pbScratch = NULL;
    SIZE_T               cbScratch = 0;

    // Rout is the one argument Sc_EccPointMultiply cannot see. The scalar and
    // point pairing rules are enforced there, against the imported objects.
    pAssert_RC(Rout != NULL);

    scError = Sc_EccCurveAllocate(curveId, &pCurve);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_NOT_IMPLEMENTED)
            ERROR_EXIT(TPM_RC_CURVE);

        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // The scratch requirement is a property of the curve, so it is read from
    // the allocated curve rather than assumed.
    cbScratch = SYMCRYPT_SCRATCH_BYTES_FOR_SCALAR_ECURVE_OPERATIONS(pCurve);
    pbScratch = (PBYTE)SymCryptCallbackAlloc(cbScratch);
    if(pbScratch == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    // Import and validate the optional base point.
    if(Pin != NULL)
    {
        scError = Sc_EccPointFromTpmPoint(pCurve, Pin, &poPin);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            {
                ERROR_EXIT(TPM_RC_MEMORY);
            }

            if(scError == SYMCRYPT_INVALID_ARGUMENT)
            {
                ERROR_EXIT(TPM_RC_ECC_POINT);
            }

            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

    // Import and validate the optional second point.
    if(Qin != NULL)
    {
        scError = Sc_EccPointFromTpmPoint(pCurve, Qin, &poQin);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            {
                ERROR_EXIT(TPM_RC_MEMORY);
            }

            if(scError == SYMCRYPT_INVALID_ARGUMENT)
            {
                ERROR_EXIT(TPM_RC_ECC_POINT);
            }

            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

    // Import dIn.
    if(dIn != NULL)
    {
        scError = Sc_EccScalarFromTpmParameter(pCurve, dIn, &piDIn);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            {
                ERROR_EXIT(TPM_RC_MEMORY);
            }

            if(scError == SYMCRYPT_INVALID_ARGUMENT
               || scError == SYMCRYPT_BUFFER_TOO_SMALL)
            {
                ERROR_EXIT(TPM_RC_VALUE);
            }

            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

    // Import uIn.
    if(uIn != NULL)
    {
        scError = Sc_EccScalarFromTpmParameter(pCurve, uIn, &piUIn);
        if(scError != SYMCRYPT_NO_ERROR)
        {
            if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            {
                ERROR_EXIT(TPM_RC_MEMORY);
            }

            if(scError == SYMCRYPT_INVALID_ARGUMENT
               || scError == SYMCRYPT_BUFFER_TOO_SMALL)
            {
                ERROR_EXIT(TPM_RC_VALUE);
            }

            ERROR_EXIT(TPM_RC_FAILURE);
        }
    }

    // Allocate the result before combining the multiplication terms.
    poRout = SymCryptEcpointAllocate(pCurve);
    if(poRout == NULL)
    {
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    // R is the resulting point after combining the multiplication terms.
    // It is the sum of both terms, or the one term that was requested.
    scError = Sc_EccPointMultiply(
        pCurve, poPin, piDIn, poQin, piUIn, poRout, pbScratch, cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
        {
            ERROR_EXIT(TPM_RC_MEMORY);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    if(SymCryptEcpointIsZero(pCurve, poRout, pbScratch, cbScratch) != 0)
    {
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }

    // Export R as fixed-width TPM coordinates.
    scError = Sc_EccPointToTpmPoint(pCurve, poRout, &tempRout);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    *Rout = tempRout;

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        Sc_TpmPointSetEmpty(Rout);
    }
    if(poRout != NULL)
    {
        SymCryptEcpointFree(pCurve, poRout);
    }
    if(piUIn != NULL)
    {
        SymCryptIntFree(piUIn);
    }
    if(piDIn != NULL)
    {
        SymCryptIntFree(piDIn);
    }
    if(poQin != NULL)
    {
        SymCryptEcpointFree(pCurve, poQin);
    }
    if(poPin != NULL)
    {
        SymCryptEcpointFree(pCurve, poPin);
    }
    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    SymCryptWipeKnownSize(&tempRout, sizeof(tempRout));
    if(pbScratch != NULL)
    {
        SymCryptWipe(pbScratch, cbScratch);
        SymCryptCallbackFree(pbScratch);
    }
    return retVal;
}

//*** CryptoEcc_IsPointOnCurve()
// Validate that an ECC point lies on the curve identified by 'curveId'.
//  Return Type: BOOL
//      TRUE            the point is on the curve
//      FALSE           the point is not on the curve or the curve is unsupported
LIB_EXPORT BOOL CryptoEcc_IsPointOnCurve(TPM_ECC_CURVE   curveId,  // IN: curve
                                         TPMS_ECC_POINT* Qin)      // IN: point
{
    BOOL              isOnCurve = FALSE;
    SYMCRYPT_ERROR    scError;
    PSYMCRYPT_ECURVE  pCurve  = NULL;
    PSYMCRYPT_ECPOINT poPoint = NULL;

    pAssert_BOOL(Qin != NULL);

    if(Sc_EccCurveAllocate(curveId, &pCurve) != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    // The import validates the coordinates and tests the curve equation, so a
    // successful import is the answer.
    scError = Sc_EccPointFromTpmPoint(pCurve, Qin, &poPoint);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    isOnCurve = TRUE;

Exit:
    if(poPoint != NULL)
    {
        SymCryptEcpointFree(pCurve, poPoint);
    }
    if(pCurve != NULL)
    {
        SymCryptEcurveFree(pCurve);
    }

    return isOnCurve;
}

#endif  // ALG_ECC
