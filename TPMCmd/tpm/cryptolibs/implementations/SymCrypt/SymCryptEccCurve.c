#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccInternal.h>
#include <SymCryptEccCurveData.h>

#if ALG_ECC

// ============================================================================
// Curve table and construction
// ============================================================================

//*** CryptoEcc_Internal_GetCurveIdByIndex()
// Return the curve identifier at 'index'. TPM_ECC_NONE indicates that 'index'
// is outside the implemented curve table.
//
TPM_ECC_CURVE CryptoEcc_Internal_GetCurveIdByIndex(UINT16 index)
{
    if(index >= eccCurveCount)
        return TPM_ECC_NONE;

    return eccCurves[index].metadata.curveId;
}

//*** CryptoEcc_Internal_GetCurveCount()
// Return the number of implemented curves.
//
UINT16 CryptoEcc_Internal_GetCurveCount(void)
{
    return eccCurveCount;
}

//*** CryptoEcc_Internal_GetCurve()
// Return the curve data associated with 'curveId', or NULL when the curve is
// not implemented.
//
const ECC_CURVE* CryptoEcc_Internal_GetCurve(TPM_ECC_CURVE curveId)
{
    UINT16 index;

    for(index = 0; index < eccCurveCount; index++)
    {
        if(eccCurves[index].metadata.curveId == curveId)
            return &eccCurves[index];
    }

    return NULL;
}

// ============================================================================
// Curve parameters and capabilities
// ============================================================================

//*** CryptoEcc_GetParametersByCurveId()
// This function returns a pointer to the curve metadata that is associated with
// the indicated curve. This function is in this module so that it can be called
// by other modules that need the curve metadata.
//
//  Return Type: const TPM_ECC_CURVE_METADATA
//      NULL            the curve is not implemented
//      != NULL         pointer to the curve metadata
//
LIB_EXPORT const TPM_ECC_CURVE_METADATA* CryptoEcc_GetParametersByCurveId(
    TPM_ECC_CURVE curveId  // IN: curve
)
{
    const ECC_CURVE* curve = CryptoEcc_Internal_GetCurve(curveId);

    return curve == NULL ? NULL : &curve->metadata;
}

//*** CryptoEcc_GetKeySizeForCurve()
// This function returns the key size in bits of the indicated curve.
//  Return Type: UINT16
//      0               the curve is not implemented
//      non-zero        the curve key size in bits
//
LIB_EXPORT UINT16 CryptoEcc_GetKeySizeForCurve(TPM_ECC_CURVE curveId  // IN: curve
)
{
    const TPM_ECC_CURVE_METADATA* metadata =
        CryptoEcc_GetParametersByCurveId(curveId);

    return metadata == NULL ? 0 : metadata->keySizeBits;
}

//*** CryptoEcc_CapGetCurve()
// This function returns the list of implemented ECC curves.
//  Return Type: TPMI_YES_NO
//      YES             if there are more ECC curves that are not reported
//      NO              if no more ECC curve is available
//
// Specification Remarks:
//  - TPM2_Capability needs to fill the field `moreData` based on whether
//    there are more curves available than the maxCount requested.
//
TPMI_YES_NO CryptoEcc_CapGetCurve(TPM_ECC_CURVE curveID,   // IN: starting curve
                                  UINT32        maxCount,  // IN: max returned curves
                                  TPML_ECC_CURVE* curveList)  // OUT: curve list
{
    TPMI_YES_NO moreData = NO;
    UINT16      curveCount;
    UINT16      index;

    pAssert_BOOL(curveList != NULL);

    curveCount = CryptoEcc_Internal_GetCurveCount();

    // The maximum count of curves we may return is MAX_ECC_CURVES.
    if(maxCount > MAX_ECC_CURVES)
        maxCount = MAX_ECC_CURVES;

    curveList->count = 0;

    for(index = 0; index < curveCount; index++)
    {
        TPM_ECC_CURVE candidate = CryptoEcc_Internal_GetCurveIdByIndex(index);

        // If candidate is less than the starting curveID, skip it.
        if(candidate < curveID)
            continue;

        if(curveList->count < maxCount)
        {
            // If the return list is not full, add another curve.
            curveList->eccCurves[curveList->count] = candidate;
            curveList->count++;
        }
        else
        {
            // More curves remain after the return list reached maxCount.
            moreData = YES;
            break;
        }
    }

    return moreData;
}

//*** CryptoEcc_CapGetOneECCCurve()
// Test whether the ECC curve is implemented.
//  Return Type: BOOL
//      TRUE            the curve is implemented
//      FALSE           the curve is not implemented
//
BOOL CryptoEcc_CapGetOneECCCurve(TPM_ECC_CURVE curveID  // IN: curve
)
{
    // TPM2_PolicyCapability needs this check.
    return CryptoEcc_Internal_GetCurve(curveID) != NULL;
}

//*** CryptoEcc_GetParameters()
// Return the ECC parameter details of the given curve.
//  Return Type: BOOL
//      TRUE            parameters returned
//      FALSE           the curve is not implemented
//
//  Specification Remarks:
//  - TPM2_GetECCParameters uses this to get the curve parameters.
//
BOOL CryptoEcc_GetParameters(
    TPM_ECC_CURVE              curveId,    // IN: curve
    TPMS_ALGORITHM_DETAIL_ECC* parameters  // OUT: curve parameters
)
{
    const ECC_CURVE*      eccCurve;
    const ECC_CURVE_DATA* data;

    pAssert_BOOL(parameters != NULL);

    eccCurve = CryptoEcc_Internal_GetCurve(curveId);
    if(eccCurve == NULL)
        return FALSE;

    data                   = eccCurve->curveData;
    parameters->curveID    = eccCurve->metadata.curveId;
    parameters->keySize    = eccCurve->metadata.keySizeBits;
    parameters->kdf.scheme = TPM_ALG_NULL;
    parameters->sign       = eccCurve->metadata.sign;
    MemoryCopy2B(&parameters->p.b, data->p, sizeof(parameters->p.t.buffer));
    MemoryCopy2B(&parameters->a.b, data->a, sizeof(parameters->a.t.buffer));
    MemoryCopy2B(&parameters->b.b, data->b, sizeof(parameters->b.t.buffer));
    MemoryCopy2B(&parameters->gX.b, data->x, sizeof(parameters->gX.t.buffer));
    MemoryCopy2B(&parameters->gY.b, data->y, sizeof(parameters->gY.t.buffer));
    MemoryCopy2B(&parameters->n.b, data->n, sizeof(parameters->n.t.buffer));
    MemoryCopy2B(&parameters->h.b, data->h, sizeof(parameters->h.t.buffer));

    return TRUE;
}

#endif  // ALG_ECC
