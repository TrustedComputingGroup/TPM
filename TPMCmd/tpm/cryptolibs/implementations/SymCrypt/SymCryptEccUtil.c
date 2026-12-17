#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

// ============================================================================
// Curve helpers
// ============================================================================

//*** Sc_EccCurveAllocate()
// Allocate the SymCrypt curve described by 'curveId' into '*ppCurve'. The
// caller releases it with SymCryptEcurveFree().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the curve was allocated
//      SYMCRYPT_NOT_IMPLEMENTED            'curveId' is not implemented
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  allocation failed
//      SYMCRYPT_INVALID_BLOB               the static curve data is inconsistent
//
SYMCRYPT_ERROR Sc_EccCurveAllocate(TPM_ECC_CURVE curveId, PSYMCRYPT_ECURVE* ppCurve)
{
    // Get curve parameters from curveId and data from the curve.
    const ECC_CURVE*        curve  = CryptoEcc_Internal_GetCurve(curveId);
    const ECC_CURVE_DATA*   data   = curve == NULL ? NULL : curve->curveData;
    PSYMCRYPT_ECURVE        pCurve = NULL;
    UINT32                  cbFieldLength;
    UINT32                  cbSubgroupOrder;
    UINT32                  cbCofactor;
    SIZE_T                  cbTotalSize;
    PBYTE                   pbBuffer;
    PSYMCRYPT_ECURVE_PARAMS pParams;
    PBYTE                   pbData;

    pAssert(ppCurve != NULL);

    *ppCurve = NULL;

    if(data == NULL)
        return SYMCRYPT_NOT_IMPLEMENTED;

    cbFieldLength   = data->p->size;
    cbSubgroupOrder = data->n->size;
    cbCofactor      = data->h->size;

    if(cbFieldLength != data->a->size || cbFieldLength != data->b->size
       || cbFieldLength != data->x->size || cbFieldLength != data->y->size)
    {
        return SYMCRYPT_INVALID_BLOB;
    }

    cbTotalSize = sizeof(SYMCRYPT_ECURVE_PARAMS) + (cbFieldLength * 5)
                  +  // P, A, B, Gx, Gy
                  cbSubgroupOrder + cbCofactor;

    // Allocate one flat buffer.
    pbBuffer = (PBYTE)SymCryptCallbackAlloc(cbTotalSize);
    if(pbBuffer == NULL)
        return SYMCRYPT_MEMORY_ALLOCATION_FAILURE;

    pParams = (PSYMCRYPT_ECURVE_PARAMS)pbBuffer;
    pbData  = pbBuffer + sizeof(SYMCRYPT_ECURVE_PARAMS);

    // Fill in the curve parameters.
    pParams->version         = 1;
    pParams->type            = SYMCRYPT_ECURVE_TYPE_SHORT_WEIERSTRASS;
    pParams->algId           = 0;
    pParams->cbFieldLength   = cbFieldLength;
    pParams->cbSubgroupOrder = cbSubgroupOrder;
    pParams->cbCofactor      = cbCofactor;
    pParams->cbSeed          = 0;

    // Copy each field in order.
    MemoryCopy(pbData, data->p->buffer, cbFieldLength);
    pbData += cbFieldLength;
    MemoryCopy(pbData, data->a->buffer, cbFieldLength);
    pbData += cbFieldLength;
    MemoryCopy(pbData, data->b->buffer, cbFieldLength);
    pbData += cbFieldLength;
    MemoryCopy(pbData, data->x->buffer, cbFieldLength);
    pbData += cbFieldLength;
    MemoryCopy(pbData, data->y->buffer, cbFieldLength);
    pbData += cbFieldLength;
    MemoryCopy(pbData, data->n->buffer, cbSubgroupOrder);
    pbData += cbSubgroupOrder;
    MemoryCopy(pbData, data->h->buffer, cbCofactor);

    // SymCrypt copies the curve parameters into the allocated curve object.
    pCurve = SymCryptEcurveAllocate(pParams, 0);
    SymCryptCallbackFree(pbBuffer);
    if(pCurve == NULL)
    {
        return SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
    }

    *ppCurve = pCurve;
    return SYMCRYPT_NO_ERROR;
}

//*** Sc_EccGroupOrderInt()
// Return the curve's subgroup order as a SymCrypt integer. SymCrypt publishes
// the order as a const modulus while SymCryptIntFromModulus takes a mutable
// one, so the qualifier is dropped here. The result is only ever read.
//
PCSYMCRYPT_INT Sc_EccGroupOrderInt(PCSYMCRYPT_ECURVE pCurve)
{
    pAssert(pCurve != NULL);

    return SymCryptIntFromModulus(
        (PSYMCRYPT_MODULUS)SymCryptEcurveGroupOrder(pCurve));
}

// ============================================================================
// ECC scalar conversion
// ============================================================================

//*** Sc_EccScalarFromTpmParameter()
// Allocate a SymCrypt integer with the curve's scalar width and load the
// big-endian TPM scalar into it. The caller frees the integer.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the scalar was imported
//      SYMCRYPT_INVALID_ARGUMENT           the scalar is not in the range 0 < d < n
//      SYMCRYPT_BUFFER_TOO_SMALL           the scalar value exceeds the curve width
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  allocation failed
SYMCRYPT_ERROR Sc_EccScalarFromTpmParameter(PCSYMCRYPT_ECURVE          pCurve,
                                            const TPM2B_ECC_PARAMETER* pScalar,
                                            PSYMCRYPT_INT*             ppOut)
{
    SYMCRYPT_ERROR scError  = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_INT  piScalar = NULL;
    UINT32         nonZeroMask;
    UINT32         inRangeMask;

    pAssert(pCurve != NULL && pScalar != NULL && ppOut != NULL);

    *ppOut   = NULL;

    piScalar = SymCryptIntAllocate(SymCryptEcurveDigitsofScalarMultiplier(pCurve));
    if(piScalar == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptIntSetValue(pScalar->t.buffer,
                                  pScalar->t.size,
                                  SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                  piScalar);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    nonZeroMask = ~SymCryptIntIsEqualUint32(piScalar, 0);
    inRangeMask = SymCryptIntIsLessThan(piScalar, Sc_EccGroupOrderInt(pCurve));
    if((nonZeroMask & inRangeMask) == 0)
    {
        scError = SYMCRYPT_INVALID_ARGUMENT;
        goto Exit;
    }

    *ppOut   = piScalar;
    piScalar = NULL;

Exit:
    if(piScalar != NULL)
    {
        SymCryptIntFree(piScalar);
    }

    return scError;
}

// ============================================================================
// Modular-element conversion
// ============================================================================

//*** Sc_ModElementFromBytes()
// Allocate a SymCrypt modular element from a caller buffer, reduced mod the
// given modulus. The caller frees the element with SymCryptModElementFree().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the element was allocated and set
//      SYMCRYPT_INVALID_ARGUMENT           the number format was rejected
//      SYMCRYPT_BUFFER_TOO_SMALL           the value did not fit the element
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  a SymCrypt allocation failed
SYMCRYPT_ERROR Sc_ModElementFromBytes(PCSYMCRYPT_MODULUS    pmModulus,
                                      PCBYTE                pbValue,
                                      SIZE_T                cbValue,
                                      PBYTE                 pbScratch,
                                      SIZE_T                cbScratch,
                                      PSYMCRYPT_MODELEMENT* ppOut)
{
    SYMCRYPT_ERROR       scError      = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MODELEMENT peModElement = NULL;

    pAssert(pmModulus != NULL);
    pAssert(pbValue != NULL);
    pAssert(pbScratch != NULL);
    pAssert(ppOut != NULL);

    *ppOut       = NULL;

    peModElement = SymCryptModElementAllocate(pmModulus);
    if(peModElement == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptModElementSetValue(pbValue,
                                         cbValue,
                                         SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                         pmModulus,
                                         peModElement,
                                         pbScratch,
                                         cbScratch);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    *ppOut       = peModElement;
    peModElement = NULL;

Exit:
    if(peModElement != NULL)
    {
        SymCryptModElementFree(pmModulus, peModElement);
    }

    return scError;
}

//*** Sc_UnsignedIsInOpenRange()
// Constant-time unsigned range test of two big-endian byte strings. On success
// *pfInRange is TRUE when 0 < A < B.
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the comparison completed
//      other                               propagated from Sc_IntFromBytes
SYMCRYPT_ERROR Sc_UnsignedIsInOpenRange(
    PCBYTE pbA, SIZE_T cbA, PCBYTE pbB, SIZE_T cbB, BOOL* pfInRange)
{
    SYMCRYPT_ERROR scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_INT  piA     = NULL;
    PSYMCRYPT_INT  piB     = NULL;
    UINT32         mask;

    pAssert(pfInRange != NULL);

    scError = Sc_IntFromBytes(pbA, cbA, &piA);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    scError = Sc_IntFromBytes(pbB, cbB, &piB);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    mask       = SymCryptIntIsLessThan(piA, piB) & ~SymCryptIntIsEqualUint32(piA, 0);

    *pfInRange = (mask != 0);

Exit:
    if(piA != NULL)
    {
        SymCryptIntFree(piA);
    }
    if(piB != NULL)
    {
        SymCryptIntFree(piB);
    }

    return scError;
}

#endif  // ALG_ECC
