#ifndef _CRYPTOLIBS_SYMCRYPT_ECC_INTERNAL_H_
#define _CRYPTOLIBS_SYMCRYPT_ECC_INTERNAL_H_

#ifdef ALG_ALL
#  undef ALG_ALL
#  define ALG_ALL YES
#endif

#include <Tpm.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptEccCurveData.h>

#if ALG_ECC

#  define SC_ECC_POINT_BYTES (2 * MAX_ECC_KEY_BYTES)

// Seed material for SymCryptEckeyDerive's AES CTR_DRBG, which is fixed at
// 256-bit security strength for every curve.
#  define SC_ECC_DERIVE_SEED_SIZE SYMCRYPT_RNG_AES_MIN_INSTANTIATE_SIZE

MUST_BE(MAX_ECC_KEY_BYTES <= UINT16_MAX);

MUST_BE(SC_ECC_DERIVE_SEED_SIZE <= SYMCRYPT_RNG_AES_MAX_SEED_SIZE);
MUST_BE(SC_ECC_DERIVE_SEED_SIZE <= UINT16_MAX);

// ============================================================================
// Curve helpers
// ============================================================================

TPM_ECC_CURVE    CryptoEcc_Internal_GetCurveIdByIndex(UINT16 index);

UINT16           CryptoEcc_Internal_GetCurveCount(void);

const ECC_CURVE* CryptoEcc_Internal_GetCurve(TPM_ECC_CURVE curveId);

SYMCRYPT_ERROR Sc_EccCurveAllocate(TPM_ECC_CURVE curveId, PSYMCRYPT_ECURVE* ppCurve);

PCSYMCRYPT_INT Sc_EccGroupOrderInt(PCSYMCRYPT_ECURVE pCurve);

// ============================================================================
// Point helpers
// ============================================================================

SYMCRYPT_ERROR Sc_EccPointFromTpmPoint(
    PCSYMCRYPT_ECURVE pCurve, const TPMS_ECC_POINT* pPoint, PSYMCRYPT_ECPOINT* ppOut);

SYMCRYPT_ERROR Sc_EccPointToTpmPoint(
    PCSYMCRYPT_ECURVE pCurve, PCSYMCRYPT_ECPOINT poPoint, TPMS_ECC_POINT* pOut);

void           Sc_TpmPointSetEmpty(TPMS_ECC_POINT* pPoint);

SYMCRYPT_ERROR Sc_EccPointMultiply(PCSYMCRYPT_ECURVE  pCurve,
                                   PCSYMCRYPT_ECPOINT poS,
                                   PCSYMCRYPT_INT     piD,
                                   PCSYMCRYPT_ECPOINT poQ,
                                   PCSYMCRYPT_INT     piU,
                                   PSYMCRYPT_ECPOINT  poR,
                                   PBYTE              pbScratch,
                                   SIZE_T             cbScratch);

// ============================================================================
// Helpers
// ============================================================================

SYMCRYPT_ERROR Sc_EccScalarFromTpmParameter(PCSYMCRYPT_ECURVE          pCurve,
                                            const TPM2B_ECC_PARAMETER* pScalar,
                                            PSYMCRYPT_INT*             ppOut);

SYMCRYPT_ERROR Sc_UnsignedIsInOpenRange(
    PCBYTE pbA, SIZE_T cbA, PCBYTE pbB, SIZE_T cbB, BOOL* pfInRange);

SYMCRYPT_ERROR Sc_ModElementFromBytes(PCSYMCRYPT_MODULUS    pmModulus,
                                      PCBYTE                pbValue,
                                      SIZE_T                cbValue,
                                      PBYTE                 pbScratch,
                                      SIZE_T                cbScratch,
                                      PSYMCRYPT_MODELEMENT* ppOut);

#endif  // ALG_ECC

#endif  // _CRYPTOLIBS_SYMCRYPT_ECC_INTERNAL_H_
