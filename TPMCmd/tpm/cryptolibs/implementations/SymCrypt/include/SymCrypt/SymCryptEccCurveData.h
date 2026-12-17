#ifndef _CRYPTOLIBS_SYMCRYPT_ECC_CURVE_DATA_H_
#define _CRYPTOLIBS_SYMCRYPT_ECC_CURVE_DATA_H_

typedef struct
{
    const TPM2B* p;
    const TPM2B* a;
    const TPM2B* b;
    const TPM2B* x;
    const TPM2B* y;
    const TPM2B* n;
    const TPM2B* h;
} ECC_CURVE_DATA;

typedef struct
{
    TPM_ECC_CURVE_METADATA metadata;
    const ECC_CURVE_DATA*  curveData;
} ECC_CURVE;

extern const ECC_CURVE eccCurves[];
extern const UINT16    eccCurveCount;

#endif  // _CRYPTOLIBS_SYMCRYPT_ECC_CURVE_DATA_H_
