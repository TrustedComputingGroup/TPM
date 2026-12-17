#ifndef _CRYPTOLIBS_SYMCRYPT_PROFILE_OVERRIDE_H_
#define _CRYPTOLIBS_SYMCRYPT_PROFILE_OVERRIDE_H_

#include <TpmConfiguration/TpmBuildSwitches.h>
#include <TpmConfiguration/TpmProfile_Common.h>
#include <TpmConfiguration/TpmProfile_Misc.h>

// TODO: This file fixes up the default configuration flags so that they do not conflict with SymCrypt.
// In the future, there should be a cleaner way to configure the features from CMake.

// ECDAA requires the BN curves, which are not supported by SymCrypt.
#undef ALG_ECDAA
#define ALG_ECDAA (NO * ALG_ECC)

#undef ALG_ECSCHNORR
#define ALG_ECSCHNORR (NO * ALG_ECC)

#undef ALG_SM2
#define ALG_SM2 (NO * ALG_ECC)

#undef ALG_ECMQV
#define ALG_ECMQV (NO * ALG_ECC)

#undef ECC_NIST_P192
#define ECC_NIST_P192 (NO * ALG_ECC)

#undef ECC_NIST_P224
#define ECC_NIST_P224 (YES * ALG_ECC)

#undef ECC_NIST_P256
#define ECC_NIST_P256 (YES * ALG_ECC)

#undef ECC_NIST_P384
#define ECC_NIST_P384 (YES * ALG_ECC)

#undef ECC_NIST_P521
#define ECC_NIST_P521 (NO * ALG_ECC)

#undef ECC_BN_P256
#define ECC_BN_P256 (NO * ALG_ECC)

#undef ECC_BN_P638
#define ECC_BN_P638 (NO * ALG_ECC)

#undef ECC_SM2_P256
#define ECC_SM2_P256 (NO * ALG_ECC)

#undef ECC_BP_P256_R1
#define ECC_BP_P256_R1 (NO * ALG_ECC)

#undef ECC_BP_P384_R1
#define ECC_BP_P384_R1 (NO * ALG_ECC)

#undef ECC_BP_P512_R1
#define ECC_BP_P512_R1 (NO * ALG_ECC)

#undef ECC_CURVE_25519
#define ECC_CURVE_25519 (NO * ALG_ECC)

#undef ECC_CURVE_448
#define ECC_CURVE_448 (NO * ALG_ECC)

// Minimum reported by TpmSizeChecks() after 16-byte OBJECT alignment and 8-byte context rounding.
#undef MAX_CONTEXT_SIZE
#define MAX_CONTEXT_SIZE 4352

#endif  // _CRYPTOLIBS_SYMCRYPT_PROFILE_OVERRIDE_H_
