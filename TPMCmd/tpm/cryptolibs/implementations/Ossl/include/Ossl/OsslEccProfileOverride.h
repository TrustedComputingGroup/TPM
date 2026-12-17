#ifndef _CRYPTOLIBS_OSSL_ECC_PROFILE_OVERRIDE_H_
#define _CRYPTOLIBS_OSSL_ECC_PROFILE_OVERRIDE_H_

#include <TpmConfiguration/TpmBuildSwitches.h>
#include <TpmConfiguration/TpmProfile_Common.h>

// TODO: This file fixes up the default configuration flags so that they do not conflict with Ossl.
// In the future, there should be a cleaner way to configure the features from CMake.

// The Ossl ECC implementation supports ECDH and ECDSA over NIST curves only.
#undef ALG_ECDAA
#define ALG_ECDAA (NO * ALG_ECC)

#undef ALG_SM2
#define ALG_SM2 (NO * ALG_ECC)

#undef ALG_ECSCHNORR
#define ALG_ECSCHNORR (NO * ALG_ECC)

#undef ALG_ECMQV
#define ALG_ECMQV (NO * ALG_ECC)

#undef ALG_EDDSA
#define ALG_EDDSA (NO * ALG_ECC)

#undef ALG_EDDSA_PH
#define ALG_EDDSA_PH (NO * ALG_ECC)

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

// Include command list after overriding algorithm flags, then disable 2-phase
// key exchange commands because ECC_2PHASE_KEY_EXCHANGE_SUPPORTED is NO.
#include <TpmConfiguration/TpmProfile_CommandList.h>

#undef CC_EC_Ephemeral
#define CC_EC_Ephemeral NO

#undef CC_ZGen_2Phase
#define CC_ZGen_2Phase NO

#include <TpmConfiguration/TpmProfile_Misc.h>

#endif  // _CRYPTOLIBS_OSSL_ECC_PROFILE_OVERRIDE_H_
