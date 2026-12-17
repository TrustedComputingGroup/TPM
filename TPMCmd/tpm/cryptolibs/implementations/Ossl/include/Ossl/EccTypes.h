#ifndef _CRYPTOLIBS_OSSL_ECCTYPES_H_
#define _CRYPTOLIBS_OSSL_ECCTYPES_H_

// This file provides the optional feature-enablement flags required by
// cryptolibs/interfaces/CryptoEcc_Interface.h.

// OpenSSL doesn't support the BN curves required for DAA. This is an optional
// feature, so this backend elects to not support DAA at all rather than rig up
// custom ECC crypto for those curves.
#define ECC_ECDAA_SUPPORTED NO

// The two-phase key-exchange protocols (MQV and full unified ECDH) are optional
// and introduce complexity, so they are not supported.
#define ECC_2PHASE_KEY_EXCHANGE_SUPPORTED NO

// The SM2 encryption/decryption protocol is optional and introduces complexity,
// so it is not supported.
#define ECC_SM2_ENCRYPTION_SUPPORTED NO

#endif  // _CRYPTOLIBS_OSSL_ECCTYPES_H_
