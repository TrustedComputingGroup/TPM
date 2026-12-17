#ifndef _CRYPTOLIBS_SYMCRYPT_ECCTYPES_H_
#define _CRYPTOLIBS_SYMCRYPT_ECCTYPES_H_

// This crypto backend does not support the BN curves for ECDAA.
#define ECC_ECDAA_SUPPORTED NO
// This crypto backend supports 2-phase ECDH.
#define ECC_2PHASE_KEY_EXCHANGE_SUPPORTED YES
// This crypto backend does not support the SM2 curve or protocol.
#define ECC_SM2_ENCRYPTION_SUPPORTED NO

#endif  // _CRYPTOLIBS_SYMCRYPT_ECCTYPES_H_
