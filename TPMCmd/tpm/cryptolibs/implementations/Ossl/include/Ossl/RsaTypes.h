#ifndef _CRYPTOLIBS_OSSL_RSATYPES_H_
#define _CRYPTOLIBS_OSSL_RSATYPES_H_

// OpenSSL stores only the single prime factor (TPM2 wire format) in
// TPM2B_PRIVATE_KEY_RSA.
#define RSA_PRIVATE_SIZE     RSA_MAX_PRIME
#define RSA_INTERNAL_PRIVATE NO

#endif  // _CRYPTOLIBS_OSSL_RSATYPES_H_
