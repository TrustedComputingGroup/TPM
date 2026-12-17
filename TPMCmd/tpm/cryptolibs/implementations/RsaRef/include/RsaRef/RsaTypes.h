#ifndef _CRYPTOLIBS_RSAREF_RSATYPES_H_
#define _CRYPTOLIBS_RSAREF_RSATYPES_H_

// Use Chinese Remainder Theorem (5 prime) format for private key?
#ifndef CRT_FORMAT_RSA
#  define CRT_FORMAT_RSA YES
#endif  // CRT_FORMAT_RSA
MUST_BE_0_OR_1(CRT_FORMAT_RSA);

// RsaRef packs either 5 CRT components (P, Q, dP, dQ, qInv) or 4 prime-sized
// chunks (P, Q, D) into TPM2B_PRIVATE_KEY_RSA.
#if CRT_FORMAT_RSA
#  define RSA_PRIVATE_MULTIPLIER 5
#else
#  define RSA_PRIVATE_MULTIPLIER 4
#endif  // CRT_FORMAT_RSA

#define RSA_PRIVATE_SIZE (RSA_MAX_PRIME * RSA_PRIVATE_MULTIPLIER)

// RsaRef uses a special expanded format for the key internally (one of the
// above, depending on CRT_FORMAT_RSA).
#define RSA_INTERNAL_PRIVATE YES

#endif  // _CRYPTOLIBS_RSAREF_RSATYPES_H_
