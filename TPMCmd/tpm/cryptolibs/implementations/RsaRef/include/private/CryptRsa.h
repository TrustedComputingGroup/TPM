// This file contains the RSA-related structures and defines.

#ifndef _CRYPT_RSA_H
#define _CRYPT_RSA_H

#include <CryptoRand_Interface.h>

#if ALG_RSA

// These values are used in the Crypt_Int* representation of various RSA values.
// define ci_rsa_t as buffer containing a CRYPT_INT object with space for
// (MAX_RSA_KEY_BITS) of actual data.
CRYPT_INT_TYPE(rsa, MAX_RSA_KEY_BITS);
#define CRYPT_RSA_VAR(name) CRYPT_INT_VAR(name, MAX_RSA_KEY_BITS)
#define CRYPT_RSA_INITIALIZED(name, initializer) \
    CRYPT_INT_INITIALIZED(name, MAX_RSA_KEY_BITS, initializer)

#define CRYPT_PRIME_VAR(name) CRYPT_INT_VAR(name, (MAX_RSA_KEY_BITS / 2))
// define ci_prime_t as buffer containing a CRYPT_INT object with space for
// (MAX_RSA_KEY_BITS/2) of actual data.
CRYPT_INT_TYPE(prime, (MAX_RSA_KEY_BITS / 2));
#define CRYPT_PRIME_INITIALIZED(name, initializer) \
    CRYPT_INT_INITIALIZED(name, MAX_RSA_KEY_BITS / 2, initializer)

typedef struct privateExponent
{
#if CRT_FORMAT_RSA
    Crypt_Int* P;
    Crypt_Int* Q;
    Crypt_Int* dP;
    Crypt_Int* dQ;
    Crypt_Int* qInv;
    // actual prime-sized values
    ci_prime_t entries[5];
#else
    Crypt_Int* P;
    Crypt_Int* Q;
    // actual prime-sized values
    ci_prime_t entries[2];
    // full-size private exponent
    Crypt_Int* D;
    ci_rsa_t   dEntry;
#endif  // CRT_FORMAT_RSA
} privateExponent;

#define NEW_PRIVATE_EXPONENT(X) \
    privateExponent  _##X;      \
    privateExponent* X = TpmRsaUtil_InitializeExponent(&(_##X))

#endif  // ALG_RSA

#endif  // _CRYPT_RSA_H
