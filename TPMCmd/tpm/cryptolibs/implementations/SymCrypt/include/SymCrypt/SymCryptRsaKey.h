#ifndef _CRYPTOLIBS_SYMCRYPT_SYMCRYPTRSAKEY_H_
#define _CRYPTOLIBS_SYMCRYPT_SYMCRYPTRSAKEY_H_

#include "Tpm.h"
#include <SymCrypt/TpmToSymCrypt.h>

#if ALG_RSA
// Seed length for SymCrypt RSA derivation.
#  define SYMCRYPT_RSA_DERIVE_SEED_SIZE SYMCRYPT_RNG_AES_MIN_INSTANTIATE_SIZE

// SymCrypt integer/divisor storage sizes, shared by the RSA-provider .c files.
#  define SC_INT_BYTES_N  SYMCRYPT_SIZEOF_INT_FROM_BITS(MAX_RSA_KEY_BITS)
#  define SC_INT_BYTES_Q  SYMCRYPT_SIZEOF_INT_FROM_BITS(MAX_RSA_KEY_BITS)
#  define SC_INT_BYTES_R  SYMCRYPT_SIZEOF_INT_FROM_BITS(RSA_MAX_PRIME * 8)
#  define SC_DIV_BYTES_P  SYMCRYPT_SIZEOF_DIVISOR_FROM_BITS(RSA_MAX_PRIME * 8)
#  define SC_INT_DIGITS_N SYMCRYPT_FDEF_DIGITS_FROM_BITS(MAX_RSA_KEY_BITS)
#  define SC_INT_DIGITS_P SYMCRYPT_FDEF_DIGITS_FROM_BITS(RSA_MAX_PRIME * 8)

// Scratch covers divisor setup and integer division.
#  define SC_INT_DIV_SCRATCH_BYTES                                    \
      SYMCRYPT_MAX(                                                   \
          SYMCRYPT_SCRATCH_BYTES_FOR_INT_TO_DIVISOR(SC_INT_DIGITS_P), \
          SYMCRYPT_SCRATCH_BYTES_FOR_INT_DIVMOD(SC_INT_DIGITS_N, SC_INT_DIGITS_P))

// Compile-time preconditions for the SymCrypt RSA keygen path.

MUST_BE(MAX_RSA_KEY_BITS <= SYMCRYPT_RSAKEY_MAX_BITSIZE_MODULUS);
MUST_BE(1024 >= SYMCRYPT_RSAKEY_FIPS_MIN_BITSIZE_MODULUS);
MUST_BE(SYMCRYPT_RSA_DERIVE_SEED_SIZE >= SYMCRYPT_RNG_AES_MIN_INSTANTIATE_SIZE);
MUST_BE(SYMCRYPT_RSA_DERIVE_SEED_SIZE <= SYMCRYPT_RNG_AES_MAX_SEED_SIZE);
MUST_BE(SYMCRYPT_RSA_DERIVE_SEED_SIZE <= UINT16_MAX);

SYMCRYPT_ERROR Sc_RsaBuildPublicKey(PCBYTE            pbModulus,
                                    SIZE_T            cbModulus,
                                    UINT64            publicExponent,
                                    PSYMCRYPT_RSAKEY* pkOut);

SYMCRYPT_ERROR Sc_RsaBuildPrivateKey(PCBYTE            pbModulus,
                                     SIZE_T            cbModulus,
                                     UINT64            publicExponent,
                                     PCBYTE            pbPrimeP,
                                     SIZE_T            cbPrimeP,
                                     PSYMCRYPT_RSAKEY* pkOut);

void           Sc_RsaReleaseKey(PSYMCRYPT_RSAKEY* pk);

SYMCRYPT_ERROR Sc_RsaRecoverPrime(const BYTE* pbModulus,
                                  SIZE_T      cbModulus,
                                  const BYTE* pbPrimeP,
                                  SIZE_T      cbPrimeP,
                                  BYTE*       pbPrimeQ,
                                  SIZE_T      cbPrimeQ);

#endif  // ALG_RSA

#endif  // _CRYPTOLIBS_SYMCRYPT_SYMCRYPTRSAKEY_H_
