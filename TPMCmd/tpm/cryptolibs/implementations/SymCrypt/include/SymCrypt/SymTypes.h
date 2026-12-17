//** Introduction
//
// This header file is used to 'splice' the SymCrypt symmetric crypto library
// into the TPM code. It provides AES block cipher wrappers, key schedule types,
// and the SWIZZLE parameter-order macro.

#ifndef _CRYPTOLIBS_SYMCRYPT_SYMTYPES_H_
#define _CRYPTOLIBS_SYMCRYPT_SYMTYPES_H_

#define SYM_LIB_SYMCRYPT

#include <SymCrypt/TpmToSymCrypt.h>

// SymCrypt does not support SM4 or Camellia.
#if ALG_SM4
#  undef ALG_SM4
#  define ALG_SM4 NO
#endif
#if ALG_CAMELLIA
#  undef ALG_CAMELLIA
#  define ALG_CAMELLIA NO
#endif

//***************************************************************
//** Links to the SymCrypt AES code
//***************************************************************

// Define the order of parameters to the library functions that do block encryption.
typedef void (*TpmCryptSetSymKeyCall_t)(void* keySchedule, const BYTE* in, BYTE* out);

// SymCrypt uses the same order (pExpandedKey, pbSrc, pbDst) so SWIZZLE is the
// identity mapping. Type casts are needed for the function pointer mechanism.
#define SWIZZLE(keySchedule, in, out) \
    (void*)(keySchedule), (const BYTE*)(in), (BYTE*)(out)

// Macro to set up the encryption key schedule.
// BITS_TO_BYTES converts the TPM's keySizeInBits to the byte count that
// SymCryptAesExpandKey expects.
//
// AES:
#define TpmCryptSetEncryptKeyAES(key, keySizeInBits, schedule) \
    SymCryptAesExpandKey(                                      \
        (PSYMCRYPT_AES_EXPANDED_KEY)(schedule), (key), BITS_TO_BYTES(keySizeInBits))

// Macros to alias encryption calls used by CMAC and the DRBG.
//
// When using these calls, to call the AES block encryption code, the caller
// should use:
//      TpmCryptEncryptAES(SWIZZLE(keySchedule, in, out));
#define TpmCryptEncryptAES SymCryptAesEncrypt
#define tpmKeyScheduleAES  SYMCRYPT_AES_EXPANDED_KEY

// Forward reference
typedef union tpmCryptKeySchedule_t tpmCryptKeySchedule_t;

#define SymLibSimulationEnd()

#if ALG_AES
#  define FOR_EACH_SYM(op) op(AES, aes)
#else
#  define FOR_EACH_SYM(op)
#endif

typedef union tpmCryptKeySchedule_t
{
    tpmKeyScheduleAES aes;
} tpmCryptKeySchedule_t;

#define ENCRYPT(keySchedule, in, out) encrypt(SWIZZLE(keySchedule, in, out))

// Shared CMAC code relies on 'encrypt' as a local value set by ENCRYPT_CASE.
//
// ENCRYPT_CASE intentionally ignores key-expansion status. Callers that
// must fail closed should expand keys directly.

#define ENCRYPT_CASE(ALG, alg)                                            \
    case TPM_ALG_##ALG:                                                   \
        TpmCryptSetEncryptKey##ALG(key, keySizeInBits, &keySchedule.alg); \
        encrypt = (TpmCryptSetSymKeyCall_t)TpmCryptEncrypt##ALG;          \
        break;

#endif  // _CRYPTOLIBS_SYMCRYPT_SYMTYPES_H_
