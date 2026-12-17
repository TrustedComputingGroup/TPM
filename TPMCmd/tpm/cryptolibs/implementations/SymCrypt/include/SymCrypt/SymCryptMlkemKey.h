#ifndef _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLKEMKEY_H_
#define _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLKEMKEY_H_

#include <Tpm.h>
#include <SymCrypt/TpmToSymCrypt.h>

#if ALG_MLKEM

// FIPS 203 defines the seed, encapsulation-key, ciphertext, and shared-secret
// sizes below.
MUST_BE(MLKEM_PRIVATE_KEY_SEED_SIZE == SYMCRYPT_MLKEM_PRIVATE_SEED_SIZE);
MUST_BE(MLKEM_SHARED_SECRET_SIZE == SYMCRYPT_MLKEM_AGREED_SECRET_SIZE);
// FIPS 203 independently defines 32-byte encapsulation randomness.
#  define MLKEM_ENCAPSULATION_RANDOM_SIZE 32
#  if MLKEM_512
MUST_BE(MLKEM_512_PUB_SIZE == SYMCRYPT_MLKEM_ENCAPSULATION_KEY_SIZE_MLKEM512);
MUST_BE(MLKEM_512_CT_SIZE == SYMCRYPT_MLKEM_CIPHERTEXT_SIZE_MLKEM512);
#  endif
#  if MLKEM_768
MUST_BE(MLKEM_768_PUB_SIZE == SYMCRYPT_MLKEM_ENCAPSULATION_KEY_SIZE_MLKEM768);
MUST_BE(MLKEM_768_CT_SIZE == SYMCRYPT_MLKEM_CIPHERTEXT_SIZE_MLKEM768);
#  endif
#  if MLKEM_1024
MUST_BE(MLKEM_1024_PUB_SIZE == SYMCRYPT_MLKEM_ENCAPSULATION_KEY_SIZE_MLKEM1024);
MUST_BE(MLKEM_1024_CT_SIZE == SYMCRYPT_MLKEM_CIPHERTEXT_SIZE_MLKEM1024);
#  endif

BOOL           Sc_MlkemGetParameters(TPMI_MLKEM_PARMS       parameterSet,
                                     SYMCRYPT_MLKEM_PARAMS* params);

SYMCRYPT_ERROR Sc_MlkemBuildKey(SYMCRYPT_MLKEM_PARAMS    params,
                                PCBYTE                   buffer,
                                SIZE_T                   keyFormatSize,
                                SYMCRYPT_MLKEMKEY_FORMAT format,
                                PSYMCRYPT_MLKEMKEY*      keyOut);

void           Sc_MlkemReleaseKey(PSYMCRYPT_MLKEMKEY* key);

#endif  // ALG_MLKEM

#endif  // _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLKEMKEY_H_
