#ifndef _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLDSAKEY_H_
#define _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLDSAKEY_H_

#include "Tpm.h"
#include <SymCrypt/TpmToSymCrypt.h>

#if ALG_MLDSA

// FIPS 204 defines the private-seed, message-representative, context,
// public-key, and signature sizes below.
MUST_BE(MLDSA_PRIVATE_KEY_SEED_SIZE == SYMCRYPT_MLDSA_PRIVATE_SEED_SIZE);
MUST_BE(MLDSA_MU_SIZE == SYMCRYPT_SHAKE256_RESULT_SIZE);
// TPM2B_DIGEST must hold the complete ML-DSA message representative.
MUST_BE(sizeof(TPMU_HA) >= MLDSA_MU_SIZE);
MUST_BE(MLDSA_CTX_MAX_SIZE == SYMCRYPT_MLDSA_CONTEXT_MAX_LENGTH);
#  if MLDSA_44
MUST_BE(MLDSA_44_PUB_SIZE == SYMCRYPT_MLDSA_PUBLIC_KEY_SIZE_MLDSA44);
MUST_BE(MLDSA_44_SIG_SIZE == SYMCRYPT_MLDSA_SIGNATURE_SIZE_MLDSA44);
#  endif
#  if MLDSA_65
MUST_BE(MLDSA_65_PUB_SIZE == SYMCRYPT_MLDSA_PUBLIC_KEY_SIZE_MLDSA65);
MUST_BE(MLDSA_65_SIG_SIZE == SYMCRYPT_MLDSA_SIGNATURE_SIZE_MLDSA65);
#  endif
#  if MLDSA_87
MUST_BE(MLDSA_87_PUB_SIZE == SYMCRYPT_MLDSA_PUBLIC_KEY_SIZE_MLDSA87);
MUST_BE(MLDSA_87_SIG_SIZE == SYMCRYPT_MLDSA_SIGNATURE_SIZE_MLDSA87);
#  endif

BOOL           Sc_MldsaGetParameters(TPMI_MLDSA_PARMS       parameterSet,
                                     SYMCRYPT_MLDSA_PARAMS* params);

SYMCRYPT_ERROR Sc_MldsaBuildKey(SYMCRYPT_MLDSA_PARAMS    params,
                                PCBYTE                   buffer,
                                SIZE_T                   keyFormatSize,
                                SYMCRYPT_MLDSAKEY_FORMAT format,
                                PSYMCRYPT_MLDSAKEY*      keyOut);

void           Sc_MldsaReleaseKey(PSYMCRYPT_MLDSAKEY* key);

#endif  // ALG_MLDSA

#endif  // _CRYPTOLIBS_SYMCRYPT_SYMCRYPTMLDSAKEY_H_
