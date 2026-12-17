//** Introduction
// Central header for the SymCrypt crypto provider. All SymCrypt implementation
// files include this header instead of including <symcrypt.h> directly.

#ifndef TPM_TO_SYMCRYPT_H
#define TPM_TO_SYMCRYPT_H

#if defined(_MSC_VER)
#  include <stdlib.h>
#endif

#include <tpm_public/tpm_public.h>

#include <symcrypt.h>
#include <symcrypt_low_level.h>

#define OBJECT_SLOT_ALIGN_STRUCT SYMCRYPT_ALIGN_STRUCT

//** TPM <-> SymCrypt Mapping Helpers
PCSYMCRYPT_HASH Sc_HashFromTpm(TPM_ALG_ID hashAlg);

SYMCRYPT_ERROR  Sc_IntFromBytes(PCBYTE pbValue, SIZE_T cbValue, PSYMCRYPT_INT* ppOut);

#endif  // TPM_TO_SYMCRYPT_H
