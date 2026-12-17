#include "Tpm.h"
#include <SymCrypt/SymCryptMldsaKey.h>

#if ALG_MLDSA

//*** Sc_MldsaGetParameters()
// Map a supported TPM ML-DSA parameter set to the corresponding SymCrypt
// parameters.
//
//  Return Type: BOOL
//      TRUE(1)   parameter set is supported
//      FALSE(0)  parameter set is not supported
BOOL Sc_MldsaGetParameters(TPMI_MLDSA_PARMS parameterSet,  // IN: TPM parameter set
                           SYMCRYPT_MLDSA_PARAMS* params   // OUT: SymCrypt parameters
)
{
    pAssert_BOOL(params != NULL);

    switch(parameterSet)
    {
#  if MLDSA_44
        case TPM_MLDSA_PARMS_44:
            *params = SYMCRYPT_MLDSA_PARAMS_MLDSA44;
            return TRUE;
#  endif
#  if MLDSA_65
        case TPM_MLDSA_PARMS_65:
            *params = SYMCRYPT_MLDSA_PARAMS_MLDSA65;
            return TRUE;
#  endif
#  if MLDSA_87
        case TPM_MLDSA_PARMS_87:
            *params = SYMCRYPT_MLDSA_PARAMS_MLDSA87;
            return TRUE;
#  endif
        default:
            return FALSE;
    }
}

//*** Sc_MldsaBuildKey()
// Allocate a SymCrypt ML-DSA key object and import an encoded TPM key. The
// caller releases the object with Sc_MldsaReleaseKey().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   key object was built
//      SYMCRYPT_INCOMPATIBLE_FORMAT        key format is invalid
//      SYMCRYPT_INVALID_ARGUMENT           import arguments were rejected
//      SYMCRYPT_WRONG_KEY_SIZE             keyFormatSize does not match the format
//      SYMCRYPT_INVALID_BLOB               encoded key failed validation
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  key allocation failed
//      SYMCRYPT_EXTERNAL_FAILURE           key-expansion rejection sampling exhausted
SYMCRYPT_ERROR
Sc_MldsaBuildKey(SYMCRYPT_MLDSA_PARAMS    params,         // IN: SymCrypt parameters
                 PCBYTE                   buffer,         // IN: encoded key
                 SIZE_T                   keyFormatSize,  // IN: size of 'buffer'
                 SYMCRYPT_MLDSAKEY_FORMAT format,         // IN: encoding of 'buffer'
                 PSYMCRYPT_MLDSAKEY*      keyOut          // OUT: the built key object
)
{
    SYMCRYPT_ERROR     scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLDSAKEY key     = NULL;

    pAssert(buffer != NULL);
    pAssert(keyOut != NULL);

    *keyOut = NULL;

    key     = SymCryptMlDsakeyAllocate(params);
    if(key == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptMlDsakeySetValue(buffer, keyFormatSize, format, 0, key);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    *keyOut = key;
    key     = NULL;

Exit:
    Sc_MldsaReleaseKey(&key);
    return scError;
}

//*** Sc_MldsaReleaseKey()
// Release a SymCrypt ML-DSA key object built by Sc_MldsaBuildKey().
void Sc_MldsaReleaseKey(PSYMCRYPT_MLDSAKEY* key  // IN/OUT: key to free, set to NULL
)
{
    if(key != NULL && *key != NULL)
    {
        SymCryptMlDsakeyFree(*key);
        *key = NULL;
    }
}

#endif  // ALG_MLDSA
