#include <Tpm.h>
#include <SymCrypt/SymCryptMlkemKey.h>

#if ALG_MLKEM

//*** Sc_MlkemGetParameters()
// Map a supported TPM ML-KEM parameter set to the corresponding SymCrypt
// parameters.
//  Return Type: BOOL
//      TRUE(1)   parameter set is supported
//      FALSE(0)  parameter set is not supported
BOOL Sc_MlkemGetParameters(TPMI_MLKEM_PARMS parameterSet,  // IN: TPM parameter set
                           SYMCRYPT_MLKEM_PARAMS* params   // OUT: SymCrypt parameters
)
{
    pAssert_BOOL(params != NULL);

    switch(parameterSet)
    {
#  if MLKEM_512
        case TPM_MLKEM_PARMS_512:
            *params = SYMCRYPT_MLKEM_PARAMS_MLKEM512;
            return TRUE;
#  endif
#  if MLKEM_768
        case TPM_MLKEM_PARMS_768:
            *params = SYMCRYPT_MLKEM_PARAMS_MLKEM768;
            return TRUE;
#  endif
#  if MLKEM_1024
        case TPM_MLKEM_PARMS_1024:
            *params = SYMCRYPT_MLKEM_PARAMS_MLKEM1024;
            return TRUE;
#  endif
        default:
            return FALSE;
    }
}

//*** Sc_MlkemBuildKey()
// Allocate a SymCrypt ML-KEM key object and import an encoded TPM key. The
// caller releases the object with Sc_MlkemReleaseKey().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   key object was built
//      SYMCRYPT_INVALID_ARGUMENT           key format or import arguments were rejected
//      SYMCRYPT_WRONG_KEY_SIZE             key encoding has the wrong size
//      SYMCRYPT_INVALID_BLOB               encoded key failed validation
//      SYMCRYPT_NOT_IMPLEMENTED            key format is not supported
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  key or import-temporary allocation failed
SYMCRYPT_ERROR
Sc_MlkemBuildKey(SYMCRYPT_MLKEM_PARAMS    params,         // IN: SymCrypt parameters
                 PCBYTE                   buffer,         // IN: encoded key
                 SIZE_T                   keyFormatSize,  // IN: size of 'buffer'
                 SYMCRYPT_MLKEMKEY_FORMAT format,         // IN: encoding of 'buffer'
                 PSYMCRYPT_MLKEMKEY*      keyOut          // OUT: the built key object
)
{
    SYMCRYPT_ERROR     scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLKEMKEY key     = NULL;

    pAssert(buffer != NULL);
    pAssert(keyOut != NULL);

    *keyOut = NULL;

    key     = SymCryptMlKemkeyAllocate(params);
    if(key == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptMlKemkeySetValue(buffer, keyFormatSize, format, 0, key);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    *keyOut = key;
    key     = NULL;

Exit:
    Sc_MlkemReleaseKey(&key);
    return scError;
}

//*** Sc_MlkemReleaseKey()
// Release a SymCrypt ML-KEM key object built by Sc_MlkemBuildKey().
void Sc_MlkemReleaseKey(PSYMCRYPT_MLKEMKEY* key  // IN/OUT: key to free, set to NULL
)
{
    if(key != NULL && *key != NULL)
    {
        SymCryptMlKemkeyFree(*key);
        *key = NULL;
    }
}

#endif  // ALG_MLKEM
