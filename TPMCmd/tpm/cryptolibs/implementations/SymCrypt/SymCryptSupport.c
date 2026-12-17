//** Introduction
//
// Support helpers for the SymCrypt crypto provider.

//** Defines and Includes

#include <CryptoInterface.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <tpm_public/GpMacros.h>
#include <stdio.h>

#if CRYPTO_LIB_REPORTING
static void SymCryptGetVersion(_CRYPTO_IMPL_DESCRIPTION* result)
{
    snprintf(result->name, sizeof(result->name), "SymCrypt");
    // Consumer packages expose version components but not generated build metadata.
    snprintf(result->version,
             sizeof(result->version),
             "%u.%u.%u",
             (unsigned int)SYMCRYPT_CODE_VERSION_API,
             (unsigned int)SYMCRYPT_CODE_VERSION_MINOR,
             (unsigned int)SYMCRYPT_CODE_VERSION_PATCH);
}

//*** _crypto_GetSymImpl()
void _crypto_GetSymImpl(_CRYPTO_IMPL_DESCRIPTION* result)
{
    SymCryptGetVersion(result);
}

//*** _crypto_GetHashImpl()
void _crypto_GetHashImpl(_CRYPTO_IMPL_DESCRIPTION* result)
{
    SymCryptGetVersion(result);
}

#endif

//** TPM Mapping Helpers

//*** Sc_HashFromTpm()
// Map a TPM hash algorithm id to the matching SymCrypt hash object.
//  Return Type: PCSYMCRYPT_HASH
//      non-NULL        the SymCrypt hash for a supported algorithm
//      NULL            the algorithm is not supported
PCSYMCRYPT_HASH Sc_HashFromTpm(TPM_ALG_ID hashAlg)
{
    switch(hashAlg)
    {
#if ALG_SHA1
        case TPM_ALG_SHA1:
            return SymCryptSha1Algorithm;
#endif
#if ALG_SHA256
        case TPM_ALG_SHA256:
            return SymCryptSha256Algorithm;
#endif
#if ALG_SHA384
        case TPM_ALG_SHA384:
            return SymCryptSha384Algorithm;
#endif
#if ALG_SHA512
        case TPM_ALG_SHA512:
            return SymCryptSha512Algorithm;
#endif
        // For an unsupported algorithm, returns NULL so the caller maps it to
        // TPM_RC_SCHEME.
        default:
            return NULL;
    }
}

//*** Sc_IntFromBytes()
// Allocate a SymCrypt integer and load it big-endian from a caller buffer. The
// caller frees the integer with SymCryptIntFree().
//
//  Return Type: SYMCRYPT_ERROR
//      SYMCRYPT_NO_ERROR                   the integer was allocated and set
//      SYMCRYPT_INVALID_ARGUMENT           the number format was rejected
//      SYMCRYPT_BUFFER_TOO_SMALL           the value did not fit the integer
//      SYMCRYPT_MEMORY_ALLOCATION_FAILURE  the SymCrypt integer allocation failed
SYMCRYPT_ERROR Sc_IntFromBytes(PCBYTE pbValue, SIZE_T cbValue, PSYMCRYPT_INT* ppOut)
{
    SYMCRYPT_ERROR scError = SYMCRYPT_NO_ERROR;
    UINT32         nDigits;
    PSYMCRYPT_INT  piInt = NULL;

    pAssert(ppOut != NULL);
    pAssert(pbValue != NULL);
    pAssert(cbValue <= (SYMCRYPT_INT_MAX_BITS / 8u));

    *ppOut  = NULL;

    nDigits = SymCryptDigitsFromBits((UINT32)cbValue * 8u);
    piInt   = SymCryptIntAllocate(nDigits);
    if(piInt == NULL)
    {
        scError = SYMCRYPT_MEMORY_ALLOCATION_FAILURE;
        goto Exit;
    }

    scError = SymCryptIntSetValue(
        pbValue, cbValue, SYMCRYPT_NUMBER_FORMAT_MSB_FIRST, piInt);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        goto Exit;
    }

    *ppOut = piInt;
    piInt  = NULL;

Exit:
    if(piInt != NULL)
    {
        SymCryptIntFree(piInt);
    }

    return scError;
}
