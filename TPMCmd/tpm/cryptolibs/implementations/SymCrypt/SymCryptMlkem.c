// SymCrypt provider implementation of the CryptoMlkem_* ML-KEM operations
// declared in CryptoMlkem_Interface.h.

#include <Tpm.h>
#include <CryptoMlkem_Interface.h>
#include <CryptoRand_Interface.h>
#include <SymCrypt/SymCryptMlkemKey.h>
#include <tpm_public/TpmAlgorithmDefines.h>

#if ALG_MLKEM

// ============================================================================
// Library lifecycle
// ============================================================================

// Register the SymCrypt ML-KEM module with the runtime.
LIB_EXPORT BOOL CryptoMlkem_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

// Per-startup hook. No persistent ML-KEM state to restore.
LIB_EXPORT BOOL CryptoMlkem_LibStartup(void)
{
    return TRUE;
}

#  if SIMULATION
// Simulation teardown hook. No resources to release.
LIB_EXPORT void CryptoMlkem_LibSimulationEnd(void)
{
}
#  endif

// ============================================================================
// Key generation
// ============================================================================

//*** CryptoMlkem_Internal_GenerateKeyFromSeed()
// Derive the public encapsulation key from a stored seed.
//
LIB_EXPORT TPM_RC CryptoMlkem_Internal_GenerateKeyFromSeed(
    TPMI_MLKEM_PARMS         parameterSet,  // IN:  The parameter set
    TPM2B_PRIVATE_KEY_MLKEM* privateSeed,   // IN:  The private seed
    TPM2B_PUBLIC_KEY_MLKEM*  publicKeyOut   // OUT: The generated public key
)
{
    TPM_RC                retVal  = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLKEMKEY    key     = NULL;
    SYMCRYPT_MLKEM_PARAMS params;
    SIZE_T                publicKeySize = 0;

    pAssert_RC(privateSeed != NULL && publicKeyOut != NULL);
    pAssert_RC(privateSeed->t.size == MLKEM_PRIVATE_KEY_SEED_SIZE);

    if(!Sc_MlkemGetParameters(parameterSet, &params))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlKemSizeofKeyFormatFromParams(
        params, SYMCRYPT_MLKEMKEY_FORMAT_ENCAPSULATION_KEY, &publicKeySize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Ensure the public key buffer is large enough to hold the exported key.
    pAssert_RC(publicKeySize <= sizeof(publicKeyOut->t.buffer));

    // Load from the seed, then export the encapsulation key.
    scError = Sc_MlkemBuildKey(params,
                               privateSeed->t.buffer,
                               privateSeed->t.size,
                               SYMCRYPT_MLKEMKEY_FORMAT_PRIVATE_SEED,
                               &key);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_INVALID_BLOB
        // SYMCRYPT_NOT_IMPLEMENTED
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptMlKemkeyGetValue(key,
                                       publicKeyOut->t.buffer,
                                       publicKeySize,
                                       SYMCRYPT_MLKEMKEY_FORMAT_ENCAPSULATION_KEY,
                                       0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // SYMCRYPT_INVALID_ARGUMENT
        // The requested output length was derived from the validated parameter set.
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    publicKeyOut->t.size = (UINT16)publicKeySize;

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(publicKeyOut->t.buffer, sizeof(publicKeyOut->t.buffer));
        publicKeyOut->t.size = 0;
    }
    Sc_MlkemReleaseKey(&key);
    return retVal;
}

//*** CryptoMlkem_GenerateKey()
// Draw the private seed from the DRBG and derive the public key.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS   key generation succeeded
//      TPM_RC_PARMS     parameter set is not supported
//      TPM_RC_NO_RESULT the DRBG returned fewer bytes than requested
//      TPM_RC_MEMORY    allocation failed
//      TPM_RC_FAILURE   internal error occurred
//
// Remarks:
// - CryptoCommon_CreateObject calls this for TPM_ALG_MLKEM from TPM2_Create,
//   TPM2_CreatePrimary, and TPM2_CreateLoaded after template validation.
//
LIB_EXPORT TPM_RC CryptoMlkem_GenerateKey(
    TPMI_MLKEM_PARMS parameterSet,           // IN: The parameter set
    RAND_STATE*      rand,                   // IN/OUT: deterministic RNG state,
                                             //     or NULL for the default DRBG
    TPM2B_PUBLIC_KEY_MLKEM*  publicKeyOut,   // OUT: The generated public key
    TPM2B_PRIVATE_KEY_MLKEM* privateSeedOut  // OUT: The generated private key (seed)
)
{
    TPM_RC retVal   = TPM_RC_SUCCESS;
    UINT16 seedSize = 0;

    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    // Output pointers are supplied by internal callers and must be non-NULL.
    pAssert_RC(publicKeyOut != NULL && privateSeedOut != NULL);

    // Draw the 64-byte seed that is the private key.
    seedSize = CryptoRand_DRBG_Generate(
        rand, &privateSeedOut->t.buffer[0], MLKEM_PRIVATE_KEY_SEED_SIZE);
    if(_plat__InFailureMode())
    {
        // The DRBG may enter failure mode instead of returning key material.
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    if(seedSize != MLKEM_PRIVATE_KEY_SEED_SIZE)
    {
        // A short DRBG result cannot form a complete private seed.
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }
    privateSeedOut->t.size = seedSize;

    // Expand the seed into the keypair and emit the public key.
    retVal = CryptoMlkem_Internal_GenerateKeyFromSeed(
        parameterSet, privateSeedOut, publicKeyOut);

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(publicKeyOut->t.buffer, sizeof(publicKeyOut->t.buffer));
        publicKeyOut->t.size = 0;
        SymCryptWipeKnownSize(privateSeedOut->t.buffer,
                              sizeof(privateSeedOut->t.buffer));
        privateSeedOut->t.size = 0;
    }
    return retVal;
}

//*** CryptoMlkem_ValidateKeyPair()
// Check that the supplied public key matches the private seed.
LIB_EXPORT TPM_RC CryptoMlkem_ValidateKeyPair(TPMI_MLKEM_PARMS         parameterSet,
                                              TPM2B_PUBLIC_KEY_MLKEM*  publicKey,
                                              TPM2B_PRIVATE_KEY_MLKEM* seed)
{
    TPM2B_PUBLIC_KEY_MLKEM computed = {0};
    TPM_RC                 retVal;

    pAssert_RC(publicKey != NULL && seed != NULL);

    retVal = CryptoMlkem_Internal_GenerateKeyFromSeed(parameterSet, seed, &computed);
    if(retVal == TPM_RC_SUCCESS && !MemoryEqual2B(&publicKey->b, &computed.b))
    {
        retVal = TPM_RC_BINDING;
    }

    SymCryptWipeKnownSize(&computed, sizeof(computed));
    return retVal;
}

// ============================================================================
// Encapsulation
// ============================================================================

//*** CryptoMlkem_Internal_EncapsulateCore()
// Encapsulate with caller-provided randomness when present, or with SymCrypt's
// default random source otherwise.
static TPM_RC CryptoMlkem_Internal_EncapsulateCore(
    TPMI_MLKEM_PARMS              parameterSet,
    const TPM2B_PUBLIC_KEY_MLKEM* publicKey,
    const TPM2B*                  entropy,
    TPM2B_KEM_CIPHERTEXT*         ciphertextOut,
    TPM2B_SHARED_SECRET*          sharedSecretOut)
{
    TPM_RC                retVal      = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError     = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLKEMKEY    scPublicKey = NULL;
    SYMCRYPT_MLKEM_PARAMS params;
    SIZE_T                ciphertextSize = 0;

    pAssert_RC(publicKey != NULL && ciphertextOut != NULL && sharedSecretOut != NULL);
    MUST_BE(MLKEM_SHARED_SECRET_SIZE <= sizeof(sharedSecretOut->t.buffer));

    if(!Sc_MlkemGetParameters(parameterSet, &params))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlKemSizeofCiphertextFromParams(params, &ciphertextSize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(ciphertextSize <= sizeof(ciphertextOut->t.buffer));

    scError = Sc_MlkemBuildKey(params,
                               publicKey->t.buffer,
                               publicKey->t.size,
                               SYMCRYPT_MLKEMKEY_FORMAT_ENCAPSULATION_KEY,
                               &scPublicKey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        if(scError == SYMCRYPT_WRONG_KEY_SIZE || scError == SYMCRYPT_INVALID_BLOB)
            ERROR_EXIT(TPM_RC_PARMS);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_NOT_IMPLEMENTED
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    if(entropy != NULL)
    {
        // The caller has provided randomness to use for encapsulation.
        // This is only used for testing against known-answer test vectors.
        scError = SymCryptMlKemEncapsulateEx(scPublicKey,
                                             entropy->buffer,
                                             entropy->size,
                                             sharedSecretOut->t.buffer,
                                             MLKEM_SHARED_SECRET_SIZE,
                                             ciphertextOut->t.buffer,
                                             ciphertextSize);
    }
    else
    {
        scError = SymCryptMlKemEncapsulate(scPublicKey,
                                           sharedSecretOut->t.buffer,
                                           MLKEM_SHARED_SECRET_SIZE,
                                           ciphertextOut->t.buffer,
                                           ciphertextSize);
    }
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_EXTERNAL_FAILURE (SymCryptMlKemEncapsulate)
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    ciphertextOut->t.size   = (UINT16)ciphertextSize;
    sharedSecretOut->t.size = MLKEM_SHARED_SECRET_SIZE;

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(ciphertextOut->t.buffer,
                              sizeof(ciphertextOut->t.buffer));
        ciphertextOut->t.size = 0;
        SymCryptWipeKnownSize(sharedSecretOut->t.buffer,
                              sizeof(sharedSecretOut->t.buffer));
        sharedSecretOut->t.size = 0;
    }
    Sc_MlkemReleaseKey(&scPublicKey);
    return retVal;
}

//*** CryptoMlkem_Internal_EncapsulateDerandomized()
// Test-only: encapsulate with caller-provided randomness to test the
// encapsulation against known-answer test vectors.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  encapsulation succeeded
//      TPM_RC_PARMS    parameter set or public-key size or encoding is invalid
//      TPM_RC_MEMORY   allocation failed
//      TPM_RC_FAILURE  internal error occurred
//
LIB_EXPORT TPM_RC CryptoMlkem_Internal_EncapsulateDerandomized(
    TPMI_MLKEM_PARMS        parameterSet,    // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLKEM* publicKey,       // IN: The public encapsulation key
    TPM2B*                  entropy,         // IN: Entropy to use for encapsulation
    TPM2B_KEM_CIPHERTEXT*   ciphertextOut,   // OUT: The encrypted data
    TPM2B_SHARED_SECRET*    sharedSecretOut  // OUT: The shared secret
)
{
    pAssert_RC(entropy != NULL);
    pAssert_RC(entropy->size == MLKEM_ENCAPSULATION_RANDOM_SIZE);

    return CryptoMlkem_Internal_EncapsulateCore(
        parameterSet, publicKey, entropy, ciphertextOut, sharedSecretOut);
}

//*** CryptoMlkem_Encapsulate()
// Encapsulate against the public key.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  encapsulation succeeded
//      TPM_RC_PARMS    parameter set or public-key size or encoding is invalid
//      TPM_RC_MEMORY   allocation failed
//      TPM_RC_FAILURE  internal error occurred
//
// Remarks:
// - CryptoKem_Encapsulate reaches this from TPM2_Encapsulate and from the
//   ML-KEM labeled-KEM path used by CryptoCommon_SecretEncrypt.
// - SymCrypt validates the public-key size and encoding when importing the key.
//
LIB_EXPORT TPM_RC CryptoMlkem_Encapsulate(
    TPMI_MLKEM_PARMS        parameterSet,    // IN:  The parameter set
    TPM2B_PUBLIC_KEY_MLKEM* publicKey,       // IN:  The public encapsulation key
    RAND_STATE*             rand,            // IN:  Must be NULL
    TPM2B_KEM_CIPHERTEXT*   ciphertextOut,   // OUT: The encrypted data
    TPM2B_SHARED_SECRET*    sharedSecretOut  // OUT: The shared secret
)
{
    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    // SymCrypt encapsulation draws from the global DRBG, so a caller-supplied
    // state cannot be honoured. No TPM caller provides one.
    if(rand != NULL)
    {
        return TPM_RC_FAILURE;
    }

    return CryptoMlkem_Internal_EncapsulateCore(
        parameterSet, publicKey, NULL, ciphertextOut, sharedSecretOut);
}

// ============================================================================
// Decapsulation
// ============================================================================

//*** CryptoMlkem_Decapsulate()
// Recover a shared secret from a ciphertext using the stored seed.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  decapsulation or implicit rejection completed
//      TPM_RC_PARMS    parameter set or ciphertext size is invalid
//      TPM_RC_MEMORY   allocation failed
//      TPM_RC_FAILURE  internal error occurred
//
// Remarks:
// - CryptoKem_Decapsulate reaches this from TPM2_Decapsulate and from the
//   ML-KEM labeled-KEM path used by CryptoCommon_SecretDecrypt.
// - Callers pass the ciphertext length through. SymCrypt enforces the exact
//   parameter-set size before implicitly rejecting correctly sized ciphertexts.
//
LIB_EXPORT TPM_RC CryptoMlkem_Decapsulate(
    TPMI_MLKEM_PARMS         parameterSet,    // IN: The parameter set
    TPM2B_PRIVATE_KEY_MLKEM* privateSeed,     // IN: The private seed
    TPM2B_KEM_CIPHERTEXT*    ciphertext,      // IN: The ciphertext to decapsulate
    TPM2B_SHARED_SECRET*     sharedSecretOut  // OUT: The decapsulated shared secret
)
{
    TPM_RC                retVal     = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError    = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLKEMKEY    privateKey = NULL;
    SYMCRYPT_MLKEM_PARAMS params;

    TPM_DO_SELF_TEST(TPM_ALG_MLKEM);

    pAssert_RC(privateSeed != NULL && ciphertext != NULL && sharedSecretOut != NULL);
    pAssert_RC(privateSeed->t.size == MLKEM_PRIVATE_KEY_SEED_SIZE);
    MUST_BE(MLKEM_SHARED_SECRET_SIZE <= sizeof(sharedSecretOut->t.buffer));

    if(!Sc_MlkemGetParameters(parameterSet, &params))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = Sc_MlkemBuildKey(params,
                               privateSeed->t.buffer,
                               privateSeed->t.size,
                               SYMCRYPT_MLKEMKEY_FORMAT_PRIVATE_SEED,
                               &privateKey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_INVALID_BLOB
        // SYMCRYPT_NOT_IMPLEMENTED
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptMlKemDecapsulate(privateKey,
                                       ciphertext->t.buffer,
                                       ciphertext->t.size,
                                       sharedSecretOut->t.buffer,
                                       MLKEM_SHARED_SECRET_SIZE);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // Treat an invalid ciphertext size as a parameter validation error.
        if(scError == SYMCRYPT_INVALID_ARGUMENT)
            ERROR_EXIT(TPM_RC_PARMS);

        // SYMCRYPT_INVALID_BLOB
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    sharedSecretOut->t.size = MLKEM_SHARED_SECRET_SIZE;

Exit:
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(sharedSecretOut->t.buffer,
                              sizeof(sharedSecretOut->t.buffer));
        sharedSecretOut->t.size = 0;
    }
    Sc_MlkemReleaseKey(&privateKey);
    return retVal;
}

#endif  // ALG_MLKEM
