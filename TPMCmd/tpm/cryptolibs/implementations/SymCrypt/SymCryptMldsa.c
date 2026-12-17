// SymCrypt provider implementation of the CryptoMldsa_* ML-DSA operations
// declared in CryptoMldsa_Interface.h.

#include <Tpm.h>
#include <CryptoMldsa_Interface.h>
#include <CryptoRand_Interface.h>
#include <SymCrypt/SymCryptMldsaKey.h>
#include <tpm_public/TpmAlgorithmDefines.h>

#if ALG_MLDSA

// SymCryptMlDsaSignEx is not in SymCrypt's staged public headers, so declare it.
#  define SYMCRYPT_MLDSA_SIGNING_RANDOM_SIZE (32)
#  define SYMCRYPT_FLAG_MLDSA_EXTERNALMU     (0x1)

extern SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptMlDsaSignEx(
    PCSYMCRYPT_MLDSAKEY pkMlDsakey,
    PCBYTE              pbInput,
    SIZE_T              cbInput,
    PCBYTE              pbContext,
    SIZE_T              cbContext,
    PCBYTE              pbHashOid,
    SIZE_T              cbHashOid,
    PCBYTE              pbRandom,
    SIZE_T              cbRandom,
    UINT32              flags,
    PBYTE               pbSignature,
    SIZE_T              cbSignature);

// ============================================================================
// Library lifecycle
// ============================================================================

LIB_EXPORT BOOL CryptoMldsa_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

LIB_EXPORT BOOL CryptoMldsa_LibStartup(void)
{
    return TRUE;
}

#  if SIMULATION
LIB_EXPORT void CryptoMldsa_LibSimulationEnd(void)
{
}
#  endif

// ============================================================================
// Key generation
// ============================================================================

//*** CryptoMldsa_Internal_GenerateKeyFromSeed()
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS      public-key derivation succeeded
//      TPM_RC_PARMS        parameter set is not supported
//      TPM_RC_MEMORY       a SymCrypt allocation failed
//      TPM_RC_FAILURE      an unexpected internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_Internal_GenerateKeyFromSeed(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PRIVATE_KEY_MLDSA* seed,          // IN: The seed
    TPM2B_PUBLIC_KEY_MLDSA*  publicKeyOut   // OUT: The generated public key
)
{
    TPM_RC                retVal  = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError = SYMCRYPT_NO_ERROR;
    SIZE_T                publicKeySize;
    SYMCRYPT_MLDSA_PARAMS symCryptParams;
    PSYMCRYPT_MLDSAKEY    pk = NULL;

    pAssert_RC(seed != NULL && publicKeyOut != NULL);
    pAssert_RC(seed->t.size == MLDSA_PRIVATE_KEY_SEED_SIZE);

    if(!Sc_MldsaGetParameters(parameterSet, &symCryptParams))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlDsaSizeofKeyFormatFromParams(
        symCryptParams, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, &publicKeySize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        //SYMCRYPT_INVALID_ARGUMENT
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(publicKeySize <= sizeof(publicKeyOut->t.buffer));

    scError = Sc_MldsaBuildKey(symCryptParams,
                               seed->t.buffer,
                               seed->t.size,
                               SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED,
                               &pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_INVALID_BLOB
        // SYMCRYPT_INCOMPATIBLE_FORMAT
        // SYMCRYPT_EXTERNAL_FAILURE
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptMlDsakeyGetValue(pk,
                                       publicKeyOut->t.buffer,
                                       publicKeySize,
                                       SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY,
                                       0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_INVALID_ARGUMENT
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    publicKeyOut->t.size = (UINT16)publicKeySize;

Exit:
    Sc_MldsaReleaseKey(&pk);
    return retVal;
}

//*** CryptoMldsa_GenerateKey()
// Generate an ML-DSA private seed and derive its public key.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS     key generation succeeded
//      TPM_RC_PARMS       parameter set is not supported
//      TPM_RC_MEMORY      allocation failed
//      TPM_RC_FAILURE     internal error occurred
//      TPM_RC_NO_RESULT   the DRBG returned fewer bytes than requested
//
LIB_EXPORT TPM_RC CryptoMldsa_GenerateKey(
    TPMI_MLDSA_PARMS         parameterSet,   // IN: The parameter set
    RAND_STATE*              rand,           // IN/OUT: deterministic RNG state
    TPM2B_PUBLIC_KEY_MLDSA*  publicKeyOut,   // OUT: The generated public key
    TPM2B_PRIVATE_KEY_MLDSA* privateSeedOut  // OUT: The generated private key (seed)
)
{
    TPM_RC retVal   = TPM_RC_SUCCESS;
    UINT16 seedSize = 0;

    TPM_DO_SELF_TEST(TPM_ALG_MLDSA);

    pAssert_RC(publicKeyOut != NULL && privateSeedOut != NULL);

    seedSize = CryptoRand_DRBG_Generate(
        rand, &privateSeedOut->t.buffer[0], MLDSA_PRIVATE_KEY_SEED_SIZE);

    if(_plat__InFailureMode())
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    if(seedSize != MLDSA_PRIVATE_KEY_SEED_SIZE)
    {
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }

    privateSeedOut->t.size = seedSize;

    retVal                 = CryptoMldsa_Internal_GenerateKeyFromSeed(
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

//*** CryptoMldsa_ValidateKeyPair()
// Check that the supplied public key matches the private seed.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  public key and private seed match
//      TPM_RC_BINDING  public key does not match the private seed
//      TPM_RC_PARMS    parameter set is not supported
//      TPM_RC_MEMORY   a SymCrypt allocation failed
//      TPM_RC_FAILURE  an internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_ValidateKeyPair(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA*  publicKey,     // IN: The public key
    TPM2B_PRIVATE_KEY_MLDSA* seed           // IN: The private key (seed)
)
{
    TPM2B_PUBLIC_KEY_MLDSA computed = {0};
    TPM_RC                 retVal;

    pAssert_RC(publicKey != NULL && seed != NULL);

    retVal = CryptoMldsa_Internal_GenerateKeyFromSeed(parameterSet, seed, &computed);
    if(retVal == TPM_RC_SUCCESS && !MemoryEqual2B(&publicKey->b, &computed.b))
    {
        retVal = TPM_RC_BINDING;
    }

    SymCryptWipeKnownSize(&computed, sizeof(computed));
    return retVal;
}

//*** CryptoMldsa_Internal_SignMuCore()
// Sign a precomputed message representative with caller-provided randomness
// when present, or with SymCrypt's default random source otherwise.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature was created
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_VALUE      mu has the wrong size
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_NO_RESULT  rejection sampling exhausted its iteration limit
//      TPM_RC_FAILURE    internal error occurred
//
static TPM_RC CryptoMldsa_Internal_SignMuCore(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PRIVATE_KEY_MLDSA* privateSeed,   // IN: The private key (seed)
    TPM2B*                   mu,            // IN: The message representative
    const TPM2B*             entropy,       // IN: Signing randomness, or NULL
    TPM2B_SIGNATURE_MLDSA*   signatureOut   // OUT: The created signature
)
{
    TPM_RC                retVal     = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError    = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLDSAKEY    privateKey = NULL;
    SIZE_T                signatureSize;
    SYMCRYPT_MLDSA_PARAMS symCryptParams;

    pAssert_RC(privateSeed != NULL && mu != NULL && signatureOut != NULL);

    if(mu->size != MLDSA_MU_SIZE)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    if(!Sc_MldsaGetParameters(parameterSet, &symCryptParams))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlDsaSizeofSignatureFromParams(symCryptParams, &signatureSize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(privateSeed->t.size == MLDSA_PRIVATE_KEY_SEED_SIZE);
    pAssert_RC(signatureSize <= sizeof(signatureOut->t.buffer));

    scError = Sc_MldsaBuildKey(symCryptParams,
                               privateSeed->t.buffer,
                               privateSeed->t.size,
                               SYMCRYPT_MLDSAKEY_FORMAT_PRIVATE_SEED,
                               &privateKey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    if(entropy != NULL)
    {
        // The caller has provided the signing randomness. This is only used for
        // testing against known-answer test vectors.
        scError = SymCryptMlDsaSignEx(privateKey,
                                      mu->buffer,
                                      mu->size,
                                      NULL,
                                      0,
                                      NULL,
                                      0,
                                      entropy->buffer,
                                      entropy->size,
                                      SYMCRYPT_FLAG_MLDSA_EXTERNALMU,
                                      signatureOut->b.buffer,
                                      signatureSize);
    }
    else
    {
        scError = SymCryptExternalMuMlDsaSign(privateKey,
                                              mu->buffer,
                                              mu->size,
                                              0,
                                              signatureOut->b.buffer,
                                              signatureSize);
    }
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        if(scError == SYMCRYPT_EXTERNAL_FAILURE)
        {
            ERROR_EXIT(_plat__InFailureMode() ? TPM_RC_FAILURE : TPM_RC_NO_RESULT);
        }

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    signatureOut->t.size = (UINT16)signatureSize;

Exit:
    Sc_MldsaReleaseKey(&privateKey);
    return retVal;
}

//*** CryptoMldsa_SignMu()
// Sign a precomputed ML-DSA message representative.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature was created
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_VALUE      mu has the wrong size
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_NO_RESULT  rejection sampling exhausted its iteration limit
//      TPM_RC_FAILURE    internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_SignMu(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA*  publicKey,     // IN: The public key
    TPM2B_PRIVATE_KEY_MLDSA* privateSeed,   // IN: The private key (seed)
    TPM2B*                   mu,            // IN: The message representative
    TPM2B_SIGNATURE_MLDSA*   signatureOut   // OUT: The created signature
)
{
    UNUSED_PARAMETER(publicKey);

    TPM_DO_SELF_TEST(TPM_ALG_MLDSA);

    return CryptoMldsa_Internal_SignMuCore(
        parameterSet, privateSeed, mu, NULL, signatureOut);
}

//*** CryptoMldsa_Internal_SequenceStart()
// Initialize the running mu state with the ML-DSA domain-separation prefix.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  sequence initialization succeeded
//      TPM_RC_PARMS    parameter set is not supported
//      TPM_RC_SIZE     context is too large
//      TPM_RC_FAILURE  internal error occurred
//
static TPM_RC CryptoMldsa_Internal_SequenceStart(
    TPMI_MLDSA_PARMS                  parameterSet,
    TPM2B_PUBLIC_KEY_MLDSA*           publicKey,
    TPM2B*                            context,
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* sequence)
{
    TPM_RC                   retVal  = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR           scError = SYMCRYPT_NO_ERROR;
    UINT8                    tr[MLDSA_MU_SIZE];
    UINT8                    prefix[2];
    SIZE_T                   publicKeySize;
    SYMCRYPT_MLDSA_PARAMS    symCryptParams;
    PSYMCRYPT_SHAKE256_STATE shakeState;

    pAssert_RC(publicKey != NULL && sequence != NULL);

    if(sequence->started)
    {
        return TPM_RC_FAILURE;
    }

    if(!Sc_MldsaGetParameters(parameterSet, &symCryptParams))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlDsaSizeofKeyFormatFromParams(
        symCryptParams, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, &publicKeySize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(publicKey->t.size == publicKeySize);

    if(context != NULL && context->size > MLDSA_CTX_MAX_SIZE)
    {
        ERROR_EXIT(TPM_RC_SIZE);
    }

    shakeState = &sequence->shake256state;
    SymCryptShake256Init(shakeState);

    // FIPS 204, Algorithm 2, line 10:
    // M' <- BytesToBits(IntegerToBytes(0, 1) || IntegerToBytes(|ctx|, 1) || ctx) || M
    // Algorithm 7, line 6:
    // mu <- H(BytesToBits(tr) || M', 64)
    // Combining these, mu is H(tr || 0 || |ctx| || ctx || M).
    SymCryptShake256(publicKey->b.buffer, publicKey->b.size, tr, sizeof(tr));

    prefix[0] = 0x00;
    prefix[1] = (UINT8)(context != NULL ? context->size : 0);
    SymCryptShake256Append(shakeState, tr, sizeof(tr));
    SymCryptShake256Append(shakeState, prefix, sizeof(prefix));
    if(context != NULL)
    {
        SymCryptShake256Append(shakeState, context->buffer, context->size);
    }
    sequence->started = TRUE;

Exit:
    return retVal;
}

// ============================================================================
// Signing sequence
// ============================================================================

//*** CryptoMldsa_SignSequenceInit()
// Initialize a new ML-DSA signing sequence.
//
LIB_EXPORT CRYPTO_MLDSA_SIGN_SEQUENCE_STATE CryptoMldsa_SignSequenceInit(void)
{
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE result = {0};
    return result;
}

//*** CryptoMldsa_SignSequenceExport()
// Export existing ML-DSA signing state to a serialized blob.
//
LIB_EXPORT void CryptoMldsa_SignSequenceExport(
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* toExport,  // IN: The sequence
    CRYPTO_MLDSA_EXPORTED_SIGN_SEQUENCE_STATE*
        exported  //  OUT: The serialized sequence
)
{
    pAssert_VOID_OK(toExport != NULL && exported != NULL);

    if(!toExport->started)
    {
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }

    SymCryptShake256StateExport(&toExport->shake256state, exported->blob);
}

//*** CryptoMldsa_SignSequenceImport()
// Restore a previously exported SHAKE-256 signing state.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  state import succeeded
//      TPM_RC_FAILURE  state import failed
//
LIB_EXPORT TPM_RC CryptoMldsa_SignSequenceImport(
    CRYPTO_MLDSA_EXPORTED_SIGN_SEQUENCE_STATE*
                                      toImport,  // IN: The serialized sequence
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* imported   //  OUT: The sequence
)
{
    pAssert_RC(toImport != NULL && imported != NULL);

    if(SymCryptShake256StateImport(&imported->shake256state, toImport->blob)
       != SYMCRYPT_NO_ERROR)
    {
        imported->started = FALSE;
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }
    imported->started = TRUE;

    return TPM_RC_SUCCESS;
}

//*** CryptoMldsa_SignSequenceFree()
// Release any resources associated with a signing sequence.
//
LIB_EXPORT void CryptoMldsa_SignSequenceFree(
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* context  // IN: The sequence to free
)
{
    pAssert_VOID_OK(context != NULL);
    SymCryptWipeKnownSize(context, sizeof(*context));
}

//*** CryptoMldsa_SignSequenceStart()
// Initialize a new ML-DSA signing sequence with the public key and optional context.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  sequence initialization succeeded
//      TPM_RC_PARMS    parameter set is not supported
//      TPM_RC_SIZE     context is too large
//      TPM_RC_FAILURE  internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_SignSequenceStart(
    TPMI_MLDSA_PARMS                  parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA*           publicKey,     // IN: The public key
    TPM2B_PRIVATE_KEY_MLDSA*          privateSeed,   // IN: The private key (seed)
    TPM2B*                            context,       // IN: The context (may be empty)
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* sequence  // IN/OUT: The ML-DSA signing sequence
)
{
    UNUSED_PARAMETER(privateSeed);

    TPM_DO_SELF_TEST(TPM_ALG_MLDSA);

    pAssert_RC(publicKey != NULL && sequence != NULL);

    return CryptoMldsa_Internal_SequenceStart(
        parameterSet, publicKey, context, sequence);
}

//*** CryptoMldsa_SignSequenceUpdate()
// Absorb a message chunk into the running mu state.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  message chunk was absorbed
//      TPM_RC_FAILURE  sequence is not started
//
LIB_EXPORT TPM_RC CryptoMldsa_SignSequenceUpdate(
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE*
           sequence,  // IN/OUT: The ML-DSA signing sequence to update
    TPM2B* data       // IN: Data to add
)
{
    pAssert_RC(sequence != NULL && data != NULL);

    if(!sequence->started)
    {
        return TPM_RC_FAILURE;
    }

    SymCryptShake256Append(&sequence->shake256state, data->buffer, data->size);
    return TPM_RC_SUCCESS;
}

//*** CryptoMldsa_SignSequenceComplete()
//
// The sequence needs to have been initialized with CryptoMldsa_SignSequenceInit,
// started with CryptoMldsa_SignSequenceStart, and any message data supplied through
// CryptoMldsa_SignSequenceUpdate.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature was created
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_NO_RESULT  rejection sampling exhausted its iteration limit
//      TPM_RC_FAILURE    internal error occurred
//
// Remarks:
// - TPM2_SignSequenceComplete and TPM2_SignDigest require TPM_RC_NO_RESULT for
//   ML-DSA rejection sampling.
// - The sequence is consumed by this call. TPM2_SignSequenceComplete evicts the
//   sequence object whether or not a signature is produced.
//
LIB_EXPORT TPM_RC CryptoMldsa_SignSequenceComplete(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA*  publicKey,     // IN: The public key
    TPM2B_PRIVATE_KEY_MLDSA* privateSeed,   // IN: The private key (seed)
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE*
                sequence,  // IN/OUT: The ML-DSA signing sequence to complete
    RAND_STATE* rand,      // IN: Must be NULL
    TPM2B_SIGNATURE_MLDSA* signatureOut  // OUT: The created signature
)
{
    TPM_RC       retVal = TPM_RC_SUCCESS;
    TPM2B_DIGEST mu     = {0};

    pAssert_RC(sequence != NULL);

    if(!sequence->started)
    {
        return TPM_RC_FAILURE;
    }

    // SymCryptShake256Result resets the state it reads, consuming the sequence.
    SymCryptShake256Result(&sequence->shake256state, &mu.b.buffer[0]);
    sequence->started = FALSE;
    mu.b.size         = MLDSA_MU_SIZE;

    if(rand != NULL)
    {
        retVal = TPM_RC_FAILURE;
    }
    else
    {
        retVal = CryptoMldsa_SignMu(
            parameterSet, publicKey, privateSeed, &mu.b, signatureOut);
    }

    SymCryptWipeKnownSize(&mu, sizeof(mu));
    return retVal;
}

//*** CryptoMldsa_Internal_SignMuDerandomized()
// Sign a precomputed mu with caller-supplied signing randomness, so signatures
// can be checked against known-answer test vectors. Test-only.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature was created
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_VALUE      mu has the wrong size
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_NO_RESULT  rejection sampling exhausted its iteration limit
//      TPM_RC_FAILURE    internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_Internal_SignMuDerandomized(
    TPMI_MLDSA_PARMS         parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA*  publicKey,     // IN: The public key
    TPM2B_PRIVATE_KEY_MLDSA* privateSeed,   // IN: The private key (seed)
    TPM2B*                   entropy,       // IN: Entropy to use for signing
    TPM2B*                   mu,            // IN: The mu value to sign
    TPM2B_SIGNATURE_MLDSA*   signatureOut   // OUT: The created signature
)
{
    UNUSED_PARAMETER(publicKey);

    pAssert_RC(entropy != NULL);
    pAssert_RC(entropy->size == SYMCRYPT_MLDSA_SIGNING_RANDOM_SIZE);

    return CryptoMldsa_Internal_SignMuCore(
        parameterSet, privateSeed, mu, entropy, signatureOut);
}

//*** CryptoMldsa_Internal_GetSignSequenceMu()
// Test-only: extract the running message representative (mu) from a signing sequence.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  message representative was extracted
//      TPM_RC_FAILURE  sequence is not started
//
LIB_EXPORT TPM_RC CryptoMldsa_Internal_GetSignSequenceMu(
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE* state,  // IN: The sign sequence state
    TPM2B_DIGEST*                     mu      // OUT: The mu value
)
{
    SYMCRYPT_SHAKE256_STATE local;

    pAssert_RC(state != NULL && mu != NULL);

    if(!state->started)
    {
        return TPM_RC_FAILURE;
    }

    SymCryptShake256StateCopy(&state->shake256state, &local);
    SymCryptShake256Extract(&local, mu->b.buffer, MLDSA_MU_SIZE, TRUE);
    mu->b.size = MLDSA_MU_SIZE;
    SymCryptWipeKnownSize(&local, sizeof(local));
    return TPM_RC_SUCCESS;
}

// ============================================================================
// Verification sequence
// ============================================================================

//*** CryptoMldsa_VerifySequenceInit()
// Initialize a new ML-DSA verification sequence.
LIB_EXPORT CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE CryptoMldsa_VerifySequenceInit(void)
{
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE result = {0};
    return result;
}

//*** CryptoMldsa_VerifySequenceFree()
// Release any resources associated with a verification sequence.
LIB_EXPORT void CryptoMldsa_VerifySequenceFree(
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE* context  // IN: The sequence to free
)
{
    pAssert_VOID_OK(context != NULL);
    SymCryptWipeKnownSize(context, sizeof(*context));
}

//*** CryptoMldsa_VerifySequenceExport()
// Export existing ML-DSA verification state to a serialized blob.
LIB_EXPORT void CryptoMldsa_VerifySequenceExport(
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE* toExport,  // IN: The sequence
    CRYPTO_MLDSA_EXPORTED_VERIFY_SEQUENCE_STATE*
        exported  // OUT: The serialized sequence
)
{
    pAssert_VOID_OK(toExport != NULL && exported != NULL);

    if(!toExport->started)
    {
        FAIL_VOID(FATAL_ERROR_INTERNAL);
    }

    SymCryptShake256StateExport(&toExport->shake256state, exported->blob);
}

//*** CryptoMldsa_VerifySequenceImport()
// Restore a previously exported SHAKE-256 verification state.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  state import succeeded
//      TPM_RC_FAILURE  SymCrypt blob failed validation
//
LIB_EXPORT TPM_RC CryptoMldsa_VerifySequenceImport(
    CRYPTO_MLDSA_EXPORTED_VERIFY_SEQUENCE_STATE*
        toImport,  // IN: The serialized sequence
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE*
        imported  // OUT: The sequence, ready to continue using
)
{
    pAssert_RC(toImport != NULL && imported != NULL);

    if(SymCryptShake256StateImport(&imported->shake256state, toImport->blob)
       != SYMCRYPT_NO_ERROR)
    {
        imported->started = FALSE;
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }
    imported->started = TRUE;

    return TPM_RC_SUCCESS;
}

//*** CryptoMldsa_VerifySequenceStart()
// Initialize the running mu state with the ML-DSA domain-separation prefix.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  sequence initialization succeeded
//      TPM_RC_PARMS    parameter set is not supported
//      TPM_RC_SIZE     context is too large
//      TPM_RC_FAILURE  internal error occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_VerifySequenceStart(
    TPMI_MLDSA_PARMS        parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA* publicKey,     // IN: The public key
    TPM2B*                  context,       // IN: The context (may be empty)
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE*
        sequence  // IN/OUT: The ML-DSA verification sequence to update
)
{
    TPM_DO_SELF_TEST(TPM_ALG_MLDSA);

    pAssert_RC(publicKey != NULL && sequence != NULL);

    return CryptoMldsa_Internal_SequenceStart(
        parameterSet, publicKey, context, sequence);
}

//*** CryptoMldsa_VerifySequenceUpdate()
// Absorb a message chunk into the running verification mu state.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  message chunk was absorbed
//      TPM_RC_FAILURE  sequence is not started
//
LIB_EXPORT TPM_RC CryptoMldsa_VerifySequenceUpdate(
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE*
           sequence,  // IN/OUT: The ML-DSA verification sequence to update
    TPM2B* data       // IN: Data to add
)
{
    pAssert_RC(sequence != NULL && data != NULL);

    if(!sequence->started)
    {
        return TPM_RC_FAILURE;
    }

    SymCryptShake256Append(&sequence->shake256state, data->buffer, data->size);
    return TPM_RC_SUCCESS;
}

//*** CryptoMldsa_Internal_VerifyMu()
//
// Used in gtests and also in CryptoMldsa_VerifySequenceComplete() to verify
// a signature against a mu value.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature is valid
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_SIGNATURE  signature is invalid
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_FAILURE    internal failure occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_Internal_VerifyMu(
    TPMI_MLDSA_PARMS        parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA* publicKey,     // IN: The public key
    TPM2B*                  mu,            // IN: The mu value to verify
    TPM2B_SIGNATURE_MLDSA*  signature      // IN: The signature to test
)
{
    TPM_RC                retVal          = TPM_RC_SUCCESS;
    SYMCRYPT_ERROR        scError         = SYMCRYPT_NO_ERROR;
    PSYMCRYPT_MLDSAKEY    verificationKey = NULL;
    SIZE_T                publicKeySize;
    SYMCRYPT_MLDSA_PARAMS symCryptParams;

    pAssert_RC(publicKey != NULL && mu != NULL && signature != NULL);

    if(!Sc_MldsaGetParameters(parameterSet, &symCryptParams))
    {
        ERROR_EXIT(TPM_RC_PARMS);
    }

    scError = SymCryptMlDsaSizeofKeyFormatFromParams(
        symCryptParams, SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY, &publicKeySize);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    pAssert_RC(mu->size == MLDSA_MU_SIZE);
    pAssert_RC(publicKey->t.size == publicKeySize);

    scError = Sc_MldsaBuildKey(symCryptParams,
                               publicKey->t.buffer,
                               publicKey->t.size,
                               SYMCRYPT_MLDSAKEY_FORMAT_PUBLIC_KEY,
                               &verificationKey);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // The parameter set and public-key size were already validated.
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    scError = SymCryptExternalMuMlDsaVerify(verificationKey,
                                            mu->buffer,
                                            mu->size,
                                            signature->b.buffer,
                                            signature->t.size,
                                            0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE)
            ERROR_EXIT(TPM_RC_SIGNATURE);

        if(scError == SYMCRYPT_INVALID_ARGUMENT || scError == SYMCRYPT_WRONG_DATA_SIZE
           || scError == SYMCRYPT_EXTERNAL_FAILURE)
        {
            ERROR_EXIT(TPM_RC_SIGNATURE);
        }

        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

Exit:
    Sc_MldsaReleaseKey(&verificationKey);
    return retVal;
}

//*** CryptoMldsa_VerifyMu()
// Verify a signature over a precomputed ML-DSA message representative.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature is valid
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_VALUE      mu has the wrong size
//      TPM_RC_SIGNATURE  signature is invalid
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_FAILURE    internal failure occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_VerifyMu(
    TPMI_MLDSA_PARMS        parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA* publicKey,     // IN: The public key
    TPM2B*                  mu,            // IN: The message representative
    TPM2B_SIGNATURE_MLDSA*  signature      // IN: The signature to verify
)
{
    TPM_DO_SELF_TEST(TPM_ALG_MLDSA);

    pAssert_RC(publicKey != NULL && mu != NULL && signature != NULL);

    if(mu->size != MLDSA_MU_SIZE)
    {
        return TPM_RC_VALUE;
    }

    return CryptoMldsa_Internal_VerifyMu(parameterSet, publicKey, mu, signature);
}

//*** CryptoMldsa_VerifySequenceComplete()
// Finalize the running mu and verify a signature against it.
// Clear the sequence on success and preserve it on failure.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS    signature is valid
//      TPM_RC_PARMS      parameter set is not supported
//      TPM_RC_SIGNATURE  signature is invalid
//      TPM_RC_MEMORY     allocation failed
//      TPM_RC_FAILURE    internal failure occurred
//
LIB_EXPORT TPM_RC CryptoMldsa_VerifySequenceComplete(
    TPMI_MLDSA_PARMS        parameterSet,  // IN: The parameter set
    TPM2B_PUBLIC_KEY_MLDSA* publicKey,     // IN: The public key
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE*
        sequence,  // IN/OUT: The ML-DSA verification sequence to complete
    TPM2B_SIGNATURE_MLDSA* signature  // IN: The signature to validate
)
{
    TPM_RC                  retVal = TPM_RC_SUCCESS;
    SYMCRYPT_SHAKE256_STATE local;
    TPM2B_DIGEST            mu = {0};

    pAssert_RC(sequence != NULL && publicKey != NULL && signature != NULL);

    if(!sequence->started)
    {
        return TPM_RC_FAILURE;
    }

    // Finalize a copy to preserve the original state on failure.
    SymCryptShake256StateCopy(&sequence->shake256state, &local);
    SymCryptShake256Result(&local, mu.b.buffer);
    mu.b.size = MLDSA_MU_SIZE;

    retVal = CryptoMldsa_Internal_VerifyMu(parameterSet, publicKey, &mu.b, signature);

    if(retVal == TPM_RC_SUCCESS)
    {
        CryptoMldsa_VerifySequenceFree(sequence);
    }

    SymCryptWipeKnownSize(&local, sizeof(local));
    SymCryptWipeKnownSize(&mu, sizeof(mu));
    return retVal;
}

//*** CryptoMldsa_Internal_GetVerifySequenceMu()
// Test-only: extract the running message representative from a verification sequence.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  message representative was extracted
//      TPM_RC_FAILURE  sequence is not started
//
LIB_EXPORT TPM_RC CryptoMldsa_Internal_GetVerifySequenceMu(
    CRYPTO_MLDSA_VERIFY_SEQUENCE_STATE* state,  // IN: The verify sequence state
    TPM2B_DIGEST* mu  // OUT: The mu value (message representative)
)
{
    SYMCRYPT_SHAKE256_STATE local;

    pAssert_RC(state != NULL && mu != NULL);

    if(!state->started)
    {
        return TPM_RC_FAILURE;
    }

    SymCryptShake256StateCopy(&state->shake256state, &local);
    SymCryptShake256Extract(&local, mu->b.buffer, MLDSA_MU_SIZE, TRUE);
    mu->b.size = MLDSA_MU_SIZE;
    SymCryptWipeKnownSize(&local, sizeof(local));
    return TPM_RC_SUCCESS;
}

#endif  // ALG_MLDSA
