// SymCrypt-backed implementation of the CryptoRsa_* surface declared in
// CryptoRsa_Interface.h. Each public entry point builds a transient
// PSYMCRYPT_RSAKEY from the TPM object, delegates the primitive to SymCrypt,
// and maps the SymCrypt error back to a TPM_RC.
//
// Public entry points (LIB_EXPORT):
//   Library lifecycle:
//     CryptoRsa_LibInit, CryptoRsa_LibStartup, CryptoRsa_LibSimulationEnd
//   Encrypt / decrypt:
//     CryptoRsa_Encrypt, CryptoRsa_Decrypt
//   Sign / verify:
//     CryptoRsa_Sign, CryptoRsa_ValidateSignature, CryptoRsa_GetPssSaltSize
//   Key generation / loading:
//     CryptoRsa_GenerateKey, CryptoRsa_LoadPrivateExponent

#include "Tpm.h"
#include <CryptoRsa_Interface.h>
#include <CryptoHash_Interface.h>
#include <SymCrypt/TpmToSymCrypt.h>
#include <SymCrypt/SymCryptRsaKey.h>

#if ALG_RSA

// ============================================================================
// Internal helpers
// ============================================================================

//*** Sc_IsRsaEncDecScheme()
// Test whether the encrypt and decrypt paths accept a scheme: RSAES, OAEP, or
// the raw NULL scheme.
//  Return Type: BOOL
//      TRUE(1)         the scheme is supported
//      FALSE(0)        the scheme is not supported
static BOOL Sc_IsRsaEncDecScheme(TPM_ALG_ID scheme)
{
    return scheme == TPM_ALG_NULL || scheme == TPM_ALG_RSAES
           || scheme == TPM_ALG_OAEP;
}

//*** Sc_GetHashOidList()
// Map a TPM hash id to SymCrypt's prebuilt PKCS1 DigestInfo OID list. Each list
// carries both DigestInfo encodings: the OID with an explicit ASN.1 NULL and the
// bare OID.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  the list was returned
//      TPM_RC_SCHEME   the hash has no SymCrypt OID list
static TPM_RC Sc_GetHashOidList(
    TPM_ALG_ID hashAlg, PCSYMCRYPT_OID* oid, SIZE_T* count)
{
    SYMCRYPT_OID_LIST_ID id;
    switch(hashAlg)
    {
#  if ALG_SHA1
        case TPM_ALG_SHA1:
            id = SYMCRYPT_OID_LIST_ID_SHA1;
            break;
#  endif
#  if ALG_SHA256
        case TPM_ALG_SHA256:
            id = SYMCRYPT_OID_LIST_ID_SHA256;
            break;
#  endif
#  if ALG_SHA384
        case TPM_ALG_SHA384:
            id = SYMCRYPT_OID_LIST_ID_SHA384;
            break;
#  endif
#  if ALG_SHA512
        case TPM_ALG_SHA512:
            id = SYMCRYPT_OID_LIST_ID_SHA512;
            break;
#  endif
        default:
            return TPM_RC_SCHEME;
    }

    *oid = SymCryptGetOidList(id, count);
    return (*oid == NULL) ? TPM_RC_SCHEME : TPM_RC_SUCCESS;
}

// ============================================================================
// Library lifecycle
// ============================================================================

//*** CryptoRsa_LibInit()
// One-time process initialization for the RSA library. Initializes SymCrypt.
//  Return Type: BOOL
//      TRUE(1)         initialization succeeded
LIB_EXPORT BOOL CryptoRsa_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

//*** CryptoRsa_LibStartup()
// Per-TPM2_Startup initialization for the RSA library. There is no state to
// reset.
//  Return Type: BOOL
//      TRUE(1)         startup succeeded
LIB_EXPORT BOOL CryptoRsa_LibStartup(void)
{
    return TRUE;
}

//*** CryptoRsa_LibSimulationEnd()
// Simulation-only teardown hook for the RSA library. There is nothing to
// release.
LIB_EXPORT void CryptoRsa_LibSimulationEnd(void)
{
}

//*** CryptoRsa_GetPssSaltSize()
// Compute the largest PSS salt that fits, capped at the digest length per the
// TPM convention. SymCrypt's PSS sign and verify take this as an explicit
// input.
//  Return Type: INT16
//      the salt size in bytes, or 0 when no salt fits
LIB_EXPORT INT16 CryptoRsa_GetPssSaltSize(INT16 hashSize, INT16 outSize)
{
    // RSA and hash sizes are nonnegative and fit in INT16.
    pAssert(hashSize >= 0 && outSize >= 0);

    INT32 saltSize = (INT32)outSize - hashSize - 2;
    if(saltSize > hashSize)
    {
        saltSize = hashSize;
    }
    return (INT16)(saltSize > 0 ? saltSize : 0);
}

// ============================================================================
// Encrypt / decrypt
// ============================================================================

//*** CryptoRsa_Encrypt()
// Public-key encrypt of 'dIn' into 'cOut' under the padding selected by
// 'scheme'. TPM_ALG_NULL is raw RSAEP with no padding scheme, TPM_ALG_RSAES is
// PKCS1 v1.5, and TPM_ALG_OAEP is OAEP with the scheme hash and optional label.
//
// Parameters:
//   - cOut   ciphertext. Its size field is set to the modulus size.
//   - dIn    message. Max size depends on 'scheme'.
//   - key    public key used for encryption.
//   - scheme selects the padding and, for OAEP, the hash.
//   - label  optional OAEP label.
//   - rand   unused by this operation.
//
//  Return Type: TPM_RC
//   -  TPM_RC_SUCCESS  encryption succeeded
//   -  TPM_RC_SCHEME   'scheme' is not a supported padding scheme, or the OAEP
//                      hash is not supported
//   -  TPM_RC_VALUE    the message does not fit the modulus under 'scheme'
//   -  TPM_RC_MEMORY   allocation failed
//   -  TPM_RC_FAILURE  an internal operation failed
//
LIB_EXPORT TPM_RC CryptoRsa_Encrypt(
    TPM2B_PUBLIC_KEY_RSA* cOut,    // OUT: the encrypted data
    TPM2B*                dIn,     // IN: the data to encrypt
    OBJECT*               key,     // IN: the key used for encryption
    TPMT_RSA_DECRYPT*     scheme,  // IN: the type of padding and hash
    const TPM2B*          label,   // IN: in case it is needed
    RAND_STATE*           rand     // IN: unused by this operation
)
{
    TPM_RC           retVal   = TPM_RC_SUCCESS;
    PSYMCRYPT_RSAKEY pk       = NULL;
    SIZE_T           cbResult = 0;
    UINT16           modSize;
    SYMCRYPT_ERROR   scError = SYMCRYPT_NO_ERROR;

    NOT_REFERENCED(rand);
    pAssert_RC(cOut != NULL && dIn != NULL && key != NULL && scheme != NULL);

    modSize = key->publicArea.unique.rsa.t.size;
    pAssert_RC(modSize > 0 && modSize <= sizeof(cOut->t.buffer));

    if(!Sc_IsRsaEncDecScheme(scheme->scheme))
    {
        ERROR_EXIT(TPM_RC_SCHEME);
    }

    TPM_DO_SELF_TEST(scheme->scheme);

    // The public exponent was validated when the key was loaded
    // (TPM2_Load / TPM2_LoadExternal / TPM2_Import).
    UINT64 publicExponent = key->publicArea.parameters.rsaDetail.exponent;
    // (0 means default).
    if(publicExponent == 0)
        publicExponent = RSA_DEFAULT_PUBLIC_EXPONENT;

    scError = Sc_RsaBuildPublicKey(
        key->publicArea.unique.rsa.t.buffer, modSize, publicExponent, &pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {

        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);
        // The public modulus and exponent were validated when the key was
        // loaded (TPM2_LoadExternal), so building the key from them should
        // not fail with a parameter error.

        // SYMCRYPT_BUFFER_TOO_SMALL
        // SYMCRYPT_INVALID_ARGUMENT
        // SYMCRYPT_WRONG_KEY_SIZE
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    switch(scheme->scheme)
    {
        case TPM_ALG_NULL:
        {
            // Strip leading zero bytes above the modulus width and reject
            // nonzero excess bytes.
            PCBYTE dStart = dIn->buffer;
            UINT16 dSize  = dIn->size;
            while(dSize > modSize)
            {
                if(*dStart != 0)
                {
                    ERROR_EXIT(TPM_RC_VALUE);
                }
                dStart++;
                dSize--;
            }

            // MSB_FIRST loads dStart[0..dSize) as a big-endian number, so an input
            // shorter than modSize is zero-extended internally. No padding is needed.
            scError = SymCryptRsaRawEncrypt(pk,
                                            dStart,
                                            dSize,
                                            SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                            0,
                                            cOut->t.buffer,
                                            modSize);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                // The raw input is numerically at least the public modulus.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);

                // SymCrypt could not allocate raw-RSA scratch space.
                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL (cbDst equals modSize, so this is unreachable)
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
        }
        break;
        case TPM_ALG_RSAES:
        {
            scError = SymCryptRsaPkcs1Encrypt(pk,
                                              dIn->buffer,
                                              dIn->size,
                                              0,
                                              SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                              cOut->t.buffer,
                                              modSize,
                                              &cbResult);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                // SymCrypt could not fit PKCS1 v1.5 encryption padding.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);

                // SymCrypt could not allocate PKCS1 scratch space.
                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL (cbDst equals modSize, so this is unreachable)
                // SYMCRYPT_NOT_IMPLEMENTED
                // SYMCRYPT_EXTERNAL_FAILURE
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
        }
        break;
        case TPM_ALG_OAEP:
        {
            PCSYMCRYPT_HASH hashAlgorithm =
                Sc_HashFromTpm(scheme->details.oaep.hashAlg);
            if(hashAlgorithm == NULL)
            {
                ERROR_EXIT(TPM_RC_SCHEME);
            }

            PCBYTE pbLabel = (label != NULL) ? label->buffer : NULL;
            SIZE_T cbLabel = (label != NULL) ? label->size : 0;

            scError        = SymCryptRsaOaepEncrypt(pk,
                                             dIn->buffer,
                                             dIn->size,
                                             hashAlgorithm,
                                             pbLabel,
                                             cbLabel,
                                             0,
                                             SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                             cOut->t.buffer,
                                             modSize,
                                             &cbResult);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                // TPM2_RSA_Encrypt (if qualified), TPM2_Duplicate, TPM2_Rewrap, and
                // TPM2_MakeCredential use this OAEP path.
                // OAEP requires 2 * hash-size + 2 bytes of overhead.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);

                // SymCrypt could not allocate OAEP scratch space.
                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL (cbDst equals modSize, so this is unreachable)
                // SYMCRYPT_NOT_IMPLEMENTED
                // SYMCRYPT_EXTERNAL_FAILURE
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
        }
        break;
        default:
            pAssert(FALSE);
            ERROR_EXIT(TPM_RC_SCHEME);
            break;
    }

    // RSA ciphertext is always the modulus width, so cbResult (set by the
    // padded encrypt calls) always equals modSize.
    cOut->t.size = modSize;
Exit:
    Sc_RsaReleaseKey(&pk);
    return retVal;
}

//*** CryptoRsa_Decrypt()
// Private-key decrypt of 'cIn' into 'dOut' under the padding selected by
// 'scheme'. TPM_ALG_NULL is raw RSADP with the result left-padded to the
// modulus size, TPM_ALG_RSAES is PKCS1 v1.5, and TPM_ALG_OAEP is OAEP with the
// scheme hash and optional label.
//
// Parameters:
//   - dOut   decrypted output. Its size field is set to the recovered length.
//   - cIn    ciphertext. Its size must equal the modulus size exactly.
//   - key    private key used for decryption.
//   - scheme selects the padding and, for OAEP, the hash.
//   - label  optional OAEP label.
//
//  Return Type: TPM_RC
//   -  TPM_RC_SUCCESS  decryption succeeded
//   -  TPM_RC_SCHEME   'scheme' is not a supported padding scheme, or the OAEP
//                      hash is not supported
//   -  TPM_RC_SIZE     'cIn' is not the size of the public modulus
//   -  TPM_RC_VALUE    the ciphertext is out of range, the output buffer is too
//                      small, or a padded-scheme decrypt failed
//   -  TPM_RC_MEMORY   allocation failed
//   -  TPM_RC_FAILURE  an internal operation failed
//
// Remarks:
//  - TPM2_Rewrap always returns (TPM_RC_VALUE + RC_Rewrap_inSymSeed) from
//    CryptoRsa_Decrypt failure path.
//
LIB_EXPORT TPM_RC CryptoRsa_Decrypt(
    TPM2B*            dOut,    // OUT: the decrypted data
    TPM2B*            cIn,     // IN: the data to decrypt
    OBJECT*           key,     // IN: the key to use for decryption
    TPMT_RSA_DECRYPT* scheme,  // IN: the padding scheme
    const TPM2B*      label    // IN: in case it is needed for the scheme
)
{
    TPM_RC           retVal   = TPM_RC_SUCCESS;
    PSYMCRYPT_RSAKEY pk       = NULL;
    SIZE_T           cbResult = 0;
    UINT16           modSize;
    UINT16           outCapacity;
    SYMCRYPT_ERROR   scError = SYMCRYPT_NO_ERROR;

    pAssert_RC(cIn != NULL && dOut != NULL && key != NULL && scheme != NULL);

    modSize     = key->publicArea.unique.rsa.t.size;
    outCapacity = dOut->size;
    pAssert_RC(modSize > 0 && modSize <= MAX_RSA_KEY_BYTES);

    if(cIn->size != modSize)
    {
        ERROR_EXIT(TPM_RC_SIZE);
    }

    if(!Sc_IsRsaEncDecScheme(scheme->scheme))
    {
        ERROR_EXIT(TPM_RC_SCHEME);
    }

    TPM_DO_SELF_TEST(scheme->scheme);

    UINT64 publicExponent = key->publicArea.parameters.rsaDetail.exponent;
    // (0 means default).
    if(publicExponent == 0)
        publicExponent = RSA_DEFAULT_PUBLIC_EXPONENT;

    scError = Sc_RsaBuildPrivateKey(key->publicArea.unique.rsa.t.buffer,
                                    modSize,
                                    publicExponent,
                                    key->sensitive.sensitive.rsa.t.buffer,
                                    key->sensitive.sensitive.rsa.t.size,
                                    &pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // N and P were validated when the 'key' object was loaded via
        // ObjectLoad() which already calls CryptoRsa_LoadPrivateExponent()
        // Also, TPM2_Import uses TPM_RC_BINDING to check key binding assert.
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_BUFFER_TOO_SMALL
        // SYMCRYPT_NOT_IMPLEMENTED
        // SYMCRYPT_HARDWARE_FAILURE
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    switch(scheme->scheme)
    {
        case TPM_ALG_NULL:
        {
            scError = SymCryptRsaRawDecrypt(pk,
                                            cIn->buffer,
                                            cIn->size,
                                            SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                            0,
                                            dOut->buffer,
                                            modSize);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                // TPM2_RSA_Decrypt requires TPM_RC_VALUE when ciphertext c >= N
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);

                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                //SYMCRYPT_BUFFER_TOO_SMALL should not happen.
                ERROR_EXIT(TPM_RC_FAILURE);
            }
            dOut->size = modSize;
        }
        break;
        case TPM_ALG_RSAES:
        {
            scError = SymCryptRsaPkcs1Decrypt(pk,
                                              cIn->buffer,
                                              cIn->size,
                                              SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                              0,
                                              dOut->buffer,
                                              outCapacity,
                                              &cbResult);
            if(scError != SYMCRYPT_NO_ERROR)
            {

                // TPM2_RSA_Decrypt requires TPM_RC_VALUE when c is out of
                // range or the RSAES padding is invalid.
                if(scError == SYMCRYPT_INVALID_ARGUMENT
                   || scError == SYMCRYPT_BUFFER_TOO_SMALL)
                    ERROR_EXIT(TPM_RC_VALUE);

                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_HARDWARE_FAILURE
                // SYMCRYPT_NOT_IMPLEMENTED
                ERROR_EXIT(TPM_RC_FAILURE);
            }
            dOut->size = (UINT16)cbResult;
        }
        break;
        case TPM_ALG_OAEP:
        {
            PCSYMCRYPT_HASH hashAlgorithm =
                Sc_HashFromTpm(scheme->details.oaep.hashAlg);
            if(hashAlgorithm == NULL)
            {
                ERROR_EXIT(TPM_RC_SCHEME);
            }

            PCBYTE pbLabel = (label != NULL) ? label->buffer : NULL;
            SIZE_T cbLabel = (label != NULL) ? label->size : 0;

            scError        = SymCryptRsaOaepDecrypt(pk,
                                             cIn->buffer,
                                             cIn->size,
                                             SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                             hashAlgorithm,
                                             pbLabel,
                                             cbLabel,
                                             0,
                                             dOut->buffer,
                                             outCapacity,
                                             &cbResult);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                // TPM2_ActivateCredential requires TPM_RC_VALUE when the
                // 'oldParent' secret is invalid.
                // TPM2_StartAuthSession requires it when 'encryptedSecret'
                // is greater than the public modulus.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);

                // recovered plaintext exceeded dOut's caller-defined capacity.
                if(scError == SYMCRYPT_BUFFER_TOO_SMALL)
                    ERROR_EXIT(TPM_RC_VALUE);

                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_HARDWARE_FAILURE
                // SYMCRYPT_NOT_IMPLEMENTED
                ERROR_EXIT(TPM_RC_FAILURE);
            }
            dOut->size = (UINT16)cbResult;
        }
        break;
        default:
            pAssert(FALSE);
            ERROR_EXIT(TPM_RC_SCHEME);
    }
Exit:
    Sc_RsaReleaseKey(&pk);
    return retVal;
}

// ============================================================================
// Sign / verify
// ============================================================================

//*** CryptoRsa_Sign()
// Sign the digest 'hIn' with the key, producing the signature in 'sigOut'. The
// scheme comes from 'sigOut->sigAlg' and is RSAPSS or RSASSA.
//
// Parameters:
//   - sigOut  signature output. 'sigOut->sigAlg' selects the scheme and its
//             hash was set by the caller. The capacity is MAX_RSA_KEY_BYTES.
//   - key     private key used to sign.
//   - hIn     digest to sign. Its size must equal the selected hash output
//             size exactly.
//   - rand    unused by this operation.
//  Return Type: TPM_RC
//   -  TPM_RC_SUCCESS  the signature was created
//   -  TPM_RC_SCHEME   'sigOut->sigAlg' is not a supported signing scheme, or
//                      the scheme hash is not supported
//   -  TPM_RC_VALUE    the digest is not consistent with the scheme, or its
//                      encoded signature does not fit the modulus
//   -  TPM_RC_MEMORY   allocation failed
//   -  TPM_RC_FAILURE  an internal operation failed
//
// Specification Remarks:
//  - TPM2_Quote, TPM2_Certify, TPM2_CertifyCreation, TPM2_GetTime,
//    TPM2_GetSessionAuditDigest, TPM2_GetCommandAuditDigest, TPM2_NV_Certify
//    call CryptoRsa_Sign via the common signing path.
//
LIB_EXPORT TPM_RC CryptoRsa_Sign(TPMT_SIGNATURE* sigOut,  // IN/OUT: the signature
                                 OBJECT*         key,     // IN: key to use
                                 TPM2B_DIGEST*   hIn,     // IN: the digest to sign
                                 RAND_STATE*     rand  // IN: unused by this operation
)
{
    TPM_RC           retVal = TPM_RC_SUCCESS;
    UINT16           modSize;
    PSYMCRYPT_RSAKEY pk          = NULL;
    SIZE_T           cbSignature = 0;
    SYMCRYPT_ERROR   scError     = SYMCRYPT_NO_ERROR;

    NOT_REFERENCED(rand);
    pAssert_RC(sigOut != NULL && key != NULL && hIn != NULL);

    modSize = key->publicArea.unique.rsa.t.size;

    pAssert_RC(modSize > 0 && modSize <= MAX_RSA_KEY_BYTES);
    pAssert_RC(hIn->t.size <= sizeof(hIn->t.buffer));

    switch(sigOut->sigAlg)
    {
        case TPM_ALG_RSAPSS:
        case TPM_ALG_RSASSA:
            break;
        default:
            ERROR_EXIT(TPM_RC_SCHEME);
    }

    TPM_DO_SELF_TEST(sigOut->sigAlg);

    UINT64 publicExponent = key->publicArea.parameters.rsaDetail.exponent;
    // (0 means default).
    if(publicExponent == 0)
        publicExponent = RSA_DEFAULT_PUBLIC_EXPONENT;

    scError = Sc_RsaBuildPrivateKey(key->publicArea.unique.rsa.t.buffer,
                                    modSize,
                                    publicExponent,
                                    key->sensitive.sensitive.rsa.t.buffer,
                                    key->sensitive.sensitive.rsa.t.size,
                                    &pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // ObjectLoad() has already checked that the public modulus and
        // private prime are bound, So this should not happen.

        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_BUFFER_TOO_SMALL
        // SYMCRYPT_NOT_IMPLEMENTED
        // SYMCRYPT_HARDWARE_FAILURE
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    switch(sigOut->sigAlg)
    {
        case TPM_ALG_RSAPSS:
        {
            PCSYMCRYPT_HASH hashAlgorithm =
                Sc_HashFromTpm(sigOut->signature.rsapss.hash);
            if(hashAlgorithm == NULL)
            {
                ERROR_EXIT(TPM_RC_SCHEME);
            }
            if(SymCryptHashResultSize(hashAlgorithm) != hIn->t.size)
            {
                ERROR_EXIT(TPM_RC_VALUE);
            }

            scError = SymCryptRsaPssSign(
                pk,
                hIn->t.buffer,
                hIn->t.size,
                hashAlgorithm,
                CryptoRsa_GetPssSaltSize((INT16)hIn->t.size, (INT16)modSize),
                0,
                SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                sigOut->signature.rsapss.sig.t.buffer,
                modSize,
                &cbSignature);

            if(scError != SYMCRYPT_NO_ERROR)
            {
                // TPM2_Sign and the attestation commands require TPM_RC_VALUE
                // when the PSS encoding does not fit the signing modulus.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);
                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_EXTERNAL_FAILURE from PSS salt generation
                // SYMCRYPT_BUFFER_TOO_SMALL
                // SYMCRYPT_NOT_IMPLEMENTED
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
            sigOut->signature.rsapss.sig.t.size = modSize;
        }
        break;
        case TPM_ALG_RSASSA:
        {
            PCSYMCRYPT_OID oid;
            SIZE_T         oidCount;
            retVal =
                Sc_GetHashOidList(sigOut->signature.rsassa.hash, &oid, &oidCount);
            if(retVal != TPM_RC_SUCCESS)
            {
                ERROR_EXIT(retVal);
            }
            // Sc_GetHashOidList() validates the hash algorithm.
            if(CryptoHash_GetHashDef(sigOut->signature.rsassa.hash)->digestSize
               != hIn->t.size)
            {
                ERROR_EXIT(TPM_RC_VALUE);
            }

            scError = SymCryptRsaPkcs1Sign(pk,
                                           hIn->t.buffer,
                                           hIn->t.size,
                                           oid,
                                           oidCount,
                                           0,
                                           SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                           sigOut->signature.rsassa.sig.t.buffer,
                                           modSize,
                                           &cbSignature);

            if(scError != SYMCRYPT_NO_ERROR)
            {
                // TPM2_Sign and the attestation commands require TPM_RC_VALUE
                // when the PKCS1 encoding does not fit the signing modulus.
                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_VALUE);
                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL
                // SYMCRYPT_NOT_IMPLEMENTED
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
            sigOut->signature.rsassa.sig.t.size = modSize;
        }
        break;
        default:
            pAssert(FALSE);
            ERROR_EXIT(TPM_RC_SCHEME);
    }
Exit:
    Sc_RsaReleaseKey(&pk);
    return retVal;
}

//*** CryptoRsa_ValidateSignature()
// Verify 'sig' over 'digest' with the public key.
// Parameters:
//   - sig     signature to verify. 'sig->sigAlg' selects the scheme and its hash
//             names the digest algorithm. The capacity is MAX_RSA_KEY_BYTES.
//   - key     public key used to verify the signature.
//   - digest  digest that was signed. Its size must equal the selected hash
//             output size exactly.
//  Return Type: TPM_RC
//   -  TPM_RC_SUCCESS   the signature is valid
//   -  TPM_RC_SCHEME    'sig->sigAlg' is not a supported signing scheme, or the
//                       scheme hash is not supported
//   -  TPM_RC_SIGNATURE the signature is not valid
//   -  TPM_RC_MEMORY    allocation failed
//   -  TPM_RC_FAILURE   an internal operation failed
//
// Specification Remarks:
//  - TPM2_VerifySignature and TPM2_PolicySigned expect TPM_RC_SIGNATURE.
//
LIB_EXPORT TPM_RC CryptoRsa_ValidateSignature(
    TPMT_SIGNATURE* sig,    // IN/OUT: signature
    OBJECT*         key,    // IN: public modulus
    TPM2B_DIGEST*   digest  // IN: the digest being validated
)
{
    TPM_RC           retVal = TPM_RC_SUCCESS;
    UINT16           modSize;
    PSYMCRYPT_RSAKEY pk      = NULL;
    SYMCRYPT_ERROR   scError = SYMCRYPT_NO_ERROR;

    pAssert_RC(key != NULL && sig != NULL && digest != NULL);

    modSize = key->publicArea.unique.rsa.t.size;

    // Object validation and TPM2B-producing callers establish these bounds.
    pAssert_RC(modSize > 0 && modSize <= MAX_RSA_KEY_BYTES);
    pAssert_RC(digest->t.size <= sizeof(digest->t.buffer));

    // Only PKCS1 v1.5 and PSS are supported signing schemes.
    UINT16 sigSize;
    switch(sig->sigAlg)
    {
        case TPM_ALG_RSAPSS:
            sigSize = sig->signature.rsapss.sig.t.size;
            break;
        case TPM_ALG_RSASSA:
            sigSize = sig->signature.rsassa.sig.t.size;
            break;
        default:
            ERROR_EXIT(TPM_RC_SCHEME);
    }

    // A valid signature is exactly one modulus wide.
    if(sigSize != modSize)
    {
        ERROR_EXIT(TPM_RC_SIGNATURE);
    }

    TPM_DO_SELF_TEST(sig->sigAlg);

    UINT64 publicExponent = key->publicArea.parameters.rsaDetail.exponent;
    // (0 means default).
    if(publicExponent == 0)
        publicExponent = RSA_DEFAULT_PUBLIC_EXPONENT;

    // ObjectLoad() has already checked that the public modulus and exponent are valid.
    scError = Sc_RsaBuildPublicKey(
        key->publicArea.unique.rsa.t.buffer, modSize, publicExponent, &pk);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        // SYMCRYPT_WRONG_KEY_SIZE
        // SYMCRYPT_BUFFER_TOO_SMALL
        // SYMCRYPT_NOT_IMPLEMENTED
        // SYMCRYPT_HARDWARE_FAILURE
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    switch(sig->sigAlg)
    {
        case TPM_ALG_RSAPSS:
        {
            // Resolve the PSS hash and require the digest to match its output size.
            PCSYMCRYPT_HASH hashAlgorithm =
                Sc_HashFromTpm(sig->signature.rsapss.hash);
            if(hashAlgorithm == NULL)
            {
                ERROR_EXIT(TPM_RC_SCHEME);
            }
            if(SymCryptHashResultSize(hashAlgorithm) != digest->t.size)
            {
                ERROR_EXIT(TPM_RC_SIGNATURE);
            }

            // Verify accepts salt length that matches the TPM signer's
            // "largest salt that fits" convention (TPM 2.0 Part 1).
            scError =
                SymCryptRsaPssVerify(pk,
                                     digest->t.buffer,
                                     digest->t.size,
                                     sig->signature.rsapss.sig.t.buffer,
                                     sig->signature.rsapss.sig.t.size,
                                     SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                     hashAlgorithm,
                                     0,
                                     SYMCRYPT_FLAG_RSA_PSS_VERIFY_WITH_MINIMUM_SALT);
            if(scError != SYMCRYPT_NO_ERROR)
            {
                if(scError == SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE)
                    ERROR_EXIT(TPM_RC_SIGNATURE);

                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_SIGNATURE);

                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL
                // SYMCRYPT_HARDWARE_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
        }
        break;
        case TPM_ALG_RSASSA:
        {
            // Build the DigestInfo OID list for the RSASSA hash.
            PCSYMCRYPT_OID oid;
            SIZE_T         oidCount;
            retVal = Sc_GetHashOidList(sig->signature.rsassa.hash, &oid, &oidCount);
            if(retVal != TPM_RC_SUCCESS)
            {
                ERROR_EXIT(retVal);
            }
            if(CryptoHash_GetHashDef(sig->signature.rsassa.hash)->digestSize
               != digest->t.size)
            {
                ERROR_EXIT(TPM_RC_SIGNATURE);
            }

            // Verify the signature with the PKCS1 v1.5 padding.
            scError = SymCryptRsaPkcs1Verify(pk,
                                             digest->t.buffer,
                                             digest->t.size,
                                             sig->signature.rsassa.sig.t.buffer,
                                             sig->signature.rsassa.sig.t.size,
                                             SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                             oid,
                                             oidCount,
                                             0);
            if(scError != SYMCRYPT_NO_ERROR)
            {

                if(scError == SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE)
                    ERROR_EXIT(TPM_RC_SIGNATURE);

                if(scError == SYMCRYPT_INVALID_ARGUMENT)
                    ERROR_EXIT(TPM_RC_SIGNATURE);

                if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
                    ERROR_EXIT(TPM_RC_MEMORY);

                // SYMCRYPT_BUFFER_TOO_SMALL
                // SYMCRYPT_HARDWARE_FAILURE
                // SYMCRYPT_SIGNATURE_VERIFICATION_FAILURE
                ERROR_EXIT(TPM_RC_FAILURE);
            }
        }
        break;
        default:
            pAssert(FALSE);
            ERROR_EXIT(TPM_RC_SCHEME);
    }
Exit:
    Sc_RsaReleaseKey(&pk);
    return retVal;
}

// ============================================================================
// Key generation and loading
// ============================================================================

//*** CryptoRsa_GenerateKey()
// Generate an RSA key pair into 'publicArea' and 'sensitive' from seed material
// produced by 'rand'.
// Parameters:
//   - publicArea  IN reads 'rsaDetail.exponent', which must be 0 or the default,
//                 and 'rsaDetail.keyBits', a nonzero multiple of 1024 up to
//                 MAX_RSA_KEY_BITS.
//                 OUT receives 'unique.rsa', the modulus of keyBits/8 bytes.
//   - sensitive   OUT receives 'sensitive.rsa', one prime of half the modulus
//                 size.
//   - rand        deterministic RNG state.
//
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS   the key pair was generated
//      TPM_RC_CANCELED  operation was canceled
//      TPM_RC_RANGE     a non-default public exponent was provided
//      TPM_RC_VALUE     key parameters were rejected
//      TPM_RC_NO_RESULT the DRBG returned fewer bytes than requested
//      TPM_RC_MEMORY    a SymCrypt allocation failed
//      TPM_RC_FAILURE   an unexpected internal error occurred
// Specification Remarks:
//  - TPM2_Create, TPM2_CreatePrimary, and TPM2_CreateLoaded validate the public
//    template before CryptoCommon_CreateObject calls CryptoRsa_GenerateKey.
//
LIB_EXPORT TPM_RC CryptoRsa_GenerateKey(
    TPMT_PUBLIC* publicArea,    // IN/OUT: the public area template, filled
                                //         with the generated public key
    TPMT_SENSITIVE* sensitive,  // OUT:    the generated private key
    RAND_STATE*     rand        // IN/OUT: deterministic RNG state
)
{
    BYTE             seed[SYMCRYPT_RSA_DERIVE_SEED_SIZE];
    BYTE             Qbytes[RSA_MAX_PRIME];
    const SIZE_T     cbSeed   = sizeof(seed);
    PSYMCRYPT_RSAKEY pk       = NULL;
    TPM_RC           retVal   = TPM_RC_NO_RESULT;
    UINT16           seedSize = 0;

    pAssert_RC(publicArea != NULL && sensitive != NULL);

    // Only the default public exponent is supported (0 means default).
    const UINT32 e = publicArea->parameters.rsaDetail.exponent;
    if(e != 0 && e != RSA_DEFAULT_PUBLIC_EXPONENT)
    {
        ERROR_EXIT(TPM_RC_RANGE);
    }

    // Supported modulus sizes are non-zero multiples of 1024 up to the max.
    const UINT16 keyBits = publicArea->parameters.rsaDetail.keyBits;
    if(keyBits == 0 || (keyBits % 1024) != 0 || keyBits > MAX_RSA_KEY_BITS)
    {
        ERROR_EXIT(TPM_RC_VALUE);
    }

    const UINT16 modBytes   = (UINT16)(keyBits / 8);
    const UINT16 primeBytes = (UINT16)(modBytes / 2);

    TPM_DO_SELF_TEST(TPM_ALG_NULL);

    if(_plat__IsCanceled())
        ERROR_EXIT(TPM_RC_CANCELED);

    // Draw seed material for SymCrypt RSA derivation.
    seedSize = CryptoRand_DRBG_Generate(rand, seed, (UINT16)cbSeed);
    if(seedSize != (UINT16)cbSeed)
    {
        ERROR_EXIT(TPM_RC_NO_RESULT);
    }

    SYMCRYPT_RSA_PARAMS params = {0};
    params.nBitsOfModulus      = (UINT32)keyBits;
    params.nPrimes             = 2;
    params.nPubExp             = 1;

    // Allocate the SymCrypt key object for a 2-prime, single-exponent key.
    pk = SymCryptRsakeyAllocate(&params, 0);
    if(pk == NULL)
    {
        // The only expected error condition is a memory allocation failure.
        ERROR_EXIT(TPM_RC_MEMORY);
    }

    // Populate the SymCrypt RSA key from the seed material.
    SYMCRYPT_ERROR scError = SymCryptRsakeyDerive(
        pk, seed, cbSeed, SYMCRYPT_FLAG_RSAKEY_SIGN | SYMCRYPT_FLAG_RSAKEY_ENCRYPT);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // The command handlers validate the template before calling this function.
        // Here, INVALID_ARGUMENT means derivation could not find a valid key.
        if(scError == SYMCRYPT_INVALID_ARGUMENT)
            ERROR_EXIT(TPM_RC_VALUE);

        // TPM2_Create, TPM2_CreatePrimary, and TPM2_CreateLoaded report a
        // SymCrypt key-generation allocation failure as TPM_RC_MEMORY.
        if(scError == SYMCRYPT_MEMORY_ALLOCATION_FAILURE)
            ERROR_EXIT(TPM_RC_MEMORY);

        ERROR_EXIT(TPM_RC_FAILURE);
    }

    UINT64 pubExp        = 0;
    PBYTE  primes[2]     = {sensitive->sensitive.rsa.t.buffer, Qbytes};
    SIZE_T primeSizes[2] = {primeBytes, primeBytes};

    // Export the public modulus and stored prime into the TPM structures. The
    // second prime is written to a temporary buffer because SymCrypt exports both.
    scError = SymCryptRsakeyGetValue(pk,
                                     publicArea->unique.rsa.t.buffer,
                                     modBytes,
                                     &pubExp,
                                     1,
                                     primes,
                                     primeSizes,
                                     2,
                                     SYMCRYPT_NUMBER_FORMAT_MSB_FIRST,
                                     0);
    if(scError != SYMCRYPT_NO_ERROR)
    {
        // The counts and full-width output buffers come from the validated key
        // size. A failed export is an internal provider failure, not a template
        // error from TPM2_Create, TPM2_CreatePrimary, or TPM2_CreateLoaded.
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // Verify the derived key uses the supported default exponent.
    if(pubExp != RSA_DEFAULT_PUBLIC_EXPONENT)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }

    // The serialized modulus and stored prime must be full-width values.
    if((publicArea->unique.rsa.t.buffer[0] & 0x80) == 0
       || (sensitive->sensitive.rsa.t.buffer[0] & 0x80) == 0)
    {
        ERROR_EXIT(TPM_RC_FAILURE);
    }
    publicArea->unique.rsa.t.size = modBytes;
    // The sensitive area stores one prime factor.
    sensitive->sensitive.rsa.t.size = primeBytes;

    retVal                          = TPM_RC_SUCCESS;

Exit:
    if(pk != NULL)
    {
        SymCryptRsakeyFree(pk);
    }
    if(retVal != TPM_RC_SUCCESS)
    {
        SymCryptWipeKnownSize(sensitive->sensitive.rsa.t.buffer,
                              sizeof(sensitive->sensitive.rsa.t.buffer));
    }
    SymCryptWipeKnownSize(seed, sizeof(seed));
    SymCryptWipeKnownSize(Qbytes, sizeof(Qbytes));
    return retVal;
}

//*** CryptoRsa_LoadPrivateExponent()
// Validate that the sensitive area holds one prime factor that binds to the
// public modulus.
// Parameters:
//   - publicArea  supplies 'unique.rsa', the modulus, size 1..MAX_RSA_KEY_BYTES.
//   - sensitive   supplies 'sensitive.rsa', one prime factor, size
//                 1..RSA_MAX_PRIME.
//  Return Type: TPM_RC
//      TPM_RC_SUCCESS  prime binds to the public modulus
//      TPM_RC_BINDING  public and private portions are inconsistent
//      TPM_RC_FAILURE  internal SymCrypt operation failed
//
// Specification Remarks:
//  - TPM2_Load, TPM2_LoadExternal, and TPM2_Import call this function through
//    ObjectLoad.
//  - ObjectLoad propagates these results unchanged. TPM2_ContextSave calls
//    this function only for an already-loaded private RSA object.
//  - CryptoCommon_ValidateKeys handles malformed modulus and prime widths before
//    this function, so TPM_RC_SIZE is not returned here.
//
TPM_RC CryptoRsa_LoadPrivateExponent(
    TPMT_PUBLIC*    publicArea,  // IN: the public area with modulus and exponent
    TPMT_SENSITIVE* sensitive    // IN: the sensitive area holding one prime factor
)
{
    pAssert_RC(publicArea != NULL && sensitive != NULL);

    const UINT16 modSize   = publicArea->unique.rsa.t.size;
    const UINT16 primeSize = sensitive->sensitive.rsa.t.size;

    pAssert_RC(modSize <= MAX_RSA_KEY_BYTES);

    TPM_DO_SELF_TEST(TPM_ALG_NULL);

    SYMCRYPT_ERROR scError = Sc_RsaRecoverPrime(publicArea->unique.rsa.t.buffer,
                                                modSize,
                                                sensitive->sensitive.rsa.t.buffer,
                                                primeSize,
                                                NULL,
                                                0);
    if(scError == SYMCRYPT_NO_ERROR)
    {
        return TPM_RC_SUCCESS;
    }

    if(scError == SYMCRYPT_INVALID_ARGUMENT)
    {
        // TPM2_Load, TPM2_LoadExternal, and TPM2_Import require the public
        // modulus and stored prime to be cryptographically bound.
        return TPM_RC_BINDING;
    }

    // CryptoCommon_ValidateKeys already verified the TPM buffer widths. A
    // buffer failure here therefore indicates a provider invariant failure.
    return TPM_RC_FAILURE;
}

#endif  // ALG_RSA
