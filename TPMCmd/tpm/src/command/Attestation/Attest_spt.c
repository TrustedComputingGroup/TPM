//** Includes
#include "Tpm.h"
#include "Attest_spt_fp.h"
#include "Marshal.h"

//** Functions

#if ALG_MLDSA
//***SignAttestMessageMldsa()
// Signs a marshaled attestation block with an ML-DSA key.
//
// Pure ML-DSA signs the message rather than a digest of it, so the block is fed
// through the signing sequence primitives. The signing context is empty; an
// attestation block has no caller-supplied context to bind.
// 185TODO: Get rid of the need for this by using the generic sequence helpers.
static TPM_RC SignAttestMessageMldsa(
    OBJECT*         signKey,    // IN: sign object
    TPM2B_ATTEST*   attest,     // IN: marshaled attest blob
    TPMT_SIGNATURE* signature)  // OUT: signature
{
    CRYPTO_MLDSA_SIGN_SEQUENCE_STATE sequence = CryptoMldsa_SignSequenceInit();
    TPM2B_MAX_BUFFER                 chunk;
    UINT16                           offset;
    TPM_RC                           result;
    //
    result = CryptoMldsa_SignSequenceStart(
        signKey->publicArea.parameters.mldsaDetail.parameterSet,
        &signKey->publicArea.unique.mldsa,
        &signKey->sensitive.sensitive.mldsa,
        NULL,
        &sequence);

    // An attestation block can be longer than a single sequence update allows.
    for(offset = 0; (result == TPM_RC_SUCCESS) && (offset < attest->t.size);)
    {
        chunk.t.size = (UINT16)MIN((UINT32)sizeof(chunk.t.buffer),
                                   (UINT32)(attest->t.size - offset));
        MemoryCopy(chunk.t.buffer, &attest->t.attestationData[offset], chunk.t.size);
        offset += chunk.t.size;
        result = CryptoMldsa_SignSequenceUpdate(&sequence, &chunk.b);
    }

    if(result == TPM_RC_SUCCESS)
    {
        signature->sigAlg = TPM_ALG_MLDSA;
        result            = CryptoMldsa_SignSequenceComplete(
            signKey->publicArea.parameters.mldsaDetail.parameterSet,
            &signKey->publicArea.unique.mldsa,
            &signKey->sensitive.sensitive.mldsa,
            &sequence,
            NULL,
            &signature->signature.mldsa);
    }
    CryptoMldsa_SignSequenceFree(&sequence);
    return result;
}
#endif  // ALG_MLDSA

//***SelectAttestSignScheme()
// Selects the signing scheme for an attestation command.
//
// This must be separate from CryptoCommon_SelectSignScheme() because the PQC
// schemes must not be recognized by TPM2_Sign(). That command is shared with
// this path, and Part 3 Table 115 lists it as "Not supported" for both ML-DSA
// and Hash-ML-DSA, so teaching the common selector about them would make
// TPM2_Sign() start accepting keys it is required to reject.
//
// Neither key type carries a scheme selector in its public area: the parameter
// set describes how an ML-DSA key signs, and a Hash-ML-DSA key names its hash
// in the key rather than the scheme.
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        'scheme' is not usable with the signing key
BOOL SelectAttestSignScheme(OBJECT*          signObject,  // IN: signing key
                            TPMT_SIG_SCHEME* scheme       // IN/OUT: signing scheme
)
{
#if ALG_MLDSA || ALG_HASH_MLDSA
    if(signObject != NULL)
    {
        TPM_ALG_ID keyType = signObject->publicArea.type;
        //
        if(FALSE
#  if ALG_MLDSA
           || keyType == TPM_ALG_MLDSA
#  endif  // ALG_MLDSA
#  if ALG_HASH_MLDSA
           || keyType == TPM_ALG_HASH_MLDSA
#  endif  // ALG_HASH_MLDSA
        )
        {
            // The caller may name the key's scheme but may not choose a
            // different one.
            if(scheme->scheme != TPM_ALG_NULL && scheme->scheme != keyType)
                return FALSE;
            scheme->scheme = keyType;
            return TRUE;
        }
    }
#endif  // ALG_MLDSA || ALG_HASH_MLDSA
    return CryptoCommon_SelectSignScheme(signObject, scheme);
}

//***AttestHashAlg()
// Returns the hash algorithm used for a digest the TPM computes as part of an
// attestation, such as the pcrDigest of a quote, or TPM_ALG_NULL if the key and
// scheme provide none.
//
// A scheme that names its own hash uses it. A Hash-ML-DSA key names its hash in
// the key, because its TPMU_SIG_SCHEME member is empty (errata 1, section 2.3),
// and that hash is the one the signature is over. Otherwise a scheme with no
// hash of its own falls back to the key's Name algorithm (errata 1, sections
// 2.6 and 2.7).
TPMI_ALG_HASH AttestHashAlg(OBJECT*          signObject,  // IN: signing key
                            TPMT_SIG_SCHEME* scheme       // IN: signing scheme
)
{
    TPMI_ALG_HASH hashAlg = CryptoCommon_GetSignSchemeHashAlg(scheme);
    //
    if(hashAlg != TPM_ALG_NULL || signObject == NULL)
        return hashAlg;
#if ALG_HASH_MLDSA
    if(signObject->publicArea.type == TPM_ALG_HASH_MLDSA)
        return signObject->publicArea.parameters.hash_mldsaDetail.hashAlg;
#endif  // ALG_HASH_MLDSA
    return signObject->publicArea.nameAlg;
}

//***FillInAttestInfo()
// Fill in common fields of TPMS_ATTEST structure.
void FillInAttestInfo(
    TPMI_DH_OBJECT   signHandle,  // IN: handle of signing object
    TPMT_SIG_SCHEME* scheme,      // IN/OUT: scheme to be used for signing
    TPM2B_DATA*      data,        // IN: qualifying data
    TPMS_ATTEST*     attest       // OUT: attest structure
)
{
    OBJECT* signObject = HandleToObject(signHandle);

    // Magic number
    attest->magic = TPM_GENERATED_VALUE;

    if(signObject == NULL)
    {
        // The name for a null handle is TPM_RH_NULL
        // This is defined because UINT32_TO_BYTE_ARRAY does a cast. If the
        // size of the cast is smaller than a constant, the compiler warns
        // about the truncation of a constant value.
        TPM_HANDLE nullHandle          = TPM_RH_NULL;
        attest->qualifiedSigner.t.size = sizeof(TPM_HANDLE);
        UINT32_TO_BYTE_ARRAY(nullHandle, attest->qualifiedSigner.t.name);
    }
    else
    {
        // Certifying object qualified name
        // if the scheme is anonymous, this is an empty buffer
        if(CryptoCommon_IsSchemeAnonymous(scheme->scheme))
            attest->qualifiedSigner.t.size = 0;
        else
            attest->qualifiedSigner = signObject->qualifiedName;
    }
    // current clock in plain text
    TimeFillInfo(&attest->clockInfo);

    // Firmware version in plain text
    attest->firmwareVersion = ((UINT64)gp.firmwareV1 << (sizeof(UINT32) * 8));
    attest->firmwareVersion += gp.firmwareV2;

    // Check the hierarchy of sign object.  For NULL sign handle, the hierarchy
    // will be TPM_RH_NULL
    if((signObject == NULL)
       || (!signObject->attributes.epsHierarchy
           && !signObject->attributes.ppsHierarchy))
    {
        // For signing key that is not in platform or endorsement hierarchy,
        // obfuscate the reset, restart and firmware version information
        UINT64 obfuscation[2];
        CryptoKdf_KDFa(CONTEXT_INTEGRITY_HASH_ALG,
                       &gp.shProof.b,
                       OBFUSCATE_STRING,
                       &attest->qualifiedSigner.b,
                       NULL,
                       128,
                       (BYTE*)&obfuscation[0],
                       NULL,
                       FALSE);
        // Obfuscate data
        attest->firmwareVersion += obfuscation[0];
        attest->clockInfo.resetCount += (UINT32)(obfuscation[1] >> 32);
        attest->clockInfo.restartCount += (UINT32)obfuscation[1];
    }
    // External data
    if(CryptoCommon_IsSchemeAnonymous(scheme->scheme))
        attest->extraData.t.size = 0;
    else
    {
        // If we move the data to the attestation structure, then it is not
        // used in the signing operation except as part of the signed data
        attest->extraData = *data;
        data->t.size      = 0;
    }
}

//***SignAttestInfo()
// Sign a TPMS_ATTEST structure. If signHandle is TPM_RH_NULL, a null signature
// is returned.
//
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES   'signHandle' references not a signing key
//      TPM_RC_SCHEME       'scheme' is not compatible with 'signHandle' type
//      TPM_RC_VALUE        digest generated for the given 'scheme' is greater than
//                          the modulus of 'signHandle' (for an RSA key);
//                          invalid commit status or failed to generate "r" value
//                          (for an ECC key)
TPM_RC
SignAttestInfo(OBJECT*          signKey,         // IN: sign object
               TPMT_SIG_SCHEME* scheme,          // IN: sign scheme
               TPMS_ATTEST*     certifyInfo,     // IN: the data to be signed
               TPM2B_DATA*      qualifyingData,  // IN: extra data for the signing
                                                 //     process
               TPM2B_ATTEST* attest,             // OUT: marshaled attest blob to be
                                                 //     signed
               TPMT_SIGNATURE* signature         // OUT: signature
)
{
    BYTE*        buffer;
    INT32        bufferSize;
    HASH_STATE   hashState;
    TPM2B_DIGEST digest;
    TPM_RC       result;

    // Marshal TPMS_ATTEST structure for hash
    buffer     = attest->t.attestationData;
    bufferSize = sizeof(attest->t.attestationData);
    TPMS_ATTEST_Marshal(certifyInfo, &buffer, &bufferSize);
    attest->t.size = (UINT16)(sizeof(attest->t.attestationData) - bufferSize);

    if(signKey == NULL)
    {
        signature->sigAlg = TPM_ALG_NULL;
        result            = TPM_RC_SUCCESS;
    }
    else
    {
#if ALG_MLDSA
        if(scheme->scheme == TPM_ALG_MLDSA)
        {
            // 'qualifyingData' has already been placed in the attestation block
            // by FillInAttestInfo(), so the whole block is the signed message.
            result = SignAttestMessageMldsa(signKey, attest, signature);
        }
        else
#endif  // ALG_MLDSA
        {
            // A Hash-ML-DSA key reaches here rather than the branch above: it
            // signs a digest, not a message (Part 3, Table 115).
            TPMI_ALG_HASH hashAlg = AttestHashAlg(signKey, scheme);
            if(hashAlg == TPM_ALG_NULL)
            {
                // This indicates an internal error - an internal routine asked
                // the TPM to sign using an unsupported algorithm.
                FAIL_RC(FATAL_ERROR_INTERNAL);
            }

            // need to set the receive buffer to get something put in it
            digest.t.size = sizeof(digest.t.buffer);
            digest.t.size = CryptoCommon_HashBlock(hashAlg,
                                                   attest->t.size,
                                                   attest->t.attestationData,
                                                   digest.t.size,
                                                   digest.t.buffer);
            // If there is qualifying data, need to rehash the data
            // hash(qualifyingData || hash(attestationData))
            if(qualifyingData->t.size != 0)
            {
                CryptoHash_HashStart(&hashState, hashAlg);
                CryptoCommon_DigestUpdate2B(&hashState, &qualifyingData->b);
                CryptoCommon_DigestUpdate2B(&hashState, &digest.b);
                CryptoCommon_HashEnd2B(&hashState, &digest.b);
            }
            // Sign the hash. A TPM_RC_VALUE, TPM_RC_SCHEME, or
            // TPM_RC_ATTRIBUTES error may be returned at this point
            // 185TODO: We need to replace this with a new sequenced signing helper so that the
            // reference code works even if external mu is not supported.
            result =
                CryptoCommon_SignDigest(signKey, scheme, &digest, NULL, signature);
        }

        // Since the clock is used in an attestation, the state in NV is no longer
        // "orderly" with respect to the data in RAM if the signature is valid
        if(result == TPM_RC_SUCCESS)
        {
            // Command uses the clock so need to clear the orderly state if it is
            // set.
            result = NvClearOrderly();
        }
    }
    return result;
}

//*** IsSigningObject()
// Checks to see if the object is OK for signing. This is here rather than in
// Object_spt.c because all the attestation commands use this file but not
// Object_spt.c.
//  Return Type: BOOL
//      TRUE(1)         object may sign
//      FALSE(0)        object may not sign
BOOL IsSigningObject(OBJECT* object  // IN:
)
{
    pAssert_BOOL(object != NULL);
    return (IS_ATTRIBUTE(object->publicArea.objectAttributes, TPMA_OBJECT, sign)
            && object->publicArea.type != TPM_ALG_SYMCIPHER);
}
