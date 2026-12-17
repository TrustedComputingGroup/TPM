#include "Tpm.h"
#include "VerifyDigestSignature_fp.h"

#if CC_VerifyDigestSignature  // Conditional expansion of this file

/*(See part 3 specification)
// like TPM2_VerifySequenceComplete, except this command verifies a digest of
// a message instead of the raw message.
*/
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES         'keyHandle' does not reference a signing key,
//                                or 'keyHandle' is an ML-DSA key that does not
//                                allow an externally computed message
//                                representative
//      TPM_RC_SIGNATURE          signature is not genuine
//      TPM_RC_SCHEME             'keyHandle' is a keyed-hash key, or another
//                                error reported by
//                                CryptoCommon_ValidateDigestSignature()
//      TPM_RC_SIZE               the provided 'digest' is not the size of an
//                                ML-DSA message representative
//      TPM_RC_VALUE              'context' is not allowed for the type of
//                                'keyHandle'
TPM_RC
TPM2_VerifyDigestSignature(
    VerifyDigestSignature_In*  in,  // IN: input parameter list
    VerifyDigestSignature_Out* out  // OUT: output parameter list
)
{
    TPM_RC            result;
    OBJECT*           signObject = HandleToObject(in->keyHandle);
    TPMI_RH_HIERARCHY hierarchy;
    TPMI_ALG_HASH     hashAlg;

    // Input Validation
    // The object to validate the signature must be a signing key.
    if(!IS_ATTRIBUTE(signObject->publicArea.objectAttributes, TPMA_OBJECT, sign))
        return TPM_RCS_ATTRIBUTES + RC_VerifyDigestSignature_keyHandle;

    // Keyed-hash (HMAC) keys verify messages via TPM2_VerifySequenceComplete(),
    // not digests.
    if(signObject->publicArea.type == TPM_ALG_KEYEDHASH)
    {
        return TPM_RCS_SCHEME + RC_VerifyDigestSignature_keyHandle;
    }

#  if ALG_MLDSA
    if(signObject->publicArea.type == TPM_ALG_MLDSA)
    {
#    if MLDSA_VERIFY_EXTERNAL_MU_SUPPORTED
        // As in TPM2_SignDigest(), the 'digest' of an ML-DSA signature is the
        // message representative (mu) and the signing context is one of its
        // inputs, so the TPM has no use for 'context' here.
        if(!signObject->publicArea.parameters.mldsaDetail.allowExternalMu)
            return TPM_RCS_ATTRIBUTES + RC_VerifyDigestSignature_keyHandle;

        if(in->context.t.size != 0)
            return TPM_RCS_VALUE + RC_VerifyDigestSignature_context;

        if(in->digest.t.size != MLDSA_MU_SIZE)
            return TPM_RCS_SIZE + RC_VerifyDigestSignature_digest;

        if(in->signature.sigAlg != TPM_ALG_MLDSA)
            return TPM_RCS_SCHEME + RC_VerifyDigestSignature_signature;

        result = CryptoMldsa_VerifyMu(
            signObject->publicArea.parameters.mldsaDetail.parameterSet,
            &signObject->publicArea.unique.mldsa,
            &in->digest.b,
            &in->signature.signature.mldsa);
#    else
        // External Mu is not supported by the crypto backend.
        return TPM_RC_EXT_MU + RC_VerifyDigestSignature_digest;
#    endif
    }
    else
#  endif  // ALG_MLDSA
    {
        // No other key type has a use for a signing context.
        if(in->context.t.size != 0)
            return TPM_RCS_VALUE + RC_VerifyDigestSignature_context;

        // Validate Signature.  TPM_RC_SCHEME, TPM_RC_HANDLE or TPM_RC_SIGNATURE
        // error may be returned by CryptoCommon_ValidateDigestSignature()
        result = CryptoCommon_ValidateDigestSignature(
            in->keyHandle, NULL, &in->digest, &in->signature);
    }
    if(result != TPM_RC_SUCCESS)
        return RcSafeAddToResult(result, RC_VerifyDigestSignature_signature);

    // Command Output
    hierarchy = GetHierarchy(in->keyHandle);
    hashAlg   = CryptoCommon_GetSignHashAlg(&in->signature);
    if(hierarchy == TPM_RH_NULL || signObject->publicArea.nameAlg == TPM_ALG_NULL
       || !CryptoHash_IsValidAlg(hashAlg, FALSE))
    {
        // produce empty ticket if hierarchy is TPM_RH_NULL, nameAlg is
        // TPM_ALG_NULL, or the signature scheme does not use a digest hash
        // algorithm (e.g., external-mu ML-DSA)
        out->validation.tag           = TPM_ST_VERIFIED;
        out->validation.hierarchy     = TPM_RH_NULL;
        out->validation.digest.t.size = 0;
    }
    else
    {
        // Compute ticket
        result = CryptoCommon_TicketComputeDigestVerified(
            hierarchy, &in->digest, &signObject->name, hashAlg, &out->validation);
        if(result != TPM_RC_SUCCESS)
            return result;
    }

    return TPM_RC_SUCCESS;
}

#endif  // CC_VerifyDigestSignature
