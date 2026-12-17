#include "Tpm.h"
#include "SignDigest_fp.h"

#if CC_SignDigest  // Conditional expansion of this file

#  include "Attest_spt_fp.h"

/*(See part 3 specification)
// sign an externally provided digest using an asymmetric signing key
*/
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES       the key has the x509sign attribute and can't be
//                              used in TPM2_SignDigest(), or 'keyHandle' is an
//                              ML-DSA key that does not allow an externally
//                              computed message representative
//      TPM_RC_KEY              'signHandle' does not reference a signing key;
//      TPM_RC_SCHEME           the keyHandle signature scheme is not a valid
//                              sign scheme, is not supported by
//                              TPM2_SignDigest(), or the scheme hashAlg is not
//                              a valid hash algorithm
//      TPM_RC_TICKET           'validation' is not a valid ticket
//      TPM_RC_SIZE             the provided 'digest' does not match the size
//                              of the scheme hashAlg digest
//      TPM_RC_VALUE            the value to sign is larger than allowed for the
//                              type of 'keyHandle', or 'context' is not allowed
//                              for the type of 'keyHandle'
TPM_RC
TPM2_SignDigest(SignDigest_In*  in,  // IN: input parameter list
                SignDigest_Out* out  // OUT: output parameter list
)
{
    OBJECT*           signObject = HandleToObject(in->keyHandle);
    TPMT_SIG_SCHEME   objectScheme;
    TPMT_TK_HASHCHECK ticket;
    TPM_RC            result;
    TPMI_ALG_HASH     hashAlg;

    // Input Validation
    if(signObject == NULL || !IsSigningObject(signObject))
    {
        return TPM_RCS_KEY + RC_SignDigest_keyHandle;
    }

    // A key that will be used for x.509 signatures can't be used in TPM2_SignDigest().
    if(IS_ATTRIBUTE(signObject->publicArea.objectAttributes, TPMA_OBJECT, x509sign))
    {
        return TPM_RCS_ATTRIBUTES + RC_SignDigest_keyHandle;
    }

    // Keyed-hash (HMAC) keys sign messages via TPM2_SignSequenceComplete(),
    // not digests.
    if(signObject->publicArea.type == TPM_ALG_KEYEDHASH)
    {
        return TPM_RCS_SCHEME + RC_SignDigest_keyHandle;
    }

#  if ALG_MLDSA
    if(signObject->publicArea.type == TPM_ALG_MLDSA)
    {
#    if MLDSA_SIGN_EXTERNAL_MU_SUPPORTED
        // ML-DSA has no separate digest step. What gets signed is the message
        // representative (mu) that the caller computed, and a key only permits
        // that if it was created with 'allowExternalMu' SET.
        if(!signObject->publicArea.parameters.mldsaDetail.allowExternalMu)
            return TPM_RCS_ATTRIBUTES + RC_SignDigest_keyHandle;

        // A restricted key may only sign a value that the TPM produced, and the
        // TPM can't tell what an externally computed mu covers.
        if(IS_ATTRIBUTE(
               signObject->publicArea.objectAttributes, TPMA_OBJECT, restricted))
            return TPM_RCS_ATTRIBUTES + RC_SignDigest_keyHandle;

        // The signing context is one of the inputs the caller hashed into mu, so
        // there is nothing left for the TPM to do with it.
        if(in->context.t.size != 0)
            return TPM_RCS_VALUE + RC_SignDigest_context;

        if(in->digest.t.size != MLDSA_MU_SIZE)
            return TPM_RCS_SIZE + RC_SignDigest_digest;

        // Command Output
        out->signature.sigAlg = TPM_ALG_MLDSA;
        return CryptoMldsa_SignMu(
            signObject->publicArea.parameters.mldsaDetail.parameterSet,
            &signObject->publicArea.unique.mldsa,
            &signObject->sensitive.sensitive.mldsa,
            &in->digest.b,
            &out->signature.signature.mldsa);
#    else
        // External Mu is not supported by the crypto backend.
        return TPM_RC_EXT_MU + RC_SignDigest_digest;
#    endif  // MLDSA_SIGN_EXTERNAL_MU_SUPPORTED
    }
#  endif  // ALG_MLDSA

    // No other key type has a use for a signing context.
    if(in->context.t.size != 0)
    {
        return TPM_RCS_VALUE + RC_SignDigest_context;
    }

    // The signature scheme is dictated by the signObject. Specify a NULL selector
    // so it gets picked up from signObject and validated.
    objectScheme.scheme = TPM_ALG_NULL;
    if(!CryptoCommon_SelectSignScheme(signObject, &objectScheme))
    {
        return TPM_RCS_SCHEME + RC_SignDigest_keyHandle;
    }
    hashAlg = CryptoCommon_GetSignSchemeHashAlg(&objectScheme);

    // If validation is provided, or the key is restricted, check the ticket
    if(in->validation.digest.t.size != 0
       || IS_ATTRIBUTE(
           signObject->publicArea.objectAttributes, TPMA_OBJECT, restricted))
    {
        // Compute and compare ticket
        result = CryptoCommon_TicketComputeHashCheck(
            in->validation.hierarchy, hashAlg, &in->digest, &ticket);
        if(result != TPM_RC_SUCCESS)
            return result;

        if(!MemoryEqual2B(&in->validation.digest.b, &ticket.digest.b))
            return TPM_RCS_TICKET + RC_SignDigest_validation;
    }
    else
    // If we don't have a ticket, at least verify that the provided 'digest'
    // is the size of the scheme hashAlg digest.
    // NOTE: this does not guarantee that the 'digest' is actually produced using
    // the indicated hash algorithm, but at least it might be.
    {
        if(in->digest.t.size != CryptoCommon_HashGetDigestSize(hashAlg))
            return TPM_RCS_SIZE + RC_SignDigest_digest;
    }

    // Command Output
    // Sign the digest. A TPM_RC_VALUE or TPM_RC_SCHEME
    // error may be returned at this point
    return CryptoCommon_SignDigest(
        signObject, &objectScheme, &in->digest, NULL, &out->signature);
}

#endif  // CC_SignDigest
