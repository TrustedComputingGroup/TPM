#include "Tpm.h"
#include "VerifySequenceStart_fp.h"

#if CC_VerifySequenceStart  // Conditional expansion of this file

#  include "Attest_spt_fp.h"

//*** VerifySequenceSchemeTakesContext()
// This function indicates whether a signing scheme makes use of the 'context'
// parameter of TPM2_VerifySequenceStart().
//  Return Type: BOOL
//      TRUE(1)         the scheme accepts a context
//      FALSE(0)        the context is required to be the Empty Buffer
static BOOL VerifySequenceSchemeTakesContext(TPM_ALG_ID scheme)
{
    switch(scheme)
    {
#  if ALG_MLDSA
        case TPM_ALG_MLDSA:
            return TRUE;
#  endif  // ALG_MLDSA
        default:
            return FALSE;
    }
}

//*** VerifySequenceSchemeTakesHint()
// This function indicates whether a signing scheme makes use of the 'hint'
// parameter of TPM2_VerifySequenceStart(). A hint carries the part of a
// signature that a scheme needs before it can process the message (e.g., the
// 'R' value of an EdDSA signature).
//  Return Type: BOOL
//      TRUE(1)         the scheme accepts a hint
//      FALSE(0)        the hint is required to be the Empty Buffer
static BOOL VerifySequenceSchemeTakesHint(TPM_ALG_ID scheme)
{
    NOT_REFERENCED(scheme);
    // No scheme that is supported by the verification sequence commands needs a
    // hint: ML-DSA verifies the message representative that the sequence
    // computes, and every other supported scheme verifies a digest of the
    // message.
    return FALSE;
}

//*** SelectVerifySequenceScheme()
// This function determines the signing scheme that a verification sequence will
// use. TPM2_VerifySequenceComplete() has no 'inScheme' parameter, so the scheme
// is always the scheme of the key and the key is required to have one.
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        the key has no signing scheme of its own, the scheme is
//                      not valid for the key type, or the scheme is not
//                      supported by the verification sequence commands
static BOOL SelectVerifySequenceScheme(OBJECT* signObject,      // IN: signing key
                                       TPMT_SIG_SCHEME* scheme  // OUT: the scheme
)
{
#  if ALG_MLDSA
    // An ML-DSA key has no scheme selector in its public area; the parameter set
    // fully describes how the key signs.
    if(signObject->publicArea.type == TPM_ALG_MLDSA)
    {
        scheme->scheme = TPM_ALG_MLDSA;
        return TRUE;
    }
#  endif  // ALG_MLDSA

    // Ask for the key's own scheme by not proposing one. This fails if the key
    // has no scheme of its own, if the scheme is not valid for the key type, or
    // if the scheme is a split signing scheme, because a split signing scheme
    // needs a value that is normally carried in an 'inScheme' parameter.
    scheme->scheme = TPM_ALG_NULL;
    if(!CryptoCommon_SelectSignScheme(signObject, scheme))
        return FALSE;

    switch(scheme->scheme)
    {
#  if ALG_SM2
        case TPM_ALG_SM2:
            // As in TPM2_SignSequenceStart(), SM2 is required to process the
            // message itself using 'context' as the identity value (ID_A), and
            // the crypto layer can only work with an SM2 internal digest 'e'
            // that has already been computed.
            return FALSE;
#  endif  // ALG_SM2
        default:
            return TRUE;
    }
}

/*(See part 3 specification)
// creates a sequence that can be completed using TPM2_VerifySequenceComplete
// in order to verify a signature over a message.
*/
//  Return Type: TPM_RC
//      TPM_RC_KEY              'keyHandle' does not reference a signing key, or
//                              references a restricted keyed hash key
//      TPM_RC_OBJECT_MEMORY    there is no available object slot for the
//                              sequence
//      TPM_RC_SCHEME           'keyHandle' has no signing scheme of its own, or
//                              its scheme is not supported by the verification
//                              sequence commands
//      TPM_RC_VALUE            'context' or 'hint' is not allowed for the
//                              scheme of 'keyHandle'
TPM_RC
TPM2_VerifySequenceStart(VerifySequenceStart_In*  in,  // IN: input parameter list
                         VerifySequenceStart_Out* out  // OUT: output parameter list
)
{
    OBJECT*         signObject = HandleToObject(in->keyHandle);
    TPMT_SIG_SCHEME scheme;
    //
    // Input Validation

    // The key has to be a signing key.
    if(signObject == NULL || !IsSigningObject(signObject))
        return TPM_RCS_KEY + RC_VerifySequenceStart_keyHandle;

    // A restricted keyed hash key signs a digest, so it can't be used to check a
    // signature over a message that the sequence accumulates.
    if(signObject->publicArea.type == TPM_ALG_KEYEDHASH
       && IS_ATTRIBUTE(
           signObject->publicArea.objectAttributes, TPMA_OBJECT, restricted))
        return TPM_RCS_KEY + RC_VerifySequenceStart_keyHandle;

    // Fix the scheme of the sequence to the scheme of the key.
    if(!SelectVerifySequenceScheme(signObject, &scheme))
        return TPM_RCS_SCHEME + RC_VerifySequenceStart_keyHandle;

    // A keyed hash key computes the running state from its sensitive area, so
    // the private part has to be loaded.
    if(scheme.scheme == TPM_ALG_HMAC && signObject->attributes.publicOnly == SET)
        return TPM_RCS_KEY + RC_VerifySequenceStart_keyHandle;

    // A context or a hint is only accepted by a scheme that has a use for it.
    if(in->context.t.size != 0 && !VerifySequenceSchemeTakesContext(scheme.scheme))
        return TPM_RCS_VALUE + RC_VerifySequenceStart_context;
    if(in->hint.t.size != 0 && !VerifySequenceSchemeTakesHint(scheme.scheme))
        return TPM_RCS_VALUE + RC_VerifySequenceStart_hint;

    // Internal Data Update and Command Output
    // NOTE: Authorization of 'keyHandle' is not required here. It is checked
    // when TPM2_VerifySequenceComplete() is called.
    return ObjectCreateVerifySequence(
        signObject, &in->auth, &in->context, &out->sequenceHandle);
}

#endif  // CC_VerifySequenceStart
