#include "Tpm.h"
#include "SignSequenceStart_fp.h"

#if CC_SignSequenceStart  // Conditional expansion of this file

#  include "Attest_spt_fp.h"

//*** SignSequenceSchemeTakesContext()
// This function indicates whether a signing scheme makes use of the 'context'
// parameter of TPM2_SignSequenceStart().
//  Return Type: BOOL
//      TRUE(1)         the scheme accepts a context
//      FALSE(0)        the context is required to be the Empty Buffer
static BOOL SignSequenceSchemeTakesContext(TPM_ALG_ID scheme)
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

//*** SelectSignSequenceScheme()
// This function determines the signing scheme that a signing sequence will use.
// TPM2_SignSequenceComplete() has no 'inScheme' parameter, so the scheme is
// always the scheme of the key and the key is required to have one.
//  Return Type: BOOL
//      TRUE(1)         scheme selected
//      FALSE(0)        the key has no signing scheme of its own, the scheme is
//                      not valid for the key type, or the scheme is not
//                      supported by the signing sequence commands
static BOOL SelectSignSequenceScheme(OBJECT*          signObject,  // IN: signing key
                                     TPMT_SIG_SCHEME* scheme       // OUT: the scheme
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
            // 185TODO: TPM2_SignSequenceComplete() is required to sign the
            // message itself with SM2, using 'context' as the identity value
            // (ID_A). The crypto layer can only sign an SM2 internal digest 'e'
            // that has already been computed, so reject SM2 keys for now rather
            // than sign the wrong value.
            return FALSE;
#  endif  // ALG_SM2
        default:
            return TRUE;
    }
}

/*(See part 3 specification)
// creates a sequence that can be completed using `TPM2_SignSequenceComplete()`
// in order to sign a message.
*/
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES       'keyHandle' has the x509sign attribute SET and
//                              can't be used to sign an arbitrary message
//      TPM_RC_KEY              'keyHandle' does not reference a signing key,
//                              only the public portion is loaded, or it
//                              references a restricted keyed hash key
//      TPM_RC_OBJECT_MEMORY    there is no available object slot for the
//                              sequence
//      TPM_RC_SCHEME           'keyHandle' has no signing scheme of its own, or
//                              its scheme is not supported by the signing
//                              sequence commands
//      TPM_RC_VALUE            'context' is not allowed for the scheme of
//                              'keyHandle'
TPM_RC
TPM2_SignSequenceStart(SignSequenceStart_In*  in,  // IN: input parameter list
                       SignSequenceStart_Out* out  // OUT: output parameter list
)
{
    OBJECT*         signObject = HandleToObject(in->keyHandle);
    TPMT_SIG_SCHEME scheme;
    //
    // Input Validation

    // The key has to be a signing key.
    if(signObject == NULL || !IsSigningObject(signObject))
        return TPM_RCS_KEY + RC_SignSequenceStart_keyHandle;

    // A signing sequence requires the private portion of the key to be loaded
    // (for example, HMAC initializes the running MAC from the sensitive area,
    // and some crypto backends may require the private key to start a sequence).
    if(signObject->attributes.publicOnly == SET)
        return TPM_RCS_KEY + RC_SignSequenceStart_keyHandle;

    // A restricted keyed hash key signs a digest, and TPM2_SignSequenceComplete()
    // has no validation (i.e., TPMT_TK_HASHCHECK) parameter, so restricted keyed
    // hash keys can't be supported by a signing sequence.
    if(signObject->publicArea.type == TPM_ALG_KEYEDHASH
       && IS_ATTRIBUTE(
           signObject->publicArea.objectAttributes, TPMA_OBJECT, restricted))
        return TPM_RCS_KEY + RC_SignSequenceStart_keyHandle;

    // A key that will be used for x.509 signatures can't be used to sign an
    // arbitrary message. TPM2_SignSequenceComplete() checks this as well; it is
    // checked here so that a sequence that could never be completed is never
    // started.
    if(IS_ATTRIBUTE(signObject->publicArea.objectAttributes, TPMA_OBJECT, x509sign))
        return TPM_RCS_ATTRIBUTES + RC_SignSequenceStart_keyHandle;

    // Fix the scheme of the sequence to the scheme of the key.
    if(!SelectSignSequenceScheme(signObject, &scheme))
        return TPM_RCS_SCHEME + RC_SignSequenceStart_keyHandle;

    // A context is only accepted by a scheme that has a use for it.
    if(in->context.t.size != 0 && !SignSequenceSchemeTakesContext(scheme.scheme))
        return TPM_RCS_VALUE + RC_SignSequenceStart_context;

    // Internal Data Update and Command Output
    // NOTE: Authorization of 'keyHandle' is not required here. It is checked
    // when TPM2_SignSequenceComplete() is called.
    return ObjectCreateSignSequence(
        signObject, &in->auth, &in->context, &out->sequenceHandle);
}

#endif  // CC_SignSequenceStart
