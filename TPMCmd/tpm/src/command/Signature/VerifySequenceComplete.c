#include "Tpm.h"
#include "VerifySequenceComplete_fp.h"

#if CC_VerifySequenceComplete  // Conditional expansion of this file

/*(See part 3 specification)
// use a loaded key to validate a signature on a message that has been
// incorporated into a signature verification sequence started with
// TPM2_VerifySequenceStart using one or more alls to`TPM2_SequenceUpdate.
*/
//  Return Type: TPM_RC
//      TPM_RC_MODE             'sequenceHandle' does not reference a signature
//                              verification sequence object
//      TPM_RC_SCHEME           'signature' is not the scheme that the sequence
//                              was started with
//      TPM_RC_SIGNATURE        the signature is not genuine
//      TPM_RC_SIGN_CONTEXT_KEY 'keyHandle' does not reference the key that
//                              started the sequence
TPM_RC
TPM2_VerifySequenceComplete(
    VerifySequenceComplete_In*  in,  // IN: input parameter list
    VerifySequenceComplete_Out* out  // OUT: output parameter list
)
{
    SEQUENCE_OBJECT* sequenceObject =
        (SEQUENCE_OBJECT*)HandleToObject(in->sequenceHandle);
    OBJECT*               signObject = HandleToObject(in->keyHandle);
    VERIFICATION_SEQUENCE sequence;
    TPM_RC                result;
    //
    // Input Validation
    pAssert_RC(sequenceObject != NULL && signObject != NULL);

    // The input handle has to be a verification sequence object. In particular, a
    // hash or HMAC sequence is not acceptable because its running state is not
    // bound to a key.
    if(sequenceObject->attributes.verifySeq == CLEAR)
    {
        return TPM_RCS_MODE + RC_VerifySequenceComplete_sequenceHandle;
    }

    // The signature has to be checked with the key that started the sequence. The
    // key is identified by its Name because the object could have been flushed and
    // reloaded while the sequence was in progress.
    if(!MemoryEqual2B(&sequenceObject->state.verify.keyName.b, &signObject->name.b))
    {
        return TPM_RC_SIGN_CONTEXT_KEY + RC_VerifySequenceComplete_keyHandle;
    }

    // Internal Data Update
    // Rehydrate the verification state into a local copy so that a failed
    // verification leaves the sequence object intact; it is only flushed if the
    // signature is genuine.
    result =
        CryptoCommon_VerifySequenceImport(&sequenceObject->state.verify, &sequence);
    if(result == TPM_RC_SUCCESS)
    {
        result = CryptoCommon_VerifySequenceFinish(
            &sequence, signObject, &in->signature, &out->validation);
    }
    CryptoCommon_VerifySequenceFree(&sequence);

    if(result != TPM_RC_SUCCESS)
    {
        return RcSafeAddToResult(result, RC_VerifySequenceComplete_signature);
    }

    // The signature is genuine, so the sequence object has done its job. Mark it
    // as evict so that it is flushed on the way out.
    sequenceObject->attributes.evict = SET;

    return TPM_RC_SUCCESS;
}

#endif  // CC_VerifySequenceComplete
