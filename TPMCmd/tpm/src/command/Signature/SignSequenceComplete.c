#include "Tpm.h"
#include "SignSequenceComplete_fp.h"

#if CC_SignSequenceComplete  // Conditional expansion of this file

/*(See part 3 specification)
// use a loaded key to sign a message that has been incorporated into a
// signature signing sequence started with TPM2_SignSequenceStart()
*/
//  Return Type: TPM_RC
//      TPM_RC_ATTRIBUTES       'keyHandle' has the x509sign attribute SET and
//                              can't be used to sign an arbitrary message
//      TPM_RC_MODE             'sequenceHandle' does not reference a signing
//                              sequence object
//      TPM_RC_SIGN_CONTEXT_KEY 'keyHandle' does not reference the key that
//                              started the sequence
//      TPM_RC_VALUE            'keyHandle' is restricted and the message begins
//                              with TPM_GENERATED_VALUE
TPM_RC
TPM2_SignSequenceComplete(SignSequenceComplete_In*  in,  // IN: input parameter list
                          SignSequenceComplete_Out* out  // OUT: output parameter list
)
{
    SEQUENCE_OBJECT* sequenceObject =
        (SEQUENCE_OBJECT*)HandleToObject(in->sequenceHandle);
    OBJECT*            signObject = HandleToObject(in->keyHandle);
    SIGNATURE_SEQUENCE sequence;
    TPM_RC             result;
    //
    // Input Validation
    pAssert_RC(sequenceObject != NULL && signObject != NULL);

    // The input handle has to be a signing sequence object. In particular, a
    // hash or HMAC sequence is not acceptable because its running state is not
    // bound to a key.
    if(sequenceObject->attributes.signSeq == CLEAR)
    {
        return TPM_RCS_MODE + RC_SignSequenceComplete_sequenceHandle;
    }

    // The signature has to be completed with the key that started it. The key is
    // identified by its Name because the object could have been flushed and
    // reloaded while the sequence was in progress.
    if(!MemoryEqual2B(&sequenceObject->state.sign.keyName.b, &signObject->name.b))
    {
        return TPM_RC_SIGN_CONTEXT_KEY + RC_SignSequenceComplete_keyHandle;
    }

    // A key that will be used for x.509 signatures can't be used to sign an
    // arbitrary message.
    if(IS_ATTRIBUTE(signObject->publicArea.objectAttributes, TPMA_OBJECT, x509sign))
    {
        return TPM_RCS_ATTRIBUTES + RC_SignSequenceComplete_keyHandle;
    }

    // If the key is restricted, the message must not begin with
    // TPM_GENERATED_VALUE. This is checked conservatively: a first block that is
    // too short to be compared against TPM_GENERATED_VALUE is treated as unsafe
    // because a later block could supply the rest of the value.
    if(IS_ATTRIBUTE(signObject->publicArea.objectAttributes, TPMA_OBJECT, restricted))
    {
        BOOL safe;
        // The message is safe to sign if:
        // 1. the state is not NEW and the first block that was passed was
        // large enough (>4 bytes) and did not begin with TPM_GENERATED_VALUE, or
        // 2. the state is NEW and the final block being passed in does not
        // begin with TPM_GENERATED_VALUE.
        if(sequenceObject->state.sign.safe != MESSAGE_STATE_NEW)
        {
            safe = (sequenceObject->state.sign.safe
                    == MESSAGE_STATE_SAFE_FOR_RESTRICTED);
        }
        else
        {
            safe = CryptoCommon_TicketIsSafe(&in->buffer.b);
        }

        if(!safe)
        {
            return TPM_RCS_VALUE + RC_SignSequenceComplete_buffer;
        }
    }

    // Internal Data Update
    // Mark the sequence object as evict so that it is flushed on the way out.
    // The sequence is consumed by this command whether or not a signature is
    // produced, because the running state is modified below.
    sequenceObject->attributes.evict = SET;

    // Rehydrate the sequence into a local copy, incorporate any trailing data,
    // and complete the signature.
    result = CryptoCommon_SignSequenceImport(&sequenceObject->state.sign, &sequence);
    if(result == TPM_RC_SUCCESS)
    {
        result = CryptoCommon_SignSequenceUpdate2B(&sequence, &in->buffer.b);
    }
    if(result == TPM_RC_SUCCESS)
    {
        result =
            CryptoCommon_SignSequenceFinish(&sequence, signObject, &out->signature);
    }
    CryptoCommon_SignSequenceFree(&sequence);

    return result;
}

#endif  // CC_SignSequenceComplete
