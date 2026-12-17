#include "Tpm.h"
#include "SequenceUpdate_fp.h"

#if CC_SequenceUpdate  // Conditional expansion of this file

/*(See part 3 specification)
// This function is used to add data to a sequence object.
*/
//  Return Type: TPM_RC
//      TPM_RC_MODE             'sequenceHandle' does not reference a hash, HMAC,
//                              event, or signing sequence object
TPM_RC
TPM2_SequenceUpdate(SequenceUpdate_In*  in,   // IN: input parameter list
                    SequenceUpdate_Out* out)  // OUT: Empty
{
    OBJECT*          object;
    SEQUENCE_OBJECT* sequenceObject;

    // Out parameter is not referenced in command action
    NOT_REFERENCED(out);

    // Input Validation

    // Get sequence object pointer
    object         = HandleToObject(in->sequenceHandle);
    sequenceObject = (SEQUENCE_OBJECT*)object;

    // Check that referenced object is a sequence object.
    if(!ObjectIsSequence(object))
    {
        return TPM_RCS_MODE + RC_SequenceUpdate_sequenceHandle;
    }

    pAssert_RC(object != NULL);
    // Internal Data Update

    if(object->attributes.eventSeq == SET)
    {
        // Update event sequence object
        UINT32 i;
        for(i = 0; i < HASH_COUNT; i++)
        {
            HASH_STATE hashState;
            // Rehydrate, update, and re-export sequence object
            CryptoHash_ImportState(&hashState, &sequenceObject->state.hash[i]);
            CryptoCommon_DigestUpdate2B(&hashState, &in->buffer.b);
            CryptoHash_ExportState(&hashState, &sequenceObject->state.hash[i]);
        }
    }
    else if(sequenceObject->attributes.hashSeq == SET)
    {
        HASH_STATE hashState;
        // Is this the first block of the sequence
        if(sequenceObject->attributes.firstBlock == CLEAR)
        {
            // If so, indicate that first block was received
            sequenceObject->attributes.firstBlock = SET;

            // Check the first block to see if the first block can contain
            // the TPM_GENERATED_VALUE.  If it does, it is not safe for
            // a ticket.
            if(CryptoCommon_TicketIsSafe(&in->buffer.b))
                sequenceObject->attributes.ticketSafe = SET;
        }
        // Update sequence object hash stack
        CryptoHash_ImportState(&hashState, &sequenceObject->state.hash[0]);
        CryptoCommon_DigestUpdate2B(&hashState, &in->buffer.b);
        CryptoHash_ExportState(&hashState, &sequenceObject->state.hash[0]);
    }
    else if(object->attributes.hmacSeq == SET)
    {
        HMAC_STATE hmacState;
        // Update sequence object HMAC stack
        CryptoHash_ImportHmacState(&hmacState, &sequenceObject->state.hmac);
        CryptoCommon_DigestUpdate2B(&hmacState.hashState, &in->buffer.b);
        CryptoHash_ExportHmacState(&hmacState, &sequenceObject->state.hmac);
        MemorySet(&hmacState, 0, sizeof(hmacState));
    }
#  if CC_SignSequenceStart
    else if(object->attributes.signSeq == SET)
    {
        // Update the running state of the signing sequence. The kind of state
        // that is kept depends on the signing scheme of the key that started the
        // sequence.
        return ObjectSignSequenceUpdate(sequenceObject, &in->buffer);
    }
#  endif  // CC_SignSequenceStart
#  if CC_VerifySequenceStart
    else if(object->attributes.verifySeq == SET)
    {
        // Update the running state of the verification sequence.
        return ObjectVerifySequenceUpdate(sequenceObject, &in->buffer);
    }
#  endif  // CC_VerifySequenceStart
    else
    {
        // Malformed internal sequence object. Something has gone wrong here.
        FAIL_RC(FATAL_ERROR_INTERNAL);
    }

    return TPM_RC_SUCCESS;
}

#endif  // CC_SequenceUpdate
