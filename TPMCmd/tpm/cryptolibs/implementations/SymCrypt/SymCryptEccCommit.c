#include "Tpm.h"
#include <CryptoEcc_Interface.h>
#include <CryptoKdf_Interface.h>
#include <CryptoUtil.h>
#include <SymCrypt/SymCryptEccInternal.h>

#if ALG_ECC

// ============================================================================
// Commit state
// ============================================================================

//*** CryptoEcc_GenerateR()
// Compute the commit random value r for a split or two-phase EC operation
// (Part 1). r is derived by KDFa from the per-Reset secret nonce
// gr.commitNonce so it is never exposed outside the TPM, and is rejection
// sampled until 0 < r < n.
//
// c == NULL: commit phase. Generate r for TPM2_Commit at the current counter.
// c != NULL: completion phase. Re-derive the r that TPM2_Commit computed for
//            counter *c. Returns FALSE if *c was never committed or
//            already consumed (commitArray bit CLEAR) or is outside the valid
//            counter window.
//
//  Return Type: BOOL
//      TRUE            r value computed
//      FALSE           no r value computed
//
BOOL CryptoEcc_GenerateR(TPM2B_ECC_PARAMETER* r,  // OUT: generated r
                         UINT16* c,  // IN: completion counter, NULL in commit phase
                         TPMI_ECC_CURVE curveID,  // IN: curve
                         TPM2B_NAME*    name      // IN: key name
)
{
    // This holds the marshaled commit counter.
    TPM2B_TYPE(8B, 8);
    TPM2B_8B         cntr = {{8, {0}}};
    UINT32           iterations;
    const ECC_CURVE* curve        = CryptoEcc_Internal_GetCurve(curveID);
    const TPM2B*     n            = curve == NULL ? NULL : curve->curveData->n;
    UINT64           currentCount = gr.commitCounter;
    const TPM2B*     keyName      = name == NULL ? NULL : &name->b;

    if(r == NULL || n == NULL)
        return FALSE;

    // Completion phase: reconstruct the counter value that was current when
    // TPM2_Commit generated this r.
    if(c != NULL)
    {
        UINT16 t1;

        // if the array bit is not set, can't use the value.
        if(!TEST_BIT((*c & COMMIT_INDEX_MASK), gr.commitArray))
            return FALSE;

        // If it is the sign phase, figure out what the counter value was
        // when the commitment was made.
        //
        // When gr.commitArray has less than 64K bits, the extra
        // bits of 'c' are used as a check to make sure that the
        // signing operation is not using an out of range count value
        t1 = (UINT16)currentCount;

        // If the lower bits of c are greater or equal to the lower bits of t1
        // then the upper bits of t1 must be one more than the upper bits
        // of c
        if((*c & COMMIT_INDEX_MASK) >= (t1 & COMMIT_INDEX_MASK))
            // Since the counter is behind, reduce the current count
            currentCount = currentCount - (COMMIT_INDEX_MASK + 1);

        t1 = (UINT16)currentCount;
        if((t1 & ~COMMIT_INDEX_MASK) != (*c & ~COMMIT_INDEX_MASK))
            return FALSE;

        // set the counter to the value that was
        // present when the commitment was made
        currentCount = (currentCount & 0xffffffffffff0000) | *c;
    }

    // Marshal the count value to a TPM2B buffer for the KDF
    cntr.t.size = sizeof(currentCount);
    UINT64_TO_BYTE_ARRAY(currentCount, cntr.t.buffer);

    // KDFa may produce a candidate that is not in range (0 < r < n), so
    // reject and retry until one is.
    // KDFa writes n->size bytes into r->t.buffer, so the curve order must fit.
    pAssert_BOOL(n->size <= sizeof(r->t.buffer));
    r->t.size = n->size;

    // Arbitrary upper limit on the number of times that we can look for
    // a suitable random value.  The normal number of tries will be 1.
    for(iterations = 1; iterations < 1000000;)
    {
        CryptoKdf_KDFa(CONTEXT_INTEGRITY_HASH_ALG,  // hashAlg
                       &gr.commitNonce.b,           // key
                       COMMIT_STRING,               // label
                       keyName,                     // contextU
                       &cntr.b,                     // contextV
                       n->size * 8,                 // sizeInBits
                       r->t.buffer,                 // keyStream
                       &iterations,                 // counterInOut
                       0);                          // blocks

        // r must satisfy 0 < r < n. The comparison is constant time so the
        // secret candidate does not leak through timing.
        BOOL rInRange = FALSE;
        if(Sc_UnsignedIsInOpenRange(
               r->b.buffer, r->b.size, n->buffer, n->size, &rInRange)
           != SYMCRYPT_NO_ERROR)
            break;
        if(rInRange)
            return TRUE;

        // otherwise, try again
    }

    SymCryptWipeKnownSize(r->t.buffer, sizeof(r->t.buffer));
    r->t.size = 0;
    return FALSE;
}

//*** CryptoEcc_Commit()
// Called when the count value is committed. The gr.commitArray value associated
// with the current count value is SET and gr.commitCounter is incremented. The
// low-order 16 bits of the old value of the counter is returned.
//
//  Return Type: UINT16
//      low-order 16 bits of the previous commit counter
//
// Specification Remarks:
//  - Reached directly from TPM2_Commit and TPM2_EC_Ephemeral.
//
UINT16
CryptoEcc_Commit(void)
{
    UINT16 oldCount = (UINT16)gr.commitCounter;

    gr.commitCounter++;
    SET_BIT(oldCount & COMMIT_INDEX_MASK, gr.commitArray);
    return oldCount;
}

//*** CryptoEcc_EndCommit()
// Called when the signing operation using the committed value is completed. It
// clears the gr.commitArray bit associated with the count value so that it can't
// be used again.
//
//  Return Type: void
//
// Specification Remarks:
//  - Reached directly from TPM2_ZGen_2Phase, and from CryptoEcc_Sign when the
//    ECDAA split path completes successfully (but ECDAA is not supported).
//
void CryptoEcc_EndCommit(UINT16 c)  // IN: commit counter
{
    CLEAR_BIT((c & COMMIT_INDEX_MASK), gr.commitArray);
}

#endif  // ALG_ECC
