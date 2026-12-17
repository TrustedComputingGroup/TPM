//** Introduction
/*
    This clause contains the functions used for ticket computations.
*/

//** Includes
#include "Tpm.h"
#include "Marshal.h"

//** Functions

//*** CryptoCommon_TicketIsSafe()
// This function indicates if producing a ticket is safe.
// It checks if the leading bytes of an input buffer is TPM_GENERATED_VALUE
// or its substring of canonical form.  If so, it is not safe to produce ticket
// for an input buffer claiming to be TPM generated buffer
//  Return Type: BOOL
//      TRUE(1)         safe to produce ticket
//      FALSE(0)        not safe to produce ticket
BOOL CryptoCommon_TicketIsSafe(TPM2B* buffer)
{
    TPM_CONSTANTS32 valueToCompare = TPM_GENERATED_VALUE;
    BYTE            bufferToCompare[sizeof(valueToCompare)];
    BYTE*           marshalBuffer     = bufferToCompare;
    INT32           marshalBufferSize = sizeof(bufferToCompare);
    //
    // If the buffer size is less than the size of TPM_GENERATED_VALUE, assume
    // it is not safe to generate a ticket
    if(buffer->size < sizeof(valueToCompare))
        return FALSE;
    TPM_CONSTANTS32_Marshal(&valueToCompare, &marshalBuffer, &marshalBufferSize);
    if(MemoryEqual(buffer->buffer, bufferToCompare, sizeof(valueToCompare)))
        return FALSE;
    else
        return TRUE;
}

// Helper for CryptoCommon_TicketComputeVerified and
// CryptoCommon_TicketComputeDigestVerified.
// Computes a TPM_ST_VERIFIED or TPM_ST_DIGEST_VERIFIED ticket:
//   TPM_ST_VERIFIED:
//     HMAC(proof, (TPM_ST_VERIFIED | digest | keyName))
//   TPM_ST_DIGEST_VERIFIED:
//     HMAC(proof, (TPM_ST_DIGEST_VERIFIED | digest | keyName | digestAlg))
static TPM_RC TicketComputeVerifiedInternal(TPMI_RH_HIERARCHY hierarchy,
                                            TPM_ST            tag,
                                            TPM2B_DIGEST*     digest,
                                            TPM2B_NAME*       keyName,
                                            TPMI_ALG_HASH     digestAlg,
                                            TPMT_TK_VERIFIED* ticket)
{
    pAssert_RC(digest != NULL && keyName != NULL && ticket != NULL);
    pAssert_RC(tag == TPM_ST_VERIFIED
               || (tag == TPM_ST_DIGEST_VERIFIED
                   && CryptoHash_IsValidAlg(digestAlg, FALSE)));

    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;

    // Fill in ticket fields
    ticket->tag       = tag;
    ticket->hierarchy = hierarchy;
    if(tag == TPM_ST_DIGEST_VERIFIED)
    {
        ticket->metadata.digestVerified = digestAlg;
    }

    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Start HMAC using the proof value of the hierarchy as the HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);
    if(ticket->digest.t.size == 0)
    {
        FAIL_RC(TPM_RC_FAILURE);
    }

    // tag
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    // digest
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &digest->b);
    // key name
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &keyName->b);
    // digest algorithm (only for TPM_ST_DIGEST_VERIFIED)
    if(tag == TPM_ST_DIGEST_VERIFIED)
    {
        CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ALG_ID), digestAlg);
    }
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeVerified()
// This function creates a TPMT_TK_VERIFIED ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (TPM_ST_VERIFIED | digest | keyName))
//  Where:
//      HMAC()              an HMAC using the hash of proof
//      proof               a TPM secret value associated with the hierarchy
//                          associated with keyName
//      TPM_ST_VERIFIED     a value to differentiate the tickets
//      digest              the signed digest
//      keyName             the Name of the key that signed digest
*/
TPM_RC CryptoCommon_TicketComputeVerified(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    TPM2B_DIGEST*     digest,     // IN: digest
    TPM2B_NAME*       keyName,    // IN: name of key that signed the values
    TPMT_TK_VERIFIED* ticket      // OUT: verified ticket
)
{
    return TicketComputeVerifiedInternal(
        hierarchy, TPM_ST_VERIFIED, digest, keyName, TPM_ALG_NULL, ticket);
}

//*** CryptoCommon_TicketComputeDigestVerified()
// This function creates a TPM_ST_DIGEST_VERIFIED TPMT_TK_VERIFIED ticket.
//  The ticket is computed as:
//      HMAC(proof, (TPM_ST_DIGEST_VERIFIED | digest | keyName | digestAlg))
//  Where:
//      HMAC()                  an HMAC using the hash of proof
//      proof                   a TPM secret value associated with the hierarchy
//                              associated with keyName
//      TPM_ST_DIGEST_VERIFIED  a value to differentiate the tickets
//      digest                  the signed digest
//      keyName                 the Name of the key that signed digest
//      digestAlg               the hash algorithm used to produce digest
TPM_RC CryptoCommon_TicketComputeDigestVerified(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    TPM2B_DIGEST*     digest,     // IN: digest
    TPM2B_NAME*       keyName,    // IN: name of key that signed the values
    TPMI_ALG_HASH     digestAlg,  // IN: hash algorithm used to produce digest
    TPMT_TK_VERIFIED* ticket      // OUT: verified ticket
)
{
    pAssert_RC(hierarchy != TPM_RH_NULL);
    return TicketComputeVerifiedInternal(
        hierarchy, TPM_ST_DIGEST_VERIFIED, digest, keyName, digestAlg, ticket);
}

// See declaration in CryptoUtil.h
TPM_RC CryptoCommon_TicketMessageVerifiedBegin(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    HMAC_STATE*       hmacState   // OUT: HMAC state for the running ticket
)
{
    pAssert_RC(hierarchy != TPM_RH_NULL && hmacState != NULL);

    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;

    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
    {
        return result;
    }

    // Start the ticket HMAC
    UINT16 digestSize =
        CryptoCommon_HmacStart2B(hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);
    if(digestSize == 0)
    {
        FAIL_RC(TPM_RC_FAILURE);
    }

    // Add the tag
    CryptoCommon_DigestUpdateInt(hmacState, sizeof(TPM_ST), TPM_ST_MESSAGE_VERIFIED);

    return TPM_RC_SUCCESS;
}

// See declaration in CryptoUtil.h
TPM_RC CryptoCommon_TicketMessageVerifiedFinish(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy constant for ticket
    HMAC_STATE*       hmacState,  // IN: HMAC state for the running ticket
    TPM2B_NAME*       keyName,    // IN: name of key that signed the message
    TPMT_TK_VERIFIED* ticket      // OUT: verified ticket
)
{
    pAssert_RC(hierarchy != TPM_RH_NULL && hmacState != NULL && keyName != NULL
               && ticket != NULL);

    ticket->tag       = TPM_ST_MESSAGE_VERIFIED;
    ticket->hierarchy = hierarchy;

    // Add the key name
    CryptoCommon_DigestUpdate2B(&hmacState->hashState, &keyName->b);
    ticket->digest.t.size = CryptoHash_HmacEnd(
        hmacState, sizeof(ticket->digest.t.buffer), ticket->digest.t.buffer);

    return TPM_RC_SUCCESS;
}

// Initializes the HMAC_STATE required to validate one of the three types of
// TPMT_TK_VERIFIED tickets (and returns the size of the output HMAC, which
// depends on CONTEXT_INTEGRITY_HASH_ALG).
// Returns 0 on fatal errors (fetching the proof value, or starting an HMAC
// using CONTEXT_INTEGRITY_HASH_ALG).
static UINT16 TicketVerifiedHmacStart(const TPMT_TK_VERIFIED* ticket,
                                      HMAC_STATE*             hmacState)
{
    TPM2B_PROOF proof;
    UINT16      digestSize;

    if(HierarchyGetProof(ticket->hierarchy, &proof) != TPM_RC_SUCCESS)
    {
        return 0;
    }

    // Start HMAC using the proof value of the hierarchy as the HMAC key.
    digestSize =
        CryptoCommon_HmacStart2B(hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);
    if(digestSize == 0)
    {
        return 0;
    }

    CryptoCommon_DigestUpdateInt(hmacState, sizeof(TPM_ST), ticket->tag);
    return digestSize;
}

// Incorporates two optional buffers into a hash or HMAC state in order.
// A NULL buffer is not incorporated.
static void TicketUpdateBuffers(
    PHASH_STATE state, const TPM2B* buffer1, const TPM2B* buffer2)
{
    if(buffer1 != NULL)
    {
        CryptoCommon_DigestUpdate2B(state, buffer1);
    }
    if(buffer2 != NULL)
    {
        CryptoCommon_DigestUpdate2B(state, buffer2);
    }
}

// Verifies a TPM_ST_VERIFIED-tagged TPMT_TK_VERIFIED ticket.
// This type of ticket is produced by the legacy VerifySignature command.
static BOOL TicketVerifyVerified(const TPM2B*            buffer1,
                                 const TPM2B*            buffer2,
                                 const TPM2B_NAME*       keyName,
                                 const TPMT_TK_VERIFIED* ticket)
{
    TPM_ALG_ID   digestAlg;
    HASH_STATE   hashState;
    TPM2B_DIGEST msgDigest;
    HMAC_STATE   hmacState;
    TPM2B_DIGEST expectedDigest;

    // Grab the key's nameAlg from the name.
    // We expect that the signature used nameAlg as the e.g., ECDSA or RSA hash.
    // This quirk is documented in Part 3, PolicyAuthorize(), Edge Cases.
    // This means that if for whatever reason the signer did not use nameAlg
    // when signing the digest, the ticket will be functionally useless.
    if(keyName->t.size < 2)
    {
        return FALSE;
    }
    digestAlg = BYTE_ARRAY_TO_UINT16(keyName->t.name);
    if(!CryptoHash_IsValidAlg(digestAlg, FALSE))
    {
        return FALSE;
    }

    // Hash the buffers using the key's nameAlg.
    // That is, msgDigest = H_{nameAlg}( [ buffer1 ] || [ buffer2 ] )
    msgDigest.t.size = CryptoHash_HashStart(&hashState, digestAlg);
    TicketUpdateBuffers(&hashState, buffer1, buffer2);
    CryptoCommon_HashEnd2B(&hashState, &msgDigest.b);

    // Begin the HMAC computation for the ticket.
    expectedDigest.t.size = TicketVerifiedHmacStart(ticket, &hmacState);
    if(expectedDigest.t.size == 0)
    {
        return FALSE;
    }

    // Compute the HMAC, which for TPM_ST_VERIFIED tickets is:
    // HMAC_{contextAlg}(proof, (tag || msgDigest || keyName))
    // tag was already incorporated in TicketVerifiedHmacStart.
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &msgDigest.b);
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &keyName->b);
    CryptoCommon_HmacEnd2B(&hmacState, &expectedDigest.b);

    // Check the ticket's correctness.
    return MemoryEqual2B(&ticket->digest.b, &expectedDigest.b);
}

// Verifies a TPM_ST_DIGEST_VERIFIED-tagged TPMT_TK_VERIFIED ticket.
// This type of ticket is produced by VerifyDigestSignature.
static BOOL TicketVerifyDigestVerified(const TPM2B*            buffer1,
                                       const TPM2B*            buffer2,
                                       const TPM2B_NAME*       keyName,
                                       const TPMT_TK_VERIFIED* ticket)
{
    // Unlike TPM_ST_VERIFIED, a TPM_ST_DIGEST_VERIFIED ticket tells you what
    // hash algorithm was used.
    TPM_ALG_ID   digestAlg = ticket->metadata.digestVerified;
    HASH_STATE   hashState;
    TPM2B_DIGEST msgDigest;
    HMAC_STATE   hmacState;
    TPM2B_DIGEST expectedDigest;

    if(!CryptoHash_IsValidAlg(digestAlg, FALSE))
    {
        return FALSE;
    }

    // Hash the buffers using the digest algorithm associated with the ticket.
    // That is, msgDigest = H_{digestAlg}( [ buffer1 ] || [ buffer2 ] )
    msgDigest.t.size = CryptoHash_HashStart(&hashState, digestAlg);
    TicketUpdateBuffers(&hashState, buffer1, buffer2);
    CryptoCommon_HashEnd2B(&hashState, &msgDigest.b);

    // Begin the HMAC computation for the ticket.
    expectedDigest.t.size = TicketVerifiedHmacStart(ticket, &hmacState);
    if(expectedDigest.t.size == 0)
    {
        return FALSE;
    }

    // Compute the HMAC, which for TPM_ST_DIGEST_VERIFIED tickets is:
    // HMAC_{contextAlg}(proof, (tag || msgDigest || keyName || digestAlg))
    // tag was already incorporated in TicketVerifiedHmacStart.
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &msgDigest.b);
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &keyName->b);
    CryptoCommon_DigestUpdateInt(
        &hmacState, sizeof(TPM_ALG_ID), ticket->metadata.digestVerified);
    CryptoCommon_HmacEnd2B(&hmacState, &expectedDigest.b);

    // Check the ticket's correctness.
    return MemoryEqual2B(&ticket->digest.b, &expectedDigest.b);
}

// Verifies a TPM_ST_MESSAGE_VERIFIED-tagged TPMT_TK_VERIFIED ticket.
// This type of ticket is produced by VerifySequenceComplete.
static BOOL TicketVerifyMessageVerified(const TPM2B*            buffer1,
                                        const TPM2B*            buffer2,
                                        const TPM2B_NAME*       keyName,
                                        const TPMT_TK_VERIFIED* ticket)
{
    HMAC_STATE   hmacState;
    TPM2B_DIGEST expectedDigest;

    // Begin the HMAC computation for the ticket.
    expectedDigest.t.size = TicketVerifiedHmacStart(ticket, &hmacState);
    if(expectedDigest.t.size == 0)
    {
        return FALSE;
    }

    // Compute the HMAC, which for TPM_ST_MESSAGE_VERIFIED tickets is:
    // HMAC_{contextAlg}(proof, (tag || message || keyName))
    //   where message is the concatenation ( [ buffer1 ] || [ buffer2 ] )
    // tag was already incorporated in TicketVerifiedHmacStart.
    TicketUpdateBuffers(&hmacState.hashState, buffer1, buffer2);
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &keyName->b);
    CryptoCommon_HmacEnd2B(&hmacState, &expectedDigest.b);

    // Check the ticket's correctness.
    return MemoryEqual2B(&ticket->digest.b, &expectedDigest.b);
}

// See declaration in CryptoUtil.h
BOOL CryptoCommon_TicketVerify(
    const TPM2B*            buffer1,  // IN: first message/data buffer (optional)
    const TPM2B*            buffer2,  // IN: second message/data buffer (optional)
    const TPM2B_NAME*       keyName,  // IN: name of key that signed the values
    const TPMT_TK_VERIFIED* ticket    // IN: verified ticket to check
)
{
    pAssert_BOOL(keyName != NULL && ticket != NULL
                 && keyName->t.size <= sizeof(keyName->t.name));

    // TPM never issues a non-empty verified ticket for the NULL hierarchy.
    if(ticket->hierarchy == TPM_RH_NULL)
    {
        return FALSE;
    }

    switch(ticket->tag)
    {
        case TPM_ST_VERIFIED:
            return TicketVerifyVerified(buffer1, buffer2, keyName, ticket);
        case TPM_ST_DIGEST_VERIFIED:
            return TicketVerifyDigestVerified(buffer1, buffer2, keyName, ticket);
        case TPM_ST_MESSAGE_VERIFIED:
            return TicketVerifyMessageVerified(buffer1, buffer2, keyName, ticket);
        default:
            return FALSE;
    }
}

//*** CryptoCommon_TicketComputeAuth()
// This function creates a TPMT_TK_AUTH ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (type || timeout || timeEpoch || cpHash
//                        || policyRef || keyName))
//  where:
//      HMAC()      an HMAC using the hash of proof
//      proof       a TPM secret value associated with the hierarchy of the key
//                  associated with keyName.
//      type        a value to differentiate the tickets.  It could be either
//                  TPM_ST_AUTH_SECRET or TPM_ST_AUTH_SIGNED
//      timeout     TPM-specific value indicating when the authorization expires
//      timeEpoch   TPM-specific value indicating the epoch for the timeout
//      cpHash      optional hash (digest only) of the authorized command
//      policyRef   optional reference to a policy value
//      keyName name of the key that signed the authorization
*/
TPM_RC CryptoCommon_TicketComputeAuth(
    TPM_ST            type,            // IN: the type of ticket.
    TPMI_RH_HIERARCHY hierarchy,       // IN: hierarchy constant for ticket
    UINT64            timeout,         // IN: timeout
    BOOL              expiresOnReset,  // IN: flag to indicate if ticket expires on
                                       //      TPM Reset
    TPM2B_DIGEST* cpHashA,             // IN: input cpHashA
    TPM2B_NONCE*  policyRef,           // IN: input policyRef
    TPM2B_NAME*   entityName,          // IN: name of entity
    TPMT_TK_AUTH* ticket               // OUT: Created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;
    //
    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = type;
    ticket->hierarchy = hierarchy;

    // Start HMAC with hierarchy proof as the HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_AUTH_SECRET or TPM_ST_AUTH_SIGNED,
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(UINT16), ticket->tag);
    // cpHash
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &cpHashA->b);
    //  policyRef
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &policyRef->b);
    //  keyName
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &entityName->b);
    //  timeout
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(timeout), timeout);
    if(timeout != 0)
    {
        //  epoch
        CryptoCommon_DigestUpdateInt(
            &hmacState.hashState, sizeof(CLOCK_NONCE), g_timeEpoch);
        // reset count
        if(expiresOnReset)
            CryptoCommon_DigestUpdateInt(
                &hmacState.hashState, sizeof(gp.totalResetCount), gp.totalResetCount);
    }
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeHashCheck()
// This function creates a TPMT_TK_HASHCHECK ticket.
/*(See part 2 specification)
//  The ticket is computed as:
//      HMAC(proof, (TPM_ST_HASHCHECK || digest ))
//  where:
//      HMAC()  an HMAC using the hash of proof
//      proof   a TPM secret value associated with the hierarchy
//      TPM_ST_HASHCHECK
//              a value to differentiate the tickets
//      digest  the digest of the data
*/
TPM_RC CryptoCommon_TicketComputeHashCheck(
    TPMI_RH_HIERARCHY  hierarchy,  // IN: hierarchy constant for ticket
    TPM_ALG_ID         hashAlg,    // IN: the hash algorithm for 'digest'
    TPM2B_DIGEST*      digest,     // IN: input digest
    TPMT_TK_HASHCHECK* ticket      // OUT: Created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;
    //
    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = TPM_ST_HASHCHECK;
    ticket->hierarchy = hierarchy;

    // Start HMAC using hierarchy proof as HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_HASHCHECK
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    //  hash algorithm
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(hashAlg), hashAlg);
    //  digest
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &digest->b);
    // done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}

//*** CryptoCommon_TicketComputeCreation()
// This function creates a TPMT_TK_CREATION ticket.
/*(See part 2 specification)
// The ticket is computed as:
//      HMAC(proof, (TPM_ST_CREATION || Name || hash(TPMS_CREATION_DATA)))
//  Where:
//  HMAC()  an HMAC using the hash of proof
//  proof   a TPM secret value associated with the hierarchy associated with Name
//  TPM_ST_VERIFIED     a value to differentiate the tickets
//  Name    the Name of the object to which the creation data is to be associated
//  TPMS_CREATION_DATA  the creation data structure associated with Name
*/
TPM_RC CryptoCommon_TicketComputeCreation(
    TPMI_RH_HIERARCHY hierarchy,  // IN: hierarchy for ticket
    TPM2B_NAME*       name,       // IN: object name
    TPM2B_DIGEST*     creation,   // IN: creation hash
    TPMT_TK_CREATION* ticket      // OUT: created ticket
)
{
    TPM_RC      result = TPM_RC_SUCCESS;
    TPM2B_PROOF proof;
    HMAC_STATE  hmacState;

    // Get proper proof
    result = HierarchyGetProof(hierarchy, &proof);
    if(result != TPM_RC_SUCCESS)
        return result;

    // Fill in ticket fields
    ticket->tag       = TPM_ST_CREATION;
    ticket->hierarchy = hierarchy;

    // Start HMAC using hierarchy proof as HMAC key
    ticket->digest.t.size =
        CryptoCommon_HmacStart2B(&hmacState, CONTEXT_INTEGRITY_HASH_ALG, &proof.b);
    MemorySet(proof.b.buffer, 0, proof.b.size);

    //  TPM_ST_CREATION
    CryptoCommon_DigestUpdateInt(&hmacState, sizeof(TPM_ST), ticket->tag);
    //  name if provided
    if(name != NULL)
        CryptoCommon_DigestUpdate2B(&hmacState.hashState, &name->b);
    //  creation hash
    CryptoCommon_DigestUpdate2B(&hmacState.hashState, &creation->b);
    // Done
    CryptoCommon_HmacEnd2B(&hmacState, &ticket->digest.b);

    return TPM_RC_SUCCESS;
}
