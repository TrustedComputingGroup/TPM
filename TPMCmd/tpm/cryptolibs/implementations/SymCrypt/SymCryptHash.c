#include "Tpm.h"
#include "CryptoSym_Interface.h"
#include "private/CryptCmac_fp.h"

FOR_EACH_HASH(HASH_DEF_TEMPLATE)
HASH_DEF NULL_Def = {.method = {0}};

#define HASH_DEF_ENTRY(HASH, Hash) &Hash##_Def,
static const PHASH_DEF HashDefArray[] = {FOR_EACH_HASH(HASH_DEF_ENTRY) & NULL_Def};
#undef HASH_DEF_ENTRY

//*** CryptoHash_IsValidAlg()
// Tests whether hashAlg is a valid implemented hash. When isAlgNullValid
// is TRUE, TPM_ALG_NULL also counts as valid.
BOOL CryptoHash_IsValidAlg(TPM_ALG_ID hashAlg,  // IN: the algorithm to check
                           BOOL isAlgNullValid  // IN: TRUE if TPM_ALG_NULL is valid
)
{
    if(hashAlg == TPM_ALG_NULL)
        return isAlgNullValid;
    return CryptoHash_GetHashDef(hashAlg) != &NULL_Def;
}

//*** CryptoHash_GetHashDef()
// Returns &NULL_Def for TPM_ALG_NULL or unrecognized algorithms.
PHASH_DEF
CryptoHash_GetHashDef(TPM_ALG_ID hashAlg)
{
#define GET_DEF(HASH, Hash)  \
    case ALG_##HASH##_VALUE: \
        return &Hash##_Def;
    switch(hashAlg)
    {
        FOR_EACH_HASH(GET_DEF)
        default:
            return &NULL_Def;
    }
#undef GET_DEF
}

//*** CryptoHash_GetAlgByIndex()
// Iterator over implemented hashes. Returns TPM_ALG_NULL for
// out-of-range indices so callers can use NULL as a stop value.
LIB_EXPORT TPM_ALG_ID CryptoHash_GetAlgByIndex(UINT32 index  // IN: the index
)
{
    TPM_ALG_ID hashAlg;
    if(index >= HASH_COUNT)
        hashAlg = TPM_ALG_NULL;
    else
        hashAlg = HashDefArray[index]->hashAlg;
    return hashAlg;
}

//*** CryptoHash_LibInit()
LIB_EXPORT BOOL CryptoHash_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

//*** CryptoHash_LibStartup()
// Called by TPM2_Startup and verifies HashDefArray size matches HASH_COUNT.
LIB_EXPORT BOOL CryptoHash_LibStartup(void)
{
    int i = sizeof(HashDefArray) / sizeof(PHASH_DEF) - 1;
    return (i == HASH_COUNT);
}

#if SIMULATION
//*** CryptoHash_LibSimulationEnd()
LIB_EXPORT void CryptoHash_LibSimulationEnd(void)
{
}
#endif

//*** CryptoHash_ExportState()
// Serializes a hash (or inner HMAC / SMAC) state for TPM2_ContextSave.
void CryptoHash_ExportState(
    PCHASH_STATE       internalFmt,  // IN:  library-internal state
    PEXPORT_HASH_STATE externalFmt   // OUT: exported hash state
)
{
    // Write hashAlg before the TPM_ALG_NULL early-return so the
    // envelope is deterministic. ImportState mirrors this ordering.
    externalFmt->hashAlg = internalFmt->hashAlg;
    if(internalFmt->hashAlg == TPM_ALG_NULL)
        return;

    externalFmt->type = internalFmt->type;

    switch(internalFmt->type)
    {
        case HASH_STATE_HASH:
        case HASH_STATE_HMAC:  // This function is called internally by CryptoHash_ExportHmacState
            HASH_STATE_EXPORT(externalFmt, internalFmt);
            break;
#if SMAC_IMPLEMENTED
        case HASH_STATE_SMAC:
            SMAC_STATE_EXPORT(externalFmt, internalFmt);
            break;
#endif
        default:
            FAIL_VOID(FATAL_ERROR_CRYPTO);
    }
}

//*** CryptoHash_ImportState()
// Deserializes a hash (or inner HMAC / SMAC) state exported by CryptoHash_ExportState.
// Fails closed on corruption: Context_spt.c has already HMAC-verified
// the wrapping context, so reaching here with SymCrypt rejecting the
// inner blob or an unrecognized type tag means tampering — continuing
// with undefined state is worse than a fatal abort.
void CryptoHash_ImportState(
    PHASH_STATE         internalFmt,  // OUT: library-internal state
    PCEXPORT_HASH_STATE externalFmt   // IN:  exported hash state
)
{
    internalFmt->hashAlg = externalFmt->hashAlg;
    if(internalFmt->hashAlg == TPM_ALG_NULL)
    {
        // Well-defined empty state so callers never see stale type/def
        // paired with a NULL algorithm.
        internalFmt->type = HASH_STATE_EMPTY;
        internalFmt->def  = NULL;
        return;
    }

    // SMAC states carry hashAlg == TPM_ALG_ERROR (0) from the MemorySet
    // in CryptoHash_MacStart — that's != TPM_ALG_NULL, so they reach here.
    internalFmt->type = externalFmt->type;

    switch(internalFmt->type)
    {
        case HASH_STATE_HASH:
        case HASH_STATE_HMAC:  // This function is called internally by CryptoHash_ImportHmacState
            internalFmt->def = CryptoHash_GetHashDef(internalFmt->hashAlg);
            if(HASH_STATE_IMPORT(internalFmt, externalFmt) != SYMCRYPT_NO_ERROR)
                FAIL_VOID(FATAL_ERROR_CRYPTO);
            break;
#if SMAC_IMPLEMENTED
        case HASH_STATE_SMAC:
            SMAC_STATE_IMPORT(internalFmt, externalFmt);
            break;
#endif
        default:
            FAIL_VOID(FATAL_ERROR_CRYPTO);
    }
}

//*** CryptoHash_ExportHmacState()
// Serializes an HMAC (or SMAC) state for TPM2_ContextSave.
void CryptoHash_ExportHmacState(
    PCHMAC_STATE       internalFmt,  // IN:  library-internal HMAC state
    PEXPORT_HMAC_STATE externalFmt   // OUT: exported HMAC state
)
{
    CryptoHash_ExportState(&internalFmt->hashState, &externalFmt->hashState);
    // hmacKey is only used for an active HMAC; HMAC_STATE can also hold an SMAC
    // (HASH_STATE_SMAC), which stores its state inside hashState.
    if(internalFmt->hashState.type == HASH_STATE_HMAC)
    {
        externalFmt->hmacKey = internalFmt->hmacKey;
    }
}

//*** CryptoHash_ImportHmacState()
// Deserializes an HMAC state exported by CryptoHash_ExportHmacState.
void CryptoHash_ImportHmacState(
    PHMAC_STATE         internalFmt,  // OUT: library-internal HMAC state
    PCEXPORT_HMAC_STATE externalFmt   // IN:  exported HMAC state
)
{
    CryptoHash_ImportState(&internalFmt->hashState, &externalFmt->hashState);
    // hmacKey is only used for an active HMAC; HMAC_STATE can also hold an SMAC
    // (HASH_STATE_SMAC), which stores its state inside hashState.
    if(internalFmt->hashState.type == HASH_STATE_HMAC)
    {
        internalFmt->hmacKey = externalFmt->hmacKey;
    }
}

//*** CryptoHash_HashStart()
// Starts a hash sequence. Returns the digest size, or 0 for TPM_ALG_NULL.
LIB_EXPORT UINT16 CryptoHash_HashStart(
    PHASH_STATE hashState,  // OUT: running hash state
    TPM_ALG_ID  hashAlg     // IN:  hash algorithm
)
{
    UINT16 retVal;

    TPM_DO_SELF_TEST(hashAlg);

    hashState->hashAlg = hashAlg;
    if(hashAlg == TPM_ALG_NULL)
    {
        retVal = 0;
    }
    else
    {
        hashState->def = CryptoHash_GetHashDef(hashAlg);
        HASH_START(hashState);
        retVal = hashState->def->digestSize;
    }
    hashState->type = HASH_STATE_HASH;
    return retVal;
}

//*** CryptoHash_DigestUpdate()
// Appends data to a hash, HMAC, or SMAC sequence.
void CryptoHash_DigestUpdate(PHASH_STATE hashState,  // IN:  context
                             UINT32      dataSize,   // IN:  bytes to append
                             const BYTE* data        // IN:  buffer
)
{
    if(hashState->hashAlg != TPM_ALG_NULL)
    {
        if((hashState->type == HASH_STATE_HASH)
           || (hashState->type == HASH_STATE_HMAC))
            HASH_DATA(hashState, dataSize, data);
#if SMAC_IMPLEMENTED
        else if(hashState->type == HASH_STATE_SMAC)
            (hashState->state.smac.smacMethods.data)(
                &hashState->state.smac.state, dataSize, data);
#endif
        else
            FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    return;
}

//*** HashEnd()
// Local helper that closes a hash sequence and returns up to dOutSize
// bytes of digest.
static UINT16 HashEnd(PHASH_STATE hashState,  // IN:  state
                      UINT32      dOutSize,   // IN:  receive buffer size
                      PBYTE       dOut        // OUT: receive buffer
)
{
    BYTE temp[MAX_DIGEST_SIZE];
    if((hashState->hashAlg == TPM_ALG_NULL) || (hashState->type != HASH_STATE_HASH))
        dOutSize = 0;
    if(dOutSize > 0)
    {
        // def is populated by HashStart / ImportState / HmacStart.
        dOutSize = MIN(dOutSize, hashState->def->digestSize);
        HASH_END(hashState, temp);
        memcpy(dOut, &temp, dOutSize);
    }
    // temp may carry an HMAC inner digest (reached via HmacEnd). Use
    // SymCryptWipeKnownSize so the compiler can't DSE the wipe.
    SymCryptWipeKnownSize(temp, sizeof(temp));
    hashState->type = HASH_STATE_EMPTY;
    return (UINT16)dOutSize;
}

//*** CryptoHash_HashEnd()
// Completes a hash and writes up to dOutSize bytes of digest to dOut.
LIB_EXPORT UINT16 CryptoHash_HashEnd(PHASH_STATE hashState,  // IN:  hash state
                                     UINT32      dOutSize,  // IN:  digest buffer size
                                     BYTE*       dOut       // OUT: digest buffer
)
{
    pAssert_ZERO(hashState->type == HASH_STATE_HASH);
    return HashEnd(hashState, dOutSize, dOut);
}

//*** CryptoHash_HmacEnd()
// Completes an HMAC (finish inner hash, then hash(oPadKey || innerDigest)).
// For SMAC sequences, dispatches to the SMAC end method instead.
LIB_EXPORT UINT16 CryptoHash_HmacEnd(PHMAC_STATE state,     // IN:  state
                                     UINT32      dOutSize,  // IN:  buffer size
                                     BYTE*       dOut       // OUT: buffer
)
{
    BYTE        temp[MAX_DIGEST_SIZE];
    PHASH_STATE hState = (PHASH_STATE)&state->hashState;
    UINT16      retVal;

#if SMAC_IMPLEMENTED
    if(hState->type == HASH_STATE_SMAC)
        return (state->hashState.state.smac.smacMethods.end)(
            &state->hashState.state.smac.state, dOutSize, dOut);
#endif
    pAssert_ZERO(hState->type == HASH_STATE_HMAC);
    hState->def  = CryptoHash_GetHashDef(hState->hashAlg);
    hState->type = HASH_STATE_HASH;
    if(hState->hashAlg == TPM_ALG_NULL)
        dOutSize = 0;
    else
    {
        HashEnd(hState, hState->def->digestSize, temp);
        CryptoHash_HashStart(hState, hState->hashAlg);
        CryptoHash_DigestUpdate(
            hState, state->hmacKey.t.size, state->hmacKey.t.buffer);
        CryptoHash_DigestUpdate(hState, hState->def->digestSize, temp);
    }
    retVal = HashEnd(hState, dOutSize, dOut);
    // Wipe inner-hash digest that sat alongside the oPad-derived key.
    SymCryptWipeKnownSize(temp, sizeof(temp));
    return retVal;
}

//*** CryptoHash_HmacStart()
// Starts an HMAC: key is reduced if > block size, stored XORed with
// iPad in hmacKey, initial inner hash primed. Returns digest size.
LIB_EXPORT UINT16 CryptoHash_HmacStart(PHMAC_STATE state,    // IN/OUT: state buffer
                                       TPM_ALG_ID  hashAlg,  // IN:     hash algorithm
                                       UINT16      keySize,  // IN:     HMAC key size
                                       const BYTE* key       // IN:     HMAC key
)
{
    PHASH_DEF hashDef;
    BYTE*     pb;
    UINT32    i;

    hashDef = CryptoHash_GetHashDef(hashAlg);
    if(hashDef->digestSize != 0)
    {
        if(keySize > hashDef->blockSize)
        {
            state->hmacKey.t.size = CryptoCommon_HashBlock(
                hashAlg, keySize, key, hashDef->digestSize, state->hmacKey.t.buffer);
        }
        else
        {
            memcpy(state->hmacKey.t.buffer, key, keySize);
            state->hmacKey.t.size = keySize;
        }
        // XOR key with iPad (0x36) and zero-pad the tail to a full block.
        pb = state->hmacKey.t.buffer;
        for(i = state->hmacKey.t.size; i > 0; i--)
            *pb++ ^= 0x36;
        for(i = hashDef->blockSize - state->hmacKey.t.size; i > 0; i--)
            *pb++ = 0x36;

        state->hmacKey.t.size = hashDef->blockSize;

        CryptoHash_HashStart((PHASH_STATE)state, hashAlg);
        CryptoHash_DigestUpdate(
            (PHASH_STATE)state, state->hmacKey.t.size, state->hmacKey.t.buffer);
        // Rotate iPad → oPad so the same buffer serves HmacEnd.
        for(pb = state->hmacKey.t.buffer, i = hashDef->blockSize; i > 0; i--)
            *pb++ ^= (0x5c ^ 0x36);
    }
    state->hashState.hashAlg = hashAlg;
    state->hashState.type    = HASH_STATE_HMAC;

    return hashDef->digestSize;
}

//*** CryptCmacData()
// Appends data to a CMAC sequence. The final block is deferred to
// CryptCmacEnd so the K1/K2 subkey can be applied first.
void CryptCmacData(SMAC_STATES* state, UINT32 size, const BYTE* buffer)
{
    tpmCmacState_t*         cmacState     = &state->cmac;
    TPM_ALG_ID              algorithm     = cmacState->symAlg;
    BYTE*                   key           = cmacState->symKey.t.buffer;
    UINT16                  keySizeInBits = cmacState->keySizeBits;
    tpmCryptKeySchedule_t   keySchedule;
    TpmCryptSetSymKeyCall_t encrypt;

    switch(algorithm)
    {
        FOR_EACH_SYM(ENCRYPT_CASE)
        default:
            FAIL_VOID(FATAL_ERROR_INTERNAL);
    }
    while(size > 0)
    {
        if(cmacState->bcount == cmacState->iv.t.size)
        {
            ENCRYPT(&keySchedule, cmacState->iv.t.buffer, cmacState->iv.t.buffer);
            cmacState->bcount = 0;
        }
        for(; (size > 0) && (cmacState->bcount < cmacState->iv.t.size);
            size--, cmacState->bcount++)
        {
            cmacState->iv.t.buffer[cmacState->bcount] ^= *buffer++;
        }
    }
    SymCryptWipeKnownSize(&keySchedule, sizeof(keySchedule));
}

//*** CryptCmacEnd()
// Finishes a CMAC: pads the last block, selects K1/K2, encrypts, and
// returns up to outSize bytes of MAC.
UINT16
CryptCmacEnd(SMAC_STATES* state, UINT32 outSize, BYTE* outBuffer)
{
    tpmCmacState_t*         cState        = &state->cmac;
    TPM_ALG_ID              algorithm     = cState->symAlg;
    BYTE*                   key           = cState->symKey.t.buffer;
    UINT16                  keySizeInBits = cState->keySizeBits;
    tpmCryptKeySchedule_t   keySchedule;
    TpmCryptSetSymKeyCall_t encrypt;
    TPM2B_IV                subkey = {{0, {0}}};
    BYTE                    xorVal;
    UINT16                  i;

    subkey.t.size = cState->iv.t.size;
    switch(algorithm)
    {
        FOR_EACH_SYM(ENCRYPT_CASE)
        default:
            return 0;
    }
    ENCRYPT(&keySchedule, subkey.t.buffer, subkey.t.buffer);

    // K1 = L << 1, XOR 0x87 if MSb(L) was 1.
    xorVal = 0x87 & (0 - (subkey.t.buffer[0] >> 7));
    CryptoCommon_ShiftLeft(&subkey.b);
    subkey.t.buffer[subkey.t.size - 1] ^= xorVal;

    pAssert_ZERO(cState->bcount <= cState->iv.t.size);

    // Partial last block: pad 10* and use K2 = K1 << 1 (XOR 0x87).
    if(cState->bcount < cState->iv.t.size)
    {
        cState->iv.t.buffer[cState->bcount++] ^= 0x80;
        xorVal = 0x87 & (0 - (subkey.t.buffer[0] >> 7));
        CryptoCommon_ShiftLeft(&subkey.b);
        subkey.t.buffer[subkey.t.size - 1] ^= xorVal;
    }
    for(i = 0; i < subkey.t.size; i++)
        cState->iv.t.buffer[i] ^= subkey.t.buffer[i];
    ENCRYPT(&keySchedule, cState->iv.t.buffer, cState->iv.t.buffer);
    i = (UINT16)MIN(cState->iv.t.size, outSize);
    MemoryCopy(outBuffer, cState->iv.t.buffer, i);

    SymCryptWipeKnownSize(&keySchedule, sizeof(keySchedule));
    SymCryptWipeKnownSize(&subkey, sizeof(subkey));
    return i;
}

//*** CryptCmacStart()
// Initializes a CMAC sequence. Returns block size, or 0 for a non-CMAC
// macAlg.
UINT16
CryptCmacStart(
    SMAC_STATE* state, TPMU_PUBLIC_PARMS* keyParms, TPM_ALG_ID macAlg, TPM2B* key)
{
    tpmCmacState_t*      cState = &state->state.cmac;
    TPMT_SYM_DEF_OBJECT* def    = &keyParms->symDetail.sym;

    if(macAlg != TPM_ALG_CMAC)
        return 0;
    cState->symAlg      = def->algorithm;
    cState->keySizeBits = def->keyBits.sym;
    cState->iv.t.size   = CryptoSym_GetBlockSize(def->algorithm, def->keyBits.sym);
    MemoryCopy2B(&cState->symKey.b, key, sizeof(cState->symKey.t.buffer));

    state->smacMethods.data = CryptCmacData;
    state->smacMethods.end  = CryptCmacEnd;
    return cState->iv.t.size;
}

//*** CryptSmacStart()
// Dispatches to the concrete SMAC algorithm implementation.
UINT16
CryptSmacStart(HASH_STATE*        state,
               TPMU_PUBLIC_PARMS* keyParameters,
               TPM_ALG_ID         macAlg,  // IN: MAC algorithm
               TPM2B*             key)
{
    UINT16 retVal = 0;

    if(BITS_TO_BYTES(keyParameters->symDetail.sym.keyBits.sym) == key->size)
    {
        switch(macAlg)
        {
#if ALG_CMAC
            case TPM_ALG_CMAC:
                retVal =
                    CryptCmacStart(&state->state.smac, keyParameters, macAlg, key);
                break;
#endif
            default:
                break;
        }
    }
    state->type = (retVal != 0) ? HASH_STATE_SMAC : HASH_STATE_EMPTY;
    return retVal;
}

//*** CryptoHash_MacStart()
// Starts either an HMAC or an SMAC. Separate from CryptoHash_HmacStart
// because the parameter list differs.
UINT16
CryptoHash_MacStart(HMAC_STATE*        state,
                    TPMU_PUBLIC_PARMS* keyParameters,
                    TPM_ALG_ID         macAlg,  // IN: MAC algorithm
                    TPM2B*             key)
{
    MemorySet(state, 0, sizeof(HMAC_STATE));
    if(CryptoHash_IsValidAlg(macAlg, FALSE))
    {
        return CryptoHash_HmacStart(state, macAlg, key->size, key->buffer);
    }
    else if(CryptoCommon_SmacIsValidAlg(macAlg, FALSE))
    {
        return CryptSmacStart(&state->hashState, keyParameters, macAlg, key);
    }
    else
        return 0;
}

//*** CryptoHash_MacEnd()
// Dispatches to the HMAC or SMAC end function.
UINT16
CryptoHash_MacEnd(HMAC_STATE* state, UINT32 size, BYTE* buffer)
{
    UINT16 retVal = 0;
    if(state->hashState.type == HASH_STATE_SMAC)
        retVal = (state->hashState.state.smac.smacMethods.end)(
            &state->hashState.state.smac.state, size, buffer);
    else if(state->hashState.type == HASH_STATE_HMAC)
        retVal = CryptoHash_HmacEnd(state, size, buffer);
    state->hashState.type = HASH_STATE_EMPTY;
    return retVal;
}
