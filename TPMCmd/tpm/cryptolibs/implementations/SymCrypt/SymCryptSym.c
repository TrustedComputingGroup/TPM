// SymCrypt-backed implementation of the symmetric block cipher modes allowed
// for a TPM.

#include "Tpm.h"

// ============================================================================
// Library lifecycle
// ============================================================================

//*** CryptoSym_LibInit()
// This function is called to do _TPM_Init processing
LIB_EXPORT BOOL CryptoSym_LibInit(void)
{
    SymCryptInit();
    return TRUE;
}

//*** CryptoSym_LibStartup()
// This function is called to do TPM2_Startup() processing
LIB_EXPORT BOOL CryptoSym_LibStartup(void)
{
    return TRUE;
}

#if SIMULATION
LIB_EXPORT void CryptoSym_LibSimulationEnd(void)
{
}
#endif  // SIMULATION

// ============================================================================
// Block size accessor
// ============================================================================

//*** CryptoSym_GetBlockSize()
// This function returns the block size of the indicated symmetric algorithm and key
// size. This provider implements AES only. Any other algorithm, or an AES key size
// that the current profile does not enable, returns 0.
//  Return Type: INT16
//   <= 0     cipher not supported
//   > 0      the cipher block size in bytes
LIB_EXPORT INT16 CryptoSym_GetBlockSize(
    TPM_ALG_ID symmetricAlg,  // IN: the symmetric algorithm
    UINT16     keySizeInBits  // IN: the key size
)
{
    if(symmetricAlg != TPM_ALG_AES)
        return 0;

    switch(keySizeInBits)
    {
#if AES_128
        case 128:
#endif
#if AES_192
        case 192:
#endif
#if AES_256
        case 256:
#endif
            return SYMCRYPT_AES_BLOCK_SIZE;
        default:
            return 0;
    }
}

// ============================================================================
// Symmetric encrypt
// ============================================================================

//*** CryptoSym_Encrypt()
// This function performs symmetric encryption based on the mode.
//  Return Type: TPM_RC
//      TPM_RC_SIZE         'dSize' is not a multiple of the block size for an
//                          algorithm that requires it
//      TPM_RC_FAILURE      Fatal error
LIB_EXPORT TPM_RC CryptoSym_Encrypt(
    BYTE*       dOut,           // OUT: encrypted data
    TPM_ALG_ID  algorithm,      // IN: the symmetric algorithm
    UINT16      keySizeInBits,  // IN: key size in bits
    const BYTE* key,            // IN: key buffer. The size of this buffer
                                //     in bytes is (keySizeInBits + 7) / 8
    TPM2B_IV*  ivInOut,         // IN/OUT: IV for the selected mode.
    TPM_ALG_ID mode,            // IN: Mode to use
    INT32      dSize,           // IN: data size (may need to be a
                                //     multiple of the blockSize)
    const BYTE* dIn             // IN: data buffer
)
{
    int                       i;
    BYTE                      tmp[MAX_SYM_BLOCK_SIZE];
    SYMCRYPT_AES_EXPANDED_KEY keySchedule;
    SYMCRYPT_ERROR            scError;
    INT16                     blockSize;
    INT32                     fullSize;
    BYTE*                     iv;
    BYTE                      defaultIv[MAX_SYM_BLOCK_SIZE] = {0};
    TPM_RC                    retVal                        = TPM_RC_SUCCESS;
    //
    pAssert_RC(dOut != NULL && key != NULL && dIn != NULL);

    if(dSize < 0)
        return TPM_RC_SIZE;
    if(dSize == 0)
        return TPM_RC_SUCCESS;

    TPM_DO_SELF_TEST(algorithm);
    blockSize = CryptoSym_GetBlockSize(algorithm, keySizeInBits);
    if(blockSize == 0)
        return TPM_RC_FAILURE;
    // If the iv is provided, then it is expected to be block sized. In some cases,
    // the caller is providing an array of 0's that is equal to [MAX_SYM_BLOCK_SIZE]
    // with no knowledge of the actual block size. This function will set it.
    if((ivInOut != NULL) && (mode != TPM_ALG_ECB))
    {
        pAssert_RC(
            ivInOut->t.size == blockSize || ivInOut->t.size == MAX_SYM_BLOCK_SIZE);
        ivInOut->t.size = blockSize;
        iv              = ivInOut->t.buffer;
    }
    else
        iv = defaultIv;

    scError = SymCryptAesExpandKey(&keySchedule, key, BITS_TO_BYTES(keySizeInBits));
    if(scError != SYMCRYPT_NO_ERROR)
    {
        retVal = TPM_RC_FAILURE;
        goto Exit;
    }

    switch(mode)
    {
#if ALG_CTR
        case TPM_ALG_CTR:
            // TCG requires full-IV CTR increment. SymCrypt CTR is low-64 only.
            while(dSize > 0)
            {
                INT32 todo = (dSize < blockSize) ? dSize : blockSize;
                SymCryptAesEncrypt(&keySchedule, iv, tmp);

                for(i = blockSize - 1; i >= 0; i--)
                    if((iv[i] += 1) != 0)
                        break;
                SymCryptXorBytes(dIn, tmp, dOut, (SIZE_T)todo);
                dIn += todo;
                dOut += todo;
                dSize -= blockSize;
            }
            break;
#endif
#if ALG_OFB
        case TPM_ALG_OFB:
            // OFB: encrypt the feedback block, update the IV, then XOR. In-place safe.
            while(dSize > 0)
            {
                INT32 todo = (dSize < blockSize) ? dSize : blockSize;
                SymCryptAesEncrypt(&keySchedule, iv, tmp);
                SymCryptXorBytes(dIn, tmp, dOut, (SIZE_T)todo);
                MemoryCopy(iv, tmp, blockSize);
                dIn += todo;
                dOut += todo;
                dSize -= blockSize;
            }
            break;
#endif
#if ALG_CBC
        case TPM_ALG_CBC:
            if((dSize % blockSize) != 0)
            {
                retVal = TPM_RC_SIZE;
                goto Exit;
            }
            SymCryptAesCbcEncrypt(&keySchedule, iv, dIn, dOut, (SIZE_T)dSize);
            break;
#endif
#if ALG_CFB
        case TPM_ALG_CFB:
            // CFB: TPM accepts a partial final block.
            fullSize = dSize - (dSize % blockSize);
            if(fullSize > 0)
            {
                SymCryptCfbEncrypt(SymCryptAesBlockCipher,
                                   (SIZE_T)blockSize,
                                   &keySchedule,
                                   iv,
                                   dIn,
                                   dOut,
                                   (SIZE_T)fullSize);
                dIn += fullSize;
                dOut += fullSize;
                dSize -= fullSize;
            }
            if(dSize > 0)
            {
                SymCryptAesEncrypt(&keySchedule, iv, tmp);
                SymCryptXorBytes(dIn, tmp, dOut, (SIZE_T)dSize);
                MemoryCopy(iv, dOut, dSize);
                MemorySet(&iv[dSize], 0, (SIZE_T)(blockSize - dSize));
            }
            break;
#endif
#if ALG_ECB
        case TPM_ALG_ECB:
            if((dSize % blockSize) != 0)
            {
                retVal = TPM_RC_SIZE;
                goto Exit;
            }
            SymCryptAesEcbEncrypt(&keySchedule, dIn, dOut, (SIZE_T)dSize);
            break;
#endif
        default:
            retVal = TPM_RC_FAILURE;
            goto Exit;
    }

Exit:
    SymCryptWipeKnownSize(&keySchedule, sizeof(keySchedule));
    SymCryptWipeKnownSize(tmp, sizeof(tmp));
    SymCryptWipeKnownSize(defaultIv, sizeof(defaultIv));
    return retVal;
}

// ============================================================================
// Symmetric decrypt
// ============================================================================

//*** CryptoSym_Decrypt()
// This function performs symmetric decryption based on the mode.
//  Return Type: TPM_RC
//      TPM_RC_FAILURE      A fatal error
//      TPM_RC_SIZE         'dSize' is not a multiple of the block size for an
//                          algorithm that requires it
LIB_EXPORT TPM_RC CryptoSym_Decrypt(
    BYTE*       dOut,           // OUT: decrypted data
    TPM_ALG_ID  algorithm,      // IN: the symmetric algorithm
    UINT16      keySizeInBits,  // IN: key size in bits
    const BYTE* key,            // IN: key buffer. The size of this buffer
                                //     in bytes is (keySizeInBits + 7) / 8
    TPM2B_IV*  ivInOut,         // IN/OUT: IV for the selected mode.
    TPM_ALG_ID mode,            // IN: Mode to use
    INT32      dSize,           // IN: data size (may need to be a
                                //     multiple of the blockSize)
    const BYTE* dIn             // IN: data buffer
)
{
    int                       i;
    BYTE                      tmp[MAX_SYM_BLOCK_SIZE];
    SYMCRYPT_AES_EXPANDED_KEY keySchedule;
    SYMCRYPT_ERROR            scError;
    INT16                     blockSize;
    INT32                     fullSize;
    BYTE*                     iv;
    BYTE                      defaultIv[MAX_SYM_BLOCK_SIZE] = {0};
    TPM_RC                    retVal                        = TPM_RC_SUCCESS;

    pAssert_RC(dOut != NULL && key != NULL && dIn != NULL);

    if(dSize < 0)
        return TPM_RC_SIZE;
    if(dSize == 0)
        return TPM_RC_SUCCESS;

    TPM_DO_SELF_TEST(algorithm);
    blockSize = CryptoSym_GetBlockSize(algorithm, keySizeInBits);
    if(blockSize == 0)
        return TPM_RC_FAILURE;
    // If the iv is provided, then it is expected to be block sized. In some cases,
    // the caller is providing an array of 0's that is equal to [MAX_SYM_BLOCK_SIZE]
    // with no knowledge of the actual block size. This function will set it.
    if((ivInOut != NULL) && (mode != TPM_ALG_ECB))
    {
        pAssert_RC(
            ivInOut->t.size == blockSize || ivInOut->t.size == MAX_SYM_BLOCK_SIZE);
        ivInOut->t.size = blockSize;
        iv              = ivInOut->t.buffer;
    }
    else
        iv = defaultIv;

    scError = SymCryptAesExpandKey(&keySchedule, key, BITS_TO_BYTES(keySizeInBits));
    if(scError != SYMCRYPT_NO_ERROR)
    {
        retVal = TPM_RC_FAILURE;
        goto Exit;
    }

    switch(mode)
    {
#if ALG_CBC
        case TPM_ALG_CBC:
            if((dSize % blockSize) != 0)
            {
                retVal = TPM_RC_SIZE;
                goto Exit;
            }
            SymCryptAesCbcDecrypt(&keySchedule, iv, dIn, dOut, (SIZE_T)dSize);
            break;
#endif
#if ALG_CFB
        case TPM_ALG_CFB:
            // CFB: TPM accepts a partial final block.
            fullSize = dSize - (dSize % blockSize);
            if(fullSize > 0)
            {
                SymCryptCfbDecrypt(SymCryptAesBlockCipher,
                                   (SIZE_T)blockSize,
                                   &keySchedule,
                                   iv,
                                   dIn,
                                   dOut,
                                   (SIZE_T)fullSize);
                dIn += fullSize;
                dOut += fullSize;
                dSize -= fullSize;
            }
            if(dSize > 0)
            {
                SymCryptAesEncrypt(&keySchedule, iv, tmp);
                MemoryCopy(iv, dIn, dSize);
                SymCryptXorBytes(iv, tmp, dOut, (SIZE_T)dSize);
                MemorySet(&iv[dSize], 0, (SIZE_T)(blockSize - dSize));
            }
            break;
#endif
#if ALG_CTR
        case TPM_ALG_CTR:
            // TCG requires full-IV CTR increment. SymCrypt CTR is low-64 only.
            while(dSize > 0)
            {
                INT32 todo = (dSize < blockSize) ? dSize : blockSize;
                SymCryptAesEncrypt(&keySchedule, iv, tmp);

                for(i = blockSize - 1; i >= 0; i--)
                    if((iv[i] += 1) != 0)
                        break;
                SymCryptXorBytes(dIn, tmp, dOut, (SIZE_T)todo);
                dIn += todo;
                dOut += todo;
                dSize -= blockSize;
            }
            break;
#endif
#if ALG_ECB
        case TPM_ALG_ECB:
            if((dSize % blockSize) != 0)
            {
                retVal = TPM_RC_SIZE;
                goto Exit;
            }
            SymCryptAesEcbDecrypt(&keySchedule, dIn, dOut, (SIZE_T)dSize);
            break;
#endif
#if ALG_OFB
        case TPM_ALG_OFB:
            // OFB: encrypt the feedback block, update the IV, then XOR. In-place safe.
            while(dSize > 0)
            {
                INT32 todo = (dSize < blockSize) ? dSize : blockSize;
                SymCryptAesEncrypt(&keySchedule, iv, tmp);
                SymCryptXorBytes(dIn, tmp, dOut, (SIZE_T)todo);
                MemoryCopy(iv, tmp, blockSize);
                dIn += todo;
                dOut += todo;
                dSize -= blockSize;
            }
            break;
#endif
        default:
            retVal = TPM_RC_FAILURE;
            goto Exit;
    }

Exit:
    SymCryptWipeKnownSize(&keySchedule, sizeof(keySchedule));
    SymCryptWipeKnownSize(tmp, sizeof(tmp));
    SymCryptWipeKnownSize(defaultIv, sizeof(defaultIv));
    return retVal;
}

// ============================================================================
// Key validation
// ============================================================================

//*** CryptoSym_KeyValidate()
// Validate that a provided symmetric key meets the requirements of the TPM
//  Return Type: TPM_RC
//      TPM_RCS_KEY_SIZE        Key size specifiers do not match
TPM_RC
CryptoSym_KeyValidate(TPMT_SYM_DEF_OBJECT* symDef, TPM2B_SYM_KEY* key)
{
    if(key->t.size != BITS_TO_BYTES(symDef->keyBits.sym))
        return TPM_RCS_KEY_SIZE;
    return TPM_RC_SUCCESS;
}
