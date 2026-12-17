//** Introduction
//
// TPM-backed SymCrypt callbacks for final consumers.

//** Defines and Includes

#if defined(_WIN32)
#  include <malloc.h>
#endif  // _WIN32

#include <CryptoRand_Interface.h>
#include <symcrypt.h>
#include <stdint.h>
#include <stdlib.h>

PVOID SYMCRYPT_CALL SymCryptCallbackAlloc(SIZE_T nBytes)
{
#if defined(_WIN32)
    return _aligned_malloc(nBytes, SYMCRYPT_ASYM_ALIGN_VALUE);
#elif defined(__unix__) || defined(__APPLE__)
    void* p = NULL;
    if(posix_memalign(&p, SYMCRYPT_ASYM_ALIGN_VALUE, nBytes) != 0)
        return NULL;
    return p;
#else
    // The Generic fallback requires a hosted C implementation with aligned_alloc().
    const SIZE_T alignmentMask = SYMCRYPT_ASYM_ALIGN_VALUE - 1;
    if(nBytes > SIZE_MAX - alignmentMask)
        return NULL;
    return aligned_alloc(SYMCRYPT_ASYM_ALIGN_VALUE,
                         (nBytes + alignmentMask) & ~alignmentMask);
#endif
}

VOID SYMCRYPT_CALL SymCryptCallbackFree(PVOID pMem)
{
#if defined(_WIN32)
    _aligned_free(pMem);
#else
    free(pMem);
#endif
}

SYMCRYPT_ERROR SYMCRYPT_CALL SymCryptCallbackRandom(PBYTE pbBuffer, SIZE_T cbBuffer)
{
    while(cbBuffer > 0)
    {
        UINT16 chunk = (cbBuffer > UINT16_MAX) ? UINT16_MAX : (UINT16)cbBuffer;
        UINT16 got   = CryptoRand_Generate(chunk, pbBuffer);
        if(got == 0)
            return SYMCRYPT_EXTERNAL_FAILURE;
        pbBuffer += got;
        cbBuffer -= got;
    }
    return SYMCRYPT_NO_ERROR;
}
