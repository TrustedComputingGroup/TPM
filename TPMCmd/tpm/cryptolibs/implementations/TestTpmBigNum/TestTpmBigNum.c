//** Introduction
// This file contains the basic conversion functions for testing TpmBigNum
//

//** Includes

// TODO_RENAME_INC_FOLDER: public refers to the TPM_CoreLib public headers
// TODO_RENAME_INC_FOLDER: private refers to the TPM_CoreLib private headers
#include <tpm_public/tpm_public.h>
#include <tpm_public/prototypes/TpmFail_fp.h>
#include <tpm_public/TpmAlgorithmDefines.h>
#include <tpm_public/GpMacros.h>  // requires TpmFail_fp.h
#include <tpm_public/Capabilities.h>
#include <tpm_public/TpmTypes.h>           // requires capabilities & GpMacros
#include <private/prototypes/Memory_fp.h>  // requires capabilities & GpMacros
#include <TpmBigNum/TpmBigNumMath.h>
#include <CryptoMath_Interface.h>
//#include <assert.h>

// convert to hex, no bounds checking.
BYTE FromHex(unsigned char c)
{
    if(c >= 'a')
        return c - 'a' + 10;
    if(c >= 'A')
        return c - 'A' + 10;
    return c - '0';
}

// helper for BigNum hex handling
// load hex string into buffer
// colons and white space in hex string are skipped.
// Leading zero bytes are also skipped as
// some numeric representations from crypto tools output
// an extra zero byte to create an unsigned value.
// hex string is expected in big endian order, but
// buffer is always loaded in little endian order
// and is expected to be size aligned to crypt words
LIB_EXPORT BOOL HexToBuf(BYTE*       buf,      // OUT:
                         size_t      bufSize,  // IN
                         const char* hex       // IN:
)
{
    unsigned hexDigits;
    unsigned wordCount;
    BYTE*    d = buf;
    MemorySet(buf, 0, bufSize);

    const char* p = hex;
    // skip over leading zero bytes & whitespace/colons:
    for(p = hex; *p != '\0';)
    {
        if(*p == ':' || *p == ' ')
            p++;
        else if(*p == '0' && *(p + 1) == '0')
            p += 2;
        else
            break;
    }

    // count length without colons or whitespace
    for(hexDigits = 0; *p != '\0'; p++)
    {
        char c = *p;
        if(c != ':' && c != ' ')
            hexDigits++;
    }
    wordCount = BYTES_TO_CRYPT_WORDS((hexDigits + 1) / 2);
    if((hexDigits > 0) && (wordCount * RADIX_BYTES <= bufSize))
    {
        // read HexString in reverse;
        // Convert data into crypt_words in Little-Endian order.

        // p is currently pointing to null terminator from digit count above
        // back up 1, then skip over trailing junk.
        p--;
        while((p > hex) && (*p == ':' || *p == ' '))
        {
            p--;
        }

        for(; (p >= hex) && hexDigits > 1; hexDigits -= 2)
        {
            BYTE a;

            a = FromHex(*p);

            p--;
            while((p > hex) && (*p == ':' || *p == ' '))
            {
                p--;
            }

            *d++ = a + (FromHex(*p) << 4);

            p--;
            while((p > hex) && (*p == ':' || *p == ' '))
            {
                p--;
            }
        }
        if(hexDigits == 1)
        {
            *d = FromHex(*p);
        }
        return TRUE;  // fit in buffer
    }
    return FALSE;  // buffer too small
}

//** Functions
//*** BnFromHex()
// Convert a hex string into a bigNum. This is primarily used in debugging,
// (except the SM2 self test).
// skips over colon characters & white space since they are output by OpenSSL dumps.
LIB_EXPORT bigNum BnFromHex(bigNum      bn,  // OUT:
                            const char* hex  // IN:
)
{
    BnInit(bn, bn->allocated);
    HexToBuf((BYTE*)&(bn->d[0]), bn->allocated * RADIX_BYTES, hex);
#if BIG_ENDIAN_TPM
    for(crypt_uword_t i = 0; i < bn->allocated; i++)
        bn->d[i] = SWAP_CRYPT_WORD(bn->d[i]);
#endif  // BIG_ENDIAN_TPM
    BnSetTop(bn, bn->allocated);
    return bn;
}
