//** Includes
#include "private/TpmBigNum.h"

#include <stddef.h>   // size_t
#include <stdbool.h>  // bool

#if ENABLE_TPM_DEBUG_PRINT && ENABLE_CRYPTO_DEBUG

#  if LITTLE_ENDIAN_TPM != YES
#    error this code assumes little endian
#  endif

void printNumberBuffer(const uint8_t* data, size_t bytesToDisplay, bool reversed)
{
    char   linebuf[128];
    size_t bufpos = 0;
    if(bytesToDisplay == 0)
    {
        TPM_DEBUG_PRINT("<EMPTY>\n");
    }
    else
    {
        for(size_t i = 0; i < bytesToDisplay; i++)
        {
            if(i % 32 == 0)
            {
                linebuf[bufpos++] = '\n';
                linebuf[bufpos++] = '\0';
                TPM_DEBUG_PRINT(linebuf);
                bufpos = 0;
            }
            else if(i % 8 == 0)
            {
                linebuf[bufpos++] = ' ';
                linebuf[bufpos++] = ' ';
            }
            else if(i % 4 == 0)
            {
                linebuf[bufpos++] = ':';
            }

            // print in swapped (big-endian) order if reverse is true
            // used for printing mathematical things
            size_t idx = reversed ? (bytesToDisplay - 1) - i : i;
            TPM_DEBUG_SNPRINTF(
                linebuf + bufpos, sizeof(linebuf) - bufpos, "%02x", data[idx]);
            bufpos += 2;
        }
        // finish remainder
        linebuf[bufpos++] = '\n';
        linebuf[bufpos++] = '\0';
        TPM_DEBUG_PRINT(linebuf);
    }
}

void _bnDebug_printBigNumImpl(
    const char* name, const Crypt_Int* cryptValue, bool printWholeBuffer)
{
    TPM_DEBUG_PRINTF("***************************************************************"
                     "********************************************* %s\n",
                     name);
    bigConst value = (bigConst)cryptValue;
    if(value == NULL)
    {
        TPM_DEBUG_PRINT("<NULL>\n");
    }
    else
    {
        TPM_DEBUG_PRINTF(" Allocated (w): %d\n", BnGetAllocated(value));
        TPM_DEBUG_PRINTF("      Size (w): %d\n", BnGetSize(value));
        TPM_DEBUG_PRINTF(" Allocated (b): %d\n", BnGetAllocatedBytes(value));
        TPM_DEBUG_PRINTF("      Size (b): %d\n", BnGetSizeBytes(value));
        TPM_DEBUG_PRINT("  value (bigE): \n");

        const uint8_t* data           = (const uint8_t*)BnGetArrayAsBytes(value);
        size_t         bytesToDisplay = printWholeBuffer ? BnGetAllocatedBytes(value)
                                                         : BnGetSizeBytes(value);

        printNumberBuffer(data, bytesToDisplay, true);  // true = reversed
    }
}

void _bnDebug_printBigNumFull(const char* name, const Crypt_Int* value)
{
    _bnDebug_printBigNumImpl(name, value, true);
}

void _bnDebug_printBigNum(const char* name, const Crypt_Int* value)
{
    _bnDebug_printBigNumImpl(name, value, false);
}

#  if ALG_ECC
void _bnDebug_printBigPoint(const char* name, const Crypt_Point* value)
{
    TPM_DEBUG_PRINTF("bigPoint: %s:\n", name);
    if(value == NULL)
    {
        TPM_DEBUG_PRINTF("(NULL, NULL, NULL)\n", name);
    }
    else
    {
        _bnDebug_printBigNum("x", (const Crypt_Int*)&value->x);
        _bnDebug_printBigNum("y", (const Crypt_Int*)&value->y);
        _bnDebug_printBigNum("z", (const Crypt_Int*)&value->z);
    }
}
#  endif  // ALG_ECC
/*
typedef union {
    struct {
        UINT16                  size;
        BYTE                    buffer[MAX_ECC_KEY_BYTES];
    }            t;
    TPM2B        b;
} TPM2B_ECC_PARAMETER;

typedef struct {
    TPM2B_ECC_PARAMETER     x;
    TPM2B_ECC_PARAMETER     y;
} TPMS_ECC_POINT;
*/

void _bnDebug_printTpm2B(const char* name, const TPM2B* value, BOOL reverse)
{
    TPM_DEBUG_PRINTF("TPM2B: %s:\n", name);
    if(value == NULL)
    {
        TPM_DEBUG_PRINT("(NULL)\n");
    }
    else
    {
        printNumberBuffer(value->buffer, value->size, reverse);
    }
}

#  if ALG_ECC
void _bnDebug_printTPMS_ECC_POINT(const char* name, const TPMS_ECC_POINT* value)
{
    TPM_DEBUG_PRINTF("TPMS_ECC_POINT: %s:\n", name);
    if(value == NULL)
    {
        TPM_DEBUG_PRINTF("(NULL, NULL)\n", name);
    }
    else
    {
        _bnDebug_printTpm2B("x",
                            (TPM2B*)&(value->x),
                            FALSE);  // FALSE - the TPM format is already big endian
        _bnDebug_printTpm2B("y",
                            (TPM2B*)&(value->y),
                            FALSE);  // which is how we want to print numbers.
    }
}
#  endif  // ALG_ECC

#endif  //ENABLE_CRYPTO_DEBUG
