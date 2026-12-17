//** Description
//
//    This file contains the NV read and write access methods.  This implementation
//    uses RAM/file and does not manage the RAM/file as NV blocks.
//    The implementation may become more sophisticated over time.
//

//** Includes and Local
#include <stdio.h>
#include <stdarg.h>
#include <time.h>
#include "Platform.h"

#if ENABLE_TPM_DEBUG_PRINT

// Non-zero value indicates suppressing debug output.
static int s_Quiet = 0;

LIB_EXPORT void _plat_debug_set_quiet(int quiet)
{
    s_Quiet = quiet;
}

LIB_EXPORT int _plat_debug_get_quiet(void)
{
    return s_Quiet;
}

LIB_EXPORT void _plat_debug_print(const char* str)
{
    if (s_Quiet)
    {
        return;
    }

    printf("%s\n", str);
}

LIB_EXPORT void _plat_debug_print_buffer(const void* buf, const size_t size)
{
    if (s_Quiet)
    {
        return;
    }

    const UINT8* bytes = (const UINT8*)buf;
    for(size_t i = 0; i < size; i++)
    {
        if(i != 0 && i % 16 == 0)
        {
            printf("\n");
        }
        printf("%02x", bytes[i]);
    }
    printf("\n");
}

LIB_EXPORT void _plat_debug_print_int32(const char* name, uint32_t value)
{
    if (s_Quiet)
    {
        return;
    }

    printf("%s=0x%04x\n", name, value);
}

LIB_EXPORT void _plat_debug_print_int64(const char* name, uint64_t value)
{
    if (s_Quiet)
    {
        return;
    }

    printf("%s=0x%04x:%04x\n",
           name,
           (uint32_t)(value >> 32),
           (uint32_t)(value & 0xFFFFFFFF));
}

LIB_EXPORT void _plat_debug_printf(const char* fmt, ...)
{
    if (s_Quiet)
    {
        return;
    }

    va_list params;
    va_start(params, fmt);
    vprintf(fmt, params);
}

#endif  // ENABLE_TPM_DEBUG_PRINT
