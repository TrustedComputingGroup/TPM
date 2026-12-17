// this dummy c file is used as a dependency to ensure build order for
// CTest by being copied into certain folders. It is not entirely empty
// because some compilers complain of empty files.
// See tpm_gtest.cmake for use case.

#if defined(__GNUC__)
#  define POSSIBLY_UNUSED_FUNCTION __attribute__((unused))
#else
#  define POSSIBLY_UNUSED_FUNCTION
#endif

static void dummy(void) POSSIBLY_UNUSED_FUNCTION;
static void dummy(void)
{
}
