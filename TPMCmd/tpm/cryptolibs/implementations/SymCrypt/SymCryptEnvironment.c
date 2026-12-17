#if defined(_WIN32)
#  include <sdkddkver.h>
#endif

#include <stddef.h>
#include <symcrypt.h>

#if defined(_WIN32)
SYMCRYPT_ENVIRONMENT_WINDOWS_USERMODE_LATEST
#elif defined(__unix__) || defined(__APPLE__)
SYMCRYPT_ENVIRONMENT_POSIX_USERMODE
#else
SYMCRYPT_ENVIRONMENT_GENERIC
#endif
