//** Introduction
//
// The functions in this file are used for initialization of the interface to the
// OpenSSL library.

//** Defines and Includes

#include "Tpm.h"
#include <CryptoInterface.h>
#include <CryptoHash_Interface.h>
#include <CryptoSym_Interface.h>
#include <openssl/opensslv.h>
#include <stdio.h>

#if SIMULATION && CRYPTO_LIB_REPORTING

//*** OsslGetVersion()
// Report the version of OpenSSL.
static void OsslGetVersion(_CRYPTO_IMPL_DESCRIPTION* result)
{
    snprintf(result->name, sizeof(result->name), "OpenSSL");
#  if defined(OPENSSL_VERSION_STR)
    snprintf(result->version, sizeof(result->version), "%s", OPENSSL_VERSION_STR);
#  else
    // decode the hex version string according to the rules described in opensslv.h
    snprintf(result->version,
             sizeof(result->version),
             "%d.%d.%d%c",
             (unsigned char)((OPENSSL_VERSION_NUMBER >> 28) & 0x0f),
             (unsigned char)((OPENSSL_VERSION_NUMBER >> 20) & 0xff),
             (unsigned char)((OPENSSL_VERSION_NUMBER >> 12) & 0xff),
             (char)((OPENSSL_VERSION_NUMBER >> 4) & 0xff) - 1 + 'a');
#  endif  // OPENSSL_VERSION_STR
}

#  if defined(SYM_LIB_OSSL)
//*** _crypto_GetSymImpl()
// Report the version of OpenSSL being used for symmetric crypto.
void _crypto_GetSymImpl(_CRYPTO_IMPL_DESCRIPTION* result)
{
    OsslGetVersion(result);
}
#  endif  // defined(SYM_LIB_OSSL)

#  if defined(HASH_LIB_OSSL)
//*** _crypto_GetHashImpl()
// Report the version of OpenSSL being used for hashing.
void _crypto_GetHashImpl(_CRYPTO_IMPL_DESCRIPTION* result)
{
    OsslGetVersion(result);
}
#  endif  // defined(HASH_LIB_OSSL)

#endif  // SIMULATION && CRYPTO_LIB_REPORTING
