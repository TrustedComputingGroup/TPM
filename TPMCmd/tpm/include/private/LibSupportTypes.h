// This header file is used to select the library code that gets included in the
// TPM build.

#ifndef _LIB_SUPPORT_TYPES_H_
#define _LIB_SUPPORT_TYPES_H_

// The following crypto libraries are always required.

#ifndef SYM_LIB
#  error SYM_LIB required
#endif
#ifndef HASH_LIB
#  error HASH_LIB required
#endif

// The following crypto libraries are only required as needed for their
// respective algorithms.

#if ALG_RSA
#  ifndef RSA_LIB
#    error RSA_LIB required
#  endif
#endif

#if ALG_ECC
#  ifndef ECC_LIB
#    error ECC_LIB required
#  endif
#endif

#if ALG_MLKEM
#  ifndef MLKEM_LIB
#    error MLKEM_LIB required when ALG_MLKEM is enabled
#  endif
#endif

#if ALG_MLDSA
#  ifndef MLDSA_LIB
#    error MLDSA_LIB required when ALG_MLDSA is enabled
#  endif
#endif

#endif  // _LIB_SUPPORT_TYPES_H_
