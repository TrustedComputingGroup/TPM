// This file contains compiler specific switches.
// These definitions are for the GCC compiler
//

#ifndef _COMPILER_DEPENDENCIES_GCC_H_
#define _COMPILER_DEPENDENCIES_GCC_H_

#if !defined(__GNUC__)
#  error CompilerDependencies_gcc.h included for wrong compiler
#endif

#undef _MSC_VER
#undef WIN32

#ifndef WINAPI
#  define WINAPI
#endif
#ifndef __pragma
#  define __pragma(x)
#endif
#define REVERSE_ENDIAN_16(_Number) __builtin_bswap16(_Number)
#define REVERSE_ENDIAN_32(_Number) __builtin_bswap32(_Number)
#define REVERSE_ENDIAN_64(_Number) __builtin_bswap64(_Number)

#define NORETURN __attribute__((noreturn))

#define FALLTHROUGH __attribute__((fallthrough))

#define TPM_INLINE inline __attribute__((always_inline))

#define PACKED_ENUM_BEGIN enum __attribute__((__packed__))
#define PACKED_ENUM_END

#define PACKED_STRUCT_BEGIN struct __attribute__((__packed__))
#define PACKED_STRUCT_END

#endif  // _COMPILER_DEPENDENCIES_GCC_H_
