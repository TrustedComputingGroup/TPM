# Resolve and validate this provider's SymCrypt prerequisites.

# On Windows, default to the bundled headers for the target architecture.
if(WIN32 AND NOT SYMCRYPT_INCLUDE_DIR)
    if(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "x64")
        set(SYMCRYPT_TARGET_ARCH "x64")
    elseif(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "X86")
        set(SYMCRYPT_TARGET_ARCH "x86")
    elseif(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "ARM64")
        set(SYMCRYPT_TARGET_ARCH "arm64")
    elseif(CMAKE_C_COMPILER_ARCHITECTURE_ID STREQUAL "ARM")
        set(SYMCRYPT_TARGET_ARCH "arm")
    else()
        message(FATAL_ERROR
            "Unsupported SymCrypt architecture: "
            "CMAKE_C_COMPILER_ARCHITECTURE_ID='${CMAKE_C_COMPILER_ARCHITECTURE_ID}'. "
            "Supported architectures: x64, X86, ARM64, ARM.")
    endif()
    set(SYMCRYPT_INCLUDE_DIR ${CMAKE_SOURCE_DIR}/SymCryptInclude/${SYMCRYPT_TARGET_ARCH})
endif()

if(NOT SYMCRYPT_INCLUDE_DIR)
    message(FATAL_ERROR
        "SYMCRYPT_INCLUDE_DIR must be set. "
        "Set via -DSYMCRYPT_INCLUDE_DIR=<path/to/symcrypt/inc>. was [${SYMCRYPT_INCLUDE_DIR}]")
endif()
if(NOT EXISTS "${SYMCRYPT_INCLUDE_DIR}")
    message(FATAL_ERROR "SYMCRYPT_INCLUDE_DIR must exist. was [${SYMCRYPT_INCLUDE_DIR}].")
endif()

# Windows links the SymCrypt libs by name, so only non-Windows needs a lib path.
if(NOT WIN32 AND NOT SYMCRYPT_LIB_DIR)
    message(FATAL_ERROR
        "SYMCRYPT_LIB_DIR must be set for non-Windows builds. "
        "Point it to the directory containing the SymCrypt archives "
        "Example: -DSYMCRYPT_LIB_DIR=/path/to/symcrypt/build/lib")
endif()

project(Tpm_Cryptolib_SymCrypt VERSION 1.0)
print_project_info()
# generate Tpm_Cryptolib_SymCrypt_Headers
add_subdirectory(include/SymCrypt)

set(SYMCRYPT_PROFILE_OVERRIDE
    "${CMAKE_CURRENT_SOURCE_DIR}/include/SymCrypt/SymCryptProfileOverride.h")

if(MSVC)
    target_compile_options(TpmConfiguration INTERFACE
        "/FI${SYMCRYPT_PROFILE_OVERRIDE}")
elseif(CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
    target_compile_options(TpmConfiguration INTERFACE
        -include "${SYMCRYPT_PROFILE_OVERRIDE}")
else()
    message(FATAL_ERROR
        "SymCrypt provider profile override requires MSVC, GCC, or Clang; "
        "got CMAKE_C_COMPILER_ID='${CMAKE_C_COMPILER_ID}'")
endif()

###########################################################################
# Tpm_CryptoLib_SymCrypt_Common
#
# STATIC target that builds shared provider helpers and carries the SymCrypt
# include paths, algorithm libraries, environment, and callbacks.
###########################################################################
add_library(Tpm_CryptoLib_SymCrypt_Common STATIC SymCryptSupport.c)

# SymCrypt include directory (SYSTEM suppresses third-party warnings under /WX)
target_include_directories(Tpm_CryptoLib_SymCrypt_Common SYSTEM PUBLIC
    "$<BUILD_INTERFACE:${SYMCRYPT_INCLUDE_DIR}>"
)

# Compile-time dependencies for SymCryptSupport.c
target_link_libraries(Tpm_CryptoLib_SymCrypt_Common
    PUBLIC  TpmConfiguration
            Tpm_Public_Headers
            Tpm_CryptoLib_SymCrypt_Headers
    PRIVATE Tpm_CryptoLib_Common
            Tpm_CryptoLib_Interfaces
)

if(WIN32)
    target_link_libraries(Tpm_CryptoLib_SymCrypt_Common PUBLIC
        symcrypt_common
        symcrypt_mlkem
    )
else()
    # SymCrypt doesn't ship a cmake config or find module, so use explicit
    # library discovery.
    find_library(SYMCRYPT_COMMON_LIB
        NAMES symcrypt_common
        HINTS ${SYMCRYPT_LIB_DIR}
        NO_DEFAULT_PATH
        REQUIRED
    )

    # symcrypt_common contains the ML-KEM FIPS self-test, so split builds also
    # need the ML-KEM archive.
    find_library(SYMCRYPT_MLKEM_LIB
        NAMES symcrypt_mlkem symcrypt
        HINTS ${SYMCRYPT_LIB_DIR}
        NO_DEFAULT_PATH
        REQUIRED
    )

    message(STATUS "SymCrypt common archive: ${SYMCRYPT_COMMON_LIB}")
    message(STATUS "SymCrypt ML-KEM archive: ${SYMCRYPT_MLKEM_LIB}")
    target_link_libraries(Tpm_CryptoLib_SymCrypt_Common PUBLIC
        ${SYMCRYPT_COMMON_LIB}
        ${SYMCRYPT_MLKEM_LIB}
    )
endif()

# Export the common target so downstream install/export sets can resolve it
install_and_export_config_targets(Tpm_CryptoLib_SymCrypt_Common)
export_targets_cmake_file(Tpm_CryptoLib_SymCrypt_Common)

###########################################################################
# Tpm_SymCrypt_Callbacks
#
# STATIC target that carries TPM-backed callbacks for final consumers.
###########################################################################
add_library(Tpm_SymCrypt_Callbacks STATIC)

target_link_libraries(Tpm_SymCrypt_Callbacks PRIVATE Tpm_CryptoLib_Common)
target_link_libraries(Tpm_SymCrypt_Callbacks PRIVATE Tpm_CryptoLib_SymCrypt_Headers)
target_link_libraries(Tpm_SymCrypt_Callbacks PRIVATE Tpm_CryptoLib_Random_${cryptoLib_Random})
target_link_libraries(Tpm_SymCrypt_Callbacks PRIVATE Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)

target_sources(Tpm_SymCrypt_Callbacks PRIVATE
    "SymCryptCallbacks.c"
)

###########################################################################
# Tpm_SymCrypt_Environment
#
# STATIC target that supplies the SymCrypt environment for final consumers.
###########################################################################
add_library(Tpm_SymCrypt_Environment STATIC)

target_link_libraries(Tpm_SymCrypt_Environment PRIVATE Tpm_CryptoLib_SymCrypt_Headers)
target_link_libraries(Tpm_SymCrypt_Environment PRIVATE Tpm_SymCrypt_Callbacks)

target_sources(Tpm_SymCrypt_Environment PRIVATE
    "SymCryptEnvironment.c"
)

# Each environment is a distinct SymCrypt implementation, so the definition
# selected in SymCryptEnvironment.c and the library below must stay paired.
if(WIN32)
    target_link_libraries(Tpm_SymCrypt_Environment PRIVATE symcrypt_usermodewin8_1)
else()
    if(UNIX)
        set(SYMCRYPT_ENVIRONMENT_NAMES symcrypt_posixusermode symcrypt)
    else()
        set(SYMCRYPT_ENVIRONMENT_NAMES symcrypt_generic symcrypt)
    endif()

    find_library(SYMCRYPT_ENVIRONMENT_LIB
        NAMES ${SYMCRYPT_ENVIRONMENT_NAMES}
        HINTS ${SYMCRYPT_LIB_DIR}
        NO_DEFAULT_PATH
        REQUIRED
    )

    message(STATUS "SymCrypt environment archive: ${SYMCRYPT_ENVIRONMENT_LIB}")

    # The environment archive calls into symcrypt_common, which in turn calls
    # into symcrypt_mlkem, so list them in that order for single-pass linkers.
    target_link_libraries(Tpm_SymCrypt_Environment PRIVATE
        ${SYMCRYPT_ENVIRONMENT_LIB}
        ${SYMCRYPT_COMMON_LIB}
        ${SYMCRYPT_MLKEM_LIB}
    )
endif()

###########################################################################
# Symmetric shim: Tpm_CryptoLib_Symmetric_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_Symmetric_SymCrypt STATIC
    SymCryptSym.c
)
add_library(Tpm_CryptoLib_Symmetric_SymCrypt::Tpm_CryptoLib_Symmetric_SymCrypt ALIAS Tpm_CryptoLib_Symmetric_SymCrypt)

target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Headers)
target_link_libraries(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)

target_include_directories(Tpm_CryptoLib_Symmetric_SymCrypt PRIVATE
        ../../../include
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_include_directories(Tpm_CryptoLib_Symmetric_SymCrypt PUBLIC
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_Symmetric_SymCrypt)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(Tpm_CryptoLib_Symmetric_SymCrypt)

###########################################################################
# Hash shim: Tpm_CryptoLib_Hash_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_Hash_SymCrypt STATIC
    SymCryptHash.c
)
add_library(Tpm_CryptoLib_Hash_SymCrypt::Tpm_CryptoLib_Hash_SymCrypt ALIAS Tpm_CryptoLib_Hash_SymCrypt)

target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC Tpm_CryptoLib_Hash_SymCrypt_Headers)
target_link_libraries(Tpm_CryptoLib_Hash_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)

target_include_directories(Tpm_CryptoLib_Hash_SymCrypt PRIVATE
        ../../../include
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

install_and_export_config_targets(Tpm_CryptoLib_Hash_SymCrypt)
export_targets_cmake_file(Tpm_CryptoLib_Hash_SymCrypt)

###########################################################################
# RSA shim: Tpm_CryptoLib_RSA_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_RSA_SymCrypt STATIC
    SymCryptRsa.c
    SymCryptRsaKey.c
)
add_library(Tpm_CryptoLib_RSA_SymCrypt::Tpm_CryptoLib_RSA_SymCrypt ALIAS Tpm_CryptoLib_RSA_SymCrypt)
add_library(Tpm_CryptoLib_RSA_RsaRef::Tpm_CryptoLib_RSA_RsaRef ALIAS Tpm_CryptoLib_RSA_SymCrypt)

target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC Tpm_CryptoLib_Hash_${cryptoLib_Hash}_Headers)
target_link_libraries(Tpm_CryptoLib_RSA_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)

target_include_directories(Tpm_CryptoLib_RSA_SymCrypt PRIVATE
        ../../../include
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

install_and_export_config_targets(Tpm_CryptoLib_RSA_SymCrypt)
export_targets_cmake_file(Tpm_CryptoLib_RSA_SymCrypt)

###########################################################################
# ECC shim: Tpm_CryptoLib_ECC_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_ECC_SymCrypt STATIC
    SymCryptEccMain.c
    SymCryptEccCurve.c
    SymCryptEccData.c
    SymCryptEccKey.c
    SymCryptEccPoint.c
    SymCryptEccCommit.c
    SymCryptEccSignature.c
    SymCryptEccKeyExchange.c
    SymCryptEccUtil.c
)
add_library(Tpm_CryptoLib_ECC_SymCrypt::Tpm_CryptoLib_ECC_SymCrypt ALIAS Tpm_CryptoLib_ECC_SymCrypt)
add_library(Tpm_CryptoLib_ECC_EccRef::Tpm_CryptoLib_ECC_EccRef ALIAS Tpm_CryptoLib_ECC_SymCrypt)

target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_CryptoLib_ECC_SymCrypt_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)

target_include_directories(Tpm_CryptoLib_ECC_SymCrypt PRIVATE
        ../../../include
        include/SymCrypt
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

install_and_export_config_targets(Tpm_CryptoLib_ECC_SymCrypt)
export_targets_cmake_file(Tpm_CryptoLib_ECC_SymCrypt)

###########################################################################
# ML-KEM shim: Tpm_CryptoLib_MLKEM_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_MLKEM_SymCrypt STATIC
    SymCryptMlkem.c
    SymCryptMlkemKey.c
)
add_library(Tpm_CryptoLib_MLKEM_SymCrypt::Tpm_CryptoLib_MLKEM_SymCrypt ALIAS Tpm_CryptoLib_MLKEM_SymCrypt)

target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)
target_link_libraries(Tpm_CryptoLib_MLKEM_SymCrypt PUBLIC Tpm_CryptoLib_MLKEM_SymCrypt_Headers)

target_include_directories(Tpm_CryptoLib_MLKEM_SymCrypt PRIVATE
        ../../../include
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

install_and_export_config_targets(Tpm_CryptoLib_MLKEM_SymCrypt)
export_targets_cmake_file(Tpm_CryptoLib_MLKEM_SymCrypt)

###########################################################################
# ML-DSA shim: Tpm_CryptoLib_MLDSA_SymCrypt
###########################################################################
add_library(Tpm_CryptoLib_MLDSA_SymCrypt STATIC
    SymCryptMldsa.c
    SymCryptMldsaKey.c
)
add_library(Tpm_CryptoLib_MLDSA_SymCrypt::Tpm_CryptoLib_MLDSA_SymCrypt ALIAS Tpm_CryptoLib_MLDSA_SymCrypt)

target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_CryptoLib_SymCrypt_Common)
target_link_libraries(Tpm_CryptoLib_MLDSA_SymCrypt PUBLIC Tpm_CryptoLib_MLDSA_SymCrypt_Headers)

target_include_directories(Tpm_CryptoLib_MLDSA_SymCrypt PRIVATE
        ../../../include
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
        "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

install_and_export_config_targets(Tpm_CryptoLib_MLDSA_SymCrypt)
export_targets_cmake_file(Tpm_CryptoLib_MLDSA_SymCrypt)
