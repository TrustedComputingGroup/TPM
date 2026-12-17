# This demonstrates how to create a BnMath, Hash, and Symmetric crypto library.
# Ultimately, the Core Tpm library expects 3 separate crypto libraries to be created,
# plus 3 related header libraries. However, they can all be created in a single CMakeLists.txt
# with alias as demonstrated here, or separately.

# this built-in library expects the caller to point to OpenSSL includes and library paths
# before calling this script
if (WIN32)
    if (NOT OSSL_INCLUDE_SUBDIR)
        message(FATAL_ERROR "OSSL_INCLUDE_SUBDIR must be set when using Ossl on Win32. was [${OSSL_INCLUDE_SUBDIR}]")
    endif()
    if (NOT EXISTS "${OSSL_INCLUDE_SUBDIR}")
        message(FATAL_ERROR "OSSL_INCLUDE_SUBDIR must exist when using Ossl libraries; was [${OSSL_INCLUDE_SUBDIR}].")
    endif()
endif()

project(Tpm_Cryptolib_Ossl VERSION 1.0)
print_project_info()
# generate Tpm_Cryptolib_Ossl_Headers
add_subdirectory(include/Ossl)

##############################################################
# Tpm_CryptoLib_Ossl_Common
##############################################################

# Tpm_CryptoLib_Ossl_Common provides shared helper functions for
# OpenSSL-backed crypto implementations.
add_library(Tpm_CryptoLib_Ossl_Common STATIC "OsslCommon.c")
add_library(Tpm_CryptoLib_Ossl_Common::Tpm_CryptoLib_Ossl_Common ALIAS Tpm_CryptoLib_Ossl_Common)

target_link_libraries(Tpm_CryptoLib_Ossl_Common
    PUBLIC  TpmConfiguration
            Tpm_Public_Headers
            Tpm_CryptoLib_Ossl_Headers
)

install_and_export_config_targets(Tpm_CryptoLib_Ossl_Common
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Ossl_Headers
)
export_targets_cmake_file(Tpm_CryptoLib_Ossl_Common)

##############################################################
# Tpm_CryptoLib_{BnMath, Symmetric, Hash}_Ossl
##############################################################

# Below is a large library that combines math, symmetric
# crypto, and hashing based on OpenSSL. The following aliases point to it:
# - Tpm_CryptoLib_BnMath_Ossl
# - Tpm_CryptoLib_Symmetric_Ossl
# - Tpm_CryptoLib_Hash_Ossl
# It is separate from the MLKEM and MLDSA libraries below.
# TODO: We should consider splitting this library apart in the future.

add_library(Tpm_CryptoLib_BnMath_Ossl STATIC)
add_library(Tpm_CryptoLib_BnMath_Ossl::Tpm_CryptoLib_BnMath_Ossl ALIAS Tpm_CryptoLib_BnMath_Ossl)
add_library(Tpm_CryptoLib_Symmetric_Ossl ALIAS Tpm_CryptoLib_BnMath_Ossl)
add_library(Tpm_CryptoLib_Hash_Ossl ALIAS Tpm_CryptoLib_BnMath_Ossl)

# reference necessary includes from Tpm core library
target_link_libraries(Tpm_CryptoLib_BnMath_Ossl PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_BnMath_Ossl PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_BnMath_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_BnMath_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random})

target_include_directories(Tpm_CryptoLib_BnMath_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../TpmBigNum/include>"
)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_BnMath_Ossl PRIVATE
    ../../../include
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_BnMath_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_BnMath_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_BnMath_Ossl PRIVATE
    "BnToOsslMath.c"
    "BnSupport.c"
    "OsslSupport.c"
    "CryptSym.c"
    "OsslHash.c"
)

# include files will be referenced relative to the <name>.
# for example, given this tree:
# C:\tpm\cryptolibs\Ossl
# │   BnToOsslMath.c
# │
# └───include (*)
#     └───Ossl
#             BnToOsslMath.h
#
# Then, the correct include directory for the project is the include folder
# marked with an (*)
target_include_directories(Tpm_CryptoLib_BnMath_Ossl PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_BnMath_Ossl
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(Tpm_CryptoLib_BnMath_Ossl)

##############################################################
# Tpm_CryptoLib_MLKEM_Ossl
##############################################################

# Tpm_CryptoLib_MLKEM_Ossl is a standalone implementation of the ML-KEM
# crypto interface based on OpenSSL. It can be used in conjuction with
# Tpm_CryptoLib_BnMath_Ossl or separately.

add_library(Tpm_CryptoLib_MLKEM_Ossl STATIC)
add_library(Tpm_CryptoLib_MLKEM_Ossl::Tpm_CryptoLib_MLKEM_Ossl ALIAS Tpm_CryptoLib_MLKEM_Ossl)

target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random})

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_MLKEM_Ossl PRIVATE
    ../../../include
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_MLKEM_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_MLKEM_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_MLKEM_Ossl PRIVATE
    "OsslMlkem.c"
)

target_include_directories(Tpm_CryptoLib_MLKEM_Ossl PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_MLKEM_Ossl
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}
)
export_targets_cmake_file(Tpm_CryptoLib_MLKEM_Ossl)

##############################################################
# Tpm_CryptoLib_MLDSA_Ossl
##############################################################

# Tpm_CryptoLib_MLDSA_Ossl is a standalone implementation of the ML-DSA
# crypto interface based on OpenSSL. It can be used in conjuction with
# Tpm_CryptoLib_BnMath_Ossl or separately.

add_library(Tpm_CryptoLib_MLDSA_Ossl STATIC)
add_library(Tpm_CryptoLib_MLDSA_Ossl::Tpm_CryptoLib_MLDSA_Ossl ALIAS Tpm_CryptoLib_MLDSA_Ossl)

target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random})

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_MLDSA_Ossl PRIVATE
    ../../../include
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_MLDSA_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_MLDSA_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_MLDSA_Ossl PRIVATE
    "OsslMldsa.c"
)

target_include_directories(Tpm_CryptoLib_MLDSA_Ossl PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_MLDSA_Ossl
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}
)
export_targets_cmake_file(Tpm_CryptoLib_MLDSA_Ossl)

##############################################################
# Tpm_CryptoLib_RSA_Ossl
##############################################################

# Tpm_CryptoLib_RSA_Ossl is a standalone implementation of the RSA
# crypto interface based on OpenSSL. It does not depend on TpmBignum.

add_library(Tpm_CryptoLib_RSA_Ossl STATIC)
add_library(Tpm_CryptoLib_RSA_Ossl::Tpm_CryptoLib_RSA_Ossl ALIAS Tpm_CryptoLib_RSA_Ossl)

target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random})
target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC Tpm_CryptoLib_Ossl_Common)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_RSA_Ossl PRIVATE
    ../../../include
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_RSA_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_RSA_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_RSA_Ossl PRIVATE
    "DeterministicRsa.c"
    "OsslRsa.c"
)

target_include_directories(Tpm_CryptoLib_RSA_Ossl PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_RSA_Ossl
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}
        Tpm_CryptoLib_Ossl_Common
)
export_targets_cmake_file(Tpm_CryptoLib_RSA_Ossl)

##############################################################
# Tpm_CryptoLib_ECC_Ossl
##############################################################

# Tpm_CryptoLib_ECC_Ossl is a standalone implementation of the ECC
# crypto interface based on OpenSSL. It does not depend on TpmBignum.

if(cryptoLib_ECC STREQUAL "Ossl")
    set(OSSL_ECC_PROFILE_OVERRIDE
        "${CMAKE_CURRENT_SOURCE_DIR}/include/Ossl/OsslEccProfileOverride.h")
    if(MSVC)
        target_compile_options(TpmConfiguration INTERFACE
            "/FI${OSSL_ECC_PROFILE_OVERRIDE}")
    else()
        target_compile_options(TpmConfiguration INTERFACE
            -include "${OSSL_ECC_PROFILE_OVERRIDE}")
    endif()
endif()

add_library(Tpm_CryptoLib_ECC_Ossl STATIC)
add_library(Tpm_CryptoLib_ECC_Ossl::Tpm_CryptoLib_ECC_Ossl ALIAS Tpm_CryptoLib_ECC_Ossl)

target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random})
target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC Tpm_CryptoLib_Ossl_Common)

target_include_directories(Tpm_CryptoLib_ECC_Ossl PRIVATE
    ../../../include
)
target_include_directories(Tpm_CryptoLib_ECC_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_ECC_Ossl PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_ECC_Ossl PRIVATE
    "OsslEcc.c"
)

target_include_directories(Tpm_CryptoLib_ECC_Ossl PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

install_and_export_config_targets(Tpm_CryptoLib_ECC_Ossl
    DEPENDS
        TpmConfiguration
        Tpm_Public_Headers
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}
        Tpm_CryptoLib_Ossl_Common
)
export_targets_cmake_file(Tpm_CryptoLib_ECC_Ossl)

##############################################################
# Link _all_ the libraries in this file against OpenSSL
##############################################################

if (WIN32)
    cmake_path(RELATIVE_PATH OSSL_INCLUDE_SUBDIR
            BASE_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
            OUTPUT_VARIABLE rel_ossl)

    cmake_path(ABSOLUTE_PATH rel_ossl
            BASE_DIRECTORY ${CMAKE_INSTALL_INCLUDEDIR}
            OUTPUT_VARIABLE OSSL_INCLUDE_SUBDIR2
            )

    # don't provide the OpenSSL header directory on an INSTALL_INTERFACE basis.
    # if a component is consuming from an install environment, it needs to
    # provide a pointer to OpenSLL on Windows, and on Linux it's expected
    # to be installed in the system standard location.
    target_include_directories(Tpm_CryptoLib_Ossl_Headers
                            INTERFACE
                            "$<BUILD_INTERFACE:${OSSL_INCLUDE_SUBDIR}>"
                            )
    target_link_libraries(Tpm_CryptoLib_Ossl_Common INTERFACE libcrypto)
    target_link_libraries(Tpm_CryptoLib_BnMath_Ossl INTERFACE libcrypto)
    target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl INTERFACE libcrypto)
    target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl INTERFACE libcrypto)
    target_link_libraries(Tpm_CryptoLib_RSA_Ossl INTERFACE libcrypto)
    target_link_libraries(Tpm_CryptoLib_ECC_Ossl INTERFACE libcrypto)
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    target_link_libraries(Tpm_CryptoLib_Ossl_Common PUBLIC OpenSSL::Crypto)
    target_link_libraries(Tpm_CryptoLib_BnMath_Ossl PUBLIC OpenSSL::Crypto)
    target_link_libraries(Tpm_CryptoLib_MLKEM_Ossl PUBLIC OpenSSL::Crypto)
    target_link_libraries(Tpm_CryptoLib_MLDSA_Ossl PUBLIC OpenSSL::Crypto)
    target_link_libraries(Tpm_CryptoLib_RSA_Ossl PUBLIC OpenSSL::Crypto)
    target_link_libraries(Tpm_CryptoLib_ECC_Ossl PUBLIC OpenSSL::Crypto)
endif()
