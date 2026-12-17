project(Tpm_CryptoLib_ECC_EccRef VERSION 1.0)
print_project_info()

# generate Tpm_CryptoLib_ECC_EccRef_Headers
add_subdirectory(include/EccRef)

add_library(Tpm_CryptoLib_ECC_EccRef STATIC)
add_library(Tpm_CryptoLib_ECC_EccRef::Tpm_CryptoLib_ECC_EccRef ALIAS Tpm_CryptoLib_ECC_EccRef)

# This library has an internal dependency on MATH_LIB.
# See /src/TPM/docs/architecture/Tpm.Crypto.Libraries.md
# We configure it here rather than at the top level configuration because this
# internal dependency is unique to RsaRef and EccRef.
set(cryptoLib_Math "TpmBigNum" CACHE STRING "Choose Crypto Math Library")
set_property(CACHE cryptoLib_Math PROPERTY STRINGS TpmBigNum)

# Ensure cryptoLib_Math is built if not already (deduplicating with e.g., RsaRef)
if(NOT TARGET Tpm_CryptoLib_Math_${cryptoLib_Math})
    add_subdirectory("../${cryptoLib_Math}" "${CMAKE_BINARY_DIR}/cryptolib_${cryptoLib_Math}")
endif()

# Ensure MATH_LIB is #defined if not already (deduplicating with e.g., RsaRef)
get_target_property(_tpm_cfg_defs TpmConfiguration INTERFACE_COMPILE_DEFINITIONS)
if(NOT _tpm_cfg_defs OR NOT "MATH_LIB=${cryptoLib_Math}" IN_LIST _tpm_cfg_defs)
    target_compile_definitions(TpmConfiguration INTERFACE
        MATH_LIB=${cryptoLib_Math}
    )
endif()

target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_ECC_EccRef_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_Math_${cryptoLib_Math}_Headers)
target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_Math_${cryptoLib_Math})
target_link_libraries(Tpm_CryptoLib_ECC_EccRef PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_ECC_EccRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include>"
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_ECC_EccRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_ECC_EccRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_include_directories(Tpm_CryptoLib_ECC_EccRef
    PRIVATE
    "include"
)

target_sources(Tpm_CryptoLib_ECC_EccRef PRIVATE
    TpmEcc_Signature_ECDSA.c
    "CryptEccCrypt.c"
    "CryptEccData.c"
    "CryptEccKeyExchange.c"
    "CryptEccMain.c"
    "CryptEccSignature.c"
    "TpmEcc_Signature_ECDAA.c"
    "TpmEcc_Signature_Schnorr.c"
    "TpmEcc_Signature_SM2.c"
    "TpmEcc_Signature_Util.c"
    "TpmEcc_Util.c"
    "TpmMath_Debug.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Math_${cryptoLib_Math}_Headers
        Tpm_CryptoLib_Math_${cryptoLib_Math}
        Tpm_CryptoLib_ECC_EccRef_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do, headers provided by Tpm_CryptoLib_ECC_EccRef_Headers

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
