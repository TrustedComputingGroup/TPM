# This is the default TPM Reference "BigNumber" (Math) implementation.
# This depends on a lower level "BnMath" implementation from some crypto library
# This is the higher of two layers in the Asymmetric Crypto code path.
# The library at this layer uses the CMake library name Tpm_CryptoLib_Math_*
# This specific library further expects a layer below name Tpm_CryptoLib_BnMath_*

project(Tpm_CryptoLib_Math_TpmBigNum VERSION 1.0)
print_project_info()

add_subdirectory(include)

add_library(Tpm_CryptoLib_Math_TpmBigNum STATIC)
add_library(Tpm_CryptoLib_Math_TpmBigNum::Tpm_CryptoLib_Math_TpmBigNum ALIAS Tpm_CryptoLib_Math_TpmBigNum)


# This library has an internal dependency on BN_MATH_LIB.
# See /src/TPM/docs/architecture/Tpm.Crypto.Libraries.md
# We configure it here rather than at the top level configuration because this
# internal dependency is unique to TpmBignum.
set(cryptoLib_BnMath "Ossl" CACHE STRING "Choose Crypto BnMath Library")
set_property(CACHE cryptoLib_BnMath PROPERTY STRINGS Ossl)

# There is also an optional dependency on a helper library for testing.
# Again, this is unique to TpmBignum so it is configured only here.
set(cryptoLib_TestMath "TestTpmBigNum" CACHE STRING "Choose Crypto Math Test Library")
set_property(CACHE cryptoLib_TestMath PROPERTY STRINGS TestTpmBigNum)

if(NOT TARGET Tpm_CryptoLib_BnMath_${cryptoLib_BnMath})
    add_subdirectory("../${cryptoLib_BnMath}" "${CMAKE_BINARY_DIR}/cryptolib_${cryptoLib_BnMath}")
endif()

if(cryptoLib_TestMath AND NOT TARGET Tpm_CryptoLib_Math_TpmBigNum_TestSupport)
    add_subdirectory("../${cryptoLib_TestMath}" "${CMAKE_BINARY_DIR}/cryptolib_${cryptoLib_TestMath}")
endif()

target_compile_definitions(TpmConfiguration INTERFACE
    BN_MATH_LIB=${cryptoLib_BnMath}
)

target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC TpmConfiguration)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_Math_TpmBigNum_Headers)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_BnMath_${cryptoLib_BnMath}_Headers)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_BnMath_${cryptoLib_BnMath})
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_Math_TpmBigNum PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include>"
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_Math_TpmBigNum PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_Math_TpmBigNum PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_include_directories(Tpm_CryptoLib_Math_TpmBigNum
    PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/TpmBigNum>"
)

target_sources(Tpm_CryptoLib_Math_TpmBigNum PRIVATE
    "BnConvert.c"
    "BnEccConstants.c"
    "BnMath.c"
    "BnMemory.c"
    "BnDebug.c"
    "TpmBigNumThunks.c"
    "TpmMath_Util.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        TpmConfiguration
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Math_TpmBigNum_Headers
        Tpm_CryptoLib_BnMath_${cryptoLib_BnMath}_Headers
        Tpm_CryptoLib_BnMath_${cryptoLib_BnMath}
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do, headers provided by TpmBigNum_Headers

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
