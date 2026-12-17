####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16.3)
include(${CMAKE_CURRENT_SOURCE_DIR}/../tpm/cmake/tpm_support.cmake)

project(TpmCoreTests VERSION 1.62.0)
include(CTest)
print_project_info()

# use standard output directories.  Expected by package_utilities
include(GNUInstallDirs)

# include a bunch of boiler plate that links up the TPM code for
# unit testing.  It also creates the dummy.c file referenced in target_sources
include(cmake/tpm_gtest.cmake)

# Only call find_package if this CMakeLists file is not being included via
# add_subdirectory.  Calling find_package during add_subdirectory will cause the
# REQUIRED clause of the find_pacakge to fail since they haven't been built
# yet.)
if(PROJECT_IS_TOP_LEVEL)
    # allowed options
    set(cryptoLibOptions_Symmetric Ossl SymCrypt CACHE STRING "List of available symmetric crypto implementations")
    set(cryptoLibOptions_Hash Ossl SymCrypt CACHE STRING "List of available hash implementations")
    set(cryptoLibOptions_RSA RsaRef SymCrypt CACHE STRING "List of available RSA implementations")
    set(cryptoLibOptions_ECC EccRef SymCrypt Ossl CACHE STRING "List of available ECC implementations")
    set(cryptoLibOptions_Random RandRef CACHE STRING "List of available random implementations")
    set(cryptoLibOptions_Kdf KdfRef CACHE STRING "List of available KDF implementations")
    set(cryptoLibOptions_MLKEM Ossl SymCrypt CACHE STRING "List of available ML-KEM implementations")
    set(cryptoLibOptions_MLDSA Ossl SymCrypt CACHE STRING "List of available ML-DSA implementations")

    # defaults
    set(cryptoLibDefault_Symmetric Ossl CACHE STRING "Default symmetric crypto implementations")
    set(cryptoLibDefault_Hash Ossl CACHE STRING "Default hash implementations")
    set(cryptoLibDefault_RSA RsaRef CACHE STRING "Default RSA support implementations")
    set(cryptoLibDefault_ECC EccRef CACHE STRING "Default ECC support implementations")
    set(cryptoLibDefault_Random RandRef CACHE STRING "List of available random implementations")
    set(cryptoLibDefault_Kdf KdfRef CACHE STRING "List of available KDF implementations")
    set(cryptoLibDefault_MLKEM Ossl CACHE STRING "Default ML-KEM implementations")
    set(cryptoLibDefault_MLDSA Ossl CACHE STRING "Default ML-DSA implementations")

    generate_tpm_crypto_options()
    # set active variables to the defaults if not provided on command line
    tpm_process_crypto_defaults()
    # verify incoming options are sensible
    tpm_verify_options()

    # External libs and include directories
    find_package(TpmConfiguration CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_Public_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_Platform_Interface CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_PlatformLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Interfaces CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Ossl_Headers CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Random_RandRef_Headers CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Common PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )

    find_package(Tpm_CryptoLib_Symmetric_${cryptoLib_Symmetric} CONFIG QUIET PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Hash_${cryptoLib_Hash} CONFIG QUIET PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Random_RandRef CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Kdf_KdfRef CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_RSA_${cryptoLib_RSA} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_RSA_${cryptoLib_RSA}_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_ECC_${cryptoLib_ECC} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_ECC_${cryptoLib_ECC}_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )

    find_package(Tpm_CoreLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(TpmVendorCommands_Handlers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Math_TpmBigNum_TestSupport CONFIG QUIET PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
endif()



#     # External libs and include directories
#     find_package(TpmConfiguration CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
#     find_package(Tpm_Public_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
#     find_package(Tpm_Platform_Interface CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
#     find_package(Tpm_PlatformLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
#     find_package(Tpm_CryptoLib_Common PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )

#     find_package(Tpm_CoreLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
#     find_package(TpmVendorCommands_Handlers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
# endif()

# hack in access to the private TPM & OSSL headers directly

if(WIN32)
    # This layout of the OsslInclude folder is based on the behavior of the current
    # VS solution.  This is a bit of a hack at the moment.
    if( CMAKE_SIZEOF_VOID_P EQUAL 8 )
        if( CMAKE_GENERATOR_PLATFORM STREQUAL "ARM64")
            set( OSSL_INCLUDE_SUBDIR "/arm64")
        else()
            set( OSSL_INCLUDE_SUBDIR "/x64")
        endif()
    elseif( CMAKE_SIZEOF_VOID_P EQUAL 4 )
        set( OSSL_INCLUDE_SUBDIR "")
    else()
        message(FATAL_ERROR "Unable to determine OpenSSL Architecture.")
    endif()
    set(OSSL_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../OsslInclude${OSSL_INCLUDE_SUBDIR})

    #message(FATAL_ERROR ${OSSL_INCLUDE_DIR})
    set(WIN_LIBCRYPTO_PATH)

    if( CMAKE_SIZEOF_VOID_P EQUAL 8 )
        if(CMAKE_GENERATOR_PLATFORM STREQUAL "ARM64")
            set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib/arm64")
            set(OSSL_DLL_source_filename libcrypto-3-arm64.dll)
        else()
            set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib/x64")
            set(OSSL_DLL_source_filename libcrypto-3-x64.dll)
        endif()
    elseif( CMAKE_SIZEOF_VOID_P EQUAL 4 )
        set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib")
        set(OSSL_DLL_source_filename libcrypto-3.dll)
    else()
        message(FATAL_ERROR "CMAKE_SIZEOF_VOID_P: ${CMAKE_SIZEOF_VOID_P}")
    endif()

    # copy the openssl dll to ${PROJECT_NAME} output folder if TPM is using openssl.
    # only necessary on WIN32.

    install(FILES ${WIN_LIBCRYPTO_PATH}/${OSSL_DLL_source_filename}
            DESTINATION ${CMAKE_INSTALL_BINDIR})

else()
    # let system defaults locate it.
    unset(OSSL_INCLUDE_SUBDIR)
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
endif()

# This allows someone to easily override the version of nlohmann/json to use
# (e.g., an internal mirror)
set(NLOHMANN_JSON_ARCHIVE_URL "https://github.com/nlohmann/json/releases/download/v3.12.0/json.tar.xz" CACHE STRING "URL at which to fetch nlohmann/json")

# if GTest hasn't been included, include a local copy of it.
if (NOT TARGET GTest::gtest_main)
    add_subdirectory(../../external/googletest googletest)
endif()
add_subdirectory(crypt/math)
if(TARGET Tpm_CryptoLib_Math_TpmBigNum OR TARGET Tpm_CryptoLib_Math_TpmBigNum::Tpm_CryptoLib_Math_TpmBigNum)
    add_subdirectory(crypt/TpmBigNum)
endif()
add_subdirectory(crypt/mlkem)
add_subdirectory(crypt/mldsa)
add_subdirectory(crypt/rsa)
add_subdirectory(crypt/ecc)
add_subdirectory(crypt/kdfa)
add_subdirectory(crypt/kdfe)
add_subdirectory(crypt/labeled_kem)
add_subdirectory(crypt/sig_sequence)
if(cryptoLib_RSA STREQUAL "Ossl")
    add_subdirectory(crypt/deterministic_rsa)
endif()
add_subdirectory(util)
