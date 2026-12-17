###################################################################################
# Summary
###################################################################################
# Top-level CMakeLists file for building a TPM Application via CMake
#
# This file may be used in two ways:
#
# First, it may be a top-level CMakeLists.txt file in which case it
# will build the TPM reference code with it's own TpmConfiguration folder
# or a folder specified by the user_TpmConfiguration_Dir cache variable.
# If this is a top level file, then it will build the reference platform
# and simulator folders (based on the Tpm_BuildOption_LibOnly option described later).
#
# Second, it may be a sub-project file add with add_subdirectory().
#
# Either way, the TPM Library expects, and will fail if a TpmConfiguration target
# is not found. If it is a sub-project it will never include Platform and Simulator.
#
###################################################################################
# Platform and Simulator handling
###################################################################################
# The Platform library and Simulator examples in the repo support both
# add_directory (building the TPM library, Platform, and Simulator together), as
# well as building the library in a separate build domain where the Platform and
# Application (simulator) are built in subsequent build passes, perhaps by a
# different build environment.
#
# The default behavior of this script is to build the Platform and Simulator in
# the same CMake pass as the library if this is a top-level script.
#
# This behavior is controlled by the Tpm_BuildOption_LibOnly variable.  If this
# is set to a TRUE value, then this CMakeLists file will only build the
# TPM Core Library and the crypto support.
#
# The scripts\cmake_all.cmd and related cmake_env/gen/build.cmd scripts
# demonstrate how to preform a multi-phase build using CMake where the Platform
# library and TPM Application are built separately from the Core library and
# each other and are connected by find_package(CONFIG).
#
# Note: The Core Library does not currently support building the crypto support
# in a separate build pass from the Core due to cyclic header dependencies between
# the crypto components.
#
###################################################################################
# Notation
###################################################################################
# Sections of this CMakeFiles.txt file are marked DO NOT MODIFY these are
# provided in the case this script is copied into a customized script.  In such
# case, the sections should be kept in the same relative location of the other
# parts of the script when a custom TPM application is being created with CMake.
# Customizable sections are similarly marked and can be replaced as indicated.
#
###################################################################################
# Inputs as Sub-Project file
###################################################################################
# This file expects a few prerequisites before including it
# with add_subdirectory.
# 1. project() must have been previously called so PROJECT_IS_TOP_LEVEL can
#    correctly determine this is an included file.
# 2. A TARGET named TpmConfiguration must exist before adding this file, or a
#    variable named user_TpmConfiguration_Dir must contain such a TARGET. It is
#    expected to provide the TPM Configuration headers.
# 3. (OPTIONAL) CACHE STRING user_cryptoLib_Dir may be set to a folder containing any
#    desired cryptolibraries.
#
###################################################################################
# PART 0 - SETUP
###################################################################################
cmake_minimum_required(VERSION 3.16.3)
# Include Package macros expected by the
# Reference Code CMake system.
include(${CMAKE_CURRENT_SOURCE_DIR}/tpm/cmake/tpm_support.cmake)
# Top-Level CMake project representing the Reference code tree.
project(TpmReferenceCode)
include(CTest)

# Require C11 for the C Refernce Code
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
# Requrie C++20 for the C++ Tests (std::string_view, designated initializers)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

if(PROJECT_IS_TOP_LEVEL)
    ensure_cross_compile_prefix()
endif()
#print_generator_info()
#print_project_info()

###################################################################################
# DO NOT MODIFY - Validate Directory Structure
if (TPM_CMAKE_CORE_FOLDER)
    message(WARNING "TPM_CMAKE_CORE_FOLDER should not be overridden")
else()
    set(TPM_CMAKE_CORE_FOLDER ${CMAKE_CURRENT_SOURCE_DIR}/tpm)
endif()

if (NOT EXISTS "${TPM_CMAKE_CORE_FOLDER}")
    message(FATAL_ERROR "${TPM_CMAKE_CORE_FOLDER} does not exist" )
endif()
if (NOT EXISTS "${TPM_CMAKE_CORE_FOLDER}/cryptolibs/common")
    message(FATAL_ERROR "${TPM_CMAKE_CORE_FOLDER}/cryptolibs/common does not exist" )
endif()
if (NOT EXISTS "${TPM_CMAKE_CORE_FOLDER}/include/tpm_public")
    message(FATAL_ERROR "${TPM_CMAKE_CORE_FOLDER}/include/tpm_public does not exist" )
endif()
if (NOT EXISTS "${TPM_CMAKE_CORE_FOLDER}/include/private")
    message(FATAL_ERROR "${TPM_CMAKE_CORE_FOLDER}/include/private does not exist" )
endif()
if (NOT EXISTS "${TPM_CMAKE_CORE_FOLDER}/cmake")
    message(FATAL_ERROR "${TPM_CMAKE_CORE_FOLDER}/cmake does not exist" )
endif()

##########################################################
# CUSTOMIZABLE: Set the Crypto Libs, or set the default.
#               The values here or from the command line
#               must be in the list of allowed values
#               above. Providing defaults here allows
#               opening this CMakeLists directly in
#               Visual Studio.
#               The folders represented must exist as subdirs
#               of <root>/cryptolibs/<dir> (custom), or
#               tpm/cryptolibs/<dir> (built-ins)
#               The match is CASE-SENSITIVE!
#
# NULL is the default cache value set by generate_tpm_crypto_options
# if nothing has been set from the command line, use defaults
# ##########################################################
if(PROJECT_IS_TOP_LEVEL)
    # allowed options
    set(cryptoLibOptions_Symmetric Ossl SymCrypt CACHE STRING "List of available symmetric crypto implementations")
    set(cryptoLibOptions_Hash Ossl SymCrypt CACHE STRING "List of available hash implementations")
    set(cryptoLibOptions_Random RandRef CACHE STRING "List of available random implementations")
    set(cryptoLibOptions_Kdf KdfRef CACHE STRING "List of available KDF implementations")
    set(cryptoLibOptions_RSA RsaRef SymCrypt Ossl CACHE STRING "List of available RSA implementations")
    set(cryptoLibOptions_ECC EccRef SymCrypt Ossl CACHE STRING "List of available ECC implementations")
    set(cryptoLibOptions_MLKEM Ossl SymCrypt CACHE STRING "List of available ML-KEM implementations")
    set(cryptoLibOptions_MLDSA Ossl SymCrypt CACHE STRING "List of available ML-DSA implementations")

    # defaults
    set(cryptoLibDefault_Symmetric Ossl CACHE STRING "Default symmetric crypto implementations")
    set(cryptoLibDefault_Hash Ossl CACHE STRING "Default hash implementations")
    set(cryptoLibDefault_Random RandRef CACHE STRING "Default random implementations")
    set(cryptoLibDefault_Kdf KdfRef CACHE STRING "Default KDF implementations")
    set(cryptoLibDefault_RSA RsaRef CACHE STRING "Default RSA implementations")
    set(cryptoLibDefault_ECC EccRef CACHE STRING "Default ECC implementations")
    set(cryptoLibDefault_MLKEM Ossl CACHE STRING "Default ML-KEM implementations")
    set(cryptoLibDefault_MLDSA Ossl CACHE STRING "Default ML-DSA implementations")
endif()
##########################################################
###################################################################################


###################################################################################
# DO NOT MODIFY
# Create CACHE placeholders from user's settings for CMake-gui
# and for verification.
generate_tpm_crypto_options()
# set active variables to the defaults if not provided on command line
tpm_process_crypto_defaults()
# verify incoming options are sensible
tpm_verify_options()
###################################################################################

###################################################################################
# PART 1 - CONFIGURATION
# CUSTOMIZABLE: Copy/paste the TpmConfiguration folder
#               and customize as indicated. Then, set the
#               user_TpmConfiguration_Dir cache variable
#               to point to the customized folder.
#
# WARNING: Project Name ** MUST ** be TpmConfiguration as this
# is referenced by multiple downstream components and verify_tpm_crypto_options()
set(user_TpmConfiguration_Dir "${CMAKE_CURRENT_LIST_DIR}/TpmConfiguration" CACHE PATH "Directory containing customized TPM configuration headers")
if(NOT TARGET TpmConfiguration)
    add_subdirectory(${user_TpmConfiguration_Dir} TpmConfiguration)
endif()
# else assume caller has already added their own directory without the cache variable.

# TpmConfiguration must exist by now
if(NOT TARGET TpmConfiguration)
    message(FATAL_ERROR "TpmConfiguration TARGET must be declared before calling Tpm reference")
endif()
###################################################################################

###################################################################################
# PART 2 - Build Header Libraries
# Public headers are intended to be included by any consumers of the TPM - including
# platform implementations and apps
###################################################################################
# DO NOT MODIFY
# Public headers are intended to be included by any consumers of the TPM - including
# platform implementations and apps
# this project builds the Tpm_Public_Headers Library
add_subdirectory(tpm/include/tpm_public)
# this project builds the Tpm_CryptoLib_Common Library
add_subdirectory(tpm/cryptolibs/common)
# this project builds the Tpm_CryptoLib_Interfaces Library
add_subdirectory(tpm/cryptolibs/interfaces)
###################################################################################

###################################################################################
# PART 3 - Setup Crypto Library prerequisites
###################################################################################
# CUSTOMIZABLE: Setup prerequisites for crypto libraries
#               before process_tpm_crypto_options
#
if(PROJECT_IS_TOP_LEVEL)
    if(WIN32)
        # This layout of the OsslInclude folder is based on the behavior of the current
        # VS solution.  This is a bit of a hack at the moment.
        if( CMAKE_SIZEOF_VOID_P EQUAL 8 )
            set( OSSL_INCLUDE_SUBDIR "/x64")
        elseif( CMAKE_SIZEOF_VOID_P EQUAL 4 )
            set( OSSL_INCLUDE_SUBDIR "")
        else()
            message(FATAL_ERROR "Unable to determine OpenSSL Architecture.")
        endif()
    else()
        # let system defaults locate it.
        unset(OSSL_INCLUDE_SUBDIR)
    endif()
    set(OSSL_INCLUDE_SUBDIR ${CMAKE_CURRENT_SOURCE_DIR}/OsslInclude${OSSL_INCLUDE_SUBDIR})
else()
    # let system defaults locate OpenSSL.
endif()
###################################################################################

###################################################################################
# PART 4 - Process Crypto Libraries
###################################################################################
# DO NOT MODIFY
# This function scans the requested crypto options and
# calls add_subdirectory on the selected winners
# This step is customized indirectly via the
# cryptoLib_* variables set above and user_cryptoLib_Dir
process_tpm_crypto_options()
###################################################################################

###################################################################################
# DO NOT MODIFY: build the Core TPM library.
if (NOT TARGET TpmVendorCommands_Handlers)
    message(FATAL_ERROR "No Vendor command library found, expected from TpmConfiguration")
endif()
add_subdirectory(tpm)
###################################################################################

###################################################################################
# CUSTOMIZABLE: Add the subdirectories for the Platform
#               and target application, if any.
#               These lines may be omitted and the
#               tpm library created above may be
#               consumed in another build system manually.
if(PROJECT_IS_TOP_LEVEL)
    if (NOT Tpm_BuildOption_LibOnly)
        add_subdirectory(Platform)
        add_subdirectory(Simulator)
        add_subdirectory(tpm_tests)
    endif()
endif()
###################################################################################
