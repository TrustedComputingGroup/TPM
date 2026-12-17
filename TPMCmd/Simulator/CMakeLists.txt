cmake_minimum_required(VERSION 3.16.3)
include(${CMAKE_CURRENT_SOURCE_DIR}/../tpm/cmake/tpm_support.cmake)

project(Simulator)
print_project_info()

set(CMAKE_CONFIGURATION_TYPES "Debug"
    CACHE STRING "Configuration types" FORCE)

# use standard output directories.  Expected by package_utilities
include(GNUInstallDirs)

add_executable(Simulator
    src/TcpServer.c
    src/TPMCmdp.c
    src/TPMCmds.c
)

# Additional include directories
# simulator folders
target_include_directories(Simulator PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/include;
    ${CMAKE_CURRENT_SOURCE_DIR}/include/prototypes;
)

# Preprocessor definitions
target_compile_definitions(Simulator PRIVATE
    _UNICODE
    _CONSOLE
    _DIAGNOSTICS
)


# Only call find_package if this CMakeLists file is not being included via
# add_subdirectory.  Calling find_package during add_subdirectory will cause the
# REQUIRED clause of the find_pacakge to fail since they haven't been built
# yet.)
if(PROJECT_IS_TOP_LEVEL)
    # use default crypt libs
    set(cryptoLib_Symmetric Ossl)
    set(cryptoLib_Hash Ossl)
    set(cryptoLib_RSA RsaRef)
    set(cryptoLib_ECC EccRef)
    set(cryptoLib_MLDSA Ossl)
    set(cryptoLib_MLKEM Ossl)
    set(cryptoLib_Random RandRef)
    set(cryptoLib_Kdf KdfRef)

    # External libs and include directories
    find_package(TpmConfiguration CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_Public_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_Platform_Interface CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_PlatformLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Interfaces CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Ossl_Headers CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Random_RandRef_Headers CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Common PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )

    find_package(Tpm_CryptoLib_Random_RandRef CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_Kdf_KdfRef CONFIG REQUIRED PATHS  ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_RSA_${cryptoLib_RSA} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_RSA_${cryptoLib_RSA}_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_ECC_${cryptoLib_ECC} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_ECC_${cryptoLib_ECC}_Headers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM} CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )

    find_package(Tpm_CoreLib CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
    find_package(TpmVendorCommands_Handlers CONFIG REQUIRED PATHS ${CMAKE_INSTALL_PREFIX} NO_DEFAULT_PATH )
endif()

# Link libraries
target_link_libraries(Simulator PUBLIC TpmConfiguration::TpmConfiguration)
target_link_libraries(Simulator PUBLIC Tpm_Public_Headers::Tpm_Public_Headers)
target_link_libraries(Simulator PUBLIC Tpm_PlatformLib::Tpm_PlatformLib)
target_link_libraries(Simulator PUBLIC Tpm_Platform_Interface::Tpm_Platform_Interface)
target_link_libraries(Simulator PUBLIC Tpm_CoreLib::Tpm_CoreLib)
# No need to link to OSSl libraries since they will be brought in by dependencies.
target_link_libraries(Simulator PUBLIC TpmVendorCommands_Handlers::TpmVendorCommands_Handlers)
target_link_libraries(Simulator PUBLIC Tpm_CryptoLib_RSA_${cryptoLib_RSA}::Tpm_CryptoLib_RSA_${cryptoLib_RSA})
target_link_libraries(Simulator PUBLIC Tpm_CryptoLib_ECC_${cryptoLib_ECC}::Tpm_CryptoLib_ECC_${cryptoLib_ECC})
target_link_libraries(Simulator PUBLIC Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA}::Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA})
target_link_libraries(Simulator PUBLIC Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM}::Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM})

# hack in access to the private TPM & OSSL headers directly for my little test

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
else()
    # let system defaults locate it.
    unset(OSSL_INCLUDE_SUBDIR)
endif()

set(OSSL_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../OsslInclude${OSSL_INCLUDE_SUBDIR})

target_include_directories(Simulator PRIVATE
    "$<BUILD_INTERFACE:${OSSL_INCLUDE_DIR}>"
)

# currently need access to non-public NV_Read api
target_include_directories(Simulator PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../tpm/include>"
)

set(WIN_LIBCRYPTO_PATH)

if(WIN32)
    if( CMAKE_SIZEOF_VOID_P EQUAL 8 )
        if(CMAKE_GENERATOR_PLATFORM STREQUAL "ARM64")
            set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib/arm64")
            set(source_filename libcrypto-3-arm64.dll)
        else()
            set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib/x64")
            set(source_filename libcrypto-3-x64.dll)
        endif()
    elseif( CMAKE_SIZEOF_VOID_P EQUAL 4 )
        set(WIN_LIBCRYPTO_PATH "${CMAKE_CURRENT_SOURCE_DIR}/../lib")
        set(source_filename libcrypto-3.dll)
    else()
        message(FATAL_ERROR "CMAKE_SIZEOF_VOID_P: ${CMAKE_SIZEOF_VOID_P}")
    endif()

    target_link_libraries(Simulator PRIVATE
        Ws2_32.lib
        Rpcrt4.lib
    )

    target_link_directories(Simulator PRIVATE ${WIN_LIBCRYPTO_PATH})

    # copy the openssl dll to simulator output folder if TPM is using openssl.
    # only necessary on WIN32.
    message(DEBUG "adding target to copy ${WIN_LIBCRYPTO_PATH}/${source_filename} to simulator folder")

    # target must be included in ALL or it won't be built by default
    # since the direction of the dependency is simulator->copy,
    # specifying DEPENDS here doesn't include the copy if simulator is built, but
    # would build Simulator if --target copy_libcrypto_dll is built first.
    add_custom_target(copy_libcrypto_dll ALL
        COMMAND ${CMAKE_COMMAND} -E
            copy ${WIN_LIBCRYPTO_PATH}/${source_filename} $<TARGET_FILE_DIR:Simulator>/${source_filename}
        )

    install(FILES ${WIN_LIBCRYPTO_PATH}/${source_filename}
            DESTINATION ${CMAKE_INSTALL_BINDIR})
else()
    find_package(OpenSSL REQUIRED COMPONENTS Crypto)
    find_package(Threads REQUIRED)

    set(link_targets
        TpmConfiguration::TpmConfiguration
        Tpm_Public_Headers::Tpm_Public_Headers
        Tpm_CoreLib::Tpm_CoreLib
        Tpm_PlatformLib::Tpm_PlatformLib
        Tpm_Platform_Interface::Tpm_Platform_Interface
        Tpm_CryptoLib_Common::Tpm_CryptoLib_Common
        Tpm_CryptoLib_Random_${cryptoLib_Random}::Tpm_CryptoLib_Random_${cryptoLib_Random}
        Tpm_CryptoLib_Kdf_${cryptoLib_Kdf}::Tpm_CryptoLib_Kdf_${cryptoLib_Kdf}
        Tpm_CryptoLib_RSA_${cryptoLib_RSA}::Tpm_CryptoLib_RSA_${cryptoLib_RSA}
        Tpm_CryptoLib_ECC_${cryptoLib_ECC}::Tpm_CryptoLib_ECC_${cryptoLib_ECC}
        Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA}::Tpm_CryptoLib_MLDSA_${cryptoLib_MLDSA}
        Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM}::Tpm_CryptoLib_MLKEM_${cryptoLib_MLKEM}
    )
    if(NOT APPLE)
        # Apple ld supports cycles but not --start-group, so we need to not pass these flags.
        # using LINK_GROUP would be better, but requires CMake 3.24
        set(link_targets
            -Wl,--start-group
            ${link_targets}
            -Wl,--end-group
        )
    endif ()

    target_link_libraries(Simulator PUBLIC ${link_targets})
    target_link_libraries(Simulator PRIVATE Threads::Threads)
endif ()

# SymCrypt requires the final executable to supply an environment.
if(TARGET Tpm_SymCrypt_Environment)
    target_link_libraries(Simulator PRIVATE Tpm_SymCrypt_Environment)
endif()

# include Simulator
install(TARGETS ${PROJECT_NAME}
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
        ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
        RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)
