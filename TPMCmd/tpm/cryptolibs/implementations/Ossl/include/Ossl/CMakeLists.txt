project(Tpm_CryptoLib_Ossl_Headers VERSION 1.0)
print_project_info()
add_library(Tpm_CryptoLib_Ossl_Headers INTERFACE)
add_library(Tpm_CryptoLib_Ossl_Headers::Tpm_CryptoLib_Ossl_Headers ALIAS Tpm_CryptoLib_Ossl_Headers)

target_include_directories(Tpm_CryptoLib_Ossl_Headers
    INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_Ossl_Headers)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/BnOssl.h
        ${CMAKE_CURRENT_SOURCE_DIR}/Bignum.h
        ${CMAKE_CURRENT_SOURCE_DIR}/BnToOsslMath_fp.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt
        ${CMAKE_CURRENT_SOURCE_DIR}/DeterministicRsa.h
        ${CMAKE_CURRENT_SOURCE_DIR}/EccTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/HashTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/OsslCommon.h
        ${CMAKE_CURRENT_SOURCE_DIR}/OsslEccProfileOverride.h
        ${CMAKE_CURRENT_SOURCE_DIR}/OsslSupport_fp.h
        ${CMAKE_CURRENT_SOURCE_DIR}/RsaTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/SymTypes.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/Ossl
)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(Tpm_CryptoLib_Ossl_Headers)

export_forwarding_interface_packages(Tpm_CryptoLib_Ossl_Headers
    Tpm_CryptoLib_Hash_Ossl_Headers
    Tpm_CryptoLib_Sym_Ossl_Headers
    Tpm_CryptoLib_BnMath_Ossl_Headers
    Tpm_CryptoLib_RSA_Ossl_Headers
    Tpm_CryptoLib_ECC_Ossl_Headers
)
