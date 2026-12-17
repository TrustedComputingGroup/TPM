project(Tpm_CryptoLib_SymCrypt_Headers VERSION 1.0)
print_project_info()
add_library(Tpm_CryptoLib_SymCrypt_Headers INTERFACE)
add_library(Tpm_CryptoLib_SymCrypt_Headers::Tpm_CryptoLib_SymCrypt_Headers ALIAS Tpm_CryptoLib_SymCrypt_Headers)

target_include_directories(Tpm_CryptoLib_SymCrypt_Headers
    INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# SymCrypt SDK headers needed by TpmToSymCrypt.h -> <symcrypt.h>
target_include_directories(Tpm_CryptoLib_SymCrypt_Headers SYSTEM
    INTERFACE
    "$<BUILD_INTERFACE:${SYMCRYPT_INCLUDE_DIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(Tpm_CryptoLib_SymCrypt_Headers)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/HashTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/MldsaTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/MlkemTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/RsaTypes.h
        ${CMAKE_CURRENT_SOURCE_DIR}/SymCryptMldsaKey.h
        ${CMAKE_CURRENT_SOURCE_DIR}/SymCryptMlkemKey.h
        ${CMAKE_CURRENT_SOURCE_DIR}/TpmToSymCrypt.h
        ${CMAKE_CURRENT_SOURCE_DIR}/SymTypes.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/SymCrypt
)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(Tpm_CryptoLib_SymCrypt_Headers)

export_forwarding_interface_packages(Tpm_CryptoLib_SymCrypt_Headers
    Tpm_CryptoLib_Sym_SymCrypt_Headers
    Tpm_CryptoLib_Hash_SymCrypt_Headers
    Tpm_CryptoLib_RSA_SymCrypt_Headers
    Tpm_CryptoLib_ECC_SymCrypt_Headers
    Tpm_CryptoLib_BnMath_SymCrypt_Headers
    Tpm_CryptoLib_MLKEM_SymCrypt_Headers
    Tpm_CryptoLib_MLDSA_SymCrypt_Headers
)
