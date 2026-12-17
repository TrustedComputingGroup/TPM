project(Tpm_CryptoLib_Common VERSION 1.0)
print_project_info()
add_library(Tpm_CryptoLib_Common STATIC)
add_library(Tpm_CryptoLib_Common::Tpm_CryptoLib_Common ALIAS Tpm_CryptoLib_Common)

target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_Public_Headers)
target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_CryptoLib_Sym_${cryptoLib_Symmetric}_Headers)
target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_CryptoLib_Hash_${cryptoLib_Hash}_Headers)
target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers)
target_link_libraries(Tpm_CryptoLib_Common PUBLIC Tpm_CryptoLib_ECC_${cryptoLib_ECC}_Headers)

target_include_directories(Tpm_CryptoLib_Common
    PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/Tpm_CryptoLib_Common>"
)

# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_Common PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../include/private>"
)
target_include_directories(Tpm_CryptoLib_Common PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../include/private/prototypes>"
)

target_sources(Tpm_CryptoLib_Common PRIVATE
    "AlgorithmTests.c"
    "CryptCmac.c"
    "CryptHash.c"
    "CryptRsa_Scheme.c"
    "CryptEcc_Scheme.c"
    "CryptSelfTest.c"
    "CryptSign.c"
    "CryptSigSequence.c"
    "CryptSmac.c"
    "CryptUtil.c"
    "Ticket.c"
    "CryptKem.c"
    "LabeledKem.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_Public_Headers
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Sym_${cryptoLib_Symmetric}_Headers
        Tpm_CryptoLib_Hash_${cryptoLib_Hash}_Headers
        Tpm_CryptoLib_Random_${cryptoLib_Random}_Headers
        Tpm_CryptoLib_ECC_${cryptoLib_ECC}_Headers
        Tpm_CryptoLib_RSA_${cryptoLib_RSA}_Headers
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/include/CryptoInterface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/CryptoUtil.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/CryptSigSequence.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/EccConstantData.inl
        ${CMAKE_CURRENT_SOURCE_DIR}/include/PRNG_TestVectors.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/SelfTest.h
        ${CMAKE_CURRENT_SOURCE_DIR}/include/tpm_radix.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/Tpm_CryptoLib_Common)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
