project(Tpm_CryptoLib_RSA_RsaRef_Headers VERSION 1.0)
print_project_info()

add_library(Tpm_CryptoLib_RSA_RsaRef_Headers INTERFACE)
add_library(Tpm_CryptoLib_RSA_RsaRef_Headers::Tpm_CryptoLib_RSA_RsaRef_Headers ALIAS Tpm_CryptoLib_RSA_RsaRef_Headers)
target_include_directories(Tpm_CryptoLib_RSA_RsaRef_Headers
    INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME})

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/RsaTypes.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/RsaRef
)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
