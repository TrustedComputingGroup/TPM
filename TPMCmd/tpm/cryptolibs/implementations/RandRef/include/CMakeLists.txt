project(Tpm_CryptoLib_Random_RandRef_Headers VERSION 1.0)
print_project_info()

add_library(Tpm_CryptoLib_Random_RandRef_Headers INTERFACE)
add_library(Tpm_CryptoLib_Random_RandRef_Headers::Tpm_CryptoLib_Random_RandRef_Headers ALIAS Tpm_CryptoLib_Random_RandRef_Headers)
target_link_libraries(Tpm_CryptoLib_Random_RandRef_Headers INTERFACE Tpm_CryptoLib_Interfaces)
target_include_directories(Tpm_CryptoLib_Random_RandRef_Headers
    INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/RandRef>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_CryptoLib_Interfaces
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/RandRef/RandTypes.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/RandRef
)

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
