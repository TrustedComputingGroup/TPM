project(Tpm_CryptoLib_Interfaces VERSION 1.0)
print_project_info()
add_library(Tpm_CryptoLib_Interfaces INTERFACE)
add_library(Tpm_CryptoLib_Interfaces::Tpm_CryptoLib_Interfaces ALIAS Tpm_CryptoLib_Interfaces)

target_link_libraries(Tpm_CryptoLib_Interfaces INTERFACE Tpm_Public_Headers)

target_include_directories(Tpm_CryptoLib_Interfaces
    INTERFACE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/Tpm_CryptoLib_Interfaces>"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_Public_Headers
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################

install(FILES
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoEcc_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoHash_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoKdf_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoRand_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoSym_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoMath_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoRsa_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoMlkem_Interface.h
        ${CMAKE_CURRENT_SOURCE_DIR}/CryptoMldsa_Interface.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/${PROJECT_NAME})

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
