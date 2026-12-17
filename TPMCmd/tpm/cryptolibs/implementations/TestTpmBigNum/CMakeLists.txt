project(Tpm_CryptoLib_Math_TpmBigNum_TestSupport VERSION 1.0)
print_project_info()
add_subdirectory(include)

add_library(Tpm_CryptoLib_Math_TpmBigNum_TestSupport STATIC)
add_library(Tpm_CryptoLib_Math_TpmBigNum_TestSupport::Tpm_CryptoLib_Math_TpmBigNum_TestSupport ALIAS Tpm_CryptoLib_Math_TpmBigNum_TestSupport)

target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PUBLIC Tpm_CryptoLib_Math_TpmBigNum)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PUBLIC Tpm_CryptoLib_Math_TpmBigNum_Headers)
target_link_libraries(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PUBLIC Tpm_CryptoLib_Math_TpmBigNum_TestSupport_Headers)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include>"
)

target_include_directories(Tpm_CryptoLib_Math_TpmBigNum_TestSupport
    PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/TestTpmBigNum>"
)

target_sources(Tpm_CryptoLib_Math_TpmBigNum_TestSupport PRIVATE
    "TestTpmBigNum.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Math_TpmBigNum_Headers
        Tpm_CryptoLib_Math_TpmBigNum_TestSupport_Headers
        Tpm_CryptoLib_Math_TpmBigNum
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do, headers provided by Tpm_CryptoLib_Math_TpmBigNum_TestSupport_Headers

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
