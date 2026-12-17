project(Tpm_CryptoLib_Random_RandRef VERSION 1.0)
print_project_info()
# generate Tpm_CryptoLib_Random_RandRef_Headers
add_subdirectory(include)

add_library(Tpm_CryptoLib_Random_RandRef STATIC)
add_library(Tpm_CryptoLib_Random_RandRef::Tpm_CryptoLib_Random_RandRef ALIAS Tpm_CryptoLib_Random_RandRef)

target_link_libraries(Tpm_CryptoLib_Random_RandRef PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Random_RandRef PUBLIC Tpm_CryptoLib_Interfaces)
target_link_libraries(Tpm_CryptoLib_Random_RandRef PUBLIC Tpm_CryptoLib_Random_RandRef_Headers)
target_link_libraries(Tpm_CryptoLib_Random_RandRef PUBLIC Tpm_Platform_Interface)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_Random_RandRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include>"
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_Random_RandRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_Random_RandRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

target_include_directories(Tpm_CryptoLib_Random_RandRef
    PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>"
    "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}/RandRef>"
)

target_sources(Tpm_CryptoLib_Random_RandRef PRIVATE
    "CryptRand.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
        Tpm_CryptoLib_Random_RandRef_Headers
        Tpm_Platform_Interface
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do, headers provided by CryptEcc_Headers

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
