project(Tpm_CryptoLib_Kdf_KdfRef VERSION 1.0)
print_project_info()

add_library(Tpm_CryptoLib_Kdf_KdfRef STATIC)
add_library(Tpm_CryptoLib_Kdf_KdfRef::Tpm_CryptoLib_Kdf_KdfRef ALIAS Tpm_CryptoLib_Kdf_KdfRef)

target_link_libraries(Tpm_CryptoLib_Kdf_KdfRef PUBLIC Tpm_CryptoLib_Common)
target_link_libraries(Tpm_CryptoLib_Kdf_KdfRef PUBLIC Tpm_CryptoLib_Interfaces)

# get access to the private TPM headers directly so they don't show up in the
# usage attributes.  Using an INTERFACE library (Tpm_Private_Headers) doesn't allow
# private inheritance
target_include_directories(Tpm_CryptoLib_Kdf_KdfRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include>"
)
# include path both ways so we can include private files that don't themselves
# specify the private path prefix
target_include_directories(Tpm_CryptoLib_Kdf_KdfRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private>"
)
target_include_directories(Tpm_CryptoLib_Kdf_KdfRef PRIVATE
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../../include/private/prototypes>"
)

# No headers are installed by this library, so no public target_include_directories is needed here (unlike most other crypto libs).

target_sources(Tpm_CryptoLib_Kdf_KdfRef PRIVATE
    "Kdf.c"
)

# create install and export information for downstream projects to use
install_and_export_config_targets(${PROJECT_NAME}
    DEPENDS
        Tpm_CryptoLib_Common
        Tpm_CryptoLib_Interfaces
)

##############################################################
# BEGIN --- install the header files provided by this project.
##############################################################
# nothing to do, headers provided by CryptEcc_Headers

# LAST: create the targets.cmake file for this package
export_targets_cmake_file(${PROJECT_NAME})
