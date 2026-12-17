####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16.3)
project(TpmCoreTests_crypt_sig_sequence VERSION 1.85.0)
print_project_info()

include(GoogleTest)

# declare the target test executable
add_executable(${PROJECT_NAME})

setup_tpm_test_target(${PROJECT_NAME})

target_sources(${PROJECT_NAME}
    PRIVATE
    test_sigsequence.cpp
    ${PROJECT_NAME}_dummy.c
    )

gtest_discover_tests(${PROJECT_NAME})

