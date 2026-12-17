####################################################
# Project
####################################################

cmake_minimum_required(VERSION 3.16.3)
project(TpmCoreTests_crypt_deterministic_rsa VERSION 1.85.0)
print_project_info()

include(GoogleTest)

# Required in order to support json-based test vectors.
# https://json.nlohmann.me/integration/cmake/#external
include(FetchContent)
FetchContent_Declare(
    json
    URL ${NLOHMANN_JSON_ARCHIVE_URL}
    DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
FetchContent_MakeAvailable(json)

# declare the target test executable
add_executable(${PROJECT_NAME})
target_link_libraries(${PROJECT_NAME} PRIVATE nlohmann_json::nlohmann_json)

setup_tpm_test_target(${PROJECT_NAME})

target_sources(${PROJECT_NAME}
    PRIVATE
    test_deterministic_rsa.cpp
    ${PROJECT_NAME}_dummy.c
)

# Setting the working directory here allows the test code to fetch the test 
# vector JSON file from the current directory.
gtest_discover_tests(${PROJECT_NAME} WORKING_DIRECTORY "${CMAKE_CURRENT_SOURCE_DIR}")
