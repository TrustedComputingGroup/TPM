cmake_minimum_required(VERSION 3.16.3)

project(TpmTestsUtil)
print_project_info()

add_library(tpm_tests_util STATIC)

target_sources(tpm_tests_util PRIVATE
    "src/tpm_tests_util.cpp"
)

target_include_directories(tpm_tests_util PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include/>"
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/../../tpm/include>"
    )

target_link_libraries(tpm_tests_util
    PUBLIC
    Tpm_Public_Headers::Tpm_Public_Headers
    PRIVATE
    GTest::gtest_main)
