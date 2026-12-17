function(print_generator_info)
    message(STATUS "GENERATOR: ${CMAKE_GENERATOR}")
    message(STATUS "Compiler ID is: [${CMAKE_C_COMPILER_ID}].")
    if (CMAKE_GENERATOR STREQUAL "MSVC")
        message(STATUS "- VS: ${CMAKE_VS_PLATFORM_NAME}; VS_TOOLSET: ${CMAKE_VS_PLATFORM_TOOLSET}")
    endif()
endfunction()

function(print_project_info)
    message(STATUS "${PROJECT_NAME} start")
endfunction()

function(print_architecture_size)
    math(EXPR PlatformArchitecture "8 * ${CMAKE_SIZEOF_VOID_P}")
    message(STATUS "- PlatformArchitecture: ${PlatformArchitecture}bit")
endfunction()

# This function verifies that the given libraries exist as TARGETs before setting them as target_link_libraries.  This
# catches typos in library names during the configure step, but only works for libraries we are directly including in
# our project.  Otherwise they fail later during build, either because of a missing include path, or at link time.
# this is NOT compatible with LINK_GROUPs
function(safe_target_link_libraries target visibility)
    foreach(lib IN LISTS ARGN)
        if( ${lib} MATCHES "LINK_GROUP" )
            message(FATAL_ERROR "safe_target_link_libraries is not compatible with LINK_GROUP ${lib} not found. Configuration failed.")
        endif()
        if(TARGET ${lib})
            target_link_libraries(${target} ${visibility} ${lib})
        else()
            message(FATAL_ERROR "Target ${lib} not found. Configuration failed.")
        endif()
    endforeach()
endfunction()
