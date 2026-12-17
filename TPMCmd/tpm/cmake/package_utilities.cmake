# utilities for creating CMake packages that work correctly with find_package, export, and include
# while enforcing some practices like blocking in-source builds
#
# required to support CMake 3.16 on Ubuntu 20.04 LTS
set(_THIS_MODULE_BASE_DIR "${CMAKE_CURRENT_LIST_DIR}")

# Don't do in-source builds.
function(disallow_in_source_builds)
    if("${CMAKE_SOURCE_DIR}" STREQUAL "${CMAKE_BINARY_DIR}")
        message(FATAL_ERROR "In-source builds are not allowed. Specify a build folder with -B.")
    endif()
endfunction()

# Don't pollute other projects by installing to the global system.
function(ensure_cross_compile_prefix)
    if(CMAKE_INSTALL_PREFIX_INITIALIZED_TO_DEFAULT)
        set(CMAKE_INSTALL_PREFIX ${CMAKE_BINARY_DIR}/install CACHE PATH "..." FORCE)
        message(WARNING "CMAKE_INSTALL_PREFIX was not specified and the default is unsafe for cross-compiling; reset to ${CMAKE_INSTALL_PREFIX}!")
    endif()
endfunction()

# declare install folders, and create the package config files for the current project to be used
# by downstream projects.
function(install_and_export_config_targets SomeProjectName)
    # Populate ARG_DEPENDS for the benefit of Package_Config.in.cmake
    # This is needed for ./scripts/nix/cmake_parts.sh
    cmake_parse_arguments(ARG "" "" "DEPENDS" ${ARGN})
    if (NOT CMAKE_INSTALL_INCLUDEDIR)
        message(FATAL_ERROR "install_and_export_config_targets expects GNUInstallDirs to have been setup.")
    endif()
    # Check that there were no other arguments passed to install_and_export_config_targets
    # besides dependencies.
    if(ARG_UNPARSED_ARGUMENTS)
        message(FATAL_ERROR "Unknown arguments: ${ARG_UNPARSED_ARGUMENTS}")
    endif()

    # Resolve aliases so that downstream builds can find them with find_dependency()
    # TODO: This shouldn't be needed after we clean up the Ossl ALIAS targets.
    set(_resolved_depends)
    foreach(_dep IN LISTS ARG_DEPENDS)
        if(TARGET "${_dep}")
            get_target_property(_aliased "${_dep}" ALIASED_TARGET)
            if(_aliased)
                set(_dep "${_aliased}")
            endif()
        endif()
        list(APPEND _resolved_depends "${_dep}")
    endforeach()
    if(_resolved_depends)
        list(REMOVE_DUPLICATES _resolved_depends)
    endif()
    set(ARG_DEPENDS "${_resolved_depends}")

    install(TARGETS ${SomeProjectName}
            EXPORT ${SomeProjectName}Targets
            LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
            ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
            RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
            INCLUDES DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
    )

    # prefer (CMake 3.17) set(CONFIG_TEMPLATE_FILE "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/Package_Config.in.cmake")
    set(CONFIG_TEMPLATE_FILE "${_THIS_MODULE_BASE_DIR}/Package_Config.in.cmake")

    # generate files to be used by downstream packages
    include(CMakePackageConfigHelpers)

    # prefer (CMake 3.17) set_property(TARGET ${SomeProjectName} PROPERTY VERSION @PROJECT_VERSION@)
    set_property(TARGET ${SomeProjectName} PROPERTY INTERFACE_${SomeProjectName}_VERSION ${PROJECT_VERSION})
    set_property(TARGET ${SomeProjectName} PROPERTY INTERFACE_${SomeProjectName}_MAJOR_VERSION ${PROJECT_MAJOR_VERSION})
    set_property(TARGET ${SomeProjectName} APPEND PROPERTY COMPATIBLE_INTERFACE_STRING INTERFACE_${SomeProjectName}_MAJOR_VERSION)
    if (PACKAGE_PROJECT_NAME)
        message(FATAL_ERROR "Package_Project_Name is expected to be unset")
    endif()

    # pass in the SomeProjectName into the config template
    set(PACKAGE_PROJECT_NAME ${SomeProjectName})
    configure_package_config_file(${CONFIG_TEMPLATE_FILE}
        ${CMAKE_CURRENT_BINARY_DIR}/${SomeProjectName}Config.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/${SomeProjectName}/cmake
        PATH_VARS CMAKE_INSTALL_INCLUDEDIR CMAKE_INSTALL_LIBDIR)

    write_basic_package_version_file(
        ${CMAKE_CURRENT_BINARY_DIR}/${SomeProjectName}ConfigVersion.cmake
        VERSION ${${SomeProjectName}_VERSION}
        COMPATIBILITY SameMajorVersion )

    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/${SomeProjectName}Config.cmake
                ${CMAKE_CURRENT_BINARY_DIR}/${SomeProjectName}ConfigVersion.cmake
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/${SomeProjectName}/cmake )

    export(EXPORT ${SomeProjectName}Targets
        FILE "${CMAKE_CURRENT_BINARY_DIR}/${SomeProjectName}/${SomeProjectName}ExportedTargets.cmake"
        NAMESPACE ${SomeProjectName}::
    )
endfunction()

# export the Targets.cmake file for this project
function(export_targets_cmake_file SomeProjectName)
    install(EXPORT ${SomeProjectName}Targets
            FILE ${SomeProjectName}InstalledTargets.cmake
            NAMESPACE ${SomeProjectName}::
            DESTINATION ${CMAKE_INSTALL_LIBDIR}/${SomeProjectName}/cmake
    )
endfunction()

# Export INTERFACE wrapper packages that forward to TargetName so per-interface
# crypto library names (e.g., Tpm_CryptoLib_Hash_Ossl_Headers as part of
# Tpm_CryptoLib_Ossl_Headers) exist as real find_package/find_dependency
# packages instead of ALIASes.
function(export_forwarding_interface_packages TargetName)
    foreach(_pkg_name IN LISTS ARGN)
        add_library(${_pkg_name} INTERFACE)
        add_library(${_pkg_name}::${_pkg_name} ALIAS ${_pkg_name})
        target_link_libraries(${_pkg_name} INTERFACE ${TargetName})
        install_and_export_config_targets(${_pkg_name} DEPENDS ${TargetName})
        export_targets_cmake_file(${_pkg_name})
    endforeach()
endfunction()