
###
@PACKAGE_INIT@
###
set_and_check(@PROJECT_NAME@_INCLUDE_DIR "@PACKAGE_CMAKE_INSTALL_INCLUDEDIR@")
set_and_check(@PROJECT_NAME@_LIB_DIR "@PACKAGE_CMAKE_INSTALL_LIBDIR@")

# This workaround is needed for ./scripts/nix/cmake_parts.sh
# Otherwise, when building the simulator by parts, the nested dependencies
# (i.e., RsaRef/EccRef's dependencies on TpmBignum) don't get resolved.
include(CMakeFindDependencyMacro)
foreach(_dep IN ITEMS @ARG_DEPENDS@)
    find_dependency(${_dep} CONFIG PATHS "${PACKAGE_PREFIX_DIR}" NO_DEFAULT_PATH)
endforeach()

include("${CMAKE_CURRENT_LIST_DIR}/@PACKAGE_PROJECT_NAME@InstalledTargets.cmake")

check_required_components(@PACKAGE_PROJECT_NAME@)
