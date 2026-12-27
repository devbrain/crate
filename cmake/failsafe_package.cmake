# failsafe for Crate's install.
#
# Crate's public headers include failsafe's (crate::result_t is a failsafe::expected), so
# an installed Crate needs the failsafe package, and crateConfig.cmake finds it. failsafe
# installs itself only as the top-level project, so when Crate made failsafe from source,
# Crate installs its headers and the failsafeTargets export set (namespace neutrino::).
# failsafe's headers include three header-only libraries: tl::expected (before C++23) and
# utf8cpp through failsafe/expected.hh, which Crate's headers include, and termcolor through
# failsafe's logger (failsafe/failsafe.hh). Their headers go to <includedir>/crate/third_party,
# which only the exported targets name, so they shadow no copy a system or user has; utf8cpp's
# own install, its headers and CMake package, does not run.

include_guard(GLOBAL)

include(FetchContent)

# Call right after neutrino_fetch_failsafe(). FetchContent builds failsafe from source or
# satisfies it with an installed package (find_package mode or a dependency provider);
# FetchContent marks both as populated, so the target tells them apart. Sets
# <installs_var> when failsafe was built from source by this call (<had_target>: a
# failsafe target existed before it), and <version_var> to the failsafe version Crate is
# built against, when known.
function(crate_failsafe_origin had_target installs_var version_var)
    set(_installs OFF)
    set(_version "")
    get_target_property(_target neutrino::failsafe ALIASED_TARGET)
    if(NOT _target)
        set(_target neutrino::failsafe)
    endif()
    get_target_property(_imported ${_target} IMPORTED)
    if(NOT _imported)
        get_target_property(_dir ${_target} SOURCE_DIR)
        get_directory_property(_version DIRECTORY "${_dir}" DEFINITION PROJECT_VERSION)
        if(NOT had_target)
            set(_installs ON)
        endif()
    elseif(DEFINED failsafe_VERSION)
        set(_version "${failsafe_VERSION}")
    elseif(failsafe_DIR)
        # Found inside FetchContent, whose scope kept the version: ask the package again.
        find_package(failsafe CONFIG QUIET)
        set(_version "${failsafe_VERSION}")
    endif()
    set(${installs_var} ${_installs} PARENT_SCOPE)
    set(${version_var} "${_version}" PARENT_SCOPE)
endfunction()

# The installed `target` takes its headers from `directory`, under the prefix.
function(_crate_install_include_directory target directory)
    foreach(_property IN ITEMS INTERFACE_INCLUDE_DIRECTORIES INTERFACE_SYSTEM_INCLUDE_DIRECTORIES)
        get_target_property(_directories ${target} ${_property})
        if(NOT _directories)
            continue()
        endif()
        list(FILTER _directories EXCLUDE REGEX "^\\$<INSTALL_INTERFACE:")
        list(APPEND _directories "$<INSTALL_INTERFACE:${directory}>")
        set_property(TARGET ${target} PROPERTY ${_property} "${_directories}")
    endforeach()
endfunction()

function(crate_install_failsafe_package version)
    include(GNUInstallDirs)
    include(CMakePackageConfigHelpers)
    include(NeutrinoInstall)

    FetchContent_GetProperties(failsafe)
    FetchContent_GetProperties(termcolor)
    FetchContent_GetProperties(utf8cpp)
    FetchContent_GetProperties(expected)
    if(NOT failsafe_POPULATED OR NOT termcolor_POPULATED OR NOT utf8cpp_POPULATED OR NOT expected_POPULATED)
        message(FATAL_ERROR "Crate installs the failsafe package it fetched, with the headers "
            "of termcolor, utf8cpp and tl::expected: they must come from neutrino-cmake's recipes")
    endif()

    set(_package_dir "${CMAKE_INSTALL_LIBDIR}/cmake/failsafe")
    set(_staging_dir "${PROJECT_BINARY_DIR}/failsafe-package")
    set(_third_party "${CMAKE_INSTALL_INCLUDEDIR}/crate/third_party")

    neutrino_install_headers(failsafe DIRECTORY "${failsafe_SOURCE_DIR}/include")
    install(DIRECTORY "${termcolor_SOURCE_DIR}/termcolor" DESTINATION "${_third_party}")
    install(DIRECTORY "${expected_SOURCE_DIR}/include/tl" DESTINATION "${_third_party}")
    install(FILES "${utf8cpp_SOURCE_DIR}/source/utf8.h" DESTINATION "${_third_party}")
    install(DIRECTORY "${utf8cpp_SOURCE_DIR}/source/utf8" DESTINATION "${_third_party}")
    set_property(DIRECTORY "${utf8cpp_SOURCE_DIR}" PROPERTY EXCLUDE_FROM_ALL ON)

    set(_dependencies termcolor::termcolor utf8cpp::utf8cpp tl::expected)
    set(_find_dependencies "")
    if(NEUTRINO_FAILSAFE_USE_CPPTRACE)
        list(APPEND _dependencies cpptrace::cpptrace)
        string(APPEND _find_dependencies "find_dependency(cpptrace REQUIRED)\n")
    endif()
    if(NEUTRINO_FAILSAFE_USE_MAGIC_ENUM)
        string(APPEND _find_dependencies "find_dependency(magic_enum CONFIG REQUIRED)\n")
    endif()
    set(_targets "")
    foreach(_dependency IN LISTS _dependencies)
        if(TARGET ${_dependency})
            get_target_property(_target ${_dependency} ALIASED_TARGET)
            if(NOT _target)
                set(_target ${_dependency})
            endif()
            list(APPEND _targets ${_target})
            if(NOT _dependency MATCHES "^cpptrace::")
                _crate_install_include_directory(${_target} "${_third_party}")
            endif()
        endif()
    endforeach()
    if(_targets)
        install(TARGETS ${_targets} EXPORT failsafeTargets)
    endif()
    install(TARGETS failsafe
        EXPORT failsafeTargets
        INCLUDES DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}")
    install(EXPORT failsafeTargets
        FILE failsafeTargets.cmake
        NAMESPACE neutrino::
        DESTINATION "${_package_dir}")

    set(_config "@PACKAGE_INIT@\n\n")
    if(_find_dependencies)
        string(APPEND _config "include(CMakeFindDependencyMacro)\n\n${_find_dependencies}\n")
    endif()
    string(APPEND _config "include(\"\${CMAKE_CURRENT_LIST_DIR}/failsafeTargets.cmake\")\n")
    string(APPEND _config "\ncheck_required_components(failsafe)\n")
    file(WRITE "${_staging_dir}/failsafeConfig.cmake.in" "${_config}")
    configure_package_config_file(
        "${_staging_dir}/failsafeConfig.cmake.in"
        "${_staging_dir}/failsafeConfig.cmake"
        INSTALL_DESTINATION "${_package_dir}")
    write_basic_package_version_file(
        "${_staging_dir}/failsafeConfigVersion.cmake"
        VERSION ${version}
        COMPATIBILITY SameMajorVersion)
    install(FILES
        "${_staging_dir}/failsafeConfig.cmake"
        "${_staging_dir}/failsafeConfigVersion.cmake"
        DESTINATION "${_package_dir}")
endfunction()
