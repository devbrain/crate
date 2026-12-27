cmake_minimum_required(VERSION 3.20)

project(crate
    VERSION 0.1.0
    DESCRIPTION "Crate library"
    LANGUAGES C CXX
)

# ============================================================================
# Neutrino CMake Integration
# ============================================================================

include(FetchContent)
include(GenerateExportHeader)

if(NOT DEFINED NEUTRINO_CMAKE_DIR)
    FetchContent_Declare(neutrino_cmake
        GIT_REPOSITORY https://github.com/devbrain/neutrino-cmake.git
        GIT_TAG master
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(neutrino_cmake)
    set(NEUTRINO_CMAKE_DIR "${neutrino_cmake_SOURCE_DIR}/cmake")
endif()

list(APPEND CMAKE_MODULE_PATH "${NEUTRINO_CMAKE_DIR}")
include(NeutrinoInit)

# =============================================================================
# C++ Standard
# =============================================================================

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Put DLLs and executables in the same directory so tests find shared libraries
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)

# ============================================================================
# Options
# ============================================================================

neutrino_define_library_options(crate)
option(NEUTRINO_CRATE_WITH_LIBARCHIVE "Build with libarchive support" ON)
option(NEUTRINO_CRATE_WITH_ZSTD "Build with zstd compression support" ON)
option(NEUTRINO_CRATE_WITH_BROTLI "Build with brotli compression support" ON)
option(NEUTRINO_CRATE_WITH_BZIP2 "Build with bzip2 compression support" ON)
option(NEUTRINO_CRATE_WITH_XZ "Build with xz/lzma compression support" ON)

if(NEUTRINO_CRATE_BUILD_TESTS)
    set(NEUTRINO_CRATE_BUILD_SHARED ON CACHE BOOL "Build shared library for tests" FORCE)
endif()

# Before 1.0 any minor release may change the ABI, so the shared library's SONAME carries
# the minor version (libcrate.so.0.1) and the package accepts only its own minor version:
# a program built against one minor release neither loads nor finds another. From 1.0 the
# major version alone.
if(PROJECT_VERSION_MAJOR EQUAL 0)
    set(CRATE_SOVERSION "${PROJECT_VERSION_MAJOR}.${PROJECT_VERSION_MINOR}")
    set(CRATE_PACKAGE_COMPATIBILITY SameMinorVersion)
else()
    set(CRATE_SOVERSION "${PROJECT_VERSION_MAJOR}")
    set(CRATE_PACKAGE_COMPATIBILITY SameMajorVersion)
endif()

# ============================================================================
# Dependencies
# ============================================================================

# Fetch failsafe (error handling and expected)
include(${NEUTRINO_CMAKE_DIR}/deps/failsafe.cmake)
include(cmake/failsafe_package.cmake)
# A failsafe built from source here has no install rules: Crate's install provides its
# package. One from an installed package is found again by crateConfig.cmake.
set(_crate_had_failsafe OFF)
if(TARGET neutrino::failsafe OR TARGET failsafe)
    set(_crate_had_failsafe ON)
endif()
neutrino_fetch_failsafe()
crate_failsafe_origin(${_crate_had_failsafe} _crate_installs_failsafe _crate_failsafe_version)

# Older Neutrino checkouts lack the bstream recipe.
include("${NEUTRINO_CMAKE_DIR}/deps/bstream.cmake" OPTIONAL)
if(NOT COMMAND neutrino_fetch_bstream)
    include(cmake/bstream.cmake)
endif()
neutrino_fetch_bstream()

# The bundled codecs are static libraries in every configuration. A shared Crate carries
# them inside, position-independent and with their symbols hidden (src/crate/CMakeLists.txt),
# so it loads no codec library, and a process that also loads a system libarchive, zstd,
# liblzma or brotli keeps each copy to its own callers. BUILD_SHARED_LIBS is set here as a
# variable of Crate's directory only, which the codec projects' options follow: a parent's
# value and the cache stay as they are.
set(_crate_build_shared_libs_defined OFF)
if(DEFINED BUILD_SHARED_LIBS)
    set(_crate_build_shared_libs_defined ON)
    set(_crate_build_shared_libs "${BUILD_SHARED_LIBS}")
endif()
set(BUILD_SHARED_LIBS OFF)

# Fetch and build libarchive (optional)
if(NEUTRINO_CRATE_WITH_LIBARCHIVE)
    # Disable all optional dependencies - core only
    set(ENABLE_ZLIB OFF CACHE BOOL "" FORCE)
    set(ENABLE_BZip2 OFF CACHE BOOL "" FORCE)
    set(ENABLE_LZMA OFF CACHE BOOL "" FORCE)
    set(ENABLE_ZSTD OFF CACHE BOOL "" FORCE)
    set(ENABLE_LZ4 OFF CACHE BOOL "" FORCE)
    set(ENABLE_LZO OFF CACHE BOOL "" FORCE)
    set(ENABLE_LIBB2 OFF CACHE BOOL "" FORCE)
    set(ENABLE_LIBXML2 OFF CACHE BOOL "" FORCE)
    set(ENABLE_EXPAT OFF CACHE BOOL "" FORCE)
    set(ENABLE_OPENSSL OFF CACHE BOOL "" FORCE)
    set(ENABLE_LIBMD OFF CACHE BOOL "" FORCE)
    set(ENABLE_PCREPOSIX OFF CACHE BOOL "" FORCE)
    set(ENABLE_PCRE2POSIX OFF CACHE BOOL "" FORCE)
    set(ENABLE_LibGCC OFF CACHE BOOL "" FORCE)
    set(ENABLE_CNG OFF CACHE BOOL "" FORCE)
    set(ENABLE_MBEDTLS OFF CACHE BOOL "" FORCE)
    set(ENABLE_NETTLE OFF CACHE BOOL "" FORCE)
    set(ENABLE_ICONV OFF CACHE BOOL "" FORCE)
    set(ENABLE_ACL OFF CACHE BOOL "" FORCE)
    set(ENABLE_XATTR OFF CACHE BOOL "" FORCE)

    # Disable tools and tests
    set(ENABLE_TAR OFF CACHE BOOL "" FORCE)
    set(ENABLE_CPIO OFF CACHE BOOL "" FORCE)
    set(ENABLE_CAT OFF CACHE BOOL "" FORCE)
    set(ENABLE_UNZIP OFF CACHE BOOL "" FORCE)
    set(ENABLE_TEST OFF CACHE BOOL "" FORCE)
    set(ENABLE_INSTALL OFF CACHE BOOL "" FORCE)

    if(MSVC)
        # libarchive 3.7 uses headerless function probes, which misdeclare these
        # MSVC intrinsics. Check their actual declarations before configuring it.
        include(CheckSymbolExists)
        check_symbol_exists(wcscmp "wchar.h" HAVE_WCSCMP)
        check_symbol_exists(wcscpy "wchar.h" HAVE_WCSCPY)
        check_symbol_exists(wcslen "wchar.h" HAVE_WCSLEN)
    endif()

    FetchContent_Declare(libarchive
        GIT_REPOSITORY https://github.com/libarchive/libarchive.git
        GIT_TAG v3.7.7
        GIT_SHALLOW TRUE
        PATCH_COMMAND patch --forward -p1 < ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/libarchive-cmake-compat.patch || true
    )
    FetchContent_MakeAvailable(libarchive)
endif()

# Fetch and build zstd (optional)
if(NEUTRINO_CRATE_WITH_ZSTD)
    # Configure zstd build options
    set(ZSTD_BUILD_PROGRAMS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_TESTS OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_CONTRIB OFF CACHE BOOL "" FORCE)
    set(ZSTD_LEGACY_SUPPORT OFF CACHE BOOL "" FORCE)
    set(ZSTD_MULTITHREAD_SUPPORT OFF CACHE BOOL "" FORCE)

    set(ZSTD_BUILD_SHARED OFF CACHE BOOL "" FORCE)
    set(ZSTD_BUILD_STATIC ON CACHE BOOL "" FORCE)

    FetchContent_Declare(zstd
        GIT_REPOSITORY https://github.com/facebook/zstd.git
        GIT_TAG v1.5.6
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR build/cmake
        PATCH_COMMAND patch --forward -p1 < ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/zstd-cmake-compat.patch || true
    )
    FetchContent_MakeAvailable(zstd)
endif()

# Fetch and build brotli (optional)
if(NEUTRINO_CRATE_WITH_BROTLI)
    # Configure brotli build options
    set(BROTLI_DISABLE_TESTS ON CACHE BOOL "" FORCE)
    set(BROTLI_BUNDLED_MODE ON CACHE BOOL "" FORCE)

    FetchContent_Declare(brotli
        GIT_REPOSITORY https://github.com/google/brotli.git
        GIT_TAG v1.1.0
        GIT_SHALLOW TRUE
        PATCH_COMMAND patch --forward -p1 < ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/brotli-disable-tools.patch || true
    )
    FetchContent_MakeAvailable(brotli)
endif()

# Fetch bzip2 sources (optional) - embedded directly since bzip2 lacks CMake support
# SOURCE_SUBDIR points to non-existent directory to prevent add_subdirectory
if(NEUTRINO_CRATE_WITH_BZIP2)
    FetchContent_Declare(bzip2
        GIT_REPOSITORY https://gitlab.com/bzip2/bzip2.git
        GIT_TAG bzip2-1.0.8
        GIT_SHALLOW TRUE
        SOURCE_SUBDIR __no_cmake__
    )
    FetchContent_MakeAvailable(bzip2)
endif()

# Fetch and build xz-utils/liblzma (optional)
if(NEUTRINO_CRATE_WITH_XZ)
    set(BUILD_TESTING OFF CACHE BOOL "" FORCE)
    set(CREATE_XZ_SYMLINKS OFF CACHE BOOL "" FORCE)
    set(CREATE_LZMA_SYMLINKS OFF CACHE BOOL "" FORCE)
    set(BUILD_TOOLS OFF CACHE BOOL "" FORCE)
    set(ENABLE_NLS OFF CACHE BOOL "" FORCE)

    FetchContent_Declare(xz
        GIT_REPOSITORY https://github.com/tukaani-project/xz.git
        GIT_TAG v5.6.3
        GIT_SHALLOW TRUE
        PATCH_COMMAND patch --forward -p1 < ${CMAKE_CURRENT_SOURCE_DIR}/cmake/patches/xz-disable-tools.patch || true
    )
    FetchContent_MakeAvailable(xz)
endif()

if(_crate_build_shared_libs_defined)
    set(BUILD_SHARED_LIBS "${_crate_build_shared_libs}")
else()
    unset(BUILD_SHARED_LIBS)
endif()

# ============================================================================
# Library Target
# ============================================================================

add_subdirectory(src/crate)

# ============================================================================
# Tests
# ============================================================================

if(NEUTRINO_CRATE_BUILD_TESTS)
    include(${NEUTRINO_CMAKE_DIR}/deps/doctest.cmake)
    neutrino_fetch_doctest()

    enable_testing()
    add_subdirectory(test)
endif()

# ============================================================================
# Examples
# ============================================================================

if(NEUTRINO_CRATE_BUILD_EXAMPLES)
    add_subdirectory(examples)
endif()

# ============================================================================
# Installation
# ============================================================================

if(NEUTRINO_CRATE_INSTALL)
    include(NeutrinoInstall)
    include(cmake/codec_package.cmake)

    crate_install_headers()

    # Install generated export header
    install(FILES
        ${PROJECT_BINARY_DIR}/include/crate/crate_export.h
        DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/crate
    )

    if(_crate_installs_failsafe)
        crate_install_failsafe_package(${_crate_failsafe_version})
    endif()

    crate_skip_codec_installs()
    crate_install_codec_libraries(crate crateTargets _crate_codec_dependencies)
    crate_install_codec_licenses()

    # The public headers include failsafe's. A consumer that has failsafe already keeps
    # it; otherwise the package finds a failsafe compatible with the one Crate was built
    # against, in the consumer's prefixes or else in Crate's.
    neutrino_install_library(crate
        NAMESPACE neutrino::
        COMPATIBILITY ${CRATE_PACKAGE_COMPATIBILITY}
        DEPENDENCIES
            "if(NOT TARGET neutrino::failsafe)"
            "    find_dependency(failsafe ${_crate_failsafe_version} CONFIG HINTS \"\${PACKAGE_PREFIX_DIR}\")"
            "endif()"
            ${_crate_codec_dependencies}
    )
endif()

# ============================================================================
# Summary
# ============================================================================

neutrino_is_top_level(_is_top_level)
if(_is_top_level)
    neutrino_print_options(crate)
    message(STATUS "  With libarchive: ${NEUTRINO_CRATE_WITH_LIBARCHIVE}")
    message(STATUS "  With zstd:       ${NEUTRINO_CRATE_WITH_ZSTD}")
    message(STATUS "  With brotli:     ${NEUTRINO_CRATE_WITH_BROTLI}")
    message(STATUS "  With bzip2:      ${NEUTRINO_CRATE_WITH_BZIP2}")
    message(STATUS "  With xz:         ${NEUTRINO_CRATE_WITH_XZ}")
endif()
