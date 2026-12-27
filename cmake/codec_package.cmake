# The optional codecs in Crate's install.
#
# Crate links the codecs it fetches as static libraries (bzip2's sources are compiled into
# Crate) and installs none of their headers, CMake or pkg-config packages, tools, scripts,
# manual pages or documents. A shared Crate holds them inside, with their symbols hidden,
# so its install has no codec library at all. A static Crate's install has their static
# libraries next to libcrate.a under names of Crate's own (libcrate_zstd.a and so on), so
# their files clash with no libarchive, zstd, liblzma or brotli a system or user has,
# whatever the prefix; Crate's exported targets link them. Their symbols still do: a static
# link holds one copy of each codec, and a program that links its own copy shares it with
# Crate, whichever the link order puts first (README, Installation). Their licences go to
# <datadir>/doc/crate/licenses/<codec>.

include_guard(GLOBAL)

include(GNUInstallDirs)

# The codec projects' own install rules, which install their packages, headers, tools and
# documents, do not run: zstd and xz install them, libarchive and brotli are configured not
# to. Their targets build as before.
function(crate_skip_codec_installs)
    foreach(_codec IN ITEMS libarchive zstd brotli xz)
        if(NOT DEFINED ${_codec}_SOURCE_DIR)
            continue()
        endif()
        set(_directory "${${_codec}_SOURCE_DIR}")
        if(_codec STREQUAL "zstd")
            set(_directory "${_directory}/build/cmake")
        endif()
        set_property(DIRECTORY "${_directory}" PROPERTY EXCLUDE_FROM_ALL ON)
    endforeach()
endfunction()

# Sets <dependencies_var> to the crateConfig.cmake lines the codec libraries `target` links
# need. A static `target` installs those libraries into <libdir> as crate_<library> and
# exports them in `export_set` as neutrino::crate_<library>, for the programs that link it.
# A shared `target` holds them, and installs nothing for them.
function(crate_install_codec_libraries target export_set dependencies_var)
    set(${dependencies_var} "" PARENT_SCOPE)
    get_target_property(_target_type ${target} TYPE)
    if(NOT _target_type STREQUAL "STATIC_LIBRARY")
        return()
    endif()
    get_target_property(_linked ${target} LINK_LIBRARIES)
    if("brotlidec" IN_LIST _linked)
        list(APPEND _linked brotlicommon)
    endif()

    set(_threads OFF)
    foreach(_library IN ITEMS archive_static libzstd_static liblzma brotlidec brotlicommon)
        if(NOT _library IN_LIST _linked OR NOT TARGET ${_library})
            continue()
        endif()
        if(_library STREQUAL "archive_static")
            set(_name crate_libarchive)
        elseif(_library STREQUAL "libzstd_static")
            set(_name crate_zstd)
        else()
            set(_name crate_${_library})
        endif()
        set_target_properties(${_library} PROPERTIES EXPORT_NAME ${_name} OUTPUT_NAME ${_name})
        # No codec header is installed, and Crate's public headers include none.
        get_target_property(_includes ${_library} INTERFACE_INCLUDE_DIRECTORIES)
        if(_includes)
            set(_build_includes "")
            foreach(_directory IN LISTS _includes)
                list(APPEND _build_includes "$<BUILD_INTERFACE:${_directory}>")
            endforeach()
            set_property(TARGET ${_library} PROPERTY INTERFACE_INCLUDE_DIRECTORIES "${_build_includes}")
        endif()
        get_target_property(_interface ${_library} INTERFACE_LINK_LIBRARIES)
        if(_interface MATCHES "Threads::Threads")
            set(_threads ON)
        endif()
        install(TARGETS ${_library} EXPORT ${export_set}
            ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    endforeach()

    set(_dependencies "")
    if(_threads)
        # The static liblzma links the thread library, which its own package finds so.
        list(APPEND _dependencies "set(THREADS_PREFER_PTHREAD_FLAG TRUE)" "find_dependency(Threads)")
    endif()
    set(${dependencies_var} "${_dependencies}" PARENT_SCOPE)
endfunction()

# Installs the licence of every codec this build bundles, and only those: zstd's two
# (BSD or GPLv2), and liblzma's (COPYING says liblzma is 0BSD; the GPL texts are xz's
# tools', which are not built).
function(crate_install_codec_licenses)
    set(_licenses
        LIBARCHIVE libarchive libarchive COPYING
        ZSTD zstd zstd LICENSE,COPYING
        XZ xz liblzma COPYING,COPYING.0BSD
        BROTLI brotli brotli LICENSE
        BZIP2 bzip2 bzip2 LICENSE)
    while(_licenses)
        list(POP_FRONT _licenses _option _source _codec _files)
        if(NOT NEUTRINO_CRATE_WITH_${_option} OR NOT DEFINED ${_source}_SOURCE_DIR)
            continue()
        endif()
        string(REPLACE "," ";" _files "${_files}")
        foreach(_file IN LISTS _files)
            install(FILES "${${_source}_SOURCE_DIR}/${_file}"
                DESTINATION "${CMAKE_INSTALL_DATADIR}/doc/crate/licenses/${_codec}")
        endforeach()
    endwhile()
endfunction()

# Installs Crate's public headers, except those of the codecs this build leaves out.
function(crate_install_headers)
    set(_excluded "")
    foreach(_codec IN ITEMS ZSTD:compression/zstd.hh XZ:compression/xz.hh BZIP2:compression/bzip2.hh
                            BROTLI:compression/brotli.hh LIBARCHIVE:formats/libarchive_archive.hh)
        string(REPLACE ":" ";" _codec "${_codec}")
        list(GET _codec 0 _option)
        list(GET _codec 1 _header)
        if(NOT NEUTRINO_CRATE_WITH_${_option})
            string(REPLACE "." "\\." _header "${_header}")
            list(APPEND _excluded REGEX "/crate/${_header}$" EXCLUDE)
        endif()
    endforeach()
    install(DIRECTORY "${PROJECT_SOURCE_DIR}/include/"
        DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}"
        FILES_MATCHING PATTERN "*.h" PATTERN "*.hh" PATTERN "*.hpp" ${_excluded})
endfunction()
