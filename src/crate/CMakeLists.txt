# ============================================================================
# Source files
# ============================================================================

set(CRATE_SOURCES
        compression/ace_lz.cc
        compression/arj_lz.cc
        compression/decompressor.cc
        compression/decompressing_stream.cc
        compression/streams.cc
        compression/diet.cc
        compression/explode.cc
        compression/ha.cc
        compression/hyp.cc
        compression/inflate.cc
        compression/kwaj.cc
        compression/lzh.cc
        compression/lzss.cc
        compression/lzx.cc
        compression/lzw.cc
        compression/mszip.cc
        compression/quantum.cc
        compression/rar_15.cc
        compression/rar_20.cc
        compression/rar_29.cc
        compression/rar_29_filters.cc
        compression/rar5.cc
        compression/rar_prefix_code.cc
        compression/rnc.cc
        compression/stuffit_rle.cc
        compression/stuffit_huffman.cc
        compression/stuffit_method13.cc
        compression/stuffit_method14.cc
        compression/stuffit_arsenic.cc
        compression/ppmd7.cc
        compression/rar_29_ppm.cc
        compression/szdd.cc
        core/lz_window.cc
        core/system.cc
        formats/ace.cc
        formats/arc.cc
        formats/archive.cc
        formats/arj.cc
        formats/cab.cc
        formats/chm.cc
        formats/ha.cc
        formats/hyp.cc
        formats/lha.cc
        formats/rar.cc
        formats/stuffit.cc
        formats/zip.cc
        formats/zoo.cc
        fs/fat_bpb.cc
        fs/fat_table.cc
        fs/fat_directory.cc
        fs/floppy.cc
)

set(CRATE_PUBLIC_HEADERS
        ${PROJECT_SOURCE_DIR}/include/crate/crate.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/diet.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/explode.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/inflate.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/kwaj.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/rnc.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/szdd.hh
        ${PROJECT_SOURCE_DIR}/include/crate/core/decompressor.hh
        ${PROJECT_SOURCE_DIR}/include/crate/compression/streams.hh
        ${PROJECT_SOURCE_DIR}/include/crate/core/decompressing_stream.hh
        ${PROJECT_SOURCE_DIR}/include/crate/core/error.hh
        ${PROJECT_SOURCE_DIR}/include/crate/core/system.hh
        ${PROJECT_SOURCE_DIR}/include/crate/core/types.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/ace.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/arc.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/archive.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/arj.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/cab.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/chm.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/ha.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/hyp.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/lha.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/rar.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/stuffit.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/zip.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/zoo.hh
        ${PROJECT_SOURCE_DIR}/include/crate/formats/floppy.hh
)

set(CRATE_PRIVATE_HEADERS
        include/crate/compression/ace_lz.hh
        include/crate/compression/arj_lz.hh
        include/crate/compression/codec_stream.hh
        include/crate/compression/deflate_stream.hh
        include/crate/compression/ha.hh
        include/crate/compression/hyp.hh
        include/crate/compression/lha_lh1.hh
        include/crate/compression/lha_new.hh
        include/crate/compression/lzh.hh
        include/crate/compression/lzss.hh
        include/crate/compression/lzx.hh
        include/crate/compression/lzw.hh
        include/crate/compression/member_sequence.hh
        include/crate/compression/mszip.hh
        include/crate/compression/quantum.hh
        include/crate/compression/rar_15.hh
        include/crate/compression/rar_20.hh
        include/crate/compression/rar_29.hh
        include/crate/compression/rar_29_filters.hh
        include/crate/compression/rar5.hh
        include/crate/compression/rar_common.hh
        include/crate/compression/rar_prefix_code.hh
        include/crate/compression/ppmd7.hh
        include/crate/compression/rar_29_ppm.hh
        include/crate/compression/rar_unpack.hh
        include/crate/compression/rle90.hh
        include/crate/compression/stuffit_rle.hh
        include/crate/compression/stuffit_huffman.hh
        include/crate/compression/stuffit_lzw.hh
        include/crate/compression/stuffit_method13.hh
        include/crate/compression/stuffit_method14.hh
        include/crate/compression/stuffit_arsenic.hh
        include/crate/core/archive_input.hh
        include/crate/core/bit_reader.hh
        include/crate/core/decode_cursor.hh
        include/crate/core/dos_time.hh
        include/crate/core/dos_attributes.hh
        include/crate/core/file_io.hh
        include/crate/core/crc.hh
        include/crate/core/growing_output.hh
        include/crate/core/crc_output_stream.hh
        include/crate/core/huffman.hh
        include/crate/core/lru_cache.hh
        include/crate/core/path.hh
        include/crate/core/utf16.hh
        include/crate/crypto/aes_decoder.hh
        include/crate/crypto/blake2.hh
        include/crate/crypto/rar_keys.hh
        include/crate/crypto/secure_hash.hh
        include/crate/formats/arc_internal.hh
        include/crate/formats/member_table.hh
        include/crate/formats/rar_internal.hh
        include/crate/formats/hyp_internal.hh
        include/crate/fs/fat_bpb.hh
        include/crate/fs/fat_table.hh
        include/crate/fs/fat_directory.hh
)

# ============================================================================
# Library target
# ============================================================================

neutrino_library_type(crate _lib_type)

add_library(crate ${_lib_type}
        ${CRATE_SOURCES}
        ${CRATE_PUBLIC_HEADERS}
        ${CRATE_PRIVATE_HEADERS}
)
add_library(neutrino::crate ALIAS crate)
# CRATE_SOVERSION: see the top-level CMakeLists.txt. Static libraries ignore both.
set_target_properties(crate PROPERTIES
        VERSION ${PROJECT_VERSION}
        SOVERSION ${CRATE_SOVERSION}
)

target_compile_features(crate PUBLIC cxx_std_20)

# The bundled codecs are static libraries (see the top-level CMakeLists.txt), compiled with
# hidden visibility, their own export macros left empty, so no Crate defines a codec symbol
# that another library or program could bind to, nor binds to theirs. A shared Crate also
# has the linker keep every symbol of the static libraries it links out of its dynamic
# symbol table: --exclude-libs with ELF and MinGW linkers, -load_hidden with Apple's
# (CMake 3.24 or newer; with an older CMake, hidden visibility alone hides them). A DLL
# exports only what is marked dllexport, which the static codecs are not.
set(_crate_hide_with_link_feature OFF)
if(_lib_type STREQUAL "SHARED")
    if(NOT MSVC)
        include(CheckLinkerFlag)
        check_linker_flag(CXX "LINKER:--exclude-libs,ALL" CRATE_LINKER_EXCLUDE_LIBS)
    endif()
    if(CRATE_LINKER_EXCLUDE_LIBS)
        target_link_options(crate PRIVATE "LINKER:--exclude-libs,ALL")
    elseif(APPLE AND NOT CMAKE_VERSION VERSION_LESS 3.24)
        # Read when the build is generated, from this directory.
        set(CMAKE_LINK_LIBRARY_USING_crate_hidden "LINKER:-load_hidden,<LIBRARY>")
        set(CMAKE_LINK_LIBRARY_USING_crate_hidden_SUPPORTED TRUE)
        set(_crate_hide_with_link_feature ON)
    endif()
endif()

function(crate_link_codecs)
    foreach(_library IN LISTS ARGN)
        set_target_properties(${_library} PROPERTIES C_VISIBILITY_PRESET hidden)
        if(_lib_type STREQUAL "SHARED")
            set_target_properties(${_library} PROPERTIES POSITION_INDEPENDENT_CODE ON)
            if(_crate_hide_with_link_feature)
                # Also where another target brings the library in without the feature.
                set_property(TARGET crate PROPERTY LINK_LIBRARY_OVERRIDE_${_library} crate_hidden)
            endif()
        endif()
        target_link_libraries(crate PRIVATE ${_library})
    endforeach()
endfunction()

# Generate export header
generate_export_header(crate
        EXPORT_FILE_NAME ${PROJECT_BINARY_DIR}/include/crate/crate_export.h
)

target_link_libraries(crate
    PUBLIC neutrino::failsafe
    PRIVATE $<BUILD_INTERFACE:neutrino::bstream>
)

target_include_directories(crate
        PUBLIC
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}/include>
        $<BUILD_INTERFACE:${PROJECT_BINARY_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
        PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
)

# ============================================================================
# Optional libarchive support
# ============================================================================

if(NEUTRINO_CRATE_WITH_LIBARCHIVE)
    target_sources(crate PRIVATE
        formats/libarchive_archive.cc
        ${PROJECT_SOURCE_DIR}/include/crate/formats/libarchive_archive.hh
    )
    target_compile_definitions(crate PUBLIC CRATE_WITH_LIBARCHIVE)

    target_include_directories(crate PRIVATE
        $<BUILD_INTERFACE:${libarchive_SOURCE_DIR}/libarchive>
        $<BUILD_INTERFACE:${libarchive_BINARY_DIR}>
    )

    # archive_static, which libarchive always defines (its shared library, archive, only
    # when a parent turned BUILD_SHARED_LIBS on), with LIBARCHIVE_STATIC in archive.h.
    # libarchive compiles with -fvisibility=hidden and marks its API visible through
    # __LIBARCHIVE_ENABLE_VISIBILITY, a definition of its whole directory; a header forced
    # into each of the static library's sources undefines it (GCC and Clang).
    set_property(SOURCE formats/libarchive_archive.cc APPEND PROPERTY COMPILE_DEFINITIONS LIBARCHIVE_STATIC)
    if(NOT MSVC)
        target_compile_options(archive_static PRIVATE
            "SHELL:-include \"${PROJECT_SOURCE_DIR}/cmake/libarchive_hidden_api.h\"")
    endif()
    crate_link_codecs(archive_static)
endif()

# ============================================================================
# Optional zstd support
# ============================================================================

if(NEUTRINO_CRATE_WITH_ZSTD)
    target_sources(crate PRIVATE
        compression/zstd.cc
        ${PROJECT_SOURCE_DIR}/include/crate/compression/zstd.hh
    )
    target_compile_definitions(crate PUBLIC CRATE_WITH_ZSTD)

    target_include_directories(crate PRIVATE
        $<BUILD_INTERFACE:${zstd_SOURCE_DIR}/lib>
    )

    # zstd marks its API visible unless these say otherwise, and on ELF calls tracing hooks
    # that any library or program in the process may define, unless ZSTD_TRACE is 0.
    target_compile_definitions(libzstd_static PRIVATE
        ZSTDLIB_VISIBLE= ZSTDERRORLIB_VISIBLE= ZDICTLIB_VISIBLE= ZSTD_TRACE=0)
    crate_link_codecs(libzstd_static)
endif()

# ============================================================================
# Optional brotli support
# ============================================================================

if(NEUTRINO_CRATE_WITH_BROTLI)
    target_sources(crate PRIVATE
        compression/brotli.cc
        ${PROJECT_SOURCE_DIR}/include/crate/compression/brotli.hh
    )
    target_compile_definitions(crate PUBLIC CRATE_WITH_BROTLI)

    target_include_directories(crate PRIVATE
        $<BUILD_INTERFACE:${brotli_SOURCE_DIR}/c/include>
    )

    # Brotli provides static libraries: brotlidec, brotlienc, brotlicommon
    # We only need the decoder
    crate_link_codecs(brotlidec brotlicommon)
endif()

# ============================================================================
# Optional bzip2 support
# ============================================================================

if(NEUTRINO_CRATE_WITH_BZIP2)
    # bzip2 has no CMake build, so its library sources are compiled into Crate
    # without warnings, and with hidden visibility (they are Crate's only C sources).
    set(CRATE_BZIP2_SOURCES
        ${bzip2_SOURCE_DIR}/blocksort.c
        ${bzip2_SOURCE_DIR}/huffman.c
        ${bzip2_SOURCE_DIR}/crctable.c
        ${bzip2_SOURCE_DIR}/randtable.c
        ${bzip2_SOURCE_DIR}/compress.c
        ${bzip2_SOURCE_DIR}/decompress.c
        ${bzip2_SOURCE_DIR}/bzlib.c
    )
    target_sources(crate PRIVATE
        compression/bzip2.cc
        ${PROJECT_SOURCE_DIR}/include/crate/compression/bzip2.hh
        ${CRATE_BZIP2_SOURCES}
    )
    set_source_files_properties(${CRATE_BZIP2_SOURCES} PROPERTIES COMPILE_OPTIONS "-w")
    set_target_properties(crate PROPERTIES C_VISIBILITY_PRESET hidden)

    target_compile_definitions(crate PUBLIC CRATE_WITH_BZIP2)

    target_include_directories(crate PRIVATE
        $<BUILD_INTERFACE:${bzip2_SOURCE_DIR}>
    )
endif()

# ============================================================================
# Optional xz/lzma support
# ============================================================================

if(NEUTRINO_CRATE_WITH_XZ)
    target_sources(crate PRIVATE
        compression/xz.cc
        ${PROJECT_SOURCE_DIR}/include/crate/compression/xz.hh
    )
    target_compile_definitions(crate PUBLIC CRATE_WITH_XZ)

    target_include_directories(crate PRIVATE
        $<BUILD_INTERFACE:${xz_SOURCE_DIR}/src/liblzma/api>
    )

    crate_link_codecs(liblzma)
endif()

# ============================================================================
# Compiler Warnings
# ============================================================================

neutrino_target_warnings(crate)
neutrino_target_sanitizers(crate)
