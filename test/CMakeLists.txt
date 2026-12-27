# Centralized test data directory
set(TESTDATA_DIR "${CMAKE_SOURCE_DIR}/testdata")

# Configure test data paths
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/crate")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/test_config.hh.in"
    "${CMAKE_CURRENT_BINARY_DIR}/crate/test_config.hh"
)

set(MD5_SOURCE md5.c)

add_executable(crate_tests
    ${MD5_SOURCE}
    allocation_counter.cc
    test_ace.cc
    test_arc.cc
    test_arj.cc
    test_bitstream.cc
    test_cab.cc
    test_chm.cc
    test_crate.cc
    test_decode_driver.cc
    test_diet.cc
    test_ha.cc
    test_huffman.cc
    test_hyp.cc
    test_istream.cc
    test_kwaj.cc
    test_lha.cc
    test_libarchive.cc
    test_lzss.cc
    test_lzw_streaming.cc
    test_lzx.cc
    test_lzx_quantum_streaming.cc
    test_explode.cc
    test_fixture_helpers.cc
    test_main.cc
    test_mszip.cc
    test_progress.cc
    test_reader_errors.cc
    test_rar.cc
    test_rar_corpus.cc
    test_rar_streaming.cc
    test_rar_codes.cc
    test_rnc.cc
    test_streaming_harness.cc
    test_stuffit.cc
    test_szdd.cc
    test_floppy.cc
    test_zip.cc
    test_zoo.cc
)

target_link_libraries(crate_tests PRIVATE
    crate
    neutrino::bstream
    doctest::doctest
)

# The time conversion tests run threads.
find_package(Threads REQUIRED)
target_link_libraries(crate_tests PRIVATE Threads::Threads)

target_compile_features(crate_tests PRIVATE cxx_std_20)

target_include_directories(crate_tests PRIVATE
    "${CMAKE_CURRENT_BINARY_DIR}"
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "${PROJECT_SOURCE_DIR}/src/crate/include"
)

# Define CRATE_STATIC_DEFINE so export macros expand to nothing
target_compile_definitions(crate_tests PRIVATE CRATE_STATIC_DEFINE)

# The static codec libraries Crate links, for the test that checks their objects define no
# symbol of default visibility; paths separated by '|'.
set(_crate_codec_archives "")
foreach(_codec IN ITEMS archive_static libzstd_static liblzma brotlidec brotlicommon)
    if(TARGET ${_codec})
        get_target_property(_codec_type ${_codec} TYPE)
        if(_codec_type STREQUAL "STATIC_LIBRARY")
            list(APPEND _crate_codec_archives "$<TARGET_FILE:${_codec}>")
        endif()
    endif()
endforeach()
list(JOIN _crate_codec_archives "|" _crate_codec_archives)
target_compile_definitions(crate_tests PRIVATE "CRATE_TEST_CODEC_ARCHIVES=\"${_crate_codec_archives}\"")

# Disable warnings for third-party md5.c (public domain, Solar Designer)
set_source_files_properties(${MD5_SOURCE} PROPERTIES COMPILE_OPTIONS "-w")

neutrino_target_warnings(crate_tests)
neutrino_target_sanitizers(crate_tests)

# allocation_counter.cc must not replace operator new under a sanitizer that has its own.
# GCC predefines a macro for the others but none for -fsanitize=leak.
string(TOUPPER "${CMAKE_BUILD_TYPE}" CRATE_TEST_BUILD_TYPE)
if("${CMAKE_CXX_FLAGS} ${CMAKE_CXX_FLAGS_${CRATE_TEST_BUILD_TYPE}} ${CMAKE_EXE_LINKER_FLAGS}"
   MATCHES "-fsanitize=([^ ]*,)?leak")
    target_compile_definitions(crate_tests PRIVATE CRATE_TEST_LEAK_SANITIZER=1)
endif()

include(CTest)
add_test(NAME crate_tests COMMAND crate_tests)
