#include "fixture_io.hh"
// Tests for progress callbacks in decompressors and archive formats
#include <doctest/doctest.h>
#include <crate/test_config.hh>

// Decompressors
#include <crate/compression/explode.hh>
#include <crate/compression/inflate.hh>
#include <crate/compression/diet.hh>

// Archive formats
#include <crate/formats/arj.hh>
#include <crate/formats/cab.hh>
#include <crate/formats/lha.hh>
#include <crate/formats/arc.hh>
#include <crate/formats/zoo.hh>
#include <crate/formats/ha.hh>
#include <crate/formats/hyp.hh>
#include <crate/formats/ace.hh>
#include <crate/formats/stuffit.hh>
#include <crate/formats/rar.hh>
#include <crate/formats/chm.hh>
#include <crate/formats/zip.hh>
#include <crate/formats/floppy.hh>

#include <filesystem>
#include <vector>
#include <algorithm>

using namespace crate;

namespace {

// Helper to track progress callback invocations
template<class Decoder>
void check_progress(byte_span compressed, const byte_vector& expected) {
    REQUIRE_FALSE(compressed.empty());
    REQUIRE_FALSE(expected.empty());
    size_t calls = 0, last = 0;
    Decoder decoder;
    decoder.set_progress_callback([&](size_t written, size_t total) {
        CHECK(written >= last);
        CHECK((total == 0 || total >= written));
        last = written;
        ++calls;
    });
    byte_vector output(expected.size() + 1024);
    auto result = decoder.decompress(compressed, output);
    REQUIRE(result);
    REQUIRE(*result == expected.size());
    output.resize(*result);
    CHECK(output == expected);
    CHECK(calls > 0);
    CHECK(last == *result);
}

template<class Archive>
void check_archive_progress(const std::filesystem::path& path) {
    CAPTURE(path);
    // StuffIt borrows its input span until extraction completes.
    const auto bytes = ::test::read_file(path);
    auto archive = Archive::open(bytes);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    auto selected = std::find_if(files.begin(), files.end(), [](const file_entry& entry) {
        return !entry.is_directory && entry.uncompressed_size > 0;
    });
    REQUIRE(selected != files.end());
    CAPTURE(selected->name);
    size_t calls = 0, last = 0;
    (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t written, size_t total) {
        CHECK(entry.name == selected->name);
        CHECK(written >= last);
        CHECK(total == selected->uncompressed_size);
        ++calls;
        last = written;
    });
    auto data = (*archive)->extract(*selected);
    REQUIRE(data);
    CHECK(calls > 0);
    CHECK(last == data->size());
    CHECK(last == selected->uncompressed_size);
}
}

#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>
#endif
#ifdef CRATE_WITH_ZSTD
#include <crate/compression/zstd.hh>
#endif
#ifdef CRATE_WITH_BROTLI
#include <crate/compression/brotli.hh>
#endif
#ifdef CRATE_WITH_BZIP2
#include <crate/compression/bzip2.hh>
#endif
#ifdef CRATE_WITH_XZ
#include <crate/compression/xz.hh>
#endif

TEST_CASE("Archive byte progress identifies the member and its final size") {
    check_archive_progress<arj_archive>(test::arj_dir() / "method1.arj");
    check_archive_progress<cab_archive>(test::cab_dir() / "simple.cab");
    check_archive_progress<lha_archive>(test::lha_dir() / "lha_os2_208" / "lh5.lzh");
    check_archive_progress<arc_archive>(test::arc_dir() / "crunch.arc");
    check_archive_progress<zoo_archive>(test::zoo_dir() / "default.zoo");
    check_archive_progress<ha_archive>(test::ha_dir() / "asc.ha");
    check_archive_progress<hyp_archive>(test::hyp_dir() / "license.hyp");
    check_archive_progress<ace_archive>(test::ace_dir() / "license1.ace");
    check_archive_progress<stuffit_archive>(test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
    check_archive_progress<rar_archive>(test::rar_dir() / "unrar_test_01.rar");
    check_archive_progress<chm_archive>(test::chm_dir() / "main.chm");
    check_archive_progress<zip_archive>(test::testdata_dir() / "zip" / "test.zip");
    check_archive_progress<floppy_image>(test::floppy_dir() / "Borland - Turbo Pascal v5.0 - Disk 1 of 3 - Install & Compiler.img");
#ifdef CRATE_WITH_LIBARCHIVE
    check_archive_progress<libarchive_archive>(test::testdata_dir() / "zip" / "test.zip");
#endif
}

TEST_CASE("A malformed CHM member cannot report successful progress") {
    auto archive = chm_archive::open(test::chm_dir() / "cve-2015-4468-namelen-bounds.chm");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "#IDXHDR"; });
    REQUIRE(it != files.end());
    unsigned calls = 0;
    (*archive)->set_byte_progress_callback([&](const file_entry&, size_t, size_t) { ++calls; });
    auto result = (*archive)->extract(*it);
    REQUIRE_FALSE(result);
    CHECK(result.error().code() == error_code::UnsupportedCompression);
    CHECK(calls == 0);
}

TEST_CASE("Decompressor byte progress reaches the reference size") {
    check_progress<explode_decompressor>(::test::read_file(test::pkware_dir() / "large.imploded"),
                                         ::test::read_file(test::pkware_dir() / "large.decomp"));
    check_progress<diet_decompressor>(::test::read_file(test::diet_dir() / "sprites.c"),
                                      ::test::read_file(test::diet_dir() / "sprites.d"));
    const auto root = test::testdata_dir();
    const auto license = ::test::read_file(root / "LICENSE");
    auto compressed = ::test::read_file(root / "gz" / "LICENSE.gz");
    REQUIRE(compressed.size() >= 18);
    size_t start = 10;
    if (compressed[3] & 8) {
        while (start < compressed.size() && compressed[start] != 0) ++start;
        ++start;
    }
    REQUIRE(start <= compressed.size() - 8);
    check_progress<inflate_decompressor>(byte_span(compressed).subspan(start, compressed.size() - start - 8), license);
#ifdef CRATE_WITH_ZSTD
    check_progress<zstd_decompressor>(::test::read_file(root / "zstd" / "LICENSE.zst"), license);
#endif
#ifdef CRATE_WITH_BROTLI
    check_progress<brotli_decompressor>(::test::read_file(root / "brotli" / "LICENSE.br"), license);
#endif
#ifdef CRATE_WITH_BZIP2
    check_progress<bzip2_decompressor>(::test::read_file(root / "bzip2" / "LICENSE.bz2"), license);
#endif
#ifdef CRATE_WITH_XZ
    check_progress<xz_decompressor>(::test::read_file(root / "xz" / "LICENSE.xz"), license);
#endif
}
