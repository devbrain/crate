#include "check_error.hh"
#include "fixture_io.hh"
#include "binary_fixture.hh"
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

#include <crate/core/crc.hh>

#include <filesystem>
#include <string>
#include <utility>
#include <vector>
#include <algorithm>

using namespace crate;

namespace {

// Decodes whole input, adding up the bytes each call reports.
template<class Decoder>
void check_progress(byte_span compressed, const byte_vector& expected) {
    REQUIRE_FALSE(compressed.empty());
    REQUIRE_FALSE(expected.empty());
    size_t calls = 0, sum = 0;
    Decoder decoder;
    decoder.set_progress_callback([&](size_t written, size_t total) {
        CHECK(written > 0);
        CHECK((total == 0 || total >= written));
        sum += written;
        ++calls;
    });
    byte_vector output(expected.size() + 1024);
    auto result = decoder.decompress(compressed, output);
    REQUIRE(result);
    REQUIRE(*result == expected.size());
    output.resize(*result);
    CHECK(output == expected);
    CHECK(calls > 0);
    CHECK(sum == *result);
}

template<class Archive>
void check_archive_progress(const std::filesystem::path& path) {
    CAPTURE(path);
    auto archive = Archive::open(path);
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

namespace {

// What kinds of member a check met.
struct member_kinds {
    bool file = false;
    bool empty = false;
    bool directory = false;
};

// Every listed member, extracted through extract() and through extract_to(), makes one
// byte progress call once it is complete, giving its size as the bytes written and the
// total: files, empty files and directories alike.
template<class Archive>
member_kinds check_each_member_reported(const byte_vector& input) {
    auto archive = Archive::open(input);
    REQUIRE(archive);
    member_kinds kinds;
    std::vector<std::pair<size_t, size_t>> calls;
    const file_entry* current = nullptr;
    (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t written, size_t total) {
        REQUIRE(current);
        CHECK(entry.name == current->name);
        calls.emplace_back(written, total);
    });
    for (const auto& entry : (*archive)->files()) {
        CAPTURE(entry.name);
        current = &entry;
        calls.clear();
        auto data = (*archive)->extract(entry);
        REQUIRE(data);
        using sequence = std::vector<std::pair<size_t, size_t>>;
        CHECK(calls == sequence{{data->size(), data->size()}});
        calls.clear();
        vector_output_stream sink;
        auto written = (*archive)->extract_to(entry, sink);
        REQUIRE(written);
        CHECK(*written == data->size());
        CHECK(calls == sequence{{*written, *written}});
        (entry.is_directory ? kinds.directory : data->empty() ? kinds.empty : kinds.file) = true;
    }
    return kinds;
}

template<class Archive>
member_kinds check_each_member_reported(const std::filesystem::path& path) {
    CAPTURE(path);
    return check_each_member_reported<Archive>(test::read_file(path));
}

// The kinds a reader's fixtures hold together.
member_kinds operator|(member_kinds a, member_kinds b) {
    return {a.file || b.file, a.empty || b.empty, a.directory || b.directory};
}

void check_kinds(member_kinds kinds, bool lists_directories) {
    CHECK(kinds.file);
    CHECK(kinds.empty);
    CHECK(kinds.directory == lists_directories);
}

// One empty stored member named EMPTY, in formats whose fixtures hold none.
byte_vector arc_with_empty_member() {
    byte_vector data{0x1A, 2, 'E', 'M', 'P', 'T', 'Y'};
    data.resize(2 + 13 + 14); // Name, then sizes, stamp and CRC-16, all zero
    data.push_back(0x1A);
    data.push_back(0);
    return data;
}

byte_vector ha_with_empty_member() {
    byte_vector data{'H', 'A', 1, 0, 0x20}; // One member, version 2, stored
    data.resize(data.size() + 16);          // Sizes, CRC-32 and time
    for (char c : std::string("\0EMPTY\0", 7)) data.push_back(static_cast<byte>(c));
    data.push_back(0); // No machine-specific data
    return data;
}

byte_vector hyp_with_empty_member() {
    byte_vector data{0x1A, 'S', 'T', 0};
    data.resize(data.size() + 16); // Sizes, stamp and checksum
    data.push_back(0);             // Attribute
    for (char c : std::string("\5EMPTY")) data.push_back(static_cast<byte>(c));
    return data;
}

// license1.ace's member made stored and empty: file header CRC at 53, header 57-94,
// fields from 60 (0 packed, 4 original, 16 CRC, 20 method), data from 95.
byte_vector ace_with_empty_member() {
    const auto data = test::read_file(test::ace_dir() / "license1.ace");
    const size_t packed = read_u32_le(&data[60]);
    byte_vector v(data.begin(), data.begin() + 95);
    test::put_le(v, 60, 0);
    test::put_le(v, 64, 0);
    test::put_le(v, 76, 0xFFFFFFFF); // ACE's CRC-32 of nothing
    test::put_le(v, 80, 0, 1);
    v.insert(v.end(), data.begin() + 95 + static_cast<std::ptrdiff_t>(packed), data.end());
    test::put_le(v, 53, ~eval_crc_32(byte_span(v).subspan(57, 38)), 2);
    return v;
}

// stored.arj's one member made empty: the member header follows the main header and its
// empty extended header list, sizes and CRC-32 at 16, 20 and 24 from its start.
byte_vector arj_with_empty_member() {
    const auto data = test::read_file(test::arj_dir() / "stored.arj");
    const size_t member = size_t{8} + read_u16_le(&data[2]) + 2;
    const size_t size = read_u16_le(&data[member + 2]);
    const size_t payload = member + 4 + size + 4 + 2;
    const size_t packed = read_u32_le(&data[member + 16]);
    byte_vector v(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(payload));
    for (size_t field : {size_t{16}, size_t{20}, size_t{24}}) test::put_le(v, member + field, 0);
    test::put_le(v, member + 4 + size, eval_crc_32(byte_span(v).subspan(member + 4, size)));
    v.insert(v.end(), data.begin() + static_cast<std::ptrdiff_t>(payload + packed), data.end());
    return v;
}

// store.zoo's member made empty: its directory entry's CRC-16 and sizes zeroed.
byte_vector zoo_with_empty_member() {
    auto data = test::read_file(test::zoo_dir() / "store.zoo");
    const size_t dir = read_u32_le(&data[24]);
    test::put_le(data, dir + 18, 0, 2);
    test::put_le(data, dir + 20, 0);
    test::put_le(data, dir + 24, 0);
    return data;
}

} // namespace

TEST_CASE("Every reader reports a file, an empty file and a directory with one call of its size") {
    SUBCASE("ACE") {
        check_kinds(check_each_member_reported<ace_archive>(test::ace_dir() / "license1.ace") |
                    check_each_member_reported<ace_archive>(test::ace_dir() / "dirs.ace") |
                    check_each_member_reported<ace_archive>(ace_with_empty_member()), true);
    }
    SUBCASE("ARC") {
        check_kinds(check_each_member_reported<arc_archive>(test::arc_dir() / "crunch.arc") |
                    check_each_member_reported<arc_archive>(arc_with_empty_member()), false);
    }
    SUBCASE("ARJ") {
        check_kinds(check_each_member_reported<arj_archive>(test::arj_dir() / "method1.arj") |
                    check_each_member_reported<arj_archive>(test::arj_dir() / "dirs.arj") |
                    check_each_member_reported<arj_archive>(arj_with_empty_member()), true);
    }
    SUBCASE("CAB") {
        check_kinds(check_each_member_reported<cab_archive>(test::cab_dir() / "simple.cab") |
                    check_each_member_reported<cab_archive>(test::cab_dir() / "case-ascii.cab"), false);
    }
    SUBCASE("CHM") {
        // CHM lists neither directories nor empty members, though libmspack lists the
        // latter; main.chm holds members of both sections.
        const auto kinds = check_each_member_reported<chm_archive>(test::chm_dir() / "main.chm");
        CHECK(kinds.file);
        CHECK_FALSE(kinds.empty);
        CHECK_FALSE(kinds.directory);
    }
    SUBCASE("floppy") {
        // hello world.txt spans two clusters.
        check_kinds(check_each_member_reported<floppy_image>(test::floppy_dir() / "crafted" / "crosslink.img"), false);
    }
    SUBCASE("HA") {
        check_kinds(check_each_member_reported<ha_archive>(test::ha_dir() / "asc.ha") |
                    check_each_member_reported<ha_archive>(ha_with_empty_member()), false);
    }
    SUBCASE("HYP") {
        check_kinds(check_each_member_reported<hyp_archive>(test::hyp_dir() / "license.hyp") |
                    check_each_member_reported<hyp_archive>(hyp_with_empty_member()), false);
    }
    SUBCASE("LHA") {
        check_kinds(check_each_member_reported<lha_archive>(test::lha_dir() / "lha_os2_208" / "lh5.lzh") |
                    check_each_member_reported<lha_archive>(test::lha_dir() / "lengths" / "lh1-0.lzh"), false);
    }
    SUBCASE("StuffIt") {
        check_kinds(check_each_member_reported<stuffit_archive>(test::stuffit_dir() / "sample_clrmg131.sit") |
                    check_each_member_reported<stuffit_archive>(test::stuffit_dir() / "test_folders.sit"), true);
    }
    SUBCASE("ZIP") {
        check_kinds(check_each_member_reported<zip_archive>(test::zip_dir() / "empty-stored.zip") |
                    check_each_member_reported<zip_archive>(test::zip_dir() / "attributes.zip"), true);
    }
    SUBCASE("ZOO") {
        check_kinds(check_each_member_reported<zoo_archive>(test::zoo_dir() / "default.zoo") |
                    check_each_member_reported<zoo_archive>(zoo_with_empty_member()), false);
    }
#ifdef CRATE_WITH_LIBARCHIVE
    SUBCASE("libarchive") {
        check_kinds(check_each_member_reported<libarchive_archive>(test::testdata_dir() / "7z" / "methods" / "copy.7z"), true);
    }
#endif
}

TEST_CASE("A malformed CHM member cannot report successful progress") {
    // The member is compressed, and the CHM lacks the record that describes the stream.
    auto archive = chm_archive::open(test::chm_dir() / "records-no-control.chm");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "packed.txt"; });
    REQUIRE(it != files.end());
    unsigned calls = 0;
    (*archive)->set_byte_progress_callback([&](const file_entry&, size_t, size_t) { ++calls; });
    auto result = (*archive)->extract(*it);
    ::test::check_error(result, error_code::InvalidHeader);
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

#include "test_streaming.hh"
#include <crate/compression/ace_lz.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/ha.hh>
#include <crate/compression/hyp.hh>
#include <crate/compression/kwaj.hh>
#include <crate/compression/lha_new.hh>
#include <crate/compression/lzss.hh>
#include <crate/compression/lzw.hh>
#include <crate/compression/lzx.hh>
#include <crate/compression/mszip.hh>
#include <crate/compression/quantum.hh>
#include <crate/compression/rnc.hh>
#include <crate/compression/stuffit_arsenic.hh>
#include <crate/compression/stuffit_huffman.hh>
#include <crate/compression/stuffit_method13.hh>
#include <crate/compression/stuffit_method14.hh>
#include <crate/compression/stuffit_rle.hh>
#include <crate/compression/szdd.hh>
#include <crate/core/crc.hh>
#include <functional>
#include <memory>
#include <string>

namespace {
    // A decoder, an input it decodes whole, and the declared total its reports carry.
    struct progress_case {
        std::string name;
        std::function<std::unique_ptr<decompressor>()> make;
        byte_vector input;
        byte_vector expected;
        size_t total = 0;
        size_t piece = 1;  // the smallest input piece the decoder can always take
    };

    template<class Decoder, class... Args>
    std::function<std::unique_ptr<decompressor>()> make_decoder(Args... args) {
        return [=] { return std::unique_ptr<decompressor>(std::make_unique<Decoder>(args...)); };
    }

    // A member's packed bytes as an archive lists them, and its extracted bytes.
    template<class Archive>
    std::pair<byte_vector, byte_vector> member_payload(const std::filesystem::path& path, size_t index = 0) {
        const auto data = ::test::read_file(path);
        auto archive = Archive::open(data);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() > index);
        const auto& entry = (*archive)->files()[index];
        auto expected = (*archive)->extract(entry);
        REQUIRE(expected);
        REQUIRE(entry.folder_offset + entry.compressed_size <= data.size());
        const auto packed = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
        return {byte_vector(packed.begin(), packed.end()), *expected};
    }

    // The only data block of the CAB folder whose method is `type` (2 Quantum, 3 LZX),
    // its size and the folder's window bits.
    struct cab_block {
        byte_vector packed;
        size_t size = 0;
        unsigned window_bits = 0;
    };
    cab_block only_cab_block(const byte_vector& cab, unsigned type) {
        REQUIRE(cab.size() >= 36);
        const unsigned folders = read_u16_le(cab.data() + 26);
        size_t pos = 36;
        size_t folder_reserve = 0;
        size_t data_reserve = 0;
        if (read_u16_le(cab.data() + 30) & 4) {
            folder_reserve = cab[38];
            data_reserve = cab[39];
            pos = 40 + read_u16_le(cab.data() + 36);
        }
        for (unsigned i = 0; i < folders; ++i, pos += 8 + folder_reserve) {
            const unsigned method = read_u16_le(cab.data() + pos + 6);
            if ((method & 0xF) != type) continue;
            REQUIRE(read_u16_le(cab.data() + pos + 4) == 1);
            const size_t at = read_u32_le(cab.data() + pos);
            const size_t start = at + 8 + data_reserve;
            const size_t packed = read_u16_le(cab.data() + at + 4);
            REQUIRE(start + packed <= cab.size());
            return {byte_vector(cab.begin() + static_cast<std::ptrdiff_t>(start),
                                cab.begin() + static_cast<std::ptrdiff_t>(start + packed)),
                    read_u16_le(cab.data() + at + 6), (method >> 8) & 0x1F};
        }
        FAIL("no folder of method " << type);
        return {};
    }

    // Whole input through decompress, then split input through stream_decode, which
    // requires each call that writes to report its bytes once and calls that write nothing
    // to report nothing. Every report carries the case's total, and the reports add up to
    // the output.
    void check_call_progress(const progress_case& c) {
        CAPTURE(c.name);
        REQUIRE_FALSE(c.input.empty());
        REQUIRE_FALSE(c.expected.empty());
        auto decoder = c.make();
        size_t sum = 0;
        size_t reports = 0;
        size_t zero = 0;
        size_t other_total = 0;
        decoder->set_progress_callback([&](size_t bytes, size_t total) {
            sum += bytes;
            ++reports;
            if (!bytes) ++zero;
            if (total != c.total) ++other_total;
        });
        byte_vector output(c.expected.size());
        const auto whole = decoder->decompress(c.input, output);
        REQUIRE((whole ? std::string("decoded") : "error " + std::to_string(int(whole.error().code())) + ": " +
                                                    std::string(whole.error().message())) == "decoded");
        CHECK(output == c.expected);
        CHECK(reports > 0);
        CHECK(zero == 0);
        CHECK(other_total == 0);
        CHECK(sum == c.expected.size());

        for (const auto& schedule : {crate::test::fixed_chunks(c.piece, 1), crate::test::fixed_chunks(c.piece + 4, 7),
                                     crate::test::fixed_chunks(c.input.size(), 3)}) {
            CAPTURE(schedule.name);
            decoder = c.make();
            if (decoder->requires_output_size()) decoder->set_expected_output_size(c.expected.size());
            const auto run = crate::test::stream_decode(*decoder, c.input, schedule, {c.expected.size() + 1, 0});
            CHECK(crate::test::stream_failure(run, run.consumed, c.expected) == "");
            CHECK(run.reported == c.expected.size());
        }
    }
}

TEST_CASE("An overflowing decompress reports only the bytes the caller's buffer received") {
    std::string repeated; // What the inflate fixtures hold
    for (int i = 0; i < 64; ++i) repeated += "Crate streaming review. ";
    const byte_vector text{'p', 'r', 'o', 'g', 'r', 'e', 's', 's', ' ', 'b', 'y', ' ', 'c', 'a', 'l', 'l'};
    byte_vector kwaj{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, 3, 0, 14, 0, 0, 0};
    const auto kwaj_payload = crate::test::make_kwaj_lzss_literals(text);
    kwaj.insert(kwaj.end(), kwaj_payload.begin(), kwaj_payload.end());
    const auto lh0 = ::test::read_file(::test::lha_dir() / "compressed" / "lh0.bin");
    const struct {
        const char* name;
        std::function<std::unique_ptr<decompressor>()> make;
        byte_vector input;
        size_t size;
    } cases[] = {
        {"inflate", make_decoder<inflate_decompressor>(), ::test::read_file(::test::testdata_dir() / "inflate" / "64.raw"),
         repeated.size()},
        {"KWAJ", make_decoder<kwaj_decompressor>(), kwaj, text.size()},
        {"LHA -lh5-", make_decoder<lha_new_decompressor>(14u, 4u),
         ::test::read_file(::test::lha_dir() / "compressed" / "lh5.bin"), lh0.size()},
    };
    for (const auto& c : cases) {
        const std::string name = c.name;
        CAPTURE(name);
        // A byte written past the caller's buffer only shows that the buffer is too small.
        for (size_t shortfall : {size_t{1}, size_t{10}}) {
            CAPTURE(shortfall);
            auto decoder = c.make();
            size_t reported = 0;
            decoder->set_progress_callback([&](size_t bytes, size_t) { reported += bytes; });
            byte_vector output(c.size - shortfall);
            const auto result = decoder->decompress(c.input, output);
            ::test::check_error(result, error_code::OutputBufferOverflow);
            CHECK(reported == output.size());
        }
    }
}

TEST_CASE("Every decoder but RAR's reports each call's output once, whole and split") {
    const auto root = ::test::testdata_dir();
    const auto license = ::test::read_file(root / "LICENSE");
    std::string repeated; // What the inflate fixtures hold
    for (int i = 0; i < 64; ++i) repeated += "Crate streaming review. ";
    const byte_vector deflated(repeated.begin(), repeated.end());
    const std::string first_member = "first member\n";
    // Sixteen literals fill whole bytes of KWAJ's 9-bit literal tokens.
    const byte_vector text{'p', 'r', 'o', 'g', 'r', 'e', 's', 's', ' ', 'b', 'y', ' ', 'c', 'a', 'l', 'l'};

    std::vector<progress_case> cases;
    cases.push_back({"inflate", make_decoder<inflate_decompressor>(), ::test::read_file(root / "inflate" / "64.raw"), deflated});
    cases.push_back({"zlib", make_decoder<zlib_decompressor>(), ::test::read_file(root / "inflate" / "64.zlib"), deflated});
    cases.push_back({"gzip", make_decoder<gzip_decompressor>(), ::test::read_file(root / "inflate" / "64.gzip"), deflated});
#ifdef CRATE_WITH_XZ
    cases.push_back({"xz", make_decoder<xz_decompressor>(), ::test::read_file(root / "xz" / "LICENSE.xz"), license});
    cases.push_back({"lzma", make_decoder<lzma_decompressor>(), ::test::read_file(root / "xz" / "one.lzma"),
                     byte_vector(first_member.begin(), first_member.end())});
#endif
#ifdef CRATE_WITH_ZSTD
    cases.push_back({"zstd", make_decoder<zstd_decompressor>(), ::test::read_file(root / "zstd" / "LICENSE.zst"), license});
#endif
#ifdef CRATE_WITH_BROTLI
    cases.push_back({"brotli", make_decoder<brotli_decompressor>(), ::test::read_file(root / "brotli" / "LICENSE.br"), license});
#endif
#ifdef CRATE_WITH_BZIP2
    cases.push_back({"bzip2", make_decoder<bzip2_decompressor>(), ::test::read_file(root / "bzip2" / "LICENSE.bz2"), license});
#endif
    cases.push_back({"explode", make_decoder<explode_decompressor>(), ::test::read_file(::test::pkware_dir() / "medium.imploded"),
                     ::test::read_file(::test::pkware_dir() / "medium.decomp")});
    const auto sprites = ::test::read_file(::test::diet_dir() / "sprites.d");
    // DIET reads a token only once all of its bytes are there.
    cases.push_back({"DIET", make_decoder<diet_decompressor>(), ::test::read_file(::test::diet_dir() / "sprites.c"), sprites,
                     sprites.size(), 8});
    const auto rnc_text = ::test::read_file(::test::rnc_dir() / "expected_output.txt");
    cases.push_back({"RNC", make_decoder<rnc_decompressor>(), ::test::read_file(::test::rnc_dir() / "test_method1.rnc"), rnc_text,
                     rnc_text.size()});

    // KWAJ method 3 holding LZH literals, and SZDD holding LZSS literals.
    byte_vector kwaj{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, 3, 0, 14, 0, 0, 0};
    const auto kwaj_payload = crate::test::make_kwaj_lzss_literals(text);
    kwaj.insert(kwaj.end(), kwaj_payload.begin(), kwaj_payload.end());
    cases.push_back({"KWAJ", make_decoder<kwaj_decompressor>(), kwaj, text});
    byte_vector szdd{'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33, 'A', 0, static_cast<byte>(text.size()), 0, 0, 0};
    const auto szdd_payload = crate::test::generate_lzss_literals(std::string(text.begin(), text.end())).first;
    szdd.insert(szdd.end(), szdd_payload.begin(), szdd_payload.end());
    cases.push_back({"SZDD", make_decoder<szdd_decompressor>(), szdd, text, text.size()});

    const auto [szdd_lzss, szdd_lzss_text] = crate::test::generate_lzss_with_matches(3, 2);
    cases.push_back({"SZDD LZSS", make_decoder<szdd_lzss_decompressor>(), szdd_lzss, szdd_lzss_text});
    cases.push_back({"KWAJ LZSS", make_decoder<kwaj_lzss_decompressor>(), kwaj_payload, text});
    // Five matches into LArc's preset ring, then three literals.
    byte_vector lz5_text(13, 0);
    lz5_text.insert(lz5_text.end(), {1, 1, 1, 1, 1, 0, 1, 2, 255, 254, 253, 0, 0, 0, ' ', ' ', ' ', 'x', 'y', 'z'});
    cases.push_back({"LArc LZ5", make_decoder<larc_lz5_decompressor>(),
                     {0xE0, 0x00, 0x0F, 0x00, 0xD0, 0x00, 0xE0, 0x00, 0xF0, 0x80, 0xF0, 'x', 'y', 'z'}, lz5_text});

    cases.push_back({"LHA -lh5-", make_decoder<lha_new_decompressor>(14u, 4u),
                     ::test::read_file(::test::lha_dir() / "compressed" / "lh5.bin"),
                     ::test::read_file(::test::lha_dir() / "compressed" / "lh0.bin")});
    const auto [arj1, arj1_text] = member_payload<arj_archive>(::test::arj_dir() / "method1.arj");
    cases.push_back({"ARJ LH6", make_decoder<lzh_decompressor>(lzh_format::LH6), arj1, arj1_text});
    const auto [arj4, arj4_text] = member_payload<arj_archive>(::test::arj_dir() / "method4.arj");
    cases.push_back({"ARJ method 4", make_decoder<arj_method4_decompressor>(), arj4, arj4_text, arj4_text.size()});

    byte_vector abcde;
    for (int i = 0; i < 1000; ++i) abcde.insert(abcde.end(), {'a', 'b', 'c', 'd', 'e'});
    cases.push_back({"MSZIP", make_decoder<mszip_decompressor>(),
                     {'C', 'K', 0xed, 0xc4, 0x39, 0x01, 0x00, 0x00, 0x08, 0x04, 0xa0, 0xac, 0xe7, 0xd3, 0xbf, 0x82,
                      0x29, 0xdc, 0x60, 0x20, 0xd5, 0xb3, 0x91, 0x24, 0x49, 0x92, 0x24, 0x49, 0x92, 0xf4, 0xd9, 0x01},
                     abcde});
    const auto cab = ::test::read_file(::test::mspack_test_dir() / "mszip_lzx_qtm.cab");
    // The blocks' bytes come from one decode; the reports are what this test checks.
    auto reference = [](decompressor&& decoder, const cab_block& block) {
        byte_vector bytes(block.size);
        REQUIRE(decoder.decompress(block.packed, bytes).value() == bytes.size());
        return bytes;
    };
    const auto lzx_block = only_cab_block(cab, 3);
    cases.push_back({"LZX", make_decoder<lzx_decompressor>(lzx_block.window_bits), lzx_block.packed,
                     reference(lzx_decompressor(lzx_block.window_bits), lzx_block), lzx_block.size});
    const auto quantum_block = only_cab_block(cab, 2);
    cases.push_back({"Quantum", make_decoder<quantum_decompressor>(quantum_block.window_bits), quantum_block.packed,
                     reference(quantum_decompressor(quantum_block.window_bits), quantum_block), quantum_block.size});

    const auto [squashed, squashed_text] = member_payload<arc_archive>(::test::arc_dir() / "squashed.arc");
    cases.push_back({"ARC squashed LZW", make_decoder<lzw_decompressor>(lzw_decompressor::format::squashed), squashed,
                     squashed_text, squashed_text.size()});
    const auto [ace, ace_text] = member_payload<ace_archive>(::test::ace_dir() / "license1.ace");
    cases.push_back({"ACE LZ77", [] {
                         auto decoder = std::make_unique<ace_lz_decompressor>();
                         decoder->set_dictionary_size(1u << 20);
                         return std::unique_ptr<decompressor>(std::move(decoder));
                     },
                     ace, ace_text, ace_text.size()});
    const auto [asc, asc_text] = member_payload<ha_archive>(::test::ha_dir() / "asc.ha");
    // HA's arithmetic decoder takes its input two bytes at a time.
    cases.push_back({"HA ASC", make_decoder<ha_asc_decompressor>(), asc, asc_text, 0, 2});
    const auto [hsc, hsc_text] = member_payload<ha_archive>(::test::ha_dir() / "hsc.ha");
    cases.push_back({"HA HSC", make_decoder<ha_hsc_decompressor>(), hsc, hsc_text, 0, 2});
    const auto hyp = ::test::read_file(::test::hyp_dir() / "atest.hyp");
    REQUIRE(hyp.size() == 38);
    const auto hyp_text = ::test::read_file(::test::hyp_dir() / "atest.txt");
    cases.push_back({"HYP", make_decoder<hp_decompressor>(hyp_text.size(), hyp[3]),
                     byte_vector(hyp.begin() + 31, hyp.end()), hyp_text, hyp_text.size()});

    cases.push_back({"StuffIt RLE", make_decoder<stuffit_rle_decompressor>(), text, text});
    cases.push_back({"StuffIt Huffman", make_decoder<stuffit_huffman_decompressor>(), {0x50, 0x54, 0x2a, 0x1a, 0xd2},
                     {'A', 'B', 'C', 'A', 'B', 'A', 'B'}});
    {
        const auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive);
        for (const auto& entry : (*archive)->files()) {
            if (entry.name != "testfile.jpg") continue;
            auto expected = (*archive)->extract(entry);
            REQUIRE(expected);
            const auto packed = byte_span(data).subspan(687, entry.compressed_size);
            cases.push_back({"StuffIt method 13", make_decoder<stuffit_method13_decompressor>(),
                             byte_vector(packed.begin(), packed.end()), *expected});
        }
    }
    {
        // A resource fork of 332 bytes, CRC-16 0xF0F8, in 62 bytes from offset 577.
        const auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit651_dlx.mac9.sit");
        REQUIRE(data.size() >= 577 + 62);
        const byte_vector packed(data.begin() + 577, data.begin() + 577 + 62);
        stuffit_arsenic_decompressor arsenic;
        byte_vector fork(332);
        REQUIRE(arsenic.decompress(packed, fork).value() == fork.size());
        CHECK(eval_crc16_ibm(fork) == 0xF0F8);
        cases.push_back({"StuffIt Arsenic", make_decoder<stuffit_arsenic_decompressor>(), packed, fork});
    }
    {
        // The data fork of text.txt, 6,000 bytes in 1,244 from offset 586. Method 14 does
        // not mark its end, so the fork's size is set first, as the archive reader does,
        // and every report carries it.
        const auto data = ::test::read_file(::test::stuffit_dir() / "method14" / "m14_valid.sit");
        REQUIRE(data.size() >= 586 + 1244);
        const byte_vector packed(data.begin() + 586, data.begin() + 586 + 1244);
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive);
        for (const auto& entry : (*archive)->files()) {
            if (entry.name != "text.txt") continue;
            auto expected = (*archive)->extract(entry);
            REQUIRE(expected);
            REQUIRE(expected->size() == 6000);
            const size_t size = expected->size();
            cases.push_back({"StuffIt method 14",
                             [size] {
                                 auto decoder = std::make_unique<stuffit_method14_decompressor>();
                                 decoder->set_expected_output_size(size);
                                 return std::unique_ptr<decompressor>(std::move(decoder));
                             },
                             packed, *expected, size});
        }
    }

    for (const auto& c : cases) check_call_progress(c);
    // Every decoder but RAR's, with those of the optional codecs that are built.
    size_t built = 27;
#ifdef CRATE_WITH_XZ
    built += 2;
#endif
#ifdef CRATE_WITH_ZSTD
    ++built;
#endif
#ifdef CRATE_WITH_BROTLI
    ++built;
#endif
#ifdef CRATE_WITH_BZIP2
    ++built;
#endif
    CHECK(cases.size() == built);
}
