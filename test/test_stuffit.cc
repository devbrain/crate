#include "confined_extraction.hh"
#include "fixture_io.hh"
#include "check_error.hh"
#include "address_space_limit.hh"
#include "md5_update.hh"
#include "finish_within.hh"
#include <crate/core/crc.hh>
#include "test_streaming.hh"
#include <crate/compression/stuffit_arsenic.hh>
#include <crate/compression/stuffit_huffman.hh>
#include <crate/compression/stuffit_lzw.hh>
#include <crate/compression/stuffit_method13.hh>
#include <crate/compression/stuffit_method14.hh>
#include <crate/compression/stuffit_rle.hh>
#include <doctest/doctest.h>
#include <crate/formats/lha.hh>
#include <crate/formats/stuffit.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <istream>
#include <initializer_list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <streambuf>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

using namespace crate;

namespace {
    void put_be(byte_vector& data, size_t pos, u64 value, size_t width) {
        for (size_t i = 0; i < width; ++i) data.at(pos + i) = static_cast<u8>(value >> (8 * (width - 1 - i)));
    }

    // The banner that starts a StuffIt 5 archive, as StuffIt writes it.
    constexpr std::string_view V5_BANNER =
        "StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n";

    void put_v5_banner(byte_vector& data) { std::memcpy(data.data(), V5_BANNER.data(), V5_BANNER.size()); }

    // Where a classic archive's 112-byte member headers start, as the reader walks them up
    // to the archive's size: a folder's header or end marker is followed by the next
    // header, a file's by its resource and data forks. None in other input.
    std::vector<size_t> classic_headers(const byte_vector& data) {
        std::vector<size_t> headers;
        if (data.size() < 22 || std::memcmp(data.data(), "SIT!", 4) != 0) return headers;
        const size_t end = std::min<size_t>(read_u32_be(data.data() + 6), data.size());
        for (size_t pos = 22; pos + 112 <= end;) {
            headers.push_back(pos);
            const auto mark = [](u8 method) { return method & ~0x90; };
            const bool folder = mark(data[pos]) == 0x20 || mark(data[pos + 1]) == 0x20 ||
                                mark(data[pos]) == 0x21 || mark(data[pos + 1]) == 0x21;
            pos += 112;
            if (!folder) pos += size_t{read_u32_be(data.data() + pos - 20)} + read_u32_be(data.data() + pos - 16);
        }
        return headers;
    }

    // The CRC-16 StuffIt writes at 110 of a classic member header, over its first 110
    // bytes, for tests that change a header and mean it to stay valid.
    void seal_classic(byte_vector& data, size_t header) {
        put_be(data, header + 110, eval_crc16_ibm(byte_span(data).subspan(header, 110)), 2);
    }

    byte_vector sealed_classic(byte_vector data) {
        for (size_t header : classic_headers(data)) seal_classic(data, header);
        return data;
    }

    // The CRC-16s StuffIt writes in a StuffIt 5 archive: an entry's at 32, over its header
    // size with the field zeroed, and the archive header's at 98, over the bytes before
    // the first entry with the field zeroed.
    void seal_v5_entry(byte_vector& data, size_t entry) {
        const size_t size = read_u16_be(data.data() + entry + 6);
        if (size < 34 || entry + size > data.size()) return;
        put_be(data, entry + 32, 0, 2);
        put_be(data, entry + 32, eval_crc16_ibm(byte_span(data).subspan(entry, size)), 2);
    }

    void seal_v5_archive(byte_vector& data) {
        const size_t first = read_u32_be(data.data() + 94);
        if (first < 100 || first > data.size()) return;
        put_be(data, 98, 0, 2);
        put_be(data, 98, eval_crc16_ibm(byte_span(data).first(first)), 2);
    }

    // A listed member and the size and CRC-32 of its data fork, as unar extracts it
    // (unar -k skip). A member with only a resource fork lists with an empty data fork.
    struct listed {
        std::string name;
        u64 size = 0;
        u32 crc = 0;
        bool directory = false;
    };

    listed folder(std::string name) { return {std::move(name), 0, 0, true}; }

    // Opens the fixture and checks its format, its listing in order and every member's bytes.
    void check_listing(const char* fixture, stuffit::format_version format, const std::vector<listed>& expected) {
        CAPTURE(std::string(fixture));
        auto archive = stuffit_archive::open(::test::stuffit_dir() / fixture);
        REQUIRE(archive.has_value());
        CHECK((*archive)->format() == format);
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == expected.size());
        for (size_t i = 0; i < files.size(); ++i) {
            const auto& want = expected[i];
            CAPTURE(want.name);
            CHECK(files[i].name == want.name);
            CHECK(files[i].is_directory == want.directory);
            CHECK(files[i].uncompressed_size == want.size);
            auto data = (*archive)->extract(files[i]);
            REQUIRE(data.has_value());
            CHECK(data->size() == want.size);
            CHECK(eval_crc_32(*data) == want.crc);
        }
    }

    // Both test files hold the same members, StuffIt 4.5 as classic and 6.5.1 as StuffIt 5.
    const std::vector<listed> test_files = {
        {"Test Image", 0, 0},
        {"Test Text", 11, 2783144379},
        {"testfile.jpg", 220, 3664818540},
        {"testfile.PICT", 2694, 3399190894},
        {"testfile.png", 87, 2947591266},
        {"testfile.txt", 12, 4037352029},
    };
}

TEST_SUITE("StuffItArchive") {
    TEST_CASE("Invalid data") {
        std::vector<u8> data = {0, 1, 2, 3};
        auto result = stuffit_archive::open(data);
        CHECK(!result.has_value());
    }

    TEST_CASE("Empty data") {
        std::vector<u8> data;
        auto result = stuffit_archive::open(data);
        CHECK(!result.has_value());
    }

    TEST_CASE("Open old format archive") {
        check_listing("testfile.stuffit45_dlx.mac9.sit", stuffit::format_version::old_format, test_files);
    }

    TEST_CASE("Open v5 format archive") {
        check_listing("testfile.stuffit651_dlx.mac9.sit", stuffit::format_version::v5_format, test_files);
    }

    TEST_CASE("Signature detection - old format") {
        // The 22-byte header alone: SIT!, no root members, an archive size of 22, rLau and
        // version 1. lsar lists it as an empty StuffIt archive.
        std::vector<u8> data = {'S', 'I', 'T', '!', 0, 0, 0, 0, 0, 22,
                                'r', 'L', 'a', 'u', 1, 0, 0, 0, 0, 0, 0, 0};
        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());
        CHECK(result.value()->files().empty());
    }

    TEST_CASE("Signature detection - v5 format") {
        // The 100-byte header alone: StuffIt's banner, version 5, an archive size of 100,
        // no root members, the first at 100, and its CRC-16. lsar lists it as an empty
        // StuffIt 5 archive.
        const auto sample = ::test::read_file(::test::stuffit_dir() / "test_m0.sit");
        REQUIRE(sample.size() >= 80);
        byte_vector data(sample.begin(), sample.begin() + 80);
        REQUIRE(std::string_view(reinterpret_cast<const char*>(data.data()), 16) == "StuffIt (c)1997-");
        data.resize(100);
        data[80] = 0x1A;
        data[82] = 5;
        put_be(data, 84, 100, 4);
        put_be(data, 88, 100, 4);
        put_be(data, 94, 100, 4);
        seal_v5_archive(data);
        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());
        CHECK(result.value()->format() == stuffit::format_version::v5_format);
        CHECK(result.value()->files().empty());
    }

    TEST_CASE("Extract uncompressed file from old format") {
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
        REQUIRE(!data.empty());

        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Find Test Text (uncompressed data fork)
        bool found = false;
        for (const auto& f : files) {
            if (f.name == "Test Text" && f.uncompressed_size == 11) {
                found = true;
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());
                CHECK(std::string(extract_result->begin(), extract_result->end()) == "Testing 123");
                break;
            }
        }
        CHECK(found);
    }

    TEST_CASE("Extract method 13 (LZ+Huffman) compressed file") {
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
        REQUIRE(!data.empty());

        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Try to extract files that use method 13 compression
        bool found = false;
        for (const auto& f : files) {
            if (f.name == "testfile.jpg" && f.uncompressed_size == 220) {
                found = true;
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());
                // The size and CRC-32 of the file unar extracts.
                CHECK(extract_result->size() == 220);
                CHECK(eval_crc_32(*extract_result) == 0xda70b16c);
                break;
            }
        }
        CHECK(found);
    }

    TEST_CASE("Extract method 13 with dynamic tables (code_type 0)") {
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
        REQUIRE(!data.empty());

        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // testfile.PICT uses method 13 with code_type=0 (dynamic tables)
        bool found = false;
        for (const auto& f : files) {
            if (f.name == "testfile.PICT" && f.uncompressed_size == 2694) {
                found = true;
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());
                // The size and CRC-32 of the file unar extracts.
                CHECK(extract_result->size() == 2694);
                CHECK(eval_crc_32(*extract_result) == 0xca9b896e);
                break;
            }
        }
        CHECK(found);
    }

    TEST_CASE("Extract method 15 (Arsenic) compressed file from v5 format") {
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit651_dlx.mac9.sit");
        REQUIRE(!data.empty());

        auto result = stuffit_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Try to extract files that use Arsenic compression (method 15)
        // testfile.PICT uses method 15
        bool found = false;
        for (const auto& f : files) {
            if (f.name == "testfile.PICT" && f.uncompressed_size == 2694) {
                found = true;
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());
                // The size and CRC-32 of the file unar extracts.
                CHECK(extract_result->size() == 2694);
                CHECK(eval_crc_32(*extract_result) == 0xca9b896e);
                break;
            }
        }
        CHECK(found);
    }

    TEST_CASE("Extract method 2 (LZW) compressed files from old format") {
        check_listing("testfile_lzw.sit", stuffit::format_version::old_format,
                      {{"test_lzw.txt", 68, 2331242934}, {"repeated.txt", 65, 502871670}, {"pangram.txt", 900, 1456475589}});
    }

    TEST_CASE("Extract real-world samples from sembiance.com") {
        // MacBinary-unwrapped samples from sembiance.com.
        SUBCASE("sample_addres.sit - LZW compression") {
            check_listing("sample_addres.sit", stuffit::format_version::old_format, {{"Address", 23936, 1449107815}});
        }

        SUBCASE("sample_fixer.sit - LZW compression with source code") {
            check_listing("sample_fixer.sit", stuffit::format_version::old_format,
                          {{"fixer.c", 2909, 4094614652}, {"fixer", 0, 0}});
        }

        SUBCASE("sample_clrmg131.sit - mixed compression") {
            check_listing("sample_clrmg131.sit", stuffit::format_version::old_format,
                          {{"ColorImage 1.31", 0, 0}, {"AboutColorImage1.31", 74173, 96741043}, {"IIfx Serial Switch", 0, 0}});
        }
    }

    TEST_CASE("Extract stuffit-rs test fixtures") {
        // Test fixtures from stuffit-rs project

        SUBCASE("single-member v5 samples") {
            // The texts are those unar extracts.
            struct row {
                const char* file;
                const char* method;
                std::string_view text;
            };
            const row rows[] = {
                {"test_m0.sit", "method 0, stored", "Hello World from Method 0 (Store)!"},
                {"test_m13.sit", "method 13, LZ+Huffman",
                 "Repetitive Repetitive Repetitive Repetitive Repetitive Content generic generic generic"},
            };
            for (const auto& r : rows) {
                const std::string label = std::string(r.file) + " (" + r.method + ")";
                CAPTURE(label);
                const auto data = ::test::read_file(::test::stuffit_dir() / r.file);
                auto archive = stuffit_archive::open(data);
                CHECK(archive.has_value());
                if (!archive) continue;  // a failed row leaves the others to run
                CHECK((*archive)->format() == stuffit::format_version::v5_format);
                const auto& files = (*archive)->files();
                CHECK(files.size() == 1);
                if (files.size() != 1) continue;
                auto extracted = (*archive)->extract(files[0]);
                CHECK(extracted.has_value());
                if (!extracted) continue;
                CHECK(std::string_view(reinterpret_cast<const char*>(extracted->data()), extracted->size()) == r.text);
            }
        }

        SUBCASE("test_complex.sit - complex archive with folders") {
            check_listing("test_complex.sit", stuffit::format_version::v5_format,
                          {{"README.txt", 89, 1899865441},
                           {"config.json", 34, 1033903996},
                           folder("Documents"),
                           {"Documents/letter.txt", 59, 628231739},
                           {"Documents/report.txt", 63, 47352623},
                           folder("Documents/Archive"),
                           {"Documents/Archive/old.txt", 30, 1732414722},
                           folder("Images"),
                           {"Images/photo.jpg", 4, 1341497967},
                           {"App.rsrc", 26, 1590209727}});
        }
    }
}

TEST_CASE("StuffIt recognises the headers lsar recognises") {
    // Each input with what lsar 1.10 makes of it: an empty StuffIt or StuffIt 5 archive,
    // or "Couldn't recognize the archive format". Where lsar cannot tell input cut inside
    // a header it agrees with from other data, Crate fails it as truncated.
    const auto classic = [](std::string_view signature, u64 size = 22, std::string_view mark = "rLau",
                            size_t length = 22) {
        byte_vector data(22);
        std::memcpy(data.data(), signature.data(), 4);
        put_be(data, 6, size, 4);
        std::memcpy(data.data() + 10, mark.data(), 4);
        data[14] = 1;
        data.resize(length);
        return data;
    };
    const auto v5 = [](std::string_view banner, size_t length = 100) {
        byte_vector data(100);
        std::memcpy(data.data(), banner.data(), banner.size());
        data[80] = 0x1A;
        data[82] = 5;
        put_be(data, 84, 100, 4);
        put_be(data, 94, 100, 4);
        data.resize(length);
        return data;
    };
    const auto banner_with = [](size_t at, std::string_view text) {
        std::string banner(V5_BANNER);
        banner.replace(at, text.size(), text);
        return banner;
    };
    enum class lsar { lists_classic, lists_v5, unrecognised, truncated };
    struct row {
        std::string name;
        byte_vector data;
        lsar outcome;
    };
    std::vector<row> rows;
    for (const char* signature : {"SIT!", "ST00", "ST46", "ST99", "STi0", "STi9", "STin"}) {
        rows.push_back({std::string("signature ") + signature, classic(signature), lsar::lists_classic});
    }
    for (const char* signature : {"SIT?", "Sit!", "SITD", "ST4W", "STmu", "STxx", "STiN", "sT46", "SI46"}) {
        rows.push_back({std::string("signature ") + signature, classic(signature), lsar::unrecognised});
    }
    rows.push_back({"SIT! and zeros", classic("SIT!", 22, std::string_view("\0\0\0\0", 4)), lsar::unrecognised});
    rows.push_back({"SIT! and rLaU", classic("SIT!", 22, "rLaU"), lsar::unrecognised});
    // A size short of the header lists no members, however many follow.
    for (u64 size : {u64{0}, u64{1}, u64{21}}) rows.push_back({"size " + std::to_string(size), classic("SIT!", size), lsar::lists_classic});
    rows.push_back({"14 bytes, to the end of rLau", classic("SIT!", 22, "rLau", 14), lsar::lists_classic});
    rows.push_back({"4 bytes", classic("SIT!", 22, "rLau", 4), lsar::truncated});
    rows.push_back({"13 bytes", classic("SIT!", 22, "rLau", 13), lsar::truncated});
    rows.push_back({"StuffIt 5", v5(V5_BANNER), lsar::lists_v5});
    rows.push_back({"StuffIt 5, another year", v5(banner_with(16, "ABCD")), lsar::lists_v5});
    byte_vector stuffit_zeros(22);
    std::memcpy(stuffit_zeros.data(), "StuffIt ", 8);
    rows.push_back({"StuffIt and zeros", stuffit_zeros, lsar::unrecognised});
    rows.push_back({"StuffIt X's banner", v5(banner_with(7, "!")), lsar::unrecognised});
    rows.push_back({"a banner with another byte", v5(banner_with(50, "?")), lsar::unrecognised});
    rows.push_back({"StuffIt 5 cut at 99 bytes", v5(V5_BANNER, 99), lsar::truncated});
    // What opening gives, as text, so that every row runs whatever the others give.
    const auto outcome = [](const result_t<std::unique_ptr<stuffit_archive>>& archive) -> std::string {
        if (!archive) {
            return "error " + std::to_string(static_cast<int>(archive.error().code())) + " " +
                   std::string(archive.error().message());
        }
        const bool v5_format = (*archive)->format() == stuffit::format_version::v5_format;
        return std::string(v5_format ? "StuffIt 5" : "classic") + " with " + std::to_string((*archive)->files().size()) +
               " members";
    };
    const auto error_text = [](error_code code, const char* message) {
        return "error " + std::to_string(static_cast<int>(code)) + " " + message;
    };
    for (const auto& r : rows) {
        CAPTURE(r.name);
        std::string expected;
        switch (r.outcome) {
            case lsar::lists_classic: expected = "classic with 0 members"; break;
            case lsar::lists_v5: expected = "StuffIt 5 with 0 members"; break;
            case lsar::unrecognised: expected = error_text(error_code::InvalidSignature, "Not a StuffIt archive"); break;
            case lsar::truncated:
                expected = error_text(error_code::TruncatedArchive, r.data.size() < 22 && r.data[1] == 'I'
                                                                       ? "StuffIt archive header ends early"
                                                                       : "StuffIt 5 archive header ends early");
                break;
        }
        CHECK(outcome(stuffit_archive::open(r.data)) == expected);
    }
    // lsar fails the listing of a header whose size runs past its bytes, as Crate does.
    ::test::check_error(stuffit_archive::open(classic("SIT!", 1000, "rLau", 14)), error_code::TruncatedArchive,
                        "StuffIt member header past the end of the input");
}

TEST_CASE("Classic StuffIt decodes big-endian fork sizes") {
    byte_vector data(22 + 112);
    std::memcpy(data.data(), "SIT!", 4);
    std::memcpy(data.data() + 10, "rLau", 4);
    data[5] = 1;
    data[24] = 1;
    data[25] = 'a';
    data[22 + 90] = 1;
    data[22 + 91] = 2;
    data[22 + 99] = 3;
    data[9] = static_cast<u8>(data.size());  // The archive's size, big-endian at 6.
    seal_classic(data, 22);
    auto arc = stuffit_archive::open(data);
    REQUIRE(arc.has_value());
    REQUIRE((*arc)->files().size() == 1);
    const auto& file = (*arc)->files()[0];
    CHECK(file.uncompressed_size == 258);
    CHECK(file.compressed_size == 3);
    ::test::check_error((*arc)->extract(file), error_code::TruncatedArchive);
    data.pop_back();
    ::test::check_error(stuffit_archive::open(data), error_code::TruncatedArchive);
}

TEST_CASE("StuffIt v5 variable fields stay inside their blocks") {
    byte_vector data(100 + 49 + 32);
    put_v5_banner(data);
    data[93] = 1;
    data[97] = 100;
    std::memset(data.data() + 100, 0xa5, 4);
    data[107] = 49;
    data[131] = 1;
    data[148] = 'a';
    SUBCASE("A name longer than its header") {
        data[131] = 2;
        ::test::check_error(stuffit_archive::open(data), error_code::CorruptData);
    }
    SUBCASE("Resource metadata past the end of the input") {
        data[150] = 1;
        ::test::check_error(stuffit_archive::open(data), error_code::TruncatedArchive);
    }
    SUBCASE("Short final fork") {
        data[137] = data[141] = 1;
        seal_v5_entry(data, 100);
        seal_v5_archive(data);
        auto arc = stuffit_archive::open(data);
        REQUIRE(arc.has_value());
        REQUIRE((*arc)->files().size() == 1);
        ::test::check_error((*arc)->extract((*arc)->files().front()), error_code::TruncatedArchive);
    }
}

TEST_CASE("StuffIt method 3 resumes within nested leaf values") {
    // Tree A=(0), B=(10), C=(11), followed by 0 10 11 0 10 0 10.
    const byte_vector data{0x50,0x54,0x2a,0x1a,0xd2};
    stuffit_huffman_decompressor decoder;
    crate::test::check_splits(decoder, data, {'A','B','C','A','B','A','B'});
    decoder.reset();
    byte_vector buffer(8);
    // The input ends inside the tree.
    ::test::check_error(decoder.decompress_some(byte_span(data).first(1), buffer, true),
                        error_code::InputBufferUnderflow);
}

TEST_CASE("StuffIt method 13 resumes fixed and dynamic codes at every split") {
    const auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
    auto arc = stuffit_archive::open(data);
    REQUIRE(arc.has_value());
    size_t checked = 0;
    for (const auto& entry : (*arc)->files()) {
        if (entry.name != "testfile.jpg" && entry.name != "testfile.PICT") continue;
        CAPTURE(entry.name);
        const auto expected = (*arc)->extract(entry);
        REQUIRE(expected.has_value());
        const auto offset = entry.name == "testfile.jpg" ? 687u : 1869u;
        REQUIRE(offset + entry.compressed_size <= data.size());
        const auto payload = byte_span(data).subspan(offset, entry.compressed_size);
        stuffit_method13_decompressor decoder;
        const bool pict = entry.name == "testfile.PICT";
        // The CRC-32 of the file unar extracts.
        CHECK(eval_crc_32(*expected) == (pict ? 0xca9b896eu : 0xda70b16cu));
        // The PICT end marker precedes three bytes of fork padding.
        crate::test::check_splits(decoder, payload, *expected, pict ? 3u : 0u);
        ++checked;
    }
    CHECK(checked == 2);
}

namespace {
    // A fork of a StuffIt fixture, resource forks included: where its payload starts,
    // its sizes, and the CRC-16 of its content as The Unarchiver extracts it.
    struct sit_fork {
        const char* archive;
        const char* name;
        size_t offset;
        size_t compressed_size;
        size_t size;
        u16 crc;
    };

    // Decodes the fork in one call, checks the result against the listed size and CRC,
    // then requires the same output and input use from split input. Small forks are cut
    // at every byte; large ones by the bounded schedules plus 64 evenly spaced cuts.
    void check_fork_splits(decompressor& decoder, const sit_fork& fork) {
        const std::string archive = fork.archive;
        const std::string name = fork.name;
        CAPTURE(archive);
        CAPTURE(name);
        const auto data = ::test::read_file(::test::stuffit_dir() / fork.archive);
        REQUIRE(fork.offset + fork.compressed_size <= data.size());
        const auto payload = byte_span(data).subspan(fork.offset, fork.compressed_size);
        byte_vector expected(fork.size);
        decoder.reset();
        const auto whole = decoder.decompress_some(payload, expected, true);
        REQUIRE(whole.has_value());
        REQUIRE(whole->bytes_written == fork.size);
        CHECK(whole->bytes_read == payload.size());
        CHECK(eval_crc16_ibm(expected) == fork.crc);
        if (payload.size() <= 16384) {
            crate::test::check_splits(decoder, payload, expected);
            return;
        }
        std::vector<crate::test::chunk_schedule> schedules;
        for (size_t i = 1; i <= 64; ++i) {
            const size_t cut = payload.size() * i / 65;
            schedules.push_back(crate::test::two_part_chunks(cut, payload.size()));
        }
        for (size_t n : {1u, 2u, 3u, 5u, 7u}) {
            schedules.push_back(crate::test::two_part_chunks(n, n, n));
            schedules.push_back(crate::test::minstd_chunks(static_cast<unsigned>(n), n, 29, 17));
        }
        std::vector<std::string> failures;
        for (const auto& schedule : schedules) {
            decoder.reset();
            const auto r = crate::test::stream_decode(decoder, payload, schedule, {expected.size()});
            const auto problem = crate::test::stream_failure(r, payload.size(), expected);
            if (!problem.empty()) failures.push_back(schedule.name + ": " + problem);
        }
        CHECK_MESSAGE(failures.empty(), crate::test::summarize_failures(failures, schedules.size()));
    }

    // The fixtures' Arsenic forks (method 15).
    constexpr sit_fork arsenic_forks[] = {
        {"testfile.stuffit651_dlx.mac9.sit", "Test Image (resource)", 222, 248, 9134, 0xb07b},
        {"testfile.stuffit651_dlx.mac9.sit", "Test Text (resource)", 577, 62, 332, 0xf0f8},
        {"testfile.stuffit651_dlx.mac9.sit", "testfile.PICT (resource)", 1077, 929, 44549, 0x1884},
        {"testfile.stuffit651_dlx.mac9.sit", "testfile.PICT", 2006, 401, 2694, 0x32a9},
        {"testfile.stuffit651_dlx.mac9.sit", "testfile.txt (resource)", 2700, 64, 332, 0x0e18},
    };
}

TEST_CASE("StuffIt LZW forks decode the same from split input") {
    constexpr sit_fork forks[] = {
        {"testfile_lzw.sit", "test_lzw.txt", 134, 67, 68, 0x3f10},
        {"testfile_lzw.sit", "repeated.txt", 313, 14, 65, 0xa0ca},
        {"testfile_lzw.sit", "pangram.txt", 439, 293, 900, 0xb05e},
        {"sample_addres.sit", "Address (resource)", 134, 3628, 5822, 0x44b2},
        {"sample_addres.sit", "Address", 3762, 9980, 23936, 0xb919},
        {"sample_fixer.sit", "fixer.c", 134, 1737, 2909, 0x85b7},
        {"sample_fixer.sit", "fixer (resource)", 1983, 1749, 2324, 0x70c5},
        // Table clears inside a code group: 8 in the first fork, 1 in the second.
        {"sample_clrmg131.sit", "ColorImage 1.31 (resource)", 134, 415636, 670901, 0xd683},
        {"sample_clrmg131.sit", "AboutColorImage1.31", 415882, 45075, 74173, 0xf99f},
        {"sample_clrmg131.sit", "IIfx Serial Switch (resource)", 461069, 2061, 3052, 0x86fa},
    };
    stuffit_lzw_decompressor decoder;
    for (const auto& fork : forks) check_fork_splits(decoder, fork);
}

TEST_CASE("StuffIt Arsenic forks decode the same from split input") {
    stuffit_arsenic_decompressor decoder;
    for (const auto& fork : arsenic_forks) check_fork_splits(decoder, fork);
}

TEST_CASE("StuffIt stream data survives until extraction") {
    std::ifstream input(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit", std::ios::binary);
    auto arc = stuffit_archive::open(input);
    REQUIRE(arc.has_value());
    input.close();
    const auto& files = (*arc)->files();
    const auto it = std::find_if(files.begin(), files.end(), [](const auto& file) { return file.name == "testfile.PICT"; });
    REQUIRE(it != files.end());
    const auto bytes = (*arc)->extract(*it);
    REQUIRE(bytes.has_value());
    CHECK(eval_crc16_ibm(*bytes) == 0x32a9);
}

namespace {
    // Bits in the order the StuffIt decoders read them: low bit of each byte first for
    // method 13, high bit first for method 3.
    struct bit_writer {
        bool msb_first = false;
        byte_vector bytes;
        size_t used = 0;

        void bit(u64 b) {
            if (used % 8 == 0) bytes.push_back(0);
            if (b & 1) bytes.back() |= static_cast<u8>(msb_first ? 0x80u >> (used % 8) : 1u << (used % 8));
            ++used;
        }
        void low_first(u64 value, unsigned count) {
            for (unsigned i = 0; i < count; ++i) bit(value >> i);
        }
        void high_first(u64 value, unsigned count) {
            while (count--) bit(value >> count);
        }
    };

    // The method 13 meta code: symbols 0-30 set length n + 1, 31 sets -1, 32 and 33 step
    // the length, 34 stores it once or twice, 35 and 36 store runs of 3-10 and 11-74.
    constexpr u32 m13_meta_codes[37] = {
        0x5d8, 0x058, 0x040, 0x0c0, 0x000, 0x078, 0x02b, 0x014, 0x00c, 0x01c, 0x01b, 0x00b, 0x010,
        0x020, 0x038, 0x018, 0x0d8, 0xbd8, 0x180, 0x680, 0x380, 0xf80, 0x780, 0x480, 0x080, 0x280,
        0x3d8, 0xfd8, 0x7d8, 0x9d8, 0x1d8, 0x004, 0x001, 0x002, 0x007, 0x003, 0x008};
    constexpr unsigned m13_meta_lengths[37] = {
        11, 8, 8, 8, 8, 7, 6, 5, 5, 5, 5, 6, 5, 6, 7, 7, 9, 12, 10,
        11, 11, 12, 12, 11, 11, 11, 12, 12, 12, 12, 12, 5, 2, 2, 3, 4, 5};

    void put_m13_meta(bit_writer& out, int symbol) {
        out.low_first(m13_meta_codes[symbol], m13_meta_lengths[symbol]);
    }

    // Encodes a method 13 length table. Zero may appear only before the first other
    // length, and a length above 31 only right after one less than itself.
    void put_m13_lengths(bit_writer& out, const std::vector<int>& lengths) {
        int current = 0;
        for (size_t i = 0; i < lengths.size();) {
            if (lengths[i] == current) {
                size_t run = 1;
                while (run < 74 && i + run < lengths.size() && lengths[i + run] == current) ++run;
                if (run >= 11) {
                    put_m13_meta(out, 36);
                    out.low_first(run - 11, 6);
                } else if (run >= 3) {
                    put_m13_meta(out, 35);
                    out.low_first(run - 3, 3);
                } else {
                    put_m13_meta(out, 34);
                    out.low_first(run - 1, 1);
                }
                i += run;
                continue;
            }
            const int target = lengths[i];
            REQUIRE((target == current + 1 || target == -1 || (target >= 1 && target <= 31)));
            put_m13_meta(out, target == current + 1 ? 32 : target == -1 ? 31 : target - 1);
            current = target;
            ++i;
        }
    }

    // Writes a symbol's canonical code: shorter codes first, symbol order within a length.
    void put_m13_symbol(bit_writer& out, const std::vector<int>& lengths, size_t symbol) {
        u64 code = 0;
        for (int len = 1; len <= 64; ++len, code <<= 1) {
            for (size_t i = 0; i < lengths.size(); ++i) {
                if (lengths[i] != len) continue;
                if (i == symbol) {
                    out.high_first(code, static_cast<unsigned>(len));
                    return;
                }
                ++code;
            }
        }
        FAIL("symbol has no code");
    }

    // Lengths for a table of `count` symbols: zero before the first listed symbol, -1 for
    // the other unlisted ones.
    std::vector<int> m13_table(size_t count, std::initializer_list<std::pair<size_t, int>> codes) {
        std::vector<int> lengths(count, -1);
        size_t lowest = count;
        for (const auto& [symbol, len] : codes) lowest = std::min(lowest, symbol);
        std::fill_n(lengths.begin(), lowest, 0);
        for (const auto& [symbol, len] : codes) lengths[symbol] = len;
        return lengths;
    }

    // A dynamic-table stream whose second code reuses the first.
    bit_writer m13_tables(const std::vector<int>& first, const std::vector<int>& offsets) {
        bit_writer out;
        out.low_first(0x08 | (offsets.size() - 10), 8);
        put_m13_lengths(out, first);
        put_m13_lengths(out, offsets);
        return out;
    }

    constexpr size_t m13_end = 0x140;

    result_t<stream_result> decode_once(decompressor& decoder, byte_span input, byte_vector& output) {
        auto result = decoder.decompress_some(input, output, true);
        if (result) output.resize(result->bytes_written);
        return result;
    }
}

TEST_CASE("StuffIt method 13 accepts code lengths up to 32") {
    const auto first = m13_table(321, {{'A', 1}, {'Y', 31}, {'Z', 32}, {m13_end, 2}});
    const auto offsets = m13_table(10, {});
    auto w = m13_tables(first, offsets);
    for (size_t symbol : {size_t{'A'}, size_t{'Z'}, size_t{'Y'}, m13_end}) put_m13_symbol(w, first, symbol);
    stuffit_method13_decompressor decoder;
    crate::test::check_splits(decoder, w.bytes, {'A', 'Z', 'Y'});
}

TEST_CASE("StuffIt method 13 rejects code lengths above 32") {
    bit_writer w;
    SUBCASE("One length of 33") {
        const auto first = m13_table(321, {{'A', 1}, {'Y', 31}, {'Z', 32}, {'[', 33}, {m13_end, 2}});
        w = m13_tables(first, m13_table(10, {}));
        put_m13_symbol(w, first, 'A');
        put_m13_symbol(w, first, m13_end);
    }
    SUBCASE("Lengths climbing to 351") {
        w.low_first(0x00, 8);
        put_m13_meta(w, 30);
        for (int i = 0; i < 320; ++i) put_m13_meta(w, 32);
    }
    stuffit_method13_decompressor decoder;
    byte_vector output(64);
    ::test::check_error(decode_once(decoder, w.bytes, output), error_code::CorruptData);
}

TEST_CASE("StuffIt method 13 rejects over-subscribed code lengths") {
    bit_writer w;
    SUBCASE("A code repeats an earlier one") {
        w = m13_tables(m13_table(321, {{'A', 1}, {'B', 1}, {m13_end, 1}}), m13_table(10, {}));
    }
    SUBCASE("A code extends an earlier one") {
        w = m13_tables(m13_table(321, {{'A', 1}, {'B', 1}, {m13_end, 2}}), m13_table(10, {}));
    }
    // "B" and then the end code, so a decoder that took the table would produce output.
    w.high_first(0b10, 2);
    stuffit_method13_decompressor decoder;
    byte_vector output(64);
    ::test::check_error(decode_once(decoder, w.bytes, output), error_code::CorruptData);
}

TEST_CASE("StuffIt method 13 follows codes with more internal nodes than symbols") {
    // A 20-bit offset code in a 10-symbol table needs 20 internal nodes.
    const auto first = m13_table(321, {{'A', 2}, {'B', 2}, {0x100, 2}, {m13_end, 2}});
    const auto offsets = m13_table(10, {{0, 1}, {1, 20}});
    auto w = m13_tables(first, offsets);
    put_m13_symbol(w, first, 'A');
    put_m13_symbol(w, first, 'B');
    put_m13_symbol(w, first, 0x100);   // match of 3 bytes
    put_m13_symbol(w, offsets, 1);     // at distance 2
    put_m13_symbol(w, first, m13_end);
    stuffit_method13_decompressor decoder;
    crate::test::check_splits(decoder, w.bytes, {'A', 'B', 'A', 'B', 'A'});
}

TEST_CASE("StuffIt method 13 reports a stream cut inside a table, length or offset as truncated") {
    // Every code is 8 or 9 bits long, so the zero bits that pad the last byte never
    // complete one.
    const auto first = m13_table(321, {{'A', 8}, {'B', 8}, {0x100, 8}, {0x13e, 8}, {0x13f, 8}, {m13_end, 8}});
    const auto offsets = m13_table(10, {{0, 9}, {1, 9}, {9, 9}});
    bit_writer w;
    SUBCASE("First code table") {
        w.low_first(0x08, 8);
        put_m13_meta(w, 7);
        put_m13_meta(w, 34);
    }
    SUBCASE("Second code table") {
        w.low_first(0x00, 8);
        put_m13_lengths(w, first);
        put_m13_meta(w, 7);
    }
    SUBCASE("Offset code table") {
        w.low_first(0x08, 8);
        put_m13_lengths(w, first);
        put_m13_meta(w, 8);
    }
    SUBCASE("10-bit match length") {
        w = m13_tables(first, offsets);
        put_m13_symbol(w, first, 0x13e);
    }
    SUBCASE("15-bit match length") {
        w = m13_tables(first, offsets);
        put_m13_symbol(w, first, 0x13f);
    }
    SUBCASE("Offset code") {
        w = m13_tables(first, offsets);
        put_m13_symbol(w, first, 'A');
        put_m13_symbol(w, first, 0x100);
    }
    SUBCASE("Offset extra bits") {
        w = m13_tables(first, offsets);
        put_m13_symbol(w, first, 'A');
        put_m13_symbol(w, first, 0x100);
        put_m13_symbol(w, offsets, 9);  // 8 extra bits follow
    }
    stuffit_method13_decompressor decoder;
    byte_vector output(64);
    // Before the final call the decoder waits for more input.
    auto partial = decoder.decompress_some(w.bytes, output, false);
    REQUIRE(partial.has_value());
    CHECK(partial->status == decode_status::needs_more_input);
    CHECK(partial->bytes_read == w.bytes.size());
    ::test::check_error(decoder.decompress_some({}, output, true), error_code::InputBufferUnderflow);
    decoder.reset();
    ::test::check_error(decode_once(decoder, w.bytes, output), error_code::InputBufferUnderflow);
}

TEST_CASE("StuffIt method 13 may end without the end code between symbols") {
    const auto first = m13_table(321, {{'A', 8}, {'B', 8}, {m13_end, 8}});
    auto w = m13_tables(first, m13_table(10, {}));
    put_m13_symbol(w, first, 'A');
    put_m13_symbol(w, first, 'B');
    stuffit_method13_decompressor decoder;
    crate::test::check_splits(decoder, w.bytes, {'A', 'B'});
}

namespace {
    // A method 3 tree whose internal nodes form a chain down the `chain_bit` side; the
    // other children are leaves, valued in the order the description lists them. With
    // chain_bit 1, leaf k has code 1^k 0; with chain_bit 0, the last leaf has code 1.
    bit_writer m3_chain_tree(unsigned leaves, unsigned chain_bit) {
        bit_writer out;
        out.msb_first = true;
        auto leaf = [&](unsigned k) { out.high_first(0x100 | (k & 0xff), 9); };
        for (unsigned k = 0; k + 1 < leaves; ++k) {
            out.high_first(0, 1);
            if (chain_bit) leaf(k);
        }
        for (unsigned k = chain_bit ? leaves - 1 : 0; k < leaves; ++k) leaf(k);
        return out;
    }
}

TEST_CASE("StuffIt method 3 limits the tree to 511 nodes") {
    stuffit_huffman_decompressor decoder;
    byte_vector output(8);
    SUBCASE("256 leaves off a one-side chain") {
        auto w = m3_chain_tree(256, 1);
        w.high_first(0, 1);
        for (int i = 0; i < 255; ++i) w.high_first(1, 1);
        w.high_first(0, 1);
        REQUIRE(w.used % 8 == 0);
        auto result = decode_once(decoder, w.bytes, output);
        REQUIRE(result.has_value());
        CHECK(output == byte_vector{0, 255, 0});
    }
    SUBCASE("256 leaves off a zero-side chain") {
        auto w = m3_chain_tree(256, 0);
        w.high_first(1, 1);
        REQUIRE(w.used % 8 == 0);
        auto result = decode_once(decoder, w.bytes, output);
        REQUIRE(result.has_value());
        CHECK(output == byte_vector{255});
    }
    SUBCASE("257 leaves off a one-side chain") {
        auto w = m3_chain_tree(257, 1);
        w.high_first(0, 1);
        ::test::check_error(decode_once(decoder, w.bytes, output), error_code::CorruptData);
    }
    SUBCASE("257 leaves off a zero-side chain") {
        auto w = m3_chain_tree(257, 0);
        w.high_first(1, 1);
        ::test::check_error(decode_once(decoder, w.bytes, output), error_code::CorruptData);
    }
    SUBCASE("A long run of internal nodes fails before the input ends") {
        const byte_vector zeros(4096, 0);
        ::test::check_error(decoder.decompress_some(zeros, output, false), error_code::CorruptData);
    }
}

// Mac names may hold '/', '\\' and NUL, which stay inside the one component; folder names
// prefix their members' names. Each file holds its expected listed name.
TEST_CASE("StuffIt classic member names stay inside the extraction directory") {
    using namespace std::string_view_literals;
    // 22-byte master header, then 112-byte member headers: compression methods at 0 and 1
    // (32 opens a folder, 33 closes it), name length at 2, name from 3, data fork sizes
    // at 88 and 96, its CRC-16 at 102; an uncompressed data fork follows its header.
    struct member {
        u8 method;
        std::string raw, listed;
    };
    const member members[] = {
        {0, "../sit_up.txt", ".._sit_up.txt"},
        {32, "../sit_dir", ".._sit_dir"},
        {0, "../in.txt", ".._sit_dir/.._in.txt"},
        {33, "", ""},
        {0, "/sit_abs.txt", "_sit_abs.txt"},
        {0, "C:\\sit_c.txt", "C__sit_c.txt"},
        {0, "sit\\back.txt", "sit_back.txt"},
        {0, std::string("zero\0..\0sit_zero.txt"sv), "zero_.._sit_zero.txt"},
    };
    byte_vector data(22);
    std::memcpy(data.data(), "SIT!", 4);
    std::memcpy(data.data() + 10, "rLau", 4);
    std::vector<std::string> expected;
    for (const auto& m : members) {
        const auto pos = data.size();
        const bool file = m.method == 0;
        data.resize(pos + 112 + (file ? m.listed.size() : 0));
        data[pos] = data[pos + 1] = m.method;
        data[pos + 2] = static_cast<u8>(m.raw.size());
        std::memcpy(data.data() + pos + 3, m.raw.data(), m.raw.size());
        if (file) {
            put_be(data, pos + 88, m.listed.size(), 4);
            put_be(data, pos + 96, m.listed.size(), 4);
            put_be(data, pos + 102, eval_crc16_ibm(byte_span(reinterpret_cast<const u8*>(m.listed.data()), m.listed.size())), 2);
            std::memcpy(data.data() + pos + 112, m.listed.data(), m.listed.size());
        }
        seal_classic(data, pos);
        if (m.method != 33) expected.push_back(m.listed);
    }
    put_be(data, 6, data.size(), 4);
    auto archive = stuffit_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("StuffIt 5 member names stay inside the extraction directory") {
    using namespace std::string_view_literals;
    // 100-byte master header with the member count at 92 and the first member at 94.
    // Each member: magic, version 1 at 4, header size at 6, next member at 22, name
    // length at 30, data fork sizes at 34 and 38, its CRC-16 at 42, method 0 at 46, name
    // from 48, then a 36-byte block without a resource fork, then the data fork.
    const std::pair<std::string, std::string> members[] = {
        {"../v5_up.txt", ".._v5_up.txt"},
        {"/v5_abs.txt", "_v5_abs.txt"},
        {"C:\\v5\\c.txt", "C__v5_c.txt"},
        {std::string("zero\0..\0v5_zero.txt"sv), "zero_.._v5_zero.txt"},
    };
    byte_vector data(100);
    put_v5_banner(data);
    data[82] = 5;
    put_be(data, 92, std::size(members), 2);
    put_be(data, 94, 100, 4);
    std::vector<std::string> expected;
    for (size_t i = 0; i < std::size(members); ++i) {
        const auto& [raw, listed] = members[i];
        const auto pos = data.size();
        const auto header_size = 48 + raw.size();
        data.resize(pos + header_size + 36 + listed.size());
        std::memset(data.data() + pos, 0xa5, 4);
        data[pos + 4] = 1;
        put_be(data, pos + 6, header_size, 2);
        put_be(data, pos + 22, i + 1 < std::size(members) ? data.size() : 0, 4);
        put_be(data, pos + 30, raw.size(), 2);
        put_be(data, pos + 34, listed.size(), 4);
        put_be(data, pos + 38, listed.size(), 4);
        put_be(data, pos + 42, eval_crc16_ibm(byte_span(reinterpret_cast<const u8*>(listed.data()), listed.size())), 2);
        std::memcpy(data.data() + pos + 48, raw.data(), raw.size());
        std::memcpy(data.data() + pos + header_size + 36, listed.data(), listed.size());
        seal_v5_entry(data, pos);
        expected.push_back(listed);
    }
    seal_v5_archive(data);
    auto archive = stuffit_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

namespace {
    // A classic archive with one file whose data fork uses `method`, holds `packed`
    // and declares `size` bytes.
    byte_vector classic_fork(u8 method, byte_span packed, u64 size) {
        byte_vector data(22 + 112);
        std::memcpy(data.data(), "SIT!", 4);
        std::memcpy(data.data() + 10, "rLau", 4);
        data[5] = 1;
        data[22 + 1] = method;
        data[22 + 2] = 1;
        data[22 + 3] = 'a';
        put_be(data, 22 + 88, size, 4);
        put_be(data, 22 + 96, packed.size(), 4);
        seal_classic(data, 22);
        data.insert(data.end(), packed.begin(), packed.end());
        put_be(data, 6, data.size(), 4);
        return data;
    }
}

TEST_CASE("StuffIt refuses a fork that declares more than 1 GiB") {
    const byte_vector packed{0x4b, 0x4c, 0x4a, 0x06, 0x00, 0x00, 0x00, 0x00};
    for (u8 method : std::initializer_list<u8>{1, 2, 3, 5, 13, 14, 15}) {
        CAPTURE(static_cast<int>(method));
        ::test::address_space_limit limit(::test::member_headroom);
        const auto data = classic_fork(method, packed, (u64{1} << 30) + 1);
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::AllocationLimitExceeded);
    }
}

TEST_CASE("StuffIt decodes a fork that declares 1 GiB into memory that follows the output") {
    const byte_vector packed{0x4b, 0x4c, 0x4a, 0x06, 0x00, 0x00, 0x00, 0x00};
    for (u8 method : std::initializer_list<u8>{1, 2, 3, 5, 13, 14, 15}) {
        CAPTURE(static_cast<int>(method));
        ::test::address_space_limit limit(::test::member_headroom);
        const auto data = classic_fork(method, packed, u64{1} << 30);
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive);
        // Whether these bytes decode depends on the method; nothing near 1 GiB does.
        auto result = (*archive)->extract((*archive)->files().front());
        if (result) CHECK(result->capacity() < (size_t{1} << 20));
        else CHECK(result.error().code() != error_code::AllocationLimitExceeded);
    }
}

namespace {
    using ::test::finish_within;

    std::string arsenic_error(error_code code) {
        return "error " + std::to_string(static_cast<int>(code)) + ": ";
    }

    std::string arsenic_done(byte_span output) {
        return "done " + std::to_string(output.size()) + " bytes, CRC-32 " + std::to_string(eval_crc_32(output));
    }

    // How an Arsenic decode ends: the error's code and message, or "done" with the size and
    // CRC-32 of the output. The input comes `first` bytes, then `chunk` bytes per call (0:
    // all at once); the output space grows whenever the decoder fills it.
    std::string arsenic_end(byte_span input, size_t first = 0, size_t chunk = 0) {
        stuffit_arsenic_decompressor decoder;
        byte_vector output(4096);
        size_t read = 0;
        size_t written = 0;
        size_t end = chunk ? std::min(input.size(), first ? first : chunk) : input.size();
        for (;;) {
            if (read == end) end = std::min(input.size(), end + chunk);
            if (written == output.size()) {
                if (output.size() >= (size_t{1} << 26)) return "more than 64 MiB of output";
                output.resize(2 * output.size());
            }
            const bool final = end == input.size();
            auto step = decoder.decompress_some(input.subspan(read, end - read),
                                                mutable_byte_span(output).subspan(written), final);
            if (!step) return arsenic_error(step.error().code()) + std::string(step.error().message());
            read += step->bytes_read;
            written += step->bytes_written;
            if (step->finished()) return arsenic_done(byte_span(output).first(written));
            if (!step->progressed() && (final || read < end) && written < output.size()) {
                return "no progress after " + std::to_string(read) + " bytes";
            }
        }
    }

    // How a decode ends whole, split in two at every byte, and in 1- and 7-byte pieces.
    std::vector<std::string> arsenic_ends(byte_span input) {
        std::vector<std::string> ends{arsenic_end(input)};
        for (size_t cut = 1; cut < input.size(); ++cut) ends.push_back(arsenic_end(input, cut, input.size()));
        ends.push_back(arsenic_end(input, 1, 1));
        ends.push_back(arsenic_end(input, 7, 7));
        return ends;
    }

    byte_vector arsenic_payload(const sit_fork& fork) {
        const auto data = ::test::read_file(::test::stuffit_dir() / fork.archive);
        REQUIRE(fork.offset + fork.compressed_size <= data.size());
        return {data.begin() + static_cast<std::ptrdiff_t>(fork.offset),
                data.begin() + static_cast<std::ptrdiff_t>(fork.offset + fork.compressed_size)};
    }

    // Writes Arsenic streams: the decoder's models and range coder run forward. The code
    // value's bits, most significant first, gain one bit per renormalization, so a carry
    // into bits already written is a plain addition.
    class arsenic_writer {
    public:
        struct model {
            int first;
            int increment;
            int limit;
            int total = 0;
            std::vector<int> frequency;

            model(int first_symbol, int last_symbol, int inc, int frequency_limit)
                : first(first_symbol), increment(inc), limit(frequency_limit),
                  frequency(static_cast<size_t>(last_symbol - first_symbol + 1)) {
                reset();
            }
            void reset() {
                std::fill(frequency.begin(), frequency.end(), increment);
                total = increment * static_cast<int>(frequency.size());
            }
        };

        model initial{0, 1, 1, 256};
        model selector{0, 10, 8, 1024};
        std::array<model, 7> mtf{{{2, 3, 8, 1024}, {4, 7, 4, 1024}, {8, 15, 4, 1024}, {16, 31, 4, 1024},
                                  {32, 63, 2, 1024}, {64, 127, 2, 1024}, {128, 255, 1, 1024}}};
        u32 range = u32{1} << 25;
        std::vector<u8> code = std::vector<u8>(26, 0);

        void put(model& m, int symbol) {
            const auto n = static_cast<size_t>(symbol - m.first);
            REQUIRE(n < m.frequency.size());
            u32 low = 0;
            for (size_t i = 0; i < n; ++i) low += static_cast<u32>(m.frequency[i]);
            const u32 unit = range / static_cast<u32>(m.total);
            add(unit * low);
            range = n + 1 == m.frequency.size() ? range - unit * low : unit * static_cast<u32>(m.frequency[n]);
            while (range <= (u32{1} << 24)) {
                range <<= 1;
                code.push_back(0);
            }
            m.frequency[n] += m.increment;
            m.total += m.increment;
            if (m.total > m.limit) {
                m.total = 0;
                for (auto& f : m.frequency) {
                    f = (f + 1) >> 1;
                    m.total += f;
                }
            }
        }
        // Binary symbols of the initial model, lowest bit first.
        void put_bits(u32 value, int count) {
            for (int i = 0; i < count; ++i) put(initial, static_cast<int>((value >> i) & 1));
        }
        // The signature and the block size, 2^block_bits bytes.
        void start(int block_bits) {
            put_bits('A', 8);
            put_bits('s', 8);
            put_bits(static_cast<u32>(block_bits - 9), 4);
        }
        // Another block follows: its randomization flag and the row of its first byte.
        void block(int block_bits, u32 transform_index, bool randomized = false) {
            put(initial, 0);
            put(initial, randomized ? 1 : 0);
            put_bits(transform_index, block_bits);
        }
        // A run of `count` repeats of the front MTF entry, as bijective base-2 digits.
        void run(size_t count) {
            while (count) {
                put(selector, count % 2 ? 0 : 1);
                count = (count - (count % 2 ? 1 : 2)) / 2;
            }
        }
        // A byte at a nonzero MTF position.
        void index(int position) {
            REQUIRE((position >= 1 && position <= 255));
            if (position == 1) {
                put(selector, 2);
                return;
            }
            int sel = 3;
            while (position >= (4 << (sel - 3))) ++sel;
            put(selector, sel);
            put(mtf[static_cast<size_t>(sel - 3)], position);
        }
        // A block's bytes, move-to-front coded, and its end.
        void bytes(byte_span block) {
            std::array<u8, 256> order{};
            for (size_t i = 0; i < order.size(); ++i) order[i] = static_cast<u8>(i);
            size_t zeros = 0;
            for (u8 b : block) {
                const auto at = static_cast<size_t>(std::find(order.begin(), order.end(), b) - order.begin());
                std::rotate(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(at),
                            order.begin() + static_cast<std::ptrdiff_t>(at) + 1);
                if (at == 0) {
                    ++zeros;
                    continue;
                }
                run(zeros);
                zeros = 0;
                index(static_cast<int>(at));
            }
            run(zeros);
        }
        void end_block() {
            put(selector, 10);
            selector.reset();
            for (auto& m : mtf) m.reset();
        }
        // No block follows; the CRC-32 of the output ends the stream.
        void finish(u32 crc) {
            put(initial, 1);
            put_bits(crc, 32);
        }
        [[nodiscard]] size_t bits() const { return code.size(); }
        [[nodiscard]] byte_vector stream() const {
            byte_vector out((code.size() + 7) / 8);
            for (size_t i = 0; i < code.size(); ++i) {
                if (code[i]) out[i / 8] |= static_cast<u8>(0x80u >> (i % 8));
            }
            return out;
        }

    private:
        void add(u32 value) {
            unsigned carry = 0;
            for (size_t i = code.size(); i-- > 0 && (value || carry);) {
                const unsigned sum = code[i] + (value & 1u) + carry;
                code[i] = static_cast<u8>(sum & 1u);
                carry = sum >> 1;
                value >>= 1;
            }
            REQUIRE(carry == 0);
        }
    };

    // The Burrows-Wheeler transform of `text`: the last bytes of its sorted rotations,
    // and the row of the text itself, where the decoder starts.
    std::pair<byte_vector, u32> bwt(std::string_view text) {
        const size_t n = text.size();
        std::vector<size_t> rows(n);
        for (size_t i = 0; i < n; ++i) rows[i] = i;
        std::sort(rows.begin(), rows.end(), [&](size_t a, size_t b) {
            for (size_t k = 0; k < n; ++k) {
                const auto x = static_cast<u8>(text[(a + k) % n]);
                const auto y = static_cast<u8>(text[(b + k) % n]);
                if (x != y) return x < y;
            }
            return false;
        });
        byte_vector last(n);
        u32 start = 0;
        for (size_t r = 0; r < n; ++r) {
            last[r] = static_cast<u8>(text[(rows[r] + n - 1) % n]);
            if (rows[r] == 0) start = static_cast<u32>(r);
        }
        return {last, start};
    }

    byte_vector bytes_of(std::string_view text) {
        return {reinterpret_cast<const u8*>(text.data()), reinterpret_cast<const u8*>(text.data()) + text.size()};
    }

    // Lines of text with no byte repeated four times in a row, which the decoder's run
    // stage would expand.
    std::string arsenic_text(size_t size) {
        std::string text;
        for (int i = 0; text.size() < size; ++i) {
            text += "line " + std::to_string(i) + ": the quick brown fox jumps over the lazy dog\n";
        }
        text.resize(size);
        return text;
    }
}

TEST_CASE("StuffIt Arsenic ends forks that once looped forever") {
    // Two bit flips and two truncations of the fixture's forks. Zeros read past the end of
    // the input decoded as digits of one endless run.
    struct variant {
        const char* name;
        size_t fork;
        size_t length;
        size_t flip_at;
        u8 flip;
    };
    constexpr variant variants[] = {
        {"Test Image (resource), byte 230 ^ 0x40", 0, 248, 230, 0x40},
        {"Test Image (resource), first 49 bytes", 0, 49, 0, 0},
        {"testfile.PICT, first 230 bytes", 3, 230, 0, 0},
        {"testfile.PICT, byte 207 ^ 0x04", 3, 401, 207, 0x04},
    };
    for (const auto& v : variants) {
        const std::string name = v.name;
        CAPTURE(name);
        auto input = arsenic_payload(arsenic_forks[v.fork]);
        input.resize(v.length);
        input[v.flip_at] ^= v.flip;
        const auto ends = finish_within(std::chrono::seconds(20), [input] { return arsenic_ends(input); });
        if (!ends) {
            FAIL_CHECK("the decoder did not return");
            continue;
        }
        const auto& whole = ends->front();
        CAPTURE(whole);
        if (v.flip) {
            CHECK(whole.starts_with("error "));
        } else {
            CHECK(whole.starts_with(arsenic_error(error_code::InputBufferUnderflow)));
        }
        const auto split = std::find_if(ends->begin(), ends->end(), [&](const auto& end) { return end != whole; });
        CHECK_MESSAGE(split == ends->end(), ("a split run ends with: " + (split == ends->end() ? "" : *split)));
    }
}

TEST_CASE("StuffIt Arsenic reports a truncated fork as truncated") {
    for (const auto& fork : arsenic_forks) {
        const std::string name = fork.name;
        CAPTURE(name);
        const auto payload = arsenic_payload(fork);
        // A cut fork either fails as truncated or, when it lost only bytes the decoder never
        // reads, gives the whole output; split input ends the same way.
        const auto problems = finish_within(std::chrono::seconds(60), [payload] {
            std::vector<std::string> found;
            const auto full = arsenic_end(payload);
            const auto truncated = arsenic_error(error_code::InputBufferUnderflow);
            for (size_t length = 0; length < payload.size(); ++length) {
                const auto input = byte_span(payload).first(length);
                const auto whole = arsenic_end(input);
                if (!whole.starts_with(truncated) && whole != full) {
                    found.push_back(std::to_string(length) + " bytes: " + whole);
                }
                for (const auto& split : {arsenic_end(input, length / 2, length), arsenic_end(input, 3, 3)}) {
                    if (split != whole) found.push_back(std::to_string(length) + " bytes split: " + split);
                }
            }
            return found;
        });
        if (!problems) {
            FAIL_CHECK("the decoder did not return");
            continue;
        }
        CHECK_MESSAGE(problems->empty(), (std::to_string(problems->size()) + " problems; first: " +
                                          (problems->empty() ? "" : problems->front())));
    }
}

TEST_CASE("StuffIt Arsenic rejects a run of zeros longer than the room left in its block") {
    arsenic_writer w;
    w.start(9);
    w.block(9, 0);
    w.index(1);
    w.run(512);  // one past the end of the 512-byte block
    w.end_block();
    w.finish(0);
    const auto ends = finish_within(std::chrono::seconds(20), [input = w.stream()] { return arsenic_ends(input); });
    REQUIRE_MESSAGE(ends.has_value(), "the decoder did not return");
    const auto other = std::find_if(ends->begin(), ends->end(), [](const auto& end) {
        return !end.starts_with(arsenic_error(error_code::CorruptData));
    });
    CHECK_MESSAGE(other == ends->end(), ("a run ends with: " + (other == ends->end() ? "" : *other)));
}

TEST_CASE("StuffIt extracts no truncated Arsenic fork") {
    // testfile.PICT's header lists 401 bytes of Arsenic data at 2006; shorter lengths cut it.
    const auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit651_dlx.mac9.sit");
    constexpr size_t complen_at = 966 + 38;
    REQUIRE(data.size() > complen_at + 4);
    REQUIRE(data[complen_at + 2] == 0x01);
    REQUIRE(data[complen_at + 3] == 0x91);
    // The fork's content, or why there is none.
    auto extract_pict = [](const byte_vector& archive) -> std::string {
        auto opened = stuffit_archive::open(archive);
        if (!opened) return "open: " + std::string(opened.error().message());
        for (const auto& f : (*opened)->files()) {
            if (f.name != "testfile.PICT") continue;
            const auto content = (*opened)->extract(f);
            if (!content) return arsenic_error(content.error().code()) + std::string(content.error().message());
            return arsenic_done(*content);
        }
        return "testfile.PICT is not listed";
    };
    const auto full = extract_pict(data);
    REQUIRE(full == "done 2694 bytes, CRC-32 " + std::to_string(0xca9b896eu));
    const auto extracted = finish_within(std::chrono::seconds(30), [data, extract_pict, full] {
        std::vector<std::string> found;
        for (size_t length = 0; length < 401; ++length) {
            auto cut = data;
            put_be(cut, complen_at, length, 4);
            const auto end = extract_pict(cut);
            if (!end.starts_with("error ")) found.push_back(std::to_string(length) + " bytes: " + end);
        }
        return found;
    });
    REQUIRE_MESSAGE(extracted.has_value(), "the decoder did not return");
    CHECK_MESSAGE(extracted->empty(), (std::to_string(extracted->size()) + " cut forks extract; first: " +
                                       (extracted->empty() ? "" : extracted->front())));
}

TEST_CASE("StuffIt Arsenic reads the end of a block that its bytes fill") {
    // 612 bytes in 512-byte blocks: the end of the first block follows its last byte. The
    // rotation that starts with '~' sorts last, and the byte before it differs from the one
    // before, so the block ends with a byte of its own rather than inside a run.
    const auto text = "~" + arsenic_text(611);
    arsenic_writer w;
    w.start(9);
    for (const auto part : {std::string_view(text).substr(0, 512), std::string_view(text).substr(512)}) {
        const auto [last, row] = bwt(part);
        if (part.size() == 512) REQUIRE(last[511] != last[510]);
        w.block(9, row);
        w.bytes(last);
        w.end_block();
    }
    w.finish(eval_crc_32(bytes_of(text)));
    const auto stream = w.stream();
    const auto end = finish_within(std::chrono::seconds(20), [stream] { return arsenic_end(stream); });
    REQUIRE_MESSAGE(end.has_value(), "the decoder did not return");
    CHECK(*end == arsenic_done(bytes_of(text)));
    stuffit_arsenic_decompressor decoder;
    crate::test::check_splits(decoder, stream, bytes_of(text));
}

TEST_CASE("StuffIt Arsenic rejects a byte past the end of its block and an empty block") {
    arsenic_writer w;
    w.start(9);
    w.block(9, 0);
    SUBCASE("A byte after 512") {
        w.index(1);
        w.run(511);
        w.index(1);
    }
    SUBCASE("No bytes") {}
    w.end_block();
    w.finish(0);
    const auto ends = finish_within(std::chrono::seconds(20), [input = w.stream()] { return arsenic_ends(input); });
    REQUIRE_MESSAGE(ends.has_value(), "the decoder did not return");
    const auto other = std::find_if(ends->begin(), ends->end(), [](const auto& end) {
        return !end.starts_with(arsenic_error(error_code::CorruptData));
    });
    CHECK_MESSAGE(other == ends->end(), ("a run ends with: " + (other == ends->end() ? "" : *other)));
}

TEST_CASE("StuffIt Arsenic checks the CRC-32 that ends the stream") {
    const auto text = arsenic_text(300);
    const auto [last, row] = bwt(text);
    for (const u32 flip : {0u, 1u, 0x80000000u}) {
        CAPTURE(flip);
        arsenic_writer w;
        w.start(9);
        w.block(9, row);
        w.bytes(last);
        w.end_block();
        w.finish(eval_crc_32(bytes_of(text)) ^ flip);
        const auto ends = finish_within(std::chrono::seconds(20), [input = w.stream()] { return arsenic_ends(input); });
        REQUIRE_MESSAGE(ends.has_value(), "the decoder did not return");
        const std::string expected = flip ? arsenic_error(error_code::InvalidChecksum) : arsenic_done(bytes_of(text));
        const auto other = std::find_if(ends->begin(), ends->end(), [&](const auto& end) {
            return !end.starts_with(expected);
        });
        CHECK_MESSAGE(other == ends->end(), ("a run ends with: " + (other == ends->end() ? "" : *other)));
    }
}

TEST_CASE("StuffIt Arsenic fails or gives the whole output with any bit of a fork flipped") {
    for (const auto& fork : arsenic_forks) {
        const std::string name = fork.name;
        CAPTURE(name);
        const auto payload = arsenic_payload(fork);
        // Every bit of the small forks, one bit per byte of the large one; every 16th
        // variant also from split input.
        const size_t step = payload.size() > 512 ? 8 : 1;
        const auto problems = finish_within(std::chrono::seconds(120), [payload, step] {
            std::vector<std::string> found;
            const auto full = arsenic_end(payload);
            for (size_t bit = 0, n = 0; bit < 8 * payload.size(); bit += step, ++n) {
                auto input = payload;
                input[bit / 8] ^= static_cast<u8>(1u << (bit % 8));
                const auto whole = arsenic_end(input);
                if (!whole.starts_with("error ") && whole != full) {
                    found.push_back("bit " + std::to_string(bit) + ": " + whole);
                }
                if (n % 16) continue;
                for (const auto& split : {arsenic_end(input, input.size() / 2, input.size()), arsenic_end(input, 3, 3)}) {
                    if (split != whole) found.push_back("bit " + std::to_string(bit) + " split: " + split);
                }
            }
            return found;
        });
        if (!problems) {
            FAIL_CHECK("the decoder did not return");
            continue;
        }
        CHECK_MESSAGE(problems->empty(), (std::to_string(problems->size()) + " problems; first: " +
                                          (problems->empty() ? "" : problems->front())));
    }
}

TEST_CASE("StuffIt method 13 may stop inside a match that starts in the padding of complete output") {
    // 0x100, a match of 3, has the shortest code, all zeros, so the bits that pad the last
    // byte start a match that the stream cannot finish. The Unarchiver stops at the
    // declared size and never decodes them; a stream short of its output is still cut.
    const auto first = m13_table(321, {{'A', 2}, {'B', 2}, {0x100, 1}});
    const auto offsets = m13_table(10, {{0, 9}, {1, 9}, {9, 9}});
    size_t padded = 0;
    for (size_t count = 1; count <= 8; ++count) {
        CAPTURE(count);
        auto w = m13_tables(first, offsets);
        byte_vector expected;
        for (size_t i = 0; i < count; ++i) {
            expected.push_back(i == 0 ? 'A' : 'B');
            put_m13_symbol(w, first, expected.back());
        }
        if (w.used % 8 == 0) continue;
        ++padded;
        stuffit_method13_decompressor decoder;
        byte_vector output(count);
        const auto filled = decoder.decompress_some(w.bytes, output, true);
        REQUIRE(filled.has_value());
        CHECK(filled->status == decode_status::needs_more_output);
        CHECK(filled->bytes_read == w.bytes.size());
        CHECK(filled->bytes_written == count);
        CHECK(output == expected);
        byte_vector more(8);
        ::test::check_error(decoder.decompress_some({}, more, true), error_code::InputBufferUnderflow);

        // A classic archive with the stream as the data fork of its one file.
        byte_vector data(22 + 112);
        std::memcpy(data.data(), "SIT!", 4);
        data[5] = 1;
        std::memcpy(data.data() + 10, "rLau", 4);
        data[22 + 1] = 13;
        data[22 + 2] = 1;
        data[22 + 3] = 'f';
        put_be(data, 22 + 88, count, 4);
        put_be(data, 22 + 96, w.bytes.size(), 4);
        put_be(data, 22 + 102, eval_crc16_ibm(expected), 2);
        seal_classic(data, 22);
        data.insert(data.end(), w.bytes.begin(), w.bytes.end());
        put_be(data, 6, data.size(), 4);
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        const auto content = (*archive)->extract((*archive)->files()[0]);
        REQUIRE(content.has_value());
        CHECK(*content == expected);
    }
    CHECK(padded > 0);
}

TEST_CASE("StuffIt Arsenic waits for the 11 bits a symbol can take") {
    // A symbol takes 11 bits when its model's total is 1024, its frequency 1 and the range
    // at most 2^24 + 1023: the range drops to 2^14 and doubles 11 times. Here symbol 129
    // of the last MTF model, after 896 other symbols of that model in the block; the
    // literals before steer the range, found by search, and put the symbol at a bit
    // position that leaves exactly 10 bits in some split's first part.
    auto build = [](u32 crc) {
        arsenic_writer w;
        w.start(11);
        w.block(11, 0);
        for (int i = 0; i < 110; ++i) w.index(1);
        for (int i = 0; i < 895; ++i) w.index(128);
        w.index(130);
        for (int i = 0; i < 241; ++i) w.index(1);
        REQUIRE(w.mtf[6].total == 1024);
        REQUIRE(w.mtf[6].frequency[1] == 1);
        w.put(w.selector, 9);
        REQUIRE(w.range > (u32{1} << 24));
        REQUIRE(w.range <= (u32{1} << 24) + 1023);
        REQUIRE(w.bits() % 8 == 6);
        const size_t before = w.bits();
        w.put(w.mtf[6], 129);
        REQUIRE(w.bits() - before == 11);
        w.end_block();
        w.finish(crc);
        return w.stream();
    };
    // The output comes from a stream whose CRC is not known yet, read as input that may
    // go on: all the output precedes the CRC.
    stuffit_arsenic_decompressor decoder;
    const auto draft = build(0);
    byte_vector output(size_t{1} << 16);
    const auto drafted = decoder.decompress_some(draft, output, false);
    REQUIRE(drafted.has_value());
    REQUIRE(drafted->status == decode_status::needs_more_input);
    output.resize(drafted->bytes_written);
    const auto stream = build(eval_crc_32(output));
    decoder.reset();
    crate::test::check_splits(decoder, stream, output);
}

TEST_CASE("StuffIt Arsenic checks the CRC-32 when its output fills the space given") {
    // The output ends with four equal bytes, so the block ends with a count of no more
    // repeats, which takes no output space.
    const auto output = bytes_of(arsenic_text(200) + "aaaa");
    const auto [last, row] = bwt(arsenic_text(200) + "aaaa" + std::string(1, '\0'));
    for (const u32 flip : {0u, 1u}) {
        CAPTURE(flip);
        arsenic_writer w;
        w.start(9);
        w.block(9, row);
        w.bytes(last);
        w.end_block();
        w.finish(eval_crc_32(output) ^ flip);
        const auto stream = w.stream();
        stuffit_arsenic_decompressor decoder;
        byte_vector space(output.size());
        const auto whole = decoder.decompress_some(stream, space, true);
        if (flip) {
            ::test::check_error(whole, error_code::InvalidChecksum);
            continue;
        }
        REQUIRE(whole.has_value());
        CHECK(whole->status == decode_status::done);
        CHECK(whole->bytes_read == stream.size());
        CHECK(space == output);
        crate::test::check_splits(decoder, stream, output);
    }
}

TEST_CASE("StuffIt extracts an Arsenic fork with any bit flipped as an error or its content") {
    // An Arsenic stream must end, with its CRC, within the fork's declared size.
    const auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit651_dlx.mac9.sit");
    REQUIRE(data.size() > 2006 + 401);
    auto extract_pict = [](const byte_vector& archive) -> result_t<byte_vector> {
        auto opened = stuffit_archive::open(archive);
        if (!opened) return make_unexpected(opened.error());
        for (const auto& f : (*opened)->files()) {
            if (f.name == "testfile.PICT") return (*opened)->extract(f);
        }
        return make_unexpected(error{error_code::FileNotInArchive, "testfile.PICT"});
    };
    const auto full = extract_pict(data);
    REQUIRE(full.has_value());
    REQUIRE(eval_crc16_ibm(*full) == 0x32a9);
    const auto other = finish_within(std::chrono::seconds(60), [data, extract_pict, content = *full] {
        std::vector<std::string> found;
        for (size_t bit = 0; bit < 401 * 8; ++bit) {
            auto flipped = data;
            flipped[2006 + bit / 8] ^= static_cast<u8>(1u << (bit % 8));
            const auto result = extract_pict(flipped);
            if (result && *result != content) found.push_back("bit " + std::to_string(bit));
        }
        return found;
    });
    REQUIRE_MESSAGE(other.has_value(), "the decoder did not return");
    CHECK_MESSAGE(other->empty(), (std::to_string(other->size()) + " flips extract other content; first: " +
                                   (other->empty() ? "" : other->front())));
}

namespace {
    // A data fork of a StuffIt test archive. `whole_cuts` lists the shorter lengths that
    // still hold all of it: a method 13 stream may end before the last bytes of its fork,
    // and The Unarchiver (lsar -t) extracts those cuts too.
    struct data_fork {
        const char* archive;
        const char* name;
        size_t header;  // the classic member header; 0 in a StuffIt 5 archive
        size_t data;    // where a classic fork's bytes start
        size_t length;
        std::vector<size_t> whole_cuts;
    };

    const data_fork cut_forks[] = {
        {"testfile_lzw.sit", "test_lzw.txt", 22, 134, 67, {}},
        {"testfile_lzw.sit", "repeated.txt", 201, 313, 14, {}},
        {"testfile_lzw.sit", "pangram.txt", 327, 439, 293, {}},
        {"sample_fixer.sit", "fixer.c", 22, 134, 1737, {}},
        {"sample_addres.sit", "Address", 22, 3762, 9980, {}},
        {"sample_clrmg131.sit", "AboutColorImage1.31", 415770, 415882, 45075, {}},
        {"testfile.stuffit45_dlx.mac9.sit", "Test Text", 399, 564, 11, {}},
        {"testfile.stuffit45_dlx.mac9.sit", "testfile.jpg", 575, 687, 173, {172}},
        {"testfile.stuffit45_dlx.mac9.sit", "testfile.PICT", 860, 1869, 573, {568, 569, 570, 571, 572}},
        {"testfile.stuffit45_dlx.mac9.sit", "testfile.png", 2442, 2554, 73, {72}},
        {"test_m1_m3.sit", "rle.txt", 22, 134, 142, {}},
        {"test_m1_m3.sit", "huffman.txt", 276, 388, 324, {}},
        {"test_m13.sit", "hello_m13.txt", 0, 0, 31, {30}},
        {"test_complex.sit", "README.txt", 0, 0, 72, {71}},
        {"test_complex.sit", "config.json", 0, 0, 30, {}},
        {"test_complex.sit", "App.rsrc", 0, 0, 23, {22}},
        {"testfile.stuffit651_dlx.mac9.sit", "testfile.jpg", 0, 0, 220, {}},
        {"method14/m14_valid.sit", "text.txt", 22, 586, 1244, {}},
        {"method14/m14_valid.sit", "blocks.txt", 1830, 1942, 4966, {}},
        {"method14/m14_valid.sit", "lengths.bin", 6908, 7020, 387, {}},
        {"method14/m14_valid.sit", "tables.bin", 8911, 9023, 8633, {}},
        {"method14/m14_v5.sit", "notes.txt", 0, 0, 1157, {}},
        {"method14/m14_v5.sit", "mixed.bin", 0, 0, 542, {}},
    };

    // Where a StuffIt 5 file's entry header starts.
    size_t v5_entry(const byte_vector& data, std::string_view name) {
        for (size_t pos = 0; pos + 48 <= data.size(); ++pos) {
            if (data[pos] != 0xa5 || data[pos + 1] != 0xa5 || data[pos + 2] != 0xa5 || data[pos + 3] != 0xa5) continue;
            const size_t length = size_t{data[pos + 30]} << 8 | data[pos + 31];
            if (pos + 48 + length > data.size()) continue;
            if (std::string_view(reinterpret_cast<const char*>(data.data()) + pos + 48, length) == name) return pos;
        }
        return 0;
    }

    // Where the fork's header keeps its compressed length, CRC-16 and method, in the
    // archive cut_data_fork builds.
    struct fork_fields {
        size_t complen;
        size_t crc;
        size_t method;
    };

    fork_fields fields_of(const byte_vector& source, const data_fork& fork) {
        if (fork.header) return {22 + 96, 22 + 102, 22 + 1};
        const size_t entry = v5_entry(source, fork.name);
        return {entry + 38, entry + 42, entry + 46};
    }

    // The fork's first `n` bytes in an archive. Classic: a one-member archive without the
    // resource fork, its header CRC fixed as The Unarchiver checks it. StuffIt 5: the
    // whole archive with the member's compressed length set to n.
    byte_vector cut_data_fork(const byte_vector& source, const data_fork& fork, size_t n) {
        if (!fork.header) {
            auto data = source;
            put_be(data, fields_of(source, fork).complen, n, 4);
            return data;
        }
        byte_vector data(source.begin(), source.begin() + 22);
        put_be(data, 4, 1, 2);
        data.insert(data.end(), source.begin() + static_cast<std::ptrdiff_t>(fork.header),
                    source.begin() + static_cast<std::ptrdiff_t>(fork.header + 112));
        data[22] = 0;
        put_be(data, 22 + 84, 0, 4);
        put_be(data, 22 + 92, 0, 4);
        put_be(data, 22 + 100, 0, 2);
        put_be(data, 22 + 96, n, 4);
        put_be(data, 22 + 110, eval_crc16_ibm(byte_span(data).subspan(22, 110)), 2);
        data.insert(data.end(), source.begin() + static_cast<std::ptrdiff_t>(fork.data),
                    source.begin() + static_cast<std::ptrdiff_t>(fork.data + n));
        put_be(data, 6, data.size(), 4);
        return data;
    }

    result_t<byte_vector> extract_named(const byte_vector& archive, std::string_view name) {
        auto opened = stuffit_archive::open(archive);
        if (!opened) return make_unexpected(opened.error());
        for (const auto& f : (*opened)->files()) {
            if (f.name == name) return (*opened)->extract(f);
        }
        return make_unexpected(error{error_code::FileNotInArchive, std::string(name)});
    }

    // Every cut of small forks; for large ones the first and last 40 and about 200 between.
    std::vector<size_t> cut_lengths(size_t length) {
        std::vector<size_t> lengths;
        const size_t step = length <= 2000 ? 1 : length / 200;
        for (size_t n = 0; n < length; ++n) {
            if (n % step == 0 || n < 40 || n + 40 >= length) lengths.push_back(n);
        }
        return lengths;
    }
}

TEST_CASE("StuffIt fails every cut of a fork that does not hold all of it, as The Unarchiver does") {
    for (const auto& fork : cut_forks) {
        const std::string archive = fork.archive;
        const std::string name = fork.name;
        CAPTURE(archive);
        CAPTURE(name);
        const auto source = ::test::read_file(::test::stuffit_dir() / fork.archive);
        const auto full = extract_named(cut_data_fork(source, fork, fork.length), fork.name);
        REQUIRE(full.has_value());
        const bool stored = cut_data_fork(source, fork, 0).at(fields_of(source, fork).method) == 0;
        std::vector<std::string> problems;
        for (size_t n : cut_lengths(fork.length)) {
            const auto result = extract_named(cut_data_fork(source, fork, n), fork.name);
            const bool whole = std::find(fork.whole_cuts.begin(), fork.whole_cuts.end(), n) != fork.whole_cuts.end();
            if (whole) {
                if (!result || *result != *full) problems.push_back(std::to_string(n) + " bytes: not the whole content");
                continue;
            }
            if (result) {
                problems.push_back(std::to_string(n) + " bytes: extracts " + std::to_string(result->size()) + " bytes");
                continue;
            }
            // A cut stream ends early; a stored fork's sizes no longer agree.
            const auto expected = stored && n > 0 ? error_code::CorruptData : error_code::InputBufferUnderflow;
            if (result.error().code() != expected) {
                problems.push_back(std::to_string(n) + " bytes: " + std::string(result.error().message()));
            }
        }
        CHECK_MESSAGE(problems.empty(), (std::to_string(problems.size()) + " problems; first: " +
                                         (problems.empty() ? "" : problems.front())));
    }
}

TEST_CASE("StuffIt checks each fork against the CRC-16 in its header") {
    for (const auto& fork : cut_forks) {
        const std::string archive = fork.archive;
        const std::string name = fork.name;
        CAPTURE(archive);
        CAPTURE(name);
        const auto source = ::test::read_file(::test::stuffit_dir() / fork.archive);
        auto data = cut_data_fork(source, fork, fork.length);
        REQUIRE(extract_named(data, fork.name).has_value());
        data[fields_of(source, fork).crc + 1] ^= 1;
        ::test::check_error(extract_named(data, fork.name), error_code::InvalidChecksum);
    }
    SUBCASE("A byte changed in a stored fork") {
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit");
        const auto text = extract_named(data, "Test Text");
        REQUIRE(text.has_value());
        CHECK(std::string(text->begin(), text->end()) == "Testing 123");
        data[564 + 4] ^= 0x20;
        ::test::check_error(extract_named(data, "Test Text"), error_code::InvalidChecksum,
                            ::test::checksum_mismatch("StuffIt fork CRC-16", eval_crc16_ibm(*text),
                                                      eval_crc16_ibm(byte_span(data).subspan(564, 11)), 4));
    }
    SUBCASE("Arsenic forks rely on their stream's CRC-32") {
        // StuffIt 5 stores 0 for them; The Unarchiver does not read it.
        auto data = ::test::read_file(::test::stuffit_dir() / "testfile.stuffit651_dlx.mac9.sit");
        const size_t crc_at = v5_entry(data, "testfile.PICT") + 42;
        REQUIRE(crc_at == 966 + 42);
        CHECK(data[crc_at] == 0);
        CHECK(data[crc_at + 1] == 0);
        put_be(data, crc_at, 0x32a9, 2);
        const auto pict = extract_named(data, "testfile.PICT");
        REQUIRE(pict.has_value());
        CHECK(eval_crc_32(*pict) == 0xca9b896e);
    }
}

TEST_CASE("StuffIt fails a fork that declares content but stores none") {
    // pangram.txt declares 900 bytes; its method byte is set to each method in turn.
    const auto lzw = ::test::read_file(::test::stuffit_dir() / "testfile_lzw.sit");
    const data_fork& pangram = cut_forks[2];
    REQUIRE(std::string_view(pangram.name) == "pangram.txt");
    auto with_method = [](byte_vector data, size_t at, u8 method) {
        data[at] = method;
        return sealed_classic(std::move(data));
    };
    const auto empty = cut_data_fork(lzw, pangram, 0);
    for (u8 method : std::initializer_list<u8>{0, 1, 2, 3, 5, 13, 14, 15}) {
        CAPTURE(static_cast<int>(method));
        ::test::check_error(extract_named(with_method(empty, 22 + 1, method), "pangram.txt"),
                            error_code::InputBufferUnderflow);
    }
    for (u8 method : std::initializer_list<u8>{6, 8, 9}) {
        CAPTURE(static_cast<int>(method));
        ::test::check_error(extract_named(with_method(empty, 22 + 1, method), "pangram.txt"),
                            error_code::UnsupportedCompression);
    }
    auto nothing = empty;
    put_be(nothing, 22 + 88, 0, 4);
    put_be(nothing, 22 + 102, 0, 2);
    seal_classic(nothing, 22);
    const auto extracted = extract_named(nothing, "pangram.txt");
    REQUIRE(extracted.has_value());
    CHECK(extracted->empty());

    const auto v5 = ::test::read_file(::test::stuffit_dir() / "test_m13.sit");
    const data_fork& hello = cut_forks[12];
    REQUIRE(std::string_view(hello.name) == "hello_m13.txt");
    const auto v5_empty = cut_data_fork(v5, hello, 0);
    for (u8 method : std::initializer_list<u8>{0, 13, 14, 15}) {
        CAPTURE(static_cast<int>(method));
        ::test::check_error(extract_named(with_method(v5_empty, fields_of(v5, hello).method, method), "hello_m13.txt"),
                            error_code::InputBufferUnderflow);
    }
}

TEST_CASE("StuffIt extracts a fork with any bit flipped as an error or its content") {
    for (const auto& fork : cut_forks) {
        if (fork.length > 400 || std::string_view(fork.archive) == "test_complex.sit") continue;
        const std::string archive = fork.archive;
        const std::string name = fork.name;
        CAPTURE(archive);
        CAPTURE(name);
        const auto source = ::test::read_file(::test::stuffit_dir() / fork.archive);
        const auto data = cut_data_fork(source, fork, fork.length);
        const auto full = extract_named(data, fork.name);
        REQUIRE(full.has_value());
        const size_t start = fork.header ? 22 + 112 : 0;
        std::vector<std::string> found;
        for (size_t bit = 0; start && bit < fork.length * 8; ++bit) {
            auto flipped = data;
            flipped[start + bit / 8] ^= static_cast<u8>(1u << (bit % 8));
            const auto result = extract_named(flipped, fork.name);
            if (result && *result != *full) found.push_back("bit " + std::to_string(bit));
        }
        CHECK_MESSAGE(found.empty(), (std::to_string(found.size()) + " flips extract other content; first: " +
                                      (found.empty() ? "" : found.front())));
    }
}

TEST_CASE("StuffIt RLE and Huffman forks decode the same from split input") {
    stuffit_rle_decompressor rle;
    check_fork_splits(rle, {"test_m1_m3.sit", "rle.txt", 134, 142, 474, 0xc5ae});
    stuffit_huffman_decompressor huffman;
    check_fork_splits(huffman, {"test_m1_m3.sit", "huffman.txt", 388, 324, 600, 0x81a4});
}

TEST_CASE("StuffIt RLE reports a stream cut inside an escape as truncated") {
    stuffit_rle_decompressor decoder;
    byte_vector output(8);
    const byte_vector cut{'A', 0x90};
    auto waiting = decoder.decompress_some(cut, output, false);
    REQUIRE(waiting.has_value());
    CHECK(waiting->status == decode_status::needs_more_input);
    CHECK(waiting->bytes_read == 2);
    CHECK(waiting->bytes_written == 1);
    ::test::check_error(decoder.decompress_some({}, output, true), error_code::InputBufferUnderflow);
    decoder.reset();
    ::test::check_error(decoder.decompress_some(cut, output, true), error_code::InputBufferUnderflow);
    decoder.reset();
    const byte_vector literal{'A', 0x90, 0x00};
    auto whole = decoder.decompress_some(literal, output, true);
    REQUIRE(whole.has_value());
    CHECK(whole->finished());
    CHECK(whole->bytes_written == 2);
    CHECK(output[1] == 0x90);
}

TEST_CASE("StuffIt RLE stops at the declared size before a further escape") {
    // A full output ends the stream, as The Unarchiver stops at the declared size: an
    // escape after it is not read, while one cut before the output is full still fails.
    SUBCASE("Decoder") {
        stuffit_rle_decompressor decoder;
        const byte_vector input{'A', 0x90};
        byte_vector exact(1);
        auto filled = decoder.decompress_some(input, exact, true);
        REQUIRE(filled.has_value());
        CHECK(filled->status == decode_status::needs_more_output);
        CHECK(filled->bytes_read == 1);
        CHECK(filled->bytes_written == 1);
        decoder.reset();
        byte_vector room(2);
        ::test::check_error(decoder.decompress_some(input, room, true), error_code::InputBufferUnderflow);
    }
    SUBCASE("A stray 0x90 after a fork's content") {
        // rle.txt's fork ends with an escaped 0x90; one more 0x90 follows it.
        const auto source = ::test::read_file(::test::stuffit_dir() / "test_m1_m3.sit");
        const data_fork& rle = cut_forks[10];
        REQUIRE(std::string_view(rle.name) == "rle.txt");
        const auto whole = extract_named(cut_data_fork(source, rle, rle.length), rle.name);
        REQUIRE(whole.has_value());
        auto padded = cut_data_fork(source, rle, rle.length);
        REQUIRE(padded.back() == 0x00);
        padded.push_back(0x90);
        put_be(padded, 22 + 96, rle.length + 1, 4);
        put_be(padded, 22 + 110, eval_crc16_ibm(byte_span(padded).subspan(22, 110)), 2);
        put_be(padded, 6, padded.size(), 4);
        const auto extracted = extract_named(padded, rle.name);
        REQUIRE(extracted.has_value());
        CHECK(*extracted == *whole);
    }
}

namespace {
    // Method 14 forks of the archives make_method14.py writes, and the content each holds
    // as unar -o - extracts it.
    struct m14_member {
        const char* archive;
        const char* name;
        size_t size;
        const char* md5;
    };

    const m14_member m14_members[] = {
        {"method14/m14_valid.sit", "text.txt", 6000, "f5d85c398e474e861eb65168a0b610ff"},
        {"method14/m14_valid.sit", "blocks.txt", 24033, "efedd2474b40e873c53b96781cfd07f3"},
        {"method14/m14_valid.sit", "lengths.bin", 219526, "da062479e69b376f92660184b1bfaaa3"},
        {"method14/m14_valid.sit", "distances.bin", 268450, "9b28a80ceacedca6d0accccee5e6fddf"},
        {"method14/m14_valid.sit", "tables.bin", 188553, "34bc14e966b238240f9f8ab03fd2e51a"},
        {"method14/m14_far.sit", "near.bin", 1202910, "f745d924d09d723ad894755fa46fcd0d"},
        // Distances past 262144: The Unarchiver reads them modulo 2^18 and fails the
        // CRC-16; this is the output of the full window, which the CRC-16 confirms.
        {"method14/m14_far.sit", "far.bin", 1060537, "bf04ad82ecf944dd01206ab49d6c4e26"},
        // In 1, 2 and 3 blocks, matches reaching into earlier ones.
        {"method14/m14_three.sit", "one.txt", 60, "96563fe5dc341c0f3036f6887c02bacb"},
        {"method14/m14_three.sit", "two.txt", 400, "f8f43ef97afc9ec458c2dff0221a929e"},
        {"method14/m14_three.sit", "three.txt", 1200, "04d187d1315e9ef95c2530473c8a3dcf"},
        // A StuffIt 5 archive, in 4 and 3 blocks.
        {"method14/m14_v5.sit", "notes.txt", 5000, "a3ea380b870b5f9de1d49ee21ad1b755"},
        {"method14/m14_v5.sit", "mixed.bin", 20201, "039857262431d5ee04137d4a3a2858ca"},
    };
}

TEST_CASE("StuffIt extracts method 14 forks") {
    for (const auto& m : m14_members) {
        const std::string label = std::string(m.archive) + ": " + m.name;
        CAPTURE(label);
        const auto result = extract_named(::test::read_file(::test::stuffit_dir() / m.archive), m.name);
        CHECK(result.has_value());
        if (!result) continue;
        CHECK(result->size() == m.size);
        CHECK(md5_hex(result->data(), result->size()) == m.md5);
    }
}

TEST_CASE("StuffIt fails method 14 forks whose stream breaks its rules") {
    // make_method14.py describes each member; the header's CRC-16 is that of the content
    // the stream was meant to give.
    const struct {
        const char* name;
        error_code code;
    } rows[] = {
        {"cut.bin", error_code::InputBufferUnderflow},
        {"repeat_first.bin", error_code::CorruptData},
        {"long_code.bin", error_code::CorruptData},
        {"oversubscribed.bin", error_code::CorruptData},
        {"no_code.bin", error_code::CorruptData},
        {"empty_table.bin", error_code::CorruptData},
        {"block_end.bin", error_code::CorruptData},
        {"fork_end.bin", error_code::CorruptData},
        {"short.bin", error_code::InputBufferUnderflow},
    };
    const auto data = ::test::read_file(::test::stuffit_dir() / "method14" / "m14_errors.sit");
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        const auto result = extract_named(data, r.name);
        ::test::check_error(result, r.code);
        if (!result) CHECK(std::string(result.error().message()).find("method 14") != std::string::npos);
    }
}

TEST_CASE("StuffIt fails or extracts a method 14 fork with any bit flipped only as its CRC-16 allows") {
    // The stream has no check of its own: the header's CRC-16 catches what a flip
    // changes, unless other bytes of the declared size share that CRC-16, which the
    // format cannot tell apart; streams exist where a flip gives such bytes. So a flip
    // that extracts must give bytes of the declared size with the stored CRC-16, and
    // other bytes than the content are reported, not failed. Flips in what no reader
    // interprets (the packed-size field, header bit 7, padding) extract the content.
    // The fixtures are pinned (committed bytes, not regenerated here), so which flips
    // extract does not vary between runs. Every bit of text.txt, every 13th of
    // blocks.txt, which has meta tables.
    const auto source = ::test::read_file(::test::stuffit_dir() / "method14" / "m14_valid.sit");
    for (const auto& fork : cut_forks) {
        const std::string name = fork.name;
        if (name != "text.txt" && name != "blocks.txt") continue;
        CAPTURE(name);
        const size_t step = name == "text.txt" ? 1 : 13;
        const size_t length = fork.length;
        const auto archive = cut_data_fork(source, fork, length);
        const auto whole = extract_named(archive, fork.name);
        REQUIRE(whole.has_value());
        const u16 stored = read_u16_be(archive.data() + 22 + 102);
        REQUIRE(eval_crc16_ibm(*whole) == stored);
        std::vector<std::string> unchecked, collisions;
        size_t extracted = 0;
        for (size_t bit = 0; bit < 8 * length; bit += step) {
            auto flipped = archive;
            flipped[22 + 112 + bit / 8] ^= static_cast<u8>(1u << (bit % 8));
            const auto result = extract_named(flipped, fork.name);
            if (!result) continue;
            ++extracted;
            if (result->size() != whole->size() || eval_crc16_ibm(*result) != stored) {
                unchecked.push_back(std::to_string(bit));
            } else if (*result != *whole) {
                collisions.push_back(std::to_string(bit));
            }
        }
        CHECK_MESSAGE(unchecked.empty(), (std::to_string(unchecked.size()) +
                                          " flips extract bytes the CRC-16 or size rules out; first bit " +
                                          (unchecked.empty() ? "" : unchecked.front())));
        if (!collisions.empty()) {
            MESSAGE(collisions.size() << " flips give other bytes with the same CRC-16; first bit " << collisions.front());
        }
        // Most flips fail; the packed-size field alone accounts for 32 that do not.
        CHECK(extracted >= 32 / step);
        CHECK(extracted < 2 * length / step);
    }
}

namespace {
    // A fork of a classic archive's member: its stream, declared size and CRC-16.
    struct m14_fork {
        byte_vector stream;
        size_t size = 0;
        u16 crc = 0;
    };

    m14_fork classic_fork_of(const byte_vector& archive, std::string_view name, bool resource = false) {
        for (size_t header : classic_headers(archive)) {
            const auto* h = archive.data() + header;
            if (std::string_view(reinterpret_cast<const char*>(h) + 3, h[2]) != name) continue;
            const size_t rsrc_packed = read_u32_be(h + 92);
            const size_t start = header + 112 + (resource ? 0 : rsrc_packed);
            const size_t packed = resource ? rsrc_packed : read_u32_be(h + 96);
            m14_fork fork;
            fork.stream.assign(archive.begin() + static_cast<std::ptrdiff_t>(start),
                               archive.begin() + static_cast<std::ptrdiff_t>(start + packed));
            fork.size = read_u32_be(h + (resource ? 84 : 88));
            fork.crc = read_u16_be(h + (resource ? 100 : 102));
            return fork;
        }
        FAIL("no member " << name);
        return {};
    }

    // A StuffIt 5 file's data fork, where it has no resource fork: after the entry's
    // header, 2 bytes of fork flags and 34 of Finder information.
    m14_fork v5_fork_of(const byte_vector& archive, std::string_view name) {
        const size_t entry = v5_entry(archive, name);
        REQUIRE(entry != 0);
        const size_t header = read_u16_be(archive.data() + entry + 6);
        REQUIRE((read_u16_be(archive.data() + entry + header) & 1) == 0);
        const size_t start = entry + header + 36;
        m14_fork fork;
        fork.stream.assign(archive.begin() + static_cast<std::ptrdiff_t>(start),
                           archive.begin() + static_cast<std::ptrdiff_t>(start + read_u32_be(archive.data() + entry + 38)));
        fork.size = read_u32_be(archive.data() + entry + 34);
        fork.crc = read_u16_be(archive.data() + entry + 42);
        return fork;
    }

    m14_fork m14_fork_of(const char* archive, std::string_view name, bool resource = false) {
        const auto data = ::test::read_file(::test::stuffit_dir() / archive);
        if (data.size() >= 8 && std::memcmp(data.data(), "StuffIt ", 8) == 0) {
            REQUIRE_FALSE(resource);
            return v5_fork_of(data, name);
        }
        return classic_fork_of(data, name, resource);
    }

    crate::test::stream_outcome decode_m14(byte_span stream, size_t size, const crate::test::chunk_schedule& schedule = {}) {
        stuffit_method14_decompressor decoder;
        decoder.set_expected_output_size(size);
        return crate::test::stream_decode(decoder, stream, schedule, {size});
    }

    // Runs that split the stream in two, at every byte of a short one and at fewer places
    // of a longer one or one with more output, then pieces of 1 to 7 bytes with as much
    // output room, and random pieces of input and output.
    std::vector<crate::test::chunk_schedule> m14_schedules(size_t length, size_t size) {
        std::vector<crate::test::chunk_schedule> schedules;
        const size_t step = std::max({size_t{1}, length / 1500, length * size / 40'000'000});
        for (size_t split = 1; split < length; split += step) {
            schedules.push_back(crate::test::two_part_chunks(split, length, size));
        }
        for (size_t n : {1u, 2u, 3u, 5u, 7u}) {
            schedules.push_back(crate::test::two_part_chunks(n, n, n));
            schedules.push_back(crate::test::minstd_chunks(static_cast<unsigned>(n), n, 29, 17));
        }
        return schedules;
    }

    // An error's code and message, or "done".
    std::string m14_end(const crate::test::stream_outcome& r) {
        return r.finished ? "done" : r.error.substr(0, r.error.find(" ("));
    }

    // One block of `count` bytes 'A' whose literal table's values pass through `depth`
    // meta tables, each a code of four 2-bit lengths.
    byte_vector m14_nested(size_t depth, size_t count) {
        bit_writer w;
        auto align = [&] {
            while (w.used % 8) w.bit(0);
        };
        w.low_first(1, 16);
        w.low_first(0, 32);
        w.low_first(count, 32);
        // Headers, outermost first: the literal table (zero flag, width 2, offset 1, meta),
        // meta tables of width 2 and offset 1, and the innermost, direct with offset 2,
        // whose four values 0 give lengths 2, 2, 2, 2: codes 3=00 2=01 0=10 1=11.
        w.low_first(0x41, 8);
        for (size_t i = 1; i < depth; ++i) w.low_first(0x40, 8);
        w.low_first(0x08, 8);
        w.low_first(0, 8);
        // Each meta table above codes its four lengths 2 (value 1) as 11.
        for (size_t i = 1; i < depth; ++i) w.low_first(0xff, 8);
        // The literal table: 65 zeros, 'A' of length 1, zeros to the end, through the
        // meta code: value 0 length 1, 1 length 2, 2 no code, 3 repeat.
        constexpr unsigned codes[4] = {0b10, 0b11, 0b01, 0b00};
        auto value = [&](unsigned v) { w.high_first(codes[v], 2); };
        value(2);
        for (int i = 0; i < 10; ++i) value(3), value(3);
        value(3), value(1);
        value(0);
        value(2);
        for (int i = 0; i < 41; ++i) value(3), value(3);
        align();
        // An empty distance table: direct, zero flag, width 2.
        w.low_first(0x01, 8);
        w.low_first(2, 2);
        for (int i = 0; i < 13; ++i) w.low_first(3, 2), w.low_first(3, 2);
        align();
        for (size_t i = 0; i < count; ++i) w.bit(0);
        align();
        return w.bytes;
    }
}

TEST_CASE("StuffIt method 14 hands out codes in the order of its quicksort") {
    const struct {
        std::vector<u8> lengths;
        std::vector<u16> order;
    } rows[] = {
        {{2, 2, 2, 2}, {3, 2, 0, 1}},
        {{1, 1}, {1, 0}},
        {{3, 3, 3, 3, 3, 3, 3, 3}, {5, 6, 4, 7, 0, 1, 3, 2}},
        {std::vector<u8>(16, 4), {11, 10, 12, 9, 8, 15, 13, 14, 0, 2, 3, 1, 7, 6, 4, 5}},
        {{0, 2, 1, 3, 0, 3}, {4, 0, 2, 1, 5, 3}},
        {{3, 0, 2, 3, 2, 3, 0, 3, 0}, {8, 6, 1, 4, 2, 7, 0, 3, 5}},
        {{2, 3, 3, 2, 3, 3, 0, 0}, {7, 6, 3, 0, 1, 2, 4, 5}},
        {{0, 4, 4, 3, 0, 2, 4, 4, 0, 3, 2, 0}, {8, 4, 11, 0, 5, 10, 9, 3, 1, 6, 2, 7}},
        {{1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 2}, {6, 7, 5, 8, 9, 1, 2, 4, 3, 0, 11, 10}},
        {{6, 7, 6, 6, 7, 6, 6, 7, 6, 7, 7, 6, 7, 6, 6, 7, 7, 6, 7, 6, 6, 6, 7, 6, 7, 6, 6, 6, 6, 6, 6, 6, 6, 6, 6,
          6, 6, 6, 6, 6, 6, 6, 6, 6, 6, 7, 6, 7, 7, 7, 6, 6, 6, 6, 6, 6, 7, 6, 6, 6, 7, 6, 7, 6, 6, 6, 7, 6, 7, 7,
          6, 6, 7, 6, 6},
         {43, 42, 44, 41, 40, 51, 46, 50, 52, 34, 35, 33, 39, 38, 36, 37, 32, 67, 70, 65, 64, 74, 71, 73, 53,
          55, 57, 54, 63, 61, 58, 59, 0,  13, 14, 11, 19, 17, 20, 2,  3,  8,  6,  5,  31, 25, 27, 29, 23, 28,
          26, 21, 30, 7,  66, 62, 1,  72, 68, 69, 4,  45, 18, 49, 22, 16, 47, 48, 9,  10, 12, 60, 15, 24, 56}},
    };
    for (const auto& r : rows) {
        CAPTURE(r.lengths.size());
        CHECK(stuffit14::code_order(r.lengths) == r.order);
    }
    // 308 entries: the coded symbols' order among the rest.
    auto coded = [](std::vector<u8> lengths) {
        std::vector<u16> order;
        for (const u16 s : stuffit14::code_order(lengths)) {
            if (lengths[s]) order.push_back(s);
        }
        return order;
    };
    std::vector<u8> two(308), four(308);
    two[65] = two[66] = 1;
    for (size_t s = 65; s <= 68; ++s) four[s] = 2;
    CHECK(coded(two) == std::vector<u16>{66, 65});
    CHECK(coded(four) == std::vector<u16>{68, 67, 65, 66});
}

TEST_CASE("StuffIt method 14 accepts incomplete codes and refuses lengths above 32 or over-subscribed") {
    stuffit_method14_decompressor::code code;
    std::vector<u8> lengths(308);
    CHECK(code.build(lengths));
    CHECK(code.max_length() == 0);
    lengths[7] = 32;
    CHECK(code.build(lengths));
    CHECK(code.max_length() == 32);
    lengths[7] = 33;
    CHECK_FALSE(code.build(lengths));
    lengths[7] = 1;
    lengths[8] = 1;
    CHECK(code.build(lengths));
    lengths[9] = 1;
    CHECK_FALSE(code.build(lengths));
    // 1/2 + 1/4 + ... + 2^-31 + 2 * 2^-32 fills the code space; one more code does not fit.
    std::vector<u8> full(33);
    for (u8 n = 1; n <= 31; ++n) full[n - 1] = n;
    full[31] = full[32] = 32;
    CHECK(code.build(full));
    full.push_back(32);
    CHECK_FALSE(code.build(full));
}

TEST_CASE("StuffIt method 14 decodes both forks of a member") {
    const auto archive = ::test::read_file(::test::stuffit_dir() / "method14" / "m14_valid.sit");
    for (const bool resource : {false, true}) {
        CAPTURE(resource);
        const auto fork = classic_fork_of(archive, "text.txt", resource);
        CHECK(fork.size == (resource ? 1500u : 6000u));
        const auto r = decode_m14(fork.stream, fork.size);
        REQUIRE(r.finished);
        CHECK(md5_hex(r.output.data(), r.output.size()) ==
              (resource ? "152eb8155e58d11bf1c4c7fc8388a43e" : "f5d85c398e474e861eb65168a0b610ff"));
        CHECK(eval_crc16_ibm(r.output) == fork.crc);
    }
}

TEST_CASE("StuffIt method 14 decodes the same from split input") {
    for (const auto& m : m14_members) {
        const std::string label = std::string(m.archive) + ": " + m.name;
        CAPTURE(label);
        const auto fork = m14_fork_of(m.archive, m.name);
        const auto whole = decode_m14(fork.stream, fork.size);
        REQUIRE(whole.finished);
        REQUIRE(md5_hex(whole.output.data(), whole.output.size()) == m.md5);
        const bool large = fork.size > 300000;
        std::vector<std::string> failures;
        auto schedules = large ? std::vector<crate::test::chunk_schedule>{crate::test::two_part_chunks(fork.stream.size() / 2, fork.stream.size()),
                                                                          crate::test::fixed_chunks(7, 4096),
                                                                          crate::test::minstd_chunks(3, 3, 29, 17)}
                               : m14_schedules(fork.stream.size(), fork.size);
        for (const auto& schedule : schedules) {
            const auto r = decode_m14(fork.stream, fork.size, schedule);
            const auto problem = crate::test::stream_failure(r, whole.consumed, whole.output);
            if (!problem.empty()) failures.push_back(schedule.name + ": " + problem);
        }
        CHECK_MESSAGE(failures.empty(), crate::test::summarize_failures(failures, schedules.size()));
    }
    SUBCASE("the resource fork") {
        const auto fork = m14_fork_of("method14/m14_valid.sit", "text.txt", true);
        const auto whole = decode_m14(fork.stream, fork.size);
        REQUIRE(whole.finished);
        stuffit_method14_decompressor decoder;
        crate::test::check_splits(decoder, fork.stream, whole.output, fork.stream.size() - whole.consumed);
    }
}

TEST_CASE("StuffIt method 14 fails the same way from split input") {
    const auto archive = ::test::read_file(::test::stuffit_dir() / "method14" / "m14_errors.sit");
    const struct {
        const char* name;
        const char* end;
    } rows[] = {
        {"cut.bin", "Decompression error: Unexpected end of StuffIt method 14 data"},
        {"repeat_first.bin", "Decompression error: StuffIt method 14 table starts with a repeat"},
        {"long_code.bin", "Decompression error: StuffIt method 14 literal/length table has invalid code lengths"},
        {"oversubscribed.bin", "Decompression error: StuffIt method 14 literal/length table has invalid code lengths"},
        {"no_code.bin", "Decompression error: StuffIt method 14 input holds a bit pattern that is no code"},
        {"empty_table.bin", "Decompression error: StuffIt method 14 needs a symbol from a table with no codes"},
        {"block_end.bin", "Decompression error: StuffIt method 14 match runs past the end of its block"},
        {"fork_end.bin", "Decompression error: StuffIt method 14 match runs past the fork's declared size"},
        {"short.bin", "Decompression error: StuffIt method 14 data ends before the fork's declared size"},
    };
    for (const auto& row : rows) {
        const std::string name = row.name;
        CAPTURE(name);
        const auto fork = classic_fork_of(archive, row.name);
        CHECK(m14_end(decode_m14(fork.stream, fork.size)) == row.end);
        std::vector<std::string> other;
        const auto schedules = m14_schedules(fork.stream.size(), fork.size);
        for (const auto& schedule : schedules) {
            const auto end = m14_end(decode_m14(fork.stream, fork.size, schedule));
            if (end != row.end) other.push_back(schedule.name + ": " + end);
        }
        CHECK_MESSAGE(other.empty(), crate::test::summarize_failures(other, schedules.size()));
        // No byte of a rejected match is written.
        const auto r = decode_m14(fork.stream, fork.size, crate::test::fixed_chunks(fork.stream.size(), 1));
        if (name == "block_end.bin") CHECK(r.output.size() == 201);
        if (name == "fork_end.bin") CHECK(r.output.size() == 411);
    }
}

TEST_CASE("StuffIt method 14 reports a stream cut anywhere as truncated") {
    // Every one of these streams needs its last byte. Every cut of the shorter ones,
    // about 1500 of blocks.txt.
    for (const char* name : {"text.txt", "lengths.bin", "blocks.txt"}) {
        CAPTURE(name);
        const auto fork = m14_fork_of("method14/m14_valid.sit", name);
        std::vector<std::string> other;
        const size_t step = std::max<size_t>(1, fork.stream.size() / 1500);
        for (size_t n = 0; n < fork.stream.size(); n += step) {
            const auto cut = byte_span(fork.stream).first(n);
            for (const auto& schedule : {crate::test::chunk_schedule{}, crate::test::fixed_chunks(5, 64)}) {
                const auto end = m14_end(decode_m14(cut, fork.size, schedule));
                if (end != "Decompression error: Unexpected end of StuffIt method 14 data") {
                    other.push_back(std::to_string(n) + " bytes, " + schedule.name + ": " + end);
                }
            }
        }
        CHECK_MESSAGE(other.empty(), crate::test::summarize_failures(other, 2 * fork.stream.size() / step));
    }
}

TEST_CASE("StuffIt method 14 nests meta tables to its limit without recursion") {
    constexpr size_t limit = stuffit_method14_decompressor::MAX_META_DEPTH;
    for (const size_t depth : {size_t{1}, size_t{3}, size_t{300000}, limit}) {
        CAPTURE(depth);
        const auto stream = m14_nested(depth, 20);
        std::vector<crate::test::chunk_schedule> schedules = {crate::test::chunk_schedule{},
                                                              crate::test::two_part_chunks(stream.size() / 2, stream.size())};
        if (depth < 1000) schedules.push_back(crate::test::fixed_chunks(1, 3));
        for (const auto& schedule : schedules) {
            const auto r = decode_m14(stream, 20, schedule);
            CHECK_MESSAGE(r.finished, r.describe());
            CHECK(r.output == byte_vector(20, 'A'));
        }
    }
    const auto deeper = m14_nested(limit + 1, 20);
    CHECK(m14_end(decode_m14(deeper, 20)) ==
          "Decompression error: StuffIt method 14 meta tables nest more than 1048576 levels deep");
}

TEST_CASE("StuffIt method 14 needs the declared size and reports each call's output") {
    const auto fork = m14_fork_of("method14/m14_valid.sit", "text.txt");
    byte_vector output(fork.size);
    SUBCASE("no size") {
        stuffit_method14_decompressor decoder;
        auto r = decoder.decompress_some(fork.stream, output, true);
        ::test::check_error(r, error_code::InvalidParameter);
    }
    SUBCASE("size 0 reads nothing") {
        stuffit_method14_decompressor decoder;
        decoder.set_expected_output_size(0);
        auto r = decoder.decompress_some(fork.stream, output, true);
        REQUIRE(r);
        CHECK(r->finished());
        CHECK(r->bytes_read == 0);
        CHECK(r->bytes_written == 0);
    }
    SUBCASE("progress") {
        stuffit_method14_decompressor decoder;
        std::vector<size_t> reported;
        decoder.set_progress_callback([&](size_t written, size_t) { reported.push_back(written); });
        decoder.set_expected_output_size(fork.size);
        size_t read = 0, written = 0;
        std::vector<size_t> calls;
        for (;;) {
            const size_t n = std::min<size_t>(100, fork.stream.size() - read);
            auto r = decoder.decompress_some(byte_span(fork.stream).subspan(read, n),
                                             mutable_byte_span(output).subspan(written, std::min<size_t>(700, fork.size - written)),
                                             read + n == fork.stream.size());
            REQUIRE(r);
            read += r->bytes_read;
            written += r->bytes_written;
            if (r->bytes_written) calls.push_back(r->bytes_written);
            if (r->finished()) break;
        }
        CHECK(written == fork.size);
        CHECK(reported == calls);
        CHECK(md5_hex(output.data(), output.size()) == "f5d85c398e474e861eb65168a0b610ff");
    }
}

namespace {
    // A file's listed name and kind, and its content's size and CRC-32 (0 for folders).
    struct listed_entry {
        std::string name;
        bool folder;
        size_t size = 0;
        u32 crc = 0;
    };

    u32 crc_of(std::string_view text) {
        return eval_crc_32(byte_span(reinterpret_cast<const u8*>(text.data()), text.size()));
    }

    // A file holding `text`.
    listed_entry text_file(std::string name, std::string_view text) {
        return {std::move(name), false, text.size(), crc_of(text)};
    }

    // Checks the archive's listing, in order, and each file's extracted content.
    void check_listing(const byte_vector& data, const std::vector<listed_entry>& expected) {
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive.has_value());
        std::string listed, wanted;
        for (const auto& f : (*archive)->files()) listed += f.name + (f.is_directory ? "/\n" : "\n");
        for (const auto& e : expected) wanted += e.name + (e.folder ? "/\n" : "\n");
        REQUIRE(listed == wanted);
        for (size_t i = 0; i < expected.size(); ++i) {
            const auto& f = (*archive)->files()[i];
            CAPTURE(f.name);
            // A folder lists no size of its own, as lsar shows it.
            CHECK(f.uncompressed_size == expected[i].size);
            if (expected[i].folder) CHECK(f.compressed_size == 0);
            auto content = (*archive)->extract(f);
            REQUIRE(content.has_value());
            CHECK(content->size() == expected[i].size);
            if (!expected[i].folder) CHECK(eval_crc_32(*content) == expected[i].crc);
        }
    }

    // StuffIt 5 archives laid out as StuffIt writes them: each entry's 48-byte header and
    // name, a 36-byte block, then a file's data fork. An entry keeps its next sibling at 22
    // and its folder at 26; a folder its first entry at 34 and its entry count at 46.
    struct v5_archive {
        byte_vector data;
        std::vector<size_t> headers;

        v5_archive() : data(100) {
            constexpr std::string_view text =
                "StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n\x1a";
            std::memcpy(data.data(), text.data(), text.size());
            data[82] = 5;
            data[83] = 0x10;
        }

        size_t entry(std::string_view name, size_t parent, u8 flags, u32 mtime) {
            const size_t pos = data.size();
            const size_t header = 48 + name.size();
            data.resize(pos + header + 36);
            std::memset(data.data() + pos, 0xa5, 4);
            data[pos + 4] = 1;
            put_be(data, pos + 6, header, 2);
            data[pos + 9] = flags;
            put_be(data, pos + 10, mtime, 4);
            put_be(data, pos + 14, mtime, 4);
            put_be(data, pos + 26, parent, 4);
            put_be(data, pos + 30, name.size(), 2);
            std::memcpy(data.data() + pos + 48, name.data(), name.size());
            headers.push_back(pos);
            return pos;
        }

        size_t file(std::string_view name, std::string_view content, size_t parent = 0, u32 mtime = 0) {
            const size_t pos = entry(name, parent, 0, mtime);
            const byte_span bytes(reinterpret_cast<const u8*>(content.data()), content.size());
            put_be(data, pos + 34, content.size(), 4);
            put_be(data, pos + 38, content.size(), 4);
            put_be(data, pos + 42, eval_crc16_ibm(bytes), 2);
            data.insert(data.end(), bytes.begin(), bytes.end());
            return pos;
        }

        size_t folder(std::string_view name, size_t parent = 0, u32 mtime = 0) {
            return entry(name, parent, 0x40, mtime);
        }

        void children(size_t folder, size_t first, size_t count) {
            put_be(data, folder + 34, first, 4);
            put_be(data, folder + 46, count, 2);
        }

        void chain(const std::vector<size_t>& entries) {
            for (size_t i = 0; i + 1 < entries.size(); ++i) put_be(data, entries[i] + 22, entries[i + 1], 4);
        }

        // The 48-byte entry StuffIt writes after a folder's entries: a folder with no name
        // whose first entry is 0xffffffff.
        size_t end_marker(size_t parent) {
            const size_t pos = entry("", parent, 0x40, 0);
            data.resize(pos + 48);
            put_be(data, pos + 34, 0xffffffff, 4);
            return pos;
        }

        // Writes the header CRC-16s too, where the headers are in the archive.
        byte_vector done(size_t first, size_t count) {
            put_be(data, 84, data.size(), 4);
            put_be(data, 92, count, 2);
            put_be(data, 94, first, 4);
            for (size_t entry : headers) seal_v5_entry(data, entry);
            seal_v5_archive(data);
            return data;
        }
    };

    // Folders d0/d1/... `depth` deep, holding leaf.txt.
    byte_vector nested_folders(size_t depth) {
        v5_archive a;
        std::vector<size_t> folders;
        for (size_t i = 0; i < depth; ++i) {
            folders.push_back(a.folder("d" + std::to_string(i), folders.empty() ? 0 : folders.back()));
        }
        const size_t leaf = a.file("leaf.txt", "leaf", folders.back());
        for (size_t i = 0; i + 1 < depth; ++i) a.children(folders[i], folders[i + 1], 1);
        a.children(folders.back(), leaf, 1);
        return a.done(folders.front(), 1);
    }
}

TEST_CASE("StuffIt lists each folder's entries after the folder, as lsar does") {
    SUBCASE("StuffIt 5") {
        // Names, sizes and CRC-32s as lsar lists and unar extracts them; lsar also lists
        // App.rsrc's resource fork, which this reader does not extract.
        const auto data = ::test::read_file(::test::stuffit_dir() / "test_complex.sit");
        check_listing(data, {
            {"README.txt", false, 89, 0x713da561},
            {"config.json", false, 34, 0x3da01f7c},
            {"Documents", true},
            {"Documents/letter.txt", false, 59, 0x25720e3b},
            {"Documents/report.txt", false, 63, 0x02d28b2f},
            {"Documents/Archive", true},
            {"Documents/Archive/old.txt", false, 30, 0x67428d02},
            {"Images", true},
            {"Images/photo.jpg", false, 4, 0x4ff5a26f},
            {"App.rsrc", false, 26, 0x5ec8acbf},
        });
    }
    SUBCASE("Classic folders whose headers hold the totals of their contents") {
        // make_folders.py; lsar -t passes every file and unar extracts these contents.
        const auto data = ::test::read_file(::test::stuffit_dir() / "test_folders.sit");
        check_listing(data, {
            {"Docs", true},
            text_file("Docs/a.txt", "Docs/a.txt: in the first folder\n"),
            {"Docs/Old", true},
            text_file("Docs/Old/b.txt", "Docs/Old/b.txt: one folder deeper\n"),
            text_file("c.txt", "c.txt: back at the root\n"),
        });
    }
}

TEST_CASE("StuffIt 5 folder entries stay inside the extraction directory") {
    // Mac names may hold '/' and ':'; folder names may climb, be absolute or empty.
    v5_archive a;
    const size_t up = a.folder("../up");
    const size_t slash = a.file("a/b.txt", ".._up/a_b.txt", up);
    const size_t colon = a.file("c:d.txt", ".._up/c_d.txt", up);
    const size_t empty = a.folder("", up);
    const size_t absolute = a.file("/abs.txt", ".._up/_/_abs.txt", empty);
    const size_t parent = a.folder("..", empty);
    const size_t climb = a.file("..\\..\\e.txt", ".._up/_/_../.._.._e.txt", parent);
    const size_t drive = a.file("C:root.txt", "C_root.txt");
    a.chain({up, drive});
    a.chain({slash, colon, empty});
    a.chain({absolute, parent});
    a.children(up, slash, 3);
    a.children(empty, absolute, 2);
    a.children(parent, climb, 1);
    auto archive = stuffit_archive::open(a.done(up, 2));
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, {".._up", ".._up/a_b.txt", ".._up/c_d.txt", ".._up/_", ".._up/_/_abs.txt",
                                             ".._up/_/_..", ".._up/_/_../.._.._e.txt", "C_root.txt"});
}

TEST_CASE("StuffIt 5 fails entry chains that come back to an entry") {
    SUBCASE("A folder whose first entry is itself") {
        v5_archive a;
        const size_t loop = a.folder("loop");
        a.file("x.txt", "x", loop);
        a.children(loop, loop, 1);
        ::test::check_error(stuffit_archive::open(a.done(loop, 1)), error_code::CorruptData);
    }
    SUBCASE("A folder whose entries link back to their first") {
        v5_archive a;
        const size_t loop = a.folder("loop");
        const size_t x = a.file("x.txt", "x", loop);
        const size_t y = a.file("y.txt", "y", loop);
        a.children(loop, x, 5);
        a.chain({x, y, x});
        ::test::check_error(stuffit_archive::open(a.done(loop, 1)), error_code::CorruptData);
    }
    SUBCASE("A folder inside a folder whose first entry is the outer folder") {
        v5_archive a;
        const size_t outer = a.folder("outer");
        const size_t inner = a.folder("inner", outer);
        a.children(outer, inner, 1);
        a.children(inner, outer, 1);
        ::test::check_error(stuffit_archive::open(a.done(outer, 1)), error_code::CorruptData);
    }
    SUBCASE("Root entries that link back") {
        v5_archive a;
        const size_t x = a.file("x.txt", "x");
        const size_t y = a.file("y.txt", "y");
        a.chain({x, y, x});
        ::test::check_error(stuffit_archive::open(a.done(x, 3)), error_code::CorruptData);
    }
}

TEST_CASE("StuffIt 5 lists folders nested 32 deep and fails deeper ones") {
    const auto deepest = nested_folders(32);
    auto archive = stuffit_archive::open(deepest);
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 33);
    std::string path;
    for (size_t i = 0; i < 32; ++i) {
        path += (i ? "/d" : "d") + std::to_string(i);
        CHECK(files[i].name == path);
        CHECK(files[i].is_directory);
    }
    CHECK(files[32].name == path + "/leaf.txt");
    auto leaf = (*archive)->extract(files[32]);
    REQUIRE(leaf.has_value());
    CHECK(std::string(leaf->begin(), leaf->end()) == "leaf");
    ::test::check_error(stuffit_archive::open(nested_folders(33)), error_code::CorruptData);
}

TEST_CASE("StuffIt 5 fails a listing that needs an entry it cannot read") {
    // Every entry the counts call for must be there; a listing never stops short.
    SUBCASE("A count past the folder's entries") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x", dir);
        a.children(dir, x, 1000);
        ::test::check_error(stuffit_archive::open(a.done(dir, 1)), error_code::CorruptData);
    }
    SUBCASE("A count past the root entries") {
        v5_archive a;
        const size_t x = a.file("x.txt", "x");
        ::test::check_error(stuffit_archive::open(a.done(x, 2)), error_code::CorruptData);
    }
    SUBCASE("A first entry past the archive") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x");
        a.children(dir, 100000, 1);
        a.chain({dir, x});
        ::test::check_error(stuffit_archive::open(a.done(dir, 2)), error_code::TruncatedArchive);
    }
    SUBCASE("A folder whose entries go on past its count") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x", dir);
        const size_t y = a.file("y.txt", "y", dir);
        a.children(dir, x, 1);
        a.chain({x, y});
        ::test::check_error(stuffit_archive::open(a.done(dir, 1)), error_code::CorruptData);
    }
    SUBCASE("Every cut of test_complex.sit") {
        // A cut archive fails as truncated, or lists every entry when it cuts only file data.
        const auto data = ::test::read_file(::test::stuffit_dir() / "test_complex.sit");
        auto whole = stuffit_archive::open(data);
        REQUIRE(whole.has_value());
        const auto names = ::test::listed_names(**whole);
        std::vector<std::string> bad;
        size_t complete = 0;
        for (size_t n = 8; n < data.size(); ++n) {
            auto opened = stuffit_archive::open(byte_span(data).first(n));
            if (opened && ::test::listed_names(**opened) == names) {
                ++complete;
            } else if (opened || opened.error().code() != error_code::TruncatedArchive) {
                bad.push_back(std::to_string(n) + (opened ? ": lists other names" : ": " + std::string(opened.error().message())));
            }
        }
        CHECK_MESSAGE(bad.empty(), (std::to_string(bad.size()) + " cuts; first: " + (bad.empty() ? "" : bad.front())));
        // App.rsrc's two forks, 37 and 23 bytes, come last, after every header.
        CHECK(complete == 60);
    }
}

TEST_CASE("StuffIt 5 lists the end markers StuffIt writes after a folder's entries") {
    // As in Microsoft-Excel_13-4.0.sit: each folder's chain ends with a 48-byte folder
    // entry whose first entry is 0xffffffff, which is not listed or counted.
    v5_archive a;
    const size_t dir = a.folder("dir");
    const size_t x = a.file("x.txt", "x", dir);
    const size_t mark = a.end_marker(dir);
    const size_t empty = a.folder("empty");
    const size_t empty_mark = a.end_marker(empty);
    const size_t after = a.file("after.txt", "after");
    a.children(dir, x, 1);
    a.chain({x, mark});
    a.children(empty, empty_mark, 0);
    a.chain({dir, empty, after});
    check_listing(a.done(dir, 3), {{"dir", true}, text_file("dir/x.txt", "x"), {"empty", true},
                                   text_file("after.txt", "after")});
}

TEST_CASE("StuffIt 5 ignores what follows its root entries") {
    // Only the root count bounds the archive's entries at the root.
    v5_archive a;
    const size_t x = a.file("x.txt", "x");
    const size_t y = a.file("y.txt", "y");
    a.chain({x, y});
    check_listing(a.done(x, 1), {text_file("x.txt", "x")});
}

TEST_CASE("StuffIt 5 fails an entry whose parent is not the folder that lists it") {
    // The Unarchiver places each entry by this field, so a listing that follows the links
    // must agree with it.
    SUBCASE("A folder's entry that names the root") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x");
        const size_t y = a.file("y.txt", "y");
        a.children(dir, x, 1);
        a.chain({dir, y});
        ::test::check_error(stuffit_archive::open(a.done(dir, 2)), error_code::CorruptData);
    }
    SUBCASE("A root entry that names a folder") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x", dir);
        const size_t y = a.file("y.txt", "y", dir);
        a.children(dir, x, 1);
        a.chain({dir, y});
        ::test::check_error(stuffit_archive::open(a.done(dir, 2)), error_code::CorruptData);
    }
    SUBCASE("An end marker of another folder") {
        v5_archive a;
        const size_t dir = a.folder("dir");
        const size_t x = a.file("x.txt", "x", dir);
        const size_t mark = a.end_marker(0);
        a.children(dir, x, 1);
        a.chain({x, mark});
        ::test::check_error(stuffit_archive::open(a.done(dir, 1)), error_code::CorruptData);
    }
}

namespace {
    std::string dos_string(dos_date_time t) {
        char text[32];
        std::snprintf(text, sizeof text, "%04d-%02d-%02d %02d:%02d:%02d", t.year(), t.month(), t.day(), t.hour(),
                      t.minute(), t.second());
        return text;
    }

    // Each entry's name and modification date.
    std::string listed_dates(const byte_vector& data) {
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive.has_value());
        std::string text;
        for (const auto& f : (*archive)->files()) text += f.name + " " + dos_string(f.datetime) + "\n";
        return text;
    }
}

TEST_CASE("StuffIt lists each member's modification date as lsar does") {
    // Mac clocks count local wall-clock time, which lsar shows; DOS stamps keep even seconds.
    SUBCASE("Classic") {
        CHECK(listed_dates(::test::read_file(::test::stuffit_dir() / "test_folders.sit")) ==
              "Docs 2015-10-28 16:07:54\n"
              "Docs/a.txt 1990-09-28 16:56:28\n"
              "Docs/Old 2001-02-03 04:05:06\n"
              "Docs/Old/b.txt 2023-12-31 23:59:58\n"
              "c.txt 1999-12-31 12:00:00\n");
        CHECK(listed_dates(::test::read_file(::test::stuffit_dir() / "test_m1_m3.sit")) ==
              "rle.txt 2026-01-14 09:12:06\n"
              "huffman.txt 2026-01-14 09:12:06\n");
    }
    SUBCASE("StuffIt 5") {
        const auto listed = listed_dates(::test::read_file(::test::stuffit_dir() / "test_complex.sit"));
        CHECK(listed.find("Documents/Archive/old.txt 2015-10-28 16:07:54\n") != std::string::npos);
        size_t count = 0;
        for (size_t at = 0; (at = listed.find(" 2015-10-28 16:07:54\n", at)) != std::string::npos; ++at) ++count;
        CHECK(count == 10);
    }
    SUBCASE("Times DOS cannot hold") {
        // Mac times run from 1904 to 2040; DOS stamps start in 1980.
        v5_archive a;
        const size_t zero = a.file("zero", "", 0, 0);
        const size_t before = a.file("before", "", 0, 2398377599);  // 1979-12-31 23:59:59
        const size_t first = a.file("first", "", 0, 2398377600);    // 1980-01-01 00:00:00
        const size_t last = a.file("last", "", 0, 0xffffffff);      // 2040-02-06 06:28:15
        a.chain({zero, before, first, last});
        CHECK(listed_dates(a.done(zero, 4)) ==
              "zero 1980-01-01 00:00:00\n"
              "before 1980-01-01 00:00:00\n"
              "first 1980-01-01 00:00:00\n"
              "last 2040-02-06 06:28:14\n");
    }
}

TEST_CASE("StuffIt keeps its own copy of the bytes it opens from memory") {
    const auto original = ::test::read_file(::test::stuffit_dir() / "test_complex.sit");
    auto reference = stuffit_archive::open(original);
    REQUIRE(reference.has_value());
    auto bytes = original;
    auto archive = stuffit_archive::open(byte_span(bytes));
    REQUIRE(archive.has_value());
    std::fill(bytes.begin(), bytes.end(), byte{0});
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == (*reference)->files().size());
    for (size_t i = 0; i < files.size(); ++i) {
        CAPTURE(files[i].name);
        if (files[i].is_directory) continue;
        auto want = (*reference)->extract((*reference)->files()[i]);
        REQUIRE(want.has_value());
        auto got = (*archive)->extract(files[i]);
        REQUIRE(got.has_value());
        CHECK(*got == *want);
    }
}

namespace {
    // Every stream of up to `length` bytes drawn from `alphabet`, shortest first.
    template<class Visit>
    void each_stream(std::initializer_list<byte> alphabet, size_t length, Visit visit) {
        std::vector<byte> stream;
        std::vector<size_t> digits;
        for (size_t n = 0; n <= length; ++n) {
            digits.assign(n, 0);
            for (;;) {
                stream.clear();
                for (size_t d : digits) stream.push_back(*(alphabet.begin() + d));
                visit(byte_span(stream));
                size_t i = 0;
                while (i < n && ++digits[i] == alphabet.size()) digits[i++] = 0;
                if (i == n) break;
            }
        }
    }

    // StuffIt's RLE90 as The Unarchiver reads it: 0x90 0 is a literal 0x90 and 0x90 N
    // stands for N copies in all of the byte before it, a zero before the first byte. The
    // declared size ends the stream before any further byte; an escape cut from its count
    // before that is an error.
    std::optional<byte_vector> stuffit_rle_model(byte_span in, size_t size) {
        byte_vector out;
        byte last = 0;
        for (size_t i = 0; i < in.size() && out.size() < size;) {
            const byte b = in[i++];
            if (b != 0x90) {
                out.push_back(last = b);
            } else if (i == in.size()) {
                return std::nullopt;
            } else if (const byte count = in[i++]; count == 0) {
                out.push_back(last = 0x90);
            } else {
                out.insert(out.end(), std::min<size_t>(count - 1u, size - out.size()), last);
            }
        }
        return out;
    }

    // Decodes into `size` bytes, `in_step` input and `out_step` output bytes a call at
    // most, until the decoder finishes, fills the size or fails; a call that does
    // neither and makes no progress is a stall.
    std::optional<byte_vector> stuffit_rle_run(byte_span in, size_t size, size_t in_step, size_t out_step,
                                               std::string& stall) {
        stuffit_rle_decompressor decoder;
        byte_vector out(size);
        size_t read = 0, written = 0;
        for (;;) {
            const size_t n = std::min(in_step, in.size() - read);
            const size_t m = std::min(out_step, size - written);
            auto step = decoder.decompress_some(in.subspan(read, n), mutable_byte_span(out).subspan(written, m),
                                                read + n == in.size());
            if (!step) {
                if (step.error().code() != error_code::InputBufferUnderflow) stall = "other error";
                return std::nullopt;
            }
            read += step->bytes_read;
            written += step->bytes_written;
            if (step->finished() || written == size) break;
            if (!step->progressed()) {
                stall = "stalled";
                break;
            }
        }
        out.resize(written);
        return out;
    }
}

TEST_CASE("StuffIt RLE decodes every short stream by its rules, whole and split") {
    size_t streams = 0;
    std::vector<std::string> wrong;
    each_stream({0x00, 0x01, 0x41, 0x90, 0xff}, 7, [&](byte_span in) {
        ++streams;
        for (size_t size : {0u, 1u, 2u, 5u, 300u, 2000u}) {
            const auto want = stuffit_rle_model(in, size);
            for (const auto& [in_step, out_step] : {std::pair<size_t, size_t>{in.size(), size}, {1, size}, {1, 1},
                                                    {in.size(), 3}}) {
                std::string stall;
                const auto got = stuffit_rle_run(in, size, std::max<size_t>(in_step, 1), std::max<size_t>(out_step, 1), stall);
                if (got == want && stall.empty()) continue;
                std::string text;
                for (byte b : in) text += std::to_string(b) + " ";
                wrong.push_back(text + "size " + std::to_string(size) + " steps " + std::to_string(in_step) + "/" +
                                std::to_string(out_step) + (stall.empty() ? "" : " " + stall));
            }
        }
    });
    CHECK(streams == 97656);
    CHECK_MESSAGE(wrong.empty(), (std::to_string(wrong.size()) + " differ; first: " + (wrong.empty() ? "" : wrong.front())));
}

TEST_CASE("StuffIt RLE repeats a run before any byte one time fewer than its count and fails an escape at the end") {
    // lsar -t passes a method 1 fork 0x90 0x05 'A' that declares 4 zeros and 'A', and fails
    // one that declares 5.
    stuffit_rle_decompressor decoder;
    const byte_vector initial_run{0x90, 0x05, 'A'};
    byte_vector out(100);
    auto run = decoder.decompress_some(initial_run, out, true);
    REQUIRE(run.has_value());
    CHECK(run->finished());
    CHECK(byte_vector(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(run->bytes_written)) ==
          byte_vector{0, 0, 0, 0, 'A'});
    decoder.reset();
    const byte_vector trailing_escape{'A', 'B', 0x90};
    ::test::check_error(decoder.decompress_some(trailing_escape, out, true), error_code::InputBufferUnderflow);
}

TEST_CASE("StuffIt method 5 forks hold LHA -lh1- streams and extract as unar extracts them") {
    // make_m5.py; lsar -t passes test_m5.sit and unar extracts GPL-2 from it, the text
    // that lh1.lzh holds: The Unarchiver reads method 5 with its -lh1- decoder.
    const auto sit = ::test::read_file(::test::stuffit_dir() / "test_m5.sit");
    const auto lzh = ::test::read_file(::test::lha_dir() / "lha_os2_208" / "lh1.lzh");
    REQUIRE(sit.size() >= 22 + 112);
    REQUIRE(lzh.size() > 24 + size_t{lzh[21]});
    REQUIRE(std::string_view(reinterpret_cast<const char*>(lzh.data()) + 2, 5) == "-lh1-");
    // The member header is valid: its CRC-16 is the one lsar checks, method 5 its data fork's.
    const u8* header = sit.data() + 22;
    CHECK(read_u16_be(header + 110) == eval_crc16_ibm(byte_span(header, 110)));
    CHECK(header[1] == 5);
    // The fork is the -lh1- stream byte for byte, and declares the LHA member's size and CRC-16.
    const size_t start = 2 + size_t{lzh[0]};
    const size_t packed_size = read_u32_le(lzh.data() + 7);
    const size_t size = read_u32_le(lzh.data() + 11);
    const u16 crc = read_u16_le(lzh.data() + 22 + lzh[21]);
    REQUIRE(start + packed_size <= lzh.size());
    REQUIRE(read_u32_be(header + 96) == packed_size);
    REQUIRE(22 + 112 + packed_size == sit.size());
    CHECK(std::equal(sit.begin() + 22 + 112, sit.end(), lzh.begin() + static_cast<std::ptrdiff_t>(start)));
    CHECK(read_u32_be(header + 88) == size);
    CHECK(read_u16_be(header + 102) == crc);
    // LHA's -lh1- decoder turns that stream into the fork's size and CRC-16.
    auto lha = lha_archive::open(lzh);
    REQUIRE(lha.has_value());
    auto text = (*lha)->extract((*lha)->files().front());
    REQUIRE(text.has_value());
    CHECK(text->size() == size);
    CHECK(eval_crc16_ibm(*text) == crc);
    // This reader extracts the bytes unar does, md5 b234ee4d69f5fce4486a80fdaf4a4263.
    auto archive = stuffit_archive::open(sit);
    REQUIRE(archive.has_value());
    REQUIRE((*archive)->files().size() == 1);
    const auto& file = (*archive)->files().front();
    CHECK(file.name == "GPL-2");
    CHECK(file.uncompressed_size == size);
    CHECK(file.compressed_size == packed_size);
    const auto fork = (*archive)->extract(file);
    REQUIRE(fork.has_value());
    CHECK(md5_hex(fork->data(), fork->size()) == "b234ee4d69f5fce4486a80fdaf4a4263");
    CHECK(*fork == *text);
}

TEST_CASE("StuffIt RLE starts after a zero again once reset") {
    // A run before any byte repeats zero one time fewer than its count, after reset too.
    stuffit_rle_decompressor decoder;
    byte_vector output(16);
    const byte_vector first{'A'};
    REQUIRE(decoder.decompress_some(first, output, true).has_value());
    decoder.reset();
    const byte_vector run{0x90, 0x05, 'B'};
    auto result = decoder.decompress_some(run, output, true);
    REQUIRE(result.has_value());
    CHECK(byte_vector(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(result->bytes_written)) ==
          byte_vector{0, 0, 0, 0, 'B'});
}

namespace {
    // Classic archives as StuffIt writes them: a 22-byte header with the root member count
    // at 4 and the archive's size at 6, then 112-byte member headers, each with its CRC-16
    // at 110. A file's header is followed by its data fork; a folder's by its members and
    // a closing header, and its data fork's compressed size totals what lies between.
    struct classic_archive {
        byte_vector data = byte_vector(22);
        std::vector<size_t> open_folders;
        size_t roots = 0;

        size_t header(u8 method, std::string_view name) {
            const size_t pos = data.size();
            data.resize(pos + 112);
            data[pos] = data[pos + 1] = method;
            data[pos + 2] = static_cast<u8>(name.size());
            std::memcpy(data.data() + pos + 3, name.data(), name.size());
            return pos;
        }

        void seal(size_t pos) {
            put_be(data, pos + 110, eval_crc16_ibm(byte_span(data).subspan(pos, 110)), 2);
        }

        void file(std::string_view name, std::string_view content, u8 method = 0) {
            if (open_folders.empty()) ++roots;
            const size_t pos = header(method, name);
            const byte_span bytes(reinterpret_cast<const u8*>(content.data()), content.size());
            put_be(data, pos + 88, content.size(), 4);
            put_be(data, pos + 96, content.size(), 4);
            put_be(data, pos + 102, eval_crc16_ibm(bytes), 2);
            seal(pos);
            data.insert(data.end(), bytes.begin(), bytes.end());
        }

        void folder(std::string_view name, u8 method = 32) {
            if (open_folders.empty()) ++roots;
            open_folders.push_back(header(method, name));
        }

        void end(u8 method = 33) {
            seal(header(method, ""));
            const size_t folder = open_folders.back();
            open_folders.pop_back();
            put_be(data, folder + 96, data.size() - folder - 112, 4);
            seal(folder);
        }

        byte_vector done() {
            std::memcpy(data.data(), "SIT!", 4);
            put_be(data, 4, roots, 2);
            put_be(data, 6, data.size(), 4);
            std::memcpy(data.data() + 10, "rLau", 4);
            data[14] = 1;
            return data;
        }
    };

    // Folders d0/d1/... `depth` deep, holding leaf.txt, then after.txt at the root.
    byte_vector classic_nested_folders(size_t depth) {
        classic_archive a;
        for (size_t i = 0; i < depth; ++i) a.folder("d" + std::to_string(i));
        a.file("leaf.txt", "leaf");
        for (size_t i = 0; i < depth; ++i) a.end();
        a.file("after.txt", "after");
        return a.done();
    }

    // The directories extract_all creates below the destination.
    std::set<std::string> extracted_directories(const std::filesystem::path& scratch) {
        std::set<std::string> found;
        const auto dest = scratch / "dest";
        for (const auto& item : std::filesystem::recursive_directory_iterator(dest)) {
            if (item.is_directory()) found.insert(item.path().lexically_relative(dest).generic_string());
        }
        return found;
    }
}

TEST_CASE("StuffIt keeps each Mac name one path component") {
    // HFS names may hold '/'; as unar extracts them, every byte that a path would split at
    // becomes '_', so a name never adds a folder or lands on another member.
    const std::string inside = "inside the folder Q1\n";
    const std::string root = "root file whose name holds a slash\n";
    const std::map<std::string, std::string> files{{"Q1/Q2.txt", inside}, {"Q1_Q2.txt", root}};
    SUBCASE("StuffIt 5: a root file named like a folder's member") {
        v5_archive a;
        const size_t q1 = a.folder("Q1");
        const size_t q2 = a.file("Q2.txt", inside, q1);
        const size_t named = a.file("Q1/Q2.txt", root);
        a.children(q1, q2, 1);
        a.chain({q1, named});
        auto archive = stuffit_archive::open(a.done(q1, 2));
        REQUIRE(archive.has_value());
        CHECK(::test::listed_names(**archive) == "Q1\nQ1/Q2.txt\nQ1_Q2.txt\n");
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**archive, scratch.path);
        CHECK(r.result.has_value());
        CHECK(r.beside.empty());
        CHECK(r.inside == files);
    }
    SUBCASE("Classic: a root file named like a folder's member") {
        classic_archive a;
        a.folder("Q1");
        a.file("Q2.txt", inside);
        a.end();
        a.file("Q1/Q2.txt", root);
        auto archive = stuffit_archive::open(a.done());
        REQUIRE(archive.has_value());
        CHECK(::test::listed_names(**archive) == "Q1\nQ1/Q2.txt\nQ1_Q2.txt\n");
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**archive, scratch.path);
        CHECK(r.result.has_value());
        CHECK(r.beside.empty());
        CHECK(r.inside == files);
    }
    SUBCASE("Separators anywhere in a name") {
        using namespace std::string_view_literals;
        v5_archive a;
        const size_t reports = a.folder("Reports");
        const size_t x = a.file("Q1/Q2 summary", "x", reports);
        const size_t y = a.file("/lead", "y", reports);
        const size_t z = a.file("trail/", "z");
        const size_t w = a.file("a//b", "w");
        const size_t v = a.file("back\\slash", "v");
        const size_t u = a.file("nul\0byte"sv, "u");
        // C0 AF, an overlong '/' in UTF-8, is "¿Ø" in MacRoman.
        const size_t t = a.file("x\xc0\xafy", "t");
        a.children(reports, x, 2);
        a.chain({x, y});
        a.chain({reports, z, w, v, u, t});
        auto archive = stuffit_archive::open(a.done(reports, 6));
        REQUIRE(archive.has_value());
        CHECK(::test::listed_names(**archive) ==
              "Reports\nReports/Q1_Q2 summary\nReports/_lead\ntrail_\na__b\nback_slash\nnul_byte\nx_y\n");
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**archive, scratch.path);
        CHECK(r.result.has_value());
        CHECK(r.beside.empty());
        CHECK(r.inside.size() == 7);
        CHECK(extracted_directories(scratch.path) == std::set<std::string>{"Reports"});
    }
}

TEST_CASE("StuffIt classic lists folders nested 32 deep and fails deeper ones") {
    // As for StuffIt 5; lsar lists all of the deeper archive too.
    auto archive = stuffit_archive::open(classic_nested_folders(32));
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 34);
    CHECK(files[31].is_directory);
    CHECK(files[32].name == files[31].name + "/leaf.txt");
    CHECK(files[33].name == "after.txt");
    ::test::check_error(stuffit_archive::open(classic_nested_folders(33)), error_code::CorruptData);
}

TEST_CASE("StuffIt classic lists the members within the archive's declared size") {
    // As in The Unarchiver, whose lsar lists only the members within the size at 6 and
    // fails an archive whose size runs past its bytes. The root count at 4 bounds nothing.
    classic_archive a;
    a.file("a.txt", "a\n");
    const size_t first_end = a.data.size();
    a.file("b.txt", "b\n");
    const auto both = a.done();
    SUBCASE("Both members") {
        check_listing(both, {text_file("a.txt", "a\n"), text_file("b.txt", "b\n")});
    }
    SUBCASE("A member after the declared size") {
        auto data = both;
        put_be(data, 6, first_end, 4);
        check_listing(data, {text_file("a.txt", "a\n")});
    }
    SUBCASE("A root count that is not the members'") {
        auto data = both;
        put_be(data, 4, 7, 2);
        check_listing(data, {text_file("a.txt", "a\n"), text_file("b.txt", "b\n")});
    }
    SUBCASE("A member header that crosses the declared size") {
        auto data = both;
        put_be(data, 6, first_end + 50, 4);
        ::test::check_error(stuffit_archive::open(data), error_code::CorruptData);
    }
    SUBCASE("A declared size past the end of the bytes") {
        auto data = both;
        put_be(data, 6, data.size() + 500, 4);
        ::test::check_error(stuffit_archive::open(data), error_code::TruncatedArchive);
    }
    SUBCASE("A declared size inside the archive header") {
        // lsar lists no members then, and so does Crate.
        auto data = both;
        put_be(data, 6, 10, 4);
        check_listing(data, {});
    }
    SUBCASE("Every cut of test_folders.sit") {
        // A cut archive fails as truncated, or lists every member when it cuts only c.txt's data.
        const auto data = ::test::read_file(::test::stuffit_dir() / "test_folders.sit");
        auto whole = stuffit_archive::open(data);
        REQUIRE(whole.has_value());
        const auto names = ::test::listed_names(**whole);
        std::vector<std::string> bad;
        size_t complete = 0;
        for (size_t n = 4; n < data.size(); ++n) {
            auto opened = stuffit_archive::open(byte_span(data).first(n));
            if (opened && ::test::listed_names(**opened) == names) {
                ++complete;
            } else if (opened || opened.error().code() != error_code::TruncatedArchive) {
                bad.push_back(std::to_string(n) + (opened ? ": lists other names" : ": " + std::string(opened.error().message())));
            }
        }
        CHECK_MESSAGE(bad.empty(), (std::to_string(bad.size()) + " cuts; first: " + (bad.empty() ? "" : bad.front())));
        CHECK(complete == std::string_view("c.txt: back at the root\n").size());
    }
}

TEST_CASE("StuffIt lists a classic folder marked as holding encrypted members, with its members") {
    // Method bytes as The Unarchiver reads them: 0x10 on a folder marks encrypted members
    // inside it, 0x80 marks an encrypted fork (whose last 16 bytes are its key), and a
    // file's method is the low four bits. lsar lists this archive's five entries, the
    // secret one as encrypted, and extracts the others.
    classic_archive a;
    a.folder("Locked", 0x30);
    a.file("plain.txt", "plain\n");
    a.file("secret.txt", "sixteen-byte key and more\n", 0x80);
    a.file("sixteen.txt", "method 16 is method 0\n", 0x10);
    a.end(0x31);
    a.file("after.txt", "after\n");
    auto archive = stuffit_archive::open(a.done());
    REQUIRE(archive.has_value());
    CHECK(::test::listed_names(**archive) ==
          "Locked\nLocked/plain.txt\nLocked/secret.txt\nLocked/sixteen.txt\nafter.txt\n");
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 5);
    CHECK(files[0].is_directory);
    for (size_t i = 0; i < files.size(); ++i) {
        CAPTURE(files[i].name);
        CHECK(files[i].is_encrypted == (i == 2));
        if (i == 0 || i == 2) continue;
        auto content = (*archive)->extract(files[i]);
        REQUIRE(content.has_value());
        CHECK(content->size() == files[i].uncompressed_size);
    }
    ::test::check_error((*archive)->extract(files[2]), error_code::EncryptionError);
    SUBCASE("StuffIt 5 lists its encrypted files as encrypted") {
        v5_archive b;
        const size_t locked = b.file("locked.txt", "locked");
        b.data[locked + 9] |= 0x20;
        auto v5 = stuffit_archive::open(b.done(locked, 1));
        REQUIRE(v5.has_value());
        REQUIRE((*v5)->files().size() == 1);
        CHECK((*v5)->files().front().is_encrypted);
        ::test::check_error((*v5)->extract((*v5)->files().front()), error_code::EncryptionError);
    }
}

TEST_CASE("StuffIt fails a listing whose paths hold more than 64 MiB") {
    // A path repeats the name of every folder above it, so 32 folders with 1024-byte names
    // make each path inside them 32,801 bytes long, from 49 bytes of archive per file.
    auto deep = [](size_t files) {
        v5_archive a;
        std::vector<size_t> folders;
        for (size_t i = 0; i < 32; ++i) {
            folders.push_back(a.folder(std::string(1024, static_cast<char>('A' + i % 26)),
                                       folders.empty() ? 0 : folders.back()));
        }
        std::vector<size_t> leaves;
        for (size_t i = 0; i < files; ++i) leaves.push_back(a.file("f", "", folders.back()));
        for (size_t i = 0; i + 1 < folders.size(); ++i) a.children(folders[i], folders[i + 1], 1);
        a.children(folders.back(), leaves.front(), files);
        a.chain(leaves);
        return a.done(folders.front(), 1);
    };
    // 1,900 files: 62.9 million bytes of paths, the folders' included.
    auto fits = stuffit_archive::open(deep(1900));
    REQUIRE(fits.has_value());
    CHECK((*fits)->files().size() == 1932);
    // 2,100 files: 69.4 million bytes, past 64 MiB (67.1 million).
    ::test::check_error(stuffit_archive::open(deep(2100)), error_code::AllocationLimitExceeded);
}

TEST_CASE("StuffIt fails a classic member header with any byte changed, as The Unarchiver does") {
    // lsar -t reports "Wrong checksum" for each of these changes: every member header,
    // a folder's and its end marker's too, holds the CRC-16 of its first 110 bytes.
    const std::pair<std::string, size_t> fixtures[] = {
        {"test_folders.sit", 7}, {"testfile_lzw.sit", 3}, {"testfile.stuffit45_dlx.mac9.sit", 6}};
    for (const auto& [name, count] : fixtures) {
        CAPTURE(name);
        const auto source = ::test::read_file(::test::stuffit_dir() / name);
        REQUIRE(stuffit_archive::open(source).has_value());
        const auto headers = classic_headers(source);
        REQUIRE(headers.size() == count);
        std::vector<std::string> problems;
        for (size_t header : headers) {
            for (size_t i = 0; i < 112; ++i) {
                for (u8 flip : {u8{0x01}, u8{0x80}, u8{0xff}}) {
                    auto data = source;
                    data[header + i] ^= flip;
                    const auto opened = stuffit_archive::open(data);
                    const std::string where = std::to_string(header) + "+" + std::to_string(i) + " ^ " + std::to_string(flip);
                    if (opened) problems.push_back(where + ": opens");
                    else if (opened.error().code() != error_code::InvalidChecksum) {
                        problems.push_back(where + ": " + std::string(opened.error().message()));
                    }
                }
            }
        }
        CHECK_MESSAGE(problems.empty(), (std::to_string(problems.size()) + " problems; first: " +
                                         (problems.empty() ? "" : problems.front())));
    }
}

TEST_CASE("StuffIt fails a fork whose data runs past the end of the input as truncated") {
    // The listing needs only the headers, so the forks before the cut still extract.
    auto check_cuts = [](const byte_vector& source, std::string_view last, size_t length) {
        std::vector<std::string> problems;
        for (size_t n = 1; n <= length; ++n) {
            const byte_vector cut(source.begin(), source.end() - static_cast<std::ptrdiff_t>(n));
            const auto opened = stuffit_archive::open(cut);
            if (!opened) {
                problems.push_back(std::to_string(n) + ": " + std::string(opened.error().message()));
                continue;
            }
            for (const auto& file : (*opened)->files()) {
                const auto result = (*opened)->extract(file);
                if (file.name != last) {
                    if (!result) problems.push_back(std::to_string(n) + ": " + file.name + " fails");
                } else if (result) {
                    problems.push_back(std::to_string(n) + ": " + file.name + " extracts");
                } else if (result.error().code() != error_code::TruncatedArchive) {
                    problems.push_back(std::to_string(n) + ": " + std::string(result.error().message()));
                }
            }
        }
        CHECK_MESSAGE(problems.empty(), (std::to_string(problems.size()) + " problems; first: " +
                                         (problems.empty() ? "" : problems.front())));
    };
    SUBCASE("Classic, whose header still declares the whole archive") {
        // pangram.txt's 293-byte LZW fork ends testfile_lzw.sit.
        const auto source = ::test::read_file(::test::stuffit_dir() / "testfile_lzw.sit");
        REQUIRE(source.size() == 732);
        REQUIRE(extract_named(source, "pangram.txt").has_value());
        check_cuts(source, "pangram.txt", 293);
    }
    SUBCASE("StuffIt 5") {
        v5_archive a;
        const size_t first = a.file("first.txt", "first");
        const size_t last = a.file("last.txt", "the last fork");
        a.chain({first, last});
        const auto source = a.done(first, 2);
        REQUIRE(extract_named(source, "last.txt").has_value());
        check_cuts(source, "last.txt", 13);
    }
}

TEST_CASE("StuffIt charges each path as joined, before sanitizing, in bounded memory") {
    // 32 nested folders with 1024-byte names, the innermost holding `files` empty files:
    // each file's path takes 32,801 bytes as joined. Folder names that are all drive
    // prefixes ("C:C:...") sanitize to nothing, yet their paths are joined all the same.
    auto deep = [](std::string_view pattern, size_t files) {
        std::string name;
        while (name.size() < 1024) name += pattern;
        name.resize(1024);
        v5_archive a;
        std::vector<size_t> folders;
        for (size_t i = 0; i < 32; ++i) folders.push_back(a.folder(name, folders.empty() ? 0 : folders.back()));
        std::vector<size_t> leaves;
        for (size_t i = 0; i < files; ++i) leaves.push_back(a.file("f", "", folders.back()));
        for (size_t i = 0; i + 1 < folders.size(); ++i) a.children(folders[i], folders[i + 1], 1);
        a.children(folders.back(), leaves.front(), files);
        a.chain(leaves);
        return a.done(folders.front(), 1);
    };
    for (const std::string pattern : {"A", "C:"}) {
        CAPTURE(pattern);
        // 1,900 files join 62.9 million bytes of paths, the folders' included.
        const auto fits = stuffit_archive::open(deep(pattern, 1900));
        REQUIRE(fits.has_value());
        CHECK((*fits)->files().size() == 1932);
        // 12,000 files, about 1 MiB of archive, would join 394 million bytes.
        const auto data = deep(pattern, 12000);
        REQUIRE(data.size() < (size_t{3} << 20) / 2);
        ::test::address_space_limit limit(size_t{256} << 20);
        ::test::check_error(stuffit_archive::open(data), error_code::AllocationLimitExceeded);
    }
}

TEST_CASE("StuffIt keeps Mac names that a path would drop or strip as components of their own") {
    // HFS names may be "." or ".." and empty; ':' separates HFS paths, so no HFS name holds
    // one, and a leading "C:" reads as a drive. lsar lists each member below apart; each
    // extracts to a file of its own inside the target.
    const std::string real = "real\n";
    const std::string other = "other\n";
    auto check = [](const byte_vector& data, std::string_view listed, const std::map<std::string, std::string>& files) {
        auto archive = stuffit_archive::open(data);
        REQUIRE(archive.has_value());
        CHECK(::test::listed_names(**archive) == listed);
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**archive, scratch.path);
        CHECK(r.result.has_value());
        CHECK(r.beside.empty());
        CHECK(r.inside == files);
    };
    SUBCASE("StuffIt 5: a folder \"..\" beside a file") {
        v5_archive a;
        const size_t folder = a.folder("a");
        const size_t x = a.file("x.txt", real, folder);
        const size_t up = a.folder("..", folder);
        const size_t y = a.file("x.txt", other, up);
        a.children(folder, x, 2);
        a.chain({x, up});
        a.children(up, y, 1);
        check(a.done(folder, 1), "a\na/x.txt\na/_..\na/_../x.txt\n", {{"a/x.txt", real}, {"a/_../x.txt", other}});
    }
    SUBCASE("StuffIt 5: a folder \".\" beside a file") {
        v5_archive a;
        const size_t folder = a.folder("a");
        const size_t x = a.file("x.txt", real, folder);
        const size_t here = a.folder(".", folder);
        const size_t y = a.file("x.txt", other, here);
        a.children(folder, x, 2);
        a.chain({x, here});
        a.children(here, y, 1);
        check(a.done(folder, 1), "a\na/x.txt\na/_.\na/_./x.txt\n", {{"a/x.txt", real}, {"a/_./x.txt", other}});
    }
    SUBCASE("StuffIt 5: drive prefixes and an empty name") {
        v5_archive a;
        const size_t sub = a.folder("sub");
        const size_t x = a.file("x.txt", real, sub);
        const size_t drive = a.folder("C:sub");
        const size_t y = a.file("x.txt", other, drive);
        const size_t file = a.file("y.txt", real);
        const size_t drive_file = a.file("C:y.txt", other);
        const size_t empty = a.file("", "empty\n");
        a.children(sub, x, 1);
        a.children(drive, y, 1);
        a.chain({sub, drive, file, drive_file, empty});
        check(a.done(sub, 5), "sub\nsub/x.txt\nC_sub\nC_sub/x.txt\ny.txt\nC_y.txt\n_\n",
              {{"sub/x.txt", real}, {"C_sub/x.txt", other}, {"y.txt", real}, {"C_y.txt", other}, {"_", "empty\n"}});
    }
    SUBCASE("Classic: a folder \"..\" and a drive prefix") {
        classic_archive a;
        a.folder("a");
        a.file("x.txt", real);
        a.folder("..");
        a.file("x.txt", other);
        a.end();
        a.end();
        a.folder("C:a");
        a.file("x.txt", "drive\n");
        a.end();
        a.file("", "empty\n");
        check(a.done(), "a\na/x.txt\na/_..\na/_../x.txt\nC_a\nC_a/x.txt\n_\n",
              {{"a/x.txt", real}, {"a/_../x.txt", other}, {"C_a/x.txt", "drive\n"}, {"_", "empty\n"}});
    }
}

namespace {
    // The -lh1- stream of an LHA archive's only member, with what LHA extracts from it.
    struct lh1_member {
        byte_vector packed;
        byte_vector text;
        u32 size = 0;
        u16 crc = 0;
    };

    lh1_member lh1_stream(const char* sample) {
        const auto lzh = ::test::read_file(::test::lha_dir() / sample);
        REQUIRE(std::string_view(reinterpret_cast<const char*>(lzh.data()) + 2, 5) == "-lh1-");
        auto lha = lha_archive::open(lzh);
        REQUIRE(lha.has_value());
        REQUIRE((*lha)->files().size() == 1);
        const auto& file = (*lha)->files().front();
        auto text = (*lha)->extract(file);
        REQUIRE(text.has_value());
        const auto first = lzh.begin() + static_cast<std::ptrdiff_t>(file.folder_offset);
        return {byte_vector(first, first + static_cast<std::ptrdiff_t>(file.compressed_size)), *text,
                static_cast<u32>(text->size()), eval_crc16_ibm(*text)};
    }

    // A classic archive with one member whose data fork holds `packed` with method 5,
    // declaring `size` bytes and `crc`, as make_m5.py writes test_m5.sit.
    byte_vector method5_archive(byte_span packed, u32 size, u16 crc) {
        classic_archive a;
        ++a.roots;
        const size_t pos = a.header(5, "lh1.data");
        a.data[pos] = 0; // No resource fork
        put_be(a.data, pos + 88, size, 4);
        put_be(a.data, pos + 96, packed.size(), 4);
        put_be(a.data, pos + 102, crc, 2);
        a.seal(pos);
        a.data.insert(a.data.end(), packed.begin(), packed.end());
        return a.done();
    }

    result_t<byte_vector> extract_method5(byte_span packed, u32 size, u16 crc) {
        auto archive = stuffit_archive::open(method5_archive(packed, size, crc));
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        return (*archive)->extract((*archive)->files().front());
    }
}

TEST_CASE("StuffIt method 5 forks decode the -lh1- streams of the LHA fixtures as LHA does") {
    // lsar -t passes the 18,092- and 65,536-byte forks made this way, and unar extracts
    // what it extracts from the LHA members.
    for (const char* sample : {"lha_os2_208/lh1.lzh", "lharc113/lh1.lzh", "lengths/lh1-0.lzh",
                               "lengths/lh1-64k.lzh", "lengths/lh1-1m.lzh", "lengths/lh1-2m.lzh"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto member = lh1_stream(sample);
        const auto fork = extract_method5(member.packed, member.size, member.crc);
        CHECK(fork.has_value());
        if (fork) CHECK(*fork == member.text);
    }
}

TEST_CASE("StuffIt method 5 forks fail by the decided rules") {
    const auto member = lh1_stream("lha_os2_208/lh1.lzh");
    const byte_span packed(member.packed);
    // A stream that ends before the declared size, cut or declared longer, is an underflow
    // that names the codec, as in LHA.
    for (const auto& [label, fork] : {std::pair{"cut", extract_method5(packed.first(packed.size() / 2), member.size, member.crc)},
                                      {"declared longer", extract_method5(packed, member.size + 1000, member.crc)}}) {
        const std::string row = label;
        CAPTURE(row);
        ::test::check_error(fork, error_code::InputBufferUnderflow);
        CHECK(std::string(fork.error().message()) == "Unexpected end of LH1 data");
    }
    // The declared size ends the stream, and the CRC-16 judges the output.
    ::test::check_error(extract_method5(packed, member.size, static_cast<u16>(member.crc ^ 1)), error_code::InvalidChecksum);
    ::test::check_error(extract_method5(packed, member.size - 1, member.crc), error_code::InvalidChecksum);
    // A fork that stores nothing for its declared bytes, and one past the member cap.
    ::test::check_error(extract_method5({}, member.size, member.crc), error_code::InputBufferUnderflow);
    ::test::check_error(extract_method5(packed, (u32{1} << 30) + 1, member.crc), error_code::AllocationLimitExceeded);
}

TEST_CASE("StuffIt method 5 starts its window with LArc's preset, as The Unarchiver does") {
    // The shortest prefixes of random bytes (Python random.Random(seed), seeds 2, 16, 3
    // and 4) that decode to the declared size as -lh1- streams. They copy from before
    // the first byte, where The Unarchiver's window holds LArc's -lz5- preset; unar
    // extracts these bytes from the forks and lsar -t passes them.
    struct sample {
        const char* packed;
        u32 size;
        u16 crc;
        const char* md5;
    };
    const sample samples[] = {
        {"f4dcf2d9", 10, 0xb369, "3635f82e019cc982b2260c8989215c6c"},
        {"5c787b486a3a720168daa8b6423ca238024b4dd0", 30, 0x610e, "93ce24f82d78a4019276b9871faa6041"},
        {"3c978b215eea9a79a094109b03e8", 100, 0xbd13, "baa7fc11f001d46b2f8f88ab0e509319"},
        {"3c4d1ab8657a27171105668cea4accfdc30f3885895c46c72cd31b4336f1ed06d4a4ce42cc45312a4f4aa0debbf5dad9"
         "e15f16d89b56ab63813f2d3f794716f1efd1ddf18cd74c01e84a92b4e14fd9c38231696c99496e73293b4e42d0cc0b14"
         "0b76a0ff478488a578b35725ffac321169e933a2a170462f5b6fbf9652a28e32e75219d60fb53a47c3959ddc3c1f54ef"
         "2d4a75060a5bb215e5f6f449bcacf55304524952",
         1000, 0x1afa, "c698e58f8fa6e37b3d8e884fb7f18493"},
    };
    for (const auto& s : samples) {
        CAPTURE(s.size);
        const std::string hex = s.packed;
        byte_vector packed;
        for (size_t i = 0; i + 1 < hex.size(); i += 2) packed.push_back(static_cast<u8>(std::stoi(hex.substr(i, 2), nullptr, 16)));
        const auto fork = extract_method5(packed, s.size, s.crc);
        REQUIRE(fork.has_value());
        CHECK(md5_hex(fork->data(), fork->size()) == s.md5);
    }
    // The shortest in full: a literal, then runs copied from the preset's run of 0x66s
    // and 0x67s, where a window of spaces would give spaces.
    CHECK(extract_method5(byte_vector{0xf4, 0xdc, 0xf2, 0xd9}, 10, 0xb369).value() ==
          byte_vector{0x5d, 0x66, 0x66, 0x66, 0x67, 0x67, 0x67, 0x67, 0x67, 0x67});
}

namespace {
    // Hands a reader its input one byte per read.
    class one_byte_streambuf : public std::streambuf {
    public:
        explicit one_byte_streambuf(byte_span data) : data_(data) {}

    protected:
        int_type underflow() override {
            if (pos_ == data_.size()) return traits_type::eof();
            current_ = static_cast<char>(data_[pos_++]);
            setg(&current_, &current_, &current_ + 1);
            return traits_type::to_int_type(current_);
        }

    private:
        byte_span data_;
        size_t pos_ = 0;
        char current_ = 0;
    };
}

TEST_CASE("StuffIt method 5 data that ends early is an underflow naming LH1, whole and a byte at a time") {
    const auto member = lh1_stream("lha_os2_208/lh1.lzh");
    const byte_span packed(member.packed);
    for (size_t cut : {size_t{1}, packed.size() / 2, packed.size() - 16}) {
        CAPTURE(cut);
        const auto data = method5_archive(packed.first(cut), member.size, member.crc);
        auto whole = stuffit_archive::open(data);
        REQUIRE(whole);
        auto result = (*whole)->extract((*whole)->files().front());
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()) == "Unexpected end of LH1 data");

        one_byte_streambuf buffer(data);
        std::istream input(&buffer);
        auto streamed = stuffit_archive::open(input);
        REQUIRE(streamed);
        result = (*streamed)->extract((*streamed)->files().front());
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()) == "Unexpected end of LH1 data");
    }
}
