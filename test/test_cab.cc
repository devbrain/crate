#include "fixture_io.hh"
#include "check_error.hh"
#include "binary_fixture.hh"
#include "address_space_limit.hh"
#include "member_check.hh"
#include "listing_fields.hh"
#include "confined_extraction.hh"
#include <doctest/doctest.h>
#include <crate/compression/quantum.hh>
#include <crate/core/crc.hh>
#include <crate/formats/cab.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace crate;

namespace {
    // A member's name and the size and CRC-32 of the bytes cabextract extracts for it.
    struct extracted {
        std::string name;
        u64 size;
        u32 crc;
    };

    // Opens the cabinet and checks its listing in order and every member's bytes.
    void check_members(const std::filesystem::path& path, const std::vector<extracted>& expected) {
        CAPTURE(path.filename().string());
        auto archive = cab_archive::open(path);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == expected.size());
        for (size_t i = 0; i < files.size(); ++i) {
            CAPTURE(expected[i].name);
            CHECK(files[i].name == expected[i].name);
            CHECK(files[i].uncompressed_size == expected[i].size);
            auto data = (*archive)->extract(files[i]);
            REQUIRE(data.has_value());
            CHECK(data->size() == expected[i].size);
            CHECK(eval_crc_32(*data) == expected[i].crc);
        }
    }

    // libmspack's hello.c and welcome.c, which several cabinets hold.
    constexpr u32 HELLO_C_CRC = 2093955147;
    constexpr u32 WELCOME_C_CRC = 1431960065;
}

TEST_SUITE("CabArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        ::test::check_error(cab_archive::open(invalid_data), error_code::InvalidSignature);
    }

    TEST_CASE("Truncated header") {
        // Just the signature, not enough for full header
        std::array<u8, 4> truncated = {'M', 'S', 'C', 'F'};
        ::test::check_error(cab_archive::open(truncated), error_code::TruncatedArchive);
    }

    TEST_CASE("Valid minimal CAB structure") {
        // Minimal valid CAB header (36 bytes)
        std::array<u8, 64> cab_data = {
            // Signature
            'M', 'S', 'C', 'F',
            // Reserved1 (4 bytes)
            0, 0, 0, 0,
            // Cabinet size (u32) = 64
            64, 0, 0, 0,
            // Reserved2 (4 bytes)
            0, 0, 0, 0,
            // Files offset (u32) = 44 (after header + 1 folder)
            44, 0, 0, 0,
            // Reserved3 (4 bytes)
            0, 0, 0, 0,
            // Version minor, major
            3, 1,
            // Num folders = 1
            1, 0,
            // Num files = 0
            0, 0,
            // Flags = 0
            0, 0,
            // Set ID
            0, 0,
            // Cabinet index
            0, 0,
            // Folder entry (8 bytes)
            // Data offset
            52, 0, 0, 0,
            // Num blocks = 0
            0, 0,
            // Comp type = 0 (none)
            0, 0,
            // Padding to 64 bytes
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
        };

        auto archive = cab_archive::open(cab_data);
        REQUIRE(archive.has_value());
        CHECK((*archive)->files().empty());
    }
}

TEST_SUITE("CabArchive - File Tests (test-cab)") {
    TEST_CASE("Open simple CAB") {
        check_members(test::cab_dir() / "simple.cab", {{"hello.c", 77, HELLO_C_CRC}, {"welcome.c", 74, WELCOME_C_CRC}});
    }

    TEST_CASE("Open mixed compression CAB") {
        // One folder each of MSZIP, LZX and Quantum.
        check_members(test::cab_dir() / "mixed.cab",
                      {{"mszip.txt", 57, 598634876}, {"lzx.txt", 187, 454649740}, {"qtm.txt", 59, 3838805597}});
    }

    TEST_CASE("Open directory CAB") {
        check_members(test::cab_dir() / "dir.cab", {{"plain.c", 77, HELLO_C_CRC}, {"1/2/3/4.c", 74, WELCOME_C_CRC}});
    }

    TEST_CASE("Directory traversal prevention") {
        auto path = test::cab_dir() / "dirwalk-vulns.cab";
        REQUIRE(std::filesystem::exists(path));

        auto archive = cab_archive::open(path);
        REQUIRE(archive.has_value());
        for (const auto& entry : (*archive)->files()) {
            // Filenames should be sanitized - no ".." sequences
            CHECK(entry.name.find("..") == std::string::npos);
        }
    }
}

TEST_SUITE("CabArchive - File Tests (test-mspack)") {
    TEST_CASE("Normal 2 files 1 folder") {
        check_members(test::mspack_test_dir() / "normal_2files_1folder.cab",
                      {{"hello.c", 77, HELLO_C_CRC}, {"welcome.c", 74, WELCOME_C_CRC}});
    }

    TEST_CASE("Normal 2 files 2 folders") {
        // The LZX folder consists of a raw block. Its text is stored in byte order even
        // though the block header uses little-endian 16-bit words.
        check_members(test::mspack_test_dir() / "normal_2files_2folders.cab",
                      {{"mszip1.txt", 31, 2135510558}, {"mszip2.txt", 36, 4077803468},
                       {"lzx1.txt", 23, 3215135123}, {"lzx2.txt", 28, 1190797508}});
        auto archive = cab_archive::open(test::mspack_test_dir() / "normal_2files_2folders.cab");
        REQUIRE(archive.has_value());
        auto bytes = (*archive)->extract((*archive)->files()[2]);
        REQUIRE(bytes.has_value());
        CHECK(std::string(bytes->begin(), bytes->end()) == "This is LZX compressed\n");
    }

    TEST_CASE("255 character filename") {
        std::string name;
        for (int i = 0; i < 50; ++i) name += "Hello";
        check_members(test::mspack_test_dir() / "normal_255c_filename.cab", {{name + "!.txt", 7, 2957170846}});
    }

    TEST_CASE("MSZIP, LZX, and Quantum compression") {
        // Each folder of libmspack's sample uses one codec; every member must extract,
        // once each, to its text (cabextract's output).
        const auto path = test::mspack_test_dir() / "mszip_lzx_qtm.cab";
        struct member {
            std::string_view name;
            std::string_view text;
        };
        const member members[] = {
            {"mszip.txt", "If you can read this, the MSZIP decompressor is working!\n"},
            {"lzx.txt", "-----------------------------------------------------------------\n"
                        "If you can read this, the LZX decompressor is working!\n"
                        "-----------------------------------------------------------------\n"},
            {"qtm.txt", "If you can read this, the Quantum decompressor is working!\n"},
        };
        auto archive = cab_archive::open(path);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == std::size(members));
        for (size_t i = 0; i < files.size(); ++i) {
            CAPTURE(files[i].name);
            CHECK(files[i].name == members[i].name);
            CHECK(files[i].uncompressed_size == members[i].text.size());
        }
        for (const auto& m : members) {
            CHECK_MEMBER_MATCHES(**archive, "mszip_lzx_qtm.cab", m.name,
                                 byte_span(reinterpret_cast<const byte*>(m.text.data()), m.text.size()));
        }
    }

    TEST_CASE("Search basic") {
        // This file has a CAB embedded after "FILLER" prefix (CAB starts at offset 6)
        // Current implementation doesn't support searching for embedded CABs
        auto path = test::mspack_test_dir() / "search_basic.cab";
        REQUIRE(std::filesystem::exists(path));

        auto archive = cab_archive::open(path);
        // Should fail with InvalidSignature since CAB doesn't start at offset 0
        ::test::check_error(archive, error_code::InvalidSignature);
    }
}

TEST_CASE("CAB damaged and hostile cabinets open, list and extract as pinned") {
    // libmspack's test cabinets: the open's error, or each member's name, listed size and
    // either the CRC-32 of its bytes or its error. Each member is extracted twice in order,
    // so a failure leaves the members before and after it extractable.
    struct member {
        std::string name;
        u64 size;
        u32 crc = 0;
        error_code code = error_code::Success;
        std::string message = {};
    };
    struct row {
        const char* fixture;
        error_code open_code;  // Success when the cabinet opens
        std::string open_message;
        std::vector<member> members;
    };
    const auto truncated = error_code::TruncatedArchive;
    const auto open_cut = [&](const char* fixture, const char* message) {
        return row{fixture, truncated, message, {}};
    };
    const std::string block_cut = "CAB data block extends beyond the input";
    const std::string no_folder = "CAB member names a folder the cabinet does not have";
    const auto too_big = [](u64 extent) {
        return "Declared size " + std::to_string(extent) + " exceeds the in-memory limit of 1073741824 bytes";
    };
    std::string hello;
    for (int i = 0; i < 50; ++i) hello += "Hello";
    const row rows[] = {
        open_cut("partial_shortheader.cab", "CAB header extends beyond the input"),
        open_cut("partial_shortextheader.cab", "CAB header extends beyond the input"),
        open_cut("partial_nofolder.cab", "CAB folder entries extend beyond the input"),
        open_cut("partial_shortfolder.cab", "CAB folder entries extend beyond the input"),
        open_cut("partial_nofiles.cab", "CAB file entries extend beyond the input"),
        open_cut("partial_shortfile1.cab", "CAB file entries extend beyond the input"),
        open_cut("partial_shortfile2.cab", "CAB file entries extend beyond the input"),
        open_cut("partial_str_nopname.cab", "Truncated previous cabinet name"),
        open_cut("partial_str_shortpname.cab", "Truncated previous cabinet name"),
        open_cut("partial_str_nopinfo.cab", "Truncated previous disk name"),
        open_cut("partial_str_shortpinfo.cab", "Truncated previous disk name"),
        open_cut("partial_str_nonname.cab", "Truncated next cabinet name"),
        open_cut("partial_str_shortnname.cab", "Truncated next cabinet name"),
        open_cut("partial_str_noninfo.cab", "Truncated next disk name"),
        open_cut("partial_str_shortninfo.cab", "Truncated next disk name"),
        open_cut("partial_str_nofname.cab", "Truncated filename in file entry"),
        open_cut("partial_str_shortfname.cab", "Truncated filename in file entry"),
        // The cabinet starts at 4, after a stray "MSCF"; read from 0, which is all this
        // reader tries, its fields are shifted and the last name runs past the end.
        open_cut("search_tricky1.cab", "Truncated filename in file entry"),
        // The file entries start far past the end of the input.
        open_cut("cve-2015-4471-lzx-under-read.cab", "CAB file entries extend beyond the input"),
        {"bad_signature.cab", error_code::InvalidSignature, "Not a valid CAB file", {}},
        // The headers are whole; the data blocks are missing.
        {"partial_nodata.cab", error_code::Success, "", {
            {"hello.c", 77, 0, truncated, block_cut}, {"welcome.c", 74, 0, truncated, block_cut}}},
        // libmspack refuses the next three at open; Crate fails only the members that
        // name a missing folder.
        {"bad_nofiles.cab", error_code::Success, "", {}},
        {"bad_folderindex.cab", error_code::Success, "", {
            {"hello.c", 77, 2093955147},
            {"welcome.c", 74, 0, error_code::InvalidHeader, no_folder}}},
        {"bad_nofolders.cab", error_code::Success, "", {
            {"hello.c", 77, 0, error_code::InvalidHeader, no_folder},
            {"welcome.c", 74, 0, error_code::InvalidHeader, no_folder}}},
        // Member 2's folder has compression type 15, which CAB does not define.
        {"cve-2014-9732-folders-segfault.cab", error_code::Success, "", {
            {"1", 1, 3523407757},
            {"2", 1, 0, error_code::UnsupportedCompression, "CAB folder uses unsupported compression type 15"},
            {"3", 1, 3523407757}}},
        // A stream that ends early is InputBufferUnderflow; a match distance that reaches
        // before the first byte is CorruptData, as in zlib.
        {"cve-2010-2800-mszip-infinite-loop.cab", error_code::Success, "", {
            {"file.txt", 16, 0, error_code::InputBufferUnderflow, "Unexpected end of MSZIP data"}}},
        {"cve-2015-4470-mszip-over-read.cab", error_code::Success, "", {
            {"limerick", 191, 0, error_code::CorruptData, "DEFLATE match distance reaches before the data"}}},
        // The folder is decoded whole, so its extent counts against the 1 GiB member cap.
        {"cve-2014-9556-qtm-infinite-loop.cab", error_code::Success, "", {
            {"limerick", 4294967231, 0, error_code::AllocationLimitExceeded, too_big(4294967486)}}},
        {"filename-read-violation-2.cab", error_code::Success, "", {
            {" \x14hello.jl\x06\xF3\x05", 2131099648, 0, error_code::AllocationLimitExceeded, too_big(2131099903)}}},
        {"filename-read-violation-3.cab", error_code::Success, "", {
            {"\xEE", 1174405124, 0, error_code::AllocationLimitExceeded, too_big(1191182340)}}},
        {"filename-read-violation-4.cab", error_code::Success, "", {
            {"\xFF\xFF\xFC", 6, 0, truncated, block_cut}}},
        // cabextract extracts the same size and CRC-32.
        {"cve-2010-2801-qtm-flush.cab", error_code::Success, "", {{"zeroes", 524159, 1492725858}}},
        {"cve-2018-18584-qtm-max-size-block.cab", error_code::Success, "", {
            {"test1.bin", 32768, 0, error_code::CorruptData, "Quantum match runs past the end of a block"}}},
        // libmspack refuses these two at open: a 256-byte name and an empty one.
        {"cve-2017-11423-fname-overread.cab", error_code::Success, "", {{hello + "!!.txt", 7, 2957170846}}},
        {"filename-read-violation-1.cab", error_code::Success, "", {{"", 6, 909783072}}},
        // The main tree's pretree has no code lengths; libmspack fails to build it too.
        {"lzx-main-tree-no-lengths.cab", error_code::Success, "", {
            {"file.txt", 16, 0, error_code::InvalidHuffmanTable, "LZX pretree is not a complete code"}}},
        // Its first match starts before the first byte, where libmspack's lzxd stops too.
        {"lzx-premature-matches.cab", error_code::Success, "", {
            {"file.txt", 2, 0, error_code::CorruptData, "LZX match starts before the first byte"}}},
    };
    for (const auto& r : rows) {
        const std::string fixture = r.fixture;
        CAPTURE(fixture);
        auto archive = cab_archive::open(test::mspack_test_dir() / fixture);
        if (r.open_code != error_code::Success) {
            test::check_error(archive, r.open_code);
            CHECK(archive.error().message() == r.open_message);
            CHECK_FALSE(r.open_message.empty());
            continue;
        }
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == r.members.size());
        for (int pass = 0; pass < 2; ++pass) {
            for (size_t i = 0; i < files.size(); ++i) {
                const auto& m = r.members[i];
                CAPTURE(pass);
                CAPTURE(m.name);
                CHECK(files[i].name == m.name);
                CHECK(files[i].uncompressed_size == m.size);
                auto data = (*archive)->extract(files[i]);
                if (m.code == error_code::Success) {
                    REQUIRE(data.has_value());
                    CHECK(data->size() == m.size);
                    CHECK(eval_crc_32(*data) == m.crc);
                } else {
                    test::check_error(data, m.code);
                    CHECK(data.error().message() == m.message);
                    CHECK_FALSE(m.message.empty());
                }
            }
        }
    }
}

TEST_CASE("CAB out-of-order offsets, eviction and callback reentry") {
    auto archive = cab_archive::open(test::cab_dir() / "cache.cab");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 6);
    auto check = [&](size_t i) {
        CAPTURE(i);
        auto data = (*archive)->extract(files[i]);
        REQUIRE(data);
        CHECK(*data == byte_vector{static_cast<byte>('A' + i)});
        data->clear();
    };
    check(1);
    bool nested = false;
    (*archive)->set_byte_progress_callback([&](const file_entry&, size_t, size_t) {
        if (nested) return;
        nested = true;
        // The four other folders evict the outer call's folder.
        for (size_t i = 2; i < files.size(); ++i) check(i);
    });
    check(0);
    CHECK(nested);
    check(1);
    check(0);
    auto invalid = files[0];
    invalid.folder_index = 0xfffd;
    auto result = (*archive)->extract(invalid);
    ::test::check_error(result, error_code::FileNotInArchive,
                        "CAB member continues in another cabinet, which this reader does not join");
    invalid.folder_index = 0xfffc; // the highest index that is not a continuation marker
    result = (*archive)->extract(invalid);
    // No listed member names that folder.
    ::test::check_error(result, error_code::FileNotInArchive, "No member has this index");
}

TEST_CASE("CAB members that fail before producing bytes leave no file") {
    // Member 2's folder has compression type 15; members 1 and 3 hold one byte each.
    auto archive = cab_archive::open(test::cab_dir() / "mspack" / "cve-2014-9732-folders-segfault.cab");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 3);
    const auto one = (*archive)->extract(files[0]);
    REQUIRE(one);
    test::temp_directory scratch;
    const auto dest = scratch.path / "member" / "2";
    auto failed = (*archive)->extract(files[1], dest);
    test::check_error(failed, error_code::UnsupportedCompression);
    CHECK_FALSE(std::filesystem::exists(dest));
    // A file already at the destination keeps its bytes.
    std::filesystem::create_directories(dest.parent_path());
    { std::ofstream(dest, std::ios::binary) << "kept"; }
    failed = (*archive)->extract(files[1], dest);
    test::check_error(failed, error_code::UnsupportedCompression);
    CHECK(test::file_tree(dest.parent_path()) == std::map<std::string, std::string>{{"2", "kept"}});
    // extract_all writes member 1 and stops at member 2.
    const auto r = test::extract_confined(**archive, scratch.path / "all");
    test::check_error(r.result, error_code::UnsupportedCompression);
    CHECK(r.inside == std::map<std::string, std::string>{{"1", std::string(one->begin(), one->end())}});
    // A member that succeeds without bytes still makes its file.
    auto empty = cab_archive::open(test::cab_dir() / "case-ascii.cab");
    REQUIRE(empty);
    REQUIRE((*empty)->files().at(0).uncompressed_size == 0);
    const auto empty_dest = scratch.path / "empty" / "e";
    REQUIRE((*empty)->extract((*empty)->files()[0], empty_dest));
    CHECK(std::filesystem::is_regular_file(empty_dest));
    CHECK(std::filesystem::file_size(empty_dest) == 0);
}

namespace {
    void check_cab_members(const std::filesystem::path& path) {
        CAPTURE(path);
        auto archive = cab_archive::open(path);
        REQUIRE(archive);
        REQUIRE_FALSE((*archive)->files().empty());
        for (const auto& file : (*archive)->files()) {
            CAPTURE(file.name);
            auto data = (*archive)->extract(file);
            REQUIRE(data);
            CHECK(data->size() == file.uncompressed_size);
        }
    }
}

TEST_CASE("CabArchive - Reserve Headers") {
    for (const auto* name : {"reserve_---.cab",
                             "reserve_--D.cab",
                             "reserve_-F-.cab",
                             "reserve_-FD.cab",
                             "reserve_H--.cab",
                             "reserve_H-D.cab",
                             "reserve_HF-.cab",
                             "reserve_HFD.cab"}) {
        check_cab_members(test::mspack_test_dir() / name);
    }
}

TEST_CASE("CabArchive - Encoding Tests (test-cab)") {
    for (const auto* name : {"case-ascii.cab",
                             "case-utf8.cab",
                             "encoding-koi8.cab",
                             "encoding-latin1.cab",
                             "encoding-sjis.cab",
                             "utf8-stresstest.cab"}) {
        check_cab_members(test::cab_dir() / name);
    }
}

TEST_SUITE("CabArchive - Large Files (test-cab)") {
    TEST_CASE("Large files CAB") {
        // One LZX-21 folder of 449 frames holding another cabinet. The length and
        // CRC-32 are those of cabextract's output.
        auto archive = cab_archive::open(test::cab_dir() / "large-files-cab.cab");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        CHECK(files[0].uncompressed_size == 14689228);
        auto data = (*archive)->extract(files[0]);
        REQUIRE(data.has_value());
        CHECK(data->size() == 14689228);
        CHECK(eval_crc_32(*data) == 495674053u);
    }

    TEST_CASE("Search CAB") {
        // This file contains embedded CABs after a "hello\n" prefix
        // Our implementation doesn't search for embedded CABs, so expects InvalidSignature
        auto path = test::cab_dir() / "search.cab";
        REQUIRE(std::filesystem::exists(path));
        auto archive = cab_archive::open(path);
        // Will fail because CAB is embedded after prefix bytes
        ::test::check_error(archive, error_code::InvalidSignature);
    }
}

TEST_SUITE("CabArchive - Multi-part/Split CABs") {
    TEST_CASE("Split cabinets list their own members and extract only whole folders") {
        // A member whose folder starts or ends in another cabinet carries folder index
        // 0xFFFD (from the previous), 0xFFFE (to the next) or 0xFFFF (both). Crate opens
        // each cabinet alone and does not follow the chain, so such members are listed
        // but report FileNotInArchive, with a message that tells them from members naming a
        // folder the cabinet lacks: a current limitation. cabextract, which follows the
        // chain from split-1.cab, lists the same names and sizes.
        constexpr u32 from_previous = 0xFFFD, to_next = 0xFFFE, both = 0xFFFF;
        struct listed {
            std::string_view name;
            u64 size;
            u32 folder;
        };
        struct row {
            std::filesystem::path path;
            std::vector<listed> members;
        };
        const auto split = test::cab_dir();
        const auto multi = test::mspack_test_dir();
        const std::vector<listed> multi_members_next = {{"test1.txt", 76, to_next}, {"test2.txt", 38, to_next},
                                                        {"test3.txt", 76, to_next}};
        const std::vector<listed> multi_members_both = {{"test1.txt", 76, both}, {"test2.txt", 38, both},
                                                        {"test3.txt", 76, both}};
        const std::vector<listed> multi_members_previous = {
            {"test1.txt", 76, from_previous}, {"test2.txt", 38, from_previous}, {"test3.txt", 76, from_previous}};
        const row rows[] = {
            {split / "split-1.cab", {{"small1.bin", 2000, 0}, {"small2.bin", 8000, to_next}, {"medium1.bin", 40000, to_next}}},
            {split / "split-2.cab",
             {{"small2.bin", 8000, from_previous}, {"medium1.bin", 40000, from_previous}, {"medium2.bin", 50000, to_next}}},
            {split / "split-3.cab", {{"medium2.bin", 50000, both}}},
            {split / "split-4.cab",
             {{"medium2.bin", 50000, from_previous}, {"small3.bin", 128, to_next}, {"medium3.bin", 40000, to_next}}},
            {split / "split-5.cab", {{"small3.bin", 128, from_previous}, {"medium3.bin", 40000, from_previous}}},
            {multi / "multi_basic_pt1.cab", multi_members_next},
            {multi / "multi_basic_pt2.cab", multi_members_both},
            {multi / "multi_basic_pt3.cab", multi_members_both},
            {multi / "multi_basic_pt4.cab", multi_members_both},
            {multi / "multi_basic_pt5.cab", multi_members_previous},
        };
        size_t unresolved = 0;
        for (const auto& r : rows) {
            CAPTURE(r.path.filename().string());
            auto archive = cab_archive::open(r.path);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            const auto& files = (*archive)->files();
            CHECK(files.size() == r.members.size());
            for (size_t i = 0; i < std::min(files.size(), r.members.size()); ++i) {
                CAPTURE(files[i].name);
                CHECK(files[i].name == r.members[i].name);
                CHECK(files[i].uncompressed_size == r.members[i].size);
                CHECK(files[i].folder_index == r.members[i].folder);
                auto data = (*archive)->extract(files[i]);
                if (r.members[i].folder == 0) {
                    // small1.bin is random; cabextract's copy has this length and CRC-32.
                    CHECK(data.has_value());
                    if (!data) continue;
                    CHECK(data->size() == 2000);
                    CHECK(eval_crc_32(*data) == 316046525u);
                } else {
                    ::test::check_error(data, error_code::FileNotInArchive);
                    CHECK(data.error().message() ==
                          "CAB member continues in another cabinet, which this reader does not join");
                    ++unresolved;
                }
            }
        }
        CHECK(unresolved == 26);
    }
}

namespace {

// Contents written by testdata/cab/mszip/make_mszip.py: a folder's first block repeats a
// 16-character line, rotated by the folder number, and its second block repeats the
// final 400 bytes of the first.
byte_vector mszip_folder(size_t rotation, size_t size) {
    const std::string_view line = "0123456789ABCDEF";
    byte_vector data(size);
    for (size_t i = 0; i < size; ++i) {
        const size_t column = (i < 32768 ? i : i - 400) % 16;
        data[i] = static_cast<byte>(line[(column + rotation) % 16]);
    }
    return data;
}

void check_member(cab_archive& archive, const file_entry& entry, const byte_vector& expected) {
    CAPTURE(entry.name);
    auto data = archive.extract(entry);
    REQUIRE(data.has_value());
    CHECK(*data == expected);
    vector_output_stream sink;
    auto written = archive.extract_to(entry, sink);
    REQUIRE(written.has_value());
    CHECK(*written == expected.size());
    CHECK(sink.data() == expected);
}

} // namespace

TEST_CASE("CAB MSZIP folders keep history between data blocks") {
    const auto dir = test::cab_dir() / "mszip";
    struct cabinet {
        const char* name;
        std::vector<std::pair<size_t, size_t>> members; // folder offset and size, folder 0
    };
    for (const cabinet& c : {cabinet{"one-block.cab", {{0, 32768}}},
                             cabinet{"two-block-independent.cab", {{0, 33168}}},
                             cabinet{"two-block-dependent.cab", {{0, 33168}}},
                             cabinet{"two-members.cab", {{0, 32868}, {32868, 300}}}}) {
        CAPTURE(std::string(c.name));
        const auto folder = mszip_folder(0, 33168);
        // Members in reverse order too, so block two is decoded without a cached folder.
        for (int pass = 0; pass < 2; ++pass) {
            auto archive = cab_archive::open(dir / c.name);
            REQUIRE(archive.has_value());
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == c.members.size());
            for (size_t k = 0; k < files.size(); ++k) {
                const size_t i = pass ? files.size() - 1 - k : k;
                const auto [offset, size] = c.members[i];
                CHECK(files[i].folder_offset == offset);
                const auto first = folder.begin() + static_cast<std::ptrdiff_t>(offset);
                check_member(**archive, files[i], byte_vector(first, first + static_cast<std::ptrdiff_t>(size)));
            }
        }
    }

    // Each folder starts without history, including one decoded again after eviction from
    // the four-folder cache.
    auto archive = cab_archive::open(dir / "five-folders.cab");
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 5);
    for (size_t i : {0u, 1u, 2u, 3u, 4u, 0u, 4u, 1u}) {
        CAPTURE(i);
        CHECK(files[i].folder_index == i);
        check_member(**archive, files[i], mszip_folder(i, 33168));
    }

    // Each folder's second frame copies 50 bytes from before the folder start, which fails
    // as in zlib: a folder never reads the end of the folder decoded before it.
    for (const auto order : {std::array<size_t, 3>{0, 1, 2}, std::array<size_t, 3>{2, 1, 0}}) {
        auto history = cab_archive::open(dir / "folder-history.cab");
        REQUIRE(history.has_value());
        const auto& members = (*history)->files();
        REQUIRE(members.size() == 3);
        for (size_t i : order) {
            CAPTURE(i);
            auto data = (*history)->extract(members[i]);
            test::check_error(data, error_code::CorruptData);
            CHECK(data.error().message() == "DEFLATE match distance reaches before the data");
        }
    }
}

TEST_CASE("CAB MSZIP blocks must produce their declared length") {
    auto original = [] {
        std::ifstream in(test::cab_dir() / "mszip" / "two-block-dependent.cab", std::ios::binary);
        return byte_vector(std::istreambuf_iterator<char>(in), {});
    }();
    REQUIRE(original.size() > 80);
    const auto first = static_cast<size_t>(original[36] | (original[37] << 8)); // CFDATA of the only folder
    const size_t second = first + 8 + static_cast<size_t>(original[first + 4] | (original[first + 5] << 8));
    struct change {
        const char* name;
        size_t at;
        u16 length;
        error_code code;
        std::string_view message;
    };
    constexpr std::string_view overflow = "Output buffer too small";
    constexpr std::string_view mismatch = "MSZIP block length mismatch";
    for (const change& c : {change{"first block shorter", first + 6, 32767, error_code::OutputBufferOverflow, overflow},
                            change{"first block longer", first + 6, 32769, error_code::CorruptData, mismatch},
                            change{"second block shorter", second + 6, 399, error_code::OutputBufferOverflow, overflow},
                            change{"second block longer", second + 6, 401, error_code::CorruptData, mismatch}}) {
        CAPTURE(std::string(c.name));
        auto data = original;
        data[c.at] = static_cast<byte>(c.length);
        data[c.at + 1] = static_cast<byte>(c.length >> 8);
        auto archive = cab_archive::open(data);
        REQUIRE(archive.has_value());
        auto extracted = (*archive)->extract((*archive)->files().front());
        ::test::check_error(extracted, c.code);
        CHECK(extracted.error().message() == c.message);
    }
}

namespace {

// The word stream of testdata/cab/quantum/make_quantum.py.
byte_vector quantum_text(size_t size, u32 seed) {
    constexpr std::array<std::string_view, 10> words = {"quantum", "arithmetic", "model", "frame", "window",
                                                        "cabinet", "selector", "literal", "match", "offset"};
    byte_vector out;
    u32 x = seed;
    while (out.size() < size) {
        x = (x * 1103515245u + 12345u) & 0x7FFFFFFFu;
        const auto word = words[(x >> 16) % words.size()];
        out.insert(out.end(), word.begin(), word.end());
        if ((x >> 4) % 16 == 0) out.push_back(static_cast<byte>(x >> 8));
        out.push_back((x >> 12) % 8 == 0 ? byte{10} : byte{32});
    }
    out.resize(size);
    return out;
}

void check_quantum_member(cab_archive& archive, const file_entry& entry, const byte_vector& expected) {
    check_member(archive, entry, expected);
    auto stream = archive.extract_stream(entry);
    REQUIRE(stream.has_value());
    const byte_vector streamed(std::istreambuf_iterator<char>(**stream), {});
    CHECK(streamed == expected);
}

} // namespace

TEST_CASE("CAB Quantum folders decode as libmspack does") {
    SUBCASE("libmspack's Quantum member") {
        constexpr std::string_view text = "If you can read this, the Quantum decompressor is working!\n";
        for (const auto& path : {test::mspack_test_dir() / "mszip_lzx_qtm.cab", test::cab_dir() / "mixed.cab"}) {
            CAPTURE(path.filename().string());
            auto archive = cab_archive::open(path);
            REQUIRE(archive.has_value());
            const auto& files = (*archive)->files();
            const auto member = std::find_if(files.begin(), files.end(), [](const file_entry& f) {
                return f.name == "qtm.txt";
            });
            REQUIRE(member != files.end());
            check_quantum_member(**archive, *member, byte_vector(text.begin(), text.end()));
        }
    }

    SUBCASE("models carry over between 32 KiB blocks") {
        // Folder 0 has a 64 KiB window and three blocks; folder 1 has a 1 KiB window,
        // which wraps many times within its first block, and two.
        auto first = quantum_text(30000, 1);
        first.insert(first.end(), 700, static_cast<byte>('='));
        const auto rest = quantum_text(36336, 2);
        first.insert(first.end(), rest.begin(), rest.end());
        const auto split = first.begin() + 40000;
        const std::array<byte_vector, 3> expected = {byte_vector(first.begin(), split), byte_vector(split, first.end()),
                                                     quantum_text(33468, 3)};
        // In reverse too, so b.txt is decoded from the start of its folder on its own.
        for (const auto order : {std::array<size_t, 3>{0, 1, 2}, std::array<size_t, 3>{2, 1, 0}}) {
            auto archive = cab_archive::open(test::cab_dir() / "quantum" / "multi-block.cab");
            REQUIRE(archive.has_value());
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == 3);
            for (size_t i : order) {
                CAPTURE(files[i].name);
                check_quantum_member(**archive, files[i], expected[i]);
            }
        }
    }

    SUBCASE("a 2 MiB window uses every length and offset slot") {
        // 54 blocks whose matches reach offsets above 1.5 MiB; the selector model is
        // sorted twice. The length and CRC-32 are those of cabextract's output.
        auto archive = cab_archive::open(test::cab_dir() / "quantum" / "wide-window.cab");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        auto data = (*archive)->extract(files[0]);
        REQUIRE(data.has_value());
        CHECK(data->size() == 1751114);
        CHECK(eval_crc_32(*data) == 1892233457u);
        auto stream = (*archive)->extract_stream(files[0]);
        REQUIRE(stream.has_value());
        const byte_vector streamed(std::istreambuf_iterator<char>(**stream), {});
        CHECK(streamed == *data);
    }

    SUBCASE("a match may not run past the end of a full block") {
        // The first block's last match ends 12 bytes into the second block. cabextract
        // fails second.bin; it still extracts first.bin, which ends before the match,
        // because it decodes only up to the end of each member, while Crate decodes
        // whole folders.
        auto archive = cab_archive::open(test::cab_dir() / "quantum" / "cross-block.cab");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        for (const auto& file : files) {
            CAPTURE(file.name);
            auto data = (*archive)->extract(file);
            ::test::check_error(data, error_code::CorruptData);
        }
    }

    SUBCASE("the last, short block may end inside a match") {
        // Its final match runs 10 bytes past the 490 bytes the block declares. As in
        // cabextract, the member is the first 33258 bytes. The CRC-32 is that of its output.
        auto archive = cab_archive::open(test::cab_dir() / "quantum" / "short-tail.cab");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        auto data = (*archive)->extract(files[0]);
        REQUIRE(data.has_value());
        CHECK(data->size() == 33258);
        CHECK(eval_crc_32(*data) == 2512318451u);
    }

    SUBCASE("a match may not run past the 32 KiB frame of a short block") {
        // The only block declares 32765 bytes and its last match runs from 32760 to
        // 32780. libmspack rejects the frame, and cabextract fails the member.
        auto archive = cab_archive::open(test::cab_dir() / "quantum" / "short-cross.cab");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        CHECK(files[0].uncompressed_size == 32765);
        auto data = (*archive)->extract(files[0]);
        ::test::check_error(data, error_code::CorruptData);
    }

    SUBCASE("folders with window sizes outside 10-21 bits fail") {
        // The second byte of the folder's compression type holds its window size. Its
        // data uses 21 bits, so reading 22 or 31 as 21 would extract it.
        auto cab = test::read_file(test::cab_dir() / "quantum" / "wide-window.cab");
        REQUIRE(cab.size() > 43);
        REQUIRE(cab[42] == 2);
        REQUIRE(cab[43] == 21);
        for (const byte bits : {byte{9}, byte{22}, byte{31}}) {
            CAPTURE(int{bits});
            cab[43] = bits;
            auto archive = cab_archive::open(cab);
            REQUIRE(archive.has_value());
            auto data = (*archive)->extract((*archive)->files().front());
            ::test::check_error(data, error_code::CorruptData);
        }
    }
}

TEST_CASE("Quantum decoders are created only for window sizes of 10-21 bits") {
    // Above 31 bits the window size and the position models would overflow.
    for (const unsigned bits : {0u, 9u, 22u, 31u, 32u, 40u, ~0u}) {
        CAPTURE(bits);
        auto decoder = quantum_decompressor::create(bits);
        ::test::check_error(decoder, error_code::InvalidParameter);
    }
    for (const unsigned bits : {10u, 21u}) {
        CAPTURE(bits);
        CHECK(quantum_decompressor::create(bits).has_value());
    }
}

namespace {
    // One stored folder with one block, "abc", and one file at `offset` declaring `size` bytes.
    byte_vector cab_declaring(u32 offset, u32 size) {
        byte_vector data(73);
        std::memcpy(data.data(), "MSCF", 4);
        ::test::put_le(data, 8, data.size());
        ::test::put_le(data, 16, 44); // Files
        data[24] = 3;
        data[25] = 1;
        ::test::put_le(data, 26, 1, 2); // Folders
        ::test::put_le(data, 28, 1, 2); // Files
        ::test::put_le(data, 36, 62); // Folder data
        ::test::put_le(data, 40, 1, 2); // Blocks
        ::test::put_le(data, 44, size);
        ::test::put_le(data, 48, offset);
        data[60] = 'a';
        ::test::put_le(data, 66, 3, 2);
        ::test::put_le(data, 68, 3, 2);
        std::memcpy(data.data() + 70, "abc", 3);
        return data;
    }
}

TEST_CASE("CAB refuses a folder whose members reach past 1 GiB") {
    for (u32 offset : {0u, 2u}) {
        CAPTURE(offset);
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = cab_archive::open(cab_declaring(offset, (u32{1} << 30) - offset + 1));
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::AllocationLimitExceeded);
    }
    auto archive = cab_archive::open(cab_declaring(1, 2));
    REQUIRE(archive);
    CHECK((*archive)->extract((*archive)->files().front()).value() == byte_vector{'b', 'c'});
}

TEST_CASE("CAB decodes a folder whose members reach 1 GiB into memory that follows the output") {
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = cab_archive::open(cab_declaring(0, u32{1} << 30));
    REQUIRE(archive);
    // The folder holds three bytes.
    ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::CorruptData);
}

namespace {
    // One MSZIP frame of 32 KiB of zeros in fixed codes: a zero, 127 copies of 258 bytes
    // at distance 1, another zero and the end of the block.
    byte_vector zero_frame() {
        byte_vector frame{'C', 'K'};
        unsigned bits = 0, count = 0;
        auto put = [&](unsigned value, unsigned n) { // Least significant bit first
            for (unsigned i = 0; i < n; ++i) {
                bits |= ((value >> i) & 1u) << count;
                if (++count == 8) {
                    frame.push_back(static_cast<byte>(bits));
                    bits = count = 0;
                }
            }
        };
        auto code = [&](unsigned value, unsigned n) { // Huffman codes, most significant bit first
            for (unsigned i = n; i-- > 0;) put(value >> i, 1);
        };
        put(1, 1); // Final block
        put(1, 2); // Fixed codes
        code(0x30, 8);
        for (int i = 0; i < 127; ++i) {
            code(0xC5, 8); // Length 258
            code(0, 5);    // Distance 1
        }
        code(0x30, 8);
        code(0, 7); // End of block
        if (count) frame.push_back(static_cast<byte>(bits));
        return frame;
    }

    // One MSZIP folder of `frames` frames of zeros, all of it one file.
    byte_vector cab_of_zeros(u16 frames) {
        const auto frame = zero_frame();
        byte_vector data(62);
        std::memcpy(data.data(), "MSCF", 4);
        ::test::put_le(data, 16, 44); // Files
        data[24] = 3;
        data[25] = 1;
        ::test::put_le(data, 26, 1, 2); // Folders
        ::test::put_le(data, 28, 1, 2); // Files
        ::test::put_le(data, 36, 62); // Folder data
        ::test::put_le(data, 40, frames, 2);
        ::test::put_le(data, 42, 1, 2); // MSZIP
        ::test::put_le(data, 44, u64{frames} * 32768);
        data[60] = 'a';
        for (u16 i = 0; i < frames; ++i) {
            const size_t at = data.size();
            data.resize(at + 8);
            ::test::put_le(data, at + 4, frame.size(), 2);
            ::test::put_le(data, at + 6, 32768, 2);
            data.insert(data.end(), frame.begin(), frame.end());
        }
        ::test::put_le(data, 8, data.size());
        return data;
    }
}

TEST_CASE("CAB reports running out of memory for a member's copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    constexpr u16 frames = 3072; // 96 MiB
    auto archive = cab_archive::open(cab_of_zeros(frames));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    REQUIRE(entry.uncompressed_size == u64{frames} * 32768);
    // This decodes the folder and keeps it.
    auto whole = (*archive)->extract(entry);
    REQUIRE(whole);
    CHECK(whole->size() == entry.uncompressed_size);
    CHECK(std::all_of(whole->begin(), whole->end(), [](byte b) { return b == 0; }));
    // A copy of the member out of the kept folder needs far more than this room, and the
    // allocator has no block of its size left.
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(static_cast<size_t>(entry.uncompressed_size));
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}

TEST_CASE("CAB lists DOS attributes and its own UTF-8 name bit") {
    const std::pair<const char*, const char*> cases[] = {
        {"case-utf8.cab", "archive utf8"},
        {"mspack/filename-read-violation-2.cab", "readonly hidden system archive utf8"},
        {"mspack/cve-2017-11423-fname-overread.cab", "hidden"},
        {"mspack/filename-read-violation-4.cab", "utf8"},
    };
    for (const auto& [sample, expected] : cases) {
        CAPTURE(std::string(sample));
        auto archive = cab_archive::open(test::cab_dir() / sample);
        REQUIRE(archive);
        REQUIRE_FALSE((*archive)->files().empty());
        CHECK(::test::attribute_string((*archive)->files().front().attribs) == std::string(expected));
    }
}

namespace {
    // The MS-CAB checksum of a data block as libmspack computes it: the XOR of the data's
    // little-endian 32-bit words, its last one to three bytes taken as one value with the
    // first byte highest, then the word that holds the block's two sizes.
    u32 block_checksum(byte_span data, u16 uncompressed) {
        u32 sum = 0;
        size_t i = 0;
        for (; i + 4 <= data.size(); i += 4) {
            sum ^= u32{data[i]} | u32{data[i + 1]} << 8 | u32{data[i + 2]} << 16 | u32{data[i + 3]} << 24;
        }
        u32 tail = 0;
        for (; i < data.size(); ++i) tail = tail << 8 | data[i];
        return sum ^ tail ^ (static_cast<u32>(data.size()) | u32{uncompressed} << 16);
    }

    // The blocks of a cabinet's folder: where each header starts.
    std::vector<size_t> block_offsets(const byte_vector& cab, size_t folder_entry, size_t reserve = 0) {
        size_t at = cab[folder_entry] | size_t{cab[folder_entry + 1]} << 8 | size_t{cab[folder_entry + 2]} << 16;
        const size_t count = cab[folder_entry + 4] | size_t{cab[folder_entry + 5]} << 8;
        std::vector<size_t> offsets;
        for (size_t k = 0; k < count; ++k) {
            offsets.push_back(at);
            at += 8 + reserve + (cab[at + 4] | size_t{cab[at + 5]} << 8);
        }
        return offsets;
    }

    // A stored cabinet: one folder of three 128-byte blocks with their checksums, and
    // members a and b in block 0, c from block 0 to block 2 and d in block 2.
    byte_vector stored_three_blocks() {
        byte_vector data(36 + 8);
        std::memcpy(data.data(), "MSCF", 4);
        ::test::put_le(data, 16, 44);
        data[24] = 3;
        data[25] = 1;
        ::test::put_le(data, 26, 1, 2);
        ::test::put_le(data, 28, 4, 2);
        ::test::put_le(data, 40, 3, 2);
        const std::array<std::pair<const char*, std::pair<u32, u32>>, 4> members{
            {{"a.bin", {0, 60}}, {"b.bin", {60, 60}}, {"c.bin", {120, 180}}, {"d.bin", {300, 84}}}};
        for (const auto& [name, extent] : members) {
            const size_t at = data.size();
            data.resize(at + 16);
            ::test::put_le(data, at, extent.second);
            ::test::put_le(data, at + 4, extent.first);
            ::test::put_le(data, at + 10, 0x5921, 2);
            ::test::put_le(data, at + 14, 0x20, 2);
            data.insert(data.end(), name, name + std::strlen(name) + 1);
        }
        ::test::put_le(data, 36, data.size());
        for (size_t k = 0; k < 3; ++k) {
            byte_vector block(128);
            for (size_t i = 0; i < block.size(); ++i) block[i] = static_cast<byte>((k * 128 + i) * 7 + 3);
            const size_t at = data.size();
            data.resize(at + 8);
            ::test::put_le(data, at, block_checksum(block, 128));
            ::test::put_le(data, at + 4, 128, 2);
            ::test::put_le(data, at + 6, 128, 2);
            data.insert(data.end(), block.begin(), block.end());
        }
        ::test::put_le(data, 8, data.size());
        return data;
    }

    // Each member's extraction, by extract and extract_to: "ok" and its size, or the error.
    std::vector<std::string> cab_outcomes(const byte_vector& cab) {
        std::vector<std::string> out;
        auto archive = cab_archive::open(cab);
        REQUIRE(archive.has_value());
        for (const auto& entry : (*archive)->files()) {
            auto data = (*archive)->extract(entry);
            vector_output_stream sink;
            auto written = (*archive)->extract_to(entry, sink);
            const std::string one = data ? "ok " + std::to_string(data->size()) : std::string(data.error().message());
            const std::string two =
                written ? "ok " + std::to_string(*written) : std::string(written.error().message());
            CHECK(one == two);
            if (!data) CHECK(data.error().code() == error_code::InvalidChecksum);
            out.push_back(entry.name + ": " + one);
        }
        return out;
    }
}

TEST_CASE("CAB checks the checksums of the data blocks a member needs") {
    // cabextract (libmspack) fails a member with "checksum error" once a block it needs
    // has a non-zero checksum that differs from its data's; members in the blocks before
    // it extract. A zero checksum means none.
    const auto good = stored_three_blocks();
    const auto blocks = block_offsets(good, 36);
    REQUIRE(blocks.size() == 3);
    CHECK(cab_outcomes(good) ==
          std::vector<std::string>{"a.bin: ok 60", "b.bin: ok 60", "c.bin: ok 180", "d.bin: ok 84"});
    auto damaged = [&](size_t block, size_t offset, u8 mask) {
        auto data = good;
        data[blocks[block] + offset] ^= mask;
        return data;
    };
    const std::string block_0 = "CAB data block 0 of folder 0 fails its checksum";
    const std::string block_1 = "CAB data block 1 of folder 0 fails its checksum";
    const std::string block_2 = "CAB data block 2 of folder 0 fails its checksum";
    // cabextract writes b.bin from the damaged block 0 with OK, its bytes wrong; Crate
    // fails every member of the block.
    CHECK(cab_outcomes(damaged(0, 8 + 5, 0x10)) ==
          std::vector<std::string>{"a.bin: " + block_0, "b.bin: " + block_0, "c.bin: " + block_0, "d.bin: " + block_0});
    for (const auto& variant : {damaged(1, 8 + 5, 0x10), damaged(1, 0, 0x01), damaged(1, 3, 0x80)}) {
        CHECK(cab_outcomes(variant) ==
              std::vector<std::string>{"a.bin: ok 60", "b.bin: ok 60", "c.bin: " + block_1, "d.bin: " + block_1});
    }
    CHECK(cab_outcomes(damaged(2, 8 + 127, 0x01)) ==
          std::vector<std::string>{"a.bin: ok 60", "b.bin: ok 60", "c.bin: " + block_2, "d.bin: " + block_2});
    // The sizes are covered too, the reserved bytes are not.
    auto resized = good;
    resized[blocks[1] + 6] = 127;
    CHECK(cab_outcomes(resized)[2] == "c.bin: " + block_1);
    auto unchecked = damaged(1, 8 + 5, 0x10);
    ::test::put_le(unchecked, blocks[1], 0);
    CHECK(cab_outcomes(unchecked) ==
          std::vector<std::string>{"a.bin: ok 60", "b.bin: ok 60", "c.bin: ok 180", "d.bin: ok 84"});

    // Real cabinets: each folder of mszip_lzx_qtm.cab is one block, and only the member
    // of the damaged folder fails, as with cabextract.
    const auto mixed = ::test::read_file(test::cab_dir() / "mspack" / "mszip_lzx_qtm.cab");
    for (size_t folder = 0; folder < 3; ++folder) {
        CAPTURE(folder);
        auto data = mixed;
        const size_t block = block_offsets(mixed, 36 + 8 * folder)[0];
        data[block + 8 + 20] ^= 0x01;
        const auto outcomes = cab_outcomes(data);
        REQUIRE(outcomes.size() == 3);
        for (size_t i = 0; i < 3; ++i) {
            CHECK((outcomes[i].find("CAB data block 0 of folder " + std::to_string(folder) + " fails its checksum") !=
                   std::string::npos) == (i == folder));
        }
    }
    // large-files-cab.cab: one member in 449 LZX blocks; a flip in the data or the
    // checksum of block 200 fails it, and dir.cab's one block likewise.
    const auto large = ::test::read_file(test::cab_dir() / "large-files-cab.cab");
    const auto large_blocks = block_offsets(large, 36);
    REQUIRE(large_blocks.size() == 449);
    for (const size_t offset : {size_t{3}, size_t{8 + 10}}) {
        auto data = large;
        data[large_blocks[200] + offset] ^= 0x80;
        CHECK(cab_outcomes(data) ==
              std::vector<std::string>{"large-files.cab: CAB data block 200 of folder 0 fails its checksum"});
    }
    auto dir = ::test::read_file(test::cab_dir() / "dir.cab");
    dir[block_offsets(dir, 36)[0] + 8 + 20] ^= 0x01;
    for (const auto& outcome : cab_outcomes(dir)) {
        CHECK(outcome.find("CAB data block 0 of folder 0 fails its checksum") != std::string::npos);
    }
}
