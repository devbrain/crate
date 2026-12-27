#include "temp_directory.hh"
#include "check_error.hh"
#include "address_space_limit.hh"
#include "fixture_io.hh"
#include "member_check.hh"
#include "binary_fixture.hh"
#include "finish_within.hh"
#include <doctest/doctest.h>
#include <crate/core/crc.hh>
#include <crate/formats/chm.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <iterator>
#include <optional>
#include <sstream>
#include <string>
#include <tuple>
#include <utility>
#include <vector>

using namespace crate;

TEST_SUITE("ChmArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = chm_archive::open(invalid_data);
        ::test::check_error(archive, error_code::InvalidSignature);
    }

    TEST_CASE("Truncated header") {
        // Just the signature
        std::array<u8, 4> truncated = {'I', 'T', 'S', 'F'};
        auto archive = chm_archive::open(truncated);
        ::test::check_error(archive, error_code::TruncatedArchive);
    }

    TEST_CASE("An ITSF header whose directory offset is 0 has no ITSP header") {
        // ITSF, version 3, header length 60; the directory offset at 72 stays 0.
        byte_vector chm_data(128, 0);
        ::test::put_le(chm_data, 0, 0x46535449);
        chm_data[4] = 3;
        chm_data[8] = 60;
        auto archive = chm_archive::open(chm_data);
        test::check_error(archive, error_code::InvalidHeader);
        CHECK(archive.error().message() == "Invalid ITSP header");
    }

    // libmspack refuses such a directory, first for its chunk size, then for its count.
    TEST_CASE("An ITSP header with no directory chunks fails") {
        // The directory at 100, 100 bytes long, holds an ITSP header whose fields are 0.
        byte_vector chm_data(256, 0);
        ::test::put_le(chm_data, 0, 0x46535449);
        chm_data[4] = 3;
        chm_data[8] = 96;
        ::test::put_le(chm_data, 72, 100, 8);
        ::test::put_le(chm_data, 80, 100, 8);
        ::test::put_le(chm_data, 100, 0x50535449);
        auto archive = chm_archive::open(chm_data);
        test::check_error(archive, error_code::InvalidHeader);
        CHECK(archive.error().message() == "CHM directory chunks are smaller than a PMGL header");
        ::test::put_le(chm_data, 116, 4096);
        archive = chm_archive::open(chm_data);
        test::check_error(archive, error_code::InvalidHeader);
        CHECK(archive.error().message() == "CHM directory has no chunks");
    }
}

TEST_CASE("CHM CVE and damaged files open, list and extract as pinned") {
    // libmspack's test files: the open's error, or each listed member's name, size and
    // section with either the CRC-32 of its bytes or its error.
    struct member {
        const char* name;
        u64 size;
        u32 section;
        u32 crc = 0;
        error_code code = error_code::Success;
        const char* message = "";
    };
    struct row {
        const char* fixture;
        error_code open_code;  // Success when the file opens
        const char* open_message;
        std::vector<member> members;
    };
    const auto cut = error_code::TruncatedArchive;
    const char* records_cut = "CHM compression metadata extends beyond the input";
    // Both files end where section 0 starts, so the compression records they list lie
    // past the end; libmspack lists the same six members (and two Crate skips: #SYSTEM
    // without '/', and an empty $FIftiMain) and fails to read each of the six.
    const std::vector<member> blank_names = {
        {"$OBJINST", 2751, 1, 0, cut, records_cut},
        {"$WWAssociativeLinks/Property", 4, 1, 0, cut, records_cut},
        {"$WWKeywordLinks/Property", 4, 1, 0, cut, records_cut},
        {"Documents/Index.hhk", 203, 1, 0, cut, records_cut},
        {"Documents/Table of Contents.hhc", 433, 1, 0, cut, records_cut},
        {"Documents/test1.html", 61, 1, 0, cut, records_cut},
    };
    const row rows[] = {
        {"cve-2015-4467-reset-interval-zero.chm.xor", error_code::InvalidSignature, "Not a valid CHM file", {}},
        {"cve-2017-6419-lzx-negative-spaninfo.chm", error_code::InvalidSignature, "Not a valid CHM file", {}},
        {"cve-2018-14679-off-by-one.chm", error_code::InvalidHeader, "Invalid ITSP header", {}},
        // After a few entries each page holds bytes that are not entries. libmspack lists
        // the entries before them (/#IDXHDR; /#IDXHDR, /#ITBITS and an empty entry;
        // /#IDXHDR, /#STRINGS and a 6-byte /#SYSTEM) and warns that the contents are corrupt;
        // Crate, which cannot list a chunk in part, fails the open.
        {"cve-2015-4468-namelen-bounds.chm", error_code::InvalidHeader,
         "CHM directory entry holds an encoded integer longer than 9 bytes", {}},
        {"cve-2015-4469-namelen-bounds.chm", error_code::InvalidHeader,
         "CHM directory entry holds an encoded integer longer than 9 bytes", {}},
        {"cve-2015-4472-namelen-bounds.chm", error_code::InvalidHeader,
         "CHM directory entry's name runs past the end of its chunk", {}},
        {"cve-2018-14680-blank-filenames.chm", error_code::Success, "", blank_names},
        {"cve-2018-18585-blank-filenames.chm", error_code::Success, "", blank_names},
        // generate.pl's names here, "1" and U+0100, then a run of 'x' and "::", lack the '/'.
        {"cve-2018-14682-unicode-u100.chm", error_code::Success, "", {}},
        {"cve-2019-1010305-name-overread.chm", error_code::Success, "", {}},
    };
    for (const auto& r : rows) {
        const std::string fixture = r.fixture;
        CAPTURE(fixture);
        auto archive = chm_archive::open(test::chm_dir() / fixture);
        if (r.open_code != error_code::Success) {
            test::check_error(archive, r.open_code);
            CHECK(archive.error().message() == r.open_message);
            continue;
        }
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == r.members.size());
        for (size_t i = 0; i < files.size(); ++i) {
            const auto& m = r.members[i];
            CAPTURE(std::string(m.name));
            CHECK(files[i].name == m.name);
            CHECK(files[i].uncompressed_size == m.size);
            CHECK(files[i].folder_index == m.section);
            auto data = (*archive)->extract(files[i]);
            if (m.code == error_code::Success) {
                REQUIRE(data.has_value());
                CHECK(data->size() == m.size);
                CHECK(eval_crc_32(*data) == m.crc);
            } else {
                test::check_error(data, m.code);
                CHECK(data.error().message() == m.message);
            }
        }
    }
}

namespace {
    // With CRATE_CHM_DUMP naming a directory, a test writes its crafted CHMs there, for
    // libmspack's chmd to read.
    void dump_chm(const byte_vector& chm, const std::string& name) {
        if (const char* dir = std::getenv("CRATE_CHM_DUMP")) {
            std::ofstream(std::string(dir) + "/" + name + ".chm", std::ios::binary)
                .write(reinterpret_cast<const char*>(chm.data()), static_cast<std::streamsize>(chm.size()));
        }
    }

    // make_records.py's /packed.txt, and the offset of records.chm's ControlData record:
    // section 0 starts at 716 and the record is its first.
    constexpr std::string_view records_packed = "Packed in section 1 by one LZX verbatim block.\n";
    constexpr size_t records_control = 716;
}

TEST_CASE("CHM section 1 needs its Content and ControlData records and a ResetTable or SpanInfo record") {
    // make_records.py's files: /packed.txt in the LZX section, /stored.txt in section 0,
    // and copies whose record of each kind is renamed. libmspack extracts both members of
    // records.chm and fails /packed.txt in each copy, which has no SpanInfo record to read
    // section 1 without its reset table.
    const std::string packed(records_packed);
    const std::string stored = "Stored in section 0 of records.chm.\n";
    const auto bytes = [](const std::string& text) { return byte_vector(text.begin(), text.end()); };
    struct row {
        const char* fixture;
        size_t size;  // bytes of the file to open
        error_code code;
        const char* message;
    };
    const auto all = SIZE_MAX;
    const row rows[] = {
        {"records.chm", all, error_code::Success, ""},
        {"records-no-content.chm", all, error_code::InvalidHeader,
         "CHM has no ::DataSpace/Storage/MSCompressed/Content record"},
        {"records-no-control.chm", all, error_code::InvalidHeader,
         "CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record"},
        {"records-no-reset.chm", all, error_code::InvalidHeader,
         "CHM has no valid ::DataSpace/Storage/MSCompressed/Transform/.../ResetTable or SpanInfo record"},
        // Cut inside the compressed stream, which libmspack reads to the end of the input
        // whatever its Content record says, and runs out of; the other records and
        // /stored.txt are whole.
        {"records.chm", 829, error_code::TruncatedArchive, "Compressed content extends beyond archive data"},
    };
    for (const auto& r : rows) {
        const std::string fixture = r.fixture;
        CAPTURE(fixture);
        CAPTURE(r.size);
        auto data = ::test::read_file(test::chm_dir() / fixture);
        REQUIRE(data.size() == 1018);
        data.resize(std::min(data.size(), r.size));
        dump_chm(data, "needs-" + fixture + "-" + std::to_string(data.size()));
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        CHECK(files[0].name == "packed.txt");
        CHECK(files[0].folder_index == 1);
        CHECK(files[1].name == "stored.txt");
        CHECK(files[1].folder_index == 0);
        auto section0 = (*archive)->extract(files[1]);
        REQUIRE(section0.has_value());
        CHECK(*section0 == bytes(stored));
        // Each row reports its own outcome, so a failure here leaves the others to run.
        auto result = (*archive)->extract(files[0]);
        CHECK(result.has_value() == (r.code == error_code::Success));
        if (result) {
            CHECK(*result == bytes(packed));
        } else {
            CHECK(result.error().code() == r.code);
            CHECK(result.error().message() == std::string_view(r.message));
        }
    }
}

TEST_CASE("CHM finds a compression record whose name differs only in case, as libmspack does") {
    // Without a record's exact name, libmspack searches the sorted directory ignoring case.
    // records.chm with one record's name in capitals extracts /packed.txt.
    for (const std::string name : {"Content", "ControlData", "ResetTable"}) {
        CAPTURE(name);
        auto data = ::test::read_file(test::chm_dir() / "records.chm");
        auto it = std::search(data.begin(), data.end(), name.begin(), name.end());
        REQUIRE(it != data.end());
        std::transform(it, it + static_cast<std::ptrdiff_t>(name.size()), it,
                       [](byte c) { return c >= 'a' && c <= 'z' ? static_cast<byte>(c - 'a' + 'A') : c; });
        dump_chm(data, "case-" + name);
        auto archive = chm_archive::open(data);
        REQUIRE(archive);
        auto result = (*archive)->extract((*archive)->files().at(0));
        REQUIRE(result);
        CHECK(std::string(result->begin(), result->end()) == records_packed);
    }
    // The search also finds an entry in a section past 1, which libmspack does not list
    // and takes for section 1: the Content record's offset counts whatever its section,
    // a ControlData record outside section 0 cannot be read.
    for (const std::string name : {"Content", "ControlData"}) {
        CAPTURE(name);
        auto data = ::test::read_file(test::chm_dir() / "records.chm");
        const std::string entry = "::DataSpace/Storage/MSCompressed/" + name;
        auto it = std::search(data.begin(), data.end(), entry.begin(), entry.end());
        REQUIRE(it != data.end());
        it += static_cast<std::ptrdiff_t>(entry.size());
        REQUIRE(*it == 0);
        *it = 2;
        dump_chm(data, "section2-" + name);
        auto archive = chm_archive::open(data);
        REQUIRE(archive);
        auto result = (*archive)->extract((*archive)->files().at(0));
        if (name == "Content") {
            REQUIRE(result);
            CHECK(std::string(result->begin(), result->end()) == records_packed);
        } else {
            ::test::check_error(result, error_code::InvalidHeader,
                                "CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record");
        }
    }
}

TEST_CASE("CHM uses a ControlData record only where libmspack does") {
    // records.chm with its ControlData fields replaced: the count of words after it, the
    // version, the reset interval and the window, both in 32 KiB frames for version 2 and
    // in bytes for version 1. libmspack master extracts /packed.txt where the row is valid
    // and refuses the record elsewhere; it never reads the word count.
    struct row {
        u32 count, version, reset, window;
        bool valid;
    };
    const row rows[] = {
        {6, 2, 1, 1, true}, {5, 2, 1, 1, true}, {0, 2, 1, 1, true}, {6, 2, 2, 1, true},
        {6, 1, 32768, 32768, true}, {6, 1, 65536, 32768, true},
        // Versions other than 1 and 2
        {6, 0, 1, 1, false}, {6, 3, 1, 1, false},
        // Windows other than 32 KiB to 2 MiB in powers of two
        {6, 2, 1, 0, false}, {6, 2, 1, 3, false}, {6, 1, 32768, 32769, false},
        // Reset intervals that are zero or not whole frames
        {6, 2, 0, 1, false}, {6, 1, 0, 32768, false}, {6, 1, 1, 32768, false},
        {6, 1, 16384, 32768, false}, {6, 1, 49152, 32768, false},
        // libmspack's interval is an int: 2^31 - 32768 bytes is the largest
        {6, 2, 0xFFFF, 1, true}, {6, 1, 0x7FFF8000, 32768, true},
        {6, 2, 0x10000, 1, false}, {6, 1, 0x80000000, 32768, false},
    };
    const auto original = ::test::read_file(test::chm_dir() / "records.chm");
    REQUIRE(std::string_view(reinterpret_cast<const char*>(original.data()) + records_control + 4, 4) == "LZXC");
    for (const auto& r : rows) {
        CAPTURE(r.count);
        CAPTURE(r.version);
        CAPTURE(r.reset);
        CAPTURE(r.window);
        auto data = original;
        ::test::put_le(data, records_control, r.count);
        ::test::put_le(data, records_control + 8, r.version);
        ::test::put_le(data, records_control + 12, r.reset);
        ::test::put_le(data, records_control + 16, r.window);
        dump_chm(data, "control-" + std::to_string(r.count) + "-" + std::to_string(r.version) + "-" +
                           std::to_string(r.reset) + "-" + std::to_string(r.window));
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        auto result = (*archive)->extract(files[0]);
        CHECK(result.has_value() == r.valid);
        if (result) {
            CHECK(std::string(result->begin(), result->end()) == records_packed);
        } else {
            CHECK(result.error().code() == error_code::InvalidHeader);
            CHECK(result.error().message() ==
                  std::string_view("CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record"));
        }
    }
}

TEST_CASE("CHM reports a ControlData window that does not fit the stream") {
    // records.chm's stream was made for a 32 KiB window. Read with a larger one, its trees
    // shift and one stops being a complete code, where libmspack master fails too; the
    // member has no checksum that would catch the wrong bytes otherwise.
    struct row {
        u32 version, window;
        const char* message;
    };
    const row rows[] = {
        {2, 2, "LZX pretree is not a complete code"},
        {1, 65536, "LZX pretree is not a complete code"},
        {2, 64, "LZX main tree is not a complete code"},
    };
    const auto original = ::test::read_file(test::chm_dir() / "records.chm");
    for (const auto& r : rows) {
        CAPTURE(r.version);
        CAPTURE(r.window);
        auto data = original;
        ::test::put_le(data, records_control + 8, r.version);
        ::test::put_le(data, records_control + 12, r.version == 2 ? 1 : 32768);
        ::test::put_le(data, records_control + 16, r.window);
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        auto result = (*archive)->extract((*archive)->files().at(0));
        ::test::check_error(result, error_code::InvalidHuffmanTable);
        CHECK(result.error().message() == std::string_view(r.message));
    }
}

TEST_CASE("CHM reads a ResetTable record as libmspack does") {
    // records.chm with a field of its ResetTable record replaced. records.chm has no
    // SpanInfo record, so without a usable table entry libmspack master has no section length
    // and refuses /packed.txt; it never reads the compressed length. Each row gives the
    // field's offset in the record and its width.
    constexpr size_t reset = records_control + 28;
    const std::string ok = "ok";
    const std::string no_table =
        "InvalidHeader CHM has no valid ::DataSpace/Storage/MSCompressed/Transform/.../ResetTable or SpanInfo record";
    struct row {
        const char* field;
        size_t at, width;
        u64 value;
        std::string outcome;
    };
    const row rows[] = {
        {"unchanged", 4, 4, 1, ok},
        // Frames of 32 KiB, of which libmspack reads the low 32 bits
        {"frame length", 32, 4, 4096, no_table},
        {"frame length", 32, 8, 0x1'0000'8000, ok},
        // An entry for the member's reset interval, of 4 or 8 bytes, inside the record
        {"entries", 4, 4, 0, no_table},
        {"entry size", 8, 4, 2, no_table},
        {"entry size", 8, 4, 16, no_table},
        {"entry size", 8, 4, 4, ok},
        {"entries' offset", 12, 4, 41, no_table},
        // The section's length is padded to whole intervals in a signed 64-bit length.
        // libmspack takes a length of 0 for an unknown one and writes one byte of
        // /packed.txt with success; Crate refuses it (docs/QUALITY.md).
        {"uncompressed length", 16, 8, 0, "InvalidHeader CHM ResetTable record gives section 1 a length of zero"},
        {"uncompressed length", 16, 8, (u64{1} << 63) - 32768, ok},
        {"uncompressed length", 16, 8, (u64{1} << 63) - 32767,
         "InvalidHeader CHM ResetTable record gives section 1 a length past 2^63"},
        // libmspack refuses a negative length, and then the whole table.
        {"uncompressed length", 16, 8, u64{1} << 63, no_table},
        {"compressed length", 24, 8, 0, ok},
        {"compressed length", 24, 8, ~u64{0}, ok},
        // Where the interval starts in the compressed content, which libmspack refuses
        // when it is negative, and past the input
        {"entry", 40, 8, u64{1} << 63, no_table},
        {"entry", 40, 8, (u64{1} << 63) - 1, "TruncatedArchive Compressed content extends beyond archive data"},
    };
    const auto original = ::test::read_file(test::chm_dir() / "records.chm");
    REQUIRE(original[reset + 8] == 8);
    for (const auto& r : rows) {
        CAPTURE(std::string(r.field));
        CAPTURE(r.value);
        auto data = original;
        ::test::put_le(data, reset + r.at, r.value, r.width);
        dump_chm(data, "reset-" + std::to_string(r.at) + "-" + std::to_string(r.value));
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        auto result = (*archive)->extract((*archive)->files().at(0));
        std::string outcome = ok;
        if (!result) {
            const auto code = result.error().code();
            outcome = code == error_code::InvalidHeader ? "InvalidHeader "
                    : code == error_code::TruncatedArchive ? "TruncatedArchive " : "another code ";
            outcome += result.error().message();
        } else if (std::string_view(reinterpret_cast<const char*>(result->data()), result->size()) != records_packed) {
            outcome = "other bytes";
        }
        CHECK(outcome == r.outcome);
    }
}

TEST_CASE("CHM places section 0 where a version 3 header says, as libmspack does") {
    // records-cs0.chm keeps section 0 before the directory and gives it the offset 0, as
    // 7-zip.chm does; records.chm puts it after the directory, where its header says. The
    // field exists from version 3: earlier versions place section 0 after the directory
    // chunks. Each row gives /stored.txt (section 0) and /packed.txt (section 1) as
    // libmspack master extracts them: the text, other bytes, or a refusal. libmspack does
    // not open the rows past the input, as their offset passes the file length that
    // header section 0 declares; Crate lists them and refuses each member.
    const std::string stored = "Stored in section 0 of records.chm.\n";
    const std::string ok = "ok";
    const std::string truncated_member = "TruncatedArchive CHM member extends beyond its section";
    const std::string truncated_records = "TruncatedArchive CHM compression metadata extends beyond the input";
    const std::string no_control = "InvalidHeader CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record";
    struct row {
        const char* fixture;
        u32 version;
        u64 offset;  // the version 3 header's section 0 offset, or keep_offset
        std::string stored, packed;
    };
    constexpr u64 keep_offset = ~u64{0} - 1;
    const row rows[] = {
        {"records-cs0.chm", 3, keep_offset, ok, ok},
        {"records-cs0.chm", 4, keep_offset, ok, ok},
        {"records.chm", 3, keep_offset, ok, ok},
        // Before version 3, section 0 follows the directory whatever the field holds.
        {"records-cs0.chm", 2, keep_offset, truncated_member, truncated_records},
        {"records.chm", 2, 0, ok, ok},
        // From the start of the file, records.chm's records read header bytes.
        {"records.chm", 3, 0, "other", no_control},
        {"records.chm", 3, 1018, truncated_member, truncated_records},
        {"records.chm", 3, 1019, truncated_member, truncated_records},
        {"records.chm", 3, ~u64{0}, truncated_member, truncated_records},
    };
    for (const auto& r : rows) {
        const std::string fixture = r.fixture;
        CAPTURE(fixture);
        CAPTURE(r.version);
        CAPTURE(r.offset);
        auto data = ::test::read_file(test::chm_dir() / fixture);
        REQUIRE(data.size() == 1018);
        ::test::put_le(data, 4, r.version);
        if (r.offset != keep_offset) ::test::put_le(data, 0x58, r.offset, 8);
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        REQUIRE(files[0].name == "packed.txt");
        REQUIRE(files[1].name == "stored.txt");
        auto outcome = [&](const file_entry& entry, std::string_view text) -> std::string {
            auto result = (*archive)->extract(entry);
            if (!result) {
                const auto code = result.error().code();
                const char* name = code == error_code::TruncatedArchive ? "TruncatedArchive"
                                 : code == error_code::InvalidHeader ? "InvalidHeader" : "another code";
                return name + (" " + std::string(result.error().message()));
            }
            return std::string(result->begin(), result->end()) == text ? ok : "other";
        };
        CHECK(outcome(files[1], stored) == r.stored);
        CHECK(outcome(files[0], records_packed) == r.packed);
    }
}

TEST_CASE("CHM places section 0 before version 3 after an 84-byte directory header, as libmspack does") {
    // records.chm as version 2 whose directory header declares 84 + 512 bytes and two
    // chunks of 512, with a copy of its chunk after the chunk. libmspack reads the first
    // chunk after the 84 bytes it reads of the header, Crate after the declared length:
    // both list the same entries. For both, section 0 follows 84 bytes and two chunks.
    constexpr size_t itsp = 120, chunk = 204, chunk_size = 512;
    const std::string stored = "Stored in section 0 of records.chm.\n";
    auto data = ::test::read_file(test::chm_dir() / "records.chm");
    REQUIRE(data.size() == 1018);
    const byte_vector copy(data.begin() + chunk, data.begin() + chunk + chunk_size);
    data.insert(data.begin() + chunk + chunk_size, copy.begin(), copy.end());
    ::test::put_le(data, 4, 2);                               // version
    ::test::put_le(data, 0x50, 84 + 2 * chunk_size, 8);       // directory length
    ::test::put_le(data, 0x68, data.size(), 8);               // file length, header section 0
    ::test::put_le(data, itsp + 8, 84 + chunk_size);          // directory header length
    ::test::put_le(data, itsp + 44, 2);                       // directory chunks
    dump_chm(data, "itsp-length");
    auto archive = chm_archive::open(data);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    REQUIRE(files[0].name == "packed.txt");
    REQUIRE(files[1].name == "stored.txt");
    for (const auto& [entry, text] : {std::pair{&files[0], std::string(records_packed)}, std::pair{&files[1], stored}}) {
        CAPTURE(entry->name);
        auto result = (*archive)->extract(*entry);
        REQUIRE(result);
        CHECK(std::string(result->begin(), result->end()) == text);
    }
}

namespace {
    // generate.pl's ENCINT values for its encints-*.chm files, in directory order; entry
    // 20 and later need more than 64 bits.
    constexpr u64 generate_pl_values[] = {
        127, 128, 16383, 16384, 2097151, 2097152, 268435455, 268435456, 2147483647, 2147483648,
        34359738367, 34359738368, 4398046511103, 4398046511104, 562949953421311, 562949953421312,
        72057594037927935, 72057594037927936, 9223372036854775807, u64{1} << 63};

    struct generate_pl_file {
        const char* name;
        bool offsets;  // the value is the offset, else 1
        bool lengths;  // the value is the length, else 1
        u64 max_good;  // names start "good" up to this value, "bad" after
    };
    constexpr generate_pl_file generate_pl_files[] = {
        {"encints-32bit-offsets.chm", true, false, 2147483647},
        {"encints-32bit-lengths.chm", false, true, 2147483647},
        {"encints-32bit-both.chm", true, true, 2147483647},
        {"encints-64bit-offsets.chm", true, false, 9223372036854775807},
        {"encints-64bit-lengths.chm", false, true, 9223372036854775807},
        {"encints-64bit-both.chm", true, true, 9223372036854775807},
    };

    // generate.pl's layout: the ITSP header at 112 and one PMGL page of 4096 bytes after it.
    constexpr size_t generate_pl_page = 112 + 84;

    // Start of each directory entry in a generate.pl page, and the end of the last one.
    std::vector<size_t> page_entries(const byte_vector& data) {
        std::vector<size_t> starts;
        size_t pos = generate_pl_page + 20;
        const size_t count = data.at(generate_pl_page + 4094) | (data.at(generate_pl_page + 4095) << 8);
        auto skip = [&] {
            u64 value = 0;
            while (data.at(pos) & 0x80) value = (value << 7) | (data.at(pos++) & 0x7F);
            return (value << 7) | data.at(pos++);
        };
        for (size_t i = 0; i < count; ++i) {
            starts.push_back(pos);
            pos += skip();
            for (int field = 0; field < 3; ++field) skip();
        }
        starts.push_back(pos);
        return starts;
    }
}

TEST_SUITE("ChmArchive - Encoded Integers") {
    // libmspack reads an ENCINT of at most 9 bytes, 63 bits; its encints files' entry 19,
    // 2^63, takes 10. libmspack lists the entries before it and warns that the contents are
    // corrupt; Crate, which cannot list a chunk in part, fails the open.
    TEST_CASE("generate.pl's encints files hold ENCINTs longer than libmspack's 9 bytes") {
        for (const auto& file : generate_pl_files) {
            CAPTURE(file.name);
            auto archive = chm_archive::open(test::chm_dir() / file.name);
            test::check_error(archive, error_code::InvalidHeader);
            CHECK(archive.error().message() == "CHM directory entry holds an encoded integer longer than 9 bytes");
        }
    }

    // Their names, such as "good00", do not start with '/', and Crate lists only names
    // that do. Cut before entry 19, each page lists nothing; with '/' in place of each
    // name's first letter, it lists every entry with generate.pl's values, as libmspack
    // lists the original names.
    TEST_CASE("generate.pl's encints names do not start with '/'") {
        for (const auto& file : generate_pl_files) {
            CAPTURE(file.name);
            auto data = ::test::read_file(test::chm_dir() / file.name);
            const auto starts = page_entries(data);
            REQUIRE(starts.size() == 29);
            // The page counts 19 entries, and its free space reserves the rest of it.
            ::test::put_le(data, generate_pl_page + 4094, 19, 2);
            ::test::put_le(data, generate_pl_page + 4, generate_pl_page + 4096 - starts[19]);
            auto cut = chm_archive::open(data);
            REQUIRE(cut.has_value());
            CHECK((*cut)->files().empty());

            for (size_t i = 0; i < 19; ++i) data.at(starts[i] + 1) = '/';
            auto named = chm_archive::open(data);
            REQUIRE(named.has_value());
            const auto& files = (*named)->files();
            REQUIRE(files.size() == 19);
            for (size_t i = 0; i < files.size(); ++i) {
                CAPTURE(i);
                const auto value = generate_pl_values[i];
                char expected[8];
                std::snprintf(expected, sizeof expected, "%s%02zu", value <= file.max_good ? "ood" : "ad", i);
                CHECK(files[i].name == expected);
                CHECK(files[i].folder_index == 0);
                CHECK(files[i].folder_offset == (file.offsets ? value : 1));
                CHECK(files[i].uncompressed_size == (file.lengths ? value : 1));
            }
        }
    }

    // make_encints.py writes generate.pl's layout with '/' names, ENCINTs of 1 to 10 bytes
    // and 256 bytes of section 0; its 42 entries end with the four of 10 bytes. libmspack
    // lists the 38 before them and extracts the same bytes as Crate does from a page that
    // counts only those.
    std::vector<size_t> widths_to_9_bytes(byte_vector& data) {
        const auto starts = page_entries(data);
        REQUIRE(starts.size() == 43);
        ::test::put_le(data, generate_pl_page + 4094, 38, 2);
        ::test::put_le(data, generate_pl_page + 4, generate_pl_page + 4096 - starts[38]);
        return starts;
    }

    TEST_CASE("CHM ENCINTs of 1 to 9 bytes list and extract") {
        auto original = ::test::read_file(test::chm_dir() / "encints-widths.chm");
        auto whole = chm_archive::open(original);
        test::check_error(whole, error_code::InvalidHeader);
        CHECK(whole.error().message() == "CHM directory entry holds an encoded integer longer than 9 bytes");
        auto data = original;
        widths_to_9_bytes(data);
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        struct row { std::string name; u64 offset; u64 length; };
        std::vector<row> rows;
        for (unsigned width = 1; width <= 9; ++width) {
            const u64 low = width > 1 ? u64{1} << (7 * (width - 1)) : 0;
            const u64 high = (u64{1} << (7 * width)) - 1;
            char prefix[16];
            std::snprintf(prefix, sizeof prefix, "-%02u-", width);
            rows.push_back({"offset" + std::string(prefix) + "low", low, 1});
            rows.push_back({"offset" + std::string(prefix) + "high", high, 1});
            rows.push_back({"length" + std::string(prefix) + "low", 0, std::max<u64>(low, 1)});
            rows.push_back({"length" + std::string(prefix) + "high", 0, high});
            if (width == 1) {
                rows.push_back({std::string(129, 'n'), 2, 3});  // a 2-byte name length
                rows.push_back({"padded", 5, 3});              // leading zero groups
            }
        }
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == rows.size());
        byte_vector content(256);
        for (size_t i = 0; i < content.size(); ++i) content[i] = static_cast<u8>(i * 7 + 3);
        for (size_t i = 0; i < rows.size(); ++i) {
            const auto& r = rows[i];
            CAPTURE(r.name);
            CHECK(files[i].name == r.name);
            CHECK(files[i].folder_index == 0);
            CHECK(files[i].folder_offset == r.offset);
            CHECK(files[i].uncompressed_size == r.length);
            auto bytes = (*archive)->extract(files[i]);
            if (r.offset <= content.size() && r.length <= content.size() - r.offset) {
                REQUIRE(bytes.has_value());
                CHECK(*bytes == byte_vector(content.begin() + static_cast<std::ptrdiff_t>(r.offset),
                                            content.begin() + static_cast<std::ptrdiff_t>(r.offset + r.length)));
            } else {
                test::check_error(bytes, error_code::TruncatedArchive);
                CHECK(bytes.error().message() == "CHM member extends beyond its section");
            }
        }
    }

    TEST_CASE("CHM ENCINTs fail past 9 bytes") {
        auto data = ::test::read_file(test::chm_dir() / "encints-widths.chm");
        const auto starts = widths_to_9_bytes(data);
        // offset-09-high's offset, 2^63 - 1, the largest value that fits, follows its
        // 16-byte name and 1-byte section.
        const size_t entry = starts[35];
        REQUIRE(data[entry] == 15);
        const byte_vector largest{0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x7F};
        REQUIRE(std::equal(largest.begin(), largest.end(), data.begin() + static_cast<std::ptrdiff_t>(entry + 17)));
        auto continued = data;
        continued[entry + 25] = 0xFF;  // a ninth byte that says another follows
        auto archive = chm_archive::open(continued);
        test::check_error(archive, error_code::InvalidHeader);
        CHECK(archive.error().message() == "CHM directory entry holds an encoded integer longer than 9 bytes");
    }
}

TEST_SUITE("ChmArchive - Functional Tests") {
    TEST_CASE("CHM listings keep their public entries, sizes and sections") {
        // Section 0 is stored, section 1 is LZX-compressed. Unset fields are not checked.
        struct listed {
            const char* name;
            std::optional<u64> size;
            std::optional<u32> section;
            std::optional<u32> crc = {};  // of the bytes libmspack extracts
        };
        struct row {
            const char* archive;
            size_t entries;
            std::vector<listed> members;
            size_t min_html;  // .html entries, for putty.chm's help pages
        };
        const row rows[] = {
            {"main.chm", 10, {{"#SYSTEM", 4216, 0}, {"main.hhc", 684, 1}}, 0},
            {"second.chm", 10, {{"#SYSTEM", 4220, 0}, {"second.hhc", 574, 1}}, 0},
            // All 466 members libmspack lists but the empty #ITBITS, among them the last
            // entries of its nearly full directory chunks
            {"putty.chm", 465, {{"#SYSTEM", 4266, 0}, {"index.html", {}, 1}, {"chm.css", 254, {}},
                                {"config-ssh-kex.html", 1854, 1, 2461125212u}, {"faq-win31.html", 1327, 1, 2942487628u},
                                {"using-cmdline-compress.html", 959, 1, 1121687919u}}, 454},
        };
        for (const auto& r : rows) {
            CAPTURE(std::string(r.archive));
            auto archive = chm_archive::open(::test::read_file(test::chm_dir() / r.archive));
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            const auto& files = (*archive)->files();
            CHECK(files.size() == r.entries);
            for (const auto& m : r.members) {
                CAPTURE(std::string(m.name));
                const auto named = [&m](const file_entry& f) { return f.name == m.name; };
                const auto count = std::count_if(files.begin(), files.end(), named);
                CHECK(count == 1);
                if (count != 1) continue;
                const auto& f = *std::find_if(files.begin(), files.end(), named);
                if (m.size) CHECK(f.uncompressed_size == *m.size);
                if (m.section) CHECK(f.folder_index == *m.section);
                if (m.crc) {
                    auto bytes = (*archive)->extract(f);
                    REQUIRE(bytes);
                    CHECK(eval_crc_32(*bytes) == *m.crc);
                }
            }
            const auto html = std::count_if(files.begin(), files.end(), [](const file_entry& f) {
                return f.name.size() > 5 && f.name.ends_with(".html");
            });
            CHECK(static_cast<size_t>(html) >= r.min_html);
        }
    }
}

TEST_CASE("CHM stored and LZX members match independent reference bytes") {
    struct sample { const char* archive; const char* member; const char* reference; };
    const sample cases[] = {
        {"main", "#SYSTEM", "SYSTEM"}, {"second", "#SYSTEM", "SYSTEM"}, {"putty", "#SYSTEM", "SYSTEM"},
        {"main", "main.hhc", "main.hhc"}, {"second", "second.hhc", "second.hhc"},
        {"putty", "chm.css", "chm.css"}, {"putty", "index.html", "index.html"}
    };
    for (auto c : cases) {
        const auto path = test::chm_dir() / (std::string(c.archive) + ".chm");
        CAPTURE(path);
        CAPTURE(std::string(c.member));
        auto archive = chm_archive::open(path);
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == c.member; });
        REQUIRE(it != files.end());
        CHECK(it->folder_index == (c.member[0] == '#' ? 0 : 1));
        auto actual = (*archive)->extract(*it);
        REQUIRE(actual);
        auto expected = ::test::read_file(test::chm_dir() / "reference" / c.archive / c.reference);
        REQUIRE_FALSE(expected.empty());
        CHECK(*actual == expected);
    }
}

TEST_CASE("ITSF section fields must be complete") {
    byte_vector data{'I','T','S','F'};
    for (size_t size = 56; size < 88; ++size) {
        data.resize(size);
        auto archive = chm_archive::open(data);
        ::test::check_error(archive, error_code::TruncatedArchive);
    }
}

TEST_CASE("PMGL entries list as their chunk counts them") {
    constexpr size_t dir = 88, chunk = dir + 84, entries = chunk + 20;
    byte_vector data(chunk + 128 + 80);
    test::put_le(data, 0, 0x46535449);
    test::put_le(data, 72, dir);
    test::put_le(data, 80, 84 + 128);
    test::put_le(data, dir, 0x50535449);
    test::put_le(data, dir + 8, 84);
    test::put_le(data, dir + 16, 128);
    test::put_le(data, dir + 44, 1);
    test::put_le(data, chunk, 0x4c474d50);
    test::put_le(data, chunk + 16, 0xffffffff);
    size_t pos = entries;
    auto add = [&](std::string_view name, u8 section, u8 offset, u8 length) {
        data[pos++] = static_cast<u8>(name.size());
        for (char c : name) data[pos++] = static_cast<u8>(c);
        data[pos++] = section;
        data[pos++] = offset;
        data[pos++] = length;
        ++data[chunk + 126];  // the chunk's entry count
    };
    SUBCASE("Two entries with the same normalized name") {
        add("/same", 0, 78, 1);
        add("//same", 0, 79, 1);
        test::put_le(data, chunk + 4, chunk + 128 - pos);
        data[chunk + 128 + 78] = 'a';
        data[chunk + 128 + 79] = 'b';
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        for (size_t i = 0; i < files.size(); ++i) {
            auto entry = files[i];
            REQUIRE(entry.name == "same");
            auto result = (*archive)->extract(entry);
            REQUIRE(result.has_value());
            CHECK(*result == byte_vector{static_cast<byte>('a' + i)});
        }
    }
    // A nested subcase: doctest finds a sibling only when a run reaches it, so the
    // setup below must not follow a subcase that returns.
    SUBCASE("A compressed entry with its controls") {
        add("/x", 1, 0, 3);
        add("ControlData", 0, 0, 23);
        add("ResetTable", 0, 24, 47);
        test::put_le(data, chunk + 128 + 24 + 4, 1);
        test::put_le(data, chunk + 128 + 24 + 8, 8);
        test::put_le(data, chunk + 128 + 24 + 12, 40);
        test::put_le(data, chunk + 4, chunk + 128 - pos);
        SUBCASE("Incomplete final encoded length") {
            // As in libmspack, it takes the zero after it, up to the chunk's last two bytes.
            data[pos - 1] = 0x80;
            auto archive = chm_archive::open(data);
            REQUIRE(archive.has_value());
            CHECK((*archive)->files().size() == 1);
            std::fill(data.begin() + static_cast<std::ptrdiff_t>(pos), data.begin() + chunk + 126, 0x80);
            archive = chm_archive::open(data);
            test::check_error(archive, error_code::InvalidHeader);
            CHECK(archive.error().message() == "CHM directory entry holds an encoded integer longer than 9 bytes");
        }
        SUBCASE("Short chunk") {
            data.resize(chunk + 127);
            auto archive = chm_archive::open(data);
            ::test::check_error(archive, error_code::TruncatedArchive);
        }
        SUBCASE("Short controls, partial reset entry and no content record") {
            auto archive = chm_archive::open(data);
            REQUIRE(archive.has_value());
            REQUIRE((*archive)->files().size() == 1);
            CHECK((*archive)->files()[0].name == "x");
            auto result = (*archive)->extract((*archive)->files()[0]);
            ::test::check_error(result, error_code::InvalidHeader,
                                "CHM has no ::DataSpace/Storage/MSCompressed/Content record");
        }
    }
}

TEST_CASE("CHM resolves copied entries after name normalization") {
    auto data = ::test::read_file(test::chm_dir() / "main.chm");
    const std::string_view original = "/main.hhc";
    auto pos = std::search(data.begin(), data.end(), original.begin(), original.end());
    REQUIRE(pos != data.end());
    std::copy_n("/a//b.hhc", original.size(), pos);
    auto archive = chm_archive::open(data);
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "a/b.hhc"; });
    REQUIRE(it != files.end());
    auto entry = *it;
    REQUIRE(entry.folder_index == 1);
    CHECK(entry.folder_offset == 0);
    CHECK(entry.uncompressed_size == 684);
    auto result = (*archive)->extract(entry);
    REQUIRE(result.has_value());
    CHECK(*result == ::test::read_file(test::chm_dir() / "reference/main/main.hhc"));
    entry.name = "missing";
    test::temp_directory dir;
    const auto dest = dir.path / entry.name;
    auto missing = (*archive)->extract(entry, dest);
    ::test::check_error(missing, error_code::FileNotInArchive);
    CHECK_FALSE(std::filesystem::exists(dest));
}

TEST_CASE("CHM bulk extraction preserves file order and contents") {
    auto archive = chm_archive::open(test::chm_dir() / "main.chm");
    REQUIRE(archive.has_value());
    test::temp_directory dir;
    const auto& files = (*archive)->files();
    size_t calls = 0;
    (*archive)->set_progress_callback([&](const file_entry& file, size_t current, size_t total) {
        CHECK(total == files.size());
        REQUIRE(calls < total);
        CHECK(current == calls + 1);
        CHECK(file.name == files[calls].name);
        ++calls;
    });
    REQUIRE((*archive)->extract_all(dir.path).has_value());
    REQUIRE(calls == files.size());
    for (const auto& file : files) {
        auto bytes = (*archive)->extract(file);
        REQUIRE(bytes.has_value());
        CHECK(::test::read_file(dir.path / file.name) == *bytes);
    }
}

namespace {
    // Rewrites the single directory page of main.chm with edited entries and appends
    // extra section-zero bytes after the original file. Content starts at 4300.
    struct chm_directory {
        struct entry {
            std::string name;
            u64 section = 0;
            u64 offset = 0;
            u64 length = 0;
        };
        static constexpr size_t page = 120 + 84; // ITSP at 120, header 84 bytes
        static constexpr size_t page_size = 4096;
        static constexpr u64 content_base = 4300;

        byte_vector data;
        std::vector<entry> entries;

        chm_directory() : data(::test::read_file(test::chm_dir() / "main.chm")) {
            const auto free_space = data[page + 4] | (data[page + 5] << 8);
            const size_t end = page + page_size - static_cast<size_t>(free_space);
            size_t pos = page + 20;
            auto encint = [&] {
                u64 value = 0;
                for (byte b = 0x80; b & 0x80; ++pos) {
                    b = data[pos];
                    value = (value << 7) | (b & 0x7F);
                }
                return value;
            };
            while (pos < end) {
                entry e;
                const size_t length = encint();
                e.name.assign(reinterpret_cast<const char*>(data.data() + pos), length);
                pos += length;
                e.section = encint();
                e.offset = encint();
                e.length = encint();
                entries.push_back(std::move(e));
            }
        }

        entry& find(std::string_view suffix) {
            auto it = std::find_if(entries.begin(), entries.end(), [&](const entry& e) { return e.name.ends_with(suffix); });
            REQUIRE(it != entries.end());
            return *it;
        }

        // Appends bytes after the archive; returns their section-zero offset.
        u64 append(const byte_vector& bytes) {
            const auto offset = data.size() - content_base;
            data.insert(data.end(), bytes.begin(), bytes.end());
            return offset;
        }

        byte_vector build() const {
            byte_vector out = data;
            byte_vector body;
            auto encint = [&](u64 value) {
                byte_vector groups{static_cast<byte>(value & 0x7F)};
                while (value >>= 7) groups.insert(groups.begin(), static_cast<byte>(0x80 | (value & 0x7F)));
                body.insert(body.end(), groups.begin(), groups.end());
            };
            for (const auto& e : entries) {
                encint(e.name.size());
                body.insert(body.end(), e.name.begin(), e.name.end());
                encint(e.section);
                encint(e.offset);
                encint(e.length);
            }
            REQUIRE(body.size() + 22 + entries.size() <= page_size - 20);
            std::fill(out.begin() + page + 20, out.begin() + page + page_size, 0);
            std::copy(body.begin(), body.end(), out.begin() + page + 20);
            ::test::put_le(out, page + 4, page_size - 20 - body.size());
            ::test::put_le(out, page + page_size - 2, entries.size(), 2);
            return out;
        }
    };

    byte_vector control_data(u32 window_units, const char* signature = "LZXC") {
        byte_vector bytes(28);
        ::test::put_le(bytes, 0, 6);
        std::copy_n(signature, 4, bytes.begin() + 4);
        ::test::put_le(bytes, 8, 2);
        ::test::put_le(bytes, 12, 2);
        ::test::put_le(bytes, 16, window_units);
        ::test::put_le(bytes, 20, 1);
        return bytes;
    }

    byte_vector reset_table(u64 uncompressed, u64 compressed) {
        byte_vector bytes(48);
        ::test::put_le(bytes, 0, 2);
        ::test::put_le(bytes, 4, 1);
        ::test::put_le(bytes, 8, 8);
        ::test::put_le(bytes, 12, 40);
        ::test::put_le(bytes, 16, uncompressed, 8);
        ::test::put_le(bytes, 24, compressed, 8);
        ::test::put_le(bytes, 32, 32768, 8);
        return bytes;
    }
}

TEST_CASE("CHM compression records keep libmspack's order, names, sections and length checks") {
    const auto reference = ::test::read_file(test::chm_dir() / "reference/main/main.hhc");
    const std::string control = "::DataSpace/Storage/MSCompressed/ControlData";
    const std::string content = "::DataSpace/Storage/MSCompressed/Content";
    const std::string reset =
        "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
    // Extracts main.hhc: the reference bytes, other bytes, or an error code and message.
    // libmspack master takes the last entry of each exact name and refuses section 1 where
    // that record is unusable.
    auto outcome = [&](const chm_directory& dir) -> std::string {
        auto archive = chm_archive::open(dir.build());
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "main.hhc"; });
        REQUIRE(it != files.end());
        auto result = (*archive)->extract(*it);
        if (!result) {
            return "error " + std::to_string(static_cast<int>(result.error().code())) + " " +
                   std::string(result.error().message());
        }
        return *result == reference ? "reference" : "different";
    };
    // A reset table that declares no uncompressed bytes, and a ControlData record libmspack
    // refuses.
    const std::string empty = "error " + std::to_string(static_cast<int>(error_code::InvalidHeader)) +
                              " CHM ResetTable record gives section 1 a length of zero";
    const std::string no_control = "error " + std::to_string(static_cast<int>(error_code::InvalidHeader)) +
                                   " CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record";
    const std::string cut = "error " + std::to_string(static_cast<int>(error_code::TruncatedArchive)) +
                            " CHM compression metadata extends beyond the input";
    auto added = [](chm_directory& dir, std::string name, u64 section, const byte_vector& bytes, size_t at = SIZE_MAX) {
        const auto offset = dir.append(bytes);
        chm_directory::entry e{std::move(name), section, offset, bytes.size()};
        dir.entries.insert(at < dir.entries.size() ? dir.entries.begin() + static_cast<std::ptrdiff_t>(at) : dir.entries.end(), e);
        return offset;
    };

    SUBCASE("The unchanged directory extracts the reference") {
        chm_directory dir;
        CHECK(dir.entries.size() == 22);
        CHECK(outcome(dir) == "reference");
    }
    SUBCASE("A later reset table replaces an earlier one") {
        chm_directory after;
        added(after, reset, 0, reset_table(0, 1918));
        CHECK(outcome(after) == empty);
        chm_directory before;
        added(before, reset, 0, reset_table(0, 1918), 0);
        CHECK(outcome(before) == "reference");
    }
    SUBCASE("A later control record replaces an earlier one") {
        chm_directory after;
        added(after, control, 0, control_data(64)); // 2 MiB window instead of 64 KiB
        CHECK(outcome(after) != "reference");
        chm_directory before;
        added(before, control, 0, control_data(64), 0);
        CHECK(outcome(before) == "reference");
        chm_directory unsigned_control;
        added(unsigned_control, control, 0, control_data(64, "LZXX"));
        CHECK(outcome(unsigned_control) == no_control);
        chm_directory odd_window;
        added(odd_window, control, 0, control_data(3));
        CHECK(outcome(odd_window) == no_control);
    }
    SUBCASE("A later content record moves the compressed data") {
        chm_directory after;
        added(after, content, 0, byte_vector(1918, 0x55));
        CHECK(outcome(after) != "reference");
        chm_directory before;
        added(before, content, 0, byte_vector(1918, 0x55), 0);
        CHECK(outcome(before) == "reference");
    }
    SUBCASE("The content length never replaces the reset table's compressed length") {
        // libmspack reads the content to the end of the input, even past its record's end
        // and past the compressed length its reset table declares.
        constexpr size_t compressed_length = chm_directory::content_base + 6268 + 24;
        for (u64 length : {u64{0}, u64{1}, u64{1917}, u64{1} << 40}) {
            CAPTURE(length);
            chm_directory dir;
            dir.find("/Content").length = length;
            CHECK(outcome(dir) == "reference");
            chm_directory both = dir;
            ::test::put_le(both.data, compressed_length, length, 8);
            dump_chm(both.build(), "content-and-reset-" + std::to_string(length));
            CHECK(outcome(both) == "reference");
            // Content listed after the reset table as well as before it.
            auto moved = dir.find("/Content");
            dir.entries.erase(std::find_if(dir.entries.begin(), dir.entries.end(),
                                           [&](const auto& e) { return e.name == content; }));
            dir.entries.push_back(moved);
            CHECK(outcome(dir) == "reference");
        }
    }
    SUBCASE("Records outside section zero, of the wrong length or past the data fail as in libmspack") {
        // A later ControlData record in section 1 replaces main.chm's, and libmspack does
        // not read it.
        chm_directory other_section;
        added(other_section, reset, 1, reset_table(0, 1918));
        added(other_section, control, 1, control_data(64));
        added(other_section, content, 1, byte_vector(64, 0x55));
        CHECK(outcome(other_section) == no_control);
        // libmspack ignores a ResetTable record of under 40 bytes and reads the section by
        // its SpanInfo record, but refuses a ControlData record of any length but 28.
        chm_directory short_reset;
        auto reset_39 = reset_table(0, 1918);
        reset_39.resize(39);
        added(short_reset, reset, 0, reset_39);
        CHECK(outcome(short_reset) == "reference");
        chm_directory short_control;
        auto control_27 = control_data(64);
        control_27.resize(27);
        added(short_control, control, 0, control_27);
        CHECK(outcome(short_control) == no_control);
        chm_directory long_control;
        auto control_29 = control_data(64);
        control_29.resize(29);
        added(long_control, control, 0, control_29);
        CHECK(outcome(long_control) == no_control);
        // A ResetTable record libmspack cannot read fails the section, SpanInfo or not.
        chm_directory past_end;
        const auto offset = added(past_end, reset, 0, reset_table(0, 1918));
        past_end.entries.back().length = 49;
        CHECK(outcome(past_end) == cut);
        past_end.entries.back().length = 48;
        past_end.entries.back().offset = offset + 1;
        CHECK(outcome(past_end) == cut);
    }
    SUBCASE("Only libmspack's exact names are records, even for listed members") {
        chm_directory dir;
        added(dir, "/notes/ResetTable.txt", 0, reset_table(0, 1918));
        CHECK(outcome(dir) == "reference");
        auto archive = chm_archive::open(dir.build());
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        CHECK(std::count_if(files.begin(), files.end(), [](const auto& f) { return f.name == "notes/ResetTable.txt"; }) == 1);
        chm_directory content_name;
        added(content_name, "x/MSCompressed/y/Content/z", 0, byte_vector(1918, 0x55));
        CHECK(outcome(content_name) == "reference");
        chm_directory contents;
        added(contents, "::DataSpace/Storage/MSCompressed/Contents", 0, byte_vector(4, 0));
        CHECK(outcome(contents) == "reference");
        chm_directory near_names;
        added(near_names, "/Control_Data", 0, control_data(64));
        added(near_names, "/Reset_Table", 0, reset_table(0, 1918));
        added(near_names, "/Compressed/Content", 0, byte_vector(1918, 0x55));
        added(near_names, "::DataSpace/Storage/MSCompressed/controldata", 0, control_data(64));
        CHECK(outcome(near_names) == "reference");
    }
    SUBCASE("Entries past section 1 are neither members nor records") {
        chm_directory dir;
        added(dir, control, 2, control_data(64));
        dir.entries.push_back({"/sec2.bin", 2, 0, 100});
        CHECK(outcome(dir) == "reference");
        auto archive = chm_archive::open(dir.build());
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        CHECK(std::none_of(files.begin(), files.end(), [](const auto& f) { return f.name == "sec2.bin"; }));
    }
}

TEST_CASE("CHM decodes only the frames a member needs from a section that declares 1 GiB") {
    const std::string reset =
        "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
    const auto reference = ::test::read_file(test::chm_dir() / "reference/main/main.hhc");
    for (u32 intervals : {0u, 1u}) {
        CAPTURE(intervals);
        // A later reset table replaces main.chm's; this one declares 1 GiB. Without its
        // entry libmspack reads main.chm's SpanInfo record instead; with it, the 1 GiB.
        chm_directory dir;
        auto table = reset_table(u64{1} << 30, 1918);
        ::test::put_le(table, 4, intervals);
        const auto offset = dir.append(table);
        dir.entries.push_back({reset, 0, offset, table.size()});
        dump_chm(dir.build(), "gib-" + std::to_string(intervals));
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = chm_archive::open(dir.build());
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "main.hhc"; });
        REQUIRE(it != files.end());
        // main.hhc lies in the first frame, which libmspack decodes alone.
        auto result = (*archive)->extract(*it);
        REQUIRE(result);
        CHECK(*result == reference);
    }
}

TEST_CASE("CHM section 1 may end inside a block that declares more bytes, at a reset interval too") {
    // libmspack decodes only the frames a member needs, so section 1 may end inside its
    // one uncompressed block, and with a reset interval, which then never comes. The
    // section runs on to the next interval, as libmspack pads the reset table's length,
    // and a member that ends with a frame takes libmspack a header and an alignment into
    // the next, so the block goes on past the section. Both libmspack 0.11 and master
    // extract these members. Each is extracted from an archive opened for it alone, and
    // then all of them, in order, from one archive.
    const struct {
        u32 interval;  // frames per reset interval
        size_t declared;
        u64 section;   // the reset table's length
    } cases[] = {
        {1, 32800, 32768}, {1, 40000, 47}, {1, 40000, 32000}, {2, 70000, 65536},
    };
    for (const auto& c : cases) {
        CAPTURE(c.interval);
        CAPTURE(c.declared);
        CAPTURE(c.section);
        // The stream: a clear E8 flag, the block's type (3) and declared size, 4 bits that
        // align it, as two 16-bit little-endian words of bits from the top, then R0-R2
        // of 1 and the bytes.
        byte_vector bytes;
        for (size_t i = 0; i < c.declared; ++i) bytes.push_back(static_cast<byte>((i * 13 + i / 251) % 256));
        const u32 head = (u32{3} << 28) | (static_cast<u32>(c.declared) << 4);
        byte_vector stream(16);
        ::test::put_le(stream, 0, head >> 16, 2);
        ::test::put_le(stream, 2, head & 0xFFFF, 2);
        for (size_t r = 0; r < 3; ++r) ::test::put_le(stream, 4 + 4 * r, 1);
        stream.insert(stream.end(), bytes.begin(), bytes.end());
        chm_directory dir;
        auto control = control_data(1);  // a 32 KiB window
        ::test::put_le(control, 12, c.interval);
        auto& control_entry = dir.find("/ControlData");
        control_entry.offset = dir.append(control);
        control_entry.length = control.size();
        const auto table = reset_table(c.section, stream.size());
        auto& reset_entry = dir.find("/ResetTable");
        reset_entry.offset = dir.append(table);
        reset_entry.length = table.size();
        // Last, as libmspack reads the content to the end of the input.
        auto& content_entry = dir.find("/Content");
        content_entry.offset = dir.append(stream);
        content_entry.length = stream.size();
        std::vector<std::pair<std::string, std::pair<u64, u64>>> members{
            {"/first.bin", {0, 1}}, {"/last.bin", {c.section - 1, c.section}}, {"/all.bin", {0, c.section}}};
        if (c.section > 32768) members.insert(members.begin() + 1, {"/second.bin", {32768, 32769}});
        for (const auto& [name, range] : members) {
            dir.entries.push_back({name, 1, range.first, range.second - range.first});
        }
        const auto data = dir.build();
        dump_chm(data, "declared-" + std::to_string(c.interval) + "-" + std::to_string(c.declared) + "-" +
                           std::to_string(c.section));
        const auto problems = ::test::finish_within(std::chrono::seconds(60), [data, bytes, members] {
            std::vector<std::string> found;
            auto check = [&](crate::archive& archive, const std::string& name, std::pair<u64, u64> range) {
                const byte_span expected = byte_span(bytes).subspan(range.first, range.second - range.first);
                auto problem = ::test::member_mismatch(archive, "declared", name.substr(1), expected);
                if (!problem.empty()) found.push_back(problem);
            };
            for (const auto& [name, range] : members) {
                auto alone = chm_archive::open(data);
                if (!alone) return std::vector<std::string>{"open failed"};
                check(**alone, name, range);
            }
            auto shared = chm_archive::open(data);
            if (!shared) return std::vector<std::string>{"open failed"};
            for (const auto& [name, range] : members) check(**shared, name, range);
            return found;
        });
        REQUIRE_MESSAGE(problems.has_value(), "an extraction did not end within 60 seconds");
        CHECK_MESSAGE(problems->empty(), (problems->empty() ? std::string() : problems->front()));
    }
}

TEST_CASE("CHM reads section 1 by its SpanInfo record where libmspack does") {
    // main.chm's section 1 holds 7663 bytes by its SpanInfo record and by its reset table,
    // whose length libmspack pads to the 64 KiB reset interval; the LZX stream fills the
    // first 32 KiB frame. Each row adds /tail.bin across byte 7663, /end.bin, which ends
    // with the first frame, and /first.bin, which starts with it and ends 1 byte before its
    // end or at it. libmspack master decodes whole frames up to where a member starts and
    // then through the frame that holds the byte after it, unless the member ends within
    // the frames it already has: for the longer /first.bin, the next frame too, which the
    // stream does not hold. Outcomes are as libmspack's, but for its error codes.
    const std::string span = "::DataSpace/Storage/MSCompressed/SpanInfo";
    const std::string reset =
        "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable";
    const auto reference = ::test::read_file(test::chm_dir() / "reference/main/main.hhc");
    constexpr size_t frame_length = chm_directory::content_base + 6268 + 32;  // main.chm's ResetTable field
    auto span_info = [](u64 length) {
        byte_vector bytes(8);
        ::test::put_le(bytes, 0, length, 8);
        return bytes;
    };
    auto add = [](chm_directory& dir, const std::string& name, u64 section, const byte_vector& bytes) {
        dir.entries.push_back({name, section, dir.append(bytes), bytes.size()});
    };
    auto no_frames = [&](chm_directory& dir) { ::test::put_le(dir.data, frame_length, 4096); };
    const std::string no_table =
        "InvalidHeader CHM has no valid ::DataSpace/Storage/MSCompressed/Transform/.../ResetTable or SpanInfo record";
    const std::string beyond = "TruncatedArchive CHM member extends beyond its section";
    const std::string cut = "TruncatedArchive CHM compression metadata extends beyond the input";
    struct row {
        const char* name;
        std::function<void(chm_directory&)> edit;
        std::vector<std::string> outcomes;  // main.hhc, tail.bin, end.bin, 32767 and 32768 bytes of first.bin
    };
    const std::string corrupt = "another code";
    const row rows[] = {
        {"the reset table", [](chm_directory&) {}, {"reference", "crc 0x6ca6c15e", "crc 0xf5a0f415", "crc 0x56008c38", corrupt}},
        {"frames of 4 KiB", no_frames, {"reference", beyond, beyond, beyond, beyond}},
        // libmspack refuses a reset table whose length or entry is negative.
        {"a negative length", [](chm_directory& dir) { ::test::put_le(dir.data, frame_length - 16, u64{1} << 63, 8); },
         {"reference", beyond, beyond, beyond, beyond}},
        {"a negative entry", [](chm_directory& dir) { ::test::put_le(dir.data, frame_length + 8, u64{1} << 63, 8); },
         {"reference", beyond, beyond, beyond, beyond}},
        // libmspack reads entries of 4 or 8 bytes only, even where another size fits.
        {"entries of 5 bytes", [](chm_directory& dir) { ::test::put_le(dir.data, frame_length - 24, 5); },
         {"reference", beyond, beyond, beyond, beyond}},
        {"entries of 16 bytes from byte 32", [](chm_directory& dir) {
             ::test::put_le(dir.data, frame_length - 24, 16);
             ::test::put_le(dir.data, frame_length - 20, 32);
         }, {"reference", beyond, beyond, beyond, beyond}},
        // The stream's first block runs past a frame that ends at byte 7700.
        {"a later SpanInfo record", [&](chm_directory& dir) { no_frames(dir); add(dir, span, 0, span_info(7700)); },
         {corrupt, corrupt, beyond, beyond, beyond}},
        {"a SpanInfo length of 0", [&](chm_directory& dir) { no_frames(dir); add(dir, span, 0, span_info(0)); },
         {no_table, no_table, no_table, no_table, no_table}},
        {"a negative SpanInfo length", [&](chm_directory& dir) { no_frames(dir); add(dir, span, 0, span_info(u64{1} << 63)); },
         {no_table, no_table, no_table, no_table, no_table}},
        {"a SpanInfo record of 9 bytes", [&](chm_directory& dir) {
             no_frames(dir);
             auto bytes = span_info(7663);
             bytes.push_back(0);
             add(dir, span, 0, bytes);
         }, {no_table, no_table, no_table, no_table, no_table}},
        {"a SpanInfo record in section 1", [&](chm_directory& dir) { no_frames(dir); add(dir, span, 1, span_info(7663)); },
         {no_table, no_table, no_table, no_table, no_table}},
        {"a SpanInfo record past the data", [&](chm_directory& dir) {
             no_frames(dir);
             add(dir, span, 0, span_info(7663));
             dir.entries.back().offset += 1;
         }, {cut, cut, cut, cut, cut}},
        {"a reset table of 39 bytes", [&](chm_directory& dir) {
             auto bytes = reset_table(7663, 1918);
             bytes.resize(39);
             add(dir, reset, 0, bytes);
         }, {"reference", beyond, beyond, beyond, beyond}},
        {"a reset table over 1 MB", [&](chm_directory& dir) {
             auto bytes = reset_table(7663, 1918);
             bytes.resize(1000001);
             add(dir, reset, 0, bytes);
         }, {"reference", beyond, beyond, beyond, beyond}},
        {"a reset table in section 1", [&](chm_directory& dir) { add(dir, reset, 1, reset_table(7663, 1918)); },
         std::vector<std::string>(5, "InvalidHeader CHM ResetTable record lies outside section 0")},
        {"a reset table past the data", [&](chm_directory& dir) {
             add(dir, reset, 0, reset_table(7663, 1918));
             dir.entries.back().length += 1;
         }, {cut, cut, cut, cut, cut}},
    };
    for (const auto& r : rows) {
        CAPTURE(std::string(r.name));
        for (u64 first_length : {32767u, 32768u}) {
            CAPTURE(first_length);
            chm_directory dir;
            r.edit(dir);
            dir.entries.push_back({"/tail.bin", 1, 7600, 100});
            dir.entries.push_back({"/end.bin", 1, 32000, 768});
            dir.entries.push_back({"/first.bin", 1, 0, first_length});
            const auto bytes = dir.build();
            dump_chm(bytes, std::string("span-") + r.name + "-" + std::to_string(first_length));
            auto archive = chm_archive::open(bytes);
            REQUIRE(archive);
            auto outcome = [&](const char* name) -> std::string {
                const auto& files = (*archive)->files();
                auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
                REQUIRE(it != files.end());
                auto result = (*archive)->extract(*it);
                if (!result) {
                    const auto code = result.error().code();
                    if (code != error_code::InvalidHeader && code != error_code::TruncatedArchive) return "another code";
                    return (code == error_code::InvalidHeader ? "InvalidHeader " : "TruncatedArchive ") +
                           std::string(result.error().message());
                }
                if (*result == reference) return "reference";
                char crc[32];
                std::snprintf(crc, sizeof crc, "crc 0x%x", eval_crc_32(*result));
                return crc;
            };
            CHECK(outcome("main.hhc") == r.outcomes[0]);
            CHECK(outcome("tail.bin") == r.outcomes[1]);
            CHECK(outcome("end.bin") == r.outcomes[2]);
            CHECK(outcome("first.bin") == r.outcomes[first_length == 32767 ? 3 : 4]);
        }
    }
}

TEST_CASE("CHM gives a member the outcome of its own extraction, whatever else its section holds") {
    // main.chm without a usable reset table (frames of 4 KiB) and with a later SpanInfo
    // record of 1.5 GiB, so that libmspack decodes every member from the content's start.
    // /near.bin, main.hhc's first 100 bytes, needs the first frame; /far.bin, 1.25 GiB
    // in, more bytes than a member may decode. libmspack master extracts /near.bin and
    // fails /far.bin, which needs frames the stream does not hold, in either order.
    const std::string span = "::DataSpace/Storage/MSCompressed/SpanInfo";
    const auto reference = ::test::read_file(test::chm_dir() / "reference/main/main.hhc");
    chm_directory dir;
    ::test::put_le(dir.data, chm_directory::content_base + 6268 + 32, 4096);
    byte_vector length(8);
    ::test::put_le(length, 0, u64{3} << 29, 8);
    dir.entries.push_back({span, 0, dir.append(length), length.size()});
    dir.entries.push_back({"/near.bin", 1, 0, 100});
    dir.entries.push_back({"/far.bin", 1, u64{5} << 28, 100});
    const auto bytes = dir.build();
    dump_chm(bytes, "alone");
    for (const bool far_first : {false, true}) {
        CAPTURE(far_first);
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = chm_archive::open(bytes);
        REQUIRE(archive);
        auto extract = [&](const char* name) {
            const auto& files = (*archive)->files();
            auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
            REQUIRE(it != files.end());
            return (*archive)->extract(*it);
        };
        auto check_far = [&] {
            auto far = extract("far.bin");
            ::test::check_error(far, error_code::AllocationLimitExceeded);
        };
        if (far_first) check_far();
        auto near = extract("near.bin");
        REQUIRE(near);
        CHECK(*near == byte_vector(reference.begin(), reference.begin() + 100));
        if (!far_first) check_far();
    }
}

TEST_CASE("CHM fails only the members that need a frame a flipped bit breaks, as libmspack does") {
    // putty.chm with bit 3 of byte 215190, in its LZX stream, flipped. libmspack master
    // decodes a member it extracts first from the start of the member's 64 KiB reset
    // interval to the frame that holds the byte after it; the other members decode as
    // before, the later ones from their own reset table entries. Crate lists all of the
    // 466 members libmspack lists but the empty #ITBITS, with the same 35 failing.
    const auto original = ::test::read_file(test::chm_dir() / "putty.chm");
    auto flipped = original;
    flipped.at(215190) ^= 1 << 3;
    auto clean = chm_archive::open(original);
    auto broken = chm_archive::open(flipped);
    REQUIRE(clean);
    REQUIRE(broken);
    const auto& files = (*broken)->files();
    REQUIRE(files.size() == (*clean)->files().size());
    size_t failed = 0;
    const file_entry* first = nullptr;
    const file_entry* last = nullptr;
    for (size_t i = 0; i < files.size(); ++i) {
        CAPTURE(files[i].name);
        auto expected = (*clean)->extract((*clean)->files()[i]);
        REQUIRE(expected);
        auto result = (*broken)->extract(files[i]);
        if (result) {
            CHECK(*result == *expected);
            continue;
        }
        CHECK(result.error().code() == error_code::CorruptData);
        ++failed;
        if (!first || files[i].folder_offset < first->folder_offset) first = &files[i];
        if (!last || files[i].folder_offset > last->folder_offset) last = &files[i];
    }
    CHECK(failed == 35);
    REQUIRE(first);
    CHECK(first->name == "feedback-support.html");
    CHECK(last->name == "putty.hhc");
}

TEST_CASE("CHM reports running out of memory for a member's copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    // A section-zero member of 96 MiB of zeros after main.chm.
    constexpr u64 size = u64{96} << 20;
    byte_vector bytes;
    {
        chm_directory dir;
        dir.entries.push_back({"/big", 0, dir.data.size() - chm_directory::content_base, size});
        bytes = dir.build();
    }
    bytes.resize(bytes.size() + size);
    auto archive = chm_archive::open(bytes);
    byte_vector().swap(bytes);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    auto it = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "big"; });
    REQUIRE(it != files.end());
    CHECK((*archive)->extract(*it).value().size() == size);
    // A copy of the member needs far more than this room, and the allocator has no block of
    // its size left.
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(size);
    ::test::check_error((*archive)->extract(*it), error_code::AllocationLimitExceeded);
}

namespace {
    // LZX content of one reset interval as a single uncompressed block: the E8 header (a
    // zero size turns translation off), the block header, 1 to 16 bits up to the next
    // 16-bit word, R0-R2 and the bytes, padded to an even length.
    byte_vector lzx_raw_interval(byte_span data, u32 e8_size) {
        byte_vector out;
        u32 word = 0;
        unsigned count = 0;
        auto put = [&](u32 value, unsigned bits) {
            for (unsigned i = bits; i-- > 0;) {
                word = word << 1 | ((value >> i) & 1);
                if (++count == 16) {
                    out.push_back(static_cast<byte>(word));
                    out.push_back(static_cast<byte>(word >> 8));
                    word = 0;
                    count = 0;
                }
            }
        };
        put(e8_size ? 1 : 0, 1);
        if (e8_size) put(e8_size, 32);
        put(3, 3);
        put(static_cast<u32>(data.size() >> 8), 16);
        put(static_cast<u32>(data.size() & 0xFF), 8);
        put(0, count ? 16 - count : 16);
        for (int r = 0; r < 3; ++r) out.insert(out.end(), {1, 0, 0, 0});
        out.insert(out.end(), data.begin(), data.end());
        if (data.size() & 1) out.push_back(0);
        return out;
    }

    // Bytes 1 to 200 with an E8 call to 0x10 at each of `calls`.
    byte_vector e8_content(size_t size, std::initializer_list<size_t> calls) {
        byte_vector data(size);
        for (size_t i = 0; i < size; ++i) data[i] = static_cast<byte>(i % 200 + 1);
        for (size_t at : calls) {
            const byte call[] = {0xE8, 0x10, 0, 0, 0};
            std::copy(std::begin(call), std::end(call), data.begin() + static_cast<std::ptrdiff_t>(at));
        }
        return data;
    }

    // The content as libmspack outputs it: the calls at `translated` hold 0x10 relative
    // to their position from `start`, where the decoder started.
    byte_vector e8_translated(byte_vector data, std::initializer_list<size_t> translated, size_t start = 0) {
        for (size_t at : translated) {
            ::test::put_le(data, at + 1, static_cast<u32>(0x10 - static_cast<i64>(at - start)));
        }
        return data;
    }

    // main.chm with its LZX content, control data, reset table and SpanInfo record
    // replaced by later ones, and the members a.bin and b.bin covering the content's first
    // frame and the rest.
    byte_vector chm_with_content(const byte_vector& stream, size_t content_size, u32 interval_frames,
                                 const byte_vector& table) {
        const std::string prefix = "::DataSpace/Storage/MSCompressed/";
        chm_directory dir;
        auto add = [&](const std::string& name, const byte_vector& bytes) {
            dir.entries.push_back({name, 0, dir.append(bytes), bytes.size()});
        };
        auto control = control_data(2);
        ::test::put_le(control, 12, interval_frames);
        byte_vector span(8);
        ::test::put_le(span, 0, u64{content_size}, 8);
        add(prefix + "ControlData", control);
        add(prefix + "Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable", table);
        add(prefix + "SpanInfo", span);
        add(prefix + "Content", stream);
        dir.entries.push_back({"/a.bin", 1, 0, 32768});
        dir.entries.push_back({"/b.bin", 1, 32768, content_size - 32768});
        return dir.build();
    }

    // A reset table header for the content, then `entries` of `stride` bytes.
    byte_vector chm_reset_table(size_t content_size, size_t stream_size, std::initializer_list<u64> entries,
                                u32 stride = 8) {
        byte_vector bytes(40 + entries.size() * stride);
        ::test::put_le(bytes, 0, 2);
        ::test::put_le(bytes, 4, static_cast<u32>(entries.size()));
        ::test::put_le(bytes, 8, stride);
        ::test::put_le(bytes, 12, 40);
        ::test::put_le(bytes, 16, u64{content_size}, 8);
        ::test::put_le(bytes, 24, u64{stream_size}, 8);
        ::test::put_le(bytes, 32, u64{32768}, 8);
        size_t at = 40;
        for (u64 entry : entries) {
            ::test::put_le(bytes, at, entry, stride);
            at += stride;
        }
        return bytes;
    }

    // a.bin and b.bin joined, or the first error.
    std::string chm_content(const byte_vector& chm) {
        auto archive = chm_archive::open(chm);
        REQUIRE(archive);
        std::string joined;
        for (const char* name : {"a.bin", "b.bin"}) {
            const auto& files = (*archive)->files();
            auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
            REQUIRE(it != files.end());
            auto bytes = (*archive)->extract(*it);
            if (!bytes) return "error " + std::to_string(static_cast<int>(bytes.error().code()));
            joined.append(bytes->begin(), bytes->end());
        }
        return joined;
    }

    std::string as_string(const byte_vector& bytes) { return {bytes.begin(), bytes.end()}; }
}

TEST_CASE("CHM content whose reset table has no entries decodes as libmspack's single stream") {
    // libmspack then decodes from the start of the content with the SpanInfo record's
    // length, resetting at each interval: the last frame ends with the content, so an E8
    // call in its last 10 bytes stays as it is, and each interval begins with its own
    // header.
    constexpr size_t frame = 32768;
    constexpr size_t size = frame + 5000;
    constexpr u32 on = 12000000;
    const auto data = e8_content(size, {100, frame + 100, size - 10});
    const auto first = byte_span(data).first(frame);
    const auto rest = byte_span(data).subspan(frame);
    auto stream_of = [](std::initializer_list<byte_vector> intervals) {
        byte_vector out;
        for (const auto& i : intervals) out.insert(out.end(), i.begin(), i.end());
        return out;
    };
    struct row {
        const char* name;
        u32 interval_frames;
        byte_vector stream;
        byte_vector expected;
    };
    const row rows[] = {
        {"two intervals", 1, stream_of({lzx_raw_interval(first, on), lzx_raw_interval(rest, on)}),
         e8_translated(data, {100, frame + 100})},
        {"the second interval turns translation off", 1,
         stream_of({lzx_raw_interval(first, on), lzx_raw_interval(rest, 0)}), e8_translated(data, {100})},
        {"one interval of two frames", 2, lzx_raw_interval(data, on), e8_translated(data, {100, frame + 100})},
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        const auto chm = chm_with_content(r.stream, size, r.interval_frames, chm_reset_table(size, r.stream.size(), {}));
        dump_chm(chm, "single-" + name);
        CHECK(chm_content(chm) == as_string(r.expected));
        // Entries of an unknown size leave the table empty too.
        const auto odd = chm_with_content(r.stream, size, r.interval_frames,
                                          chm_reset_table(size, r.stream.size(), {0, 0}, 2));
        dump_chm(odd, "single-odd-" + name);
        CHECK(chm_content(odd) == as_string(r.expected));
    }
}

TEST_CASE("CHM reads reset tables with 4-byte entries as libmspack does") {
    // Two intervals of one frame. From a reset table entry, libmspack pads the content to
    // whole intervals, which the stream holds, so the E8 call 10 bytes before the
    // content's end is translated. Extracting b.bin first, libmspack starts at the second
    // entry, and the call positions count from there; extracting a.bin first, it goes on
    // into b.bin with positions from the content's start.
    constexpr size_t frame = 32768;
    constexpr size_t size = frame + 5000;
    constexpr u32 on = 12000000;
    auto data = e8_content(size, {100, frame + 100, size - 10});
    auto stream = lzx_raw_interval(byte_span(data).first(frame), on);
    const u64 second = stream.size();
    data.resize(2 * frame);
    const auto rest = lzx_raw_interval(byte_span(data).subspan(frame), on);
    stream.insert(stream.end(), rest.begin(), rest.end());
    const auto first = e8_translated(data, {100});
    const auto later = e8_translated(data, {frame + 100, size - 10}, frame);
    const auto expected = as_string(first).substr(0, frame) + as_string(later).substr(frame, size - frame);
    for (u32 stride : {4u, 8u}) {
        CAPTURE(stride);
        const auto chm = chm_with_content(stream, size, 1, chm_reset_table(size, stream.size(), {0, second}, stride));
        dump_chm(chm, "stride-" + std::to_string(stride));
        CHECK(chm_content(chm) == expected);
    }
}

TEST_CASE("CHM decodes a run again from its start once it has given up its decoder") {
    // Two intervals of one frame in a 2 MiB window, and 32 more reset table entries that
    // start at the first: 32 more decoders, which take the first run's. /x.bin, which runs
    // from the first interval into the second, then needs the first run decoded again from
    // its start, as libmspack decodes it alone: the content's bytes 100 to 32868.
    constexpr size_t frame = 32768;
    constexpr u32 extra = 32;
    byte_vector data(2 * frame);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<byte>(i ^ (i >> 8));
    auto stream = lzx_raw_interval(byte_span(data).first(frame), 0);
    const u64 second = stream.size();
    const auto rest = lzx_raw_interval(byte_span(data).subspan(frame), 0);
    stream.insert(stream.end(), rest.begin(), rest.end());
    const size_t size = (2 + extra) * frame;
    std::vector<u64> entries{0, second};
    entries.resize(2 + extra, 0);
    byte_vector table(40 + entries.size() * 8);
    ::test::put_le(table, 0, 2);
    ::test::put_le(table, 4, static_cast<u32>(entries.size()));
    ::test::put_le(table, 8, 8);
    ::test::put_le(table, 12, 40);
    ::test::put_le(table, 16, u64{size}, 8);
    ::test::put_le(table, 24, u64{stream.size()}, 8);
    ::test::put_le(table, 32, u64{frame}, 8);
    for (size_t i = 0; i < entries.size(); ++i) ::test::put_le(table, 40 + i * 8, entries[i], 8);
    auto control = control_data(64);
    ::test::put_le(control, 12, 1);

    const std::string prefix = "::DataSpace/Storage/MSCompressed/";
    chm_directory dir;
    auto add = [&](const std::string& name, const byte_vector& bytes) {
        dir.entries.push_back({name, 0, dir.append(bytes), bytes.size()});
    };
    add(prefix + "ControlData", control);
    add(prefix + "Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable", table);
    add(prefix + "Content", stream);
    dir.entries.push_back({"/a.bin", 1, 0, 10});
    dir.entries.push_back({"/x.bin", 1, 100, frame});
    for (u32 i = 0; i < extra; ++i) dir.entries.push_back({"/m" + std::to_string(i) + ".bin", 1, (2 + i) * frame, 10});
    const auto chm = dir.build();
    dump_chm(chm, "again");

    auto archive = chm_archive::open(chm);
    REQUIRE(archive);
    auto extract = [&](const std::string& name) {
        const auto& files = (*archive)->files();
        auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
        REQUIRE(it != files.end());
        auto bytes = (*archive)->extract(*it);
        REQUIRE(bytes);
        return *bytes;
    };
    const byte_vector head(data.begin(), data.begin() + 10);
    CHECK(extract("a.bin") == head);
    for (u32 i = 0; i < extra; ++i) CHECK(extract("m" + std::to_string(i) + ".bin") == head);
    CHECK(extract("x.bin") == byte_vector(data.begin() + 100, data.begin() + 100 + frame));
    CHECK(extract("a.bin") == head);
}

TEST_CASE("CHM pads section 1 to a reset interval that is not a power of two as libmspack does") {
    // Two intervals of 3 frames, no SpanInfo record. libmspack master pads the reset
    // table's length with a mask, length + interval - 1 & -interval, which for 3 frames
    // gives 32768 for a length of 32768, 131072 for 65536 and 163840 for 98304, not whole
    // intervals.
    // /b.bin lies in the first interval, /c.bin in the second, each past 32768.
    constexpr size_t frame = 32768;
    byte_vector data(6 * frame);
    for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<byte>(i ^ (i >> 8) ^ (i >> 16));
    auto stream = lzx_raw_interval(byte_span(data).first(3 * frame), 0);
    const u64 second = stream.size();
    const auto rest = lzx_raw_interval(byte_span(data).subspan(3 * frame), 0);
    stream.insert(stream.end(), rest.begin(), rest.end());
    auto control = control_data(2);
    ::test::put_le(control, 12, 3);
    const std::string prefix = "::DataSpace/Storage/MSCompressed/";
    struct row {
        u64 length;
        bool b, c;  // whether /b.bin and /c.bin extract
    };
    for (const row r : {row{32768, false, false}, row{65536, true, true}, row{98304, true, true}}) {
        CAPTURE(r.length);
        chm_directory dir;
        auto add = [&](const std::string& name, const byte_vector& bytes) {
            dir.entries.push_back({name, 0, dir.append(bytes), bytes.size()});
        };
        add(prefix + "ControlData", control);
        add(prefix + "Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable",
            chm_reset_table(r.length, stream.size(), {0, 0, 0, second}));
        add(prefix + "Content", stream);
        // main.chm's SpanInfo record goes too, so that a section length comes from the table.
        std::erase_if(dir.entries, [&](const auto& e) { return e.name == prefix + "SpanInfo"; });
        dir.entries.push_back({"/b.bin", 1, 40000, 1000});
        dir.entries.push_back({"/c.bin", 1, 100000, 1000});
        const auto chm = dir.build();
        dump_chm(chm, "mask-" + std::to_string(r.length));
        auto archive = chm_archive::open(chm);
        REQUIRE(archive);
        for (const auto& [name, at, ok] : {std::tuple{"b.bin", size_t{40000}, r.b}, std::tuple{"c.bin", size_t{100000}, r.c}}) {
            CAPTURE(std::string(name));
            const auto& files = (*archive)->files();
            auto it = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
            REQUIRE(it != files.end());
            auto bytes = (*archive)->extract(*it);
            CHECK(bytes.has_value() == ok);
            if (bytes) {
                CHECK(*bytes == byte_vector(data.begin() + static_cast<std::ptrdiff_t>(at),
                                            data.begin() + static_cast<std::ptrdiff_t>(at + 1000)));
            } else {
                CHECK(bytes.error().code() == error_code::TruncatedArchive);
                CHECK(bytes.error().message() == "CHM member extends beyond its section");
            }
        }
    }
}

namespace {
    // putty.chm's directory: the ITSP header at 120 and five chunks of 4096 bytes after its
    // 84 bytes, PMGL chunks 0-3 linked in file order and the PMGI index chunk 4.
    constexpr size_t putty_itsp = 120, putty_chunk_size = 4096;
    constexpr size_t putty_chunk(size_t c) { return putty_itsp + 84 + c * putty_chunk_size; }

    byte_vector putty_data() { return ::test::read_file(test::chm_dir() / "putty.chm"); }

    std::vector<std::string> listed_names(const byte_vector& data) {
        std::vector<std::string> names;
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        for (const auto& f : (*archive)->files()) names.push_back(f.name);
        return names;
    }

    // What putty.chm lists from PMGL chunk `c` alone.
    std::vector<std::string> putty_chunk_names(size_t c) {
        auto data = putty_data();
        ::test::put_le(data, putty_itsp + 32, c);
        ::test::put_le(data, putty_itsp + 36, c);
        return listed_names(data);
    }

    std::vector<std::string> joined(std::initializer_list<std::vector<std::string>> parts) {
        std::vector<std::string> all;
        for (const auto& p : parts) all.insert(all.end(), p.begin(), p.end());
        return all;
    }

    // Swaps two chunks of putty.chm in place.
    void swap_putty_chunks(byte_vector& data, size_t a, size_t b) {
        std::swap_ranges(data.begin() + static_cast<std::ptrdiff_t>(putty_chunk(a)),
                         data.begin() + static_cast<std::ptrdiff_t>(putty_chunk(a) + putty_chunk_size),
                         data.begin() + static_cast<std::ptrdiff_t>(putty_chunk(b)));
    }
}

TEST_SUITE("ChmArchive - Directory walk") {
    // libmspack's chmd_read_headers reads the chunks from the first PMGL chunk to the last in
    // file order and skips PMGI chunks, whatever the PMGL chunks' links say.
    TEST_CASE("CHM reads the PMGL chunks from first to last in file order, as libmspack does") {
        const auto c0 = putty_chunk_names(0), c1 = putty_chunk_names(1), c2 = putty_chunk_names(2),
                   c3 = putty_chunk_names(3);
        const auto all = listed_names(putty_data());
        REQUIRE(all.size() == 465);
        CHECK(all == joined({c0, c1, c2, c3}));
        auto next = [](size_t c) { return putty_chunk(c) + 16; };
        struct row {
            const char* name;
            std::vector<std::pair<size_t, u64>> edits;  // 32-bit values at offsets
            std::vector<std::string> expected;
        };
        const row rows[] = {
            {"next-skip", {{next(0), 2}}, all},
            {"next-end0", {{next(0), 0xFFFFFFFF}}, all},
            {"next-back", {{next(1), 0}}, all},
            {"next-self", {{next(1), 1}}, all},
            {"next-big", {{next(0), 100}}, all},
            {"next-pmgi", {{next(2), 4}}, all},
            {"first1", {{putty_itsp + 32, 1}}, joined({c1, c2, c3})},
            {"last2", {{putty_itsp + 36, 2}}, joined({c0, c1, c2})},
            {"last4", {{putty_itsp + 36, 4}}, all},  // the PMGI chunk is skipped
            // libmspack reads the chunks after the 84 bytes of the ITSP header it reads and
            // does not read the directory's length.
            {"itsp-length-0", {{putty_itsp + 8, 0}}, all},
            {"itsp-length-plus", {{putty_itsp + 8, 84 + 4096}}, all},
            {"directory-length-1-chunk", {{0x50, 84 + 4096}}, all},
            {"directory-length-0", {{0x50, 0}}, all},
        };
        for (const auto& r : rows) {
            CAPTURE(std::string(r.name));
            auto data = putty_data();
            for (const auto& [at, value] : r.edits) ::test::put_le(data, at, value);
            dump_chm(data, std::string("walk-") + r.name);
            CHECK(listed_names(data) == r.expected);
        }
        SUBCASE("Chunks 1 and 2 swapped, linked in the original order") {
            auto data = putty_data();
            swap_putty_chunks(data, 1, 2);
            ::test::put_le(data, next(0), 2);
            ::test::put_le(data, next(2), 1);
            ::test::put_le(data, next(1), 3);
            dump_chm(data, "walk-swap12-linked");
            CHECK(listed_names(data) == joined({c0, c2, c1, c3}));
            // A stream gives the same walk.
            std::istringstream stream(std::string(data.begin(), data.end()));
            auto archive = chm_archive::open(stream);
            REQUIRE(archive.has_value());
            std::vector<std::string> names;
            for (const auto& f : (*archive)->files()) names.push_back(f.name);
            CHECK(names == joined({c0, c2, c1, c3}));
        }
        SUBCASE("The PMGI chunk between PMGL chunks 1 and 2") {
            auto data = putty_data();
            swap_putty_chunks(data, 3, 4);  // 0 1 2 I 3
            swap_putty_chunks(data, 2, 3);  // 0 1 I 2 3
            ::test::put_le(data, next(1), 3);
            ::test::put_le(data, next(3), 4);
            ::test::put_le(data, next(4), 0xFFFFFFFF);
            ::test::put_le(data, putty_itsp + 28, 2);  // index root
            ::test::put_le(data, putty_itsp + 36, 4);  // last PMGL chunk
            dump_chm(data, "walk-pmgi-mid");
            CHECK(listed_names(data) == all);
        }
    }

    TEST_CASE("CHM refuses a directory whose chunks libmspack does not read") {
        struct row {
            const char* name;
            std::vector<std::pair<size_t, u64>> edits;
            error_code code;
            const char* message;
        };
        const char* range = "CHM directory's PMGL chunks lie outside its chunks";
        const row rows[] = {
            {"chunk-size-21", {{putty_itsp + 16, 21}}, error_code::InvalidHeader,
             "CHM directory chunks are smaller than a PMGL header"},
            {"no-chunks", {{putty_itsp + 44, 0}}, error_code::InvalidHeader, "CHM directory has no chunks"},
            {"last-5", {{putty_itsp + 36, 5}}, error_code::InvalidHeader, range},
            {"first-5", {{putty_itsp + 32, 5}, {putty_itsp + 36, 5}}, error_code::InvalidHeader, range},
            {"chunks-3", {{putty_itsp + 44, 3}}, error_code::InvalidHeader, range},
            {"first-after-last", {{putty_itsp + 32, 3}, {putty_itsp + 36, 1}}, error_code::InvalidHeader,
             "CHM directory's first PMGL chunk follows its last"},
            // A chunk in the PMGL range that is neither PMGL nor PMGI would drop its entries.
            {"chunk-1-unsigned", {{putty_chunk(1), 0x4D474D50}}, error_code::InvalidHeader,
             "CHM directory chunk in the PMGL range is neither PMGL nor PMGI"},
        };
        for (const auto& r : rows) {
            CAPTURE(std::string(r.name));
            auto data = putty_data();
            for (const auto& [at, value] : r.edits) ::test::put_le(data, at, value);
            dump_chm(data, std::string("walk-") + r.name);
            auto archive = chm_archive::open(data);
            test::check_error(archive, r.code);
            CHECK(archive.error().message() == r.message);
        }
        // An input cut inside a PMGL chunk after the first, as libmspack's read of it fails
        for (const size_t cut : {putty_chunk(2) + 100, putty_chunk(3) + 4095}) {
            CAPTURE(cut);
            auto data = putty_data();
            data.resize(cut);
            auto archive = chm_archive::open(data);
            test::check_error(archive, error_code::TruncatedArchive);
            CHECK(archive.error().message() == "CHM directory chunk extends beyond the input");
        }
    }
}

namespace {
    // main.chm's page with a stored member /m.bin last, 1 byte at the start of 256 bytes
    // appended to section 0.
    struct counted_page {
        static constexpr size_t page = chm_directory::page, page_size = chm_directory::page_size;
        byte_vector content;
        byte_vector data;
        size_t last_entry = 0;  // where /m.bin's entry starts
        size_t entries_end = 0;

        counted_page() : content(256) {
            for (size_t i = 0; i < content.size(); ++i) content[i] = static_cast<u8>(i * 5 + 1);
            chm_directory dir;
            const auto at = dir.append(content);
            dir.entries.push_back({"/m.bin", 0, at, 1});
            data = dir.build();
            const auto free_space = data[page + 4] | (data[page + 5] << 8);
            entries_end = page + page_size - static_cast<size_t>(free_space);
            const std::string_view tail = "\x06/m.bin";
            auto it = std::search(data.begin() + page, data.begin() + static_cast<std::ptrdiff_t>(entries_end),
                                  tail.begin(), tail.end());
            REQUIRE(it != data.end());
            last_entry = static_cast<size_t>(it - data.begin());
        }

        [[nodiscard]] u16 count() const { return static_cast<u16>(data[page + page_size - 2] | (data[page + page_size - 1] << 8)); }
        void set_count(u64 n) { ::test::put_le(data, page + page_size - 2, n, 2); }
        [[nodiscard]] u32 free_space() const { return data[page + 4] | (data[page + 5] << 8) | (data[page + 6] << 16); }
        void set_free_space(u64 n) { ::test::put_le(data, page + 4, n); }

        // Inserts bytes at `at` and drops as many from the page's free space, which shrinks.
        void insert(size_t at, const byte_vector& bytes) {
            data.erase(data.begin() + static_cast<std::ptrdiff_t>(page + page_size - 100),
                       data.begin() + static_cast<std::ptrdiff_t>(page + page_size - 100 + bytes.size()));
            data.insert(data.begin() + static_cast<std::ptrdiff_t>(at), bytes.begin(), bytes.end());
            set_free_space(free_space() - bytes.size());
            entries_end += bytes.size();
        }
    };
}

TEST_SUITE("ChmArchive - Directory walk") {
    // libmspack reads as many entries as the chunk's count says, up to the chunk's last two
    // bytes, and the free space only warns. Crate also fails a chunk whose counted entries
    // end before the bytes its free space leaves for entries, which may hold entries the
    // count lost.
    TEST_CASE("CHM reads the entries a PMGL chunk counts, as libmspack does") {
        const counted_page original;
        const auto all = listed_names(original.data);
        REQUIRE(all.size() == 11);
        REQUIRE(all.back() == "m.bin");
        const auto without_last = std::vector<std::string>(all.begin(), all.end() - 1);
        const u16 count = original.count();
        const u32 free_space = original.free_space();
        struct row {
            const char* name;
            std::function<void(counted_page&)> edit;
            std::optional<std::vector<std::string>> names;  // else the open fails
            const char* message = "";
            u64 m_size = 1;
        };
        const char* past_count = "CHM directory chunk holds bytes past the entries it counts";
        const char* wide = "CHM directory entry holds an encoded integer longer than 9 bytes";
        const row rows[] = {
            // Zeros read as entries with blank names, which neither lists.
            {"count-plus-5", [&](auto& p) { p.set_count(count + 5); }, all},
            {"free-0", [](auto& p) { p.set_free_space(0); }, all},
            {"free-2", [](auto& p) { p.set_free_space(2); }, all},
            {"free-page", [](auto& p) { p.set_free_space(4096); }, all},
            {"free-minus-8", [&](auto& p) { p.set_free_space(free_space - 8); }, all},
            {"free-plus-8", [&](auto& p) { p.set_free_space(free_space + 8); }, all},
            {"count-minus-1", [&](auto& p) { p.set_count(count - 1); }, std::nullopt, past_count},
            {"count-0", [](auto& p) { p.set_count(0); }, std::nullopt, past_count},
            {"count-minus-1-entry-gone", [&](auto& p) {
                p.set_count(count - 1);
                std::fill(p.data.begin() + static_cast<std::ptrdiff_t>(p.last_entry),
                          p.data.begin() + static_cast<std::ptrdiff_t>(p.entries_end), 0);
                p.set_free_space(free_space + (p.entries_end - p.last_entry));
            }, without_last},
            // /m.bin's length runs on into the zero after it: 1 * 128.
            {"length-runs-on", [](auto& p) { p.data[p.entries_end - 1] |= 0x80; }, all, "", 128},
            {"length-runs-on-past-9-bytes", [](auto& p) {
                p.data[p.entries_end - 1] |= 0x80;
                std::fill(p.data.begin() + static_cast<std::ptrdiff_t>(p.entries_end),
                          p.data.begin() + static_cast<std::ptrdiff_t>(p.page + p.page_size - 2), 0x80);
            }, std::nullopt, wide},
            {"name-past-chunk", [](auto& p) {
                p.data[p.last_entry] = 0xA0;  // 0xA0 0x2F: a name of 4143 bytes
            }, std::nullopt, "CHM directory entry's name runs past the end of its chunk"},
            // Nine bytes hold libmspack's 63 bits, leading zero groups included.
            {"name-length-9-bytes", [](auto& p) { p.insert(p.last_entry, byte_vector(8, 0x80)); }, all},
            {"name-length-10-bytes", [](auto& p) { p.insert(p.last_entry, byte_vector(9, 0x80)); }, std::nullopt, wide},
            {"offset-9-bytes-continued", [](auto& p) {
                p.insert(p.last_entry + 8, byte_vector(9, 0xFF));  // after the name and section
            }, std::nullopt, wide},
        };
        for (const auto& r : rows) {
            CAPTURE(std::string(r.name));
            counted_page p;
            r.edit(p);
            dump_chm(p.data, std::string("count-") + r.name);
            auto archive = chm_archive::open(p.data);
            if (!r.names) {
                test::check_error(archive, error_code::InvalidHeader);
                CHECK(archive.error().message() == r.message);
                continue;
            }
            REQUIRE(archive.has_value());
            const auto& files = (*archive)->files();
            std::vector<std::string> names;
            for (const auto& f : files) names.push_back(f.name);
            CHECK(names == *r.names);
            if (names.empty() || names.back() != "m.bin") continue;
            auto bytes = (*archive)->extract(files.back());
            REQUIRE(bytes.has_value());
            CHECK(*bytes == byte_vector(p.content.begin(), p.content.begin() + static_cast<std::ptrdiff_t>(r.m_size)));
        }
    }
}

TEST_SUITE("ChmArchive - Directory walk") {
    // A one-chunk CHM whose 32-byte chunk holds 10 bytes of entries: /a in section 0 at
    // offset 0, its length an ENCINT that runs to the chunk's entry count.
    TEST_CASE("CHM ENCINTs end within their chunk") {
        constexpr size_t dir = 88, chunk = dir + 84, chunk_size = 32;
        byte_vector data(chunk + chunk_size + 16);
        // Before version 3, section 0 follows the directory's chunks.
        ::test::put_le(data, 0, 0x46535449);
        ::test::put_le(data, 72, dir);
        ::test::put_le(data, 80, 84 + chunk_size);
        ::test::put_le(data, dir, 0x50535449);
        ::test::put_le(data, dir + 8, 84);
        ::test::put_le(data, dir + 16, chunk_size);
        ::test::put_le(data, dir + 44, 1);
        ::test::put_le(data, chunk, 0x4c474d50);
        ::test::put_le(data, chunk + 4, 2);  // free space: the entry count alone
        ::test::put_le(data, chunk + 16, 0xffffffff);
        ::test::put_le(data, chunk + chunk_size - 2, 1, 2);
        const byte_vector entry{2, '/', 'a', 0, 0, 0x80, 0x80, 0x80, 0x80, 0x80};
        std::copy(entry.begin(), entry.end(), data.begin() + chunk + 20);
        dump_chm(data, "encint-chunk-end");
        auto archive = chm_archive::open(data);
        test::check_error(archive, error_code::InvalidHeader);
        CHECK(archive.error().message() == "CHM directory entry runs past the end of its chunk");
        data[chunk + 29] = 0x10;  // a length of 16, which section 0 holds
        archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->files()[0].uncompressed_size == 16);
        auto bytes = (*archive)->extract((*archive)->files()[0]);
        REQUIRE(bytes.has_value());
        CHECK(bytes->size() == 16);
    }
}
