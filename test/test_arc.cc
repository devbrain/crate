#include "address_space_limit.hh"
#include "check_error.hh"
#include "fixture_io.hh"
#include "check_error.hh"
#include "member_check.hh"
#include "binary_fixture.hh"
#include "confined_extraction.hh"
#include "listing_fields.hh"
#include <doctest/doctest.h>
#include <crate/formats/arc.hh>
#include <crate/formats/arc_internal.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <array>
#include <optional>
#include <cstring>
#include <string>

using namespace crate;

namespace {
    const auto CORPUS_DIR = test::arc_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

    // One member named "M": method, sizes and CRC-16 in the 29-byte header, then the end mark.
    byte_vector arc_member(u8 method, byte_span payload, u32 original, u16 crc) {
        byte_vector data(29 + payload.size() + 2);
        data[0] = 0x1A;
        data[1] = method;
        data[2] = 'M';
        ::test::put_le(data, 15, payload.size());
        ::test::put_le(data, 23, crc, 2);
        ::test::put_le(data, 25, original);
        std::copy(payload.begin(), payload.end(), data.begin() + 29);
        data[29 + payload.size()] = 0x1A;
        return data;
    }

    // Squeezed data: the node count, each node's two children (a node index, or
    // -1 - symbol for a leaf, 256 ending the data), then the code bits.
    byte_vector squeezed(const std::vector<std::array<int, 2>>& nodes, byte_span bits) {
        byte_vector data(2 + 4 * nodes.size());
        ::test::put_le(data, 0, nodes.size(), 2);
        for (size_t i = 0; i < nodes.size(); ++i) {
            ::test::put_le(data, 2 + 4 * i, static_cast<u16>(nodes[i][0]), 2);
            ::test::put_le(data, 4 + 4 * i, static_cast<u16>(nodes[i][1]), 2);
        }
        data.insert(data.end(), bits.begin(), bits.end());
        return data;
    }

    result_t<byte_vector> extract_only(const byte_vector& data) {
        auto archive = arc_archive::open(data);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        return (*archive)->extract((*archive)->files().front());
    }
}

TEST_SUITE("ArcArchive - Basic") {
    // Input without a header, not even the end marker, is not an ARC archive.
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        ::test::check_error(arc_archive::open(invalid_data), error_code::InvalidSignature,
                            "Not an ARC archive: no header found");
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        ::test::check_error(arc_archive::open(empty), error_code::InvalidSignature, "Not an ARC archive: no header found");
    }

    TEST_CASE("An end marker alone is an empty archive") {
        const byte_vector marker{0x1A, 0};
        auto archive = arc_archive::open(marker);
        REQUIRE(archive.has_value());
        CHECK((*archive)->files().empty());
    }
}

TEST_SUITE("ArcArchive - CRC16") {
    TEST_CASE("CRC16 empty data") {
        byte_vector empty;
        u16 crc = eval_crc16_ibm(empty);
        CHECK(crc == 0x0000);
    }

    TEST_CASE("CRC16 known values") {
        std::array<u8, 9> data = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
        u16 crc = eval_crc16_ibm(data);
        CHECK(crc == 0xBB3D);
    }
}

TEST_SUITE("ArcArchive - RLE90") {
    TEST_CASE("No escape sequences") {
        std::array<u8, 5> input = {'H', 'e', 'l', 'l', 'o'};
        auto output = arc::unpack_rle(input, 16);
        CHECK(output.size() == 5);
        CHECK(std::memcmp(output.data(), "Hello", 5) == 0);
    }

    TEST_CASE("Literal DLE") {
        std::array<u8, 4> input = {'A', 0x90, 0x00, 'B'};
        auto output = arc::unpack_rle(input, 16);
        CHECK(output.size() == 3);
        CHECK(output[0] == 'A');
        CHECK(output[1] == 0x90);
        CHECK(output[2] == 'B');
    }

    TEST_CASE("Run of characters") {
        std::array<u8, 3> input = {'A', 0x90, 0x05};
        auto output = arc::unpack_rle(input, 16);
        CHECK(output.size() == 5);
        for (size_t i = 0; i < 5; i++) {
            CHECK(output[i] == 'A');
        }
    }

    TEST_CASE("Output stops at the limit") {
        std::array<u8, 6> input = {'A', 0x90, 0xFF, 'B', 0x90, 0xFF};
        CHECK(arc::unpack_rle(input, 0).empty());
        CHECK(arc::unpack_rle(input, 10) == byte_vector(10, 'A'));
        auto output = arc::unpack_rle(input, 300);
        REQUIRE(output.size() == 300);
        CHECK(output[254] == 'A');
        CHECK(output[255] == 'B');
        CHECK(arc::unpack_rle(input, 1000).size() == 510);
    }
}

TEST_SUITE("ArcArchive - Corpus") {
    TEST_CASE("ARC members of each method match their references") {
        struct row {
            const char* archive;
            const char* method;
            const char* member;
            std::filesystem::path reference;
            size_t size;
            size_t entries;
        };
        const row rows[] = {
            {"store.arc", "method 2, stored", "LICENSE", LICENSE_FILE, 11357, 1},
            {"cpm.arc", "method 3, packed", "READ.COM", CORPUS_DIR / "READ.COM", 128, 2},
            {"cpm.arc", "method 4, squeezed", "DDTZ.COM", CORPUS_DIR / "DDTZ.COM", 9984, 2},
            {"crunch.arc", "method 8, crunched", "LICENSE", LICENSE_FILE, 11357, 1},
            {"squashed.arc", "method 9, squashed", "LICENSE", LICENSE_FILE, 11357, 1},
        };
        for (const auto& r : rows) {
            const std::string label = std::string(r.archive) + " (" + r.method + ")";
            CAPTURE(label);
            const auto expected = ::test::read_file(r.reference);
            CHECK(expected.size() == r.size);
            auto archive = arc_archive::open(CORPUS_DIR / r.archive);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            CHECK((*archive)->files().size() == r.entries);
            const auto member = ::test::extract_member(**archive, label, r.member);
            CHECK_MEMBER_MATCHES(member, expected);
            if (member.ok()) CHECK(member.entry->uncompressed_size == r.size);
        }
    }

    TEST_CASE("Wrong CRC16 - should fail extraction") {
        auto archive_path = CORPUS_DIR / "wrongcrc16.arc";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arc_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto result = (*archive)->extract(entry);

        ::test::check_error(result, error_code::InvalidChecksum, "ARC CRC-16 mismatch (stored 0xB065, computed 0xE763)");
    }
}

TEST_CASE("ARC LZW members decode into their declared size and keep their checks") {
    // One member: method at 1, sizes at 15 and 25, CRC-16 at 23, data from 29.
    const auto license = ::test::read_file(LICENSE_FILE);
    for (const char* sample : {"crunch.arc", "crunch2.arc", "squashed.arc"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(CORPUS_DIR / sample);
        REQUIRE(data.size() > 29);
        const size_t packed = read_u32_le(&data[15]);
        const u16 crc = read_u16_le(&data[23]);
        auto variant = [&](u8 method, u32 original, u16 check, size_t keep) {
            byte_vector v(data.begin(), data.begin() + 29);
            v[1] = method;
            ::test::put_le(v, 15, keep, 4);
            ::test::put_le(v, 23, check, 2);
            ::test::put_le(v, 25, original, 4);
            v.insert(v.end(), data.begin() + 29, data.begin() + 29 + static_cast<std::ptrdiff_t>(keep));
            v.insert(v.end(), {0x1A, 0x00});
            return v;
        };
        const u8 method = data[1];
        struct row {
            const char* name;
            byte_vector archive;
            std::optional<error_code> code;
            byte_vector expected;
        };
        const std::vector<row> rows = {
            {"unchanged", variant(method, 11357, crc, packed), std::nullopt, license},
            // An empty member decodes nothing; its CRC decides.
            {"declared empty", variant(method, 0, 0, packed), std::nullopt, {}},
            {"declared empty with a wrong CRC", variant(method, 0, 1, packed), error_code::InvalidChecksum, {}},
            {"declared empty without data", variant(method, 0, 0, 0), std::nullopt, {}},
            // The output ends with the data; the CRC covers what was decoded.
            {"declared longer than the data", variant(method, 11457, crc, packed), std::nullopt, license},
            {"declared 1 GiB", variant(method, 0x40000000, crc, packed), std::nullopt, license},
            {"declared over 1 GiB", variant(method, 0x40000001, crc, packed), error_code::AllocationLimitExceeded, {}},
            {"declared 3.75 GiB", variant(method, 0xF0000000, crc, packed), error_code::AllocationLimitExceeded, {}},
            {"declared one byte short", variant(method, 11356, crc, packed), error_code::InvalidChecksum, {}},
            {"wrong CRC", variant(method, 11357, static_cast<u16>(crc ^ 0x5555), packed), error_code::InvalidChecksum, {}},
            {"truncated", variant(method, 11357, crc, packed / 2), error_code::InvalidChecksum, {}},
            {"no data", variant(method, 11357, crc, 0), error_code::InvalidChecksum, {}},
            {"unknown method", variant(99, 11357, crc, packed), error_code::UnsupportedCompression, {}},
        };
        for (const auto& r : rows) {
            const std::string name = r.name;
            CAPTURE(name);
            auto archive = arc_archive::open(r.archive);
            REQUIRE(archive);
            REQUIRE((*archive)->files().size() == 1);
            size_t calls = 0;
            (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t written, size_t total) {
                ++calls;
                CHECK(entry.name == "LICENSE");
                CHECK(written == r.expected.size());
                CHECK(total == r.expected.size());
            });
            auto result = (*archive)->extract((*archive)->files().front());
            if (r.code) {
                ::test::check_error(result, *r.code);
                CHECK(calls == 0);
            } else {
                REQUIRE(result);
                CHECK(result->size() == r.expected.size());
                CHECK(*result == r.expected);
                CHECK(calls == 1);
                // Memory follows the decoded bytes, not the declared size.
                CHECK(result->capacity() < (size_t{1} << 20));
            }
        }
    }
}


TEST_CASE("ARC members cut short by the end of the archive fail as truncated") {
    for (const char* sample : {"cpm.arc", "crunch.arc", "crunch2.arc", "squashed.arc", "store.arc", "wrongcrc16.arc"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(CORPUS_DIR / sample);
        auto whole = arc_archive::open(data);
        REQUIRE(whole);
        // A member that is not cut keeps its whole-archive result, an error included.
        std::vector<result_t<byte_vector>> expected;
        for (const auto& f : (*whole)->files()) expected.push_back((*whole)->extract(f));
        for (size_t length = 0; length < data.size(); ++length) {
            CAPTURE(length);
            auto archive = arc_archive::open(byte_span(data).first(length));
            if (!archive) {
                // Nothing at all is not an ARC archive.
                CHECK(archive.error().code() == (length == 0 ? error_code::InvalidSignature : error_code::TruncatedArchive));
                continue;
            }
            const auto& files = (*archive)->files();
            REQUIRE(files.size() <= expected.size());
            for (size_t i = 0; i < files.size(); ++i) {
                auto result = (*archive)->extract(files[i]);
                if (files[i].folder_offset + files[i].compressed_size <= length) {
                    REQUIRE(result.has_value() == expected[i].has_value());
                    if (result) CHECK(*result == *expected[i]);
                    else CHECK(result.error().code() == expected[i].error().code());
                } else {
                    ::test::check_error(result, error_code::TruncatedArchive);
                }
            }
        }
    }
}

TEST_CASE("ARC member names stay inside the extraction directory") {
    // Stored members (method 2): name field at 2, sizes at 15 and 25, CRC-16 at 23, data from 29.
    // Each member holds its expected listed name; the name field ends at a NUL.
    const std::pair<std::string, std::string> members[] = {
        {"../arc_up.txt", "arc_up.txt"},
        {"/arc_abs.txt", "arc_abs.txt"},
        {"C:\\arc_c.txt", "arc_c.txt"},
        {"arc\\back.txt", "arc/back.txt"},
        {"..\\..\\x.txt", "x.txt"},
        {std::string("zero.txt\0../x", 13), "zero.txt"},
    };
    byte_vector data;
    std::vector<std::string> expected;
    for (const auto& [raw, listed] : members) {
        byte_vector header(29, 0);
        header[0] = 0x1A;
        header[1] = 2;
        std::memcpy(header.data() + 2, raw.data(), raw.size());
        const auto body = byte_span(reinterpret_cast<const byte*>(listed.data()), listed.size());
        ::test::put_le(header, 15, listed.size());
        ::test::put_le(header, 23, eval_crc16_ibm(body), 2);
        ::test::put_le(header, 25, listed.size());
        data.insert(data.end(), header.begin(), header.end());
        data.insert(data.end(), body.begin(), body.end());
        expected.push_back(listed);
    }
    data.insert(data.end(), {0x1A, 0x00});
    auto archive = arc_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("ARC packed and squeezed members decode into their declared size and keep their checks") {
    const auto data = ::test::read_file(CORPUS_DIR / "cpm.arc");
    for (const char* name : {"READ.COM", "DDTZ.COM"}) {
        const std::string member_name = name;
        CAPTURE(member_name);
        const auto expected = ::test::read_file(CORPUS_DIR / name);
        auto whole = arc_archive::open(data);
        REQUIRE(whole);
        const auto& files = (*whole)->files();
        const auto entry = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
        REQUIRE(entry != files.end());
        const size_t header = entry->folder_offset - 29;
        const u8 method = data[header + 1];
        const u16 crc = read_u16_le(&data[header + 23]);
        const auto payload = byte_span(data).subspan(entry->folder_offset, entry->compressed_size);
        const byte_vector shorter(expected.begin(), expected.end() - 1);
        struct row {
            const char* name;
            byte_vector archive;
            std::optional<error_code> code;
            byte_vector expected;
        };
        const auto size = static_cast<u32>(expected.size());
        const std::vector<row> rows = {
            {"unchanged", arc_member(method, payload, size, crc), std::nullopt, expected},
            {"declared longer than the data", arc_member(method, payload, size + 100, crc), std::nullopt, expected},
            // A size the in-memory limit allows is a bound, not an allocation.
            {"declared the 1 GiB limit", arc_member(method, payload, 0x40000000, crc), std::nullopt, expected},
            {"declared one byte past the limit", arc_member(method, payload, 0x40000001, crc),
             error_code::AllocationLimitExceeded, {}},
            {"declared 3.75 GiB", arc_member(method, payload, 0xF0000000, crc),
             error_code::AllocationLimitExceeded, {}},
            {"declared empty", arc_member(method, payload, 0, 0), std::nullopt, {}},
            // Output stops at the declared size; the CRC judges what was decoded.
            {"declared one byte short", arc_member(method, payload, size - 1, crc), error_code::InvalidChecksum, {}},
            {"declared one byte short, CRC of those bytes",
             arc_member(method, payload, size - 1, eval_crc16_ibm(shorter)), std::nullopt, shorter},
            {"wrong CRC", arc_member(method, payload, size, static_cast<u16>(crc ^ 0x5555)),
             error_code::InvalidChecksum, {}},
            // Packed data has no end mark; squeezed data ends with its end symbol.
            {"truncated", arc_member(method, payload.first(payload.size() / 2), size, crc),
             method == 4 ? error_code::InputBufferUnderflow : error_code::InvalidChecksum, {}},
        };
        for (const auto& r : rows) {
            const std::string row_name = r.name;
            CAPTURE(row_name);
            auto result = extract_only(r.archive);
            CHECK(result.has_value() == !r.code);
            if (!result) {
                CHECK(result.error().code() == r.code.value_or(error_code::Success));
            } else {
                CHECK(*result == r.expected);
                CHECK(result->capacity() < (size_t{1} << 20));
            }
        }
    }
}

TEST_CASE("ARC packed and squeezed runs stop at the declared size") {
    // Each repetition is 'A' and a run to 255 bytes: three packed bytes, or five
    // squeezed bits under the tree {'A', 1}, {DLE, 0xFF}.
    const byte_vector ten(10, 'A');
    const u16 crc = eval_crc16_ibm(ten);
    byte_vector packed;
    for (int i = 0; i < 4000; ++i) packed.insert(packed.end(), {'A', 0x90, 0xFF});
    byte_vector bits;
    for (int i = 0; i < 500; ++i) bits.insert(bits.end(), {0x5A, 0x6B, 0xAD, 0xB5, 0xD6});
    const auto squeeze = squeezed({{-1 - 'A', 1}, {-1 - 0x90, -1 - 0xFF}}, bits);
    for (auto [method, payload] : {std::pair<u8, const byte_vector*>{3, &packed}, {4, &squeeze}}) {
        CAPTURE(method);
        // About 1 MB of runs for a member that declares 10 bytes.
        auto result = extract_only(arc_member(method, *payload, 10, crc));
        CHECK(result);
        if (result) {
            CHECK(*result == ten);
            CHECK(result->capacity() <= 1024);
        }
        // With the whole output declared, the same data still decodes in full.
        const byte_vector all(size_t{255} * 4000, 'A');
        result = extract_only(arc_member(method, *payload, static_cast<u32>(all.size()), eval_crc16_ibm(all)));
        CHECK(result);
        if (result) CHECK(result->size() == all.size());
    }
}

TEST_CASE("ARC squeezed members fail as corrupt on a node outside the tree") {
    const u8 a = 'A';
    const u16 crc_a = eval_crc16_ibm(byte_span(&a, 1));
    const byte_vector zero_bits(1, 0);
    const byte_vector a_then_one(1, 0x02);  // 'A' (0), then 1 and 0
    struct row {
        const char* name;
        byte_vector payload;
        u16 crc;
        std::optional<error_code> code;
    };
    const row rows[] = {
        {"child past the last node", squeezed({{5, -1 - 'A'}}, zero_bits), 0, error_code::CorruptData},
        {"leaf past the end symbol", squeezed({{-300, -1 - 'A'}}, zero_bits), 0, error_code::CorruptData},
        {"bad child after a decoded byte", squeezed({{-1 - 'A', 1}, {7, -257}}, a_then_one), crc_a,
         error_code::CorruptData},
        // As in SQ, a tree with no nodes holds only the end symbol.
        {"no nodes", squeezed({}, zero_bits), 0, std::nullopt},
        {"end symbol after a decoded byte", squeezed({{-1 - 'A', 1}, {-257, -257}}, a_then_one), crc_a, std::nullopt},
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        auto result = extract_only(arc_member(4, r.payload, 100, r.crc));
        CHECK(result.has_value() == !r.code);
        if (!result) {
            CHECK(result.error().code() == r.code.value_or(error_code::Success));
        } else {
            CHECK(result->size() == (r.crc ? 1u : 0u));
        }
    }
}

TEST_CASE("ARC squeezed data that ends before its end symbol or inside its node table fails as truncated") {
    // Codes: 'A' 0, 'B' 100, 'C' 101, end 11, read from the low bit up.
    const std::vector<std::array<int, 2>> tree = {{-1 - 'A', 1}, {2, -257}, {-1 - 'B', -1 - 'C'}};
    const u8 b = 'B';
    struct row {
        const char* name;
        u8 bits;
        std::optional<error_code> code;
    };
    const row rows[] = {
        {"ends between symbols", 0x01, error_code::InputBufferUnderflow},  // B A A A A A
        {"ends inside a symbol", 0x41, error_code::InputBufferUnderflow},  // B A A A, then 10
        {"ends with its end symbol", 0x19, std::nullopt},                   // B, end
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        const byte_vector bits(1, r.bits);
        auto result = extract_only(arc_member(4, squeezed(tree, bits), 100, eval_crc16_ibm(byte_span(&b, 1))));
        CHECK(result.has_value() == !r.code);
        if (!result) {
            CHECK(result.error().code() == r.code.value_or(error_code::Success));
            CHECK(std::string(result.error().message()).find("ARC: squeezed data") != std::string::npos);
        } else {
            CHECK(*result == byte_vector(1, 'B'));
        }
    }
    // The node count and node table are part of the same stream, inside the archive.
    const std::pair<const char*, byte_vector> short_tables[] = {
        {"no bytes", {}},
        {"half a node count", {0x01}},
        {"5 nodes, 1 present", {0x05, 0x00, 0xff, 0xff}},
        {"2 nodes, 1.5 present", {0x02, 0x00, 0xbe, 0xff, 0xfe, 0xff, 0x01, 0x00}},
    };
    for (const auto& [label, payload] : short_tables) {
        const std::string name = label;
        CAPTURE(name);
        auto result = extract_only(arc_member(4, payload, 100, eval_crc16_ibm(byte_span(&b, 1))));
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()).find("ARC: squeezed data") != std::string::npos);
    }
}

TEST_CASE("ARC takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"cpm.arc", "store.arc", "squashed.arc", "crunch.arc"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::arc_dir() / sample);
        auto archive = arc_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("ARC method 1 headers end without the original-size field") {
    // unar extracts old.arc's two members, stored with the original method 1, and lsar
    // lists both at 2025-11-14 12:00:00.
    auto archive = arc_archive::open(::test::arc_dir() / "old.arc");
    REQUIRE(archive);
    CHECK(::test::listed_names(**archive) == "A.TXT\nB.TXT\n");
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    const std::array<std::string, 2> contents = {"first file\n", "second\n"};
    for (size_t i = 0; i < files.size(); ++i) {
        CAPTURE(i);
        CHECK(files[i].uncompressed_size == contents[i].size());
        CHECK(files[i].compressed_size == contents[i].size());
        CHECK(::test::dos_string(files[i].datetime) == "2025-11-14 12:00:00");
        const auto bytes = (*archive)->extract(files[i]);
        REQUIRE(bytes);
        CHECK(std::string(bytes->begin(), bytes->end()) == contents[i]);
    }
    // The header must still hold every field it has.
    const auto data = ::test::read_file(::test::arc_dir() / "old.arc");
    const auto cut = byte_vector(data.begin(), data.begin() + 24);
    const auto truncated = arc_archive::open(cut);
    ::test::check_error(truncated, error_code::TruncatedArchive);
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

    // ARC's RLE90: 0x90 0 is a literal 0x90 and 0x90 N stands for N copies in all of the
    // byte before it; a run before any byte is N - 1 zeros, as if a zero came first. An
    // escape left at the end of the input stands for nothing. Output stops at `limit`.
    byte_vector arc_rle_model(byte_span in, size_t limit) {
        byte_vector out;
        byte last = 0;
        for (size_t i = 0; i < in.size() && out.size() < limit;) {
            const byte b = in[i++];
            if (b != 0x90) {
                out.push_back(last = b);
            } else if (i == in.size()) {
                break;
            } else if (const byte count = in[i++]; count == 0) {
                out.push_back(last = 0x90);
            } else {
                out.insert(out.end(), std::min<size_t>(count - 1u, limit - out.size()), last);
            }
        }
        return out;
    }
}

TEST_CASE("ARC RLE90 decodes every short stream by its rules") {
    size_t streams = 0;
    std::vector<std::string> wrong;
    each_stream({0x00, 0x01, 0x41, 0x90, 0xff}, 7, [&](byte_span in) {
        ++streams;
        for (size_t limit : {0u, 1u, 2u, 5u, 300u, 2000u}) {
            if (arc::unpack_rle(in, limit) == arc_rle_model(in, limit)) continue;
            std::string text;
            for (byte b : in) text += std::to_string(b) + " ";
            wrong.push_back(text + "limit " + std::to_string(limit));
        }
    });
    CHECK(streams == 97656);
    CHECK_MESSAGE(wrong.empty(), (std::to_string(wrong.size()) + " differ; first: " + (wrong.empty() ? "" : wrong.front())));
}

TEST_CASE("ARC RLE90 repeats a run before any byte as if a zero came first and drops an escape at the end") {
    const byte_vector initial_run{0x90, 0x05, 'A'};
    CHECK(arc::unpack_rle(initial_run, 100) == byte_vector{0, 0, 0, 0, 'A'});
    const byte_vector trailing_escape{'A', 'B', 0x90};
    CHECK(arc::unpack_rle(trailing_escape, 100) == byte_vector{'A', 'B'});
}

TEST_CASE("ARC stored members must hold exactly their declared size") {
    // The CRC-16 is that of the stored bytes, so only the sizes tell them apart.
    const byte_vector stored(300, 'S');
    const u16 crc = eval_crc16_ibm(stored);
    for (u32 declared : {0u, 100u, 299u, 301u, 1000u}) {
        CAPTURE(declared);
        const auto result = extract_only(arc_member(2, stored, declared, crc));
        ::test::check_error(result, error_code::CorruptData);
        CHECK(std::string(result.error().message()) ==
              "ARC stored member holds 300 bytes but declares " + std::to_string(declared));
    }
    CHECK(extract_only(arc_member(2, stored, 300, crc)).value() == stored);
}

TEST_CASE("ARC reports running out of memory for a stored copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    const byte_vector stored(size_t{16} << 20, 0);
    auto archive = arc_archive::open(arc_member(2, stored, static_cast<u32>(stored.size()), eval_crc16_ibm(stored)));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(stored.size());
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}

namespace {
    // Crunched (method 8) data that holds `bytes` as 9-bit literal codes, low bit first,
    // after the maximum code width.
    byte_vector crunched_literals(byte_span bytes) {
        byte_vector data{12};
        u32 bits = 0;
        unsigned count = 0;
        for (byte b : bytes) {
            bits |= u32{b} << count;
            for (count += 9; count >= 8; count -= 8, bits >>= 8) data.push_back(static_cast<byte>(bits));
        }
        if (count) data.push_back(static_cast<byte>(bits));
        return data;
    }
}

TEST_CASE("ARC members whose RLE90 bytes start with a run repeat a zero one time fewer than the count") {
    // lsar -t passes these members declaring 4 zeros and 'A' and finds the wrong size in
    // them declaring 5 zeros, and unar extracts 4 zeros and 'A' from each. Leading zeros
    // leave the CRC-16 unchanged, and the output may end before the declared size.
    const byte_vector run{0x90, 0x05, 'A'};
    // Squeezed codes: 0x90 0, 0x05 100, 'A' 11, end 101, read from the low bit up.
    const auto squeeze = squeezed({{-1 - 0x90, 1}, {2, -1 - 'A'}, {-1 - 0x05, -257}}, byte_vector{0x72, 0x01});
    const byte_vector four{0, 0, 0, 0, 'A'};
    const u16 crc = eval_crc16_ibm(four);
    REQUIRE(crc == eval_crc16_ibm(byte_vector{0, 0, 0, 0, 0, 'A'}));
    for (auto [method, payload] : {std::pair<u8, byte_vector>{3, run}, {4, squeeze}, {8, crunched_literals(run)}}) {
        CAPTURE(method);
        for (u32 declared : {5u, 6u}) {
            CAPTURE(declared);
            const auto result = extract_only(arc_member(method, payload, declared, crc));
            CHECK(result.has_value());
            if (result) CHECK(*result == four);
        }
    }
}
