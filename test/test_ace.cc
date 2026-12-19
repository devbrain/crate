#include "fixture_io.hh"
#include "binary_fixture.hh"
#include <crate/core/crc.hh>
#include "test_streaming.hh"
#include <crate/compression/ace_lz.hh>
#include <doctest/doctest.h>
#include <crate/formats/ace.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>

using namespace crate;

namespace {
    const auto CORPUS_DIR = ::test::ace_dir();
    const auto LICENSE_FILE = ::test::testdata_dir() / "LICENSE";

}

TEST_SUITE("AceArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = ace_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = ace_archive::open(empty);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Valid signature only") {
        std::vector<u8> ace_data = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            '*', '*', 'A', 'C', 'E', '*', '*'
        };
        auto archive = ace_archive::open(ace_data);
        REQUIRE_FALSE(archive.has_value());
        CHECK(archive.error().code() == error_code::TruncatedArchive);
    }
}

TEST_SUITE("AceArchive - Corpus") {
    TEST_CASE("license1.ace - compressed file") {
        auto archive_path = CORPUS_DIR / "license1.ace";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = ace_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        auto expected = ::test::read_file(LICENSE_FILE);

        for (const auto& entry : files) {
            auto actual = (*archive)->extract(entry);
            REQUIRE(actual.has_value());
            if (entry.name == "LICENSE" && std::filesystem::exists(LICENSE_FILE)) {
                CHECK(expected == *actual);
            }
        }
    }

    TEST_CASE("license2.ace - compressed file") {
        auto archive_path = CORPUS_DIR / "license2.ace";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = ace_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        auto expected = ::test::read_file(LICENSE_FILE);

        for (const auto& entry : files) {
            auto actual = (*archive)->extract(entry);
            REQUIRE(actual.has_value());
            if (entry.name == "LICENSE" && std::filesystem::exists(LICENSE_FILE)) {
                CHECK(expected == *actual);
            }
        }
    }
}

TEST_CASE("ACE LICENSE at every split") {
    const auto expected = ::test::read_file(LICENSE_FILE);
    REQUIRE(expected.size() == 11357);
    for (auto name : {"license1.ace", "license2.ace"}) {
        CAPTURE(std::string(name));
        auto data = ::test::read_file(CORPUS_DIR / name);
        auto archive = ace_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.compressed_size == 3952);
        CHECK(entry.folder_offset == 95);
        CHECK(entry.uncompressed_size == expected.size());
        CHECK(entry.name == "LICENSE");
        REQUIRE(entry.folder_offset + entry.compressed_size <= data.size());
        auto payload = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
        ace_lz_decompressor decoder;
        decoder.set_dictionary_size(1u << 20);
        crate::test::check_splits(decoder, payload, expected);
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        byte_vector output(expected.size());
        auto truncated = decoder.decompress_some(payload.first(7), output, true);
        REQUIRE_FALSE(truncated.has_value());
        CHECK(truncated.error().code() == error_code::InputBufferUnderflow);
    }
}

TEST_CASE("ACE zero run, tree headers and delta fields resume at word boundaries") {
    // Construct a tree whose only literal is 'A'. Meta-codes are 0, 10 and
    // 110000 for zero, one and a run of zeros. The first run operand starts
    // at bit 62. The length-tree header starts at bit 82.
    byte_vector bytes;
    size_t pos = 0;
    auto bits = [&](u32 value, unsigned count) {
        while (count) {
            if (pos % 32 == 0) bytes.resize(bytes.size() + 4);
            const auto i = (pos / 32) * 4 + 3 - (pos / 8) % 4;
            bytes[i] |= static_cast<u8>(((value >> --count) & 1) << (7 - pos % 8));
            ++pos;
        }
    };
    auto run = [&](unsigned n) { bits(48, 6); bits(n - 4, 4); };
    SUBCASE("Delta operand split between words") {
        // Only the mode-switch symbol (283) has nonzero width in this block.
        bits(283, 9); bits(2, 8);
        bits(1, 3); bits(2, 3); bits(6, 3);
        bits(0, 7);
        for (int i = 0; i < 14; ++i) run(19);
        run(10);
        bits(2, 2);
        bits(0, 17); bits(1, 3); bits(0, 1); bits(0, 4);
        bits(1, 15); bits(0, 1); bits(1, 8);
        REQUIRE(pos == 234);
        bits(3, 8); bits(4, 17);
    }
    SUBCASE("Split run and length header") {}
    const auto start = pos;
    bits(65, 9); bits(2, 8);
    bits(1, 3); bits(2, 3); bits(6, 3);
    bits(0, 30);
    run(19);
    bits(0, 4);
    run(12);
    bits(2, 2);
    REQUIRE(pos == start + 82);
    bits(0, 17); bits(1, 3); bits(0, 1); bits(0, 4); // Single length code
    bits(1, 15); // One literal
    bits(0, 11);
    ace_lz_decompressor decoder;
    crate::test::check_splits(decoder, bytes, {'A'});
}

TEST_CASE("ACE header lengths delimit optional strings and CRC-checked file blocks") {
    const auto data = ::test::read_file(CORPUS_DIR / "license1.ace");
    REQUIRE(data.size() >= 95);
    auto main = byte_vector(data.begin(), data.begin() + 53);
    main[5] |= 2; // A length-prefixed comment follows the authenticity string.
    auto missing = ace_archive::open(main);
    REQUIRE_FALSE(missing.has_value());
    CHECK(missing.error().code() == error_code::TruncatedArchive);
    main.insert(main.end(), {2, 0, 'o', 'k'});
    ::test::put_le(main, 2, main.size() - 4, 2);
    main.insert(main.end(), data.begin() + 53, data.end());
    auto archive = ace_archive::open(main).value();
    REQUIRE(archive->files().size() == 1);
    CHECK(archive->files().front().folder_offset == 99);

    // ACE stores the low 16 bits of the unfinalized CRC-32.
    const auto file_header = byte_span(data).subspan(57, 38);
    CHECK((~eval_crc_32(file_header) & 0xffff) == 0x36db);
    auto invalid = data;
    invalid[53] ^= 1;
    CHECK(ace_archive::open(invalid).value()->files().empty());
    invalid = data;
    ::test::put_le(invalid, 86, 8, 2); // Name crosses the end of its block.
    ::test::put_le(invalid, 53, ~eval_crc_32(byte_span(invalid).subspan(57, 38)), 2);
    CHECK(ace_archive::open(invalid).value()->files().empty());
}
