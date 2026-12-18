#include "test_streaming.hh"
#include <crate/compression/ace_lz.hh>
#include <doctest/doctest.h>
#include <crate/formats/ace.hh>
#include <crate/test_config.hh>
#include <array>
#include <fstream>
#include <cstring>

using namespace crate;

namespace {
    const auto CORPUS_DIR = ::test::ace_dir();
    const auto LICENSE_FILE = ::test::testdata_dir() / "LICENSE";

    byte_vector read_file(const std::filesystem::path& path) {
        std::ifstream file(path, std::ios::binary);
        return byte_vector((std::istreambuf_iterator<char>(file)),
                          std::istreambuf_iterator<char>());
    }

    bool compare_data(const byte_vector& expected, const byte_vector& actual) {
        if (expected.size() != actual.size()) {
            return false;
        }
        return std::memcmp(expected.data(), actual.data(), expected.size()) == 0;
    }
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
        // May fail due to incomplete header
    }
}

TEST_SUITE("AceArchive - Corpus") {
    TEST_CASE("license1.ace - compressed file") {
        auto archive_path = CORPUS_DIR / "license1.ace";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = ace_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        auto expected = read_file(LICENSE_FILE);

        for (const auto& entry : files) {
            auto actual = (*archive)->extract(entry);
            REQUIRE(actual.has_value());
            if (entry.name == "LICENSE" && std::filesystem::exists(LICENSE_FILE)) {
                CHECK(compare_data(expected, *actual));
            }
        }
    }

    TEST_CASE("license2.ace - compressed file") {
        auto archive_path = CORPUS_DIR / "license2.ace";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = ace_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        auto expected = read_file(LICENSE_FILE);

        for (const auto& entry : files) {
            auto actual = (*archive)->extract(entry);
            REQUIRE(actual.has_value());
            if (entry.name == "LICENSE" && std::filesystem::exists(LICENSE_FILE)) {
                CHECK(compare_data(expected, *actual));
            }
        }
    }
}

TEST_CASE("ACE LICENSE at every split") {
    const auto expected = read_file(LICENSE_FILE);
    REQUIRE(expected.size() == 11357);
    for (auto name : {"license1.ace", "license2.ace"}) {
        CAPTURE(std::string(name));
        auto data = read_file(CORPUS_DIR / name);
        auto archive = ace_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.compressed_size == 3952);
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
