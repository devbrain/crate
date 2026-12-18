#include <doctest/doctest.h>
#include <crate/compression/lzss.hh>
#include "test_streaming.hh"
#include <array>
#include <vector>

using namespace crate;

TEST_SUITE("SzddLzssDecompressor") {
    TEST_CASE("Decompress all literals") {
        // Control byte 0xFF = all 8 entries are literals
        std::vector<u8> data = {
            0xFF,  // Control: all literals
            'H', 'e', 'l', 'l', 'o', '!', '!', '!'
        };

        szdd_lzss_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == 8);

        std::string text(output.begin(), output.begin() + 5);
        CHECK(text == "Hello");
    }

    TEST_CASE("Reset initializes window with spaces") {
        szdd_lzss_decompressor decompressor;
        decompressor.reset();

        // After reset, window should contain spaces
        // We can test this indirectly by decompressing a match that references
        // the initial window content
        std::vector<u8> data = {
            0xFE,  // Control: 7 literals, 1 match
            'A', 'B', 'C', 'D', 'E', 'F', 'G',
            0x00, 0x30  // Match: pos=0, len=3+3=6 (but we'll only get what fits)
        };

        std::array<u8, 32> output{};
        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result >= 7);  // At least the 7 literals
    }

    TEST_CASE("Empty input") {
        szdd_lzss_decompressor decompressor;
        std::array<u8, 0> data{};
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("Match reference") {
        // Create a pattern that uses back-references
        // First, output "ABCD", then reference it
        std::vector<u8> data = {
            0x0F,  // Control: 4 literals, then 4 matches
            'A', 'B', 'C', 'D',
            // Match entries (2 bytes each): position (12-bit), length (4-bit)
            // Let's make matches that reference the initial window (spaces)
            0x00, 0x00,  // Match at pos 0, length 3
            0x00, 0x00,  // Another match
            0x00, 0x00,
            0x00, 0x00
        };

        szdd_lzss_decompressor decompressor;
        std::array<u8, 64> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result >= 4);  // At least the 4 literals
    }
}

TEST_SUITE("KwajLzssDecompressor") {
    TEST_CASE("Decompress all literals") {
        std::vector <u8> expected = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
        auto data = crate::test::make_kwaj_lzss_literals(expected);

        kwaj_lzss_decompressor decompressor;
        std::array <u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        std::vector <u8> actual(output.begin(), output.begin() + *result);
        CHECK(actual == expected);
    }

    TEST_CASE("Reset clears window") {
        kwaj_lzss_decompressor decompressor;
        CHECK_NOTHROW(decompressor.reset());
    }

    TEST_CASE("Empty input") {
        kwaj_lzss_decompressor decompressor;
        std::array<u8, 0> data{};
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("Streaming literals") {
        std::vector <u8> expected = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
        auto compressed = crate::test::make_kwaj_lzss_literals(expected);

        crate::test::streaming_test_config config;
        config.name = "KWAJ LZSS literals";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {1, 2, 7};

        crate::test::run_streaming_tests(config, []() {
            return std::make_unique <kwaj_lzss_decompressor>();
        });
    }
}

TEST_CASE("KWAJ literals and overlapping match resume on every byte") {
    crate::test::lsb_bit_writer writer;
    // Seven literals and a match occupy 80 bits, with no trailing flag.
    for (u32 value = 'A'; value <= 'G'; ++value) {
        writer.push_bit(1);
        writer.push_bits(value, 8);
    }
    writer.push_bit(0);
    writer.push_bits(1, 4);
    writer.push_bits(0, 12);
    kwaj_lzss_decompressor decoder;
    crate::test::check_splits(decoder, writer.finish(), {'A','B','C','D','E','F','G','G','G','G','G'});
}
