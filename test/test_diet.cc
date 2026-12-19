#include "test_streaming.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/compression/diet.hh>
#include <crate/test_config.hh>
#include <vector>

using namespace crate;

TEST_SUITE("DietDecompressor") {
    TEST_CASE("Basic functionality") {
        diet_decompressor decompressor;
        CHECK_NOTHROW(decompressor.reset());
    }

    TEST_CASE("Decompress sprites.c") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        INFO("Compressed size: " << compressed.size());
        INFO("Expected size: " << expected.size());

        diet_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Decompress with progress callback") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decompressor;

        size_t progress_calls = 0;
        size_t last_written = 0;
        decompressor.set_progress_callback([&](size_t written, size_t /*total*/) {
            CHECK(written >= last_written);  // Progress should not go backward
            last_written = written;
            progress_calls++;
        });

        std::vector<u8> output(expected.size() + 1024);
        auto result = decompressor.decompress(compressed, output);

        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        // Progress callback should have been called at least once
        CHECK(progress_calls >= 1);
    }

    TEST_CASE("Reset and reuse") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decompressor;

        // First decompression
        std::vector<u8> output1(expected.size() + 1024);
        auto result1 = decompressor.decompress(compressed, output1);
        REQUIRE(result1.has_value());
        output1.resize(*result1);
        CHECK(output1 == expected);

        // Reset and decompress again
        decompressor.reset();
        std::vector<u8> output2(expected.size() + 1024);
        auto result2 = decompressor.decompress(compressed, output2);
        REQUIRE(result2.has_value());
        output2.resize(*result2);
        CHECK(output2 == expected);
    }

    TEST_CASE("DIET resumes with split input and small output after reset") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decoder;
        CHECK(crate::test::decompress_chunked(decoder, compressed, 100, expected.size() + 1024) == expected);
        decoder.reset();
        CHECK(crate::test::decompress_chunked(decoder, compressed, compressed.size(), 128) == expected);
    }

    TEST_CASE("Empty input") {
        diet_decompressor decompressor;
        std::vector<u8> output(1024);

        auto result = decompressor.decompress({}, output);
        // Empty input should fail
        CHECK(!result.has_value());
    }
}
