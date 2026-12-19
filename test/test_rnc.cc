#include "test_streaming.hh"
#include "fixture_io.hh"
#include <crate/core/crc.hh>
#include <doctest/doctest.h>
#include <crate/compression/rnc.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <string>
#include <vector>

using namespace crate;

TEST_SUITE("RncDecompressor") {
    TEST_CASE("Basic functionality") {
        rnc_decompressor decompressor;
        CHECK_NOTHROW(decompressor.reset());
        CHECK(decompressor.supports_streaming());
    }

    TEST_CASE("RNC methods preserve header splits, consumed bytes and unpacked checksums") {
        const auto expected = ::test::read_file(::test::rnc_dir() / "expected_output.txt");
        REQUIRE(expected.size() == 163);
        for (unsigned method : {1u, 2u}) {
            CAPTURE(method);
            auto data = ::test::read_file(::test::rnc_dir() / ("test_method" + std::to_string(method) + ".rnc"));
            REQUIRE(data.size() >= 19);
            rnc_decompressor decoder;
            byte_vector output(expected.size() + 1024);
            for (size_t split : {0u, 1u, 17u, 18u, 19u}) {
                CAPTURE(split);
                decoder.reset();
                size_t consumed = 0;
                if (split) {
                    auto start = decoder.decompress_some(byte_span(data).first(split), output, false);
                    REQUIRE(start);
                    CHECK(start->bytes_written == 0);
                    REQUIRE(start->bytes_read <= split);
                    consumed = start->bytes_read;
                }
                auto result = decoder.decompress_some(byte_span(data).subspan(consumed), output, true);
                REQUIRE(result);
                CHECK(result->finished());
                CHECK(consumed + result->bytes_read == (method == 1 ? 128 : 120));
                REQUIRE(result->bytes_written == expected.size());
                CHECK(std::equal(expected.begin(), expected.end(), output.begin()));
            }
            decoder.reset();
            data[14] ^= 1; // Packed CRC is ignored by both methods.
            REQUIRE(decoder.decompress(data, output));
            decoder.reset();
            data[12] ^= 1;
            auto invalid = decoder.decompress(data, output);
            REQUIRE_FALSE(invalid);
            CHECK(invalid.error().code() == error_code::InvalidChecksum);
        }
    }

    TEST_CASE("Reset and reuse") {
        auto compressed = ::test::read_file(::test::rnc_dir() / "test_method1.rnc");
        auto expected = ::test::read_file(::test::rnc_dir() / "expected_output.txt");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        rnc_decompressor decompressor;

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

    TEST_CASE("RNC resumes with split input and small output after reset") {
        auto compressed = ::test::read_file(::test::rnc_dir() / "test_method2.rnc");
        auto expected = ::test::read_file(::test::rnc_dir() / "expected_output.txt");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        rnc_decompressor decoder;
        CHECK(crate::test::decompress_chunked(decoder, compressed, 32, expected.size() + 1024) == expected);
        decoder.reset();
        CHECK(crate::test::decompress_chunked(decoder, compressed, compressed.size(), 64) == expected);
    }

    TEST_CASE("Invalid signature") {
        std::vector<u8> garbage = {0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
                                   0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
                                   0x11, 0x12};

        rnc_decompressor decompressor;
        std::vector<u8> output(1024);

        auto result = decompressor.decompress(garbage, output);
        CHECK(!result.has_value());
        CHECK(result.error().code() == error_code::InvalidSignature);
    }

    TEST_CASE("Empty input") {
        rnc_decompressor decompressor;
        std::vector<u8> output(1024);

        auto result = decompressor.decompress({}, output);
        // Empty input should fail (truncated)
        CHECK(!result.has_value());
    }

    TEST_CASE("CRC calculation - known CRC-16/ARC vectors") {
        // Empty input
        CHECK(rnc::calculate_crc({}) == 0x0000);

        // "Hello"
        std::vector<byte> hello = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
        CHECK(rnc::calculate_crc(hello) == 0xF353);

        // "123456789" — standard CRC-16/ARC check value
        std::vector<byte> digits = {0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39};
        CHECK(rnc::calculate_crc(digits) == 0xBB3D);
        CHECK(eval_crc16_ibm({}) == 0);
        CHECK(eval_crc16_ibm(digits) == 0xBB3D);
        CHECK(rnc::crc_table == detail::CRC16_IBM_TABLE);
        for (size_t split = 0; split <= digits.size(); ++split) {
            crc_16_ibm crc;
            crc.update(byte_span(digits).first(split));
            crc.update(byte_span(digits).subspan(split));
            CHECK(crc.finalize() == 0xBB3D);
        }

        // Single byte 0xFF
        std::vector<byte> ff = {0xFF};
        CHECK(rnc::calculate_crc(ff) == 0x4040);
    }

    TEST_CASE("Decompress large method 1") {
        auto compressed = ::test::read_file(::test::rnc_dir() / "test_large_m1.rnc");
        auto expected = ::test::read_file(::test::rnc_dir() / "expected_large.txt");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        INFO("Compressed size: " << compressed.size());
        INFO("Expected size: " << expected.size());

        rnc_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

}
