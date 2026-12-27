#include "check_error.hh"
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

        std::string text(output.begin(), output.begin() + 8);
        CHECK(text == "Hello!!!");
    }

    // Control bits are read from bit 0 up, a set bit for a literal. A match is two bytes:
    // the low byte of its 12-bit ring position, then the position's high nibble and the
    // length minus 3. The ring starts as spaces, and the first byte goes to 0xFF0.
    TEST_CASE("Reset fills the window with spaces again") {
        // Control 0xFE: a match first (ring 0xFF0, length 5), then seven literals.
        const std::vector<u8> data = {0xFE, 0xF0, 0xF2, 'A', 'B', 'C', 'D', 'E', 'F', 'G'};
        const std::string expected = "     ABCDEFG";
        szdd_lzss_decompressor decompressor;
        auto decode = [&](const std::vector<u8>& input) {
            std::array<u8, 32> output{};
            auto result = decompressor.decompress(input, output);
            REQUIRE(result.has_value());
            return std::string(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(*result));
        };
        CHECK(decode(data) == expected);
        // Eight literals put X at 0xFF0 to 0xFF7; after a reset the match reads spaces there.
        decompressor.reset();
        CHECK(decode({0xFF, 'X', 'X', 'X', 'X', 'X', 'X', 'X', 'X'}) == "XXXXXXXX");
        decompressor.reset();
        CHECK(decode(data) == expected);
    }

    TEST_CASE("Empty input") {
        szdd_lzss_decompressor decompressor;
        std::array<u8, 0> data{};
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("Matches copy earlier output, overlap it and read the initial spaces") {
        // Control 0x0F: four literals, then three matches. ABCD sits at 0xFF0, so ring
        // 0xFF0 for 4 repeats it; ring 0xFF6 for 5, two bytes back, overlaps its own
        // output; ring 0 for 3 still holds the initial spaces.
        const std::vector<u8> data = {0x0F, 'A', 'B', 'C', 'D', 0xF0, 0xF1, 0xF6, 0xF2, 0x00, 0x00};
        const std::string text = "ABCDABCDCDCDC   ";
        szdd_lzss_decompressor decompressor;
        crate::test::check_splits(decompressor, data, byte_vector(text.begin(), text.end()));
    }
}

TEST_SUITE("KwajLzssDecompressor") {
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

TEST_CASE("KWAJ LZSS input ends cleanly only between tokens") {
    // Eight literals fill exactly nine bytes; every shorter prefix ends inside a token.
    const std::vector<u8> text = {'L', 'Z', 'S', 'S', 'k', 'w', 'a', 'j'};
    const auto data = crate::test::make_kwaj_lzss_literals(text);
    REQUIRE(data.size() == 9);
    for (size_t cut = 0; cut <= data.size(); ++cut) {
        CAPTURE(cut);
        const auto prefix = byte_span(data).first(cut);
        // Tokens whose flag and eight bits arrived; the next one is incomplete.
        const size_t whole_tokens = cut * 8 / 9;
        std::array<u8, 16> output{};

        kwaj_lzss_decompressor open;
        auto partial = open.decompress_some(prefix, output, false);
        REQUIRE(partial.has_value());
        CHECK(partial->status == decode_status::needs_more_input);
        CHECK(partial->bytes_read == cut);
        CHECK(partial->bytes_written == whole_tokens);

        kwaj_lzss_decompressor closed;
        auto last = closed.decompress_some(prefix, output, true);
        if (cut == 0 || cut == data.size()) {
            REQUIRE(last.has_value());
            CHECK(last->status == decode_status::done);
            CHECK(last->bytes_read == cut);
            CHECK(last->bytes_written == whole_tokens);
        } else {
            ::test::check_error(last, error_code::InputBufferUnderflow);
        }

        // An output buffer that fills first stops before reading the next token.
        kwaj_lzss_decompressor narrow;
        auto stopped = narrow.decompress_some(prefix, std::span<u8>(output).first(0), true);
        if (cut <= 1) {
            CHECK(stopped.has_value() == (cut == 0));
        } else {
            REQUIRE(stopped.has_value());
            CHECK(stopped->status == decode_status::needs_more_output);
            CHECK(stopped->bytes_written == 0);
            CHECK(stopped->bytes_read == 2);
        }
    }
}
