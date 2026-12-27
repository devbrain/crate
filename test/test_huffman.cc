#include <crate/compression/lzh.hh>
#include <doctest/doctest.h>
#include <crate/core/huffman.hh>
#include "check_error.hh"
#include "test_streaming.hh"
#include <array>

using namespace crate;

TEST_SUITE("HuffmanDecoder") {
    TEST_CASE("An empty code builds, and decoding from it fails") {
        huffman_decoder<8> decoder;
        std::array<u8, 8> lengths = {0, 0, 0, 0, 0, 0, 0, 0};
        REQUIRE(decoder.build(lengths).has_value());

        std::array<u8, 2> data = {0xFF, 0xFF};
        const byte* ptr = data.data();
        lsb_reader source;
        bit_lookahead reader{source, ptr, ptr + data.size()};
        u16 symbol = 99;
        ::test::check_error(decoder.try_decode_lsb(reader, symbol), error_code::InvalidHuffmanTable,
                            "Huffman table holds no codes");
    }

    TEST_CASE("The fixed DEFLATE code decodes every symbol from its RFC 1951 code") {
        // RFC 1951 3.2.6: symbols 0-143 have 8-bit codes from 00110000, 144-255 9-bit codes
        // from 110010000, 256-279 7-bit codes from 0000000, 280-287 8-bit codes from
        // 11000000. A code goes into the stream most significant bit first.
        std::array<u8, 288> lengths{};
        std::fill(lengths.begin(), lengths.begin() + 144, u8(8));
        std::fill(lengths.begin() + 144, lengths.begin() + 256, u8(9));
        std::fill(lengths.begin() + 256, lengths.begin() + 280, u8(7));
        std::fill(lengths.begin() + 280, lengths.end(), u8(8));
        auto code_of = [](unsigned symbol) -> std::pair<u32, unsigned> {
            if (symbol < 144) return {0x30 + symbol, 8};
            if (symbol < 256) return {0x190 + symbol - 144, 9};
            if (symbol < 280) return {symbol - 256, 7};
            return {0xC0 + symbol - 280, 8};
        };
        crate::test::lsb_bit_writer writer;
        for (unsigned symbol = 0; symbol < 288; ++symbol) {
            const auto [code, length] = code_of(symbol);
            for (unsigned bit = length; bit-- > 0;) writer.push_bit((code >> bit) & 1);
        }
        writer.push_bits(0, 16);  // so that the last code is not the end of the input
        const auto stream = writer.finish();

        auto decode_all = [&](auto& decoder) {
            REQUIRE(decoder.build(lengths).has_value());
            const byte* ptr = stream.data();
            lsb_reader source;
            bit_lookahead reader{source, ptr, ptr + stream.size()};
            for (unsigned symbol = 0; symbol < 288; ++symbol) {
                CAPTURE(symbol);
                u16 decoded = 999;
                REQUIRE(decoder.try_decode_lsb(reader, decoded).value());
                CHECK(decoded == symbol);
            }
        };
        huffman_decoder<288> whole_table;  // every code fits the 10-bit lookup table
        decode_all(whole_table);
        huffman_decoder<288, 7> short_table;  // the 8- and 9-bit codes are looked up past it
        decode_all(short_table);
    }

    TEST_CASE("Decode simple Huffman codes LSB") {
        // Simple 2-symbol Huffman code: A=0, B=1
        huffman_decoder<2> decoder;
        std::array<u8, 2> lengths = {1, 1};

        auto build_result = decoder.build(lengths);
        REQUIRE(build_result.has_value());

        // Bit stream: 10101010 = alternating B,A,B,A... (LSB first)
        std::array<u8, 2> data = {0b10101010, 0x00};
        const byte* ptr = data.data();
        lsb_reader source;
        bit_lookahead reader{source, ptr, ptr + data.size()};
        for (unsigned i = 0; i < 8; ++i) {
            u16 symbol = 99;
            REQUIRE(decoder.try_decode_lsb(reader, symbol).value());
            CHECK(symbol == i % 2);
        }
    }

    TEST_CASE("Decode unbalanced Huffman tree") {
        // 3-symbol code: A=0 (len 1), B=10 (len 2), C=11 (len 2)
        huffman_decoder<3> decoder;
        std::array<u8, 3> lengths = {1, 2, 2};

        auto build_result = decoder.build(lengths);
        REQUIRE(build_result.has_value());

        // A B C C B A: the bits 0, 10, 11, 11, 10, 0 in stream order, packed from bit 0.
        std::array<u8, 3> data = {0xFA, 0x00, 0x00};
        const byte* ptr = data.data();
        lsb_reader source;
        bit_lookahead reader{source, ptr, ptr + data.size()};
        for (const u16 expected : std::initializer_list<u16>{0, 1, 2, 2, 1, 0}) {
            u16 symbol = 99;
            REQUIRE(decoder.try_decode_lsb(reader, symbol).value());
            CHECK(symbol == expected);
        }
    }

    TEST_CASE("Invalid code length") {
        huffman_decoder<4> decoder;
        std::array<u8, 4> lengths = {20, 1, 1, 1};  // 20 > MAX_CODE_LENGTH

        auto result = decoder.build(lengths);
        ::test::check_error(result, error_code::InvalidHuffmanTable, "Huffman code is longer than 16 bits");
    }

    TEST_CASE("Too many symbols") {
        huffman_decoder<4> decoder;
        std::array<u8, 8> lengths = {1, 1, 2, 2, 3, 3, 3, 3};

        auto result = decoder.build(lengths);  // 8 > MaxSymbols(4)
        ::test::check_error(result, error_code::InvalidHuffmanTable, "Huffman table has too many symbols");
    }
}

TEST_CASE("LZH retries incomplete codes without losing a prefix") {
    lzh_huffman_tree tree;
    REQUIRE(tree.build_from_lengths({1, 2, 2}));
    const u8 bytes[]{0x01, 0x80};
    const byte* ptr = bytes;
    msb_reader source;
    bit_lookahead reader{source, ptr, bytes + 1};
    u32 bits = 0;
    REQUIRE(source.try_read_bits(ptr, reader.end, 6, bits));
    u16 symbol = 99;
    REQUIRE(tree.try_decode(reader, symbol).value());
    CHECK(symbol == 0);
    for (int i = 0; i < 2; ++i) {
        CHECK_FALSE(tree.try_decode(reader, symbol).value());
        CHECK(source.bits_in_buffer() == 1);
    }
    reader.end = bytes + 2;
    REQUIRE(tree.try_decode(reader, symbol).value());
    CHECK(symbol == 2);
    REQUIRE(tree.build_from_lengths({2}));
    const u8 invalid[]{0xff};
    const byte* invalid_ptr = invalid;
    source.reset();
    bit_lookahead invalid_reader{source, invalid_ptr, invalid + 1};
    auto result = tree.try_decode(invalid_reader, symbol);
    ::test::check_error(result, error_code::InvalidHuffmanTable);
    CHECK(std::string(result.error().message()) == "LZH Huffman code matches no symbol");
    CHECK(source.bits_in_buffer() == 8);
}

TEST_CASE("MSB and LSB Huffman lookup preserves a partial overflow code") {
    const auto check = []<bool msb>() {
        huffman_decoder<4, 2> tree;
        const std::array<u8,4> lengths{1,2,3,3};
        if constexpr (msb) REQUIRE(tree.build_msb(lengths).has_value());
        else REQUIRE(tree.build(lengths).has_value());
        std::conditional_t<msb, msb_reader, lsb_reader> source;
        const u8 data[]{msb ? u8{3} : u8{192}, 0};
        const byte* cursor = data;
        bit_lookahead reader{source, cursor, data + 1};
        u16 symbol = 99;
        auto decode = [&] {
            if constexpr (msb) return tree.try_decode_msb(reader, symbol);
            else return tree.try_decode_lsb(reader, symbol);
        };
        u32 bits = 0;
        REQUIRE(source.try_read_bits(cursor, reader.end, 5, bits));
        REQUIRE(decode().value()); // Short code 0
        CHECK(symbol == 0);
        for (int i = 0; i < 2; ++i) {
            CHECK_FALSE(decode().value());
            CHECK(source.bits_in_buffer() == 2);
        }
        reader.end = data + 2;
        REQUIRE(decode().value()); // 110
        CHECK(symbol == 2);
        CHECK(source.bits_in_buffer() == 7);
        reader.remove_bits(6);
        REQUIRE(decode().value()); // One actual bit remains
        CHECK_FALSE(decode().value());
    };
    check.operator()<false>();
    check.operator()<true>();
}
