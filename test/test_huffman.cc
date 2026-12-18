#include <crate/compression/lzh.hh>
#include <doctest/doctest.h>
#include <crate/core/huffman.hh>
#include <array>

using namespace crate;

TEST_SUITE("HuffmanDecoder") {
    TEST_CASE("Build empty table") {
        huffman_decoder<8> decoder;
        std::array<u8, 8> lengths = {0, 0, 0, 0, 0, 0, 0, 0};

        auto result = decoder.build(lengths);
        CHECK(result.has_value());
    }

    TEST_CASE("Build fixed Huffman table") {
        huffman_decoder<288> decoder;

        // Build fixed literal/length table (RFC 1951)
        std::array<u8, 288> lengths{};
        std::fill(lengths.begin(), lengths.begin() + 144, u8(8));
        std::fill(lengths.begin() + 144, lengths.begin() + 256, u8(9));
        std::fill(lengths.begin() + 256, lengths.begin() + 280, u8(7));
        std::fill(lengths.begin() + 280, lengths.end(), u8(8));

        auto result = decoder.build(lengths);
        CHECK(result.has_value());
    }

    TEST_CASE("Build simple 2-symbol table") {
        huffman_decoder<2> decoder;
        std::array<u8, 2> lengths = {1, 1};  // A=0, B=1

        auto result = decoder.build(lengths);
        CHECK(result.has_value());
    }

    TEST_CASE("Decode simple Huffman codes LSB") {
        // Simple 2-symbol Huffman code: A=0, B=1
        huffman_decoder<2> decoder;
        std::array<u8, 2> lengths = {1, 1};

        auto build_result = decoder.build(lengths);
        REQUIRE(build_result.has_value());

        // Bit stream: 10101010 = alternating B,A,B,A... (LSB first)
        std::array<u8, 2> data = {0b10101010, 0x00};
        lsb_bitstream bs(data);

        // LSB first: first bit read is bit 0 (rightmost)
        auto sym1 = decoder.decode(bs);
        REQUIRE(sym1.has_value());
        CHECK(sym1.value() == 0);  // bit 0 = 0 -> A

        auto sym2 = decoder.decode(bs);
        REQUIRE(sym2.has_value());
        CHECK(sym2.value() == 1);  // bit 1 = 1 -> B

        auto sym3 = decoder.decode(bs);
        REQUIRE(sym3.has_value());
        CHECK(sym3.value() == 0);  // bit 2 = 0 -> A

        auto sym4 = decoder.decode(bs);
        REQUIRE(sym4.has_value());
        CHECK(sym4.value() == 1);  // bit 3 = 1 -> B
    }

    TEST_CASE("Decode unbalanced Huffman tree") {
        // 3-symbol code: A=0 (len 1), B=10 (len 2), C=11 (len 2)
        huffman_decoder<3> decoder;
        std::array<u8, 3> lengths = {1, 2, 2};

        auto build_result = decoder.build(lengths);
        REQUIRE(build_result.has_value());

        // Test decoding symbol A (code 0)
        std::array<u8, 1> data_a = {0b00000000};
        lsb_bitstream bs_a(data_a);
        auto sym_a = decoder.decode(bs_a);
        CHECK(sym_a.has_value());
        CHECK(sym_a.value() == 0);  // A
    }

    TEST_CASE("Invalid code length") {
        huffman_decoder<4> decoder;
        std::array<u8, 4> lengths = {20, 1, 1, 1};  // 20 > MAX_CODE_LENGTH

        auto result = decoder.build(lengths);
        CHECK_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::InvalidHuffmanTable);
    }

    TEST_CASE("Too many symbols") {
        huffman_decoder<4> decoder;
        std::array<u8, 8> lengths = {1, 1, 2, 2, 3, 3, 3, 3};

        auto result = decoder.build(lengths);  // 8 > MaxSymbols(4)
        CHECK_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::InvalidHuffmanTable);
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
    ptr = invalid;
    reader.end = invalid + 1;
    source.reset();
    auto result = tree.try_decode(reader, symbol);
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().code() == error_code::InvalidHuffmanTable);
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
