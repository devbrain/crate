#include "test_streaming.hh"
#include <crate/compression/lzw.hh>

using namespace crate;

TEST_CASE("ARC and ZOO LZW preserve bit position across code growth and clear") {
    auto verify = [](decompressor& decoder, unsigned initial_literals) {
        crate::test::lsb_bit_writer writer;
        byte_vector expected;
        for (unsigned i = 0; i < initial_literals; ++i) {
            writer.push_bits(i & 255, 9);
            expected.push_back(static_cast<byte>(i));
        }
        writer.push_bits('x', 10);
        writer.push_bits(256, 10); // Reset dictionary at a non-byte boundary
        writer.push_bits('y', 9);
        writer.push_bits('z', 9);
        expected.insert(expected.end(), {'x','y','z'});
        crate::test::check_splits(decoder, writer.finish(), expected);
    };
    SUBCASE("ARC squashed") {
        lzw_decompressor arc(lzw_decompressor::format::squashed);
        verify(arc, 256);
    }
    SUBCASE("ZOO") {
        lzw_decompressor zoo(lzw_decompressor::format::zoo);
        verify(zoo, 255);
    }
}

namespace {
    byte_vector codes(std::initializer_list<unsigned> values) {
        crate::test::lsb_bit_writer writer;
        for (unsigned code : values) writer.push_bits(code, 9);
        return writer.finish();
    }

    void check_saturation(decompressor& decoder, unsigned first_free, unsigned max_bits) {
        crate::test::lsb_bit_writer writer;
        if (max_bits == 12) writer.push_bits(12, 8);
        byte_vector expected;
        unsigned width = 9;
        for (unsigned i = 0; i < (1u << max_bits) + 20; ++i) {
            if (width < max_bits && i + first_free == (1u << width) + 1) ++width;
            const byte value = static_cast<byte>('a' + i % 23);
            writer.push_bits(value, width);
            expected.push_back(value);
        }
        writer.push_bits(256, width);
        writer.push_bits('!', 9);
        expected.push_back('!');
        const auto input = writer.finish();
        decoder.set_expected_output_size(expected.size());
        CHECK(crate::test::decompress_chunked(decoder, input, 3, 5) == expected);
        decoder.reset();
        byte_vector output(expected.size());
        REQUIRE(decoder.decompress(input, output).value() == expected.size());
        CHECK(output == expected);
    }
}

TEST_CASE("ARC modes handle first free code, clear and width saturation") {
    lzw_decompressor squashed(lzw_decompressor::format::squashed);
    crate::test::check_splits(squashed, codes({'A', 257, 258, 256, 'B'}), {'A','A','A','A','A','A','B'});
    squashed.reset();
    check_saturation(squashed, 257, 13);
    lzw_decompressor crunched(lzw_decompressor::format::crunched);
    check_saturation(crunched, 257, 12);
}

TEST_CASE("ZOO handles initial CLEAR, next-entry expansion, early END and short codes") {
    lzw_decompressor decoder(lzw_decompressor::format::zoo);
    crate::test::check_splits(decoder, codes({256, 'A', 258, 259, 256, 'B'}), {'A','A','A','A','A','A','B'});
    for (const auto& input : {codes({'A', 257}), codes({'A'})}) {
        decoder.reset();
        decoder.set_expected_output_size(10);
        byte output[10]{};
        auto result = decoder.decompress_some(input, output, true);
        REQUIRE(result.has_value());
        CHECK(result->finished());
        CHECK(result->bytes_read == input.size());
        CHECK(result->bytes_written == 1);
        CHECK(output[0] == 'A');
        auto again = decoder.decompress_some(input, output, true);
        REQUIRE(again.has_value());
        CHECK(again->finished());
        CHECK_FALSE(again->progressed());
    }
    decoder.reset();
    check_saturation(decoder, 258, 13);
}

TEST_CASE("Crunched ARC carries RLE90 escapes and pending runs across LZW calls") {
    lzw_decompressor decoder(lzw_decompressor::format::crunched);
    auto input = codes({'A', 0x90, 5, 0x90, 0, 0x90, 3, 'B'});
    input.insert(input.begin(), 12);
    crate::test::check_splits(decoder, input, {'A','A','A','A','A',0x90,0x90,0x90,'B'});
    // The intermediate LZW output may also exceed the final size.
    input = codes({0x90, 0, 0x90, 0});
    input.insert(input.begin(), 12);
    crate::test::check_splits(decoder, input, {0x90,0x90});
}
