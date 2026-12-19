#include <doctest/doctest.h>
#include <crate/core/bit_reader.hh>

using namespace crate;

TEST_CASE("Byte readers return the selected bit order and reset cleanly") {
    const u8 data[]{0xb4, 0xca};
    auto check = [&](auto reader, const char* expected) {
        const byte* p = data;
        u32 out = 0;
        for (unsigned i = 0; i < 8; ++i) {
            REQUIRE(reader.try_read_bits(p, data + 2, 1, out));
            CHECK(out == static_cast<u32>(expected[i] - '0'));
        }
        REQUIRE(reader.try_peek_bits(p, data + 2, 8, out));
        CHECK(out == 0xca);
        reader.reset();
        CHECK(reader.bits_in_buffer() == 0);
        CHECK_FALSE(reader.try_read_bits(p, data + 2, 1, out));
        CHECK(reader.status() == bstream::bit_read_status::need_input);
        CHECK(out == 0xca);
    };
    check(lsb_reader{}, "00101101");
    check(msb_reader{}, "10110100");
}

TEST_CASE("LSB fields cross bytes and lookahead consumes only the selected bits") {
    const byte data[]{0xf0, 0x0f, 0xab, 0xcd};
    const byte* p = data;
    const byte* end = data + 4;
    lsb_reader source;
    bit_lookahead reader{source, p, end};
    u32 out = 0;
    REQUIRE(source.try_read_bits(p, end, 4, out));
    CHECK(out == 0);
    REQUIRE(source.try_read_bits(p, end, 8, out));
    CHECK(out == 0xff);
    source.align_to_byte();
    for (int i = 0; i < 2; ++i) {
        REQUIRE(reader.try_peek_bits(4, out));
        CHECK(out == 0xb);
    }
    reader.remove_bits(4);
    REQUIRE(reader.try_peek_bits(4, out));
    CHECK(out == 0xa);
    source.align_to_byte();
    REQUIRE(source.try_read_bits(p, end, 8, out));
    CHECK(out == 0xcd);
    CHECK(reader.bits_in_buffer() == 0);
    CHECK(p == end);
}

TEST_CASE("LSB reads 16 and 32 bit values little endian") {
    const byte data[]{0x34, 0x12, 0x78, 0x56};
    for (unsigned width : {16u, 32u}) {
        const byte* p = data;
        lsb_reader source;
        u32 out = 0;
        REQUIRE(source.try_read_bits(p, data + 4, width, out));
        CHECK(out == (width == 16 ? 0x1234u : 0x56781234u));
        if (width == 16) {
            REQUIRE(source.try_read_bits(p, data + 4, width, out));
            CHECK(out == 0x5678);
        }
    }
}

TEST_CASE("A word split across chunks keeps the first byte") {
    bstream::incremental_bit_reader<16> reader;
    const u8 bytes[]{0x34, 0x12};
    const u8* cursor = bytes;
    u32 value = 0;
    CHECK_FALSE(reader.try_read_bits(cursor, bytes + 1, 8, value));
    CHECK(reader.pending_bytes() == 1);
    CHECK(reader.try_read_bits(cursor, bytes + 2, 8, value));
    CHECK(value == 0x12);
}

TEST_CASE("Byte alignment keeps whole prefetched bytes after failed reads") {
    const byte data[]{0xa5, 0x12, 0x34, 0x56};
    const byte* p = data;
    const byte* end = data + 4;
    msb_reader reader;
    u32 out = 0;
    REQUIRE(reader.try_peek_bits(p, end, 32, out));
    CHECK(out == 0xa5123456);
    CHECK(p == end);
    CHECK_FALSE(reader.try_peek_bits(p, end, 33, out));
    CHECK_FALSE(reader.try_read_bits(p, end, 33, out));
    CHECK(reader.status() == bstream::bit_read_status::invalid_width);
    REQUIRE(reader.try_read_bits(p, end, 3, out));
    CHECK(out == 5);
    reader.align_to_byte();
    CHECK(reader.bits_in_buffer() == 24);
    REQUIRE(reader.try_read_bits(p, end, 8, out));
    CHECK(out == 0x12);
    CHECK_FALSE(reader.try_read_bits(p, end, 17, out));
    REQUIRE(reader.try_read_bits(p, end, 16, out));
    CHECK(out == 0x3456);
}
