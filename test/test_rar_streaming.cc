#include <doctest/doctest.h>
#include <crate/compression/rar_unpack.hh>
#include <crate/formats/rar.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include "fixture_io.hh"

#include <filesystem>

using namespace crate;
using namespace crate::test;

TEST_SUITE("Rar15Decompressor - Streaming") {
    TEST_CASE("Basic functionality") {
        rar_15_decompressor dec;
        CHECK(dec.supports_streaming() == true);
        dec.reset();  // Should not crash
    }
}

TEST_SUITE("Rar29Decompressor - Streaming") {
    TEST_CASE("Basic functionality") {
        rar_29_decompressor dec;
        CHECK(dec.supports_streaming() == true);
        dec.reset();  // Should not crash
    }


}

TEST_SUITE("Rar5Decompressor - Streaming") {
    TEST_CASE("Basic functionality") {
        rar5_decompressor dec;
        CHECK(dec.supports_streaming() == true);
        dec.reset();  // Should not crash
    }

    TEST_CASE("Solid mode flag") {
        rar5_decompressor dec;
        CHECK(dec.is_solid_mode() == false);
        dec.set_solid_mode(true);
        CHECK(dec.is_solid_mode() == true);
        dec.reset();
        // Note: reset() preserves solid_mode_ - it's a configuration setting
        // The window content is preserved in solid mode for cross-file decompression
        CHECK(dec.is_solid_mode() == true);
        dec.set_solid_mode(false);
        CHECK(dec.is_solid_mode() == false);
    }
}

TEST_CASE("RAR5 archive and complete-input RAR4 PPM stream agree with extraction") {
    for (bool ppm : {false, true}) {
        auto path = ::test::rar_dir() / (ppm ? "ppm_test.rar" : "unrar_test_01.rar");
        CAPTURE(path);
        auto archive = rar_archive::open(path);
        REQUIRE(archive);
        CHECK((*archive)->version() == (ppm ? rar::V4 : rar::V5));
        size_t verified = 0;
        for (const auto& file : (*archive)->files()) {
            if (file.is_directory) continue;
            CAPTURE(file.name);
            auto expected = (*archive)->extract(file);
            REQUIRE(expected);
            CHECK(expected->size() == file.uncompressed_size);
            auto stream = (*archive)->extract_stream(file);
            REQUIRE(stream);
            const std::string actual(std::istreambuf_iterator<char>(**stream), {});
            CHECK(actual == std::string(expected->begin(), expected->end()));
            if (ppm) CHECK(actual == "Testing 123\n");
            ++verified;
        }
        CHECK(verified == (ppm ? 1 : 3));
    }
}

TEST_CASE("RAR 1.5 direct and extended literals followed by a short match") {
    // Flags 0,0,10. Literal codes 0 and 10+0, length 0000 (2), distance 0 (2).
    const byte_vector packed{0x20, 0x40, 0, 0};
    const byte_vector expected{1, 2, 1, 2};
    rar_15_decompressor decoder;
    for (auto n : {4u, 1u, 2u}) {
        decoder.reset();
        CHECK(decompress_chunked(decoder, packed, n, n) == expected);
    }
}

TEST_CASE("RAR LZ tables and matches resume across input and output splits") {
    for (bool v5 : {true, false}) {
        auto path = ::test::rar_dir() / (v5 ? "solid_test.rar" : "unrar_test_31.rar");
        CAPTURE(path);
        auto data = ::test::read_file(path);
        auto archive = rar_archive::open(data);
        REQUIRE(archive);
        REQUIRE_FALSE((*archive)->files().empty());
        const auto& file = (*archive)->files().front();
        auto expected = (*archive)->extract(file);
        REQUIRE(expected);
        auto packed = byte_span(data).subspan(file.folder_offset, file.compressed_size);
        rar_29_decompressor old;
        rar5_decompressor modern;
        decompressor& decoder = v5 ? static_cast<decompressor&>(modern) : old;
        for (size_t n : {1u, 3u, 11u, 257u}) {
            CAPTURE(n);
            decoder.reset();
            auto actual = decompress_chunked(decoder, packed, n, v5 ? 1 : 127);
            REQUIRE(actual.size() == expected->size());
            CHECK(actual == *expected);
        }
    }
}

TEST_CASE("RAR5 partial final byte and next block retain the same tables") {
    auto data = ::test::read_file(::test::rar_dir() / "solid_test.rar");
    auto archive = rar_archive::open(data);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 3);
    byte_vector packed;
    for (const auto& file : files) {
        auto block = byte_span(data).subspan(file.folder_offset, file.compressed_size);
        auto start = packed.size();
        packed.insert(packed.end(), block.begin(), block.end());
        if (file.folder_index != 2) {
            packed[start] ^= 0x40; // Clear the final-block flag and adjust its checksum.
            packed[start + 1] ^= 0x40;
        }
    }
    for (size_t n : {1u, 5u, 32u, 42u}) {
        CAPTURE(n);
        rar5_decompressor decoder;
        auto actual = decompress_chunked(decoder, packed, n, 2);
        CHECK(std::string(actual.begin(), actual.end()) == "This is file 1\nThis is file 2\nThis is file 3\n");
    }
}

TEST_CASE("RAR 1.5 preserves partial lookahead on reuse") {
    const byte_vector input(12, 0);
    rar_15_decompressor decoder;
    const auto expected = crate::test::decompress_chunked(decoder, input, input.size(), 128);
    REQUIRE_FALSE(expected.empty());
    for (size_t n : {1u, 3u, 5u}) {
        decoder.reset();
        CHECK(crate::test::decompress_chunked(decoder, input, n, 1) == expected);
    }
}

TEST_CASE("RAR 2.9 cannot infer a mode from a temporary empty input") {
    rar_29_decompressor decoder;
    byte_vector output(8);
    const auto empty = decoder.decompress_some({}, output, false);
    REQUIRE(empty.has_value());
    CHECK(empty->status == decode_status::needs_more_input);
    CHECK(empty->bytes_written == 0);
    const byte_vector ppm{0x80};
    const auto mode = decoder.decompress_some(ppm, output, false);
    REQUIRE(mode.has_value());
    CHECK(mode->status == decode_status::needs_more_input);
    CHECK(mode->bytes_read == 1);
    CHECK(mode->bytes_written == 0);
    decoder.reset();
    const auto final = decoder.decompress_some({}, output, true);
    REQUIRE(final.has_value());
    CHECK(final->finished());
}

TEST_CASE("RAR 5 waits for real header bytes before applying block padding") {
    // One-byte final block with one valid bit. No tables have been supplied.
    const byte_vector header{0x40, 0x1b, 1};
    byte_vector output(8);
    for (size_t i = 1; i < header.size(); ++i) {
        rar5_decompressor decoder;
        const auto prefix = byte_span(header).first(i);
        const auto partial = decoder.decompress_some(prefix, output, false);
        REQUIRE(partial.has_value());
        CHECK(partial->status == decode_status::needs_more_input);
        CHECK(partial->bytes_read == i);
        const auto complete = decoder.decompress_some(byte_span(header).subspan(i), output, true);
        REQUIRE_FALSE(complete.has_value());
        CHECK(complete.error().code() == error_code::InvalidHuffmanTable);
        decoder.reset();
        const auto cut = decoder.decompress_some(prefix, output, true);
        REQUIRE_FALSE(cut.has_value());
        CHECK(cut.error().code() == error_code::InputBufferUnderflow);
    }
}

TEST_CASE("RAR strict and padded lookahead preserve consumed bits and reset") {
    const byte_vector bytes{0x80, 0xab};
    const auto* ptr = bytes.data();
    auto* end = ptr + bytes.size();
    rar_bit_reader bits;
    u32 value = 0;
    CHECK_FALSE(bits.read(ptr, ptr + 1, 12, value));
    CHECK(bits.consumed() == 0);
    CHECK(bits.buffered() == 8);
    bits.limit_block(1);
    REQUIRE(bits.peek(ptr, end, 12, value));
    CHECK(value == 0x800);
    CHECK(ptr == bytes.data() + 1);
    bits.discard(8);
    REQUIRE(bits.header_byte(ptr, end, value));
    CHECK(value == 0xab);
    CHECK(bits.consumed() == 16);
    bits.reset();
    CHECK(bits.consumed() == 0);
    bits.set_final(true);
    CHECK_FALSE(bits.peek_real(ptr, end, 1, value));
    CHECK(bits.read(ptr, end, 1, value));
    CHECK(value == 0);
    CHECK(bits.consumed() == 1);
}

TEST_CASE("RAR5 x86 filter policy at nonzero position skips operands and partial addresses") {
    for (auto type : {rar_filter_type::E8, rar_filter_type::E8E9}) {
        byte_vector bytes{0xe8, 0xe9, 0, 0, 0, 0xe9, 35, 0, 0, 0, 0xe8, 1};
        rar5_filter_processor p;
        p.add_filter({type, 10, bytes.size(), 0});
        REQUIRE(p.apply_filters(bytes.data(), bytes.size(), 10));
        CHECK(bytes[1] == 0xe9 - 15);
        CHECK(bytes[6] == (type == rar_filter_type::E8 ? 35 : 15));
        CHECK(bytes.back() == 1);
    }
}
