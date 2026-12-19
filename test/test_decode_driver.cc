#ifdef CRATE_WITH_XZ
#include <crate/compression/xz.hh>
#include "test_streaming.hh"
#endif
#include "check_error.hh"
#include "fixture_io.hh"
#include "temp_directory.hh"
#include <crate/core/archive_input.hh>
#include <crate/formats/decode_member.hh>
#include <doctest/doctest.h>
#include <crate/core/decompressing_stream.hh>
#include <sstream>

using namespace crate;

namespace {
    const byte token[]{'a', 'b', 'c'};

    struct short_source : memory_input_stream {
        short_source() : memory_input_stream(token) {}
        int reads_before_error = 10;

        result_t<size_t> read(mutable_byte_span dest) {
            if (!reads_before_error--) return make_unexpected(error{error_code::ReadError});
            return memory_input_stream::read(dest.first(1));
        }
    };

    struct failing_sink : output_stream {
        void_result_t write(byte_span) override { return make_unexpected(error{error_code::WriteError}); }
    };

    struct test_decoder : bounded_decompressor {
        enum mode { drain, partial, stall, fail };
        explicit test_decoder(mode behavior = drain) : behavior_(behavior) {}

        mode behavior_;
        bool streaming = true;
        int calls = 0;
        bool supports_streaming() const override { return streaming; }
        bool bounded() const { return expected_output_set(); }
        void reset() override { calls = 0; }

        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
            REQUIRE(++calls <= 8);
            REQUIRE(bounded());
            if (behavior_ == stall) return stream_result::need_output(0, 0);
            if (behavior_ == fail) return make_unexpected(error{error_code::CorruptData});
            if (behavior_ == partial) {
                if (!final) return stream_result::need_input(in.size() > 1 ? 1 : 0, 0);
                REQUIRE(in.size() == 1);
                CHECK(in.front() == 'c');
            } else if (!in.empty()) {
                return stream_result::need_input(1, 0);
            }
            REQUIRE(final);
            REQUIRE(!out.empty());
            out.front() = 'x';
            return stream_result::done(in.size(), 1);
        }
    };
}

TEST_CASE("One-shot decoding drains a final byte, rejects stalls and releases bounds") {
    test_decoder decoder;
    byte output[1]{};
    REQUIRE(decoder.decompress(token, output).value() == 1);
    CHECK(output[0] == 'x');
    CHECK(decoder.calls == 4);
    CHECK_FALSE(decoder.bounded());
    decoder.reset();
    decoder.behavior_ = test_decoder::stall;
    ::test::check_error(decoder.decompress(token, output), error_code::CorruptData);
    CHECK(decoder.calls == 1);
    CHECK_FALSE(decoder.bounded());
    ::test::check_error(decoder.decompress(token, {}), error_code::OutputBufferOverflow);
    CHECK_FALSE(decoder.bounded());
}

TEST_CASE("Stream drivers drain header-only steps and retain the final partial token") {
    for (auto mode : {test_decoder::drain, test_decoder::partial}) {
        short_source source;
        test_decoder decoder(mode);
        vector_output_stream output;
        REQUIRE(decoder.decompress_stream(source, output, 1).value() == 1);
        CHECK(output.data() == byte_vector{'x'});
        CHECK_FALSE(decoder.bounded());

        std::istringstream stream("abc");
        idecompressing_stream reader(stream, std::make_unique<test_decoder>(mode), 2, 1, 1);
        CHECK(reader.get() == 'x');
        CHECK(reader.get() == std::char_traits<char>::eof());
        CHECK_FALSE(reader.has_decompression_error());
    }
}

TEST_CASE("Stream drivers report stalls and decoder errors") {
    for (auto mode : {test_decoder::stall, test_decoder::fail}) {
        short_source source;
        test_decoder decoder(mode);
        vector_output_stream output;
        ::test::check_error(decoder.decompress_stream(source, output, 1), error_code::CorruptData);
        CHECK_FALSE(decoder.bounded());
        CHECK(decoder.calls == 1);
        std::istringstream stream("abc");
        idecompressing_stream reader(stream, std::make_unique<test_decoder>(mode), 2, 1, 1);
        CHECK(reader.get() == std::char_traits<char>::eof());
        REQUIRE(reader.has_decompression_error());
        CHECK(reader.decompression_error().code() == error_code::CorruptData);
    }
}

TEST_CASE("Bounded stream calls release the expected size on all I/O exits") {
    for (bool streaming : {true, false}) {
        test_decoder decoder;
        decoder.streaming = streaming;
        vector_output_stream output;
        for (int reads : {0, 1}) {
            short_source source;
            source.reads_before_error = reads;
            ::test::check_error(decoder.decompress_stream(source, output, 3), error_code::ReadError);
            CHECK_FALSE(decoder.bounded());
            decoder.reset();
        }
        failing_sink sink;
        short_source source;
        ::test::check_error(decoder.decompress_stream(source, sink, 1), error_code::WriteError);
        CHECK_FALSE(decoder.bounded());
        decoder.reset();
        REQUIRE(source.seek(0));
        CHECK(decoder.decompress_stream(source, output, 2).value() == 1);
        CHECK_FALSE(decoder.bounded());
    }
}

TEST_CASE("Whole-member decoding distinguishes exact lengths from padded forks") {
    struct member_decoder {
        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) {
            REQUIRE(final);
            const auto n = std::min(in.size(), out.size());
            std::copy_n(in.begin(), n, out.begin());
            return stream_result::done(n, n);
        }
    } decoder;
    CHECK(detail::decode_member(decoder, {}, 0).value().empty());
    const byte_vector expected{'a', 'b', 'c'};
    CHECK(detail::decode_member(decoder, token, 3).value() == expected);
    ::test::check_error(detail::decode_member(decoder, token, 4), error_code::CorruptData);
    CHECK(detail::decode_member(decoder, token, 4, detail::member_size::allow_short).value() == expected);
}

TEST_CASE("Sized archive input requires all bytes and propagates read errors") {
    short_source source;
    const byte_vector expected{'a', 'b', 'c'};
    CHECK(detail::read_sized(source).value() == expected);
    ::test::check_error(detail::read_sized(source), error_code::ReadError);
    REQUIRE(source.seek(0));
    source.reads_before_error = 1;
    ::test::check_error(detail::read_sized(source), error_code::ReadError);
    memory_input_stream empty({});
    CHECK(detail::read_sized(empty).value().empty());
}

#ifdef CRATE_WITH_XZ

TEST_CASE("XZ and LZMA-Alone preserve output, errors and reset across short chunks") {
    // Independent fixtures produced by Python lzma for the same payload.
    const std::string text = "archive bytes\n";
    const byte_vector expected(text.begin(), text.end());
    auto check = [&](decompressor& decoder, const byte_vector& input) {
        size_t progress = 0;
        decoder.set_progress_callback([&](size_t written, size_t) { progress += written; });
        CHECK(crate::test::decompress_chunked(decoder, input, 1, 3) == expected);
        CHECK(progress == expected.size());
        decoder.reset();
        byte_vector output(expected.size());
        REQUIRE(decoder.decompress(input, output).value() == expected.size());
        CHECK(output == expected);
        decoder.reset();
        byte_vector extra(100);
        auto result = decoder.decompress(byte_span(input).first(5), extra);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::CorruptData);
        decoder.reset();
        result = decoder.decompress(byte_vector(50, 0xff), extra);
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::CorruptData);
    };
    xz_decompressor xz;
    check(xz, {
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46,
        0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
        0x01, 0x00, 0x0d, 0x61, 0x72, 0x63, 0x68, 0x69, 0x76, 0x65, 0x20, 0x62,
        0x79, 0x74, 0x65, 0x73, 0x0a, 0x00, 0x00, 0x00, 0x3b, 0x27, 0x07, 0xcb,
        0x67, 0xf7, 0x85, 0x98, 0x00, 0x01, 0x26, 0x0e, 0x08, 0x1b, 0xe0, 0x04,
        0x1f, 0xb6, 0xf3, 0x7d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
    });
    lzma_decompressor lzma;
    check(lzma, {
        0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x30, 0x9c, 0x88, 0x8a, 0x1c, 0x41, 0x80, 0xa9, 0x79, 0x04,
        0x02, 0xfb, 0x70, 0x86, 0xc2, 0x45, 0x69, 0xd6, 0x7f, 0xff, 0xd7, 0xd9,
        0x00, 0x00,
    });
}
#endif

TEST_CASE("Binary fixtures distinguish missing, empty and binary files") {
    ::test::temp_directory tmp;
    const auto file = tmp.path / "input.bin";
    CHECK_THROWS_AS(::test::read_file(file), std::runtime_error);
    std::ofstream(file, std::ios::binary).close();
    CHECK(::test::read_file(file).empty());
    std::ofstream(file, std::ios::binary).write("\0\xff\r\n", 4);
    const byte_vector expected{0, 255, 13, 10};
    CHECK(::test::read_file(file) == expected);
}
