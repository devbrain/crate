#include "check_error.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/compression/explode.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace crate;
using namespace crate::test;

namespace {
    // Builds a PKWARE DCL binary stream with a 4 KiB dictionary, and the data it
    // unpacks to, from a few of the fixed codes. Bits fill each byte from the lowest.
    class dcl_writer {
    public:
        dcl_writer() : data_{0, 6} {} // binary literals, six low distance bits
        void literal(u8 value) {
            bits(0, 1);
            bits(value, 8);
            unpacked_.push_back(value);
        }
        // Length code 14 (136 to 263 bytes) and distance code 0 (1 to 64 back) or 63
        // (4033 to 4096 back).
        void match(size_t length, size_t distance) {
            REQUIRE(length >= 136);
            REQUIRE(length <= 263);
            const auto d = static_cast<unsigned>(distance - 1);
            REQUIRE(((d >> 6) == 0 || (d >> 6) == 63));
            bits(1, 1);
            bits(0x40, 7);
            bits(static_cast<unsigned>(length - 136), 7);
            if (d >> 6) bits(0x00, 8); else bits(0x03, 2);
            bits(d & 63, 6);
            for (size_t i = 0; i < length; ++i) unpacked_.push_back(unpacked_[unpacked_.size() - distance]);
        }
        void end() { // length code 15 with 0xFF extra: the end of the stream
            bits(1, 1);
            bits(0x00, 7);
            bits(0xFF, 8);
        }
        [[nodiscard]] const byte_vector& data() const { return data_; }
        [[nodiscard]] const byte_vector& unpacked() const { return unpacked_; }

    private:
        void bits(unsigned value, unsigned count) {
            for (unsigned i = 0; i < count; ++i, ++used_) {
                if (used_ % 8 == 0) data_.push_back(0);
                if ((value >> i) & 1) data_.back() = static_cast<byte>(data_.back() | (1u << (used_ % 8)));
            }
        }

        byte_vector data_;
        byte_vector unpacked_;
        unsigned used_ = 0;
    };
}

TEST_SUITE("ExplodeDecompressor") {
    TEST_CASE("Decompress small file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "small.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "small.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Decompress medium file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "medium.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "medium.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Decompress large file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "large.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "large.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Decompress binary file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "binary.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "binary.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Explode fails a stream that ends before its end code") {
        // no-explicit-end.imploded, from ShieldBattery's implode-decoder, stops in the
        // middle of a code without the end code 0x305; implode-decoder takes the bytes so
        // far, pklib's explode() returns CMP_ABORT and zlib's blast fails it. Crate writes
        // the 63 bytes it decodes, then fails once the input is final.
        auto compressed = ::test::read_file(::test::pkware_dir() / "no-explicit-end.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "no-explicit-end.decomp");
        REQUIRE(compressed.size() == 35);
        REQUIRE(expected.size() == 63);
        const std::string message = "Unexpected end of Explode data";

        {
            explode_decompressor decompressor;
            std::vector<u8> output(expected.size() + 1024);
            auto result = decompressor.decompress(compressed, output);
            ::test::check_error(result, error_code::InputBufferUnderflow);
            CHECK(std::string(result.error().message()) == message);
        }
        {
            explode_decompressor decompressor;
            byte_vector output(expected.size() + 1024);
            auto head = decompressor.decompress_some(compressed, output, false);
            REQUIRE(head);
            CHECK_FALSE(head->finished());
            CHECK(head->bytes_read == compressed.size());
            CHECK(byte_vector(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(head->bytes_written)) ==
                  expected);
            auto end = decompressor.decompress_some({}, mutable_byte_span(output).subspan(head->bytes_written), true);
            ::test::check_error(end, error_code::InputBufferUnderflow);
        }
        // In pieces, the bytes before the failing call are the fixture's.
        for (const size_t piece : {size_t{1}, size_t{2}, size_t{7}, size_t{35}}) {
            CAPTURE(piece);
            explode_decompressor decompressor;
            const auto run = stream_decode(decompressor, compressed, fixed_chunks(piece, 3), {expected.size() + 16});
            CHECK_FALSE(run.finished);
            CHECK(run.error.find(message) != std::string::npos);
            REQUIRE(run.output.size() <= expected.size());
            CHECK(std::equal(run.output.begin(), run.output.end(), expected.begin()));
        }

        // Every fixture cut anywhere after its header fails; whole, each decodes.
        for (const char* name : {"small.imploded", "medium.imploded", "large.imploded", "binary.imploded",
                                 "large.imploded.ascii", "all-bytes.imploded.ascii"}) {
            const std::string fixture = name;
            CAPTURE(fixture);
            const auto data = ::test::read_file(::test::pkware_dir() / name);
            {
                explode_decompressor decompressor;
                byte_vector output(8192);
                REQUIRE(decompressor.decompress(data, output).has_value());
            }
            size_t failures = 0;
            for (size_t cut = 3; cut < data.size(); ++cut) {
                explode_decompressor decompressor;
                byte_vector output(8192);
                auto result = decompressor.decompress(byte_span(data).first(cut), output);
                if (!result && result.error().code() == error_code::InputBufferUnderflow &&
                    std::string(result.error().message()) == message) {
                    ++failures;
                }
            }
            CHECK(failures == data.size() - 3);
        }

        // A synthetic stream: with the end code it decodes; without it, or with its last
        // byte cut, it fails.
        dcl_writer w;
        for (char c : std::string_view("ends")) w.literal(static_cast<u8>(c));
        const auto unended = w.data();
        w.end();
        for (const auto& [data, ok] : {std::pair{w.data(), true}, std::pair{unended, false},
                                       std::pair{byte_vector(w.data().begin(), w.data().end() - 1), false}}) {
            CAPTURE(data.size());
            explode_decompressor decompressor;
            byte_vector output(16);
            auto result = decompressor.decompress(data, output);
            CHECK(result.has_value() == ok);
            if (ok) CHECK(*result == 4);
        }
    }

    TEST_CASE("decompress_stream helper") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "small.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "small.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        memory_input_stream input(byte_span{compressed});
        vector_output_stream output;
        explode_decompressor decompressor;

        auto result = decompressor.decompress_stream(input, output, expected.size());
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        CHECK(output.data() == expected);
    }

    TEST_CASE("Invalid dictionary size") {
        // Create invalid data with dict size = 7 (valid is 4-6)
        std::vector<u8> data = {0x00, 0x07, 0x00};  // binary mode, dict size 7
        std::vector<u8> output(1024);

        explode_decompressor decompressor;
        auto result = decompressor.decompress(data, output);
        CHECK(!result.has_value());
    }

    TEST_CASE("Invalid compression type") {
        // Create invalid data with compression type = 2 (valid is 0 or 1)
        std::vector<u8> data = {0x02, 0x04, 0x00};  // type 2, dict size 4
        std::vector<u8> output(1024);

        explode_decompressor decompressor;
        auto result = decompressor.decompress(data, output);
        CHECK(!result.has_value());
    }

    TEST_CASE("Input too short") {
        std::vector<u8> data = {0x00, 0x04};  // Only 2 bytes, need at least 3
        std::vector<u8> output(1024);

        explode_decompressor decompressor;
        auto result = decompressor.decompress(data, output);
        CHECK(!result.has_value());
    }

    TEST_CASE("Explode decodes literals coded with the ASCII tree") {
        // The first byte, 1, codes literals with the ASCII tree instead of 8 raw bits.
        auto compressed = ::test::read_file(::test::pkware_dir() / "large.imploded.ascii");
        auto expected = ::test::read_file(::test::pkware_dir() / "large.decomp");
        REQUIRE(compressed.size() == 1577);
        REQUIRE(compressed[0] == 1);
        REQUIRE(expected.size() == 3838);

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);
        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        output.resize(*result);
        CHECK(output == expected);

        // Every split of the input in two, then short and irregular input and output. The
        // splits set the output size, which ends the stream before the end code's last
        // byte.
        check_splits(decompressor, compressed, expected, 1);

        streaming_test_config config;
        config.name = "PKWARE ASCII";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {1, 7, 64};
        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }

    TEST_CASE("Explode decodes every byte value with the ASCII tree") {
        // make_ascii.py codes each byte value as a literal, so every code of the ASCII
        // tree is read, the rare ones that take more than 8 bits included, with matches
        // of 2 to 518 bytes reaching up to the whole 1 KiB dictionary. blast decodes the
        // stream to the same bytes.
        auto compressed = ::test::read_file(::test::pkware_dir() / "all-bytes.imploded.ascii");
        auto expected = ::test::read_file(::test::pkware_dir() / "all-bytes.decomp");
        REQUIRE(compressed.size() == 771);
        REQUIRE(compressed[0] == 1);
        REQUIRE(compressed[1] == 4);
        REQUIRE(expected.size() == 1093);

        explode_decompressor decompressor;
        std::vector<u8> output(expected.size() + 64);
        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        output.resize(*result);
        CHECK(output == expected);

        check_splits(decompressor, compressed, expected, 1);

        streaming_test_config config;
        config.name = "PKWARE ASCII, every byte value";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {1, 7, 64};
        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }
}

TEST_SUITE("ExplodeStreaming") {
    TEST_CASE("Explode keeps 4 KiB of history across its buffer shifts") {
        // The buffer drops its oldest 4 KiB after every 4 KiB of output. Matches
        // straddle a shift, from the oldest byte or from just behind the newest, so that
        // their source moves with the data, or start right after one.
        dcl_writer w;
        u32 x = 1;
        auto literal = [&] {
            x = x * 1103515245u + 12345u;
            w.literal(static_cast<u8>(x >> 16));
        };
        for (size_t shift = 2; shift <= 9; ++shift) {
            const size_t at = shift * 4096;
            if (shift % 2 == 0) {
                while (w.unpacked().size() < at - 100) literal();
                w.match(263, shift == 2 ? 4096 : shift);
            } else {
                while (w.unpacked().size() < at) literal();
                w.match(263, 4096);
            }
        }
        w.end();

        streaming_test_config config;
        config.name = "PKWARE buffer shifts";
        config.compressed = w.data();
        config.expected = w.unpacked();
        config.output_buffer_sizes = {1, 7, 4096};
        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }

    TEST_CASE("Streaming small file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "small.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "small.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        streaming_test_config config;
        config.name = "PKWARE small";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {1, 2, 7, 64, 256};

        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }

    TEST_CASE("Streaming medium file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "medium.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "medium.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        streaming_test_config config;
        config.name = "PKWARE medium";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {32, 128, 512, 2048};

        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }

    TEST_CASE("Streaming large file") {
        auto compressed = ::test::read_file(::test::pkware_dir() / "large.imploded");
        auto expected = ::test::read_file(::test::pkware_dir() / "large.decomp");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        streaming_test_config config;
        config.name = "PKWARE large";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {64, 256, 1024, 4096};
        config.random_trials = 5;

        run_streaming_tests(config, []() {
            return std::make_unique<explode_decompressor>();
        });
    }
}

TEST_CASE("Explode ends at an expected output size, with or without the end code") {
    // A caller that knows the output's size, as an archive member's header gives it, may
    // set it: reaching it ends the stream, whether the end code follows or not; input that
    // ends before it, or an end code before it, is a short stream. Without a size the end
    // code is required, and decompress() and decompress_stream() never impose one.
    const auto unended = ::test::read_file(::test::pkware_dir() / "no-explicit-end.imploded");
    const auto unended_out = ::test::read_file(::test::pkware_dir() / "no-explicit-end.decomp");
    const auto small = ::test::read_file(::test::pkware_dir() / "small.imploded");
    const auto small_out = ::test::read_file(::test::pkware_dir() / "small.decomp");
    REQUIRE(unended_out.size() == 63);
    REQUIRE(small_out.size() == 472);
    {
        explode_decompressor decompressor;
        CHECK_FALSE(decompressor.requires_output_size());
    }
    const std::string short_stream = "Unexpected end of Explode data";

    // Whole into a roomy buffer, then pieces of input against a buffer of the outcome's
    // size: "ok" and the bytes, or the error.
    auto outcomes = [&](const byte_vector& input, std::optional<size_t> size) {
        std::vector<std::pair<std::string, byte_vector>> out;
        {
            explode_decompressor decompressor;
            if (size) decompressor.set_expected_output_size(*size);
            byte_vector output(4096);
            auto result = decompressor.decompress(input, output);
            if (result) output.resize(*result);
            out.emplace_back(result ? "ok" : std::string(result.error().message()), result ? output : byte_vector{});
        }
        for (const size_t piece : {size_t{1}, size_t{2}, size_t{7}}) {
            explode_decompressor decompressor;
            if (size) decompressor.set_expected_output_size(*size);
            const auto run = stream_decode(decompressor, input, fixed_chunks(piece, 5), {4096});
            out.emplace_back(run.finished ? "ok" : run.error, run.finished ? run.output : byte_vector{});
        }
        return out;
    };
    auto all = [](const std::vector<std::pair<std::string, byte_vector>>& runs, const std::string& status,
                  const byte_vector& bytes) {
        for (const auto& [what, output] : runs) {
            CAPTURE(what);
            CHECK(what.find(status) != std::string::npos);
            CHECK(output == bytes);
        }
    };

    all(outcomes(unended, 63), "ok", unended_out);
    all(outcomes(unended, 64), short_stream, {});
    all(outcomes(unended, std::nullopt), short_stream, {});
    all(outcomes(small, small_out.size()), "ok", small_out);
    all(outcomes(small, std::nullopt), "ok", small_out);
    // Nothing past the size: a smaller size ends the stream inside a match or a literal.
    for (const size_t size : {size_t{0}, size_t{1}, size_t{100}, size_t{471}}) {
        CAPTURE(size);
        all(outcomes(small, size), "ok", byte_vector(small_out.begin(), small_out.begin() + static_cast<std::ptrdiff_t>(size)));
    }
    // The end code before the size.
    all(outcomes(small, small_out.size() + 1), short_stream, {});

    // A cleared size requires the end code again; reset() keeps the size.
    explode_decompressor decompressor;
    decompressor.set_expected_output_size(63);
    byte_vector output(4096);
    CHECK(decompressor.decompress(unended, output).value_or(0) == 63);
    decompressor.reset();
    CHECK(decompressor.decompress(unended, output).value_or(0) == 63);
    decompressor.clear_expected_output_size();
    decompressor.reset();
    auto cleared = decompressor.decompress(unended, output);
    ::test::check_error(cleared, error_code::InputBufferUnderflow);
}
