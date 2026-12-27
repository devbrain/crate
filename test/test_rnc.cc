#include "test_streaming.hh"
#include "fixture_io.hh"
#include "check_error.hh"
#include <crate/core/crc.hh>
#include <doctest/doctest.h>
#include <crate/compression/rnc.hh>
#include <crate/core/decompressing_stream.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <iterator>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace crate;

namespace {
    struct staged_result {
        byte_vector output;
        size_t consumed = 0;
        std::string error;
    };

    // Decodes like a streaming caller with one staging buffer: unconsumed input moves
    // to the front before up to in_step new bytes are appended, and the space after
    // it is overwritten. Output arrives out_step bytes at a time.
    staged_result decode_staged(decompressor& decoder, const byte_vector& data, size_t in_step, size_t out_step) {
        staged_result r;
        byte_vector staging(data.size() + 1, 0xA5);
        size_t held = 0;
        for (size_t calls = 0; calls < 100000; ++calls) {
            const size_t add = std::min(in_step, data.size() - r.consumed - held);
            std::copy_n(data.begin() + static_cast<std::ptrdiff_t>(r.consumed + held), add,
                        staging.begin() + static_cast<std::ptrdiff_t>(held));
            held += add;
            std::fill(staging.begin() + static_cast<std::ptrdiff_t>(held), staging.end(), byte{0xA5});
            byte_vector out(out_step);
            const bool final = r.consumed + held == data.size();
            auto step = decoder.decompress_some(byte_span(staging).first(held), out, final);
            if (!step) {
                r.error = std::string(step.error().message());
                return r;
            }
            REQUIRE(step->bytes_read <= held);
            r.output.insert(r.output.end(), out.begin(), out.begin() + static_cast<std::ptrdiff_t>(step->bytes_written));
            r.consumed += step->bytes_read;
            held -= step->bytes_read;
            std::copy(staging.begin() + static_cast<std::ptrdiff_t>(step->bytes_read),
                      staging.begin() + static_cast<std::ptrdiff_t>(step->bytes_read + held), staging.begin());
            if (step->finished()) return r;
        }
        r.error = "no end";
        return r;
    }

    // Builds an RNC method 2 stream bit by bit with the data it unpacks to. A bit byte
    // is started when a bit is needed and the last one is full; raw bytes follow it.
    class rnc2_writer {
    public:
        rnc2_writer() {
            bits("00"); // not locked, not encrypted
            u32 x = 12345;
            for (int i = 0; i < 5000; ++i) {
                x = x * 1103515245u + 12345u;
                literal(static_cast<u8>(x >> 16));
            }
        }
        void bits(std::string_view code) {
            for (char c : code) {
                if (bits_left_ == 0) {
                    bit_byte_ = packed_.size();
                    packed_.push_back(byte{0});
                    bits_left_ = 8;
                }
                --bits_left_;
                if (c == '1') packed_[bit_byte_] = static_cast<byte>(packed_[bit_byte_] | (1u << bits_left_));
            }
        }
        void raw(u8 value) { packed_.push_back(value); }
        // Index in its bit byte of the next bit, 0 when it starts a new one.
        [[nodiscard]] unsigned bit_index() const { return bits_left_ ? 8u - bits_left_ : 0u; }
        void literal(u8 value) {
            bits("0");
            raw(value);
            unpacked_.push_back(value);
        }
        void align(unsigned index) {
            while (bit_index() != index) literal('.');
        }
        void copy(size_t count, size_t distance) {
            for (size_t i = 0; i < count; ++i) unpacked_.push_back(unpacked_[unpacked_.size() - distance]);
        }
        [[nodiscard]] const byte_vector& unpacked() const { return unpacked_; }
        [[nodiscard]] byte_vector file() const {
            byte_vector f = {'R', 'N', 'C', 2};
            auto put32 = [&f](size_t value) {
                for (int shift = 24; shift >= 0; shift -= 8) f.push_back(static_cast<byte>(value >> shift));
            };
            put32(unpacked_.size());
            put32(packed_.size());
            const u16 crc = eval_crc16_ibm(unpacked_);
            f.insert(f.end(), {static_cast<byte>(crc >> 8), static_cast<byte>(crc), 0, 0, 0, 0});
            f.insert(f.end(), packed_.begin(), packed_.end());
            return f;
        }

    private:
        byte_vector packed_;
        byte_vector unpacked_;
        size_t bit_byte_ = 0;
        unsigned bits_left_ = 0;
    };
}

TEST_SUITE("RncDecompressor") {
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
            ::test::check_error(invalid, error_code::InvalidChecksum);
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
        ::test::check_error(result, error_code::InvalidSignature);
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
        CHECK(eval_crc16_ibm({}) == 0x0000);

        // "Hello"
        std::vector<byte> hello = {0x48, 0x65, 0x6c, 0x6c, 0x6f};
        CHECK(eval_crc16_ibm(hello) == 0xF353);

        // "123456789" — standard CRC-16/ARC check value
        std::vector<byte> digits = {0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x38,0x39};
        CHECK(eval_crc16_ibm(digits) == 0xBB3D);
        for (size_t split = 0; split <= digits.size(); ++split) {
            crc_16_ibm crc;
            crc.update(byte_span(digits).first(split));
            crc.update(byte_span(digits).subspan(split));
            CHECK(crc.finalize() == 0xBB3D);
        }

        // Single byte 0xFF
        std::vector<byte> ff = {0xFF};
        CHECK(eval_crc16_ibm(ff) == 0x4040);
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

    TEST_CASE("RNC methods resume from any input and output split in a reused caller buffer") {
        struct sample { const char* packed; const char* unpacked; size_t consumed; };
        const sample samples[] = {
            {"test_method1.rnc", "expected_output.txt", 128},
            {"test_method2.rnc", "expected_output.txt", 120},
            {"test_large_m1.rnc", "expected_large.txt", 4083},
        };
        for (const auto& s : samples) {
            const std::string name = s.packed;
            CAPTURE(name);
            const auto data = ::test::read_file(::test::rnc_dir() / s.packed);
            const auto expected = ::test::read_file(::test::rnc_dir() / s.unpacked);
            REQUIRE_FALSE(data.empty());
            rnc_decompressor decoder;
            for (auto [in_step, out_step] : {std::pair<size_t, size_t>{data.size(), 1}, {1, 1 << 16}, {1, 1}, {7, 13},
                                             {data.size(), 3}, {5, expected.size() - 1}}) {
                CAPTURE(in_step);
                CAPTURE(out_step);
                decoder.reset();
                const auto r = decode_staged(decoder, data, in_step, out_step);
                REQUIRE(r.error.empty());
                CHECK(r.consumed == s.consumed);
                CHECK(r.output == expected);
            }
            // A stream cut short still fails as truncated once input is final.
            decoder.reset();
            const auto cut = decode_staged(decoder, byte_vector(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(s.consumed) - 1), 7, 13);
            CHECK(cut.error == "Unexpected end of RNC data");
        }
    }

    TEST_CASE("RNC method 2 resumes inside each field that peeks before it reads") {
        // After 5000 literals of history, each stream puts a field's first bit last in
        // its bit byte, so one-byte input splits the field between two calls.
        struct field {
            const char* name;
            rnc2_writer stream;
        };
        std::vector<field> fields;
        {
            rnc2_writer w; // match count 4, extended to 7 by "11"
            w.align(4);
            w.bits("100");
            REQUIRE(w.bit_index() == 7);
            w.bits("11");
            w.bits("0"); // offset from the next raw byte
            w.raw(200);
            w.copy(7, 201);
            w.literal('Z');
            fields.push_back({"count 3", w});
        }
        {
            rnc2_writer w; // "1111": count from the next raw byte, 1 + 8
            w.align(4);
            w.bits("111");
            REQUIRE(w.bit_index() == 7);
            w.bits("1");
            w.raw(1);
            w.bits("0");
            w.raw(200);
            w.copy(9, 201);
            w.literal('Z');
            fields.push_back({"count 5", w});
        }
        {
            rnc2_writer w; // count 3; offset high bits 0, extended by "10" to 4, then "1"
            w.align(1);
            w.bits("1110");
            w.bits("10");
            REQUIRE(w.bit_index() == 7);
            w.bits("10");
            w.bits("1");
            w.raw(0x00);
            w.copy(3, (4u << 8) + 1);
            w.literal('Z');
            fields.push_back({"offset 3, extended", w});
        }
        {
            rnc2_writer w; // count 3; offset high bits 0, then "01" makes them 3
            w.align(1);
            w.bits("1110");
            w.bits("10");
            REQUIRE(w.bit_index() == 7);
            w.bits("01");
            w.raw(0x02);
            w.copy(3, (3u << 8) + 3);
            w.literal('Z');
            fields.push_back({"offset 3, short", w});
        }
        {
            rnc2_writer w; // count 3; offset high bits 1, extended to 7, then "01" makes 15
            w.align(7);
            w.bits("1110");
            w.bits("11");
            w.bits("11");
            REQUIRE(w.bit_index() == 7);
            w.bits("01");
            w.raw(0x10);
            w.copy(3, (15u << 8) + 0x10 + 1);
            w.literal('Z');
            fields.push_back({"offset 4", w});
        }
        for (const auto& f : fields) {
            CAPTURE(std::string(f.name));
            const auto data = f.stream.file();
            rnc_decompressor decoder;
            for (auto [in_step, out_step] : {std::pair<size_t, size_t>{data.size(), data.size()}, {1, 1 << 16}, {1, 1}}) {
                CAPTURE(in_step);
                CAPTURE(out_step);
                decoder.reset();
                const auto r = decode_staged(decoder, data, in_step, out_step);
                REQUIRE(r.error.empty());
                CHECK(r.consumed == data.size());
                CHECK(r.output == f.stream.unpacked());
            }
        }
    }

    TEST_CASE("RNC method 2 reads a token only once the input holds all of it") {
        // A match whose bits and raw bytes alternate: "1" ends the current bit byte,
        // "111" opens the next one, then the count byte, five offset bits, a third bit
        // byte for the last offset bit and the low offset byte.
        rnc2_writer w;
        w.align(7);
        const size_t token = w.file().size();
        const size_t before = w.unpacked().size();
        w.bits("1111");
        w.raw(200); // count 208
        w.bits("111101"); // high offset bits 15
        w.raw(0x10);
        w.copy(208, (15u << 8) + 0x10 + 1);
        w.literal('Z');
        const auto data = w.file();
        REQUIRE(data.size() == token + 5);

        for (size_t cut = token; cut < token + 4; ++cut) {
            CAPTURE(cut);
            rnc_decompressor decoder;
            byte_vector output(w.unpacked().size());
            auto head = decoder.decompress_some(byte_span(data).first(cut), output, false);
            REQUIRE(head);
            CHECK(head->status == decode_status::needs_more_input);
            CHECK(head->bytes_read == token);
            CHECK(head->bytes_written == before);
            auto rest = decoder.decompress_some(byte_span(data).subspan(head->bytes_read),
                                                mutable_byte_span(output).subspan(head->bytes_written), true);
            REQUIRE(rest);
            CHECK(rest->finished());
            CHECK(head->bytes_read + rest->bytes_read == data.size());
            CHECK(head->bytes_written + rest->bytes_written == output.size());
            CHECK(output == w.unpacked());
        }

        // The stream driver appends to the unread input, so one-byte reads still finish.
        struct byte_source : memory_input_stream {
            using memory_input_stream::memory_input_stream;
            result_t<size_t> read(mutable_byte_span dest) { return memory_input_stream::read(dest.first(1)); }
        };
        byte_source source(data);
        vector_output_stream sink;
        rnc_decompressor decoder;
        auto streamed = decoder.decompress_stream(source, sink);
        REQUIRE(streamed);
        CHECK(sink.data() == w.unpacked());
    }

    TEST_CASE("RNC method 1 names the table whose code is invalid") {
        // Lock and key bits, then the raw, offset and length tables (a 5-bit count and
        // a 4-bit depth per code), a subchunk count of 2 and the codes; an empty table
        // has no code. With no literals copied the packed data is one bit stream, read
        // from the lowest bit of each byte.
        auto field = [](unsigned value, unsigned width) {
            std::string bits;
            for (unsigned i = 0; i < width; ++i) bits += (value >> i) & 1 ? '1' : '0';
            return bits;
        };
        const std::string one_code = field(1, 5) + field(1, 4); // symbol 0, code "0"
        const std::string empty = field(0, 5);
        const std::string subchunks = field(2, 16);
        struct sample { std::string bits; std::string message; };
        const sample samples[] = {
            {"00" + empty + empty + empty + subchunks, "RNC: Invalid Huffman code in raw table"},
            {"00" + one_code + empty + empty + subchunks + "0", "RNC: Invalid Huffman code in offset table"},
            {"00" + one_code + one_code + empty + subchunks + "0" + "0", "RNC: Invalid Huffman code in length table"},
        };
        for (const auto& s : samples) {
            CAPTURE(s.message);
            byte_vector packed((s.bits.size() + 7) / 8);
            for (size_t i = 0; i < s.bits.size(); ++i) {
                if (s.bits[i] == '1') packed[i / 8] = static_cast<byte>(packed[i / 8] | (1u << (i % 8)));
            }
            byte_vector data = {'R', 'N', 'C', 1, 0, 0, 0, 8, 0, 0, 0, static_cast<byte>(packed.size()), 0, 0, 0, 0, 0, 0};
            data.insert(data.end(), packed.begin(), packed.end());
            rnc_decompressor decoder;
            byte_vector output(8);
            auto result = decoder.decompress(data, output);
            ::test::check_error(result, error_code::CorruptData);
            CHECK(std::string(result.error().message()) == s.message);
        }
    }

    TEST_CASE("RNC writes no byte past the unpacked size in its header") {
        // Each fixture declares fewer bytes, with the checksum of that many expected
        // bytes. A declared size that ends a literal run or match stops the decoder
        // there; one inside a run or match fails before the run is copied.
        const std::string overrun = "RNC data runs past the unpacked size";
        const auto expected = ::test::read_file(::test::rnc_dir() / "expected_output.txt");
        REQUIRE(expected.size() == 163);
        for (unsigned method : {1u, 2u}) {
            CAPTURE(method);
            const auto original = ::test::read_file(::test::rnc_dir() / ("test_method" + std::to_string(method) + ".rnc"));
            size_t inside = 0, at_end = 0;
            for (size_t declared = 1; declared < expected.size(); ++declared) {
                CAPTURE(declared);
                auto data = original;
                for (size_t i = 0; i < 4; ++i) data[4 + i] = static_cast<byte>(declared >> (24 - 8 * i));
                const u16 crc = eval_crc16_ibm(byte_span(expected).first(declared));
                data[12] = static_cast<byte>(crc >> 8);
                data[13] = static_cast<byte>(crc);

                rnc_decompressor decoder;
                byte_vector output(expected.size() + 64);
                const auto result = decoder.decompress(data, output);
                if (result) {
                    ++at_end;
                    CHECK(*result == declared);
                    CHECK(std::equal(expected.begin(), expected.begin() + static_cast<std::ptrdiff_t>(declared), output.begin()));
                } else {
                    ++inside;
                    CHECK(result.error().code() == error_code::CorruptData);
                    CHECK(std::string(result.error().message()) == overrun);
                }

                const std::pair<size_t, size_t> schedules[] = {{data.size(), output.size()}, {1, 1}, {7, 3}};
                for (const auto& [in_step, out_step] : schedules) {
                    CAPTURE(in_step);
                    decoder.reset();
                    const auto staged = decode_staged(decoder, data, in_step, out_step);
                    CHECK(staged.output.size() <= declared);
                    CHECK(std::equal(staged.output.begin(), staged.output.end(), expected.begin()));
                    CHECK(staged.error == (result ? std::string() : overrun));
                }
            }
            CHECK(inside > 0);
            CHECK(at_end > 0);
        }

        // test_method2.rnc declaring 144 bytes, with the checksum of the 145 bytes its
        // last match then reached, decoded to 145 bytes without an error.
        auto data = ::test::read_file(::test::rnc_dir() / "test_method2.rnc");
        data[7] = 144;
        const u16 crc = eval_crc16_ibm(byte_span(expected).first(145));
        data[12] = static_cast<byte>(crc >> 8);
        data[13] = static_cast<byte>(crc);
        rnc_decompressor decoder;
        byte_vector output(expected.size());
        const auto result = decoder.decompress(data, output);
        ::test::check_error(result, error_code::CorruptData);
        CHECK(std::string(result.error().message()) == overrun);
        // Called again, it still copies nothing of that match.
        const auto again = decoder.decompress_some({}, output, true);
        REQUIRE_FALSE(again);
        CHECK(std::string(again.error().message()) == overrun);
    }
}

TEST_CASE("RNC fails a stream whose data ends before the unpacked size in its header") {
    // test_method1.rnc and test_method2.rnc declaring more than their 163 bytes, with
    // the checksum unchanged: method 2 reaches its end marker and method 1 its last
    // chunk before the declared size.
    const std::string short_data = "RNC data ends before the unpacked size";
    const auto expected = ::test::read_file(::test::rnc_dir() / "expected_output.txt");
    REQUIRE(expected.size() == 163);
    for (unsigned method : {1u, 2u}) {
        CAPTURE(method);
        const auto original = ::test::read_file(::test::rnc_dir() / ("test_method" + std::to_string(method) + ".rnc"));
        for (u32 declared : {u32{164}, u32{165}, u32{326}, u32{0x10000}, u32{0x7FFFFFFF}, u32{0xFFFFFFFF}}) {
            CAPTURE(declared);
            auto data = original;
            for (size_t i = 0; i < 4; ++i) data[4 + i] = static_cast<byte>(declared >> (24 - 8 * i));

            rnc_decompressor decoder;
            byte_vector output(4096);
            const auto result = decoder.decompress(data, output);
            ::test::check_error(result, error_code::CorruptData);
            CHECK(std::string(result.error().message()) == short_data);

            const std::pair<size_t, size_t> schedules[] = {{data.size(), 4096}, {1, 1}, {7, 3}, {64, 200}};
            for (const auto& [in_step, out_step] : schedules) {
                CAPTURE(in_step);
                CAPTURE(out_step);
                decoder.reset();
                const auto staged = decode_staged(decoder, data, in_step, out_step);
                CHECK(staged.error == short_data);
                CHECK(staged.output.size() <= expected.size());
                CHECK(std::equal(staged.output.begin(), staged.output.end(), expected.begin()));
            }

            for (size_t buffer : {size_t{1}, size_t{5}, size_t{8192}}) {
                CAPTURE(buffer);
                std::istringstream source(std::string(data.begin(), data.end()));
                idecompressing_stream stream(source, std::make_unique<rnc_decompressor>(), buffer, 16);
                const std::string text{std::istreambuf_iterator<char>(stream), {}};
                CHECK(text.size() <= expected.size());
                CHECK(std::equal(text.begin(), text.end(), expected.begin()));
                CHECK(stream.has_decompression_error());
                if (stream.has_decompression_error()) {
                    CHECK(stream.decompression_error().code() == error_code::CorruptData);
                    CHECK(std::string(stream.decompression_error().message()) == short_data);
                }
            }
        }
    }
}
