#include "test_streaming.hh"
#include "fixture_io.hh"
#include "check_error.hh"
#include <doctest/doctest.h>
#include <crate/compression/diet.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include <optional>
#include <string_view>
#include <vector>

using namespace crate;

namespace {
    // The size a DIET header declares its data unpacks to: the high six bits in bits 2-7 of
    // byte 14, the low 16 in bytes 15-16.
    void declare_diet_size(byte_vector& data, size_t unpacked) {
        data[14] = static_cast<byte>((data[14] & 0x03) | ((unpacked >> 16) << 2));
        data[15] = static_cast<byte>(unpacked);
        data[16] = static_cast<byte>(unpacked >> 8);
    }

    // The CRC-16/ARC of a DIET file's compressed data, bytes 17 on, and their count, as
    // its header holds them: the CRC in bytes 12-13, the count's low 16 bits in 10-11 and
    // its high four in the low four of byte 9.
    void seal_diet_header(byte_vector& data) {
        const auto packed = byte_span(data).subspan(17);
        data[9] = static_cast<byte>((data[9] & 0xF0) | ((packed.size() >> 16) & 0x0F));
        data[10] = static_cast<byte>(packed.size());
        data[11] = static_cast<byte>(packed.size() >> 8);
        const u16 crc = eval_crc16_ibm(packed);
        data[12] = static_cast<byte>(crc);
        data[13] = static_cast<byte>(crc >> 8);
    }

    // Builds a DIET stream with the data it unpacks to. Bits fill 16-bit
    // little-endian words from the lowest bit. The decoder loads the next word
    // together with a word's last bit, so that word follows the raw bytes read so far.
    // end() seals the header, which declares the size of that data unless told another.
    class diet_writer {
    public:
        diet_writer() : data_(17, byte{0}) {
            data_[6] = 'd';
            data_[7] = 'l';
            data_[8] = 'z';
            next_word();
        }
        void bits(std::string_view code) {
            for (char c : code) {
                if (c == '1') data_[word_ + used_ / 8] = static_cast<byte>(data_[word_ + used_ / 8] | (1u << (used_ % 8)));
                if (++used_ == 16) next_word();
            }
        }
        void raw(u8 value) { data_.push_back(value); }
        void literal(u8 value) {
            bits("1");
            raw(value);
            unpacked_.push_back(value);
        }
        void copy(size_t count, size_t distance) {
            for (size_t i = 0; i < count; ++i) unpacked_.push_back(unpacked_[unpacked_.size() - distance]);
        }
        void end(std::optional<size_t> declared = std::nullopt) {
            bits("00");
            raw(0xFF);
            bits("00");
            declare_diet_size(data_, declared.value_or(unpacked_.size()));
            seal_diet_header(data_);
        }
        [[nodiscard]] unsigned bit_index() const { return used_; }
        [[nodiscard]] const byte_vector& data() const { return data_; }
        [[nodiscard]] const byte_vector& unpacked() const { return unpacked_; }

    private:
        void next_word() {
            word_ = data_.size();
            data_.insert(data_.end(), 2, byte{0});
            used_ = 0;
        }

        byte_vector data_;
        byte_vector unpacked_;
        size_t word_ = 0;
        unsigned used_ = 0;
    };
}

TEST_SUITE("DietDecompressor") {
    TEST_CASE("Decompress sprites.c") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        INFO("Compressed size: " << compressed.size());
        INFO("Expected size: " << expected.size());

        diet_decompressor decompressor;
        std::vector<u8> output(expected.size() + 1024);

        auto result = decompressor.decompress(compressed, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());

        output.resize(*result);
        CHECK(output == expected);
    }

    TEST_CASE("Decompress with progress callback") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decompressor;

        size_t progress_calls = 0;
        size_t last_written = 0;
        decompressor.set_progress_callback([&](size_t written, size_t /*total*/) {
            CHECK(written >= last_written);  // Progress should not go backward
            last_written = written;
            progress_calls++;
        });

        std::vector<u8> output(expected.size() + 1024);
        auto result = decompressor.decompress(compressed, output);

        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        // Progress callback should have been called at least once
        CHECK(progress_calls >= 1);
    }

    TEST_CASE("Reset and reuse") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decompressor;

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

    TEST_CASE("DIET resumes with split input and small output after reset") {
        auto compressed = ::test::read_file(::test::diet_dir() / "sprites.c");
        auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");

        REQUIRE(!compressed.empty());
        REQUIRE(!expected.empty());

        diet_decompressor decoder;
        CHECK(crate::test::decompress_chunked(decoder, compressed, 100, expected.size() + 1024) == expected);
        decoder.reset();
        CHECK(crate::test::decompress_chunked(decoder, compressed, compressed.size(), 128) == expected);
    }

    TEST_CASE("Empty input") {
        diet_decompressor decompressor;
        std::vector<u8> output(1024);

        auto result = decompressor.decompress({}, output);
        // Empty input should fail
        CHECK(!result.has_value());
    }

    TEST_CASE("DIET reads a token only once the input holds all of it") {
        // A match with a long offset and a raw length byte: its first raw byte comes
        // before the word holding its last bits, and the length byte after that word.
        diet_writer w;
        for (unsigned i = 0; i < 20 || w.bit_index() != 12; ++i) w.literal(static_cast<u8>('a' + i % 26));
        const size_t token = w.data().size();
        const size_t before = w.unpacked().size();
        w.bits("01"); // a match with a long offset
        w.raw(0xF0);
        w.bits("11"); // high offset byte 0xFF, so 16 back
        w.bits("000001"); // length from a raw byte
        w.raw(3); // 3 + 17
        w.copy(20, 16);
        w.end();
        const auto& data = w.data();
        REQUIRE(data.size() > token + 4);

        for (size_t cut = token; cut < token + 4; ++cut) {
            CAPTURE(cut);
            diet_decompressor decoder;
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
        diet_decompressor decoder;
        auto streamed = decoder.decompress_stream(source, sink);
        REQUIRE(streamed);
        CHECK(sink.data() == w.unpacked());
    }
}

TEST_CASE("DIET buffers its header across calls and reads its sizes little-endian") {
    // A header cut short at final input ends the stream early, as InputBufferUnderflow.
    constexpr error_code cut_header_error = error_code::InputBufferUnderflow;
    // 16 literals, then 241 matches of 272 bytes 16 back: 0x10020 bytes, a size that needs
    // the high bits of byte 14 and both of bytes 15-16.
    diet_writer writer;
    for (unsigned i = 0; i < 16; ++i) writer.literal(static_cast<u8>('A' + i));
    for (unsigned i = 0; i < 241; ++i) {
        writer.bits("01"); // a match with a long offset
        writer.raw(0xF0);
        writer.bits("11"); // high offset byte 0xFF, so 16 back
        writer.bits("000001"); // length from a raw byte
        writer.raw(255); // 255 + 17
        writer.copy(272, 16);
    }
    writer.end();
    const auto& data = writer.data();
    REQUIRE(writer.unpacked().size() == 0x10020);
    CHECK(data[14] == byte{1 << 2});
    CHECK(data[15] == byte{0x20});
    CHECK(data[16] == byte{0x00});
    for (size_t split = 0; split <= 17; ++split) {
        CAPTURE(split);
        diet_decompressor decoder;
        size_t reported_total = 0;
        decoder.set_progress_callback([&](size_t, size_t total) { reported_total = total; });
        byte_vector out(writer.unpacked().size());
        auto head = decoder.decompress_some(byte_span(data).first(split), out, false);
        REQUIRE(head.has_value());
        CHECK(head->status == decode_status::needs_more_input);
        CHECK(head->bytes_read == split);
        auto rest = decoder.decompress_some(byte_span(data).subspan(split), out, true);
        REQUIRE(rest.has_value());
        CHECK(rest->finished());
        CHECK(rest->bytes_written == out.size());
        CHECK(out == writer.unpacked());
        CHECK(reported_total == 0x10020);

        // A header that ends early is truncated; one that is complete is checked.
        diet_decompressor cut;
        auto truncated = cut.decompress_some(byte_span(data).first(split), out, true);
        if (split < 17) {
            ::test::check_error(truncated, cut_header_error);
        }
    }
    auto wrong = data;
    wrong[8] = 'x';
    diet_decompressor decoder;
    byte_vector out(4);
    auto head = decoder.decompress_some(byte_span(wrong).first(16), out, false);
    REQUIRE(head.has_value());
    CHECK(head->bytes_read == 16);
    auto rest = decoder.decompress_some(byte_span(wrong).subspan(16), out, true);
    ::test::check_error(rest, error_code::InvalidSignature);
}

TEST_CASE("DIET fails a match that reaches before the first byte, at any split") {
    // Literals, then a match with a short offset four bytes back: bits 0 0, the low offset
    // byte, then 0; the high byte stays 0xFF.
    auto stream = [](unsigned literals) {
        diet_writer w;
        for (unsigned i = 0; i < literals; ++i) w.literal(static_cast<u8>('a' + i));
        w.bits("00");
        w.raw(0xFC);
        w.bits("0");
        if (literals >= 4) w.copy(2, 4);
        w.end(literals + 2); // The match is all that is wrong.
        return w;
    };
    const auto from_first = stream(4);
    const auto before_first = stream(3);
    const byte_vector literals{'a', 'b', 'c'};

    // The input in two calls, split anywhere; the error may come from either call.
    auto two_calls = [](const byte_vector& data, size_t split, byte_vector& out) {
        diet_decompressor decoder;
        auto head = decoder.decompress_some(byte_span(data).first(split), out, false);
        if (!head) return head;
        return decoder.decompress_some(byte_span(data).subspan(head->bytes_read),
                                       mutable_byte_span(out).subspan(head->bytes_written), true);
    };
    for (size_t split = 0; split <= before_first.data().size(); ++split) {
        CAPTURE(split);
        byte_vector out(16);
        auto failed = two_calls(before_first.data(), split, out);
        ::test::check_error(failed, error_code::CorruptData, "DLZ: offset exceeds history");
        CHECK(byte_vector(out.begin(), out.begin() + 3) == literals);
    }
    for (size_t split = 0; split <= from_first.data().size(); ++split) {
        CAPTURE(split);
        byte_vector out(16);
        auto decoded = two_calls(from_first.data(), split, out);
        REQUIRE(decoded.has_value());
        CHECK(decoded->finished());
        out.resize(from_first.unpacked().size());
        CHECK(out == from_first.unpacked());
    }

    // With little output room the match is reached on a later call, and still fails there.
    for (size_t room : {size_t{1}, size_t{2}, size_t{3}}) {
        CAPTURE(room);
        diet_decompressor decoder;
        const auto& data = before_first.data();
        const auto run = crate::test::stream_decode(decoder, data, crate::test::fixed_chunks(data.size(), room),
                                                    crate::test::stream_destination{16});
        INFO(run.describe());
        CHECK_FALSE(run.finished);
        CHECK(run.error.starts_with("Decompression error: DLZ: offset exceeds history"));
        // The failing call reports nothing, so the literals it wrote before the match are
        // not counted.
        const size_t reported = literals.size() / room * room;
        CHECK(run.output == byte_vector(literals.begin(), literals.begin() + static_cast<std::ptrdiff_t>(reported)));
    }
}

TEST_CASE("DIET checks the CRC-16 of its compressed data once the stream ends") {
    // sprites.c, a DIET 1.44/1.45 data file, stores in its header the CRC-16/ARC of the
    // 93,604 compressed bytes after it and their count. Each flip below changes one byte
    // of that data and still decodes to 156,984 bytes, the wrong ones.
    const auto packed = ::test::read_file(::test::diet_dir() / "sprites.c");
    const auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");
    REQUIRE(packed.size() == 17 + 93604);
    REQUIRE(read_u16_le(packed.data() + 12) == eval_crc16_ibm(byte_span(packed).subspan(17)));

    // Every way to decode: one call, small pieces in and out, and the stream driver.
    auto outcomes = [&](const byte_vector& data) {
        std::vector<std::string> out;
        {
            diet_decompressor decoder;
            byte_vector buffer(expected.size() + 16);
            auto result = decoder.decompress(data, buffer);
            out.push_back(result ? "ok " + std::to_string(*result) : std::string(result.error().message()));
        }
        {
            diet_decompressor decoder;
            const auto run = crate::test::stream_decode(decoder, data, crate::test::fixed_chunks(257, 1021),
                                                        crate::test::stream_destination{expected.size() + 16});
            out.push_back(run.finished ? "ok " + std::to_string(run.output.size()) : run.error);
        }
        {
            diet_decompressor decoder;
            memory_input_stream input(data);
            vector_output_stream sink;
            auto result = decoder.decompress_stream(input, sink);
            out.push_back(result ? "ok " + std::to_string(*result) : std::string(result.error().message()));
        }
        return out;
    };
    const std::vector<std::string> decoded(3, "ok " + std::to_string(expected.size()));
    REQUIRE(outcomes(packed) == decoded);

    const std::string crc_mismatch = "DIET: CRC-16 of the compressed data mismatch";
    for (const size_t at : {size_t{19}, size_t{1272}, size_t{40022}, size_t{93591}, size_t{93617}}) {
        CAPTURE(at);
        auto flipped = packed;
        flipped[at] ^= 0x01;
        for (const auto& outcome : outcomes(flipped)) {
            CHECK(outcome.find(crc_mismatch) != std::string::npos);
        }
        diet_decompressor decoder;
        byte_vector buffer(expected.size());
        ::test::check_error(decoder.decompress(flipped, buffer), error_code::InvalidChecksum);
    }

    // The stored CRC-16 and the stored size are checked against the data read.
    auto wrong_crc = packed;
    wrong_crc[12] ^= 0x01;
    for (const auto& outcome : outcomes(wrong_crc)) CHECK(outcome.find(crc_mismatch) != std::string::npos);
    auto wrong_size = packed;
    wrong_size[10] ^= 0x01;
    const std::string size_mismatch =
        "DIET: the stream ends after 93604 bytes of compressed data, but the header declares 93605";
    for (const auto& outcome : outcomes(wrong_size)) CHECK(outcome.find(size_mismatch) != std::string::npos);
    diet_decompressor decoder;
    byte_vector buffer(expected.size());
    ::test::check_error(decoder.decompress(wrong_size, buffer), error_code::CorruptData);

    // A literal flipped in a small stream fails at any split of the input, in the call that
    // reads the stream's end.
    diet_writer w;
    for (char c : std::string_view("checked")) w.literal(static_cast<u8>(c));
    const size_t raw = w.data().size() - 1; // The last literal's raw byte.
    w.end();
    auto small = w.data();
    small[raw] ^= 0x01;
    for (size_t split = 0; split <= small.size(); ++split) {
        CAPTURE(split);
        diet_decompressor two;
        byte_vector out(16);
        auto head = two.decompress_some(byte_span(small).first(split), out, false);
        if (!head) {
            CHECK(split == small.size());
            CHECK(head.error().code() == error_code::InvalidChecksum);
            continue;
        }
        CHECK_FALSE(head->finished());
        auto rest = two.decompress_some(byte_span(small).subspan(head->bytes_read),
                                        mutable_byte_span(out).subspan(head->bytes_written), true);
        ::test::check_error(rest, error_code::InvalidChecksum);
    }
}

TEST_CASE("DIET fails output that does not end at the size its header declares") {
    // sprites.c declares the 156,984 bytes it unpacks to. Declared one byte larger or
    // smaller, or 1000 larger, its data and their CRC-16 are unchanged.
    const auto packed = ::test::read_file(::test::diet_dir() / "sprites.c");
    const auto expected = ::test::read_file(::test::diet_dir() / "sprites.d");
    REQUIRE(expected.size() == 156984);
    REQUIRE((static_cast<size_t>(u8(packed[14]) >> 2) << 16 | read_u16_le(packed.data() + 15)) == expected.size());

    const std::string longer = "DIET: the data unpacks to more than the 156983 bytes its header declares";
    const std::string shorter = "Unexpected end of DIET data";
    struct declaration {
        size_t size;
        error_code code;
        const std::string& message;
    };
    for (const auto& d : {declaration{156983, error_code::CorruptData, longer},
                          declaration{156985, error_code::InputBufferUnderflow, shorter},
                          declaration{157984, error_code::InputBufferUnderflow, shorter}}) {
        CAPTURE(d.size);
        auto data = packed;
        declare_diet_size(data, d.size);
        {
            // Whole, with room to spare and with exactly the declared room.
            for (const size_t room : {expected.size() + 2000, d.size}) {
                CAPTURE(room);
                diet_decompressor decoder;
                byte_vector buffer(room);
                auto result = decoder.decompress(data, buffer);
                ::test::check_error(result, d.code);
                CHECK(std::string(result.error().message()) == d.message);
            }
        }
        for (const size_t piece : {size_t{257}, size_t{4093}}) {
            CAPTURE(piece);
            diet_decompressor decoder;
            const auto run = crate::test::stream_decode(decoder, data, crate::test::fixed_chunks(piece, 1021),
                                                        crate::test::stream_destination{expected.size() + 2000});
            INFO(run.describe());
            CHECK_FALSE(run.finished);
            CHECK(run.error.find(d.message) != std::string::npos);
        }
        // The stream driver, reading the whole input or a byte at a time.
        struct byte_source : memory_input_stream {
            using memory_input_stream::memory_input_stream;
            result_t<size_t> read(mutable_byte_span dest) { return memory_input_stream::read(dest.first(1)); }
        };
        for (const bool bytewise : {false, true}) {
            CAPTURE(bytewise);
            diet_decompressor decoder;
            memory_input_stream whole(data);
            byte_source bytes(data);
            vector_output_stream sink;
            auto result = bytewise ? decoder.decompress_stream(bytes, sink) : decoder.decompress_stream(whole, sink);
            ::test::check_error(result, d.code);
            CHECK(std::string(result.error().message()) == d.message);
        }
    }

    // A small stream fails the same way at any split of its input, and decodes at its
    // declared size.
    for (const size_t declared : {size_t{6}, size_t{7}, size_t{8}}) {
        CAPTURE(declared);
        diet_writer w;
        for (char c : std::string_view("checked")) w.literal(static_cast<u8>(c));
        w.end(declared);
        const auto& small = w.data();
        for (size_t split = 0; split <= small.size(); ++split) {
            CAPTURE(split);
            diet_decompressor two;
            byte_vector out(16);
            auto head = two.decompress_some(byte_span(small).first(split), out, false);
            if (head && !head->finished()) {
                head = two.decompress_some(byte_span(small).subspan(head->bytes_read),
                                           mutable_byte_span(out).subspan(head->bytes_written), true);
            }
            if (declared == 7) {
                REQUIRE(head.has_value());
                CHECK(head->finished());
                CHECK(byte_vector(out.begin(), out.begin() + 7) == w.unpacked());
            } else {
                ::test::check_error(head, declared < 7 ? error_code::CorruptData : error_code::InputBufferUnderflow);
            }
        }
    }
}
