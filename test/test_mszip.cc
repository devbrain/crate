#include "test_streaming.hh"
#include <doctest/doctest.h>
#include <crate/compression/mszip.hh>
#include "check_error.hh"
#include "fixture_io.hh"
#include <crate/test_config.hh>
#include <array>
#include <cstdint>
#include <vector>

using namespace crate;

TEST_SUITE("MszipDecompressor") {
    TEST_CASE("Decompress stored block") {
        // MSZIP with stored block
        std::vector<u8> data = {
            'C', 'K',  // MSZIP signature
            0x01,      // Final block, type 0 (stored)
            0x05, 0x00,  // Length = 5
            0xFA, 0xFF,  // ~Length (one's complement)
            'H', 'e', 'l', 'l', 'o'
        };

        mszip_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        REQUIRE(result.has_value());
        CHECK(*result == 5);

        std::string text(output.begin(), output.begin() + 5);
        CHECK(text == "Hello");
    }

    TEST_CASE("Missing signature") {
        std::vector<u8> data = {'X', 'Y', 0x01, 0x05, 0x00, 0xFA, 0xFF, 'H', 'e', 'l', 'l', 'o'};

        mszip_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        ::test::check_error(result, error_code::InvalidSignature);
    }

    TEST_CASE("Invalid stored block length") {
        std::vector<u8> data = {
            'C', 'K',
            0x01,        // Final block, type 0 (stored)
            0x05, 0x00,  // Length = 5
            0x00, 0x00,  // Invalid complement (should be 0xFA, 0xFF)
            'H', 'e', 'l', 'l', 'o'
        };

        mszip_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        ::test::check_error(result, error_code::CorruptData);
    }

    TEST_CASE("A finished frame decodes again after reset") {
        // One final stored block of "ABC".
        std::vector<u8> data = {
            'C', 'K',
            0x01, 0x03, 0x00, 0xFC, 0xFF, 'A', 'B', 'C'
        };

        mszip_decompressor decompressor;
        for (int pass = 0; pass < 2; ++pass) {
            CAPTURE(pass);
            if (pass) decompressor.reset();
            std::array<u8, 16> output{};
            auto result = decompressor.decompress(data, output);
            REQUIRE(result.has_value());
            CHECK(std::string(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(*result)) == "ABC");
        }
    }

    TEST_CASE("Empty input") {
        std::vector<u8> data = {};

        mszip_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        CHECK_FALSE(result.has_value());
    }

    TEST_CASE("Reserved block type 3") {
        std::vector<u8> data = {
            'C', 'K',
            0x07  // Final block, type 3 (reserved/invalid)
        };

        mszip_decompressor decompressor;
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        ::test::check_error(result, error_code::InvalidBlockType, "MSZIP reserved block type 3");
    }

    TEST_CASE("Streaming decompression - byte by byte") {
        // MSZIP with stored block
        std::vector<u8> data = {
            'C', 'K',  // MSZIP signature
            0x01,      // Final block, type 0 (stored)
            0x05, 0x00,  // Length = 5
            0xFA, 0xFF,  // ~Length (one's complement)
            'H', 'e', 'l', 'l', 'o'
        };

        mszip_decompressor decompressor;
        std::vector<u8> output(16);
        size_t total_out = 0;

        // Feed one byte at a time
        for (size_t i = 0; i < data.size(); i++) {
            bool is_last = (i == data.size() - 1);
            byte_span input_chunk(data.data() + i, 1);
            mutable_byte_span output_chunk(output.data() + total_out, output.size() - total_out);

            auto result = decompressor.decompress_some(input_chunk, output_chunk, is_last);
            REQUIRE(result.has_value());

            total_out += result->bytes_written;

            if (result->finished()) {
                break;
            }

            // The output has room for all five bytes, so only input is missing.
            CHECK(result->status == decode_status::needs_more_input);
        }

        CHECK(total_out == 5);
        std::string text(output.begin(), output.begin() + 5);
        CHECK(text == "Hello");
    }

    TEST_CASE("Streaming - small output buffer") {
        std::vector<u8> data = {
            'C', 'K',  // MSZIP signature
            0x01,      // Final block, type 0 (stored)
            0x05, 0x00,  // Length = 5
            0xFA, 0xFF,  // ~Length
            'H', 'e', 'l', 'l', 'o'
        };

        // All input at once and at most 2 bytes of output per call; stream_decode stops a
        // decoder that makes no progress.
        mszip_decompressor decompressor;
        const auto r = crate::test::stream_decode(decompressor, data, crate::test::fixed_chunks(data.size(), 2), {16});
        REQUIRE_MESSAGE(r.finished, r.describe());
        CHECK(r.consumed == data.size());
        CHECK(std::string(r.output.begin(), r.output.end()) == "Hello");
    }
}

TEST_CASE("MSZIP preserves symbols and dynamic repeats at every split") {
    mszip_decompressor decoder;
    crate::test::check_splits(decoder, byte_vector{'C','K',1,3,0,0xfc,0xff,'H','i','!'}, {'H','i','!'});
    // Independent raw DEFLATE streams produced by zlib at level 6.
    const byte_vector fixed{'C','K',0xf3,0xc8,0x54,0x04,0x00};
    crate::test::check_splits(decoder, fixed, {'H','i','!'});
    const byte_vector dynamic{'C','K',0xed,0xc4,0x39,0x01,0x00,0x00,0x08,0x04,0xa0,0xac,
        0xe7,0xd3,0xbf,0x82,0x29,0xdc,0x60,0x20,0xd5,0xb3,0x91,0x24,0x49,0x92,0x24,0x49,0x92,0xf4,0xd9,0x01};
    byte_vector expected;
    for (int i = 0; i < 1000; ++i) expected.insert(expected.end(), {'a','b','c','d','e'});
    crate::test::check_splits(decoder, dynamic, expected);
}

namespace {

// Builds MSZIP frames whose contents are known exactly: stored blocks, and fixed-Huffman
// blocks holding literals and matches that may reach into earlier frames.
struct frame_writer {
    byte_vector bytes{'C', 'K'};
    u32 bits = 0;
    unsigned count = 0;

    void put(u32 value, unsigned n) {
        for (unsigned i = 0; i < n; ++i) {
            bits |= ((value >> i) & 1u) << count;
            if (++count == 8) {
                bytes.push_back(static_cast<byte>(bits));
                bits = count = 0;
            }
        }
    }
    // Huffman codes are sent most significant bit first.
    void code(u32 value, unsigned n) {
        for (unsigned i = n; i-- > 0;) put((value >> i) & 1u, 1);
    }
    void symbol(unsigned s) {
        if (s < 144) code(0x30 + s, 8);
        else if (s < 256) code(0x190 + s - 144, 9);
        else if (s < 280) code(s - 256, 7);
        else code(0xC0 + s - 280, 8);
    }
    byte_vector finish() {
        if (count) bytes.push_back(static_cast<byte>(bits));
        return bytes;
    }
};

constexpr std::array<u16, 29> LENGTH_BASE = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                             35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr std::array<u8, 29> LENGTH_EXTRA = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                             3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr std::array<u16, 30> DISTANCE_BASE = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193,
                                               257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145,
                                               8193, 12289, 16385, 24577};
constexpr std::array<u8, 30> DISTANCE_EXTRA = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                               7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

template <size_t N>
size_t code_index(const std::array<u16, N>& base, unsigned value) {
    size_t i = N - 1;
    while (base[i] > value) --i;
    return i;
}

byte_vector stored_frame(byte_span data) {
    const auto n = static_cast<u16>(data.size());
    byte_vector frame{'C', 'K', 0x01, static_cast<byte>(n), static_cast<byte>(n >> 8),
                      static_cast<byte>(~n), static_cast<byte>(~n >> 8)};
    frame.insert(frame.end(), data.begin(), data.end());
    return frame;
}

// One token: a literal when distance is zero, otherwise a match.
struct token {
    unsigned value;
    unsigned distance = 0;
};

byte_vector fixed_frame(const std::vector<token>& tokens) {
    frame_writer w;
    w.put(1, 1); // final block
    w.put(1, 2); // fixed Huffman codes
    for (const auto& t : tokens) {
        if (!t.distance) {
            w.symbol(t.value);
            continue;
        }
        const auto l = code_index(LENGTH_BASE, t.value);
        w.symbol(static_cast<unsigned>(257 + l));
        w.put(t.value - LENGTH_BASE[l], LENGTH_EXTRA[l]);
        const auto d = code_index(DISTANCE_BASE, t.distance);
        w.code(static_cast<u32>(d), 5);
        w.put(t.distance - DISTANCE_BASE[d], DISTANCE_EXTRA[d]);
    }
    w.symbol(256);
    return w.finish();
}

// Apply tokens to the output so far, as a DEFLATE decoder with full history would.
// libmspack's MSZIP window: each frame writes it from position 0, and a match reads it by
// position, so before a frame lie the bytes earlier frames left at each position.
struct mszip_window {
    byte_vector bytes = byte_vector(32768);

    void store(byte_span data) { std::copy(data.begin(), data.end(), bytes.begin()); }

    byte_vector frame(const std::vector<token>& tokens) {
        byte_vector out;
        for (const auto& t : tokens) {
            if (!t.distance) {
                out.push_back(static_cast<byte>(t.value));
                continue;
            }
            for (unsigned i = 0; i < t.value; ++i) {
                const size_t p = out.size();
                out.push_back(t.distance <= p ? out[p - t.distance] : bytes[bytes.size() + p - t.distance]);
            }
        }
        store(out);
        return out;
    }
};

byte_vector pattern(size_t start, size_t length) {
    byte_vector v(length);
    for (size_t i = 0; i < length; ++i) v[i] = static_cast<byte>((start + i) * 7 + (start + i) / 251);
    return v;
}

// Decode a frame sequence, each frame split at `split` and written through `out` bytes at a time.
// Frames after the first follow next_frame().
result_t<byte_vector> decode_frames(mszip_decompressor& decoder, const std::vector<byte_vector>& frames,
                                    size_t split, size_t out, size_t chunk = SIZE_MAX) {
    byte_vector result;
    for (size_t f = 0; f < frames.size(); ++f) {
        if (f) decoder.next_frame();
        auto run = crate::test::trace_split(decoder, frames[f], split, chunk, out);
        if (!run) return crate::make_unexpected(run.error());
        REQUIRE(run->consumed == frames[f].size());
        result.insert(result.end(), run->output.begin(), run->output.end());
    }
    return result;
}

// CFDATA payloads of the first folder of a single-folder cabinet without reserved fields.
std::vector<byte_vector> cab_frames(const std::filesystem::path& path) {
    const auto cab = ::test::read_file(path);
    size_t pos = read_u32_le(&cab[36]);
    const unsigned blocks = read_u16_le(&cab[40]);
    std::vector<byte_vector> frames;
    for (unsigned b = 0; b < blocks; ++b) {
        const size_t size = read_u16_le(&cab[pos + 4]);
        frames.emplace_back(cab.begin() + static_cast<std::ptrdiff_t>(pos + 8),
                            cab.begin() + static_cast<std::ptrdiff_t>(pos + 8 + size));
        pos += 8 + size;
    }
    return frames;
}

byte_vector cab_expected() {
    byte_vector block(32768);
    const char* digits = "0123456789ABCDEF";
    for (size_t i = 0; i < block.size(); ++i) block[i] = static_cast<byte>(digits[i % 16]);
    byte_vector file = block;
    file.insert(file.end(), block.end() - 400, block.end());
    return file;
}

} // namespace

TEST_CASE("MSZIP frames end exactly and reject incomplete or invalid data") {
    auto inflate_frame = [](const char* name) {
        byte_vector frame{'C', 'K'};
        const auto raw = ::test::read_file(::test::testdata_dir() / "inflate" / name);
        frame.insert(frame.end(), raw.begin(), raw.end());
        return frame;
    };
    std::vector<std::pair<std::string, byte_vector>> frames;
    frames.emplace_back("64.raw", inflate_frame("64.raw"));
    frames.emplace_back("stored", stored_frame(pattern(0, 300)));
    frames.emplace_back("fixed", fixed_frame({{'a'}, {'b'}, {200, 2}, {'c'}}));

    for (const auto& [name, frame] : frames) {
        CAPTURE(name);
        mszip_decompressor decoder;
        byte_vector expected(200000);
        auto whole = decoder.decompress(frame, expected);
        REQUIRE(whole);
        expected.resize(*whole);

        // A following frame is left unread, whatever the split.
        byte_vector followed = frame;
        const auto next = stored_frame(pattern(9, 5));
        followed.insert(followed.end(), next.begin(), next.end());
        crate::test::check_splits(decoder, followed, expected, next.size());

        // Calls after the end read nothing more until the next frame is accepted.
        decoder.reset();
        std::vector<byte> out(expected.size() + 16);
        auto first = decoder.decompress_some(followed, out, true);
        REQUIRE(first);
        CHECK(first->finished());
        CHECK(first->bytes_read == frame.size());
        auto again = decoder.decompress_some(byte_span(followed).subspan(frame.size()), out, true);
        REQUIRE(again);
        CHECK(again->finished());
        CHECK(again->bytes_read == 0);
        CHECK(again->bytes_written == 0);

        // Every strict prefix is incomplete: more input is requested, and at the end it is truncated.
        for (size_t length = 0; length < frame.size(); ++length) {
            CAPTURE(length);
            const auto prefix = byte_span(frame).first(length);
            decoder.reset();
            auto open = decoder.decompress_some(prefix, out, false);
            REQUIRE(open);
            CHECK(open->status == decode_status::needs_more_input);
            CHECK(open->bytes_read <= length);
            decoder.reset();
            auto closed = decoder.decompress_some(prefix, out, true);
            ::test::check_error(closed, error_code::InputBufferUnderflow);
            CHECK(std::string(closed.error().message()) == "Unexpected end of MSZIP data");
        }
    }

    struct bad_case {
        const char* name;
        byte_vector frame;
        error_code code;
    };
    // A frame holds at most 32 KiB; 6000.raw is a valid DEFLATE stream of 144000 bytes.
    const auto oversized = inflate_frame("6000.raw");
    // 'abc', then a match of length 3 with the reserved distance code 30.
    const byte_vector distance_30{'C', 'K', 0x4B, 0x4C, 0x4A, 0x06, 0x3E, 0x00};
    const std::vector<bad_case> bad = {
        {"frame over 32 KiB", oversized, error_code::CorruptData},
        {"distance code 30", distance_30, error_code::InvalidMatchDistance},
        {"first signature byte", {'X', 'K', 0x01, 0x00, 0x00, 0xFF, 0xFF}, error_code::InvalidSignature},
        {"second signature byte", {'C', 'X', 0x01, 0x00, 0x00, 0xFF, 0xFF}, error_code::InvalidSignature},
        {"stored length complement", {'C', 'K', 0x01, 0x02, 0x00, 0xFD, 0xFE, 'h', 'i'}, error_code::CorruptData},
        {"reserved block type", {'C', 'K', 0x07, 0x00}, error_code::InvalidBlockType},
    };
    for (const auto& b : bad) {
        const std::string name = b.name;
        CAPTURE(name);
        const size_t step = b.frame.size() > 64 ? 97 : 1;
        for (size_t split = 1; split <= b.frame.size(); split += step) {
            CAPTURE(split);
            mszip_decompressor decoder;
            std::array<byte, 1> out{};
            // The first `split` bytes, then the rest, each resumed where the decoder stopped.
            size_t read = 0;
            result_t<stream_result> r = stream_result::need_input(0, 0);
            for (size_t calls = 0; r && !r->finished() && calls < 1000000; ++calls) {
                const size_t end = read < split ? split : b.frame.size();
                r = decoder.decompress_some(byte_span(b.frame).subspan(read, end - read), out, end == b.frame.size());
                if (r) read += r->bytes_read;
            }
            ::test::check_error(r, b.code);
        }
    }
}

TEST_CASE("MSZIP frames of one folder share history across the window boundary") {
    // A frame reaches back the full 32 KiB. After a full frame that is the last 32 KiB of
    // output; after short frames, as in libmspack, each window position holds what the
    // last frame to reach it left there.
    struct sequence {
        const char* name;
        std::vector<size_t> stored;
        std::vector<token> tokens;
        bool needs_history;
    };
    const std::vector<sequence> sequences = {
        {"full frame", {32768}, {{258, 32768}, {'x'}, {258, 1000}}, true},
        {"exact boundary", {1000, 31768}, {{258, 32768}, {'x'}, {258, 1000}}, true},
        {"boundary inside a frame", {1000, 32000}, {{258, 32768}, {100, 32768}, {3, 1}}, true},
        {"within the frame", {40}, {{'z'}, {258, 1}, {30, 40}}, false},
    };
    for (const auto& seq : sequences) {
        const std::string name = seq.name;
        CAPTURE(name);
        byte_vector history;
        mszip_window window;
        std::vector<byte_vector> frames;
        for (size_t length : seq.stored) {
            const auto data = pattern(history.size(), length);
            history.insert(history.end(), data.begin(), data.end());
            window.store(data);
            frames.push_back(stored_frame(data));
        }
        const auto tail = window.frame(seq.tokens);
        history.insert(history.end(), tail.begin(), tail.end());
        frames.push_back(fixed_frame(seq.tokens));

        mszip_decompressor decoder;
        for (size_t out : {1u, 7u, 65536u}) {
            for (size_t split : {1u, 2u, 3u, 5u, 64u, 100000u}) {
                CAPTURE(out);
                CAPTURE(split);
                decoder.reset();
                auto decoded = decode_frames(decoder, frames, split, out);
                REQUIRE(decoded);
                REQUIRE(*decoded == history);
            }
        }

        // Without the earlier frames a dependent frame reaches before the data, as it does
        // after a full reset forgets them.
        decoder.reset();
        auto alone = decode_frames(decoder, {frames.back()}, 100000, 65536);
        decoder.reset();
        REQUIRE(decode_frames(decoder, {frames.front()}, 100000, 65536));
        decoder.reset();
        auto after_reset = decode_frames(decoder, {frames.back()}, 100000, 65536);
        for (const auto* decoded : {&alone, &after_reset}) {
            if (seq.needs_history) {
                ::test::check_error(*decoded, error_code::CorruptData);
            } else {
                REQUIRE(*decoded);
                CHECK(**decoded == tail);
            }
        }
    }
}

TEST_CASE("MSZIP cabinet frames decode with and without a preset dictionary") {
    const auto expected = cab_expected();
    const auto dir = ::test::cab_dir() / "mszip";
    for (const char* name : {"one-block.cab", "two-block-independent.cab", "two-block-dependent.cab"}) {
        CAPTURE(std::string(name));
        const auto frames = cab_frames(dir / name);
        const auto size = frames.size() == 1 ? size_t{32768} : expected.size();
        mszip_decompressor decoder;
        for (size_t out : {1u, 65536u}) {
            for (size_t split : {1u, 2u, 3u, 9u, 100000u}) {
                CAPTURE(out);
                CAPTURE(split);
                decoder.reset();
                auto decoded = decode_frames(decoder, frames, split, out);
                REQUIRE(decoded);
                CHECK(*decoded == byte_vector(expected.begin(), expected.begin() + static_cast<std::ptrdiff_t>(size)));
            }
        }
        // Every frame fills or ends near the 32 KiB limit; its end arrives a byte at a time.
        decoder.reset();
        auto trickled = decode_frames(decoder, frames, 1, 65536, 1);
        REQUIRE(trickled);
        CHECK(*trickled == byte_vector(expected.begin(), expected.begin() + static_cast<std::ptrdiff_t>(size)));
        if (frames.size() == 2) {
            // The dependent second frame needs the first one's history.
            decoder.reset();
            auto alone = decode_frames(decoder, {frames[1]}, 100000, 65536);
            if (std::string_view(name) == "two-block-dependent.cab") {
                ::test::check_error(alone, error_code::CorruptData);
            } else {
                REQUIRE(alone);
                CHECK(*alone == byte_vector(expected.end() - 400, expected.end()));
            }
        }
    }
}

TEST_CASE("MSZIP frames reach back no further than the output before them") {
    // Distances up to the output so far decode; one byte further fails, as in zlib, in the
    // first frame and in later ones. After a short frame the window still holds zeros past
    // its end, as in libmspack, so a copy from the start of the next frame reads them.
    struct sequence {
        const char* name;
        std::vector<size_t> stored;
        std::vector<token> tokens;
        bool reaches_before;
    };
    const std::vector<sequence> sequences = {
        {"first frame, own output", {}, {{'a'}, {'b'}, {3, 2}}, false},
        {"first frame, one byte before", {}, {{'a'}, {'b'}, {3, 3}}, true},
        {"second frame, the first frame's start", {1000}, {{3, 1000}}, false},
        {"second frame, one byte before", {1000}, {{3, 1001}}, true},
        {"third frame, the start of the data", {1000, 500}, {{'x'}, {258, 1501}}, false},
        {"third frame, one byte before", {1000, 500}, {{'x'}, {258, 1502}}, true},
        {"after a full frame, the full window", {32768}, {{258, 32768}}, false},
    };
    for (const auto& seq : sequences) {
        const std::string name = seq.name;
        CAPTURE(name);
        byte_vector history;
        mszip_window window;
        std::vector<byte_vector> frames;
        for (size_t length : seq.stored) {
            const auto data = pattern(history.size(), length);
            history.insert(history.end(), data.begin(), data.end());
            window.store(data);
            frames.push_back(stored_frame(data));
        }
        frames.push_back(fixed_frame(seq.tokens));
        mszip_decompressor decoder;
        for (size_t out : {1u, 65536u}) {
            for (size_t split : {1u, 2u, 3u, 100000u}) {
                CAPTURE(out);
                CAPTURE(split);
                decoder.reset();
                auto decoded = decode_frames(decoder, frames, split, out, 1);
                if (seq.reaches_before) {
                    ::test::check_error(decoded, error_code::CorruptData,
                                        "DEFLATE match distance reaches before the data");
                    continue;
                }
                REQUIRE(decoded);
                auto expected = history;
                const auto tail = mszip_window(window).frame(seq.tokens);
                expected.insert(expected.end(), tail.begin(), tail.end());
                CHECK(*decoded == expected);
            }
        }
    }
}
