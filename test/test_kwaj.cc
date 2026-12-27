#include <doctest/doctest.h>
#include <crate/compression/kwaj.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include "check_error.hh"
#include "fixture_io.hh"
#include <algorithm>
#include <array>
#include <vector>

using namespace crate;

// Helper to decompress KWAJ data
static result_t<byte_vector> decompress_kwaj(byte_span data) {
    auto header = kwaj_decompressor::parse_header(data);
    if (!header) return crate::make_unexpected(header.error());

    // Estimate output size - use decompressed_len if available, otherwise use a reasonable default
    size_t output_size = header->decompressed_len > 0 ? header->decompressed_len : data.size() * 10;
    if (output_size == 0) output_size = data.size();

    byte_vector output(output_size);
    kwaj_decompressor decompressor;
    auto result = decompressor.decompress(data, output);
    if (!result) return crate::make_unexpected(result.error());

    output.resize(*result);
    return output;
}

static void append_u16_le(std::vector<u8>& data, u16 value) {
    data.push_back(static_cast<u8>(value & 0xFF));
    data.push_back(static_cast<u8>((value >> 8) & 0xFF));
}

static void append_u32_le(std::vector<u8>& data, u32 value) {
    data.push_back(static_cast<u8>(value & 0xFF));
    data.push_back(static_cast<u8>((value >> 8) & 0xFF));
    data.push_back(static_cast<u8>((value >> 16) & 0xFF));
    data.push_back(static_cast<u8>((value >> 24) & 0xFF));
}

static std::vector<u8> make_kwaj_data(
    kwaj::method method,
    const std::vector<u8>& payload,
    u32 decompressed_len
) {
    std::vector<u8> data = {
        'K', 'W', 'A', 'J',
        0x88, 0xF0, 0x27, 0x33
    };

    u16 flags = 0;
    u16 data_offset = 14;
    if (decompressed_len > 0) {
        flags |= kwaj::HAS_DECOMPRESSED_LEN;
        data_offset += 4;
    }

    append_u16_le(data, static_cast<u16>(method));
    append_u16_le(data, data_offset);
    append_u16_le(data, flags);

    if (flags & kwaj::HAS_DECOMPRESSED_LEN) {
        append_u32_le(data, decompressed_len);
    }

    data.insert(data.end(), payload.begin(), payload.end());
    return data;
}

TEST_SUITE("KwajDecompressor - Basic") {
    TEST_CASE("Parse KWAJ header - basic") {
        std::array<u8, 14> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33,
            0x00, 0x00,  // Method: none
            0x0E, 0x00,  // Data offset: 14
            0x00, 0x00   // Flags: none
        };

        auto header = kwaj_decompressor::parse_header(data);
        REQUIRE(header.has_value());
        CHECK(header->comp_method == 0);
        CHECK(header->data_offset == 14);
        CHECK(header->flags == 0);
    }

    TEST_CASE("Parse KWAJ header with flags") {
        std::vector<u8> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33,
            0x00, 0x00,  // Method: none
            0x1B, 0x00,  // Data offset: 27 (14 base + 4 uncomp + 4 decomp + 5 filename with null)
            0x0D, 0x00,  // Flags: HAS_UNCOMPRESSED_LEN | HAS_DECOMPRESSED_LEN | HAS_FILENAME
            // Uncompressed len (4 bytes)
            0x00, 0x10, 0x00, 0x00,  // 4096
            // Decompressed len (4 bytes)
            0x00, 0x10, 0x00, 0x00,  // 4096
            // Filename (null-terminated string)
            'T', 'E', 'S', 'T', 0x00
        };

        auto header = kwaj_decompressor::parse_header(data);
        REQUIRE(header.has_value());
        CHECK(header->comp_method == 0);
        CHECK(header->uncompressed_len == 4096);
        CHECK(header->decompressed_len == 4096);
        CHECK(header->filename == "TEST");
    }

    TEST_CASE("Invalid signature - first part") {
        std::array<u8, 14> data = {
            'N', 'O', 'P', 'E',
            0x88, 0xF0, 0x27, 0x33,
            0x00, 0x00, 0x0E, 0x00, 0x00, 0x00
        };

        auto header = kwaj_decompressor::parse_header(data);
        ::test::check_error(header, error_code::InvalidSignature);
    }

    TEST_CASE("Invalid signature - second part") {
        std::array<u8, 14> data = {
            'K', 'W', 'A', 'J',
            0x00, 0x00, 0x00, 0x00,  // Wrong second signature
            0x00, 0x00, 0x0E, 0x00, 0x00, 0x00
        };

        auto header = kwaj_decompressor::parse_header(data);
        ::test::check_error(header, error_code::InvalidSignature);
    }

    TEST_CASE("Extract uncompressed KWAJ") {
        std::vector<u8> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33,
            0x00, 0x00,  // Method: none
            0x0E, 0x00,  // Data offset
            0x00, 0x00,  // Flags
            'T', 'E', 'S', 'T'  // Uncompressed data
        };

        auto result = decompress_kwaj(data);
        REQUIRE(result.has_value());
        CHECK(result->size() == 4);

        std::string text(result->begin(), result->end());
        CHECK(text == "TEST");
    }

    TEST_CASE("Extract XOR-compressed KWAJ") {
        std::vector<u8> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33,
            0x01, 0x00,  // Method: XOR with 0xFF
            0x0E, 0x00,  // Data offset
            0x00, 0x00,  // Flags
            static_cast<u8>('T' ^ 0xFF),
            static_cast<u8>('E' ^ 0xFF),
            static_cast<u8>('S' ^ 0xFF),
            static_cast<u8>('T' ^ 0xFF)
        };

        auto result = decompress_kwaj(data);
        REQUIRE(result.has_value());
        CHECK(result->size() == 4);

        std::string text(result->begin(), result->end());
        CHECK(text == "TEST");
    }

    TEST_CASE("Truncated header") {
        std::array<u8, 8> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33
        };

        auto header = kwaj_decompressor::parse_header(data);
        ::test::check_error(header, error_code::TruncatedArchive, "KWAJ header is cut short");
    }

    TEST_CASE("Data offset past end") {
        std::vector<u8> data = {
            'K', 'W', 'A', 'J',
            0x88, 0xF0, 0x27, 0x33,
            0x00, 0x00,
            0xFF, 0x00,  // Data offset: 255 (past end)
            0x00, 0x00
        };

        auto result = decompress_kwaj(data);
        ::test::check_error(result, error_code::TruncatedArchive, "KWAJ input ends before its data offset");
    }
}

// libmspack's make.pl writes fXY.kwj with an X-character filename and Y-character extension
// (NUL-terminated below 9 and 4 characters), a data offset field of 14 + X + Y and one FF byte.
TEST_CASE("KWAJ filename and extension lengths agree in parsing and decoding") {
    const std::string digits = "12345678";
    size_t valid = 0, invalid = 0;
    for (size_t x = 0; x <= 9; ++x) {
        for (size_t y = 0; y <= 4; ++y) {
            const auto name = "f" + std::to_string(x) + std::to_string(y) + ".kwj";
            CAPTURE(name);
            const auto data = ::test::read_file(::test::testdata_dir() / "kwaj" / name);
            const size_t offset = 14 + x + y;
            REQUIRE(data.size() > offset);
            const byte_vector payload(data.begin() + static_cast<std::ptrdiff_t>(offset), data.end());
            const bool accepted = x < 9 && y < 4;
            (accepted ? valid : invalid)++;

            auto header = kwaj_decompressor::parse_header(data);
            byte_vector direct(payload.size() + 8);
            kwaj_decompressor one_shot;
            auto decoded = one_shot.decompress(data, direct);
            if (!accepted) {
                ::test::check_error(header, error_code::InvalidHeader);
                ::test::check_error(decoded, error_code::InvalidHeader);
            } else {
                REQUIRE(header);
                CHECK(header->filename == digits.substr(0, x));
                CHECK(header->extension == digits.substr(0, y));
                CHECK(header->data_offset == offset);
                REQUIRE(decoded);
                direct.resize(*decoded);
                CHECK(direct == payload);
            }
            for (size_t split = 1; split <= data.size(); ++split) {
                CAPTURE(split);
                for (bool tiny : {false, true}) {
                    kwaj_decompressor fresh;
                    auto result = crate::test::trace_split(fresh, data, split, tiny ? 1 : data.size(), tiny ? 1 : 64);
                    if (accepted) {
                        REQUIRE(result);
                        CHECK(result->output == payload);
                    } else {
                        ::test::check_error(result, error_code::InvalidHeader);
                    }
                }
            }
        }
    }
    CHECK(valid == 36);
    CHECK(invalid == 14);
    const auto malformed = ::test::read_file(::test::testdata_dir() / "kwaj" / "cve-2018-14681.kwj");
    CHECK_FALSE(kwaj_decompressor::parse_header(malformed));
    kwaj_decompressor fresh;
    CHECK_FALSE(crate::test::trace_split(fresh, malformed, malformed.size(), 1, 64));
}

namespace {
    // A method 4 payload: each CK frame after its u16 length, then an optional zero length.
    byte_vector mszip_blocks(std::initializer_list<byte_vector> frames, bool terminated = true) {
        byte_vector payload;
        for (const auto& frame : frames) {
            payload.push_back(static_cast<u8>(frame.size()));
            payload.push_back(static_cast<u8>(frame.size() >> 8));
            payload.insert(payload.end(), frame.begin(), frame.end());
        }
        if (terminated) payload.insert(payload.end(), {0, 0});
        return payload;
    }

    // A stored final block holding "hi".
    const byte_vector HI_FRAME = {'C', 'K', 0x01, 0x02, 0x00, 0xFD, 0xFF, 'h', 'i'};

    byte_vector kwaj_bytes(u8 variant, u16 method, u16 offset, u16 flags, std::initializer_list<u8> rest) {
        byte_vector data{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, variant};
        for (u16 v : {method, offset, flags}) {
            data.push_back(static_cast<u8>(v));
            data.push_back(static_cast<u8>(v >> 8));
        }
        data.insert(data.end(), rest);
        return data;
    }
}

TEST_CASE("KWAJ short offsets, optional fields and input accounting") {
    struct row {
        const char* name;
        byte_vector data;
        std::string filename, extension;
        u32 expected_total;
    };
    const std::vector<row> rows = {
        {"variant 33", kwaj_bytes(0x33, 0, 14, 0, {'A', 'B', 'C'}), "", "", 0},
        {"variant D1", kwaj_bytes(0xD1, 0, 14, 0, {'A', 'B', 'C'}), "", "", 0},
        {"length fields", kwaj_bytes(0x33, 0, 26, 7, {3, 0, 0, 0, 9, 9, 9, 9, 3, 0, 0, 0, 'X', 'Y', 'Z'}), "", "", 3},
        {"uncompressed length only", kwaj_bytes(0x33, 0, 18, 1, {2, 0, 0, 0, 'X', 'Y'}), "", "", 2},
        // A payload offset inside the 14-byte prefix re-emits prefix bytes already read.
        {"offset 12", kwaj_bytes(0x33, 0, 12, 0, {'A', 'B'}), "", "", 0},
        {"offset 0", kwaj_bytes(0x33, 0, 0, 0, {'A'}), "", "", 0},
        {"offset 17", kwaj_bytes(0x33, 0, 17, 0, {'-', '-', '-', 'A'}), "", "", 0},
        {"filename and extension", kwaj_bytes(0x33, 0, 20, 0x18, {'A', 'B', 0, 'X', 'Y', 0, 'Q'}), "AB", "XY", 0},
        {"eight and three", kwaj_bytes(0x33, 0, 27, 0x18, {'R', 'E', 'A', 'D', 'M', 'E', '_', '1', 0, 'T', 'X', 'T', 0,
                                                          'h', 'i'}), "README_1", "TXT", 0},
        {"extension only", kwaj_bytes(0xD1, 0, 18, 0x10, {'T', 'X', 'T', 0, 'Q'}), "", "TXT", 0},
        {"empty strings", kwaj_bytes(0x33, 0, 16, 0x18, {0, 0, 'Q'}), "", "", 0},
        // The fXY fixtures place the payload offset inside the strings, after which the
        // payload starts regardless of where validation stopped.
        {"offset inside extension", kwaj_bytes(0x33, 0, 18, 0x18, {'A', 'B', 0, 'X', 'Y', 0, 'Q'}), "AB", "XY", 0},
        {"filename at offset", kwaj_bytes(0x33, 0, 14, 8, {'N', 0, 'Q'}), "N", "", 0},
        {"XOR below prefix", kwaj_bytes(0x33, 1, 13, 0, {0xBE}), "", "", 0},
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        auto header = kwaj_decompressor::parse_header(r.data);
        REQUIRE(header);
        CHECK(header->filename == r.filename);
        CHECK(header->extension == r.extension);
        byte_vector payload(r.data.begin() + header->data_offset, r.data.end());
        if (header->comp_method == kwaj::XOR_FF) {
            for (auto& b : payload) b = static_cast<u8>(b ^ 0xFF);
        }
        kwaj_decompressor decoder;
        crate::test::check_every_split(decoder, r.data, payload, {.progress_total = r.expected_total});
        // Every prefix shorter than validation or the payload offset is incomplete, not invalid.
        size_t validated = 0;
        while (!kwaj_decompressor::parse_header(byte_span(r.data).first(validated))) ++validated;
        const size_t needed = std::max<size_t>(validated, header->data_offset);
        for (size_t n = 0; n < needed; ++n) {
            CAPTURE(n);
            decoder.reset();
            byte_vector sink(4);
            auto step = decoder.decompress_some(byte_span(r.data).first(n), sink, false);
            REQUIRE(step);
            CHECK(step->status == decode_status::needs_more_input);
            CHECK(step->bytes_written == 0);
            decoder.reset();
            auto cut = decoder.decompress_some(byte_span(r.data).first(n), sink, true);
            ::test::check_error(cut, error_code::TruncatedArchive);
            CHECK(std::string(cut.error().message()) ==
                  (n < validated ? "KWAJ header is cut short" : "KWAJ input ends before its data offset"));
        }
    }
    ::test::check_error(kwaj_decompressor::parse_header(kwaj_bytes(0x34, 0, 14, 0, {})), error_code::InvalidSignature);
    ::test::check_error(kwaj_decompressor::parse_header(kwaj_bytes(0x33, 0, 18, 4, {1, 0})), error_code::TruncatedArchive,
                        "KWAJ header is cut short");
    kwaj_decompressor decoder;
    byte_vector sink(4);
    ::test::check_error(decoder.decompress_some(kwaj_bytes(0x34, 0, 14, 0, {}), sink, true), error_code::InvalidSignature);

    // Strings without a terminator in range are invalid in both APIs.
    const std::string long_name = "KWAJ filename exceeds 8 characters";
    const std::string long_extension = "KWAJ extension exceeds 3 characters";
    for (const auto& [bad, too_long] :
         {std::pair{kwaj_bytes(0x33, 0, 30, 0x08, {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'I', 0, 'Q'}), long_name},
          std::pair{kwaj_bytes(0x33, 0, 30, 0x18, {'A', 0, 'T', 'X', 'T', 'S', 0, 'Q'}), long_extension},
          std::pair{kwaj_bytes(0x33, 0, 30, 0x10, {'T', 'X', 'T', 'S', 0, 'Q'}), long_extension}}) {
        ::test::check_error(kwaj_decompressor::parse_header(bad), error_code::InvalidHeader, too_long);
        for (size_t split = 1; split <= bad.size(); ++split) {
            CAPTURE(split);
            ::test::check_error(crate::test::trace_member(decoder, bad, split, 1, 1), error_code::InvalidHeader, too_long);
        }
    }

    // A header without payload bytes is truncated, whether or not the header arrived in
    // an earlier call and whether the data offset is the end of the file or lies past it.
    // MSZIP input ends at its first block boundary instead, as in libmspack, giving an
    // empty file.
    for (const auto& [method, offset] : {std::pair<u16, u16>{kwaj::NONE, 14}, {kwaj::XOR_FF, 14}, {kwaj::SZDD, 14},
                                         {kwaj::LZH, 14}, {kwaj::MSZIP, 14}, {kwaj::NONE, 20}, {kwaj::MSZIP, 20}}) {
        CAPTURE(method);
        CAPTURE(offset);
        const auto bare = kwaj_bytes(0x33, method, offset, 0, {});
        auto check_end = [&](const result_t<stream_result>& result, size_t read) {
            if (method != kwaj::MSZIP) {
                ::test::check_error(result, error_code::TruncatedArchive);
                CHECK(std::string(result.error().message()) ==
                      (offset == 14 ? "KWAJ file ends after its header, before any data"
                                    : "KWAJ input ends before its data offset"));
                return;
            }
            REQUIRE(result);
            CHECK(result->finished());
            CHECK(result->bytes_read == read);
            CHECK(result->bytes_written == 0);
        };
        decoder.reset();
        check_end(decoder.decompress_some(bare, sink, true), bare.size());
        decoder.reset();
        auto header_only = decoder.decompress_some(bare, sink, false);
        REQUIRE(header_only);
        CHECK(header_only->status == decode_status::needs_more_input);
        CHECK(header_only->bytes_read == bare.size());
        check_end(decoder.decompress_some({}, sink, true), 0);
    }
}

TEST_CASE("KWAJ inner codecs receive buffered payload bytes exactly once") {
    // With a filename and a payload offset of 14, validation reads the payload while looking
    // for the filename terminator, so these bytes reach the codec from the header buffer.
    struct row {
        const char* name;
        u16 method;
        byte_vector payload;
        byte_vector expected;
    };
    const std::vector<row> rows = {
        {"SZDD", kwaj::SZDD, {0xFF, 'A', 0, 'B', 'C', 'D', 'E', 'F', 'G'}, {'A', 0, 'B', 'C', 'D', 'E', 'F', 'G'}},
        {"LZH", kwaj::LZH, crate::test::make_kwaj_lzss_literals(byte_vector(8, 0)), byte_vector(8, 0)},
        {"MSZIP", kwaj::MSZIP, mszip_blocks({HI_FRAME}), {'h', 'i'}},
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        byte_vector data = kwaj_bytes(0x33, r.method, 14, kwaj::HAS_FILENAME, {});
        data.insert(data.end(), r.payload.begin(), r.payload.end());
        auto header = kwaj_decompressor::parse_header(data);
        REQUIRE(header);
        REQUIRE_FALSE(header->filename.empty());
        kwaj_decompressor decoder;
        crate::test::check_every_split(decoder, data, r.expected, {.prefix_start = 15, .every_prefix_split = true});
    }
}

TEST_CASE("KWAJ MSZIP payloads report frame errors at every split") {
    struct row {
        const char* name;
        byte_vector payload;
        error_code code;
    };
    const std::vector<row> rows = {
        {"block length cut after one byte", {0x09}, error_code::InputBufferUnderflow},
        {"signature cut after C", mszip_blocks({{'C'}}, false), error_code::InputBufferUnderflow},
        {"wrong second signature byte", mszip_blocks({{'C', 'X', 0x01, 0x00, 0x00, 0xFF, 0xFF}}),
         error_code::InvalidSignature},
        {"frame without its final block", mszip_blocks({{'C', 'K', 0x00, 0x01, 0x00, 0xFE, 0xFF, 'h'}}, false),
         error_code::InputBufferUnderflow},
        {"reserved block type", mszip_blocks({{'C', 'K', 0x07, 0x00}}), error_code::InvalidBlockType},
        {"second frame cut inside its length", {0x09, 0x00, 'C', 'K', 0x01, 0x02, 0x00, 0xFD, 0xFF, 'h', 'i', 0x05},
         error_code::InputBufferUnderflow},
        // A CK frame without its block length reads "CK" as the length.
        {"frame without its block length", HI_FRAME, error_code::InvalidSignature},
    };
    kwaj_decompressor decoder;
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        byte_vector data = kwaj_bytes(0x33, kwaj::MSZIP, 14, 0, {});
        data.insert(data.end(), r.payload.begin(), r.payload.end());
        for (size_t split = 1; split <= data.size(); ++split) {
            CAPTURE(split);
            ::test::check_error(crate::test::trace_member(decoder, data, split, 1, 1), r.code);
            ::test::check_error(crate::test::trace_member(decoder, data, split, data.size(), 64), r.code);
        }
    }
    // The decoder recovers after reset.
    byte_vector good = kwaj_bytes(0x33, kwaj::MSZIP, 14, 0, {});
    const auto blocks = mszip_blocks({HI_FRAME});
    good.insert(good.end(), blocks.begin(), blocks.end());
    auto trace = crate::test::trace_member(decoder, good, 3, 1, 1);
    REQUIRE(trace);
    CHECK(trace->output == byte_vector{'h', 'i'});
}

TEST_CASE("KWAJ MSZIP payloads are length-prefixed frames sharing history") {
    // A stored "abc" frame, then a fixed-Huffman frame copying three bytes. As in
    // libmspack, a frame reads the window by position: 3 back from the start of the second
    // frame lies past the short first frame, where the window still holds zeros. The
    // outputs are those of libmspack 0.11.
    const byte_vector abc{'C', 'K', 0x01, 0x03, 0x00, 0xFC, 0xFF, 'a', 'b', 'c'};
    const byte_vector near{'C', 'K', 0x03, 0x22, 0x00};
    struct row {
        const char* name;
        byte_vector payload;
        size_t unread;
        byte_vector expected;
    };
    const std::vector<row> rows = {
        {"terminated", mszip_blocks({abc, HI_FRAME}), 0, {'a', 'b', 'c', 'h', 'i'}},
        {"ending with the input", mszip_blocks({abc, HI_FRAME}, false), 0, {'a', 'b', 'c', 'h', 'i'}},
        {"copying past a short frame", mszip_blocks({abc, near}), 0, {'a', 'b', 'c', 0, 0, 0}},
        {"data after the terminator", [&] {
             auto payload = mszip_blocks({HI_FRAME});
             payload.insert(payload.end(), {0x09, 0x00, 'C', 'K'});
             return payload;
         }(), 4, {'h', 'i'}},
        {"only a terminator", {0, 0}, 0, {}},
        // libmspack pads the end of input with zeros, completing a zero low byte.
        {"terminator cut after one byte", [&] {
             auto payload = mszip_blocks({abc, HI_FRAME}, false);
             payload.push_back(0);
             return payload;
         }(), 0, {'a', 'b', 'c', 'h', 'i'}},
    };
    kwaj_decompressor decoder;
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        byte_vector data = kwaj_bytes(0xD1, kwaj::MSZIP, 14, 0, {});
        data.insert(data.end(), r.payload.begin(), r.payload.end());
        crate::test::check_every_split(decoder, data, r.expected, {.unread = r.unread});
    }
}

TEST_CASE("KWAJ MSZIP frames reach back into earlier frames but not before the data") {
    // A frame copying three bytes from 32768 back: after a full stored frame that is the
    // start of its output; after three bytes it lies before the data, which fails as in
    // zlib. libmspack 0.11 copies from its window there instead.
    const byte_vector far{'C', 'K', 0x03, 0xDE, 0xFF, 0x0F, 0x00};
    byte_vector text(32768);
    for (size_t i = 0; i < text.size(); ++i) text[i] = static_cast<u8>(i * 7 + i / 251);
    byte_vector full{'C', 'K', 0x01, 0x00, 0x80, 0xFF, 0x7F};
    full.insert(full.end(), text.begin(), text.end());
    const byte_vector abc{'C', 'K', 0x01, 0x03, 0x00, 0xFC, 0xFF, 'a', 'b', 'c'};
    kwaj_decompressor decoder;

    byte_vector data = kwaj_bytes(0xD1, kwaj::MSZIP, 14, 0, {});
    const auto payload = mszip_blocks({full, far});
    data.insert(data.end(), payload.begin(), payload.end());
    byte_vector expected = text;
    expected.insert(expected.end(), text.begin(), text.begin() + 3);
    for (size_t split : {size_t{1}, size_t{15}, size_t{20}, data.size() - 9, data.size()}) {
        for (size_t out : {1u, 64u}) {
            CAPTURE(split);
            CAPTURE(out);
            auto trace = crate::test::trace_member(decoder, data, split, out == 1 ? 1 : data.size(), out);
            REQUIRE(trace);
            CHECK(trace->output == expected);
            CHECK(trace->consumed == data.size());
        }
    }

    byte_vector short_data = kwaj_bytes(0xD1, kwaj::MSZIP, 14, 0, {});
    const auto short_payload = mszip_blocks({abc, far});
    short_data.insert(short_data.end(), short_payload.begin(), short_payload.end());
    for (size_t split = 1; split <= short_data.size(); ++split) {
        for (size_t out : {1u, 64u}) {
            CAPTURE(split);
            CAPTURE(out);
            auto trace = crate::test::trace_member(decoder, short_data, split, out == 1 ? 1 : short_data.size(), out);
            ::test::check_error(trace, error_code::CorruptData, "DEFLATE match distance reaches before the data");
        }
    }
}

TEST_SUITE("KwajDecompressor - Streaming") {
    TEST_CASE("Streaming uncompressed payload") {
        std::string text = "TEST";
        std::vector<u8> payload(text.begin(), text.end());
        auto data = make_kwaj_data(kwaj::NONE, payload, static_cast<u32>(payload.size()));

        crate::test::streaming_test_config config;
        config.name = "KWAJ none";
        config.compressed = data;
        config.expected = payload;
        config.output_buffer_sizes = {1, 2, 3};

        crate::test::run_streaming_tests(config, []() {
            return std::make_unique<kwaj_decompressor>();
        });
    }

    TEST_CASE("Streaming XOR payload") {
        std::string text = "KWAJ";
        std::vector<u8> payload;
        for (char ch : text) {
            payload.push_back(static_cast<u8>(ch ^ 0xFF));
        }
        auto data = make_kwaj_data(kwaj::XOR_FF, payload, static_cast<u32>(text.size()));

        crate::test::streaming_test_config config;
        config.name = "KWAJ xor";
        config.compressed = data;
        config.expected.assign(text.begin(), text.end());
        config.output_buffer_sizes = {1, 2, 4};

        crate::test::run_streaming_tests(config, []() {
            return std::make_unique<kwaj_decompressor>();
        });
    }

    TEST_CASE("Streaming SZDD payload") {
        std::string text = "Hello KWAJ SZDD";
        auto [lzss_payload, expected] = crate::test::generate_lzss_literals(text);
        auto data = make_kwaj_data(
            kwaj::SZDD,
            lzss_payload,
            static_cast<u32>(expected.size())
        );

        crate::test::streaming_test_config config;
        config.name = "KWAJ szdd";
        config.compressed = data;
        config.expected = expected;
        config.output_buffer_sizes = {1, 4, 7, 16};
        config.random_trials = 5;

        crate::test::run_streaming_tests(config, []() {
            return std::make_unique<kwaj_decompressor>();
        });
    }

    TEST_CASE("Streaming LZH payload") {
        std::vector <u8> expected = {'L', 'Z', 'H', 'S', 'T', 'R', 'M', '!'};
        auto lzss_payload = crate::test::make_kwaj_lzss_literals(expected);
        auto data = make_kwaj_data(
            kwaj::LZH,
            lzss_payload,
            static_cast<u32>(expected.size())
        );

        crate::test::streaming_test_config config;
        config.name = "KWAJ lzh";
        config.compressed = data;
        config.expected = expected;
        config.output_buffer_sizes = {1, 4, 9};
        config.random_trials = 5;

        crate::test::run_streaming_tests(config, []() {
            return std::make_unique<kwaj_decompressor>();
        });
    }

    TEST_CASE("decompress_stream helper") {
        std::string text = "STREAM";
        std::vector<u8> payload(text.begin(), text.end());
        auto data = make_kwaj_data(kwaj::NONE, payload, static_cast<u32>(payload.size()));

        memory_input_stream input(byte_span{data});
        vector_output_stream output;
        kwaj_decompressor decompressor;

        auto result = decompressor.decompress_stream(input, output);
        REQUIRE(result.has_value());
        CHECK(*result == payload.size());
        CHECK(output.data() == payload);
    }
}
