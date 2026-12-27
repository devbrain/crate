#include <doctest/doctest.h>
#include <crate/compression/szdd.hh>
#include <crate/compression/lzss.hh>
#include <crate/compression/kwaj.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include "check_error.hh"
#include <array>
#include <memory>
#include <vector>
#include <random>
#include <string>
#include <utility>

using namespace crate;
using namespace crate::test;

// Helper to decompress SZDD data
static result_t<byte_vector> decompress_szdd(byte_span data) {
    auto header = szdd_decompressor::parse_header(data);
    if (!header) return crate::make_unexpected(header.error());

    byte_vector output(header->uncompressed_size);
    szdd_decompressor decompressor;
    auto result = decompressor.decompress(data, output);
    if (!result) return crate::make_unexpected(result.error());

    output.resize(*result);
    return output;
}

TEST_SUITE("SzddDecompressor") {
    TEST_CASE("Parse SZDD header - standard") {
        std::array<u8, 14> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33,  // Signature
            'A',  // Compression method
            'E',  // Missing character
            0x00, 0x10, 0x00, 0x00  // Uncompressed size (4096)
        };

        auto header = szdd_decompressor::parse_header(data);
        REQUIRE(header.has_value());
        CHECK(header->comp_method == 'A');
        CHECK(header->missing_char == 'E');
        CHECK(header->uncompressed_size == 4096);
        CHECK_FALSE(header->is_qbasic);
    }

    TEST_CASE("Parse SZDD header - QBasic variant without padding") {
        // The QBasic 4.5 header is 11 bytes. Appending FF 51 stores the single literal 'Q'.
        const byte_vector header{0x53, 0x5A, 0x20, 0x88, 0xF0, 0x27, 0x33, 0x01, 0x00, 0x00, 0x00};
        const byte_vector file = [&] {
            auto bytes = header;
            bytes.insert(bytes.end(), {0xFF, 0x51});
            return bytes;
        }();
        for (const auto* data : {&header, &file}) {
            CAPTURE(data->size());
            auto parsed = szdd_decompressor::parse_header(*data);
            REQUIRE(parsed.has_value());
            CHECK(parsed->is_qbasic);
            CHECK(parsed->comp_method == 'A');
            CHECK(parsed->missing_char == '\0');
            CHECK(parsed->uncompressed_size == 1);
        }
        for (size_t split = 1; split < file.size(); ++split) {
            CAPTURE(split);
            szdd_decompressor decoder;
            CHECK(decompress_chunked(decoder, file, split, 1) == byte_vector{'Q'});
        }
        // A bare header is a valid header but an empty payload.
        szdd_decompressor bare;
        CHECK(decompress_chunked(bare, header, 4, 1).empty());
    }

    TEST_CASE("SZDD headers: every prefix, signature byte and method") {
        const byte_vector standard{'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33, 'A', 'X', 0x01, 0x00, 0x00, 0x00};
        const byte_vector qbasic{'S', 'Z', ' ', 0x88, 0xF0, 0x27, 0x33, 0x01, 0x00, 0x00, 0x00};
        for (const auto* header : {&standard, &qbasic}) {
            CAPTURE(header->size());
            const bool is_qbasic = header == &qbasic;
            const size_t signature = is_qbasic ? 7 : 8;
            byte_vector file = *header;
            file.insert(file.end(), {0xFF, 'Z'});

            for (size_t n = 0; n < header->size(); ++n) {
                CAPTURE(n);
                ::test::check_error(szdd_decompressor::parse_header(byte_span(*header).first(n)),
                                    error_code::TruncatedArchive);
                szdd_decompressor decoder;
                byte_vector out(4);
                auto step = decoder.decompress_some(byte_span(*header).first(n), out, false);
                REQUIRE(step.has_value());
                CHECK(step->status == decode_status::needs_more_input);
                CHECK(step->bytes_read == n);
                decoder.reset();
                ::test::check_error(decoder.decompress_some(byte_span(*header).first(n), out, true),
                                    error_code::TruncatedArchive);
            }
            for (size_t split = 1; split <= header->size(); ++split) {
                CAPTURE(split);
                szdd_decompressor decoder;
                byte_vector out(4);
                auto first = decoder.decompress_some(byte_span(file).first(split), out, false);
                REQUIRE(first.has_value());
                CHECK(first->bytes_read == split);
                CHECK(first->bytes_written == 0);
                auto rest = decoder.decompress_some(byte_span(file).subspan(split), out, true);
                REQUIRE(rest.has_value());
                CHECK(rest->finished());
                CHECK(rest->bytes_read == file.size() - split);
                CHECK(rest->bytes_written == 1);
                CHECK(out[0] == 'Z');
            }
            for (size_t i = 0; i < signature; ++i) {
                CAPTURE(i);
                byte_vector bad = file;
                bad[i] ^= 0xFF;
                ::test::check_error(szdd_decompressor::parse_header(bad), error_code::InvalidSignature);
                szdd_decompressor decoder;
                byte_vector out(4);
                ::test::check_error(decoder.decompress_some(bad, out, true), error_code::InvalidSignature);
            }
            auto parsed = szdd_decompressor::parse_header(file);
            REQUIRE(parsed.has_value());
            CHECK(parsed->is_qbasic == is_qbasic);
            CHECK(parsed->missing_char == (is_qbasic ? '\0' : 'X'));
            CHECK(parsed->uncompressed_size == 1);
        }
        byte_vector method_b = standard;
        method_b[8] = 'B';
        ::test::check_error(szdd_decompressor::parse_header(method_b), error_code::UnsupportedCompression);
        szdd_decompressor decoder;
        byte_vector out(4);
        ::test::check_error(decoder.decompress_some(method_b, out, true), error_code::UnsupportedCompression);

        // Incomplete payloads end early instead of failing: a control byte without its literal.
        byte_vector truncated = standard;
        truncated.push_back(0xFF);
        decoder.reset();
        CHECK(decompress_chunked(decoder, truncated, 1, 4).empty());
    }

    TEST_CASE("Invalid signature") {
        std::array<u8, 14> data = {
            'N', 'O', 'P', 'E', 0x88, 0xF0, 0x27, 0x33,
            'A', 'E', 0x00, 0x10, 0x00, 0x00
        };

        auto header = szdd_decompressor::parse_header(data);
        ::test::check_error(header, error_code::InvalidSignature);
    }

    TEST_CASE("Unsupported compression method") {
        std::array<u8, 14> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33,
            'B',  // Unsupported method (not 'A')
            'E',
            0x00, 0x10, 0x00, 0x00
        };

        auto header = szdd_decompressor::parse_header(data);
        ::test::check_error(header, error_code::UnsupportedCompression);
    }

    TEST_CASE("Recover filename") {
        CHECK(szdd_decompressor::recover_filename("SETUP.EX_", 'E') == "SETUP.EXE");
        CHECK(szdd_decompressor::recover_filename("README.TX_", 'T') == "README.TXT");
        CHECK(szdd_decompressor::recover_filename("FOO.DL_", 'L') == "FOO.DLL");
        CHECK(szdd_decompressor::recover_filename("BAR.SY_", 'S') == "BAR.SYS");
    }

    TEST_CASE("Recover filename - no underscore") {
        CHECK(szdd_decompressor::recover_filename("NOUNDER.TXT", 'X') == "NOUNDER.TXT");
    }

    TEST_CASE("Recover filename - null missing char") {
        CHECK(szdd_decompressor::recover_filename("FILE.EX_", '\0') == "FILE.EX_");
    }

    TEST_CASE("Decompress simple SZDD data - all literals") {
        // Create SZDD with simple compressed content
        // Control byte 0xFF = all 8 bits are literals
        std::vector<u8> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33,
            'A', '_',
            0x08, 0x00, 0x00, 0x00,  // Uncompressed size = 8
            0xFF,  // Control byte: all 8 are literals
            'H', 'e', 'l', 'l', 'o', '!', '!', '!'
        };

        auto result = decompress_szdd(data);
        REQUIRE(result.has_value());
        CHECK(result->size() == 8);

        std::string text(result->begin(), result->begin() + 5);
        CHECK(text == "Hello");
    }

    TEST_CASE("Truncated header") {
        std::array<u8, 8> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33
        };

        auto header = szdd_decompressor::parse_header(data);
        ::test::check_error(header, error_code::TruncatedArchive, "Incomplete SZDD header");
    }

    TEST_CASE("No data after header") {
        std::array<u8, 14> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33,
            'A', '_',
            0x10, 0x00, 0x00, 0x00  // Expects 16 bytes but none follow
        };

        auto result = decompress_szdd(data);
        // Should succeed but with 0 bytes extracted
        REQUIRE(result.has_value());
        CHECK(result->size() == 0);
    }
}

TEST_SUITE("SzddLzssStreaming") {

    TEST_CASE("Systematic streaming - simple literals") {
        auto [compressed, expected] = generate_lzss_literals("Hello, World!");

        streaming_test_config config;
        config.name = "Simple literals";
        config.compressed = compressed;
        config.expected = expected;

        run_streaming_tests(config, []() {
            return std::make_unique<szdd_lzss_decompressor>();
        });
    }

    TEST_CASE("Systematic streaming - longer text") {
        std::string text;
        for (int i = 0; i < 100; i++) {
            text += static_cast<char>('A' + (i % 26));
        }
        auto [compressed, expected] = generate_lzss_literals(text);

        streaming_test_config config;
        config.name = "100 character text";
        config.compressed = compressed;
        config.expected = expected;

        run_streaming_tests(config, []() {
            return std::make_unique<szdd_lzss_decompressor>();
        });
    }

    TEST_CASE("Systematic streaming - with matches") {
        // 1 literal block (8 bytes) + 1 match block (8 matches * 3 bytes = 24 bytes)
        auto [compressed, expected] = generate_lzss_with_matches(1, 1);

        streaming_test_config config;
        config.name = "1 literal block + 1 match block";
        config.compressed = compressed;
        config.expected = expected;

        run_streaming_tests(config, []() {
            return std::make_unique<szdd_lzss_decompressor>();
        });
    }

    TEST_CASE("Systematic streaming - large data with matches") {
        // 2 literal blocks (16 bytes) + 3 match blocks (72 bytes)
        auto [compressed, expected] = generate_lzss_with_matches(2, 3);

        streaming_test_config config;
        config.name = "2 literal blocks + 3 match blocks";
        config.compressed = compressed;
        config.expected = expected;
        config.random_trials = 20;

        run_streaming_tests(config, []() {
            return std::make_unique<szdd_lzss_decompressor>();
        });
    }

    TEST_CASE("Streaming - output buffer constraints") {
        auto [compressed, expected] = generate_lzss_literals("ABCDEFGHIJKLMNOP");

        streaming_test_config config;
        config.name = "Output buffer constraints";
        config.compressed = compressed;
        config.expected = expected;
        config.output_buffer_sizes = {1, 2, 3, 4, 5, 8, 16};

        run_streaming_tests(config, []() {
            return std::make_unique<szdd_lzss_decompressor>();
        });
    }

    TEST_CASE("Streaming - empty input") {
        szdd_lzss_decompressor decompressor;
        byte_vector output(16);

        // Empty input, not finished
        auto result1 = decompressor.decompress_some({}, output, false);
        REQUIRE(result1.has_value());
        CHECK(result1->bytes_read == 0);
        CHECK(result1->bytes_written == 0);
        CHECK_FALSE(result1->finished());

        // Empty input, finished
        auto result2 = decompressor.decompress_some({}, output, true);
        REQUIRE(result2.has_value());
        CHECK(result2->bytes_read == 0);
        CHECK(result2->bytes_written == 0);
        CHECK(result2->finished());
    }

    TEST_CASE("Streaming - manual multi-call verification") {
        // Manual test to verify state preservation across calls
        std::vector<u8> compressed = {
            0xFF, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'
        };

        szdd_lzss_decompressor decompressor;

        // Feed 1 byte at a time
        byte_vector output(16);
        size_t out_pos = 0;

        for (size_t i = 0; i < compressed.size(); i++) {
            bool is_last = (i == compressed.size() - 1);
            byte_span in_chunk{compressed.data() + i, 1};
            mutable_byte_span out_chunk{output.data() + out_pos, output.size() - out_pos};

            auto result = decompressor.decompress_some(in_chunk, out_chunk, is_last);
            REQUIRE(result.has_value());
            out_pos += result->bytes_written;

            if (result->finished()) break;
        }

        output.resize(out_pos);
        std::string text(output.begin(), output.end());
        CHECK(text == "ABCDEFGH");
    }
}

TEST_SUITE("SzddFullStreaming") {
    // Helper to create standard SZDD data with given LZSS content
    static std::vector<u8> make_szdd_data(const std::vector<u8>& lzss_content, u32 uncompressed_size) {
        std::vector<u8> data = {
            'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33,  // Signature
            'A',  // Compression method
            '_',  // Missing character
            static_cast<u8>(uncompressed_size & 0xFF),
            static_cast<u8>((uncompressed_size >> 8) & 0xFF),
            static_cast<u8>((uncompressed_size >> 16) & 0xFF),
            static_cast<u8>((uncompressed_size >> 24) & 0xFF)
        };
        data.insert(data.end(), lzss_content.begin(), lzss_content.end());
        return data;
    }

    // Helper to create QBasic SZDD data
    static std::vector<u8> make_qbasic_szdd_data(const std::vector<u8>& lzss_content, u32 uncompressed_size) {
        std::vector<u8> data = {
            'S', 'Z', ' ', 0x88, 0xF0, 0x27, 0x33,  // QBasic signature (7 bytes)
            static_cast<u8>(uncompressed_size & 0xFF),
            static_cast<u8>((uncompressed_size >> 8) & 0xFF),
            static_cast<u8>((uncompressed_size >> 16) & 0xFF),
            static_cast<u8>((uncompressed_size >> 24) & 0xFF)
        };
        data.insert(data.end(), lzss_content.begin(), lzss_content.end());
        return data;
    }

    TEST_CASE("decompress_stream helper") {
        auto [lzss_content, expected] = generate_lzss_literals("Stream SZDD");
        auto data = make_szdd_data(lzss_content, static_cast<u32>(expected.size()));

        memory_input_stream input(byte_span{data});
        vector_output_stream output;
        szdd_decompressor decompressor;

        auto result = decompressor.decompress_stream(input, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        CHECK(output.data() == expected);
    }

    TEST_CASE("Standard and QBasic headers resume across chunk boundaries") {
        auto check = [](const byte_vector& data, const byte_vector& expected, std::initializer_list<size_t> steps) {
            szdd_decompressor decoder;
            for (auto step : steps) {
                CAPTURE(step);
                decoder.reset();
                CHECK(decompress_chunked(decoder, data, step, 16) == expected);
            }
        };
        SUBCASE("Standard") {
            check(make_szdd_data({0xff, 'A','B','C','D','E','F','G','H'}, 8),
                  {'A','B','C','D','E','F','G','H'}, {1, 2, 3, 5, 7, 10, 14, 15, 20});
        }
        SUBCASE("QBasic") {
            check(make_qbasic_szdd_data({0xff, 'Q','B','A','S','I','C','!','!'}, 8),
                  {'Q','B','A','S','I','C','!','!'}, {1, 2, 3, 5, 7, 11, 12, 15});
        }
    }

    TEST_CASE("Full streaming - header split across multiple calls") {
        // Test header buffering when header is split across calls
        std::vector<u8> lzss_content = {0xFF, 'T', 'E', 'S', 'T', '!', '!', '!', '!'};
        auto data = make_szdd_data(lzss_content, 8);
        std::vector<u8> expected = {'T', 'E', 'S', 'T', '!', '!', '!', '!'};

        szdd_decompressor dec;
        byte_vector output(expected.size() + 16);
        size_t out_pos = 0;

        // Feed 1 byte at a time
        for (size_t i = 0; i < data.size(); i++) {
            bool is_last = (i == data.size() - 1);
            byte_span in_chunk{data.data() + i, 1};
            mutable_byte_span out_chunk{output.data() + out_pos, output.size() - out_pos};

            auto result = dec.decompress_some(in_chunk, out_chunk, is_last);
            REQUIRE(result.has_value());
            CHECK(result->bytes_read == 1);
            out_pos += result->bytes_written;

            if (result->finished()) break;
        }

        output.resize(out_pos);
        CHECK(output == expected);
    }

    // The standard 14-byte header and the 11-byte QBasic header, with no padding before
    // the LZSS data in either.
    struct szdd_layout {
        const char* name;
        std::vector<u8> (*make)(const std::vector<u8>&, u32);
    };
    const szdd_layout layouts[] = {{"standard", make_szdd_data}, {"QBasic", make_qbasic_szdd_data}};

    // Runs one schedule, requiring the decoder to finish having read all of `data`.
    static void check_schedule(decompressor& dec, const std::vector<u8>& data, const std::vector<u8>& expected,
                               const chunk_schedule& schedule, size_t capacity) {
        const auto problem = stream_failure(stream_decode(dec, data, schedule, {capacity}), data.size(), expected);
        CHECK_MESSAGE(problem.empty(), schedule.name << ": " << problem);
    }

    TEST_CASE("Full streaming - larger data through full pipeline") {
        std::string text;
        for (int i = 0; i < 100; i++) {
            text += static_cast<char>('A' + (i % 26));
        }
        auto [lzss_content, expected] = generate_lzss_literals(text);
        for (const auto& layout : layouts) {
            CAPTURE(std::string(layout.name));
            const auto data = layout.make(lzss_content, static_cast<u32>(expected.size()));
            for (size_t chunk_size : std::initializer_list<size_t>{1, 2, 3, 5, 7, 11, 13, 17, 32, 64}) {
                szdd_decompressor dec;
                check_schedule(dec, data, expected, fixed_chunks(chunk_size), expected.size() + 128);
            }
            // Short outputs into exactly the expected size, reusing one decoder.
            szdd_decompressor reused;
            for (auto [input, output] : {std::pair<size_t, size_t>{1, 1}, {7, 3}, {data.size(), 1}, {5, 99}}) {
                reused.reset();
                check_schedule(reused, data, expected, fixed_chunks(input, output), expected.size());
            }
        }
    }

    TEST_CASE("Full streaming - truncated header detection") {
        // Incomplete standard header
        std::vector<u8> data = {'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33};

        szdd_decompressor dec;
        byte_vector output(16);

        auto result = dec.decompress_some(data, output, true);
        ::test::check_error(result, error_code::TruncatedArchive);
    }

    TEST_CASE("Full streaming - invalid signature detection") {
        std::vector<u8> data = {
            'N', 'O', 'P', 'E', 0x88, 0xF0, 0x27, 0x33,
            'A', '_', 0x08, 0x00, 0x00, 0x00
        };

        szdd_decompressor dec;
        byte_vector output(16);

        auto result = dec.decompress_some(data, output, true);
        ::test::check_error(result, error_code::InvalidSignature);
    }

    TEST_CASE("Full streaming - random chunk sizes") {
        std::string text = "The quick brown fox jumps over the lazy dog";
        auto [lzss_content, expected] = generate_lzss_literals(text);
        for (const auto& layout : layouts) {
            CAPTURE(std::string(layout.name));
            const auto data = layout.make(lzss_content, static_cast<u32>(expected.size()));
            // One sequence of sizes from 1 to 10 across the trials, as before.
            auto rng = std::make_shared<std::mt19937>(12345);
            for (int trial = 0; trial < 20; trial++) {
                szdd_decompressor dec;
                check_schedule(dec, data, expected, uniform_chunks(rng, 10, trial), expected.size() + 64);
            }
        }
    }

    TEST_CASE("Full streaming - reset and reuse") {
        std::vector<u8> lzss_content = {0xFF, 'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};
        auto data = make_szdd_data(lzss_content, 8);
        std::vector<u8> expected = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H'};

        szdd_decompressor dec;

        // First decompression
        byte_vector output1(expected.size() + 16);
        auto result1 = dec.decompress(data, output1);
        REQUIRE(result1.has_value());
        output1.resize(*result1);
        CHECK(output1 == expected);

        // Reset and decompress again
        dec.reset();
        byte_vector output2(expected.size() + 16);
        auto result2 = dec.decompress(data, output2);
        REQUIRE(result2.has_value());
        output2.resize(*result2);
        CHECK(output2 == expected);
    }
}

namespace {
    // Independent SZDD LZSS reference: 4096-byte window filled with spaces, writes start at
    // 4080, control bits are read least significant first and a truncated token ends output.
    byte_vector reference_lzss(byte_span in) {
        std::array<u8, 4096> window;
        window.fill(' ');
        unsigned pos = 4096 - 16;
        byte_vector out;
        size_t i = 0;
        while (i < in.size()) {
            const u8 control = in[i++];
            for (int bit = 0; bit < 8 && i < in.size(); ++bit) {
                if ((control >> bit) & 1) {
                    out.push_back(window[pos++ & 4095] = in[i++]);
                    continue;
                }
                if (i + 1 >= in.size()) return out;
                unsigned from = in[i] | ((in[i + 1] & 0xF0u) << 4);
                const unsigned length = (in[i + 1] & 0x0Fu) + 3;
                i += 2;
                for (unsigned k = 0; k < length; ++k) out.push_back(window[pos++ & 4095] = window[from++ & 4095]);
            }
        }
        return out;
    }

    struct lzss_vector {
        const char* name;
        byte_vector data;
    };

    std::vector<lzss_vector> lzss_vectors() {
        // Matches name window offsets: 4080 is the first written byte, 4064 is initial space.
        return {
            {"literal only", {0xFF, 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 0x03, 'i', 'j'}},
            {"alternating", {0x55, 'a', 0xF0, 0xF0, 'b', 0xF1, 0xF2, 'c', 0xF0, 0xF3, 'd', 0xF4, 0xF1}},
            {"overlapping match", {0x01, 'x', 0xF0, 0xFF, 0x01, 'y', 0xF0, 0xF5}},
            {"initial spaces", {0x00, 0xE0, 0xF0}},
            {"exact eight tokens", {0xAA, 0xF0, 0xF0, 'a', 0xF1, 0xF1, 'b', 0xF2, 0xF2, 'c', 0xF3, 0xF3, 'd'}},
            {"final partial group", {0xF7, 'a', 'b', 'c', 0xF0, 0xF2}},
            {"truncated match", {0xFD, 'a', 0xF0}},
        };
    }
}

TEST_CASE("SZDD LZSS control groups decode identically through SZDD and KWAJ") {
    for (const auto& vector : lzss_vectors()) {
        const std::string name = vector.name;
        CAPTURE(name);
        const auto expected = reference_lzss(vector.data);
        REQUIRE_FALSE(expected.empty());
        szdd_lzss_decompressor lzss;
        CHECK(decompress_chunked(lzss, vector.data, vector.data.size(), 1) == expected);
        check_splits(lzss, vector.data, expected);

        byte_vector szdd{'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33, 'A', 'X'};
        szdd.insert(szdd.end(), {static_cast<u8>(expected.size()), 0, 0, 0});
        szdd.insert(szdd.end(), vector.data.begin(), vector.data.end());
        szdd_decompressor szdd_decoder;
        INFO("SZDD wrapper");
        check_splits(szdd_decoder, szdd, expected);

        byte_vector kwaj{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, 2, 0, 14, 0, 0, 0};
        kwaj.insert(kwaj.end(), vector.data.begin(), vector.data.end());
        kwaj_decompressor kwaj_decoder;
        INFO("KWAJ wrapper");
        check_splits(kwaj_decoder, kwaj, expected);
    }
}

TEST_CASE("SZDD LZSS follows its ring through wraps on random streams at any split") {
    // Random bytes are valid streams: half the tokens are matches. A random source names
    // the ring position the next byte overwrites (4096 bytes back) once in 4096 matches,
    // so one match in eight is aimed there. Returns how many were.
    auto aim_at_write_position = [](byte_vector& data) {
        size_t matches = 0;
        size_t aimed = 0;
        unsigned pos = szdd_lzss_decompressor::INITIAL_POS;
        size_t i = 0;
        while (i < data.size()) {
            const u8 control = data[i++];
            for (int bit = 0; bit < 8 && i < data.size(); ++bit) {
                if ((control >> bit) & 1) {
                    ++pos;
                    ++i;
                    continue;
                }
                if (i + 1 >= data.size()) return aimed;
                if (matches++ % 8 == 0) {
                    data[i] = static_cast<u8>(pos & 0xFF);
                    data[i + 1] = static_cast<u8>((data[i + 1] & 0x0F) | ((pos >> 4) & 0xF0));
                    ++aimed;
                }
                pos += (data[i + 1] & 0x0Fu) + 3;
                i += 2;
            }
        }
        return aimed;
    };
    std::mt19937 rng(20261222);
    for (size_t size : {size_t{1}, size_t{2}, size_t{17}, size_t{300}, size_t{9000}}) {
        CAPTURE(size);
        byte_vector data(size);
        for (auto& value : data) value = static_cast<u8>(rng());
        const size_t aimed = aim_at_write_position(data);
        CHECK((size < 17 || aimed > 0));
        const auto expected = reference_lzss(data);
        szdd_lzss_decompressor lzss;
        for (auto [in, out] : {std::pair{size, size_t{1} << 20}, {size_t{1}, size_t{3}}, {size_t{7}, size_t{1}}}) {
            CAPTURE(in);
            CAPTURE(out);
            lzss.reset();
            CHECK(decompress_chunked(lzss, data, in, out) == expected);
        }
    }
}
