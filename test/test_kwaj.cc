#include <doctest/doctest.h>
#include <crate/compression/kwaj.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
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
        CHECK_FALSE(header.has_value());
        CHECK(header.error().code() == error_code::InvalidSignature);
    }

    TEST_CASE("Invalid signature - second part") {
        std::array<u8, 14> data = {
            'K', 'W', 'A', 'J',
            0x00, 0x00, 0x00, 0x00,  // Wrong second signature
            0x00, 0x00, 0x0E, 0x00, 0x00, 0x00
        };

        auto header = kwaj_decompressor::parse_header(data);
        CHECK_FALSE(header.has_value());
        CHECK(header.error().code() == error_code::InvalidSignature);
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
        CHECK_FALSE(header.has_value());
        CHECK(header.error().code() == error_code::TruncatedArchive);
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
        CHECK_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::TruncatedArchive);
    }
}

// Helper to load a KWAJ file
static result_t<byte_vector> load_kwaj_file(const std::filesystem::path& path) {
    auto file = file_input_stream::open(path);
    if (!file) return crate::make_unexpected(file.error());

    auto size = file->size();
    if (!size) return crate::make_unexpected(size.error());

    byte_vector data(*size);
    auto read = file->read(data);
    if (!read) return crate::make_unexpected(read.error());

    return data;
}

TEST_CASE("KWAJ filename and extension lengths") {
    const std::string digits = "12345678";
    auto load = [](const std::string& name) {
        auto data = load_kwaj_file(::test::testdata_dir() / "kwaj" / name);
        REQUIRE(data);
        return data;
    };
    for (size_t x = 0; x <= 9; ++x) {
        for (size_t y = 0; y <= 4; ++y) {
            const auto name = "f" + std::to_string(x) + std::to_string(y) + ".kwj";
            CAPTURE(name);
            auto data = load(name);
            auto header = kwaj_decompressor::parse_header(*data);
            if (x == 9 || y == 4) {
                CHECK_FALSE(header);
                continue;
            }
            REQUIRE(header);
            CHECK(header->filename == digits.substr(0, x));
            CHECK(header->extension == digits.substr(0, y));
            CHECK(decompress_kwaj(*data));
        }
    }
    auto malformed = load("cve-2018-14681.kwj");
    CHECK_FALSE(kwaj_decompressor::parse_header(*malformed));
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
