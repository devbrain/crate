#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <crate/core/system.hh>
#include <crate/core/types.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"

#include <algorithm>
#include <filesystem>
#include <cstring>
#include <vector>

using namespace crate;
using namespace crate::test;

namespace {

constexpr u8 CAB_SIGNATURE[] = {'M', 'S', 'C', 'F'};
constexpr size_t CAB_HEADER_SIZE = 36;
constexpr size_t CAB_FOLDER_SIZE = 8;
[[maybe_unused]] constexpr size_t CAB_FILE_HEADER_SIZE = 16;
constexpr size_t CAB_DATA_HEADER_SIZE = 8;

enum cab_flags : u16 {
    PREV_CABINET = 0x0001,
    NEXT_CABINET = 0x0002,
    RESERVE_PRESENT = 0x0004
};

struct cab_header {
    u32 files_offset = 0;
    u16 num_folders = 0;
    u16 num_files = 0;
    u16 flags = 0;
    u16 header_reserve_size = 0;
    u8 folder_reserve_size = 0;
    u8 data_reserve_size = 0;
};

struct cab_folder {
    u32 data_offset = 0;
    u16 num_blocks = 0;
    u16 comp_type = 0;
};

struct cab_data_block {
    byte_vector compressed;
    size_t uncompressed_size = 0;
};

struct cab_folder_payload {
    std::vector<cab_data_block> blocks;
    size_t total_uncompressed_size = 0;
};

bool skip_cab_string(byte_span data, size_t& offset) {
    while (offset < data.size() && data[offset] != 0) {
        offset++;
    }
    if (offset >= data.size()) {
        return false;
    }
    offset++;
    return true;
}

bool parse_cab_header(byte_span data, cab_header& header, size_t& folders_offset) {
    if (data.size() < CAB_HEADER_SIZE) {
        return false;
    }
    if (std::memcmp(data.data(), CAB_SIGNATURE, sizeof(CAB_SIGNATURE)) != 0) {
        return false;
    }

    const u8* p = data.data() + 8;
    p += 4; // cabinet size
    p += 4; // reserved
    header.files_offset = read_u32_le(p);
    p += 4;
    p += 4; // reserved
    p += 2; // version minor/major
    header.num_folders = read_u16_le(p);
    p += 2;
    header.num_files = read_u16_le(p);
    p += 2;
    header.flags = read_u16_le(p);
    p += 2;
    p += 4; // set_id + cabinet_index

    size_t offset = CAB_HEADER_SIZE;
    if (header.flags & RESERVE_PRESENT) {
        if (offset + 4 > data.size()) {
            return false;
        }
        header.header_reserve_size = read_u16_le(data.data() + offset);
        header.folder_reserve_size = data[offset + 2];
        header.data_reserve_size = data[offset + 3];
        offset += 4 + header.header_reserve_size;
        if (offset > data.size()) {
            return false;
        }
    }

    if (header.flags & PREV_CABINET) {
        if (!skip_cab_string(data, offset)) {
            return false;
        }
        if (!skip_cab_string(data, offset)) {
            return false;
        }
    }
    if (header.flags & NEXT_CABINET) {
        if (!skip_cab_string(data, offset)) {
            return false;
        }
        if (!skip_cab_string(data, offset)) {
            return false;
        }
    }

    folders_offset = offset;
    return true;
}

bool parse_cab_folders(
    byte_span data,
    const cab_header& header,
    size_t offset,
    std::vector<cab_folder>& folders
) {
    folders.clear();
    folders.reserve(header.num_folders);

    for (u16 i = 0; i < header.num_folders; i++) {
        if (offset + CAB_FOLDER_SIZE + header.folder_reserve_size > data.size()) {
            return false;
        }
        const u8* p = data.data() + offset;
        cab_folder folder;
        folder.data_offset = read_u32_le(p);
        p += 4;
        folder.num_blocks = read_u16_le(p);
        p += 2;
        folder.comp_type = read_u16_le(p);

        folders.push_back(folder);
        offset += CAB_FOLDER_SIZE + header.folder_reserve_size;
    }

    return true;
}

bool extract_folder_payload(
    byte_span data,
    const cab_header& header,
    const cab_folder& folder,
    cab_folder_payload& payload
) {
    payload.blocks.clear();
    payload.total_uncompressed_size = 0;

    size_t offset = folder.data_offset;
    for (u16 block = 0; block < folder.num_blocks; block++) {
        if (offset + CAB_DATA_HEADER_SIZE + header.data_reserve_size > data.size()) {
            return false;
        }

        const u8* p = data.data() + offset;
        p += 4; // checksum
        u16 compressed_size = read_u16_le(p);
        p += 2;
        u16 uncompressed_size = read_u16_le(p);

        offset += CAB_DATA_HEADER_SIZE + header.data_reserve_size;
        if (offset + compressed_size > data.size()) {
            return false;
        }

        cab_data_block blk;
        blk.compressed.assign(
            data.begin() + static_cast<std::ptrdiff_t>(offset),
            data.begin() + static_cast<std::ptrdiff_t>(offset + compressed_size)
        );
        blk.uncompressed_size = uncompressed_size;
        payload.blocks.push_back(std::move(blk));
        payload.total_uncompressed_size += uncompressed_size;
        offset += compressed_size;
    }

    return true;
}

const cab_folder* find_folder(const std::vector<cab_folder>& folders, CompressionType type) {
    for (const auto& folder : folders) {
        auto comp = static_cast<CompressionType>(folder.comp_type & 0x000F);
        if (comp == type) {
            return &folder;
        }
    }
    return nullptr;
}

unsigned cab_lzx_window_bits(u16 comp_type) {
    unsigned window_bits = lzx_window_bits(comp_type);
    if (window_bits < lzx::MIN_WINDOW_BITS || window_bits > lzx::MAX_WINDOW_BITS) {
        window_bits = lzx::MAX_WINDOW_BITS;
    }
    return window_bits;
}

unsigned cab_quantum_window_bits(u16 comp_type) {
    unsigned window_bits = (comp_type >> 8) & 0x1F;
    if (window_bits < quantum::MIN_WINDOW_BITS || window_bits > quantum::MAX_WINDOW_BITS) {
        window_bits = quantum::MAX_WINDOW_BITS;
    }
    return window_bits;
}

} // namespace

TEST_SUITE("LzxDecompressor - CAB Streaming") {
    TEST_CASE("LZX bounded streaming from CAB fixture") {
        auto path = ::test::mspack_test_dir() / "mszip_lzx_qtm.cab";
        auto cab_data = ::test::read_file(path);
        REQUIRE_MESSAGE(!cab_data.empty(), "Missing CAB fixture: " << path);

        cab_header header{};
        std::vector<cab_folder> folders;
        size_t folders_offset = 0;
        REQUIRE(parse_cab_header(cab_data, header, folders_offset));
        REQUIRE(parse_cab_folders(cab_data, header, folders_offset, folders));

        auto folder = find_folder(folders, CompressionType::LZX);
        REQUIRE(folder != nullptr);

        cab_folder_payload payload;
        REQUIRE(extract_folder_payload(cab_data, header, *folder, payload));
        REQUIRE(!payload.blocks.empty());

        unsigned window_bits = cab_lzx_window_bits(folder->comp_type);

        // One-shot decompression: decompress each block separately (like cab.cc does)
        byte_vector expected;
        expected.reserve(payload.total_uncompressed_size);
        {
            lzx_decompressor decompressor(window_bits);
            for (size_t i = 0; i < payload.blocks.size(); i++) {
                const auto& block = payload.blocks[i];
                byte_vector block_output(block.uncompressed_size);
                auto result = decompressor.decompress(block.compressed, block_output);
                REQUIRE(result.has_value());
                REQUIRE(*result == block.uncompressed_size);
                expected.insert(expected.end(), block_output.begin(),
                    block_output.begin() + static_cast<std::ptrdiff_t>(*result));
            }
        }
        REQUIRE(expected.size() == payload.total_uncompressed_size);

        REQUIRE(payload.blocks.size() == 1);
        const auto& compressed = payload.blocks.front().compressed;
        REQUIRE(compressed.size() == 114);
        const auto line = std::string(65, '-') + "\n";
        const auto text = line + "If you can read this, the LZX decompressor is working!\n" + line;
        REQUIRE(expected == byte_vector(text.begin(), text.end()));
        lzx_decompressor decoder(window_bits);
        check_splits(decoder, compressed, expected);
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        byte_vector buffer(expected.size());
        auto half = decoder.decompress_some(byte_span(compressed).first(1), buffer, false);
        REQUIRE(half.has_value());
        CHECK(half->bytes_read == 1);
        CHECK(half->status == decode_status::needs_more_input);
        auto retry = decoder.decompress_some({}, buffer, false);
        REQUIRE(retry.has_value());
        CHECK(retry->bytes_read == 0);
        CHECK(retry->status == decode_status::needs_more_input);
        auto truncated = decoder.decompress_some({}, buffer, true);
        REQUIRE_FALSE(truncated.has_value());
        CHECK(truncated.error().code() == error_code::InputBufferUnderflow);

        // Streaming decompression: decompress each block separately
        {
            byte_vector streaming_output;
            streaming_output.reserve(payload.total_uncompressed_size);
            lzx_decompressor decompressor(window_bits);
            for (const auto& block : payload.blocks) {
                memory_input_stream input(byte_span{block.compressed});
                vector_output_stream output;
                auto result = decompressor.decompress_stream(input, output, block.uncompressed_size);
                REQUIRE(result.has_value());
                CHECK(*result == block.uncompressed_size);
                streaming_output.insert(streaming_output.end(), output.data().begin(), output.data().end());
            }
            CHECK(streaming_output.size() == expected.size());
            CHECK(streaming_output == expected);
        }

    }
}

TEST_SUITE("QuantumDecompressor - CAB Streaming") {
    TEST_CASE("Quantum bounded streaming from CAB fixture") {
        auto path = ::test::mspack_test_dir() / "mszip_lzx_qtm.cab";
        auto cab_data = ::test::read_file(path);
        REQUIRE_MESSAGE(!cab_data.empty(), "Missing CAB fixture: " << path);

        cab_header header{};
        std::vector<cab_folder> folders;
        size_t folders_offset = 0;
        REQUIRE(parse_cab_header(cab_data, header, folders_offset));
        REQUIRE(parse_cab_folders(cab_data, header, folders_offset, folders));

        auto folder = find_folder(folders, CompressionType::Quantum);
        REQUIRE(folder != nullptr);

        cab_folder_payload payload;
        REQUIRE(extract_folder_payload(cab_data, header, *folder, payload));
        REQUIRE(!payload.blocks.empty());

        unsigned window_bits = cab_quantum_window_bits(folder->comp_type);

        // One-shot decompression: decompress each block separately (like cab.cc does)
        byte_vector expected;
        expected.reserve(payload.total_uncompressed_size);
        {
            quantum_decompressor decompressor(window_bits);
            for (const auto& block : payload.blocks) {
                byte_vector block_output(block.uncompressed_size);
                auto result = decompressor.decompress(block.compressed, block_output);
                REQUIRE(result.has_value());
                REQUIRE(*result == block.uncompressed_size);
                expected.insert(expected.end(), block_output.begin(),
                    block_output.begin() + static_cast<std::ptrdiff_t>(*result));
            }
        }
        REQUIRE(expected.size() == payload.total_uncompressed_size);

        // Streaming decompression: decompress each block separately
        {
            byte_vector streaming_output;
            streaming_output.reserve(payload.total_uncompressed_size);
            quantum_decompressor decompressor(window_bits);
            for (const auto& block : payload.blocks) {
                memory_input_stream input(byte_span{block.compressed});
                vector_output_stream output;
                auto result = decompressor.decompress_stream(input, output, block.uncompressed_size);
                REQUIRE(result.has_value());
                CHECK(*result == block.uncompressed_size);
                streaming_output.insert(streaming_output.end(), output.data().begin(), output.data().end());
            }
            CHECK(streaming_output.size() == expected.size());
            CHECK(streaming_output == expected);
        }

        REQUIRE(payload.blocks.size() == 1);
        quantum_decompressor decoder(window_bits);
        decoder.set_expected_output_size(expected.size());
        byte_vector output(expected.size());
        const auto retry = decoder.decompress_some({}, output, false);
        REQUIRE(retry.has_value());
        CHECK(retry->status == decode_status::needs_more_input);
        CHECK(retry->bytes_read == 0);
        // The bounded Quantum stream ends before eight trailing CAB bytes.
        REQUIRE(payload.blocks.front().compressed.size() == 48);
        check_splits(decoder, payload.blocks.front().compressed, expected, 8);
    }
}

TEST_CASE("Chunk harness stops on stalls and retries output") {
    struct probe final : decompressor {
        bool stall = true;
        void reset() override {}
        result_t<stream_result> decompress_some(byte_span input, mutable_byte_span out, bool) override {
            if (stall || input.empty()) return stream_result::need_input(0, 0);
            out[0] = input.front();
            return input.size() == 1 ? stream_result::done(1, 1) : stream_result::need_output(1, 1);
        }
    } decoder;
    const byte_vector input{1,2};
    CHECK_THROWS_AS(decompress_chunked(decoder, input, 2, 1), std::runtime_error);
    CHECK_THROWS_AS(decompress_chunked(decoder, input, 1, 1), std::runtime_error);
    decoder.stall = false;
    CHECK(decompress_chunked(decoder, input, 2, 1) == input);
}

TEST_CASE("Raw LZX blocks keep byte order, odd padding and frame boundaries") {
    auto raw = [](u32 length, bool first, u8 fill) {
        // Type 3 followed by a 24-bit length, MSB-first in little-endian words.
        const u32 bits = ((3u << 24) | length) << (first ? 4 : 5);
        byte_vector data{static_cast<u8>(bits >> 16), static_cast<u8>(bits >> 24),
                         static_cast<u8>(bits), static_cast<u8>(bits >> 8),
                         1,0,0,0, 2,0,0,0, 3,0,0,0};
        for (u32 i = 0; i < length; ++i) data.push_back(static_cast<u8>(fill + (i % 3)));
        if (length & 1) data.push_back(0);
        return data;
    };
    auto first = raw(3, true, 'a');
    auto second = raw(2, false, 'd');
    first.insert(first.end(), second.begin(), second.end());
    lzx_decompressor decoder(15);
    check_splits(decoder, first, {'a','b','c','d','e'});
    decoder.reset();
    decoder.set_expected_output_size(32768);
    auto frame = decompress_chunked(decoder, raw(32768, true, 'a'), 1, 1);
    REQUIRE(frame.size() == 32768);
    for (size_t i = 0; i < frame.size(); ++i) REQUIRE(frame[i] == 'a' + (i % 3));
    decoder.set_expected_output_size(2);
    CHECK(decompress_chunked(decoder, second, 1, 1) == byte_vector{'d','e'});
    decoder.reset_at_interval();
    decoder.set_expected_output_size(3);
    auto translated = raw(3, true, 'g');
    // E8 flag followed by a 32-bit size. The original zero header bit
    // becomes the last bit of that size.
    translated.insert(translated.begin(), {0, 0x80, 4, 0});
    CHECK(decompress_chunked(decoder, translated, 1, 1) == byte_vector{'g','h','i'});
    decoder.reset();
    CHECK_FALSE(decoder.decompress_some({}, {}, false));
    decoder.set_expected_output_size(3);
    CHECK(decompress_chunked(decoder, raw(3, true, 'j'), 1, 1) == byte_vector{'j','k','l'});
}

TEST_CASE("LZX short and extended matches share new and repeated offsets") {
    // Verbatim block in little-endian 16-bit words, MSB first.
    byte_vector input;
    u32 word = 0;
    unsigned bits = 0;
    auto put = [&](u32 value, unsigned width) {
        while (width) {
            word = (word << 1) | ((value >> --width) & 1);
            if (++bits == 16) {
                input.push_back(static_cast<byte>(word));
                input.push_back(static_cast<byte>(word >> 8));
                word = bits = 0;
            }
        }
    };
    const std::string expected = "ABCDCDCD" "DCDDCDDCD" "CDCDCDCDC";
    put(0, 1);
    put(1, 3);
    put(static_cast<u32>(expected.size()), 24);

    // Each pretree has two one-bit codes for zero and the requested length.
    auto tree = [&](unsigned count, unsigned length, std::initializer_list<unsigned> symbols) {
        for (unsigned i = 0; i < 20; ++i) put(i == 0 || i == 17 - length, 4);
        for (unsigned i = 0; i < count; ++i) {
            put(std::find(symbols.begin(), symbols.end(), i) != symbols.end(), 1);
        }
    };
    tree(256, 3, {'A', 'B', 'C', 'D'});
    tree(240, 3, {0, 15, 32, 39});
    tree(249, 1, {0, 1});
    for (u32 literal = 0; literal < 4; ++literal) put(literal, 3);
    put(6, 3); put(0, 1);             // Length 2, new offset 2
    put(4, 3);                        // Length 2, repeat R0
    put(7, 3); put(0, 1); put(1, 1);  // Length 9, new offset 3
    put(5, 3); put(0, 1);             // Length 9, repeat R1
    if (bits) put(0, 16 - bits);

    lzx_decompressor decoder(15);
    check_splits(decoder, input, byte_vector(expected.begin(), expected.end()));
}
