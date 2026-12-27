#include "check_error.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <crate/core/crc.hh>
#include <crate/core/system.hh>
#include <crate/core/types.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include "lzx_stream.hh"

#include <algorithm>
#include <filesystem>
#include <cstring>
#include <functional>
#include <string_view>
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
        ::test::check_error(truncated, error_code::InputBufferUnderflow);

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
        constexpr std::string_view text = "If you can read this, the Quantum decompressor is working!\n";
        CHECK(expected == byte_vector(text.begin(), text.end()));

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
        // Renormalizing after the last symbol reads into the block's final byte.
        REQUIRE(payload.blocks.front().compressed.size() == 48);
        check_splits(decoder, payload.blocks.front().compressed, expected, 0);
    }
}

TEST_CASE("Chunk harness stops on stalls and retries output") {
    struct probe final : decompressor {
        bool stall = true;
        bool report = false;
        void reset() override {}
        result_t<stream_result> decompress_some(byte_span input, mutable_byte_span out, bool) override {
            if (stall || input.empty()) return stream_result::need_input(0, 0);
            out[0] = input.front();
            if (report) note_output(1);
            return input.size() == 1 ? stream_result::done(1, 1) : stream_result::need_output(1, 1);
        }
    } decoder;
    const byte_vector input{1,2};
    CHECK_THROWS_AS(decompress_chunked(decoder, input, 2, 1), std::runtime_error);
    CHECK_THROWS_AS(decompress_chunked(decoder, input, 1, 1), std::runtime_error);
    decoder.stall = false;
    auto silent = stream_decode(decoder, input, fixed_chunks(2), {1, 1});
    CHECK(silent.error.starts_with("Progress reported 0 bytes"));
    decoder.report = true;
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
    msb_bit_writer writer;
    const std::string expected = "ABCDCDCD" "DCDDCDDCD" "CDCDCDCDC";
    writer.put(0, 1);
    writer.put(1, 3);
    writer.put(static_cast<u32>(expected.size()), 24);

    // Each pretree has two one-bit codes for zero and the requested length.
    auto tree = [&](unsigned count, unsigned length, std::initializer_list<unsigned> symbols) {
        for (unsigned i = 0; i < 20; ++i) writer.put(i == 0 || i == 17 - length, 4);
        for (unsigned i = 0; i < count; ++i) {
            writer.put(std::find(symbols.begin(), symbols.end(), i) != symbols.end(), 1);
        }
    };
    tree(256, 3, {'A', 'B', 'C', 'D'});
    tree(240, 3, {0, 15, 32, 39});
    tree(249, 1, {0, 1});
    for (u32 literal = 0; literal < 4; ++literal) writer.put(literal, 3);
    writer.put(6, 3); writer.put(0, 1);             // Length 2, new offset 2
    writer.put(4, 3);                        // Length 2, repeat R0
    writer.put(7, 3); writer.put(0, 1); writer.put(1, 1);  // Length 9, new offset 3
    writer.put(5, 3); writer.put(0, 1);             // Length 9, repeat R1
    const auto input = writer.words(2);

    lzx_decompressor decoder(15);
    check_splits(decoder, input, byte_vector(expected.begin(), expected.end()));
}

namespace {

// libmspack's E8 translation (lzxd.c): each frame of 32 KiB, the last one shorter, is
// scanned up to 10 bytes from its end. The four bytes after an E8 at output position
// curpos hold an offset, made relative when it lies in [-curpos, file_size). `data`
// begins frame `first_frame`, and frames from 32768 on are left as they are.
byte_vector e8_reference(byte_vector data, i32 file_size, size_t first_frame = 0) {
    for (size_t start = 0; start < data.size() && first_frame + start / 32768 < 32768; start += 32768) {
        const size_t size = std::min<size_t>(32768, data.size() - start);
        for (size_t i = 0; i + 10 < size;) {
            if (data[start + i] != 0xE8) {
                ++i;
                continue;
            }
            const auto curpos = static_cast<i32>(first_frame * 32768 + start + i);
            byte* p = &data[start + i + 1];
            const auto offset = static_cast<i32>(p[0] | p[1] << 8 | p[2] << 16 | u32{p[3]} << 24);
            if (offset >= -curpos && offset < file_size) {
                const auto relative = static_cast<u32>(offset >= 0 ? offset - curpos : offset + file_size);
                for (int k = 0; k < 4; ++k) p[k] = static_cast<byte>(relative >> (8 * k));
            }
            i += 5;
        }
    }
    return data;
}

void put_e8(byte_vector& data, size_t at, u32 offset) {
    data[at] = 0xE8;
    for (int k = 0; k < 4; ++k) data[at + 1 + static_cast<size_t>(k)] = static_cast<byte>(offset >> (8 * k));
}

// Splits at each of `splits`, then short and irregular chunks with small output.
std::vector<chunk_schedule> lzx_schedules(std::initializer_list<size_t> splits) {
    std::vector<chunk_schedule> schedules;
    for (size_t split : splits) schedules.push_back(two_part_chunks(split, size_t(1) << 20, 32768));
    for (size_t n : {1u, 2u, 3u, 4u, 5u, 7u}) {
        schedules.push_back(two_part_chunks(n, n, n));
        schedules.push_back(minstd_chunks(static_cast<unsigned>(n), n, 29, 17));
    }
    return schedules;
}

// Decodes `frames` in turn under each schedule and returns the failing runs. Each is a
// CAB data block, or with `intervals` a CHM reset interval, and a single frame holding
// the whole stream decodes it as one output range. `prepare` runs after each reset.
std::vector<std::string> frame_failures(lzx_decompressor& decoder, const std::vector<byte_vector>& frames,
                                        const std::vector<byte_vector>& expected,
                                        const std::vector<chunk_schedule>& schedules, bool intervals = false,
                                        const std::function<void()>& prepare = {}) {
    std::vector<std::string> failures;
    for (const auto& schedule : schedules) {
        decoder.reset();
        if (prepare) prepare();
        for (size_t i = 0; i < frames.size(); ++i) {
            if (intervals && i > 0) decoder.reset_at_interval();
            decoder.set_expected_output_size(expected[i].size());
            const auto r = stream_decode(decoder, frames[i], schedule, {expected[i].size()});
            const auto problem = stream_failure(r, frames[i].size(), expected[i]);
            if (!problem.empty()) {
                failures.push_back(schedule.name + ", frame " + std::to_string(i) + ": " + problem);
                break;
            }
        }
    }
    return failures;
}

std::vector<byte_vector> split_at(byte_span data, size_t at) {
    return {byte_vector(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(at)),
            byte_vector(data.begin() + static_cast<std::ptrdiff_t>(at), data.end())};
}

// Ends a frame with a verbatim block of `size` (at least 259) bytes of 'A' and 'B',
// and returns them. A stream, or a CHM reset interval, holds only one such block.
byte_vector put_filler(lzx_bits& bits, u32 size) {
    lzx_verbatim block{bits, {'A', 'B', 'C', 'D', 256, 263, 288, 295}, {0, 248}, {}};
    block.begin(size);
    block.literal('A');
    block.literal('B');
    block.match(295, 248, 0, 2, 257);
    while (block.out.size() + 257 <= size) block.match(263, 248, 0, 2, 257);
    while (block.out.size() + 9 <= size) block.match(263, 0, 0, 2, 9);
    while (block.out.size() < size) block.literal('A');
    bits.align();
    return block.out;
}

} // namespace

namespace crate {
struct lzx_test_access {
    // As if `frames` frames of 32 KiB had been decoded since the last full reset.
    static void skip_frames(lzx_decompressor& decoder, u32 frames) {
        decoder.e8_frames_ = frames;
        decoder.e8_frame_pos_ = frames * 32768;
    }
};
} // namespace crate

TEST_CASE("LZX blocks continue across CAB data blocks") {
    lzx_decompressor decoder(15);

    SUBCASE("A verbatim block spanning two frames") {
        lzx_bits bits;
        lzx_verbatim block{bits, {'A', 'B', 'C', 'D', 256, 263, 288, 295}, {0, 248}, {}};
        bits.header(0);
        block.begin(32768 + 50);
        // Length 257 at offset 2 (slot 4, extra bit 0), then repeats of R0.
        block.literal('A');
        block.literal('B');
        block.match(295, 248, 0, 2, 257);
        for (int i = 0; i < 126; ++i) block.match(263, 248, 0, 2, 257);
        for (int i = 0; i < 14; ++i) block.match(263, 0, 0, 2, 9);
        block.literal('C');
        REQUIRE(block.out.size() == 32768);
        bits.align();
        const size_t first = bits.data.size();
        block.literal('D');
        block.literal('A');
        block.match(288, 0, 1, 3, 2);
        for (int i = 0; i < 5; ++i) block.match(263, 0, 0, 3, 9);
        block.literal('B');
        bits.align();
        REQUIRE(block.out.size() == 32768 + 50);

        const auto frames = split_at(bits.data, first);
        const auto expected = split_at(block.out, 32768);
        const auto schedules = lzx_schedules({1, 2, 100, first - 1, first + 1});
        const auto failures = frame_failures(decoder, frames, expected, schedules);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
        check_splits(decoder, bits.data, block.out);
    }

    SUBCASE("An odd uncompressed block ending a frame, its pad byte on either side") {
        lzx_bits bits;
        bits.header(0);
        byte_vector one{'x'}, rest(32767), last{'a', 'b', 'c'};
        for (size_t i = 0; i < rest.size(); ++i) rest[i] = static_cast<byte>(i * 7);
        bits.raw(one);
        bits.raw(rest, false);
        const size_t data_end = bits.data.size();
        bits.data.push_back(0);
        bits.raw(last);
        byte_vector expected = one;
        expected.insert(expected.end(), rest.begin(), rest.end());
        REQUIRE(expected.size() == 32768);

        for (size_t end : {data_end, data_end + 1}) {
            CAPTURE(end);
            const auto schedules = lzx_schedules({1, 30, end - 1});
            const auto failures = frame_failures(decoder, split_at(bits.data, end), {expected, last}, schedules);
            CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
        }
        // After the last frame the pad may be missing.
        bits.data.resize(data_end);
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        CHECK(decompress_chunked(decoder, bits.data, 1, 7) == expected);
    }
}

namespace {

// Eight frames of a 15-bit window in one verbatim block: matches at distances 1, 2, 3, 7, 8,
// 9, 31, 32 and 33, which overlap their own output, and at 1000 and 32765, of lengths 2
// to 257 in turn, with a few literals and repeated offsets between them. Each frame after
// the first starts, after up to three literals, with a match at one of the short
// distances whose source lies across the window's wrap. Some literals are an E8 and an
// offset of less than 64 KiB either way, which translation changes, so that matches copy
// such calls.
lzx_any_verbatim overlapping_matches(lzx_bits& bits, u32 e8_file_size) {
    bits.header(e8_file_size);
    lzx_any_verbatim block{bits};
    constexpr size_t frame = 32768, frames = 8;
    block.begin(frame * frames);
    const std::array<size_t, 11> distances{1, 2, 3, 7, 8, 9, 31, 32, 33, 1000, 32765};
    u32 seed = 1;
    auto next = [&] {
        seed = seed * 1103515245 + 12345;
        return seed >> 16;
    };
    auto literal = [&](size_t left) {
        if (left < 5 || next() % 4 != 0) {
            block.literal(static_cast<u8>(next()));
            return;
        }
        const u8 high = next() % 2 ? 0 : 0xFF;
        for (u8 c : {u8{0xE8}, static_cast<u8>(next()), static_cast<u8>(next()), high, high}) block.literal(c);
    };
    size_t turn = 0, length = 2;
    for (size_t f = 0; f < frames; ++f) {
        const size_t end = (f + 1) * frame;
        if (f > 0) {
            const size_t distance = distances[(f - 1) % 9];
            for (size_t i = 0; i < std::min(f % 4, distance - 1); ++i) block.literal(static_cast<u8>(next()));
            block.match(distance, length);
            length = (length - 1) % 256 + 2;
        }
        while (block.out.size() < end) {
            const size_t left = end - block.out.size();
            const unsigned pick = next() % 8;
            const size_t distance = distances[turn % distances.size()];
            if (left < 2 || pick == 0 || distance > block.out.size()) {
                literal(left);
                ++turn;
                continue;
            }
            const size_t n = std::min(left, length);
            if (pick == 1) block.repeat(next() % 3, n);
            else block.match(distance, n);
            ++turn;
            length = (length - 1) % 256 + 2;
        }
        bits.align();
    }
    return block;
}

} // namespace

TEST_CASE("LZX copies overlapping matches and matches across the window's wrap as LZ77 does") {
    // The decoder copies a match in blocks and stops for an E8 it may translate; each
    // input and output split must give the bytes LZ77 copies byte by byte, translated as
    // libmspack translates them.
    for (u32 e8_file_size : {0u, 12000000u}) {
        CAPTURE(e8_file_size);
        lzx_bits bits;
        const auto block = overlapping_matches(bits, e8_file_size);
        REQUIRE(block.valid);
        const auto expected = e8_file_size ? e8_reference(block.out, static_cast<i32>(e8_file_size)) : block.out;
        REQUIRE(expected.size() == 8 * 32768);
        // Matches copied calls that translation changes.
        if (e8_file_size) {
            size_t changed = 0;
            for (size_t i = 0; i < expected.size(); ++i) changed += expected[i] != block.out[i];
            CHECK(changed > 1000);
        }
        lzx_decompressor decoder(15);
        decoder.set_expected_output_size(expected.size());
        byte_vector out(expected.size());
        const auto whole = decoder.decompress(bits.data, out);
        REQUIRE(whole.has_value());
        CHECK(out == expected);
        const auto schedules = lzx_schedules({1, 1000, bits.data.size() / 2, bits.data.size() - 1});
        const auto failures = frame_failures(decoder, {bits.data}, {expected}, schedules);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
    }
}

TEST_CASE("LZX translates E8 call offsets as libmspack does") {
    lzx_decompressor decoder(15);
    constexpr u32 file_size = 1000;

    SUBCASE("Offsets in and out of range, up to 10 bytes from the frame's end") {
        byte_vector data(64, 'x');
        put_e8(data, 5, 300);         // to 295
        put_e8(data, 10, 0xFFFFFFF9); // -7, from -10 up: to 993
        put_e8(data, 15, 0xFFFFFFF0); // -16 is below -15
        put_e8(data, 20, file_size);  // not below the file size
        put_e8(data, 25, 0xE8);       // the second E8 is an operand
        const auto at = [](const byte_vector& v, size_t i) {
            return u32{v[i]} | u32{v[i + 1]} << 8 | u32{v[i + 2]} << 16 | u32{v[i + 3]} << 24;
        };
        // 53 is the last position scanned, 11 bytes from the end.
        for (size_t last : {53u, 54u}) {
            CAPTURE(last);
            auto input = data;
            put_e8(input, last, 60);
            const auto expected = e8_reference(input, file_size);
            REQUIRE(at(expected, 6) == 295);
            REQUIRE(at(expected, 11) == 993);
            REQUIRE(at(expected, 16) == 0xFFFFFFF0);
            REQUIRE(at(expected, 21) == file_size);
            REQUIRE(at(expected, 26) == 0xE8 - 25);
            REQUIRE(at(expected, last + 1) == (last == 53 ? 60 - 53 : 60));

            lzx_bits bits;
            bits.header(file_size);
            bits.raw(input);
            check_splits(decoder, bits.data, expected);
            lzx_bits plain;
            plain.header(0);
            plain.raw(input);
            check_splits(decoder, plain.data, input);
        }
    }

    SUBCASE("Literals and matches, with the window keeping the original bytes") {
        lzx_bits bits;
        // Slot 5 holds offsets 4 and 5.
        lzx_verbatim block{bits, {0x00, 0x10, 'A', 0xE8, 256, 263, 299, 303}, {0, 1}, {}};
        bits.header(file_size);
        block.begin(41);
        block.literal('A');
        block.match(263, 1, 0, 1, 10);
        block.match(263, 0, 0, 1, 9);
        for (u8 value : {u8{0xE8}, u8{0x10}, u8{0}, u8{0}, u8{0}}) block.literal(value);
        // A copy of the untranslated call at 25, then two more at 30 and 35.
        block.match(299, 0, 1, 5, 5);
        block.match(303, 1, 1, 5, 10);
        block.literal('A');
        bits.align();
        REQUIRE(block.out.size() == 41);
        const auto expected = e8_reference(block.out, file_size);
        REQUIRE(expected[21] == 0xFC);  // 16 - 20
        REQUIRE(expected[26] == 0xF7);  // 16 - 25
        REQUIRE(expected[31] == 0xF2);  // 16 - 30
        REQUIRE(expected[36] == 0x10);  // in the last 10 bytes
        check_splits(decoder, bits.data, expected);
    }

    SUBCASE("A second frame, as one output range and as CAB data blocks") {
        byte_vector data(32768 + 100);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<byte>(i % 200);
        put_e8(data, 100, 5000);
        put_e8(data, 32757, 7);           // the last position scanned in the first frame
        put_e8(data, 32763, 7);
        put_e8(data, 32768 + 20, 10);     // relative to 32788
        put_e8(data, 32768 + 90, 0xFFFFFF00);  // 10 bytes from the end, not scanned
        put_e8(data, 32768 + 95, 3);
        const auto expected = e8_reference(data, 0x7FFFFFFF);
        REQUIRE(expected[32758] == static_cast<byte>(7 - 32757));
        REQUIRE(expected[32764] == 7);
        REQUIRE(expected[32768 + 21] == static_cast<byte>(10 - 32788));
        REQUIRE(expected[32768 + 91] == 0x00);
        REQUIRE(expected[32768 + 96] == 3);

        lzx_bits bits;
        bits.header(0x7FFFFFFF);
        bits.raw(data);
        const size_t first = bits.data.size() - 100;  // the second frame's bytes
        const auto schedules = lzx_schedules({1, 100, first - 1, first, first + 1});
        auto failures = frame_failures(decoder, {bits.data}, {expected}, schedules);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
        failures = frame_failures(decoder, split_at(bits.data, first), split_at(expected, 32768), schedules);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
    }

    SUBCASE("Frames from 32768 on, past the first GiB, are left as they are") {
        // Frame 32767 is a raw block and a filler, frame 32768 a raw block.
        byte_vector head(200, 'x'), tail(64, 'x');
        put_e8(head, 100, 16);
        put_e8(tail, 5, 16);
        lzx_bits bits;
        bits.header(0x7FFFFFFF);
        bits.raw(head);
        auto data = head;
        const auto filler = put_filler(bits, 32768 - 200);
        data.insert(data.end(), filler.begin(), filler.end());
        const size_t first = bits.data.size();
        bits.raw(tail);
        data.insert(data.end(), tail.begin(), tail.end());
        const auto expected = e8_reference(data, 0x7FFFFFFF, 32767);
        REQUIRE(expected[101] == static_cast<byte>(16 - (32767 * 32768 + 100)));
        REQUIRE(expected[32768 + 6] == 16);

        const auto schedules = lzx_schedules({1, 100, first});
        const auto skip = [&] { lzx_test_access::skip_frames(decoder, 32767); };
        auto failures = frame_failures(decoder, {bits.data}, {expected}, schedules, false, skip);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
        failures = frame_failures(decoder, split_at(bits.data, first), split_at(expected, 32768), schedules, false, skip);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
    }
}

TEST_CASE("LZX translates E8 calls in CHM content as libmspack does") {
    lzx_decompressor decoder(15, lzx_mode::chm);
    constexpr u32 file_size = 12000000;
    auto frame = [](lzx_bits& bits, u32 e8_file_size, const byte_vector& head) {
        bits.header(e8_file_size);
        bits.raw(head);
        auto out = head;
        const auto filler = put_filler(bits, static_cast<u32>(32768 - head.size()));
        out.insert(out.end(), filler.begin(), filler.end());
        return out;
    };

    SUBCASE("From a later reset interval, at the call's position in the content") {
        // The first interval leaves translation off; its bytes still count.
        byte_vector head(200, 'x');
        put_e8(head, 100, 16);
        lzx_bits one, two;
        const auto first = frame(one, 0, head);
        put_e8(head, 150, 40000);
        const auto second = frame(two, file_size, head);
        const auto expected = e8_reference(second, file_size, 1);
        REQUIRE(expected[101] == static_cast<byte>(16 - (32768 + 100)));
        REQUIRE(expected[151] == static_cast<byte>(40000 - (32768 + 150)));

        const auto schedules = lzx_schedules({1, 100, one.data.size() - 1});
        const auto failures = frame_failures(decoder, {one.data, two.data}, {first, expected}, schedules, true);
        CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
    }

    SUBCASE("Up to 10 bytes from the end of the padded frame") {
        // CHM pads its content to whole frames, and libmspack decodes and scans all of
        // the last one, also when an operand reaches into the padding.
        constexpr size_t size = 1000;
        byte_vector head(size + 10, 'x');
        put_e8(head, size - 16, 16);  // scanned in a frame of the content's size, too
        put_e8(head, size - 8, 16);
        put_e8(head, size - 3, 16);   // its last two bytes are padding
        lzx_bits bits;
        auto expected = frame(bits, file_size, head);
        expected = e8_reference(expected, file_size);
        expected.resize(size);
        REQUIRE(expected[size - 15] == static_cast<byte>(16 - (size - 16)));
        REQUIRE(expected[size - 7] == static_cast<byte>(16 - (size - 8)));
        REQUIRE(expected[size - 2] == static_cast<byte>(16 - (size - 3)));
        REQUIRE(expected[size - 1] == 0xFC);  // -981 is FFFFFC2B

        // The decoder reads the padding as far as the last operand.
        lzx_bits one;
        one.header(file_size);
        one.raw(head);
        check_splits(decoder, bits.data, expected, bits.data.size() - (one.data.size() - 8));

        // The content ends a block; the operand continues in the next one.
        lzx_bits split;
        split.header(file_size);
        split.raw(byte_span(head).first(size));
        const size_t content_end = split.data.size();
        split.raw(byte_span(head).subspan(size));
        const size_t operand_end = split.data.size() - 8;
        put_filler(split, static_cast<u32>(32768 - head.size()));
        check_splits(decoder, split.data, expected, split.data.size() - operand_end);

        // Without padding, the operand that runs past the end stays as it is.
        auto unpadded = expected;
        unpadded[size - 2] = 16;
        unpadded[size - 1] = 0;
        check_splits(decoder, byte_span(split.data).first(content_end), unpadded);
        check_splits(decoder, byte_span(one.data).first(one.data.size() - 10), unpadded);
    }
}

TEST_CASE("LZX decodes large-files-cab.cab's 449 frames at split input") {
    // Its blocks span many frames, and frame 421 holds a translated E8 call. The
    // CRC-32 is that of cabextract's output.
    const auto cab = ::test::read_file(::test::cab_dir() / "large-files-cab.cab");
    cab_header header{};
    std::vector<cab_folder> folders;
    size_t folders_offset = 0;
    REQUIRE(parse_cab_header(cab, header, folders_offset));
    REQUIRE(parse_cab_folders(cab, header, folders_offset, folders));
    REQUIRE(folders.size() == 1);
    cab_folder_payload payload;
    REQUIRE(extract_folder_payload(cab, header, folders[0], payload));
    REQUIRE(payload.blocks.size() == 449);

    lzx_decompressor decoder(cab_lzx_window_bits(folders[0].comp_type));
    std::vector<byte_vector> frames, expected;
    crc_32 crc;
    for (const auto& block : payload.blocks) {
        frames.push_back(block.compressed);
        expected.emplace_back(block.uncompressed_size);
        auto result = decoder.decompress(block.compressed, expected.back());
        REQUIRE(result.has_value());
        REQUIRE(*result == block.uncompressed_size);
        crc.update(expected.back());
    }
    CHECK(payload.total_uncompressed_size == 14689228);
    CHECK(crc.finalize() == 495674053u);

    std::vector<chunk_schedule> schedules{two_part_chunks(3, 5, 7), minstd_chunks(11, 1, 29, 4096)};
    const auto failures = frame_failures(decoder, frames, expected, schedules);
    CHECK_MESSAGE(failures.empty(), summarize_failures(failures, schedules.size()));
}

TEST_CASE("A copied Quantum decoder decodes independently of its source") {
    // A copy taken between any two input bytes of the first block holds its own models
    // and offset model choice, so the source may run on and go away.
    const auto cab = ::test::read_file(::test::cab_dir() / "quantum" / "short-tail.cab");
    cab_header header{};
    std::vector<cab_folder> folders;
    size_t folders_offset = 0;
    REQUIRE(parse_cab_header(cab, header, folders_offset));
    REQUIRE(parse_cab_folders(cab, header, folders_offset, folders));
    REQUIRE(folders.size() == 1);
    cab_folder_payload payload;
    REQUIRE(extract_folder_payload(cab, header, folders[0], payload));
    REQUIRE(payload.blocks.size() == 2);
    const unsigned window_bits = cab_quantum_window_bits(folders[0].comp_type);

    // Finishes the first block from `consumed` and `out`, then decodes the second.
    auto finish = [&](quantum_decompressor& decoder, size_t consumed, byte_vector out, size_t written) {
        auto rest = decoder.decompress_some(byte_span(payload.blocks[0].compressed).subspan(consumed),
                                            mutable_byte_span(out).subspan(written), true);
        REQUIRE(rest.has_value());
        CHECK(rest->finished());
        byte_vector second(payload.blocks[1].uncompressed_size);
        auto result = decoder.decompress(payload.blocks[1].compressed, second);
        REQUIRE(result.has_value());
        out.insert(out.end(), second.begin(), second.end());
        return out;
    };
    quantum_decompressor reference(window_bits);
    reference.set_expected_output_size(payload.blocks[0].uncompressed_size);
    const auto expected = finish(reference, 0, byte_vector(payload.blocks[0].uncompressed_size), 0);
    REQUIRE(expected.size() == 33258);
    REQUIRE(eval_crc_32(expected) == 0x95beeff3u);

    for (size_t split = 0; split < payload.blocks[0].compressed.size(); ++split) {
        CAPTURE(split);
        auto source = std::make_unique<quantum_decompressor>(window_bits);
        source->set_expected_output_size(payload.blocks[0].uncompressed_size);
        byte_vector out(payload.blocks[0].uncompressed_size);
        auto step = source->decompress_some(byte_span(payload.blocks[0].compressed).first(split), out, false);
        REQUIRE(step.has_value());
        quantum_decompressor copy(*source);
        CHECK(finish(*source, step->bytes_read, out, step->bytes_written) == expected);
        source.reset();
        CHECK(finish(copy, step->bytes_read, out, step->bytes_written) == expected);
    }
}
