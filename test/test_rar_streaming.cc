#include "check_error.hh"
#include <doctest/doctest.h>
#include <crate/compression/rar_unpack.hh>
#include <crate/compression/rar_20.hh>
#include <crate/formats/rar.hh>
#include <crate/core/system.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include "test_streaming.hh"
#include "fixture_io.hh"
#include "allocation_counter.hh"
#include "md5_update.hh"
#include "rar5_fixtures.hh"
#include "rar5_members.hh"

#include <algorithm>
#include <array>
#include <filesystem>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <string_view>

using namespace crate;
using namespace crate::test;

TEST_CASE("RAR5 archive and complete-input RAR4 PPM stream agree with extraction") {
    for (bool ppm : {false, true}) {
        auto path = ::test::rar_dir() / (ppm ? "ppm_test.rar" : "unrar_test_01.rar");
        CAPTURE(path);
        auto archive = rar_archive::open(path);
        REQUIRE(archive);
        CHECK((*archive)->version() == (ppm ? rar::V4 : rar::V5));
        size_t verified = 0;
        for (const auto& file : (*archive)->files()) {
            if (file.is_directory) continue;
            CAPTURE(file.name);
            auto expected = (*archive)->extract(file);
            REQUIRE(expected);
            CHECK(expected->size() == file.uncompressed_size);
            auto stream = (*archive)->extract_stream(file);
            REQUIRE(stream);
            const std::string actual(std::istreambuf_iterator<char>(**stream), {});
            CHECK(actual == std::string(expected->begin(), expected->end()));
            if (ppm) CHECK(actual == "Testing 123\n");
            ++verified;
        }
        CHECK(verified == (ppm ? 1 : 3));
    }
}

TEST_CASE("RAR LZ tables and matches resume across input and output splits") {
    for (bool v5 : {true, false}) {
        auto path = ::test::rar_dir() / (v5 ? "solid_test.rar" : "unrar_test_31.rar");
        CAPTURE(path);
        auto data = ::test::read_file(path);
        auto archive = rar_archive::open(data);
        REQUIRE(archive);
        REQUIRE_FALSE((*archive)->files().empty());
        const auto& file = (*archive)->files().front();
        auto expected = (*archive)->extract(file);
        REQUIRE(expected);
        auto packed = byte_span(data).subspan(file.folder_offset, file.compressed_size);
        rar_29_decompressor old;
        rar5_decompressor modern;
        decompressor& decoder = v5 ? static_cast<decompressor&>(modern) : old;
        for (size_t n : {1u, 3u, 11u, 257u}) {
            CAPTURE(n);
            decoder.reset();
            if (decoder.requires_output_size()) decoder.set_expected_output_size(expected->size());
            auto actual = decompress_chunked(decoder, packed, n, v5 ? 1 : 127);
            REQUIRE(actual.size() == expected->size());
            CHECK(actual == *expected);
        }
    }
}

TEST_CASE("RAR5 partial final byte and next block retain the same tables") {
    auto data = ::test::read_file(::test::rar_dir() / "solid_test.rar");
    auto archive = rar_archive::open(data);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 3);
    byte_vector packed;
    for (const auto& file : files) {
        auto block = byte_span(data).subspan(file.folder_offset, file.compressed_size);
        auto start = packed.size();
        packed.insert(packed.end(), block.begin(), block.end());
        if (file.folder_index != 2) {
            packed[start] ^= 0x40; // Clear the final-block flag and adjust its checksum.
            packed[start + 1] ^= 0x40;
        }
    }
    for (size_t n : {1u, 5u, 32u, 42u}) {
        CAPTURE(n);
        rar5_decompressor decoder;
        decoder.set_expected_output_size(45);
        auto actual = decompress_chunked(decoder, packed, n, 2);
        CHECK(std::string(actual.begin(), actual.end()) == "This is file 1\nThis is file 2\nThis is file 3\n");
    }
}

TEST_CASE("RAR 2.9 cannot infer a mode from a temporary empty input") {
    rar_29_decompressor decoder;
    byte_vector output(8);
    decoder.set_expected_output_size(output.size());
    const auto empty = decoder.decompress_some({}, output, false);
    REQUIRE(empty.has_value());
    CHECK(empty->status == decode_status::needs_more_input);
    CHECK(empty->bytes_written == 0);
    const byte_vector ppm{0x80};
    const auto mode = decoder.decompress_some(ppm, output, false);
    REQUIRE(mode.has_value());
    CHECK(mode->status == decode_status::needs_more_input);
    CHECK(mode->bytes_read == 1);
    CHECK(mode->bytes_written == 0);
    // An empty member may have no data at all.
    decoder.reset();
    decoder.set_expected_output_size(0);
    const auto final = decoder.decompress_some({}, output, true);
    REQUIRE(final.has_value());
    CHECK(final->finished());
    // A member that is not empty may not.
    decoder.reset();
    decoder.set_expected_output_size(1);
    const auto short_member = decoder.decompress_some({}, output, true);
    ::test::check_error(short_member, error_code::InputBufferUnderflow, "RAR 2.9 data ends early");
}

TEST_CASE("RAR strict and padded lookahead preserve consumed bits and reset") {
    const byte_vector bytes{0x80, 0xab};
    const auto* ptr = bytes.data();
    auto* end = ptr + bytes.size();
    rar_bit_reader bits;
    u32 value = 0;
    CHECK_FALSE(bits.read(ptr, ptr + 1, 12, value));
    CHECK(bits.consumed() == 0);
    CHECK(bits.buffered() == 8);
    bits.limit_block(1);
    REQUIRE(bits.peek(ptr, end, 12, value));
    CHECK(value == 0x800);
    CHECK(ptr == bytes.data() + 1);
    bits.discard(8);
    REQUIRE(bits.header_byte(ptr, end, value));
    CHECK(value == 0xab);
    CHECK(bits.consumed() == 16);
    bits.reset();
    CHECK(bits.consumed() == 0);
    bits.set_final(true);
    CHECK_FALSE(bits.peek_real(ptr, end, 1, value));
    CHECK(bits.read(ptr, end, 1, value));
    CHECK(value == 0);
    CHECK(bits.consumed() == 1);
}

namespace {

// Pre-code symbols, and code lengths of a RAR5 version 50 table set and of a RAR 2.9 LZ
// block header (rar5.md section 4, rar29-lz.md section 4).
constexpr size_t PRECODE_SYMBOLS = 20;
constexpr size_t RAR5_LENGTHS = 430;
constexpr size_t RAR29_LENGTHS = 404;

// Canonical codes as RAR assigns them: shorter codes first, then symbol order.
std::vector<std::pair<u32, unsigned>> canonical_codes(const std::vector<u8>& lengths) {
    std::array<unsigned, 16> count{};
    for (auto l : lengths) if (l) ++count[l];
    std::array<u32, 16> next{};
    u32 code = 0;
    for (unsigned len = 1; len < 16; ++len) {
        code = (code + count[len - 1]) << 1;
        next[len] = code;
    }
    count[0] = 0;
    std::vector<std::pair<u32, unsigned>> codes(lengths.size());
    for (size_t s = 0; s < lengths.size(); ++s) {
        if (lengths[s]) codes[s] = {next[lengths[s]]++, lengths[s]};
    }
    return codes;
}

// A table entry: a length or delta below 16, or a run symbol 16-19 with its extra-bit value.
struct table_op {
    unsigned symbol;
    unsigned extra = 0;
};

// Write the twenty bit-length code lengths (15 escapes runs of zeros), then the main table.
void put_tables(msb_bit_writer& w, const std::vector<u8>& bit_lengths, const std::vector<table_op>& ops) {
    for (size_t i = 0; i < bit_lengths.size();) {
        size_t run = 0;
        while (i + run < bit_lengths.size() && !bit_lengths[i + run] && run < 17) ++run;
        if (run >= 3) {
            w.put(15, 4);
            w.put(static_cast<u32>(run - 2), 4);
            i += run;
        } else {
            w.put(bit_lengths[i++], 4);
        }
    }
    const auto codes = canonical_codes(bit_lengths);
    for (const auto& op : ops) {
        const auto [code, length] = codes.at(op.symbol);
        REQUIRE(length);
        w.put(code, length);
        if (op.symbol >= 16) w.put(op.extra, (op.symbol == 16 || op.symbol == 18) ? 3 : 7);
    }
}

void put_symbols(msb_bit_writer& w, const std::vector<u8>& lengths, const std::vector<unsigned>& symbols) {
    const auto codes = canonical_codes(lengths);
    for (auto s : symbols) {
        REQUIRE(codes.at(s).second);
        w.put(codes[s].first, codes[s].second);
    }
}

std::vector<u8> table_lengths(size_t size, std::initializer_list<std::pair<std::pair<size_t, size_t>, u8>> ranges) {
    std::vector<u8> lengths(size);
    for (const auto& [range, value] : ranges) {
        for (size_t i = range.first; i < range.second; ++i) lengths[i] = value;
    }
    return lengths;
}

// One RAR5 compressed block: aligned header, then `body` (tables and symbols).
void put_rar5_block(byte_vector& out, const msb_bit_writer& body, bool tables, bool last) {
    const auto size = static_cast<u8>(body.bytes.size());
    REQUIRE(body.bytes.size() == size);
    const unsigned valid = body.used ? body.used : 8;
    const auto flags = static_cast<u8>((tables ? 0x80 : 0) | (last ? 0x40 : 0) | (valid - 1));
    out.insert(out.end(), {flags, static_cast<u8>(0x5A ^ flags ^ size), size});
    out.insert(out.end(), body.bytes.begin(), body.bytes.end());
}

std::vector<unsigned> text_symbols(std::string_view text) {
    return {text.begin(), text.end()};
}

// A member size for decoders that need one, larger than any stream here decodes to, so
// that every error comes before the output is complete.
constexpr size_t LARGE_MEMBER = size_t{1} << 20;

void check_rar_stream(decompressor& decoder, const byte_vector& stream, const std::string& expected) {
    check_every_split(decoder, stream, byte_vector(expected.begin(), expected.end()),
                      {.extra_schedule = true, .prefix_start = 0});
}

} // namespace

TEST_CASE("RAR5 table runs, reuse and replacement decode at every split") {
    // Block one: literals 0-255 have 8-bit codes, built with every run symbol at its
    // minimum and maximum count and a final zero run cut short by the table end.
    const std::vector<u8> bc_a = table_lengths(PRECODE_SYMBOLS, {{{0, 1}, 2}, {{8, 9}, 2}, {{16, 20}, 3}});
    const std::vector<table_op> ops_a = {
        {8}, {16, 0}, {16, 7}, {17, 0}, {17, 127}, {17, 82},     // 256 eights
        {18, 0}, {18, 7}, {19, 0}, {0}, {17, 0}, {0}, {19, 127}, // 174 zeros, the last run clamped
    };
    const auto main_a = table_lengths(RAR5_LENGTHS, {{{0, 256}, 8}});
    // Block three: only 'x' and 'y', with one-bit codes.
    const std::vector<u8> bc_b = table_lengths(PRECODE_SYMBOLS, {{{1, 2}, 1}, {{19, 20}, 1}});
    const std::vector<table_op> ops_b = {{19, 109}, {1}, {1}, {19, 127}, {19, 127}, {19, 127}};
    const auto main_b = table_lengths(RAR5_LENGTHS, {{{'x', 'y' + 1}, 1}});

    byte_vector stream;
    msb_bit_writer first;
    put_tables(first, bc_a, ops_a);
    put_symbols(first, main_a, text_symbols("RAR5 tables!"));
    put_rar5_block(stream, first, true, false);
    msb_bit_writer second; // reuses block one's tables
    put_symbols(second, main_a, text_symbols(" again"));
    put_rar5_block(stream, second, false, false);
    msb_bit_writer third;
    put_tables(third, bc_b, ops_b);
    put_symbols(third, main_b, text_symbols("xyyx"));
    put_rar5_block(stream, third, true, true);

    rar5_decompressor decoder;
    check_rar_stream(decoder, stream, "RAR5 tables! againxyyx");

    // A repeat before any length has been read is invalid (rar5.md sections 4 and 9).
    byte_vector bad;
    msb_bit_writer repeat_first;
    put_tables(repeat_first, bc_a, {{16, 0}});
    put_rar5_block(bad, repeat_first, true, true);
    for (size_t split = 1; split <= bad.size(); ++split) {
        CAPTURE(split);
        auto trace = trace_member(decoder, bad, split, 1, 1, LARGE_MEMBER);
        ::test::check_error(trace, error_code::CorruptData, "RAR 5.0 data: repeat code at table position 0");
    }
}

TEST_CASE("RAR 2.9 table runs and deltas against the previous table decode at every split") {
    // Table one: 'A'-'D' have 3-bit codes and the end-of-block symbol 256 a 1-bit code.
    const std::vector<u8> bc_a = table_lengths(PRECODE_SYMBOLS, {{{0, 1}, 2}, {{1, 2}, 3}, {{3, 4}, 3}, {{16, 20}, 3}});
    const std::vector<table_op> ops_a = {
        {0}, {17, 52}, {0},                  // 65 zeros, repeating a zero value
        {3}, {16, 0},                        // 'A'-'D'
        {18, 7}, {19, 127}, {19, 27}, {0},   // zeros up to 256
        {1},                                 // end of block
        {19, 127}, {18, 7},                  // zeros, the last run clamped at entry 404
    };
    const auto main_a = table_lengths(RAR29_LENGTHS, {{{'A', 'E'}, 3}, {{256, 257}, 1}});
    // Table two keeps table one and sends deltas: 'A'-'D' drop to zero, 'E'-'H' rise to 3.
    const std::vector<u8> bc_b = table_lengths(PRECODE_SYMBOLS, {{{0, 1}, 2}, {{3, 4}, 3}, {{13, 14}, 3}, {{16, 20}, 3}});
    const std::vector<table_op> ops_b = {
        {0}, {17, 52}, {0},
        {13}, {16, 0},                       // (13 + 3) & 15 = 0, then repeat the new value
        {3}, {16, 0},
        {18, 7}, {19, 127}, {19, 24},
        {0},                                 // 256 keeps its length
        {19, 127}, {18, 7},
    };
    const auto main_b = table_lengths(RAR29_LENGTHS, {{{'E', 'I'}, 3}, {{256, 257}, 1}});

    msb_bit_writer w;
    w.put(0, 1); // LZ
    w.put(0, 1); // discard the previous table
    put_tables(w, bc_a, ops_a);
    put_symbols(w, main_a, text_symbols("ABCDDCBA"));
    put_symbols(w, main_a, {256});
    w.put(1, 1); // new table follows
    w.align();
    w.put(0, 1);
    w.put(1, 1); // keep the previous table for deltas
    put_tables(w, bc_b, ops_b);
    put_symbols(w, main_b, text_symbols("EFGHHGFE"));
    put_symbols(w, main_b, {256});
    w.put(0, 2); // end of file

    rar_29_decompressor decoder;
    check_rar_stream(decoder, w.bytes, "ABCDDCBAEFGHHGFE");

    msb_bit_writer repeat_first;
    repeat_first.put(0, 2);
    put_tables(repeat_first, bc_a, {{16, 0}});
    for (size_t split = 1; split <= repeat_first.bytes.size(); ++split) {
        CAPTURE(split);
        auto trace = trace_member(decoder, repeat_first.bytes, split, 1, 1, LARGE_MEMBER);
        // rar29-lz.md sections 4.2 and 11.2
        ::test::check_error(trace, error_code::CorruptData, "RAR 2.9 data: repeat code at table position 0");
    }
}

namespace {

// A pre-code in which every symbol has a code: 0-11 four bits, 12-19 five bits.
const std::vector<u8> FULL_PRECODE = table_lengths(PRECODE_SYMBOLS, {{{0, 12}, 4}, {{12, 20}, 5}});

// The table entries that send `lengths`: zero runs as symbols 18 and 19, every other length
// as its difference from `previous` modulo 16 (RAR 2.9; empty for RAR5, which sends lengths).
std::vector<table_op> length_ops(const std::vector<u8>& lengths, const std::vector<u8>& previous = {}) {
    std::vector<table_op> ops;
    for (size_t i = 0; i < lengths.size();) {
        size_t zeros = 0;
        while (i + zeros < lengths.size() && lengths[i + zeros] == 0 && zeros < 138) ++zeros;
        if (zeros >= 3) {
            ops.push_back(zeros >= 11 ? table_op{19, static_cast<unsigned>(zeros - 11)}
                                      : table_op{18, static_cast<unsigned>(zeros - 3)});
            i += zeros;
            continue;
        }
        const unsigned before = previous.empty() ? 0 : previous[i];
        ops.push_back({(lengths[i] - before) & 15u});
        ++i;
    }
    return ops;
}

// Every split of `stream` ends with CorruptData and `message`.
void check_rar_corrupt(decompressor& decoder, const byte_vector& stream, std::string_view message) {
    for (size_t split = 1; split <= stream.size(); ++split) {
        CAPTURE(split);
        for (size_t chunk : {size_t{1}, stream.size()}) {
            auto trace = trace_member(decoder, stream, split, chunk, 7, LARGE_MEMBER);
            ::test::check_error(trace, error_code::CorruptData);
            CHECK(trace.error().message() == message);
        }
    }
}

// RAR5 lengths: main code, then 64 distance, 16 alignment and 44 length lengths.
constexpr size_t RAR5_DISTANCE = 306;
constexpr size_t RAR5_ALIGNMENT = RAR5_DISTANCE + 64;
// RAR 2.9 lengths: main code, then 60 distance, 17 low-bits and 28 repeat-length lengths.
constexpr size_t RAR29_REPEAT_LENGTH = 299 + 60 + 17;

} // namespace

TEST_CASE("RAR5 refuses over-subscribed code lengths as soon as it reads them") {
    // common.md section 3: a set that over-fills the code space is CorruptData when the
    // table is read, although these blocks decode no symbol from it.
    const auto main_over = table_lengths(RAR5_LENGTHS, {{{'a', 'd'}, 1}});
    const auto alignment_over = table_lengths(RAR5_LENGTHS, {{{'a', 'c'}, 1}, {{RAR5_ALIGNMENT, RAR5_ALIGNMENT + 16}, 3}});
    rar5_decompressor decoder;
    for (const auto* lengths : {&main_over, &alignment_over}) {
        msb_bit_writer body;
        put_tables(body, FULL_PRECODE, length_ops(*lengths));
        byte_vector stream;
        put_rar5_block(stream, body, true, true);
        check_rar_corrupt(decoder, stream, "RAR 5.0 data: over-subscribed code lengths");
    }
    // The pre-code itself: three 1-bit codes.
    msb_bit_writer body;
    put_tables(body, table_lengths(PRECODE_SYMBOLS, {{{0, 3}, 1}}), {});
    byte_vector stream;
    put_rar5_block(stream, body, true, true);
    check_rar_corrupt(decoder, stream, "RAR 5.0 data: over-subscribed code lengths");

    // At exactly the full code space the set is complete and decodes.
    const auto full = table_lengths(RAR5_LENGTHS, {{{'a', 'c'}, 1}});
    msb_bit_writer good;
    put_tables(good, FULL_PRECODE, length_ops(full));
    put_symbols(good, full, text_symbols("abba"));
    byte_vector valid;
    put_rar5_block(valid, good, true, true);
    check_rar_stream(decoder, valid, "abba");
}

TEST_CASE("RAR5 accepts incomplete codes and refuses the bit strings they leave undefined") {
    // common.md section 3: a single code, or none, is a valid table; only reaching a bit
    // string that begins no code is CorruptData.
    rar5_decompressor decoder;
    const auto x_only = table_lengths(RAR5_LENGTHS, {{{'x', 'y'}, 1}});
    msb_bit_writer ok;
    put_tables(ok, FULL_PRECODE, length_ops(x_only));
    put_symbols(ok, x_only, text_symbols("xxxx"));
    byte_vector valid;
    put_rar5_block(valid, ok, true, true);
    check_rar_stream(decoder, valid, "xxxx");

    msb_bit_writer bad;
    put_tables(bad, FULL_PRECODE, length_ops(x_only));
    put_symbols(bad, x_only, text_symbols("xx"));
    bad.put(1, 1); // 'x' is "0"; "1" begins no code
    bad.put(0, 3);
    byte_vector undefined;
    put_rar5_block(undefined, bad, true, true);
    check_rar_corrupt(decoder, undefined, "RAR 5.0 data: undefined prefix code");

    // The distance code is empty: a new match has no distance slot to decode.
    const auto match_only = table_lengths(RAR5_LENGTHS, {{{'a', 'b'}, 1}, {{262, 263}, 1}});
    msb_bit_writer empty;
    put_tables(empty, FULL_PRECODE, length_ops(match_only));
    put_symbols(empty, match_only, {'a', 'a', 262});
    empty.put(0, 4);
    byte_vector no_distance;
    put_rar5_block(no_distance, empty, true, true);
    check_rar_corrupt(decoder, no_distance, "RAR 5.0 data: undefined prefix code");

    // One code of the longest length, 15 bits, and a complete set that reaches 15 bits.
    const auto q_only = table_lengths(RAR5_LENGTHS, {{{'q', 'r'}, 15}});
    msb_bit_writer single;
    put_tables(single, FULL_PRECODE, length_ops(q_only));
    put_symbols(single, q_only, text_symbols("qqq"));
    byte_vector longest;
    put_rar5_block(longest, single, true, true);
    check_rar_stream(decoder, longest, "qqq");

    auto deep = table_lengths(RAR5_LENGTHS, {{{'o', 'q'}, 15}});
    for (u8 n = 1; n <= 14; ++n) deep[static_cast<size_t>('a' + n - 1)] = n;
    msb_bit_writer staircase;
    put_tables(staircase, FULL_PRECODE, length_ops(deep));
    put_symbols(staircase, deep, text_symbols("ponmlkjihgfedcbaop"));
    byte_vector complete;
    put_rar5_block(complete, staircase, true, true);
    check_rar_stream(decoder, complete, "ponmlkjihgfedcbaop");
}

TEST_CASE("RAR 2.9 refuses over-subscribed code lengths and undefined bit strings") {
    rar_29_decompressor decoder;
    // common.md section 3, for the main code and for the last of the four codes.
    const auto main_over = table_lengths(RAR29_LENGTHS, {{{'A', 'D'}, 1}});
    const auto repeat_over =
        table_lengths(RAR29_LENGTHS, {{{'A', 'B'}, 1}, {{256, 257}, 1}, {{RAR29_REPEAT_LENGTH, RAR29_LENGTHS}, 4}});
    for (const auto* lengths : {&main_over, &repeat_over}) {
        msb_bit_writer w;
        w.put(0, 2); // LZ, previous lengths zero
        put_tables(w, FULL_PRECODE, length_ops(*lengths));
        check_rar_corrupt(decoder, w.bytes, "RAR 2.9 data: over-subscribed code lengths");
    }

    // 'A' is "0" and the end of block "10"; "11" begins no code.
    const auto incomplete = table_lengths(RAR29_LENGTHS, {{{'A', 'B'}, 1}, {{256, 257}, 2}});
    msb_bit_writer ok;
    ok.put(0, 2);
    put_tables(ok, FULL_PRECODE, length_ops(incomplete));
    put_symbols(ok, incomplete, {'A', 'A', 'A', 256});
    ok.put(0, 2);
    check_rar_stream(decoder, ok.bytes, "AAA");

    msb_bit_writer bad;
    bad.put(0, 2);
    put_tables(bad, FULL_PRECODE, length_ops(incomplete));
    put_symbols(bad, incomplete, {'A'});
    bad.put(3, 2);
    bad.put(0, 6);
    check_rar_corrupt(decoder, bad.bytes, "RAR 2.9 data: undefined prefix code");
}

namespace {

// After a table error, a second decompress_some without reset() gives the same error: the
// decoder neither reads on from where the first call stopped nor touches state it left
// half-made. Input whole or a byte per call; the second call gets the input the first did.
void check_error_repeats(decompressor& decoder, const byte_vector& stream, std::string_view message) {
    for (const size_t chunk : {stream.size(), size_t{1}}) {
        CAPTURE(chunk);
        decoder.reset();
        if (decoder.requires_output_size()) decoder.set_expected_output_size(LARGE_MEMBER);
        std::vector<byte> out(64);
        size_t consumed = 0;
        const auto call = [&] {
            const size_t n = std::min(chunk, stream.size() - consumed);
            return decoder.decompress_some(byte_span(stream).subspan(consumed, n), out, consumed + n == stream.size());
        };
        auto r = call();
        for (int calls = 0; r && calls < 10000; ++calls) {
            REQUIRE_FALSE(r->finished());
            consumed += r->bytes_read;
            r = call();
        }
        ::test::check_error(r, error_code::CorruptData);
        CHECK(r.error().message() == message);
        for (int again = 0; again < 2; ++again) {
            CAPTURE(again);
            const auto repeated = call();
            ::test::check_error(repeated, error_code::CorruptData);
            CHECK(repeated.error().message() == message);
        }
    }
}

} // namespace

TEST_CASE("RAR5 and RAR 2.9 table errors repeat on the next call without a reset") {
    // The errors of a list of code lengths and of the codes built from it (common.md section
    // 3): a copy run at position 0, an over-subscribed pre-code, a pre-code bit string that
    // begins no code, and over-subscribed code lengths.
    using writer = void (*)(msb_bit_writer&);
    const std::vector<std::pair<writer, std::string_view>> list_errors = {
        {[](msb_bit_writer& w) { put_tables(w, FULL_PRECODE, {{16, 0}, {0}, {0}}); }, "repeat code at table position 0"},
        {[](msb_bit_writer& w) {
             put_tables(w, table_lengths(PRECODE_SYMBOLS, {{{0, 3}, 1}}), {});
             w.put(0, 8);
         },
         "over-subscribed code lengths"},
        {[](msb_bit_writer& w) { // the one pre-code code is "0" (symbol 0); "1" begins none
             put_tables(w, table_lengths(PRECODE_SYMBOLS, {{{0, 1}, 1}}), {{0}});
             w.put(1, 1);
             w.put(0, 7);
         },
         "undefined prefix code"},
    };

    rar5_decompressor rar5;
    rar_29_decompressor rar29;
    for (const auto& [write, what] : list_errors) {
        CAPTURE(what);
        msb_bit_writer body;
        write(body);
        byte_vector stream;
        put_rar5_block(stream, body, true, true);
        check_error_repeats(rar5, stream, "RAR 5.0 data: " + std::string(what));

        msb_bit_writer w;
        w.put(0, 2); // LZ, previous lengths zero
        write(w);
        check_error_repeats(rar29, w.bytes, "RAR 2.9 data: " + std::string(what));
    }

    const auto main_over = table_lengths(RAR5_LENGTHS, {{{'a', 'd'}, 1}});
    msb_bit_writer body5;
    put_tables(body5, FULL_PRECODE, length_ops(main_over));
    byte_vector over5;
    put_rar5_block(over5, body5, true, true);
    check_error_repeats(rar5, over5, "RAR 5.0 data: over-subscribed code lengths");
    msb_bit_writer over29;
    over29.put(0, 2);
    put_tables(over29, FULL_PRECODE, length_ops(table_lengths(RAR29_LENGTHS, {{{'A', 'D'}, 1}})));
    check_error_repeats(rar29, over29.bytes, "RAR 2.9 data: over-subscribed code lengths");
}


TEST_CASE("RAR 1.5 and RAR5 streams cut at final input name their codec") {
    // RAR 1.5: the text member of testdata/rar/v15 cut after 100 bytes, given whole or
    // as one byte and the rest.
    {
        const auto data = ::test::read_file(::test::rar_dir() / "v15" / "text15.rar");
        auto archive = rar_archive::open(data);
        REQUIRE(archive);
        const auto& file = (*archive)->files().front();
        const auto cut = byte_span(data).subspan(file.folder_offset, 100);
        byte_vector output(file.uncompressed_size);
        rar_15_decompressor decoder;
        decoder.set_expected_output_size(output.size());
        auto whole = decoder.decompress_some(cut, output, true);
        ::test::check_error(whole, error_code::InputBufferUnderflow, "RAR 1.5 data ends early");
        decoder.reset();
        decoder.set_expected_output_size(output.size());
        auto first = decoder.decompress_some(cut.first(1), output, false);
        REQUIRE(first.has_value());
        CHECK(first->status == decode_status::needs_more_input);
        auto rest = decoder.decompress_some(cut.subspan(first->bytes_read), output, true);
        ::test::check_error(rest, error_code::InputBufferUnderflow, "RAR 1.5 data ends early");
    }

    // RAR5: a member cut inside its first block header, after the flags byte.
    auto data = ::test::read_file(::test::rar_dir() / "solid_test.rar");
    auto archive = rar_archive::open(data);
    REQUIRE(archive);
    REQUIRE_FALSE((*archive)->files().empty());
    const auto& file = (*archive)->files().front();
    const auto packed = byte_span(data).subspan(file.folder_offset, file.compressed_size);
    const size_t header = 2 + static_cast<size_t>(((packed[0] >> 3) & 3) + 1);
    REQUIRE(packed.size() > header);
    for (size_t n = 1; n < header; ++n) {
        CAPTURE(n);
        byte_vector output(64);
        rar5_decompressor decoder;
        decoder.set_expected_output_size(output.size());
        auto cut = decoder.decompress_some(packed.first(n), output, true);
        ::test::check_error(cut, error_code::InputBufferUnderflow, "RAR 5.0 data ends early");
    }
}

namespace {
    // A member's packed data and its contents, which must have unrar's CRC.
    struct rar29_member {
        byte_vector archive;
        size_t offset = 0;
        size_t size = 0;
        byte_vector expected;

        [[nodiscard]] byte_span packed() const { return byte_span(archive).subspan(offset, size); }
    };

    rar29_member rar29_member_of(const std::filesystem::path& path, const std::string& name, u32 crc) {
        CAPTURE(path);
        CAPTURE(name);
        rar29_member member;
        member.archive = ::test::read_file(path);
        auto archive = rar_archive::open(member.archive);
        REQUIRE(archive);
        for (const auto& file : (*archive)->files()) {
            if (file.name != name) continue;
            auto data = (*archive)->extract(file);
            REQUIRE_MESSAGE(data, (data ? std::string() : std::string(data.error().message())));
            REQUIRE(eval_crc_32(*data) == crc);
            member.expected = std::move(*data);
            member.offset = static_cast<size_t>(file.folder_offset);
            member.size = static_cast<size_t>(file.compressed_size);
            return member;
        }
        FAIL("no member " << name);
        return member;
    }
}

TEST_CASE("RAR 2.9 PPM and LZ blocks switch at every split of their input") {
    const auto v29 = ::test::rar_dir() / "v29";
    rar_29_decompressor decoder;
    const auto small = rar29_member_of(v29 / "ppm_switch.rar", "ppm_switch.txt", 0x8D9996BE);
    check_splits(decoder, small.packed(), small.expected);
    const auto member = rar29_member_of(v29 / "ppm_lz.rar", "ppm_lz.txt", 0x3D3BDF48);
    for (size_t input : {1u, 5u, 4099u}) {
        for (size_t output : {1u, 7u}) {
            CAPTURE(input);
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(member.expected.size());
            CHECK(decompress_chunked(decoder, member.packed(), input, output) == member.expected);
        }
    }
}

// A PPM symbol waits for 1 KiB of input unless the input is final, so where a block's
// input is split decides only where decoding pauses: input in 1-byte chunks pauses it
// at every point. A member smaller than that is split at every byte.
TEST_CASE("RAR 2.9 PPM members decode with limited output and split input") {
    const auto path = ::test::rar_dir() / "libarchive" / "test_read_format_rar_compress_best.rar";
    rar_29_decompressor decoder;
    const auto member = rar29_member_of(path, "LibarchiveAddingTest.html", 0x5E05A663);
    for (size_t input : {size_t(1), size_t(3), size_t(7), member.size}) {
        for (size_t output : {1u, 7u, 20111u}) {
            CAPTURE(input);
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(member.expected.size());
            CHECK(decompress_chunked(decoder, member.packed(), input, output) == member.expected);
        }
    }
    const auto small = rar29_member_of(path, "testdir/test.txt", 0xBEC8A242);
    check_splits(decoder, small.packed(), small.expected);
    for (size_t output : {1u, 7u}) {
        CAPTURE(output);
        decoder.reset();
        decoder.set_expected_output_size(small.expected.size());
        CHECK(decompress_chunked(decoder, small.packed(), small.size, output) == small.expected);
    }
}

TEST_CASE("RAR 2.9 PPM and LZ blocks of a 230 MiB member resume across chunks") {
    const auto data = ::test::read_file(::test::rar_dir() / "libarchive" /
                                        "test_read_format_rar_ppmd_lzss_conversion.rar");
    auto archive = rar_archive::open(data);
    REQUIRE(archive);
    REQUIRE((*archive)->files().size() == 1);
    const auto& file = (*archive)->files().front();
    const auto packed = byte_span(data).subspan(file.folder_offset, file.compressed_size);
    rar_29_decompressor decoder;
    for (size_t input : {1u, 4099u}) {
        CAPTURE(input);
        decoder.reset();
        decoder.set_expected_output_size(241647978);
        const auto r = stream_decode(decoder, packed, fixed_chunks(input, 65536), {241647978});
        REQUIRE_MESSAGE(r.finished, r.describe());
        CHECK(r.consumed == packed.size());
        CHECK(r.output.size() == 241647978);
        CHECK(eval_crc_32(r.output) == 0xF72B4477);
    }
}

TEST_CASE("RAR 3.x filters apply at every split of the input and with limited output") {
    rar_29_decompressor decoder;
    const auto member = rar29_member_of(::test::rar_dir() / "v29" / "filters.rar", "filters1.bin", 0xE33A235D);
    check_splits(decoder, member.packed(), member.expected);
    const auto exe = rar29_member_of(::test::rar_dir() / "libarchive" / "test_read_format_rar_filter.rar",
                                     "bsdcat.exe", 0x4DB10349);
    for (const auto* m : {&member, &exe}) {
        for (size_t output : {1u, 7u}) {
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(m->expected.size());
            CHECK(decompress_chunked(decoder, m->packed(), 3, output) == m->expected);
        }
    }
}

namespace {
    struct rar29_solid_member {
        const char* name;
        u32 crc;
    };

    // One solid decoder takes the members in turn, each in chunks of `input` bytes with
    // `output` bytes of space at a time.
    void check_solid_chunks(const std::filesystem::path& path, std::initializer_list<rar29_solid_member> members) {
        std::vector<rar29_member> packed;
        for (const auto& m : members) packed.push_back(rar29_member_of(path, m.name, m.crc));
        rar_29_decompressor decoder;
        for (size_t input : {1u, 2u, 3u, 7u, 64u}) {
            for (size_t output : {1u, 7u, 4096u}) {
                CAPTURE(input);
                CAPTURE(output);
                decoder.reset();
                decoder.set_solid_mode(true);
                for (const auto& member : packed) {
                    decoder.set_expected_output_size(member.expected.size());
                    CHECK(decompress_chunked(decoder, member.packed(), input, output) == member.expected);
                }
            }
        }
    }
}

TEST_CASE("RAR 2.9 solid members that keep the tables decode in chunks of any size") {
    const auto v29 = ::test::rar_dir() / "v29";
    check_solid_chunks(v29 / "solid_lz.rar",
                       {{"a.txt", 0x30A448EF}, {"b.txt", 0xE2E11496}, {"c.txt", 0x5800762C}, {"d.txt", 0x7B525128}});
    check_solid_chunks(v29 / "rar4_solid.rar",
                       {{"a.txt", 0xEE5A6E55}, {"b.txt", 0xA9FA1485}, {"c.txt", 0x949A3D35}, {"d.txt", 0x26BAE125}});
}

TEST_CASE("RAR 2.9 PPM end markers restart the model for the next member in chunks of any size") {
    check_solid_chunks(::test::rar_dir() / "v29" / "ppm_end.rar",
                       {{"end_escape.txt", 0xD0B1C97B}, {"after_escape.txt", 0xCF1FCADF},
                        {"end_match.txt", 0x8DA851DF}, {"after_match.txt", 0x4846C0D4},
                        {"end_run.txt", 0xA704FD50}, {"after_run.txt", 0xD9F75D35},
                        {"end_filter.txt", 0xC17BF8EC}, {"after_filter.txt", 0x49048530},
                        {"end_symbol.txt", 0xFD8E6BB6}, {"after_symbol.txt", 0x27659259}});
}

TEST_CASE("RAR 2.9 data that ends early at the final input is an input underflow") {
    // Each prefix of a member, given as the whole final input, ends with
    // InputBufferUnderflow, wherever it is cut: inside an item, inside a block header or
    // where a block would start (rar29-lz.md §11.1). Only a cut after the last byte of
    // output, before or inside the end code, decodes in full. Returns the number of
    // prefixes that decode in full.
    const auto check_prefixes = [](const rar29_member& member) {
        rar_29_decompressor decoder;
        byte_vector out(member.expected.size());
        size_t full = 0;
        for (size_t n = 0; n < member.size; ++n) {
            CAPTURE(n);
            decoder.reset();
            const auto result = decoder.decompress(member.packed().first(n), out);
            if (result) {
                CHECK(*result == member.expected.size());
                CHECK(out == member.expected);
                ++full;
            } else {
                CHECK(result.error().code() == error_code::InputBufferUnderflow);
                const auto message = std::string(result.error().message());
                CHECK_MESSAGE((message == "RAR 2.9 data ends early" || message == "RAR 2.9 PPM data ends early"),
                              message);
            }
        }
        return full;
    };
    const auto v29 = ::test::rar_dir() / "v29";
    CHECK(check_prefixes(rar29_member_of(v29 / "solid_lz.rar", "a.txt", 0x30A448EF)) <= 2);
    CHECK(check_prefixes(rar29_member_of(v29 / "filters.rar", "filters1.bin", 0xE33A235D)) <= 2);
    // After the last byte of PPM output come the end marker's symbols and the range
    // decoder's last bytes.
    CHECK(check_prefixes(rar29_member_of(v29 / "ppm_switch.rar", "ppm_switch.txt", 0x8D9996BE)) <= 16);
    // WinRAR's PPM.
    const auto best = ::test::rar_dir() / "libarchive" / "test_read_format_rar_compress_best.rar";
    CHECK(check_prefixes(rar29_member_of(best, "testdir/test.txt", 0xBEC8A242)) <= 16);
}

TEST_CASE("RAR 3.x filter resets give one result at every split") {
    const auto v29 = ::test::rar_dir() / "v29";
    rar_29_decompressor decoder;
    // A definition numbered 0 drops the filters whose blocks are not complete where it comes
    // and leaves the others to be applied, wherever the input was split before it.
    for (const auto& [name, crc] : {std::pair{"waiting.bin", 0x5BE95EACu}, std::pair{"complete_100.bin", 0x9D3A56E3u},
                                    std::pair{"complete_40000.bin", 0x82B90117u}}) {
        const std::string member_name = name;
        CAPTURE(member_name);
        const auto member = rar29_member_of(v29 / "filter_reset.rar", name, crc);
        check_splits(decoder, member.packed(), member.expected);
        for (size_t output : {1u, 7u}) {
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(member.expected.size());
            CHECK(decompress_chunked(decoder, member.packed(), 3, output) == member.expected);
        }
    }

}

TEST_CASE("RAR 3.x filter limit gives one result at every split") {
    const auto v29 = ::test::rar_dir() / "v29";
    rar_29_decompressor decoder;
    // The limit counts the filters waiting for their blocks, whatever was delivered.
    const auto complete = rar29_member_of(v29 / "filter_many.rar", "many_complete.bin", 0x5923DFE1);
    // Even with all input available the decoder must drain the completed filters
    // before accepting another batch. The 8,300 one-byte blocks remain valid.
    decoder.set_expected_output_size(complete.expected.size());
    std::array<byte, 1> first{};
    auto initial = decoder.decompress_some(complete.packed(), first, true);
    REQUIRE(initial);
    CHECK(initial->bytes_read < complete.packed().size());
    CHECK(initial->bytes_written == 1);
    CHECK(first[0] == complete.expected[0]);
    for (size_t input : {size_t(1), size_t(7), size_t(1023), size_t(1024), size_t(4099), complete.size}) {
        for (size_t output : {size_t(1), size_t(7), complete.expected.size()}) {
            CAPTURE(input);
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(complete.expected.size());
            CHECK(decompress_chunked(decoder, complete.packed(), input, output) == complete.expected);
        }
    }
    const auto data = ::test::read_file(v29 / "filter_many.rar");
    auto archive = rar_archive::open(data);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    const auto found = std::find_if(files.begin(), files.end(), [](const auto& f) { return f.name == "many_waiting.bin"; });
    REQUIRE(found != files.end());
    const auto& file = *found;
    const auto waiting = byte_span(data).subspan(static_cast<size_t>(file.folder_offset),
                                                 static_cast<size_t>(file.compressed_size));
    byte_vector out(4096);
    for (size_t input : {size_t(1), size_t(7), size_t(1023), size_t(4099), waiting.size()}) {
        for (size_t output : {size_t(1), size_t(7), out.size()}) {
            CAPTURE(input);
            CAPTURE(output);
            decoder.reset();
            decoder.set_expected_output_size(static_cast<size_t>(file.uncompressed_size));
            size_t read = 0;
            std::optional<error> failure;
            while (!failure) {
                const size_t n = std::min(input, waiting.size() - read);
                // The bytes before the failure are not checked: each call writes at the start.
                const auto step = decoder.decompress_some(waiting.subspan(read, n), mutable_byte_span(out).first(output),
                                                          read + n == waiting.size());
                if (!step) {
                    failure = step.error();
                    break;
                }
                read += step->bytes_read;
                if (step->finished() || !step->progressed()) break;
            }
            REQUIRE(failure);
            // rar29-filters.md §2.4: the record that would add the 8194th waiting filter.
            CHECK(failure->code() == error_code::AllocationLimitExceeded);
        }
    }
}

TEST_CASE("RAR 3.x filters on empty blocks behind a block waiting for output") {
    // An E8 block's result goes out to a 1-byte destination while 100,000 filters on
    // empty blocks follow it. They are settled at once and replace nothing, so they take
    // no room while the block waits.
    const auto member =
        rar29_member_of(::test::rar_dir() / "v29" / "filter_many.rar", "empty_blocks.bin", 0x247CB1DF);
    rar_29_decompressor decoder;
    decoder.set_expected_output_size(member.expected.size());
    byte_vector one(1);
    byte_vector out;
    size_t read = 0;
    for (;;) {
        const auto step = decoder.decompress_some(member.packed().subspan(read), one, true);
        REQUIRE(step);
        read += step->bytes_read;
        out.insert(out.end(), one.begin(), one.begin() + static_cast<std::ptrdiff_t>(step->bytes_written));
        if (step->finished()) break;
        REQUIRE(step->progressed());
    }
    CHECK(out == member.expected);
    CHECK(read == member.size);
}

// RAR 2.9 fixtures written by testdata/rar/v29c/make_v29c.py from the specifications,
// listed in v29c.lst with the result Crate gives for each member.
namespace {
    struct v29c_member {
        std::string name;
        size_t size = 0;
        u32 crc = 0;
        std::string expect;
        bool stored = false;
        unsigned dictionary_bits = 0;
        bool solid = false;
        byte_span packed;
    };

    struct v29c_archive {
        std::string name;
        byte_vector data;
        std::vector<v29c_member> members;
    };

    std::vector<v29c_archive> load_v29c() {
        const auto dir = ::test::rar_dir() / "v29c";
        const auto listing = ::test::read_file(dir / "v29c.lst");
        std::vector<v29c_archive> archives;
        std::istringstream lines(std::string(listing.begin(), listing.end()));
        for (std::string line; std::getline(lines, line);) {
            if (line.empty() || line[0] == '#') continue;
            std::istringstream fields(line);
            std::string archive_name, method;
            v29c_member member;
            std::string crc;
            fields >> archive_name >> member.name >> member.size >> crc >> member.expect >> method >>
                member.dictionary_bits >> member.solid;
            REQUIRE(fields);
            member.crc = static_cast<u32>(std::stoul(crc, nullptr, 16));
            member.stored = method == "stored";
            if (archives.empty() || archives.back().name != archive_name) {
                archives.push_back({archive_name, ::test::read_file(dir / archive_name), {}});
            }
            archives.back().members.push_back(member);
        }
        for (auto& archive : archives) {
            CAPTURE(archive.name);
            auto opened = rar_archive::open(archive.data);
            REQUIRE(opened);
            const auto& files = (*opened)->files();
            REQUIRE(files.size() == archive.members.size());
            for (size_t i = 0; i < files.size(); ++i) {
                REQUIRE(files[i].name == archive.members[i].name);
                archive.members[i].packed = byte_span(archive.data).subspan(
                    static_cast<size_t>(files[i].folder_offset), static_cast<size_t>(files[i].compressed_size));
            }
        }
        REQUIRE(archives.size() >= 10);
        return archives;
    }

    error_code v29c_code(const std::string& name) {
        static const std::map<std::string, error_code> codes{
            {"InvalidMatchDistance", error_code::InvalidMatchDistance},
            {"UnsupportedCompression", error_code::UnsupportedCompression},
            {"CorruptData", error_code::CorruptData},
            {"InputBufferUnderflow", error_code::InputBufferUnderflow},
            {"AllocationLimitExceeded", error_code::AllocationLimitExceeded}};
        REQUIRE(codes.count(name) == 1);
        return codes.at(name);
    }

    // How a member's input and output are offered: `first` input bytes in the first call
    // (0: all), then `piece` bytes per call (0: all the rest), and `room` output bytes.
    struct v29c_schedule {
        size_t first = 0;
        size_t piece = 0;
        size_t room = 1 << 20;
    };

    // Decodes one member with the schedule. A failed member's error must come back, the
    // same, from every later call.
    result_t<byte_vector> decode_v29c(rar_29_decompressor& decoder, const v29c_member& member,
                                      const v29c_schedule& schedule) {
        decoder.set_dictionary_size(size_t{0x10000} << member.dictionary_bits);
        decoder.set_expected_output_size(member.size);
        byte_vector out;
        byte_vector buffer(schedule.room);
        const auto input = member.packed;
        size_t read = 0;
        for (size_t calls = 0;; ++calls) {
            REQUIRE(calls <= input.size() + member.size + 2);
            size_t n = input.size() - read;
            if (calls == 0 && schedule.first) n = std::min(n, schedule.first);
            if (calls > 0 && schedule.piece) n = std::min(n, schedule.piece);
            const bool final = read + n == input.size();
            const auto step = decoder.decompress_some(input.subspan(read, n), buffer, final);
            if (!step) {
                for (int again = 0; again < 2; ++again) {
                    const auto repeated = decoder.decompress_some(input.subspan(read, n), buffer, final);
                    ::test::check_error(repeated, step.error().code());
                    CHECK(repeated.error().message() == step.error().message());
                }
                return make_unexpected(step.error());
            }
            REQUIRE(step->bytes_read <= n);
            REQUIRE(step->bytes_written <= buffer.size());
            read += step->bytes_read;
            out.insert(out.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(step->bytes_written));
            if (step->finished()) break;
            REQUIRE(step->progressed());
        }
        CHECK(read == input.size());
        return out;
    }

    // Decodes an archive's members in turn, a solid member with the decoder the member
    // before it used, and checks each against v29c.lst.
    void check_v29c(const v29c_archive& archive, const v29c_schedule& schedule) {
        rar_29_decompressor decoder(true);
        for (const auto& member : archive.members) {
            if (member.stored) continue;
            CAPTURE(member.name);
            if (!member.solid) {
                decoder.reset();
                decoder.set_solid_mode(true);
            }
            const auto result = decode_v29c(decoder, member, schedule);
            if (member.expect == "OK") {
                REQUIRE_MESSAGE(result, (result ? "" : std::string(result.error().message())));
                CHECK(result->size() == member.size);
                CHECK(eval_crc_32(*result) == member.crc);
            } else {
                ::test::check_error(result, v29c_code(member.expect));
            }
        }
    }
}

TEST_CASE("RAR 2.9 fixtures from the specification decode as v29c.lst says, whole and in pieces") {
    for (const auto& archive : load_v29c()) {
        CAPTURE(archive.name);
        size_t packed = 0;
        for (const auto& member : archive.members) packed = std::max(packed, member.packed.size());
        std::vector<v29c_schedule> schedules{{0, 0, 1 << 20}, {0, 0, 4096}, {4099, 4099, 65536}};
        if (packed < 20000 && !archive.name.starts_with("held")) {
            schedules.push_back({1, 1, 1});
            schedules.push_back({3, 3, 7});
            for (size_t split = 1; split < packed; split += std::max<size_t>(1, packed / 97)) {
                schedules.push_back({split, 0, 1 << 20});
            }
        }
        for (const auto& schedule : schedules) {
            CAPTURE(schedule.first);
            CAPTURE(schedule.piece);
            CAPTURE(schedule.room);
            check_v29c(archive, schedule);
        }
    }
}

TEST_CASE("RAR 2.9 fixtures extract through the archive reader with their CRCs") {
    for (const auto& archive : load_v29c()) {
        CAPTURE(archive.name);
        auto opened = rar_archive::open(archive.data);
        REQUIRE(opened);
        for (size_t i = 0; i < archive.members.size(); ++i) {
            const auto& member = archive.members[i];
            CAPTURE(member.name);
            const auto data = (*opened)->extract((*opened)->files()[i]);
            // A member after a failed one in its solid group continues the stream where the
            // failed member left it (rar29-lz.md §11.3) and extracts with its own CRC.
            if (member.expect != "OK") {
                CHECK_FALSE(data);
            } else {
                REQUIRE_MESSAGE(data, (data ? "" : std::string(data.error().message())));
                CHECK(eval_crc_32(*data) == member.crc);
            }
        }
        // The same members extracted in reverse order: each one replays the members before
        // it, the failed ones included.
        for (size_t i = archive.members.size(); i-- > 0;) {
            const auto& member = archive.members[i];
            if (member.expect != "OK") continue;
            CAPTURE(member.name);
            auto again = rar_archive::open(archive.data);
            REQUIRE(again);
            const auto data = (*again)->extract((*again)->files()[i]);
            REQUIRE_MESSAGE(data, (data ? "" : std::string(data.error().message())));
            CHECK(eval_crc_32(*data) == member.crc);
        }
    }
}

TEST_CASE("RAR 2.9 data cut anywhere never decodes to wrong bytes") {
    // Each prefix of a member, as the whole final input: the member's bytes or an error.
    for (const auto& archive : load_v29c()) {
        CAPTURE(archive.name);
        for (const auto& member : archive.members) {
            if (member.stored || member.solid || member.expect != "OK" || member.packed.size() > 20000) continue;
            CAPTURE(member.name);
            rar_29_decompressor decoder;
            for (size_t n = 0; n < member.packed.size(); n += 1 + n / 50) {
                CAPTURE(n);
                decoder.reset();
                v29c_member cut = member;
                cut.packed = member.packed.first(n);
                const auto result = decode_v29c(decoder, cut, {});
                if (result) CHECK(eval_crc_32(*result) == member.crc);
            }
        }
    }
}

TEST_CASE("RAR 2.9 needs the member size and refuses members above the member cap") {
    rar_29_decompressor decoder;
    byte_vector out(16);
    const byte_vector input{0x00, 0x00};
    const auto no_size = decoder.decompress_some(input, out, true);
    ::test::check_error(no_size, error_code::InvalidParameter);
    decoder.set_expected_output_size((size_t{1} << 30) + 1);
    for (int again = 0; again < 2; ++again) {
        const auto refused = decoder.decompress_some(input, out, true);
        ::test::check_error(refused, error_code::AllocationLimitExceeded);
    }
    // The next member is decoded as usual.
    const auto archives = load_v29c();
    const auto& member = archives[2].members[0];
    REQUIRE(member.name == "e8.bin");
    const auto result = decode_v29c(decoder, member, {});
    REQUIRE(result);
    CHECK(eval_crc_32(*result) == member.crc);
}

TEST_CASE("RAR 2.9 reset returns a decoder to the state of a new one") {
    const auto archives = load_v29c();
    const auto solid = std::find_if(archives.begin(), archives.end(), [](const auto& a) { return a.name == "solid.rar"; });
    REQUIRE(solid != archives.end());
    const auto& first = solid->members[0];
    const auto& second = solid->members[1];
    REQUIRE(second.solid);
    rar_29_decompressor decoder(true);
    REQUIRE(decode_v29c(decoder, first, {}));
    decoder.reset();
    // The second member continues the first one's codes, which a reset decoder lacks.
    const auto alone = decode_v29c(decoder, second, {});
    CHECK((!alone || eval_crc_32(*alone) != second.crc));
    // A fresh first member after a reset must not silently re-enable solid mode.
    decoder.reset();
    REQUIRE(decode_v29c(decoder, first, {}));
    const auto separate = decode_v29c(decoder, second, {});
    CHECK((!separate || eval_crc_32(*separate) != second.crc));
    // From a reset, as from a new decoder, the group decodes again.
    for (int round = 0; round < 2; ++round) {
        decoder.reset();
        decoder.set_solid_mode(true);
        const auto a = decode_v29c(decoder, first, {});
        REQUIRE(a);
        CHECK(eval_crc_32(*a) == first.crc);
        const auto b = decode_v29c(decoder, second, {});
        REQUIRE(b);
        CHECK(eval_crc_32(*b) == second.crc);
    }
    // A failed member does not leave a reset decoder failing.
    const auto failed = std::find_if(archives.begin(), archives.end(), [](const auto& a) { return a.name == "fail_record.rar"; });
    REQUIRE(failed != archives.end());
    decoder.reset();
    CHECK_FALSE(decode_v29c(decoder, failed->members[0], {}));
    decoder.reset();
    const auto again = decode_v29c(decoder, first, {});
    REQUIRE(again);
    CHECK(eval_crc_32(*again) == first.crc);
}

TEST_CASE("RAR 2.9 decoders past a failure return the error at once for every kind of failure") {
    // The members of rar29-lz.md §11.3's two kinds: decoding goes on after a bad distance or
    // a refused filter, and stops after a bad record, an incomplete filter block or data
    // that runs out. Each later call returns the same error without reading or writing.
    for (const auto& archive : load_v29c()) {
        for (const auto& member : archive.members) {
            if (member.expect == "OK") continue;
            CAPTURE(archive.name);
            rar_29_decompressor decoder;
            const auto result = decode_v29c(decoder, member, {1, 1, 1});
            REQUIRE_FALSE(result);
            byte_vector out(64);
            for (int call = 0; call < 1000; ++call) {
                const auto again = decoder.decompress_some(member.packed, out, true);
                REQUIRE_FALSE(again);
                REQUIRE(again.error().code() == result.error().code());
            }
        }
    }
}

// RAR 1.5 (unpack versions 13 to 15). testdata/rar/v15/make_v15.py writes the fixtures
// with its own encoder; unrar 7.00 extracts them as that script's model decoder does.
namespace {
    struct rar15_member {
        std::string name;
        size_t size = 0;
        byte_span packed;
        bool compressed = true;
    };

    struct rar15_archive {
        byte_vector data;
        bool solid = false;
        std::vector<rar15_member> members;
    };

    // The file members of a fixture in archive order; `stored` names those not compressed.
    rar15_archive load_rar15(const std::string& name, const std::vector<std::string_view>& stored = {}) {
        CAPTURE(name);
        rar15_archive fixture;
        fixture.data = ::test::read_file(::test::rar_dir() / "v15" / name);
        auto archive = rar_archive::open(byte_span(fixture.data));
        REQUIRE(archive);
        fixture.solid = (*archive)->is_solid();
        for (const auto& file : (*archive)->files()) {
            if (file.is_directory) continue;
            rar15_member member;
            member.name = file.name;
            member.size = static_cast<size_t>(file.uncompressed_size);
            member.packed = byte_span(fixture.data).subspan(file.folder_offset, file.compressed_size);
            member.compressed = std::find(stored.begin(), stored.end(), file.name) == stored.end();
            fixture.members.push_back(std::move(member));
        }
        return fixture;
    }

    // A member's result: its bytes, or the error code that ended it, and how a call broke
    // the streaming contract, if one did.
    struct rar15_outcome {
        error_code code = error_code::Success;
        byte_vector bytes;
        std::string broken;
        bool operator==(const rar15_outcome&) const = default;

        [[nodiscard]] std::string describe() const {
            if (!broken.empty()) return broken;
            if (code != error_code::Success) return "error " + std::to_string(static_cast<int>(code));
            return std::to_string(bytes.size()) + " bytes";
        }
    };

    // Decodes one member from `packed`, offering input pieces of next_input() bytes and
    // output pieces of next_output() bytes, and notes in the result the first call that
    // breaks the streaming contract. The RAR 2.0 tests use it too.
    rar15_outcome decode_rar15(decompressor& decoder, byte_span packed, size_t size,
                               const std::function<size_t()>& next_input, const std::function<size_t()>& next_output) {
        rar15_outcome r;
        r.bytes.resize(size);
        decoder.set_expected_output_size(size);
        size_t read = 0;
        size_t written = 0;
        for (size_t calls = 0; calls <= packed.size() + size + 2; ++calls) {
            const size_t n = std::min(next_input(), packed.size() - read);
            const size_t m = std::min(next_output(), size - written);
            const bool final = read + n == packed.size();
            const bool offered = n > 0 || final;
            auto step = decoder.decompress_some(packed.subspan(read, n), mutable_byte_span(r.bytes).subspan(written, m),
                                                final);
            if (!step) {
                r.code = step.error().code();
                r.bytes.clear();
                return r;
            }
            if (step->bytes_read > n || step->bytes_written > m) {
                r.broken = "call " + std::to_string(calls) + " used more than it was given";
                return r;
            }
            read += step->bytes_read;
            written += step->bytes_written;
            if (step->finished()) {
                if (written != size) r.broken = "finished after " + std::to_string(written) + " bytes";
                return r;
            }
            // A call that offers input, or says there is no more, makes progress.
            if (offered && !step->progressed()) {
                r.broken = "call " + std::to_string(calls) + " made no progress";
                return r;
            }
        }
        r.broken = "no end of the member";
        return r;
    }

    std::function<size_t()> all_at_once() {
        return [] { return std::numeric_limits<size_t>::max(); };
    }

    // `first` bytes in the first call, then the rest.
    std::function<size_t()> first_then_rest(size_t first) {
        auto calls = std::make_shared<size_t>(0);
        return [calls, first] { return (*calls)++ == 0 ? first : std::numeric_limits<size_t>::max(); };
    }

    std::function<size_t()> random_pieces(std::shared_ptr<std::minstd_rand> rng, size_t maximum) {
        return [rng, maximum] { return 1 + (*rng)() % maximum; };
    }

    // Gives each member's input or output pieces afresh.
    using piece_schedule = std::function<std::function<size_t()>()>;

    piece_schedule each(std::function<size_t()> (*make)()) {
        return [make] { return make(); };
    }

    piece_schedule each_split(size_t first) {
        return [first] { return first_then_rest(first); };
    }

    piece_schedule each_random(std::shared_ptr<std::minstd_rand> rng, size_t maximum) {
        return [rng, maximum] { return random_pieces(rng, maximum); };
    }

    // The compressed members in archive order, with one decoder that is solid when the
    // archive is.
    std::vector<rar15_outcome> decode_rar15(const rar15_archive& fixture, const piece_schedule& input,
                                            const piece_schedule& output) {
        rar_15_decompressor decoder;
        decoder.set_solid_mode(fixture.solid);
        std::vector<rar15_outcome> outcomes;
        for (const auto& member : fixture.members) {
            if (member.compressed) {
                outcomes.push_back(decode_rar15(decoder, member.packed, member.size, input(), output()));
            }
        }
        return outcomes;
    }

    // Where a run's members differ from the whole-input run's, or "" when they do not.
    std::string difference(const std::vector<rar15_outcome>& got, const std::vector<rar15_outcome>& whole) {
        for (size_t k = 0; k < got.size() && k < whole.size(); ++k) {
            if (!(got[k] == whole[k])) {
                return "member " + std::to_string(k) + ": " + got[k].describe() + ", whole input: " +
                       whole[k].describe();
            }
        }
        return got.size() == whole.size() ? std::string() : "a different number of members";
    }

    // The first of a loop's failures, and how many there were; one check reports them.
    struct first_failure {
        std::string first;
        size_t count = 0;

        void note(const std::string& where, const std::string& what) {
            if (what.empty()) return;
            if (count++ == 0) first = where + ": " + what;
        }
        [[nodiscard]] std::string message() const {
            return std::to_string(count) + " failed; first: " + first;
        }
    };
}

TEST_SUITE("Rar15Decompressor") {
    TEST_CASE("RAR 1.5 flag bytes come from the flag list, as unrar decodes them") {
        // The flag byte is slot 6 of the flag list, 250 (11111010), whose first four
        // bits each give a literal (rar15.md section 5). The first literal is slot 2 of
        // the literal list, 2, which moves to slot 0; the next three are slot 0. The old
        // decoder wrote 01 02 01 02; unrar writes 02 02 02 02.
        const byte_vector packed{0x20, 0x40, 0x00, 0x00};
        const byte_vector expected{2, 2, 2, 2};
        rar_15_decompressor decoder;
        for (size_t split = 0; split <= packed.size(); ++split) {
            for (size_t room : {1u, 4u}) {
                CAPTURE(split);
                CAPTURE(room);
                decoder.reset();
                const auto r = decode_rar15(decoder, packed, expected.size(), first_then_rest(split),
                                            [room] { return room; });
                CHECK(r == rar15_outcome{error_code::Success, expected, {}});
            }
        }
        byte_vector output(expected.size());
        auto whole = decoder.decompress(packed, output);
        REQUIRE(whole);
        CHECK(output == expected);
    }

    TEST_CASE("RAR 1.5 members and solid groups decode alike from whole input and from any pieces") {
        struct fixture_members {
            std::string name;
            std::vector<std::string_view> stored;
        };
        const fixture_members fixtures[] = {
            {"text15.rar", {}},         {"kinds15.rar", {}},
            {"solid15.rar", {"DIR/B.TXT"}}, {"solid14.rar", {"S0.TXT", "S2.TXT"}},
            {"damaged15.rar", {}},      {"failed15.rar", {}},
            {"failed14.rar", {}},       {"cut15.rar", {}},
            {"overshoot15.rar", {}},    {"streak15.rar", {}},
            {"unset15.rar", {}},        {"badflag15.rar", {}},
            {"zeros15.rar", {}},        {"cross15.rar", {}},
        };
        auto rng = std::make_shared<std::minstd_rand>(15);
        for (const auto& [name, stored] : fixtures) {
            CAPTURE(name);
            const auto fixture = load_rar15(name, stored);
            const auto whole = decode_rar15(fixture, each(all_at_once), each(all_at_once));
            for (const auto& r : whole) CHECK_MESSAGE(r.broken.empty(), r.broken);
            // Whole input gives each member's result of the archive's own extraction.
            auto archive = rar_archive::open(byte_span(fixture.data));
            REQUIRE(archive);
            size_t k = 0;
            for (const auto& file : (*archive)->files()) {
                const auto member = std::find_if(fixture.members.begin(), fixture.members.end(),
                                                 [&](const rar15_member& m) { return m.name == file.name; });
                if (member == fixture.members.end() || !member->compressed) continue;
                CAPTURE(file.name);
                auto data = (*archive)->extract(file);
                REQUIRE(k < whole.size());
                if (data) {
                    CHECK(whole[k].code == error_code::Success);
                    CHECK(whole[k].bytes == *data);
                } else if (whole[k].code != error_code::Success) {
                    CHECK(whole[k].code == data.error().code());
                } else {
                    // The decoder succeeds; the archive rejects the bytes (RAR 1.4 group
                    // rule) or their checksum.
                    CHECK((data.error().code() == error_code::CorruptData ||
                           data.error().code() == error_code::InvalidChecksum));
                }
                ++k;
            }
            CHECK(k == whole.size());
            size_t largest = 0;
            for (const auto& m : fixture.members) largest = std::max(largest, m.packed.size());
            std::vector<size_t> splits;
            if (largest <= 1500) {
                for (size_t split = 0; split <= largest; ++split) splits.push_back(split);
            } else {
                for (int i = 0; i < 40; ++i) splits.push_back((*rng)() % (largest + 1));
            }
            first_failure failures;
            for (size_t split : splits) {
                failures.note("split " + std::to_string(split),
                              difference(decode_rar15(fixture, each_split(split), each(all_at_once)), whole));
            }
            for (size_t maximum : {1u, 3u, 7u, 64u}) {
                failures.note("pieces of up to " + std::to_string(maximum) + " bytes",
                              difference(decode_rar15(fixture, each_random(rng, maximum),
                                                      each_random(rng, 3 * maximum)),
                                         whole));
            }
            CHECK_MESSAGE(failures.count == 0, failures.message());
        }
    }

    TEST_CASE("RAR 1.5 data cut anywhere fails with InputBufferUnderflow, never with short output") {
        const auto fixture = load_rar15("text15.rar");
        const auto& member = fixture.members.front();
        rar_15_decompressor decoder;
        auto rng = std::make_shared<std::minstd_rand>(1);
        const rar15_outcome underflow{error_code::InputBufferUnderflow, {}, {}};
        first_failure failures;
        for (size_t size = 0; size < member.packed.size(); ++size) {
            const auto cut = member.packed.first(size);
            decoder.reset();
            const auto whole = decode_rar15(decoder, cut, member.size, all_at_once(), all_at_once());
            failures.note("cut to " + std::to_string(size) + " bytes, whole", whole == underflow ? "" : whole.describe());
            decoder.reset();
            const auto pieces =
                decode_rar15(decoder, cut, member.size, random_pieces(rng, 5), random_pieces(rng, 50));
            failures.note("cut to " + std::to_string(size) + " bytes, in pieces",
                          pieces == underflow ? "" : pieces.describe());
        }
        CHECK_MESSAGE(failures.count == 0, failures.message());
        decoder.reset();
        CHECK(decode_rar15(decoder, member.packed, member.size, all_at_once(), all_at_once()).code ==
              error_code::Success);
    }

    TEST_CASE("RAR 1.5 random streams decode alike whole and in pieces, alone and in solid groups") {
        // Random data reaches every error of the format. Whatever a stream gives, bytes
        // or an error, it gives at every split of its input and output, and from the
        // state the members before it in its group left.
        std::minstd_rand rng(1);
        auto pieces = std::make_shared<std::minstd_rand>(2);
        size_t bytes = 0;
        std::map<error_code, size_t> codes;
        first_failure failures;
        for (int group = 0; group < 600; ++group) {
            rar15_archive fixture;
            fixture.solid = group % 2 == 1;
            std::vector<byte_vector> streams(3);
            for (auto& stream : streams) {
                stream.resize(1 + rng() % 400);
                // Some streams lean to 0 or 1 bits, which reach other items.
                const auto bias = rng() % 3;
                for (auto& b : stream) {
                    b = static_cast<u8>(rng());
                    if (bias == 1) b &= static_cast<u8>(rng());
                    if (bias == 2) b |= static_cast<u8>(rng());
                }
                bytes += stream.size();
            }
            for (const auto& stream : streams) {
                fixture.members.push_back({"", 1 + rng() % 3000, byte_span(stream), true});
            }
            const auto whole = decode_rar15(fixture, each(all_at_once), each(all_at_once));
            const auto where = "group " + std::to_string(group);
            for (const auto& r : whole) {
                ++codes[r.code];
                failures.note(where + ", whole input", r.broken);
            }
            failures.note(where + ", small pieces",
                          difference(decode_rar15(fixture, each_random(pieces, 9), each_random(pieces, 40)), whole));
            failures.note(where + ", one split",
                          difference(decode_rar15(fixture, each_split(rng() % 200), each_random(pieces, 700)), whole));
        }
        CHECK_MESSAGE(failures.count == 0, failures.message());
        CHECK(bytes > 300000);
        // Random data fails, in each of the ways the format can.
        CHECK(codes[error_code::InvalidMatchDistance] > 0);
        CHECK(codes[error_code::CorruptData] > 0);
        CHECK(codes[error_code::InputBufferUnderflow] > 0);
    }

    TEST_CASE("RAR 1.5 members larger than 1 GiB are refused before anything is decoded") {
        const auto fixture = load_rar15("text15.rar");
        const auto& member = fixture.members.front();
        rar_15_decompressor decoder;
        decoder.set_solid_mode(true);
        byte_vector output(16);
        decoder.set_expected_output_size((size_t{1} << 30) + 1);
        auto refused = decoder.decompress_some(member.packed, output, true);
        ::test::check_error(refused, error_code::AllocationLimitExceeded);
        // Nothing was decoded before the refusal, so the member then decodes as the first
        // of the group.
        auto r = decode_rar15(decoder, member.packed, member.size, all_at_once(), all_at_once());
        CHECK(r.code == error_code::Success);
        CHECK(r.broken.empty());
        CHECK(r.bytes.size() == member.size);
        // 1 GiB itself is allowed; the decoder allocates nothing for it.
        decoder.reset();
        decoder.set_expected_output_size(size_t{1} << 30);
        auto allowed = decoder.decompress_some(member.packed.first(10), output, false);
        REQUIRE(allowed);
        CHECK(allowed->bytes_written > 0);
    }

    TEST_CASE("RAR 1.5 members after a refused one copy only what is decoded after it") {
        // solid15.rar's C.BIN copies from DIR\A.TXT; a refused member between them, by
        // skip_refused_member or by a size above 1 GiB, keeps the state but not A's bytes.
        const auto fixture = load_rar15("solid15.rar", {"DIR/B.TXT"});
        const auto& a = fixture.members[0];
        const auto& c = fixture.members[2];
        REQUIRE(c.name == "C.BIN");
        byte_vector output(16);
        for (const int refusal : {0, 1, 2}) {
            CAPTURE(refusal);
            rar_15_decompressor decoder;
            decoder.set_solid_mode(true);
            const auto first = decode_rar15(decoder, a.packed, a.size, all_at_once(), all_at_once());
            REQUIRE(first.code == error_code::Success);
            if (refusal == 1) decoder.skip_refused_member();
            if (refusal == 2) {
                decoder.set_expected_output_size((size_t{1} << 30) + 1);
                auto refused = decoder.decompress_some(c.packed, output, true);
                ::test::check_error(refused, error_code::AllocationLimitExceeded);
            }
            const auto second = decode_rar15(decoder, c.packed, c.size, all_at_once(), all_at_once());
            CHECK(second.code == (refusal == 0 ? error_code::Success : error_code::InvalidMatchDistance));
            CHECK(second.broken.empty());
        }
        // A refusal before anything is decoded hides nothing.
        rar_15_decompressor decoder;
        decoder.set_solid_mode(true);
        decoder.skip_refused_member();
        CHECK(decode_rar15(decoder, a.packed, a.size, all_at_once(), all_at_once()).code == error_code::Success);
        CHECK(decode_rar15(decoder, c.packed, c.size, all_at_once(), all_at_once()).code == error_code::Success);
    }

    TEST_CASE("RAR 1.5 empty members read nothing, and decoding needs the member size") {
        rar_15_decompressor decoder;
        byte_vector output(4);
        const byte_vector junk{0xFF, 0xFF, 0xFF};
        auto unsized = decoder.decompress_some(junk, output, true);
        ::test::check_error(unsized, error_code::InvalidParameter);
        decoder.set_expected_output_size(0);
        auto empty = decoder.decompress_some(junk, output, true);
        REQUIRE(empty);
        CHECK(empty->finished());
        CHECK(empty->bytes_read == 0);
        CHECK(empty->bytes_written == 0);
        CHECK(decoder.supports_streaming());
        CHECK(decoder.requires_output_size());
        CHECK_FALSE(decoder.is_solid_mode());
        decoder.set_solid_mode(true);
        decoder.reset();
        CHECK(decoder.is_solid_mode());
    }

    TEST_CASE("RAR 1.5 progress reports the bytes each call writes") {
        const auto fixture = load_rar15("text15.rar");
        const auto& member = fixture.members.front();
        rar_15_decompressor decoder;
        std::vector<size_t> reported;
        decoder.set_progress_callback([&](size_t written, size_t total) {
            CHECK(total == member.size);
            reported.push_back(written);
        });
        std::vector<size_t> calls;
        decoder.set_expected_output_size(member.size);
        byte_vector output(member.size);
        size_t read = 0;
        size_t written = 0;
        while (written < member.size) {
            auto step = decoder.decompress_some(member.packed.subspan(read),
                                                mutable_byte_span(output).subspan(written, 1000), true);
            REQUIRE(step);
            read += step->bytes_read;
            written += step->bytes_written;
            calls.push_back(step->bytes_written);
            if (step->finished()) break;
        }
        CHECK(calls.size() == 9);
        CHECK(reported == calls);
    }

    TEST_CASE("RAR 1.5 counted lists keep values in order of their counts") {
        // The list against a plain model of rar15.md section 3: the lowest slot of the
        // used value's count, found by a scan, and the band counts at the limit.
        for (const unsigned limit : {161u, 255u, 9u}) {
            for (const bool banded : {false, true}) {
                CAPTURE(limit);
                CAPTURE(banded);
                std::array<u8, 256> values{};
                std::array<unsigned, 256> counts{};
                for (unsigned i = 0; i < 256; ++i) {
                    values[i] = static_cast<u8>(255 - i);
                    counts[i] = banded ? 7 - i / 32 : 0;
                }
                rar_15_decompressor::counted_list list;
                list.init(values, banded, limit);
                std::minstd_rand rng(limit + banded);
                first_failure failures;
                for (int use = 0; use < 40000; ++use) {
                    // Mostly low slots, as real data uses them, so counts reach the limit.
                    const auto slot = static_cast<unsigned>(rng() % 4 == 0 ? rng() % 256 : rng() % 6);
                    if (counts[slot] == limit) {
                        for (unsigned i = 0; i < 256; ++i) counts[i] = 7 - i / 32;
                    }
                    const unsigned count = counts[slot];
                    unsigned target = slot;
                    while (target > 0 && counts[target - 1] == count) --target;
                    const u8 used = values[slot];
                    values[slot] = values[target];
                    values[target] = used;
                    counts[target] = count + 1;
                    const u8 got = list.use(slot);
                    failures.note("use " + std::to_string(use) + " of slot " + std::to_string(slot),
                                  got == used ? "" : "gave " + std::to_string(got) + ", not " + std::to_string(used));
                }
                for (unsigned i = 0; i < 256; ++i) {
                    failures.note("slot " + std::to_string(i) + " at the end",
                                  list.value(i) == values[i] && list.count(i) == counts[i] ? "" : "differs");
                }
                CHECK_MESSAGE(failures.count == 0, failures.message());
            }
        }
    }
}

// RAR 2.0 (unpack versions 20 and 26). testdata/rar/v20/make_v20.py writes the fixtures
// with its own encoder; unrar 7.00 extracts them as that script's model decoder does,
// except where its README says otherwise.
namespace {
    struct rar20_member {
        std::string name;
        size_t size = 0;
        byte_span packed;
        u64 dictionary = rar_20_decompressor::largest_window;
        bool solid = false; // continues the state of the member before it
    };

    struct rar20_archive {
        byte_vector data;
        std::vector<rar20_member> members;
    };

    // The compressed members of a RAR 1.5-4.x archive in order, with the dictionary and
    // solid flag of their file headers, none of which has fields past the name.
    rar20_archive load_rar20_at(const std::filesystem::path& path) {
        CAPTURE(path);
        rar20_archive fixture;
        fixture.data = ::test::read_file(path);
        auto archive = rar_archive::open(byte_span(fixture.data));
        REQUIRE(archive);
        for (const auto& file : (*archive)->files()) {
            if (file.is_directory) continue;
            const byte* header = fixture.data.data() + file.folder_offset - 32 - file.name.size();
            REQUIRE(header[2] == 0x74); // a file header
            REQUIRE((header[26] | header[27] << 8) == file.name.size());
            if (header[25] == 0x30) continue; // stored
            const unsigned flags = header[3] | header[4] << 8;
            rar20_member member;
            member.name = file.name;
            member.size = static_cast<size_t>(file.uncompressed_size);
            member.packed = byte_span(fixture.data).subspan(file.folder_offset, file.compressed_size);
            member.dictionary = u64{0x10000} << ((flags >> 5) & 7);
            member.solid = (flags & 0x10) != 0;
            fixture.members.push_back(std::move(member));
        }
        return fixture;
    }

    rar20_archive load_rar20(const std::string& name) {
        return load_rar20_at(::test::rar_dir() / "v20" / name);
    }

    const rar20_member& member_named(const rar20_archive& fixture, std::string_view name) {
        const auto found = std::find_if(fixture.members.begin(), fixture.members.end(),
                                        [&](const rar20_member& m) { return m.name == name; });
        REQUIRE(found != fixture.members.end());
        return *found;
    }

    // The members in archive order with one decoder, solid for the members that say so.
    std::vector<rar15_outcome> decode_rar20(const rar20_archive& fixture, const piece_schedule& input,
                                            const piece_schedule& output) {
        rar_20_decompressor decoder;
        std::vector<rar15_outcome> outcomes;
        for (const auto& member : fixture.members) {
            decoder.set_solid_mode(member.solid);
            decoder.set_dictionary_size(member.dictionary);
            outcomes.push_back(decode_rar15(decoder, member.packed, member.size, input(), output()));
        }
        return outcomes;
    }

    // One member alone, as the first of a group.
    rar15_outcome decode_rar20(rar_20_decompressor& decoder, const rar20_member& member,
                               const std::function<size_t()>& input, const std::function<size_t()>& output) {
        decoder.set_dictionary_size(member.dictionary);
        return decode_rar15(decoder, member.packed, member.size, input, output);
    }
}

TEST_SUITE("Rar20Decompressor") {
    TEST_CASE("RAR 2.0 members and solid groups decode alike from whole input and from any pieces") {
        const std::filesystem::path fixtures[] = {
            ::test::rar_dir() / "v20" / "lz20.rar",     ::test::rar_dir() / "v20" / "audio20.rar",
            ::test::rar_dir() / "v20" / "solid20.rar",  ::test::rar_dir() / "v20" / "damaged20.rar",
            ::test::rar_dir() / "v20" / "failed20.rar", ::test::rar_dir() / "v20" / "trailing20.rar",
            ::test::rar_dir() / "v20" / "weights20.rar", ::test::rar_dir() / "v20" / "rules20.rar",
            ::test::rar_dir() / "unarc" / "acid-70a.rar",
        };
        auto rng = std::make_shared<std::minstd_rand>(20);
        for (const auto& path : fixtures) {
            CAPTURE(path);
            const auto fixture = load_rar20_at(path);
            const auto whole = decode_rar20(fixture, each(all_at_once), each(all_at_once));
            for (const auto& r : whole) CHECK_MESSAGE(r.broken.empty(), r.broken);
            // Whole input gives each member's result of the archive's own extraction.
            auto archive = rar_archive::open(byte_span(fixture.data));
            REQUIRE(archive);
            size_t k = 0;
            for (const auto& file : (*archive)->files()) {
                if (k == fixture.members.size() || file.name != fixture.members[k].name) continue;
                CAPTURE(file.name);
                auto data = (*archive)->extract(file);
                if (data) {
                    CHECK(whole[k].code == error_code::Success);
                    CHECK(whole[k].bytes == *data);
                } else {
                    CHECK(whole[k].code == data.error().code());
                }
                ++k;
            }
            CHECK(k == whole.size());
            size_t largest = 0;
            for (const auto& m : fixture.members) largest = std::max(largest, m.packed.size());
            std::vector<size_t> splits;
            if (largest <= 1500) {
                for (size_t split = 0; split <= largest; ++split) splits.push_back(split);
            } else {
                for (int i = 0; i < 40; ++i) splits.push_back((*rng)() % (largest + 1));
            }
            first_failure failures;
            for (size_t split : splits) {
                failures.note("split " + std::to_string(split),
                              difference(decode_rar20(fixture, each_split(split), each(all_at_once)), whole));
            }
            for (size_t maximum : {1u, 3u, 7u, 64u}) {
                failures.note("pieces of up to " + std::to_string(maximum) + " bytes",
                              difference(decode_rar20(fixture, each_random(rng, maximum),
                                                      each_random(rng, 3 * maximum)),
                                         whole));
            }
            CHECK_MESSAGE(failures.count == 0, failures.message());
        }
    }

    TEST_CASE("RAR 2.0 data cut anywhere fails with InputBufferUnderflow, never with short output") {
        // An LZ member, an audio member and one that switches modes, each as the first of
        // a group, so that a cut inside a table header is one too.
        const auto lz = load_rar20("lz20.rar");
        const auto audio = load_rar20("audio20.rar");
        rar_20_decompressor decoder;
        auto rng = std::make_shared<std::minstd_rand>(1);
        const rar15_outcome underflow{error_code::InputBufferUnderflow, {}, {}};
        for (const auto* member : {&member_named(lz, "TEXT.TXT"), &member_named(audio, "STEREO.RAW"),
                                   &member_named(audio, "MIXED.BIN")}) {
            CAPTURE(member->name);
            first_failure failures;
            for (size_t size = 0; size < member->packed.size(); ++size) {
                rar20_member cut = *member;
                cut.packed = member->packed.first(size);
                decoder.reset();
                const auto whole = decode_rar20(decoder, cut, all_at_once(), all_at_once());
                failures.note("cut to " + std::to_string(size) + " bytes, whole",
                              whole == underflow ? "" : whole.describe());
                decoder.reset();
                const auto pieces = decode_rar20(decoder, cut, random_pieces(rng, 5), random_pieces(rng, 50));
                failures.note("cut to " + std::to_string(size) + " bytes, in pieces",
                              pieces == underflow ? "" : pieces.describe());
            }
            CHECK_MESSAGE(failures.count == 0, failures.message());
            decoder.reset();
            CHECK(decode_rar20(decoder, *member, all_at_once(), all_at_once()).code == error_code::Success);
        }
    }

    TEST_CASE("RAR 2.0 data that ends early at the final input names the codec") {
        // Cut after 100 bytes, given whole or as one byte and the rest; and cut inside the
        // first table header, where the zero bits after the end complete the lengths or
        // make them fail: the data ends early either way.
        const auto fixture = load_rar20("lz20.rar");
        const auto& member = member_named(fixture, "TEXT.TXT");
        byte_vector output(member.size);
        rar_20_decompressor decoder;
        decoder.set_expected_output_size(output.size());
        auto whole = decoder.decompress_some(member.packed.first(100), output, true);
        ::test::check_error(whole, error_code::InputBufferUnderflow, "RAR 2.0 data ends early");
        decoder.reset();
        decoder.set_expected_output_size(output.size());
        auto first = decoder.decompress_some(member.packed.first(1), output, false);
        REQUIRE(first.has_value());
        CHECK(first->status == decode_status::needs_more_input);
        auto rest = decoder.decompress_some(member.packed.subspan(first->bytes_read, 99), output, true);
        ::test::check_error(rest, error_code::InputBufferUnderflow, "RAR 2.0 data ends early");
        for (size_t n = 0; n < 40; ++n) {
            CAPTURE(n);
            decoder.reset();
            decoder.set_expected_output_size(output.size());
            auto cut = decoder.decompress_some(member.packed.first(n), output, true);
            ::test::check_error(cut, error_code::InputBufferUnderflow, "RAR 2.0 data ends early");
        }
    }

    TEST_CASE("RAR 2.0 random streams decode alike whole and in pieces, alone and in solid groups") {
        // Random data reaches every error of the format, and so does random data after
        // the first bytes of a real member, which start with a valid table header. Whatever
        // a stream gives, bytes or an error, it gives at every split of its input and
        // output, and from the state the members before it in its group left.
        const auto lz = load_rar20("lz20.rar");
        const auto audio = load_rar20("audio20.rar");
        std::vector<byte_span> starts;
        for (const auto* fixture : {&lz, &audio}) {
            for (const auto& member : fixture->members) starts.push_back(member.packed);
        }
        std::minstd_rand rng(1);
        auto pieces = std::make_shared<std::minstd_rand>(2);
        size_t bytes = 0;
        std::map<error_code, size_t> codes;
        first_failure failures;
        for (int group = 0; group < 600; ++group) {
            rar20_archive fixture;
            std::vector<byte_vector> streams(3);
            for (auto& stream : streams) {
                if (rng() % 2 == 0) {
                    const auto start = starts[rng() % starts.size()];
                    const size_t kept = std::min<size_t>(start.size(), 10 + rng() % 400);
                    stream.assign(start.begin(), start.begin() + static_cast<std::ptrdiff_t>(kept));
                }
                const size_t random = 1 + rng() % 600;
                // Some streams lean to 0 or 1 bits, which reach other items.
                const auto bias = rng() % 3;
                for (size_t i = 0; i < random; ++i) {
                    auto b = static_cast<u8>(rng());
                    if (bias == 1) b &= static_cast<u8>(rng());
                    if (bias == 2) b |= static_cast<u8>(rng());
                    stream.push_back(b);
                }
                bytes += stream.size();
            }
            for (size_t k = 0; k < streams.size(); ++k) {
                rar20_member member;
                member.size = rng() % 5 == 0 ? rng() % 3 : 1 + rng() % 6000;
                member.packed = byte_span(streams[k]);
                member.dictionary = u64{0x10000} << (rng() % 8);
                member.solid = k > 0 && group % 2 == 1;
                fixture.members.push_back(member);
            }
            const auto whole = decode_rar20(fixture, each(all_at_once), each(all_at_once));
            const auto where = "group " + std::to_string(group);
            for (const auto& r : whole) {
                ++codes[r.code];
                failures.note(where + ", whole input", r.broken);
            }
            failures.note(where + ", small pieces",
                          difference(decode_rar20(fixture, each_random(pieces, 9), each_random(pieces, 40)), whole));
            failures.note(where + ", one split",
                          difference(decode_rar20(fixture, each_split(rng() % 200), each_random(pieces, 700)), whole));
        }
        CHECK_MESSAGE(failures.count == 0, failures.message());
        CHECK(bytes > 500000);
        // Random data fails, in each of the ways the format can, and sometimes does not.
        CHECK(codes[error_code::Success] > 0);
        CHECK(codes[error_code::InvalidMatchDistance] > 0);
        CHECK(codes[error_code::CorruptData] > 0);
        CHECK(codes[error_code::InputBufferUnderflow] > 0);
    }

    TEST_CASE("RAR 2.0 members larger than 1 GiB are refused before anything is decoded") {
        const auto fixture = load_rar20("lz20.rar");
        const auto& member = member_named(fixture, "TEXT.TXT");
        rar_20_decompressor decoder;
        decoder.set_solid_mode(true);
        byte_vector output(16);
        decoder.set_expected_output_size((size_t{1} << 30) + 1);
        auto refused = decoder.decompress_some(member.packed, output, true);
        ::test::check_error(refused, error_code::AllocationLimitExceeded);
        // Nothing was decoded before the refusal, so the member then decodes as the first
        // of the group.
        auto r = decode_rar20(decoder, member, all_at_once(), all_at_once());
        CHECK(r.code == error_code::Success);
        CHECK(r.broken.empty());
        CHECK(r.bytes.size() == member.size);
        // 1 GiB itself is allowed; the decoder allocates nothing for it.
        decoder.reset();
        decoder.set_expected_output_size(size_t{1} << 30);
        auto allowed = decoder.decompress_some(member.packed.first(200), output, false);
        REQUIRE(allowed);
        CHECK(allowed->bytes_written > 0);
    }

    TEST_CASE("RAR 2.0 members after a refused one copy only what is decoded after it") {
        // solid20.rar's A2.TXT copies from DIR\A1.TXT; a refused member between them, by
        // skip_refused_member or by a size above 1 GiB, keeps the state but not A1's bytes.
        const auto fixture = load_rar20("solid20.rar");
        const auto& a1 = member_named(fixture, "DIR/A1.TXT");
        const auto& a2 = member_named(fixture, "A2.TXT");
        byte_vector output(16);
        for (const int refusal : {0, 1, 2}) {
            CAPTURE(refusal);
            rar_20_decompressor decoder;
            decoder.set_solid_mode(true);
            const auto first = decode_rar20(decoder, a1, all_at_once(), all_at_once());
            REQUIRE(first.code == error_code::Success);
            if (refusal == 1) decoder.skip_refused_member();
            if (refusal == 2) {
                decoder.set_expected_output_size((size_t{1} << 30) + 1);
                auto refused = decoder.decompress_some(a2.packed, output, true);
                ::test::check_error(refused, error_code::AllocationLimitExceeded);
            }
            const auto second = decode_rar20(decoder, a2, all_at_once(), all_at_once());
            CHECK(second.code == (refusal == 0 ? error_code::Success : error_code::InvalidMatchDistance));
            CHECK(second.broken.empty());
        }
        // A refusal before anything is decoded hides nothing.
        rar_20_decompressor decoder;
        decoder.set_solid_mode(true);
        decoder.skip_refused_member();
        CHECK(decode_rar20(decoder, a1, all_at_once(), all_at_once()).code == error_code::Success);
        CHECK(decode_rar20(decoder, a2, all_at_once(), all_at_once()).code == error_code::Success);
    }

    TEST_CASE("RAR 2.0 empty members read only table headers, and decoding needs the member size") {
        rar_20_decompressor decoder;
        byte_vector output(4);
        const byte_vector junk{0xFF, 0xFF, 0xFF};
        auto unsized = decoder.decompress_some(junk, output, true);
        ::test::check_error(unsized, error_code::InvalidParameter);
        // The first member's table header comes first even when it holds nothing; one that
        // fails after the output is complete is no error (rar20.md section 8).
        decoder.set_expected_output_size(0);
        auto empty = decoder.decompress_some(junk, output, true);
        REQUIRE(empty);
        CHECK(empty->finished());
        CHECK(empty->bytes_written == 0);
        // lz20.rar's EMPTY.BIN holds a table header that later solid members would use.
        const auto fixture = load_rar20("lz20.rar");
        const auto& member = member_named(fixture, "EMPTY.BIN");
        decoder.reset();
        const auto r = decode_rar20(decoder, member, all_at_once(), all_at_once());
        CHECK(r == rar15_outcome{error_code::Success, {}, {}});
        CHECK(decoder.supports_streaming());
        CHECK(decoder.requires_output_size());
        CHECK_FALSE(decoder.is_solid_mode());
        decoder.set_solid_mode(true);
        decoder.reset();
        CHECK(decoder.is_solid_mode());
    }

    TEST_CASE("RAR 2.0 progress reports the bytes each call writes") {
        for (const auto* name : {"TEXT.TXT", "QUAD.RAW"}) {
            CAPTURE(name);
            const auto fixture = load_rar20(std::string(name) == "TEXT.TXT" ? "lz20.rar" : "audio20.rar");
            const auto& member = member_named(fixture, name);
            rar_20_decompressor decoder;
            std::vector<size_t> reported;
            decoder.set_progress_callback([&](size_t written, size_t total) {
                CHECK(total == member.size);
                reported.push_back(written);
            });
            std::vector<size_t> calls;
            decoder.set_expected_output_size(member.size);
            byte_vector output(member.size);
            size_t read = 0;
            size_t written = 0;
            while (written < member.size) {
                auto step = decoder.decompress_some(member.packed.subspan(read),
                                                    mutable_byte_span(output).subspan(written, 1000), true);
                REQUIRE(step);
                read += step->bytes_read;
                written += step->bytes_written;
                calls.push_back(step->bytes_written);
                if (step->finished()) break;
            }
            CHECK(calls.size() == (member.size + 999) / 1000);
            CHECK(reported == calls);
        }
    }
}

namespace {

// A RAR5 stream writer for crafted tests, from rar5.md: code tables (section 4), literals and
// the three kinds of match (sections 5 and 6) in blocks with 1- to 3-byte size fields
// (section 3).
struct rar5_writer {
    std::vector<u8> main = std::vector<u8>(306);
    std::vector<u8> distance = std::vector<u8>(64);
    std::vector<u8> alignment = std::vector<u8>(16);
    std::vector<u8> length = std::vector<u8>(44);
    msb_bit_writer body;
    byte_vector stream;

    void tables() {
        std::vector<u8> all = main;
        for (const auto* part : {&distance, &alignment, &length}) all.insert(all.end(), part->begin(), part->end());
        put_tables(body, FULL_PRECODE, length_ops(all));
    }
    void literal(u8 value) { put_symbols(body, main, {value}); }

    // The length slot of `n` and its extra bits (section 6.1).
    static std::pair<unsigned, unsigned> length_slot(unsigned n) {
        if (n < 10) return {n - 2, 0};
        for (unsigned slot = 8; slot < 44; ++slot) {
            const unsigned extra = slot / 4 - 1;
            const unsigned base = 2 + ((4 + (slot & 3)) << extra);
            if (n >= base && n < base + (1u << extra)) return {slot, n - base};
        }
        FAIL("no length slot for " << n);
        return {};
    }
    void put_length(unsigned slot, unsigned extra_value) {
        if (slot >= 8) body.put(extra_value, slot / 4 - 1);
    }

    // A new match of coded length `n` (the decoder adds the bonus of section 6.2, step 4).
    void match(unsigned n, u64 dist) {
        const auto [slot, extra] = length_slot(n);
        put_symbols(body, main, {262 + slot});
        put_length(slot, extra);
        unsigned d = 0;
        u64 base = dist;
        unsigned bits = 0;
        if (dist <= 4) {
            d = static_cast<unsigned>(dist - 1);
        } else {
            for (d = 4; d < 64; ++d) {
                bits = d / 2 - 1;
                base = 1 + (u64{2 + (d & 1)} << bits);
                if (dist >= base && dist < base + (u64{1} << bits)) break;
            }
            REQUIRE(d < 64);
        }
        put_symbols(body, distance, {d});
        if (dist <= 4) return;
        const u64 rest = dist - base;
        if (bits < 4) {
            body.put(static_cast<u32>(rest), bits);
            return;
        }
        if (bits > 4) body.put(static_cast<u32>(rest >> 4), bits - 4);
        put_symbols(body, alignment, {static_cast<unsigned>(rest & 15)});
    }

    // A filter definition (section 7.1): its block starts `offset` bytes after the current
    // stream position.
    void filter(u64 offset, u64 size, unsigned type, unsigned channels = 1) {
        put_symbols(body, main, {256});
        for (const u64 value : {offset, size}) {
            unsigned bytes = 1;
            while (bytes < 4 && (value >> (8 * bytes)) != 0) ++bytes;
            body.put(bytes - 1, 2);
            for (unsigned i = 0; i < bytes; ++i) body.put(static_cast<u32>((value >> (8 * i)) & 0xFF), 8);
        }
        body.put(type, 3);
        if (type == 0) body.put(channels - 1, 5);
    }

    // Close the block: its header, with the smallest size field, then the body.
    void end_block(bool with_tables, bool last) {
        const size_t size = body.bytes.size();
        REQUIRE(size < (size_t{1} << 24));
        const unsigned size_bytes = size < 0x100 ? 1 : size < 0x10000 ? 2 : 3;
        const unsigned valid = body.used ? body.used : 8;
        const auto flags = static_cast<u8>((with_tables ? 0x80 : 0) | (last ? 0x40 : 0) | ((size_bytes - 1) << 3) |
                                           (valid - 1));
        const auto b0 = static_cast<u8>(size), b1 = static_cast<u8>(size >> 8), b2 = static_cast<u8>(size >> 16);
        stream.insert(stream.end(), {flags, static_cast<u8>(0x5A ^ flags ^ b0 ^ b1 ^ b2), b0});
        if (size_bytes > 1) stream.push_back(b1);
        if (size_bytes > 2) stream.push_back(b2);
        stream.insert(stream.end(), body.bytes.begin(), body.bytes.end());
        body = {};
    }
};

} // namespace

TEST_CASE("RAR5 history keeps its bytes when a longest match ends where it grows") {
    // The bytes cycle through 0-255. Matches of distance 256 run up to stream position
    // 520,188; then the longest match, 4,097 bytes plus the bonus of 3 for a distance above
    // 0x40000, ends at 2^19, where the history (64 KiB, doubled) next grows.
    rar5_writer w;
    std::fill_n(w.main.begin(), 256, u8{9});
    w.main[262 + 43] = 2;
    w.distance[15] = 1; // distance 256: slot 15
    w.distance[36] = 1; // distance 262,400: slot 36
    w.alignment[15] = 1;
    w.tables();
    for (unsigned i = 0; i < 256; ++i) w.literal(static_cast<u8>(i));
    size_t pos = 256;
    constexpr size_t boundary = size_t{1} << 19;
    while (pos + 4097 <= boundary - 4100) {
        w.match(4097, 256);
        pos += 4097;
    }
    w.match(static_cast<unsigned>(boundary - 4100 - pos), 256);
    w.match(4097, 262400);
    for (unsigned i = 0; i < 10; ++i) w.literal(static_cast<u8>(i));
    w.end_block(true, true);

    byte_vector expected(boundary + 10);
    for (size_t i = 0; i < expected.size(); ++i) expected[i] = static_cast<u8>(i);
    rar5_decompressor decoder;
    decoder.set_format({u64{4} << 20, 64});
    for (const auto& [split, out] : {std::pair<size_t, size_t>{w.stream.size(), expected.size()}, {100, 4096},
                                     {w.stream.size() - 1, 1000}}) {
        CAPTURE(split);
        auto trace = trace_member(decoder, w.stream, split, w.stream.size(), out, expected.size());
        REQUIRE(trace);
        CHECK(trace->output.size() == expected.size());
        CHECK(trace->output == expected);
    }
}

TEST_CASE("Crafted RAR5 members decode alike whole, split at every point and in random pieces") {
    namespace walk = ::test::rar5_walk;
    const auto dir = ::test::rar_dir() / "v5";
    std::vector<std::string> names;
    for (const auto& r : ::test::rar5_fixtures::rows) {
        if (std::find(names.begin(), names.end(), r.archive) == names.end()) names.emplace_back(r.archive);
    }
    const auto whole = [](size_t) { return walk::schedule{}; };
    const auto same = [](const std::vector<walk::outcome>& a, const std::vector<walk::outcome>& b) {
        REQUIRE(a.size() == b.size());
        for (size_t i = 0; i < a.size(); ++i) {
            CAPTURE(a[i].name);
            REQUIRE(a[i].failure.has_value() == b[i].failure.has_value());
            if (a[i].failure) {
                CHECK(a[i].failure->code() == b[i].failure->code());
                CHECK(a[i].failure->message() == b[i].failure->message());
            } else {
                CHECK(a[i].data == b[i].data);
            }
        }
    };
    std::mt19937 random(5);
    for (const auto& name : names) {
        CAPTURE(name);
        const auto archive = ::test::read_file(dir / name);
        const auto list = walk::members(archive);
        REQUIRE_FALSE(list.empty());
        const auto expected = walk::decode_all(archive, list, whole);
        for (const auto& r : ::test::rar5_fixtures::rows) {
            if (r.archive != name) continue;
            const std::string member = r.member;
            CAPTURE(member);
            const auto found = std::find_if(expected.begin(), expected.end(), [&](const auto& o) { return o.name == r.member; });
            REQUIRE(found != expected.end());
            if (r.code == error_code::Success) {
                REQUIRE_FALSE(found->failure.has_value());
                CHECK(md5_hex(found->data.data(), found->data.size()) == r.md5);
            } else {
                REQUIRE(found->failure.has_value());
                CHECK(found->failure->code() == r.code);
                CHECK(found->failure->message().find("RAR") != std::string_view::npos);
            }
        }
        // Random pieces of input and output for every member.
        for (int round = 0; round < 6; ++round) {
            CAPTURE(round);
            const size_t most_in = round < 3 ? 4 : 300;
            const size_t most_out = round % 3 == 0 ? 1 : round % 3 == 1 ? 17 : 5000;
            const auto plan = [&](size_t) {
                walk::schedule cut;
                const unsigned seed = static_cast<unsigned>(random());
                auto in = std::make_shared<std::mt19937>(seed);
                auto out = std::make_shared<std::mt19937>(seed + 1);
                cut.input = [in, most_in](size_t) { return 1 + (*in)() % most_in; };
                cut.output = [out, most_out](size_t) { return 1 + (*out)() % most_out; };
                return cut;
            };
            same(expected, walk::decode_all(archive, list, plan));
        }
        // Every split into two pieces, for every member of the small archives.
        size_t largest = 0;
        for (const auto& m : list) largest = std::max(largest, m.packed);
        if (largest > 2048) continue;
        for (size_t index = 0; index < list.size(); ++index) {
            for (size_t split = 1; split < list[index].packed; ++split) {
                const auto plan = [&](size_t member) {
                    walk::schedule cut;
                    if (member == index) cut.input = [split](size_t call) { return call == 0 ? split : ~size_t{0}; };
                    return cut;
                };
                const auto got = walk::decode_all(archive, list, plan);
                for (size_t i = 0; i < got.size(); ++i) {
                    if (got[i].failure.has_value() != expected[i].failure.has_value() ||
                        (got[i].failure ? got[i].failure->code() != expected[i].failure->code()
                                        : got[i].data != expected[i].data)) {
                        CAPTURE(split);
                        CAPTURE(got[i].name);
                        FAIL("a split changes the result");
                    }
                }
            }
        }
    }
}

TEST_CASE("RAR5 filter blocks decoded ahead of a small output do not count as pending") {
    // pending5.rar: 9,000 one-byte filter blocks per member, each decoded right after its
    // definition, so at most one filter is pending at once (rar5.md section 7.2). Decoding
    // runs ahead of a small output and the decoded blocks wait for it; every output
    // schedule gives the bytes unrar -mt1 extracts (section 8).
    namespace walk = ::test::rar5_walk;
    const auto archive = ::test::read_file(::test::rar_dir() / "v5" / "pending5.rar");
    const auto list = walk::members(archive);
    REQUIRE(list.size() == 4);
    for (const size_t out : {size_t{1}, size_t{2}, size_t{3}, size_t{1} << 20}) {
        for (const size_t in : {size_t{7}, ~size_t{0}}) {
            CAPTURE(out);
            CAPTURE(in);
            const auto got = walk::decode_all(archive, list, [&](size_t) {
                walk::schedule cut;
                cut.input = [in](size_t) { return in; };
                cut.output = [out](size_t) { return out; };
                return cut;
            });
            REQUIRE(got.size() == list.size());
            for (const auto& member : got) {
                const auto row = std::find_if(::test::rar5_fixtures::rows.begin(), ::test::rar5_fixtures::rows.end(),
                                              [&](const auto& r) {
                                                  return std::string_view(r.archive) == "pending5.rar" &&
                                                         r.member == member.name;
                                              });
                REQUIRE(row != ::test::rar5_fixtures::rows.end());
                const std::string label = member.name + (member.failure ? ": " + std::string(member.failure->message()) : "");
                CAPTURE(label);
                CHECK_FALSE(member.failure.has_value());
                if (!member.failure) CHECK(md5_hex(member.data.data(), member.data.size()) == row->md5);
            }
        }
    }
}

TEST_CASE("RAR5 refuses a filter while 8,192 others wait for their blocks, whatever the output's pieces") {
    // All filters are defined before any byte, filter i on stream position i, so every one
    // is pending when the next is defined. 8,192 are allowed; the 8,193rd is
    // AllocationLimitExceeded (rar5.md section 7.2).
    for (const unsigned count : {8192u, 8193u}) {
        rar5_writer w;
        w.main[256] = 1;
        w.main['f'] = 1;
        w.tables();
        for (unsigned i = 0; i < count; ++i) w.filter(i, 1, 0);
        for (unsigned i = 0; i < count; ++i) w.literal('f');
        w.end_block(true, true);
        // A one-byte delta block outputs 0 minus its byte.
        const byte_vector expected(count, static_cast<byte>(0x100 - 'f'));
        rar5_decompressor decoder;
        for (const size_t out : {size_t{1}, size_t{3}, size_t{1} << 20}) {
            CAPTURE(count);
            CAPTURE(out);
            auto trace = trace_member(decoder, w.stream, w.stream.size(), w.stream.size(), out, count);
            if (count == 8192) {
                REQUIRE(trace);
                CHECK(trace->output == expected);
            } else {
                ::test::check_error(trace, error_code::AllocationLimitExceeded);
                CHECK(trace.error().message().find("RAR 5.0") != std::string_view::npos);
            }
        }
    }
}

TEST_CASE("RAR5 history allocation stops at the last possible byte of a non-solid member") {
    rar5_writer w;
    w.main['A'] = 1;
    w.main[262 + 43] = 1;
    w.distance[0] = 1;
    w.tables();
    w.literal('A');
    for (unsigned i = 0; i < 1024; ++i) w.match(4097, 1);
    w.end_block(true, true);
    byte_vector out(1 + 1024 * 4097);
    rar5_decompressor decoder;
    decoder.set_format({u64{1} << 30, 64});
    decoder.set_expected_output_size(out.size());
    ::test::allocation_watch watch;
    auto decoded = decoder.decompress_some(w.stream, out, true);
    const auto largest = watch.largest();
    REQUIRE(decoded);
    REQUIRE(decoded->finished());
    REQUIRE(decoded->bytes_written == out.size());
    CHECK(std::all_of(out.begin(), out.end(), [](byte b) { return b == 'A'; }));
    CHECK(largest <= out.size() + 65536 + rar5_decompressor::longest_item + 1);
}

TEST_CASE("A refused non-solid RAR5 member starts a new sequence") {
    namespace walk = ::test::rar5_walk;
    const auto data = ::test::read_file(::test::rar_dir() / "v5" / "refused5.rar");
    auto list = walk::members(data);
    REQUIRE(list.size() >= 3);
    list.resize(3);
    list[1].info = list[0].info;
    list[1].size = (u64{1} << 30) + 1;
    auto decoded = walk::decode_all(data, list, [](size_t) { return walk::schedule{}; });
    REQUIRE(decoded.size() == 3);
    CHECK(decoded.front().data == byte_vector{'a', 'b', 'c'});
    REQUIRE(decoded[1].failure);
    CHECK(decoded[1].failure->code() == error_code::AllocationLimitExceeded);
    REQUIRE(decoded[2].failure);
    CHECK(decoded[2].failure->code() == error_code::InvalidMatchDistance);
}

TEST_CASE("RAR5 reset clears the dictionary and disables solid mode") {
    namespace walk = ::test::rar5_walk;
    const auto data = ::test::read_file(::test::rar_dir() / "v5" / "refused5.rar");
    const auto list = walk::members(data);
    REQUIRE(list.size() >= 3);
    REQUIRE(list[2].name == "third.txt");
    rar5_decompressor decoder;
    byte_vector out(3);
    const auto decode = [&](const walk::member& m) {
        const auto format = rar5::format_of(m.info);
        REQUIRE(format);
        decoder.set_format(*format);
        decoder.set_expected_output_size(out.size());
        std::fill(out.begin(), out.end(), 0);
        return decoder.decompress_some(byte_span(data).subspan(m.offset, m.packed), out, true);
    };
    decoder.set_solid_mode(true);
    REQUIRE(decode(list[0]));
    REQUIRE(decode(list[2]));
    CHECK(out == byte_vector{'a', 'b', 'c'});
    decoder.reset();
    decoder.set_solid_mode(true);
    CHECK_FALSE(decode(list[2]));
    decoder.reset();
    REQUIRE(decode(list[0]));
    CHECK_FALSE(decode(list[2]));
}
