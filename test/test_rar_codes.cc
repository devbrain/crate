#include "check_error.hh"
// The prefix-code layer that the RAR 2.0, 2.9 and 5.0 decoders share: canonical codes from
// code lengths and the rules for sets that do not fill the code space (RAR specification
// common.md sections 1-3), and the code-length lists of rar5.md section 4, rar29-lz.md
// section 4 and rar20.md section 3.
#include <doctest/doctest.h>
#include <crate/compression/rar_common.hh>

#include <algorithm>
#include <memory>
#include <numeric>
#include <string_view>
#include <vector>

using namespace crate;
using namespace crate::rar_codes;

namespace {

// Bits most significant first, as RAR streams carry them (common.md section 1).
struct msb_writer {
    byte_vector bytes;
    unsigned used = 0; // bits used in the last byte; 0 when it is full

    // The low n bits of value; bits above the 32 of value are zeros.
    void put(u32 value, unsigned n) {
        for (unsigned i = n; i-- > 0;) {
            if (!used) bytes.push_back(0);
            if (i < 32 && ((value >> i) & 1u)) bytes.back() = static_cast<byte>(bytes.back() | (0x80u >> used));
            used = (used + 1) % 8;
        }
    }
    void put_text(std::string_view text) {
        for (const char c : text) put(c == '1' ? 1 : 0, 1);
    }
};

struct code_word {
    u32 bits = 0;
    unsigned length = 0;
};

// Canonical codes worked out by rank, independently of the layer: order the coded symbols by
// length and then by symbol; each code is one more than the one before, shifted left by the
// growth in length (common.md section 2).
std::vector<code_word> reference_codes(const std::vector<u8>& lengths) {
    std::vector<unsigned> order;
    for (unsigned s = 0; s < lengths.size(); ++s) {
        if (lengths[s]) order.push_back(s);
    }
    std::stable_sort(order.begin(), order.end(), [&](unsigned a, unsigned b) { return lengths[a] < lengths[b]; });
    std::vector<code_word> codes(lengths.size());
    u32 code = 0;
    unsigned previous = 0;
    for (size_t i = 0; i < order.size(); ++i) {
        const unsigned length = lengths[order[i]];
        if (i) code = (code + 1) << (length - previous);
        else code <<= length;
        codes[order[i]] = {code, length};
        previous = length;
    }
    return codes;
}

struct lookup_result {
    lookup found = lookup::more_input;
    unsigned symbol = ~0u;
    size_t consumed = 0;
};

// One lookup at the start of `input`, which is the final input, made both inline and with
// decode_out_of_line, which must agree.
template <unsigned N>
lookup_result decode_from(const prefix_code<N>& code, const byte_vector& input) {
    lookup_result results[2];
    for (const bool call : {false, true}) {
        rar_bit_reader bits;
        bits.set_final(true);
        const byte* in = input.data();
        const byte* end = input.data() + input.size();
        lookup_result& r = results[call];
        r.found = call ? code.decode_out_of_line(bits, in, end, r.symbol) : code.decode(bits, in, end, r.symbol);
        r.consumed = bits.consumed();
    }
    CHECK(results[1].found == results[0].found);
    CHECK(results[1].symbol == results[0].symbol);
    CHECK(results[1].consumed == results[0].consumed);
    return results[0];
}

template <unsigned N>
lookup_result decode_text(const prefix_code<N>& code, std::string_view text) {
    msb_writer w;
    w.put_text(text);
    return decode_from(code, w.bytes);
}

// Every coded symbol of `lengths` decodes from its reference code, using exactly its bits.
template <unsigned N>
void check_every_code(const prefix_code<N>& code, const std::vector<u8>& lengths) {
    const auto codes = reference_codes(lengths);
    for (unsigned s = 0; s < lengths.size(); ++s) {
        if (!lengths[s]) continue;
        CAPTURE(s);
        msb_writer w;
        w.put(codes[s].bits, codes[s].length);
        w.put(0x5A5A, 15); // whatever follows is not part of the code
        const auto r = decode_from(code, w.bytes);
        REQUIRE(r.found == lookup::symbol);
        CHECK(r.symbol == s);
        CHECK(r.consumed == codes[s].length);
    }
}

std::vector<u8> lengths_of(size_t size, std::initializer_list<std::pair<unsigned, u8>> coded) {
    std::vector<u8> lengths(size);
    for (const auto& [symbol, length] : coded) lengths.at(symbol) = length;
    return lengths;
}

// The staircase 1, 2, ..., 14, 15, 15: a complete set whose longest codes have 15 bits.
std::vector<u8> staircase(size_t size) {
    std::vector<u8> lengths(size);
    for (unsigned s = 0; s < 14; ++s) lengths[s] = static_cast<u8>(s + 1);
    lengths[14] = lengths[15] = 15;
    return lengths;
}

// A pre-code entry of a list: a symbol and, for a run symbol, its count field.
struct entry {
    unsigned symbol;
    u32 count = 0;
};

// Writes pre-code lengths as plain 4-bit fields, then `entries` coded with that pre-code.
// `count_bits` gives the width of each run symbol's field (index symbol - 16).
void put_list(msb_writer& w, const std::vector<u8>& precode, const std::vector<entry>& entries,
              const std::vector<unsigned>& count_bits) {
    for (const u8 length : precode) w.put(length, 4);
    const auto codes = reference_codes(precode);
    for (const auto& e : entries) {
        REQUIRE(codes.at(e.symbol).length);
        w.put(codes[e.symbol].bits, codes[e.symbol].length);
        if (e.symbol >= 16) w.put(e.count, count_bits.at(e.symbol - 16));
    }
}

// After an error, read() again without begin(): the same error, and nothing more is read.
template <class Format>
void check_error_repeats(length_list_reader<Format>& reader, rar_bit_reader& bits, const byte*& in, const byte* end,
                         const error& first) {
    const byte* const at = in;
    const size_t consumed = bits.consumed();
    const auto again = reader.read(bits, in, end);
    ::test::check_error(again, first.code());
    CHECK(again.error().message() == first.message());
    CHECK(in == at);
    CHECK(bits.consumed() == consumed);
}

// Reads one list of `count` lengths from final input `data`.
template <class Format>
result_t<std::vector<u8>> read_list(length_list_reader<Format>& reader, const byte_vector& data, unsigned count) {
    rar_bit_reader bits;
    bits.set_final(true);
    const byte* in = data.data();
    reader.begin(count);
    auto done = reader.read(bits, in, data.data() + data.size());
    if (!done) {
        check_error_repeats(reader, bits, in, data.data() + data.size(), done.error());
        return crate::make_unexpected(done.error());
    }
    REQUIRE(*done);
    const auto got = reader.lengths();
    return std::vector<u8>(got.begin(), got.end());
}

// Reads the same list from `data` given one byte per call, as input that is not final until
// its last byte: the reader resumes wherever the input ran out.
template <class Format>
result_t<std::vector<u8>> read_list_bytewise(length_list_reader<Format>& reader, const byte_vector& data,
                                             unsigned count) {
    rar_bit_reader bits;
    reader.begin(count);
    const byte* in = data.data();
    for (size_t available = 1; available <= data.size(); ++available) {
        bits.set_final(available == data.size());
        auto done = reader.read(bits, in, data.data() + available);
        if (!done) {
            check_error_repeats(reader, bits, in, data.data() + available, done.error());
            return crate::make_unexpected(done.error());
        }
        if (*done) {
            const auto got = reader.lengths();
            return std::vector<u8>(got.begin(), got.end());
        }
    }
    return crate::make_unexpected(error{error_code::InputBufferUnderflow, "list not complete"});
}

void check_error(const auto& result, std::string_view message) {
    ::test::check_error(result, error_code::CorruptData);
    CHECK(result.error().message() == message);
}

// A pre-code in which every one of 20 symbols has a code: 0-11 four bits, 12-19 five bits.
const std::vector<u8> FULL20 = [] {
    std::vector<u8> p(20, 4);
    std::fill(p.begin() + 12, p.end(), u8{5});
    return p;
}();
// The same for RAR 2.0's 19 symbols: 0-12 four bits, 13-18 five bits.
const std::vector<u8> FULL19 = [] {
    std::vector<u8> p(19, 4);
    std::fill(p.begin() + 13, p.end(), u8{5});
    return p;
}();
const std::vector<unsigned> RUN_BITS_V5 = {3, 7, 3, 7};
const std::vector<unsigned> RUN_BITS_V20 = {2, 3, 7};

} // namespace

TEST_SUITE("RAR prefix codes") {
    TEST_CASE("Codes follow from the lengths by the canonical assignment") {
        // common.md section 2: lengths A=2, B=1, C=3, D=3 give B=0, A=10, C=110, D=111.
        prefix_code<4> code;
        REQUIRE(code.build(std::vector<u8>{2, 1, 3, 3}));
        const std::pair<std::string_view, unsigned> expected[] = {{"0", 1}, {"10", 0}, {"110", 2}, {"111", 3}};
        for (const auto& [text, symbol] : expected) {
            CAPTURE(text);
            const auto r = decode_text(code, text);
            REQUIRE(r.found == lookup::symbol);
            CHECK(r.symbol == symbol);
            CHECK(r.consumed == text.size());
        }
        // In sequence, each lookup consumes only its own code.
        msb_writer w;
        w.put_text("0101101110");
        rar_bit_reader bits;
        bits.set_final(true);
        const byte* in = w.bytes.data();
        std::vector<unsigned> symbols;
        for (int i = 0; i < 5; ++i) {
            unsigned s = 0;
            REQUIRE(code.decode(bits, in, w.bytes.data() + w.bytes.size(), s) == lookup::symbol);
            symbols.push_back(s);
        }
        CHECK(symbols == std::vector<unsigned>{1, 0, 2, 3, 1});
        CHECK(bits.consumed() == 10);
    }

    TEST_CASE("A complete set decodes every code, up to the longest of 15 bits") {
        prefix_code<16> deep;
        const auto lengths = staircase(16);
        REQUIRE(fits(lengths));
        REQUIRE(deep.build(lengths));
        check_every_code(deep, lengths);
        CHECK(decode_text(deep, "111111111111110").symbol == 14);
        CHECK(decode_text(deep, "111111111111111").symbol == 15);

        prefix_code<256> bytes;
        const std::vector<u8> eight(256, 8);
        REQUIRE(bytes.build(eight));
        for (unsigned value = 0; value < 256; ++value) {
            const auto r = decode_from(bytes, byte_vector{static_cast<byte>(value), 0xFF});
            REQUIRE(r.found == lookup::symbol);
            CHECK(r.symbol == value);
            CHECK(r.consumed == 8);
        }
    }

    TEST_CASE("Codes of 10 to 15 bits across many heads decode from their own bits") {
        // Three 2-bit codes, 300 of 12 bits, one of 13 and two of 15: an incomplete set of 306
        // symbols whose long codes lie in many heads past the 9 bits a first lookup resolves.
        std::vector<u8> lengths(306, 12);
        lengths[0] = lengths[1] = lengths[2] = 2;
        lengths[303] = lengths[304] = 15;
        lengths[305] = 13;
        REQUIRE(fits(lengths));
        prefix_code<306> code;
        REQUIRE(code.build(lengths));
        check_every_code(code, lengths);
        // The first bit string past the codes, and the last of all, begin no code.
        const auto codes = reference_codes(lengths);
        msb_writer w;
        w.put(codes[304].bits + 1, 15);
        CHECK(decode_from(code, w.bytes).found == lookup::no_code);
        CHECK(decode_text(code, "111111111111111").found == lookup::no_code);

        // Every symbol with a 15-bit code: one tail block per head that has codes.
        const std::vector<u8> all15(306, 15);
        REQUIRE(code.build(all15));
        check_every_code(code, all15);
        msb_writer past;
        past.put(306, 15);
        CHECK(decode_from(code, past.bytes).found == lookup::no_code);

        // Every length from 10 to 15 after three short codes.
        std::vector<u8> mixed(306);
        for (unsigned i = 0; i < mixed.size(); ++i) mixed[i] = static_cast<u8>(i < 3 ? 2 : 10 + i % 6);
        REQUIRE(fits(mixed));
        REQUIRE(code.build(mixed));
        check_every_code(code, mixed);

        // The most heads that long codes can cover: two 10-bit codes in each, every head of an
        // odd count of symbols too.
        const std::vector<u8> all10(306, 10);
        REQUIRE(code.build(all10));
        check_every_code(code, all10);
        prefix_code<17> odd;
        const std::vector<u8> odd10(17, 10);
        REQUIRE(odd.build(odd10));
        check_every_code(odd, odd10);
        CHECK(decode_text(odd, "0000010000").symbol == 16);
        CHECK(decode_text(odd, "0000010001").found == lookup::no_code);
    }

    TEST_CASE("Symbol numbers from 0 to the last of the largest code come back whole") {
        // The smallest entry of a table: symbol 0 with a 1-bit code.
        prefix_code<2> pair;
        REQUIRE(pair.build(std::vector<u8>{1, 1}));
        CHECK(decode_text(pair, "0").symbol == 0);
        CHECK(decode_text(pair, "0").consumed == 1);
        CHECK(decode_text(pair, "1").symbol == 1);

        // The largest code the layout holds (4095 symbols), its last symbol with 15 bits.
        auto large = std::make_unique<prefix_code<4095>>();
        std::vector<u8> lengths(4095, 12);
        lengths[4094] = 15;
        REQUIRE(fits(lengths));
        REQUIRE(large->build(lengths));
        check_every_code(*large, lengths);
        CHECK(decode_text(*large, "111111111110000").symbol == 4094);
        CHECK(decode_text(*large, "111111111110001").found == lookup::no_code);
        CHECK(decode_text(*large, "111111111111111").found == lookup::no_code);
    }

    TEST_CASE("An incomplete set is accepted and only the bit strings outside its codes are refused") {
        // common.md section 3. One code of length 1: "0" is that symbol, "1" begins no code.
        prefix_code<306> code;
        REQUIRE(code.build(lengths_of(306, {{'x', 1}})));
        auto r = decode_text(code, "0");
        CHECK(r.found == lookup::symbol);
        CHECK(r.symbol == 'x');
        CHECK(r.consumed == 1);
        r = decode_text(code, "1");
        CHECK(r.found == lookup::no_code);
        CHECK(r.consumed == 0);

        // One code of the longest length: fifteen zero bits, and nothing else.
        REQUIRE(code.build(lengths_of(306, {{300, 15}})));
        r = decode_text(code, "000000000000000");
        CHECK(r.found == lookup::symbol);
        CHECK(r.symbol == 300);
        CHECK(r.consumed == 15);
        CHECK(decode_text(code, "000000000000001").found == lookup::no_code);
        CHECK(decode_text(code, "100000000000000").found == lookup::no_code);

        // A=0, B=10, and "11" outside them.
        REQUIRE(code.build(lengths_of(306, {{'A', 1}, {'B', 2}})));
        CHECK(decode_text(code, "10").symbol == 'B');
        CHECK(decode_text(code, "11").found == lookup::no_code);
        CHECK(decode_text(code, "0").symbol == 'A');
    }

    TEST_CASE("An empty set, and a code never built, decode nothing") {
        prefix_code<20> fresh;
        CHECK(decode_text(fresh, "0").found == lookup::no_code);
        CHECK(decode_text(fresh, "1111").found == lookup::no_code);
        prefix_code<20> empty;
        REQUIRE(empty.build(std::vector<u8>(20, 0)));
        CHECK(decode_text(empty, "0").found == lookup::no_code);
        CHECK(decode_text(empty, "111111111111111").found == lookup::no_code);
        REQUIRE(empty.build(std::vector<u8>{}));
        CHECK(decode_text(empty, "1").found == lookup::no_code);
        // clear() returns a built code to the empty state.
        REQUIRE(empty.build(std::vector<u8>{1, 1}));
        CHECK(decode_text(empty, "1").symbol == 1);
        empty.clear();
        CHECK(decode_text(empty, "1").found == lookup::no_code);
    }

    TEST_CASE("An over-subscribed set is refused and leaves the code as it was") {
        // common.md sections 2 and 3: the sum of 2^-length may not exceed 1.
        CHECK(fits(std::vector<u8>{1, 1}));
        CHECK_FALSE(fits(std::vector<u8>{1, 1, 1}));
        CHECK(fits(std::vector<u8>{1, 2, 2}));
        CHECK_FALSE(fits(std::vector<u8>{2, 2, 2, 2, 2}));
        CHECK(fits(std::vector<u8>(16, 4)));
        CHECK_FALSE(fits(std::vector<u8>(17, 4)));
        auto deeper = staircase(17);
        CHECK(fits(deeper));
        deeper[16] = 15;
        CHECK_FALSE(fits(deeper));
        CHECK_FALSE(fits(std::vector<u8>{16}));

        prefix_code<17> code;
        REQUIRE(code.build(std::vector<u8>{2, 1, 3, 3}));
        CHECK_FALSE(code.build(deeper));
        CHECK_FALSE(code.build(std::vector<u8>{1, 1, 1}));
        CHECK_FALSE(code.build(std::vector<u8>(18, 0))); // more lengths than symbols
        CHECK(decode_text(code, "0").symbol == 1);
        CHECK(decode_text(code, "111").symbol == 3);
    }

    TEST_CASE("A lookup waits for bits it does not have and pads only the final input") {
        prefix_code<4> code;
        REQUIRE(code.build(std::vector<u8>{2, 1, 3, 3}));
        const byte_vector one{0xC0}; // "110" and five more bits
        rar_bit_reader bits;
        const byte* in = one.data();
        unsigned symbol = 0;
        // Not final: 15 bits are not there yet, so nothing is consumed.
        CHECK(code.decode(bits, in, one.data() + 1, symbol) == lookup::more_input);
        CHECK(bits.consumed() == 0);
        const byte_vector more{0x00, 0x00};
        in = more.data();
        CHECK(code.decode(bits, in, more.data() + more.size(), symbol) == lookup::symbol);
        CHECK(symbol == 2);
        CHECK(bits.consumed() == 3);
        // Final: the missing bits count as zero, and the code is found.
        rar_bit_reader last;
        last.set_final(true);
        in = one.data();
        CHECK(code.decode(last, in, one.data() + 1, symbol) == lookup::symbol);
        CHECK(symbol == 2);
    }

    TEST_CASE("RAR 5.0 lists: pre-code zero runs, length runs and runs past the end of the list") {
        // rar5.md section 4. Pre-code lengths 1-14 for symbols 0-13 and 15 for 14 and 15
        // (each 15 sent as 15 then z = 0), then z = 5 asks for seven zeros: only four
        // entries are left, and the run stops at entry 20.
        msb_writer w;
        for (unsigned length = 1; length <= 14; ++length) w.put(length, 4);
        w.put(15, 4);
        w.put(0, 4);
        w.put(15, 4);
        w.put(0, 4);
        w.put(15, 4);
        w.put(5, 4);
        // The list: length 15 for symbol 0 (pre-code symbol 15, a 15-bit code), then 1 for 'a'
        // and zeros everywhere else (pre-code symbol 0, "0").
        const auto precode = staircase(20);
        const auto codes = reference_codes(precode);
        std::vector<u8> expected(rar_codes::v5::list_size(64), 0);
        expected[0] = 15;
        expected['a'] = 1;
        for (const u8 length : expected) w.put(codes[length].bits, codes[length].length);

        length_list_reader<v5_lists> reader;
        auto list = read_list(reader, w.bytes, rar_codes::v5::list_size(64));
        REQUIRE(list);
        CHECK(*list == expected);
        auto pieces = read_list_bytewise(reader, w.bytes, rar_codes::v5::list_size(64));
        REQUIRE(pieces);
        CHECK(*pieces == expected);

        // 'a' has the 1-bit code "0", symbol 0 the 15-bit code "100000000000000".
        v5_code_set set;
        REQUIRE(build(set, *list, 64));
        CHECK(decode_text(set.main, "0").symbol == 'a');
        CHECK(decode_text(set.main, "100000000000000").symbol == 0);
        CHECK(decode_text(set.main, "11").found == lookup::no_code);
    }

    TEST_CASE("RAR 5.0 and 2.9 run symbols copy the length before or write zeros, and stop at the end") {
        // Symbols 16 and 17 copy the previous length 3-10 and 11-138 times; 18 and 19 write
        // 3-10 and 11-138 zeros; a run that would pass the last entry stops there.
        const std::vector<entry> entries = {{7},      {16, 0}, {16, 7}, {17, 0}, {17, 127}, {5},
                                            {18, 0},  {18, 7}, {19, 0}, {19, 127}, {9},     {17, 30},
                                            {19, 127}};
        std::vector<u8> expected;
        for (const auto& e : entries) {
            if (e.symbol < 16) expected.push_back(static_cast<u8>(e.symbol));
            else if (e.symbol == 16) expected.insert(expected.end(), e.count + 3, expected.back());
            else if (e.symbol == 17) expected.insert(expected.end(), e.count + 11, expected.back());
            else if (e.symbol == 18) expected.insert(expected.end(), e.count + 3, u8{0});
            else expected.insert(expected.end(), e.count + 11, u8{0});
        }
        REQUIRE(expected.size() > 430);
        expected.resize(430);
        msb_writer w;
        put_list(w, FULL20, entries, RUN_BITS_V5);

        length_list_reader<v5_lists> v5_reader;
        auto list = read_list(v5_reader, w.bytes, 430);
        REQUIRE(list);
        CHECK(*list == expected);
        for (size_t cut = 1; cut < w.bytes.size(); ++cut) {
            // Every pause: the bytes before `cut`, then the rest.
            CAPTURE(cut);
            rar_bit_reader bits;
            v5_reader.begin(430);
            const byte* in = w.bytes.data();
            auto first = v5_reader.read(bits, in, w.bytes.data() + cut);
            REQUIRE(first);
            REQUIRE_FALSE(*first);
            bits.set_final(true);
            auto rest = v5_reader.read(bits, in, w.bytes.data() + w.bytes.size());
            REQUIRE(rest);
            REQUIRE(*rest);
            CHECK(std::equal(expected.begin(), expected.end(), v5_reader.lengths().begin()));
        }

        // RAR 2.9 reads the same symbols as differences from zero previous lengths.
        length_list_reader<v29_lists> v29_reader;
        list = read_list(v29_reader, w.bytes, 404);
        REQUIRE(list);
        CHECK(std::equal(list->begin(), list->end(), expected.begin()));
    }

    TEST_CASE("A copy run at the first entry, a bad pre-code and an undefined pre-code string fail") {
        msb_writer copy16, copy17, zeros;
        put_list(copy16, FULL20, {{16, 0}}, RUN_BITS_V5);
        put_list(copy17, FULL20, {{17, 5}}, RUN_BITS_V5);
        put_list(zeros, FULL20, {{18, 0}, {16, 0}, {19, 127}, {19, 127}, {19, 127}, {19, 7}}, RUN_BITS_V5);
        length_list_reader<v5_lists> v5_reader;
        length_list_reader<v29_lists> v29_reader;
        check_error(read_list(v5_reader, copy16.bytes, 430), "RAR 5.0 data: repeat code at table position 0");
        check_error(read_list(v5_reader, copy17.bytes, 430), "RAR 5.0 data: repeat code at table position 0");
        check_error(read_list(v29_reader, copy16.bytes, 404), "RAR 2.9 data: repeat code at table position 0");
        // A zero run may come first, and a copy after it repeats its zero.
        auto list = read_list(v5_reader, zeros.bytes, 430);
        REQUIRE(list);
        CHECK(*list == std::vector<u8>(430, 0));

        // Three 1-bit pre-code lengths over-fill the code space.
        msb_writer over;
        over.put(0x111, 12);
        over.put(0, 4 * 17);
        check_error(read_list(v5_reader, over.bytes, 430), "RAR 5.0 data: over-subscribed code lengths");
        // A pre-code with the one code "0" (symbol 0 of length 1; 15 with z = 15 gives 17
        // zeros, then two plain zeros): the list's first entry is 0, its second "1" begins
        // no code.
        msb_writer single;
        single.put(1, 4);
        single.put(15, 4);
        single.put(15, 4);
        single.put(0, 4);
        single.put(0, 4);
        single.put_text("01");
        check_error(read_list(v5_reader, single.bytes, 430), "RAR 5.0 data: undefined prefix code");
    }

    TEST_CASE("A list that pauses anywhere before its end asks for more input") {
        msb_writer w;
        put_list(w, FULL20, {{19, 127}, {19, 127}, {19, 127}, {19, 7}}, RUN_BITS_V5);
        length_list_reader<v5_lists> reader;
        for (size_t cut = 0; cut + 1 < w.bytes.size(); ++cut) {
            CAPTURE(cut);
            rar_bit_reader bits;
            reader.begin(430);
            const byte* in = w.bytes.data();
            auto r = reader.read(bits, in, w.bytes.data() + cut);
            REQUIRE(r);
            CHECK_FALSE(*r);
        }
    }

    TEST_CASE("RAR 2.9 lists add to the previous lengths, which only keep() replaces") {
        // rar29-lz.md section 4.2: symbols 0-15 add to the previous length at the position,
        // modulo 16; a copy repeats the new length before it, not a previous one.
        length_list_reader<v29_lists> reader;
        std::vector<u8> base(404, 0);
        for (unsigned i = 0; i < 404; ++i) base[i] = static_cast<u8>((i * 7) % 16);
        // First list: the base, sent as differences from zero.
        std::vector<entry> first;
        for (const u8 length : base) first.push_back({length});
        msb_writer w1;
        put_list(w1, FULL20, first, RUN_BITS_V5);
        auto list = read_list(reader, w1.bytes, 404);
        REQUIRE(list);
        CHECK(*list == base);
        reader.keep();

        // Second list: +3 at every position for the first entry, then a copy of that new
        // value, then +15 (that is -1) everywhere else.
        std::vector<entry> second{{3}, {16, 2}};
        for (unsigned i = 6; i < 404; ++i) second.push_back({15});
        msb_writer w2;
        put_list(w2, FULL20, second, RUN_BITS_V5);
        std::vector<u8> expected(404);
        expected[0] = static_cast<u8>((base[0] + 3) & 15);
        for (unsigned i = 1; i <= 5; ++i) expected[i] = expected[0];
        for (unsigned i = 6; i < 404; ++i) expected[i] = static_cast<u8>((base[i] + 15) & 15);
        list = read_list(reader, w2.bytes, 404);
        REQUIRE(list);
        CHECK(*list == expected);
        // Without keep() the next list is still coded against the base...
        list = read_list(reader, w2.bytes, 404);
        REQUIRE(list);
        CHECK(*list == expected);
        // ...and after keep() against the second list.
        reader.keep();
        list = read_list(reader, w1.bytes, 404);
        REQUIRE(list);
        for (unsigned i = 0; i < 404; ++i) CHECK((*list)[i] == ((expected[i] + base[i]) & 15));
        const auto third = *list;
        // A list that fails changes nothing: the first list still reads as it just did.
        msb_writer bad;
        put_list(bad, FULL20, {{16, 0}}, RUN_BITS_V5);
        REQUIRE_FALSE(read_list(reader, bad.bytes, 404));
        list = read_list(reader, w1.bytes, 404);
        REQUIRE(list);
        CHECK(*list == third);
        // forget_previous() makes the previous lengths zero (a header with keep flag 0).
        reader.forget_previous();
        list = read_list(reader, w1.bytes, 404);
        REQUIRE(list);
        CHECK(*list == base);
    }

    TEST_CASE("RAR 2.0 lists: 19 plain pre-code lengths, its own runs and 1028 kept lengths") {
        // rar20.md section 3. A pre-code length of 15 is just 15: RAR 2.0 has no escape.
        // Pre-code 0-13 lengths 1-14, 14 and 15 length 15, 16-18 none.
        msb_writer escape_free;
        auto precode = staircase(19);
        for (const u8 length : precode) escape_free.put(length, 4);
        const auto codes = reference_codes(precode);
        std::vector<u8> expected(rar_codes::v20::lz_list_size, 0);
        expected[0] = 15;
        expected[297] = 2;
        for (const u8 length : expected) escape_free.put(codes[length].bits, codes[length].length);
        length_list_reader<v20_lists> reader;
        auto list = read_list(reader, escape_free.bytes, rar_codes::v20::lz_list_size);
        REQUIRE(list);
        CHECK(*list == expected);

        // 16 copies the length before 3-6 times (2-bit field); 17 writes 3-10 zeros (3 bits),
        // 18 writes 11-138 zeros (7 bits); the last run stops at the end of the list.
        const std::vector<entry> entries = {{4}, {16, 0}, {16, 3}, {17, 0}, {17, 7}, {6},
                                            {18, 0}, {18, 127}, {9}, {16, 1}, {18, 127}, {18, 127}};
        std::vector<u8> runs;
        for (const auto& e : entries) {
            if (e.symbol < 16) runs.push_back(static_cast<u8>(e.symbol));
            else if (e.symbol == 16) runs.insert(runs.end(), e.count + 3, runs.back());
            else if (e.symbol == 17) runs.insert(runs.end(), e.count + 3, u8{0});
            else runs.insert(runs.end(), e.count + 11, u8{0});
        }
        REQUIRE(runs.size() > rar_codes::v20::lz_list_size);
        runs.resize(rar_codes::v20::lz_list_size);
        msb_writer w;
        put_list(w, FULL19, entries, RUN_BITS_V20);
        reader.forget_previous();
        list = read_list(reader, w.bytes, rar_codes::v20::lz_list_size);
        REQUIRE(list);
        CHECK(*list == runs);
        auto pieces = read_list_bytewise(reader, w.bytes, rar_codes::v20::lz_list_size);
        REQUIRE(pieces);
        CHECK(*pieces == runs);

        msb_writer copy_first;
        put_list(copy_first, FULL19, {{16, 0}}, RUN_BITS_V20);
        check_error(read_list(reader, copy_first.bytes, 374), "RAR 2.0 data: repeat code at table position 0");
        // A zero run may come first.
        msb_writer zero_first;
        put_list(zero_first, FULL19, {{17, 0}, {18, 127}, {18, 127}, {18, 95}}, RUN_BITS_V20);
        list = read_list(reader, zero_first.bytes, 374);
        REQUIRE(list);
        CHECK(*list == std::vector<u8>(374, 0));
    }

    TEST_CASE("RAR 2.0 audio and LZ headers share the previous lengths") {
        // rar20.md section 3: one array of 1028 previous lengths; a header replaces the
        // positions it sends and the others keep their values.
        length_list_reader<v20_lists> reader;
        reader.forget_previous();
        // Four channels: channel c gives 8-bit codes to 256 symbols and none to symbol 256,
        // as differences from zero.
        std::vector<entry> audio;
        for (unsigned c = 0; c < 4; ++c) {
            for (unsigned i = 0; i < 256; ++i) audio.push_back({8});
            audio.push_back({0});
        }
        msb_writer wa;
        put_list(wa, FULL19, audio, RUN_BITS_V20);
        auto list = read_list(reader, wa.bytes, rar_codes::v20::audio_list_size(4));
        REQUIRE(list);
        v20_code_set set;
        REQUIRE(build_audio(set, *list, 4));
        reader.keep();
        for (unsigned c = 0; c < 4; ++c) CHECK(decode_from(set.channel[c], byte_vector{0x41, 0}).symbol == 0x41);

        // An LZ header coded against those lengths: +8 turns the 256 eights of channel 0 into
        // zeros, +1 gives symbol 256 the length 1, and a zero run ends the list at 374.
        std::vector<entry> lz;
        for (unsigned i = 0; i < 256; ++i) lz.push_back({8});
        lz.push_back({1});
        lz.push_back({18, 127}); // positions 257-394, cut at 374
        msb_writer wl;
        put_list(wl, FULL19, lz, RUN_BITS_V20);
        list = read_list(reader, wl.bytes, rar_codes::v20::lz_list_size);
        REQUIRE(list);
        std::vector<u8> lz_expected(374, 0);
        lz_expected[256] = 1;
        CHECK(*list == lz_expected);
        REQUIRE(build_lz(set, *list));
        reader.keep();
        CHECK(decode_text(set.main, "0").symbol == 256);
        CHECK(decode_text(set.main, "1").found == lookup::no_code);

        // A one-channel audio header with zero differences: positions 0-256 are now the LZ
        // header's, so channel 0 has the single code of symbol 256.
        std::vector<entry> same(257, entry{0});
        msb_writer wz;
        put_list(wz, FULL19, same, RUN_BITS_V20);
        list = read_list(reader, wz.bytes, rar_codes::v20::audio_list_size(1));
        REQUIRE(list);
        REQUIRE(build_audio(set, *list, 1));
        CHECK(decode_text(set.channel[0], "0").symbol == 256);
        // Channels 1-3 keep their codes, and positions 374-1027 the audio lengths: a
        // four-channel header of zero differences gives channels 2 and 3 their eights back.
        CHECK(decode_from(set.channel[1], byte_vector{0x41, 0}).symbol == 0x41);
        reader.keep();
        std::vector<entry> zeros4(1028, entry{0});
        msb_writer w4;
        put_list(w4, FULL19, zeros4, RUN_BITS_V20);
        list = read_list(reader, w4.bytes, rar_codes::v20::audio_list_size(4));
        REQUIRE(list);
        CHECK((*list)[300] == 0);
        CHECK((*list)[257 * 2 + 5] == 8);
        CHECK((*list)[257 * 3 + 255] == 8);
        CHECK((*list)[257 * 3 + 256] == 0);
    }

    TEST_CASE("Code sets are built whole or not at all") {
        // rar5.md section 10: the codes of a table set that fails are never in force.
        std::vector<u8> first(rar_codes::v5::list_size(64), 0);
        first['a'] = 1;
        first['b'] = 1;
        first[306] = 1; // distance slot 0
        std::vector<u8> second(first.size(), 0);
        second['c'] = 1;
        second['d'] = 1;
        std::fill(second.begin() + 306 + 64 + 16, second.end(), u8{5}); // 44 5-bit length codes
        v5_code_set set;
        REQUIRE(build(set, first, 64));
        check_error(build(set, second, 64), "RAR 5.0 data: over-subscribed code lengths");
        CHECK(decode_text(set.main, "0").symbol == 'a');
        CHECK(decode_text(set.main, "1").symbol == 'b');
        CHECK(decode_text(set.distance, "0").symbol == 0);
        const auto wrong = build(set, std::span(first).first(429), 64);
        ::test::check_error(wrong, error_code::InvalidParameter);
        // Version 70: 80 distance slots, 446 lengths.
        std::vector<u8> v70(rar_codes::v5::list_size(80), 0);
        v70['z'] = 1;
        v70[306 + 79] = 1;
        REQUIRE(build(set, v70, 80));
        CHECK(decode_text(set.distance, "0").symbol == 79);
        CHECK(decode_text(set.distance, "1").found == lookup::no_code);

        // Only 64 or 80 distance slots (rar5.md section 2); any other count changes no code,
        // though the list has the length that count would give.
        for (const unsigned slots : {0u, 63u, 65u, 79u, 81u, 200u}) {
            CAPTURE(slots);
            std::vector<u8> odd(rar_codes::v5::list_size(slots), 0);
            odd['q'] = 1;
            if (slots) odd[306 + slots - 1] = 1;
            const auto refused = build(set, odd, slots);
            ::test::check_error(refused, error_code::InvalidParameter);
            CHECK(decode_text(set.main, "0").symbol == 'z');
            CHECK(decode_text(set.distance, "0").symbol == 79);
        }
        // A part longer than its code's alphabet is refused before any code changes, though
        // its lengths fit.
        prefix_code<4> small;
        prefix_code<8> other;
        REQUIRE(small.build(std::vector<u8>{1, 1}));
        REQUIRE(other.build(std::vector<u8>{1, 1}));
        const std::vector<u8> too_long{1, 1, 1, 0, 0, 0};
        auto first_part = rar_codes::detail::part(1, other);
        auto long_part = rar_codes::detail::part(5, small);
        const auto too_big = rar_codes::detail::build_parts("RAR 5.0", too_long, first_part, long_part);
        ::test::check_error(too_big, error_code::InvalidParameter);
        CHECK(decode_text(other, "1").symbol == 1);
        CHECK(decode_text(small, "1").symbol == 1);

        std::vector<u8> v29(rar_codes::v29::list_size, 0);
        v29['A'] = 1;
        v29[256] = 1;
        v29_code_set set29;
        REQUIRE(build(set29, v29));
        auto v29_over = v29;
        std::fill(v29_over.begin() + 299 + 60, v29_over.begin() + 299 + 60 + 17, u8{4}); // 17 4-bit codes
        check_error(build(set29, v29_over), "RAR 2.9 data: over-subscribed code lengths");
        CHECK(decode_text(set29.main, "1").symbol == 256);
        CHECK(decode_text(set29.low_bits, "0").found == lookup::no_code);

        v20_code_set set20;
        std::vector<u8> audio(rar_codes::v20::audio_list_size(3), 0);
        for (unsigned c = 0; c < 3; ++c) audio[257 * c + c] = 1;
        REQUIRE(build_audio(set20, audio, 3));
        for (unsigned c = 0; c < 3; ++c) CHECK(decode_text(set20.channel[c], "0").symbol == c);
        CHECK(decode_text(set20.channel[3], "0").found == lookup::no_code);
        audio[257 * 2 + 9] = 1;
        audio[257 * 2 + 10] = 1;
        check_error(build_audio(set20, audio, 3), "RAR 2.0 data: over-subscribed code lengths");
        CHECK(decode_text(set20.channel[2], "0").symbol == 2);
        CHECK_FALSE(build_audio(set20, audio, 5));
        CHECK_FALSE(build_lz(set20, audio));
    }
}
