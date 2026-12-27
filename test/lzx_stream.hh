#pragma once

// Writers for crafted LZX streams.
#include <doctest/doctest.h>
#include <crate/compression/lzx.hh>
#include <crate/core/types.hh>
#include <algorithm>
#include <array>
#include <vector>

namespace crate::test {

// LZX bits, most significant first, in little-endian 16-bit words.
struct lzx_bits {
    byte_vector data;
    u32 word = 0;
    unsigned count = 0;

    void put(u32 value, unsigned width) {
        while (width) {
            word = (word << 1) | ((value >> --width) & 1);
            if (++count == 16) {
                data.push_back(static_cast<byte>(word));
                data.push_back(static_cast<byte>(word >> 8));
                word = count = 0;
            }
        }
    }
    // Each frame ends on a 16-bit boundary.
    void align() {
        if (count) put(0, 16 - count);
    }
    // The stream header: an E8 flag, and the translation file size when set.
    void header(u32 e8_file_size) {
        put(e8_file_size != 0, 1);
        if (e8_file_size) put(e8_file_size, 32);
    }
    // An uncompressed block: 1 to 16 bits of alignment, R0-R2, the bytes, and a pad
    // byte after an odd length unless the caller adds it.
    void raw(byte_span bytes, bool pad = true) {
        put(3, 3);
        put(static_cast<u32>(bytes.size()), 24);
        put(0, 16 - count);
        for (int i = 0; i < 3; ++i) data.insert(data.end(), {1, 0, 0, 0});
        data.insert(data.end(), bytes.begin(), bytes.end());
        if ((bytes.size() & 1) && pad) data.push_back(0);
    }
};

// A verbatim block of a 15-bit window (or one of `slots` position slots) whose main tree
// gives 3-bit codes to eight symbols and whose length tree gives 1-bit codes to two. A
// stream holds only one: the pretree codes 0 and 17 - length set a length only when the
// previous one is zero.
struct lzx_verbatim {
    lzx_bits& bits;
    std::array<unsigned, 8> main;     // ascending
    std::array<unsigned, 2> lengths;  // ascending
    byte_vector out;                  // what the block decodes to
    unsigned slots = 30;

    void begin(u32 size) {
        bits.put(1, 3);
        bits.put(size, 24);
        auto tree = [&](unsigned first, unsigned count, unsigned length, auto& symbols) {
            for (unsigned i = 0; i < 20; ++i) bits.put(i == 0 || i == 17 - length, 4);
            for (unsigned i = first; i < first + count; ++i) {
                bits.put(std::find(symbols.begin(), symbols.end(), i) != symbols.end(), 1);
            }
        };
        tree(0, 256, 3, main);
        tree(256, slots * 8, 3, main);
        tree(0, lzx::NUM_SECONDARY_LENGTHS, 1, lengths);
    }
    static unsigned code(const auto& symbols, unsigned symbol) {
        const auto it = std::find(symbols.begin(), symbols.end(), symbol);
        REQUIRE(it != symbols.end());
        return static_cast<unsigned>(it - symbols.begin());
    }
    void literal(u8 value) {
        bits.put(code(main, value), 3);
        out.push_back(value);
    }
    // A match symbol, the length symbol when its length header is 7, the slot's extra
    // bits, and the offset and length these decode to.
    void match(unsigned symbol, unsigned length_symbol, u32 extra, size_t offset, size_t length) {
        bits.put(code(main, symbol), 3);
        if ((symbol - 256) % 8 == 7) bits.put(code(lengths, length_symbol), 1);
        const unsigned slot = (symbol - 256) / 8;
        if (slot >= 3) bits.put(extra, lzx::extra_bits[slot]);
        for (size_t i = 0; i < length; ++i) out.push_back(out[out.size() - offset]);
    }
};

// A verbatim block whose main and length trees are complete codes over all their symbols,
// of k - 1 and k bits, the first symbols the shorter, so that it holds any literal and any
// match. `out` is what it decodes to, before E8 translation. As for lzx_verbatim, a stream
// holds only one: each tree's lengths go through a pretree of two 1-bit codes, 0 - length
// modulo 17 for each of the two lengths, or one of them and an unused code.
struct lzx_any_verbatim {
    lzx_bits& bits;
    unsigned slots = 30;
    byte_vector out;
    std::array<size_t, 3> R{1, 1, 1};
    std::vector<std::array<u32, 2>> main_codes, length_codes;  // code, length

    explicit lzx_any_verbatim(lzx_bits& stream) : bits(stream) {}

    static std::vector<std::array<u32, 2>> complete_code(size_t count) {
        unsigned k = 1;
        while ((size_t{1} << k) < count) ++k;
        const size_t shorter = (size_t{1} << k) - count;
        std::vector<std::array<u32, 2>> codes(count);
        // Canonical codes: the shorter first, each length's codes in symbol order.
        u32 code = 0;
        for (size_t i = 0; i < count; ++i) {
            if (i == shorter) code <<= 1;
            codes[i] = {code++, i < shorter ? k - 1 : k};
        }
        return codes;
    }
    void put_tree(const std::vector<std::array<u32, 2>>& codes, size_t first, size_t count) {
        std::array<unsigned, 2> used{20, 20};
        for (size_t i = first; i < first + count; ++i) {
            const unsigned symbol = (17 - codes[i][1]) % 17;
            if (used[0] == 20 || used[0] == symbol) used[0] = symbol;
            else used[1] = symbol;
        }
        if (used[1] == 20) used[1] = used[0] == 0 ? 1 : 0;
        if (used[1] < used[0]) std::swap(used[0], used[1]);
        for (unsigned i = 0; i < 20; ++i) bits.put(i == used[0] || i == used[1], 4);
        for (size_t i = first; i < first + count; ++i) bits.put((17 - codes[i][1]) % 17 == used[1], 1);
    }
    void begin(u32 size) {
        main_codes = complete_code(lzx::NUM_CHARS + slots * 8);
        length_codes = complete_code(lzx::NUM_SECONDARY_LENGTHS);
        bits.put(1, 3);
        bits.put(size, 24);
        put_tree(main_codes, 0, lzx::NUM_CHARS);
        put_tree(main_codes, lzx::NUM_CHARS, slots * 8);
        put_tree(length_codes, 0, lzx::NUM_SECONDARY_LENGTHS);
    }
    void literal(u8 value) {
        bits.put(main_codes[value][0], main_codes[value][1]);
        out.push_back(value);
    }
    // False once a match could not be written: a length outside 2 to 257, or a source
    // before the first byte.
    bool valid = true;

    void copy(unsigned slot, u32 extra, size_t length) {
        if (length < 2 || length > 257 || R[0] > out.size()) {
            valid = false;
            return;
        }
        const size_t header = std::min<size_t>(length - 2, 7);
        const auto& main = main_codes[lzx::NUM_CHARS + slot * 8 + header];
        bits.put(main[0], main[1]);
        if (header == 7) bits.put(length_codes[length - 9][0], length_codes[length - 9][1]);
        if (slot >= 3) bits.put(extra, lzx::extra_bits[slot]);
        for (size_t i = 0; i < length; ++i) out.push_back(out[out.size() - R[0]]);
    }
    // A match at a new offset.
    void match(size_t distance, size_t length) {
        unsigned slot = 3;
        while (slot + 1 < lzx::position_base.size() && lzx::position_base[slot + 1] <= distance + 2) ++slot;
        R = {distance, R[0], R[1]};
        copy(slot, static_cast<u32>(distance + 2 - lzx::position_base[slot]), length);
    }
    // A match at R0, R1 or R2, which then becomes R0.
    void repeat(unsigned slot, size_t length) {
        std::swap(R[0], R[slot]);
        copy(slot, 0, length);
    }
};

} // namespace crate::test
