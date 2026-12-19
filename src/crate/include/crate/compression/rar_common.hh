#pragma once

#include <crate/core/bit_reader.hh>
#include <array>
#include <algorithm>

namespace crate {

// RAR compression constants from unrar sources
namespace rar {
    // Maximum quick decode bits
    constexpr unsigned MAX_QUICK_DECODE_BITS = 9;

    // RAR 5.x/7.x alphabet sizes
    constexpr unsigned NC = 306; // Literal/length alphabet
    constexpr unsigned DCB = 64; // Distance codes (base, up to 4 GB)
    constexpr unsigned DCX = 80; // Distance codes (extended, up to 1 TB)
    constexpr unsigned LDC = 16; // Low distance codes
    constexpr unsigned RC = 44; // Repeat codes
    constexpr unsigned BC = 20; // Bit length codes
    constexpr unsigned HUFF_TABLE_SIZEB = NC + DCB + RC + LDC; // 430
    constexpr unsigned HUFF_TABLE_SIZEX = NC + DCX + RC + LDC; // 446

    // RAR 3.x alphabet sizes
    constexpr unsigned NC30 = 299;
    constexpr unsigned DC30 = 60;
    constexpr unsigned LDC30 = 17;
    constexpr unsigned RC30 = 28;
    constexpr unsigned BC30 = 20;
    constexpr unsigned HUFF_TABLE_SIZE30 = NC30 + DC30 + RC30 + LDC30; // 404

    // RAR 2.x alphabet sizes
    constexpr unsigned NC20 = 298;
    constexpr unsigned DC20 = 48;
    constexpr unsigned RC20 = 28;
    constexpr unsigned BC20 = 19;
    constexpr unsigned MC20 = 257;

    // Largest table size
    constexpr unsigned LARGEST_TABLE_SIZE = 306;

    // Maximum LZ match length
    constexpr unsigned MAX_LZ_MATCH = 0x1001;
    constexpr unsigned MAX_INC_LZ_MATCH = MAX_LZ_MATCH + 3;
    constexpr unsigned MAX3_LZ_MATCH = 0x101;
    constexpr unsigned MAX3_INC_LZ_MATCH = MAX3_LZ_MATCH + 3;

    // Low distance repeat count
    constexpr unsigned LOW_DIST_REP_COUNT = 16;
}

// Huffman decode table structure
struct CRATE_EXPORT rar_decode_table {
    unsigned max_num = 0; // Alphabet size
    std::array<unsigned, 16> decode_len{}; // Left-aligned code limits
    std::array<unsigned, 16> decode_pos{}; // Start positions per bit length
    unsigned quick_bits = 0;
    std::array<u8, 1 << rar::MAX_QUICK_DECODE_BITS> quick_len{};
    std::array<u16, 1 << rar::MAX_QUICK_DECODE_BITS> quick_num{};
    std::array<u16, rar::LARGEST_TABLE_SIZE> decode_num{};

    void clear() {
        max_num = 0;
        decode_len.fill(0);
        decode_pos.fill(0);
        quick_bits = 0;
        quick_len.fill(0);
        quick_num.fill(0);
        decode_num.fill(0);
    }
};

// Build Huffman decode tables from length table
inline void make_decode_tables(const u8* length_table, rar_decode_table& dec, unsigned size) {
    dec.max_num = size;

    // Count codes per bit length
    std::array<unsigned, 16> length_count{};
    for (unsigned i = 0; i < size; i++) {
        length_count[length_table[i] & 0xF]++;
    }
    length_count[0] = 0; // Don't count zero-length codes

    // Clear decode_num
    std::fill(dec.decode_num.begin(), dec.decode_num.begin() + size, u16(0));

    dec.decode_pos[0] = 0;
    dec.decode_len[0] = 0;

    unsigned upper_limit = 0;
    for (unsigned i = 1; i < 16; i++) {
        upper_limit += length_count[i];
        unsigned left_aligned = upper_limit << (16 - i);
        upper_limit *= 2;
        dec.decode_len[i] = left_aligned;
        dec.decode_pos[i] = dec.decode_pos[i - 1] + length_count[i - 1];
    }

    // Copy decode_pos for modification
    std::array<unsigned, 16> copy_decode_pos = dec.decode_pos;

    // Fill decode_num
    for (unsigned i = 0; i < size; i++) {
        u8 cur_bit_length = length_table[i] & 0xF;
        if (cur_bit_length != 0) {
            unsigned last_pos = copy_decode_pos[cur_bit_length];
            dec.decode_num[last_pos] = static_cast<u16>(i);
            copy_decode_pos[cur_bit_length]++;
        }
    }

    // Set quick decode bits based on alphabet size
    switch (size) {
        case rar::NC:
        case rar::NC20:
        case rar::NC30:
            dec.quick_bits = rar::MAX_QUICK_DECODE_BITS;
            break;
        default:
            dec.quick_bits = rar::MAX_QUICK_DECODE_BITS > 3 ? rar::MAX_QUICK_DECODE_BITS - 3 : 0;
            break;
    }

    unsigned quick_data_size = 1u << dec.quick_bits;
    unsigned cur_bit_length = 1;

    // Build quick decode tables
    for (unsigned code = 0; code < quick_data_size; code++) {
        unsigned bit_field = code << (16 - dec.quick_bits);

        // Find bit length for this code
        while (cur_bit_length < 16 && bit_field >= dec.decode_len[cur_bit_length]) {
            cur_bit_length++;
        }

        dec.quick_len[code] = static_cast<u8>(cur_bit_length);

        // Calculate position in alphabet
        unsigned dist = bit_field - dec.decode_len[cur_bit_length - 1];
        dist >>= (16 - cur_bit_length);

        unsigned pos;
        if (cur_bit_length < 16 && (pos = dec.decode_pos[cur_bit_length] + dist) < size) {
            dec.quick_num[code] = dec.decode_num[pos];
        } else {
            dec.quick_num[code] = 0;
        }
    }
}

// RAR allows a zero-extended lookahead at a payload boundary. A short
// intermediate chunk must retain its bits and wait for real data.
class rar_bit_reader {
public:
    void reset() { *this = {}; }
    void set_final(bool final) { final_ = final; }
    size_t consumed() const { return consumed_; }
    unsigned buffered() const { return reader_.bits_in_buffer(); }

    void align() { discard(buffered() % 8); }

    bool peek_real(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        return reader_.try_peek_bits(ptr, end, n, value);
    }

    bool header_byte(const byte*& ptr, const byte* end, u32& value) {
        if (!reader_.try_read_bits(ptr, end, 8, value)) return false;
        consumed_ += 8;
        return true;
    }

    // Do not read ahead into the next RAR5 block header.
    void limit_block(size_t bytes) { block_end_ = consumed_ + 8 * bytes; }

    bool peek(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        bool pad = final_;
        if (block_end_) {
            const size_t loaded = consumed_ + buffered();
            const size_t left = loaded < block_end_ ? (block_end_ - loaded) / 8 : 0;
            if (left <= static_cast<size_t>(end - ptr)) {
                end = ptr + left;
                pad = true;
            }
        }
        if (peek_real(ptr, end, n, value)) return true;
        if (!pad || n > 32) return false;
        const auto available = buffered();
        if (!peek_real(ptr, end, available, value)) return false;
        if (available) value <<= n - available;
        return true;
    }

    void discard(unsigned n) {
        reader_.remove_bits(std::min(buffered(), n));
        consumed_ += n;
    }

    bool read(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        if (!peek(ptr, end, n, value)) return false;
        discard(n);
        return true;
    }

    bool symbol(const byte*& ptr, const byte* end, const rar_decode_table& table, unsigned& out) {
        u32 bits = 0;
        if (!peek(ptr, end, 16, bits)) return false;
        const unsigned field = bits & 0xfffe;
        if (field < table.decode_len[table.quick_bits]) {
            const unsigned i = field >> (16 - table.quick_bits);
            discard(table.quick_len[i]);
            out = table.quick_num[i];
        } else {
            unsigned n = table.quick_bits + 1;
            while (n < 15 && field >= table.decode_len[n]) ++n;
            discard(n);
            const unsigned distance = (field - table.decode_len[n - 1]) >> (16 - n);
            const unsigned pos = table.decode_pos[n] + distance;
            out = table.decode_num[pos < table.max_num ? pos : 0];
        }
        return true;
    }

private:
    msb_reader reader_;
    size_t consumed_ = 0;
    size_t block_end_ = 0;
    bool final_ = false;
};

struct CRATE_EXPORT rar_block_tables {
    rar_decode_table ld; // Literals
    rar_decode_table dd; // Distances
    rar_decode_table ldd; // Low distance
    rar_decode_table rd; // Repeat
    rar_decode_table bd; // Bit lengths
};

}  // namespace crate
