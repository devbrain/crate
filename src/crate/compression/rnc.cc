#include <crate/compression/rnc.hh>
#include <crate/core/crc.hh>
#include <crate/core/decode_cursor.hh>
#include <crate/core/lz_window.hh>
#include <algorithm>
#include <array>
#include <vector>

namespace crate {

namespace {
    constexpr size_t HEADER_SIZE = 18;
    constexpr u32 SIGNATURE = 0x524E43; // "RNC" in big-endian
    constexpr size_t WINDOW_SIZE = 65536;
}

struct rnc_decompressor::impl {
    // Huffman table entry
    struct huf_entry {
        u32 code;       // Huffman code (LSB-aligned for method 1)
        u16 bit_depth;  // Number of bits in code
    };

    // State machine states
    enum class state : u8 {
        READ_HEADER,
        READ_INIT_BITS,

        // Method 1 states
        M1_READ_TABLES,
        M1_DECODE_RAW_LENGTH,
        M1_COPY_LITERALS,
        M1_CHECK_SUBCHUNK,
        M1_DECODE_OFFSET,
        M1_DECODE_LENGTH,
        M1_COPY_MATCH,

        // Method 2 states
        M2_READ_TOKEN,
        M2_COPY_LITERAL,
        M2_COPY_LONG_LITERALS,
        M2_COPY_MATCH,

        DONE
    };

    state state_ = state::READ_HEADER;

    // Header data
    std::array<u8, HEADER_SIZE> header_buf_{};
    size_t header_pos_ = 0;
    u8 method_ = 0;
    u32 unpacked_size_ = 0;
    u32 packed_size_ = 0;
    u16 unpacked_crc_ = 0;

    // Bit buffer - Method 1 uses 32-bit LSB-first, Method 2 uses 8-bit MSB-first
    u32 bit_buffer_ = 0;
    unsigned bits_left_ = 0;

    // Method 1 decodes from its whole packed stream, which is collected here so
    // that nothing points into a caller's input after a call returns.
    byte_vector m1_data_;
    size_t m1_byte_pos_ = 0;

    // History for back-references; its position counts the bytes written.
    detail::lz_window<WINDOW_SIZE> window_;

    // Huffman tables for method 1: literal run lengths, match offsets and match lengths
    std::array<huf_entry, 16> raw_table_{};
    std::array<huf_entry, 16> offset_table_{};
    std::array<huf_entry, 16> length_table_{};

    // Decoding state
    u32 subchunk_count_ = 0;
    u32 raw_length_ = 0;
    u32 match_offset_ = 0;
    u32 match_count_ = 0;
    u32 literal_count_ = 0;

    // CRC calculation
    crc_16_ibm computed_crc_;

    // Encryption key (not fully supported, just parsed)
    bool key_required_ = false;

    // Frees method 1's copy of the packed data, which clear() would keep allocated.
    void release_packed() {
        byte_vector().swap(m1_data_);
        m1_byte_pos_ = 0;
    }

    void reset() {
        state_ = state::READ_HEADER;
        header_pos_ = 0;
        method_ = 0;
        unpacked_size_ = 0;
        packed_size_ = 0;
        unpacked_crc_ = 0;
        bit_buffer_ = 0;
        bits_left_ = 0;
        release_packed();
        window_.reset();
        subchunk_count_ = 0;
        raw_length_ = 0;
        match_offset_ = 0;
        match_count_ = 0;
        literal_count_ = 0;
        computed_crc_.reset();
        key_required_ = false;
    }

    // Writes a literal to the output, which has room, and to the history.
    void write_byte(u8 value, detail::decode_cursor& io) {
        *io.out++ = static_cast<byte>(value);
        window_.put(value);
        computed_crc_.update(value);
    }

    // Whether count more bytes stay within the unpacked size in the header. The copy
    // states check it before they write, so that a literal run or match that would
    // cross it fails, also when called again. Single literals need no check, since a
    // token is read only below that size.
    bool fits(u32 count) const {
        return count <= unpacked_size_ - window_.written();
    }

    static result_t<stream_result> overrun() {
        return crate::make_unexpected(error{
            error_code::CorruptData,
            "RNC data runs past the unpacked size"
        });
    }

    static result_t<stream_result> ends_short() {
        return crate::make_unexpected(error{
            error_code::CorruptData,
            "RNC data ends before the unpacked size"
        });
    }

    // Copies the pending match. Returns false when output fills first; the remaining
    // count stays in match_count_.
    bool copy_match(detail::decode_cursor& io) {
        byte* const start = io.out;
        const bool done = window_.copy(io, match_offset_, match_count_);
        computed_crc_.update(byte_span(start, io.out));
        return done;
    }

    // ========================= Method 1 bit operations (LSB-first) =========================
    // Method 1 uses a 32-bit buffer matching the reference implementation.
    // bit_buffer_ holds 32 bits: low 16 bits are "consumed", high 16 bits are lookahead.
    // bits_left_ tracks how many of the consumed 16 bits remain valid (16 down to 0).
    // When bits_left_ hits 0, we reload.

    // Read a byte from the source at current position
    u8 m1_read_byte() {
        if (m1_byte_pos_ < m1_data_.size()) {
            return static_cast<u8>(m1_data_[m1_byte_pos_++]);
        }
        return 0;
    }

    // Peek a byte at offset from current position (for lookahead)
    u8 m1_peek_byte(size_t offset) const {
        if (m1_byte_pos_ + offset < m1_data_.size()) {
            return static_cast<u8>(m1_data_[m1_byte_pos_ + offset]);
        }
        return 0;
    }

    // Reload the bit buffer (mimics reference implementation's input_bits_m1 reload)
    void m1_reload_buffer() {
        u8 b1 = m1_read_byte();
        u8 b2 = m1_read_byte();
        // Load 2 bytes consumed + 2 bytes lookahead
        bit_buffer_ = static_cast<u32>(b1) |
                      (static_cast<u32>(b2) << 8) |
                      (static_cast<u32>(m1_peek_byte(0)) << 16) |
                      (static_cast<u32>(m1_peek_byte(1)) << 24);
        bits_left_ = 16;  // 16 valid bits (2 consumed bytes)
    }

    // Read n bits from buffer (LSB-first), exactly like reference input_bits_m1
    u32 m1_read_bits(unsigned n) {
        u32 result = 0;
        u32 mask = 1;
        for (unsigned i = 0; i < n; i++) {
            if (bits_left_ == 0) {
                m1_reload_buffer();
            }
            if (bit_buffer_ & 1) {
                result |= mask;
            }
            bit_buffer_ >>= 1;
            mask <<= 1;
            bits_left_--;
        }
        return result;
    }

    // Packed bits not yet read (method 1). Zero bytes read past the end count too, but
    // at most 16 of them.
    [[nodiscard]] size_t m1_bits_left() const {
        return bits_left_ + 8 * (m1_data_.size() - std::min(m1_byte_pos_, m1_data_.size()));
    }

    // Refill buffer after literal copy (syncs lookahead)
    // Mimics: bit_buffer = (lookahead << bit_count) | (bit_buffer & ((1 << bit_count) - 1))
    void m1_refill_after_literals() {
        u32 remaining = bit_buffer_ & ((1u << bits_left_) - 1);
        u32 lookahead = static_cast<u32>(m1_peek_byte(0)) |
                        (static_cast<u32>(m1_peek_byte(1)) << 8) |
                        (static_cast<u32>(m1_peek_byte(2)) << 16);
        bit_buffer_ = remaining | (lookahead << bits_left_);
    }

    // ========================= Method 2 bit operations (MSB-first 8-bit) =========================

    bool m2_ensure_bits(detail::decode_cursor& io, unsigned n) {
        while (bits_left_ < n) {
            if (io.in >= io.in_end) return false;
            // MSB-first: new byte goes into low bits, existing bits shift up
            bit_buffer_ = (bit_buffer_ << 8) | static_cast<u8>(*io.in++);
            bits_left_ += 8;
        }
        return true;
    }

    u32 m2_read_bits(unsigned n) {
        bits_left_ -= n;
        u32 val = (bit_buffer_ >> bits_left_) & ((1u << n) - 1);
        return val;
    }

    // Reads the bits and raw bytes of one method 2 token. Past the end of the input
    // a read returns zero and marks the token short, so a token is decoded straight
    // through and checked once at its end.
    struct m2_token_reader {
        impl& self;
        detail::decode_cursor& io;
        bool short_input = false;

        // At most 8 bits, so that a single byte load either fills them or fails.
        u32 bits(unsigned n) {
            if (!self.m2_ensure_bits(io, n)) {
                short_input = true;
                return 0;
            }
            return self.m2_read_bits(n);
        }

        u32 raw() {
            if (io.in >= io.in_end) {
                short_input = true;
                return 0;
            }
            return static_cast<u8>(*io.in++);
        }
    };

    // Decodes a token into match_count_ and match_offset_ or literal_count_ and
    // returns the state that carries it out.
    state m2_decode_token(m2_token_reader& in) {
        if (in.bits(1) == 0) return state::M2_COPY_LITERAL;
        if (in.bits(1) == 0) {
            // 10: count 4 or 5, extended by a 1 bit to 6 to 9; 9 is a run of literals.
            match_count_ = in.bits(1) + 4;
            if (in.bits(1)) match_count_ = ((match_count_ - 1) << 1) + in.bits(1);
            if (match_count_ == 9) {
                literal_count_ = (in.bits(4) << 2) + 12;
                return state::M2_COPY_LONG_LITERALS;
            }
        } else if (in.bits(1) == 0) {
            // 110: count 2 with an offset of one raw byte.
            match_count_ = 2;
            match_offset_ = in.raw() + 1;
            return state::M2_COPY_MATCH;
        } else if (in.bits(1)) {
            // 1111: count from a raw byte; 0 ends a chunk, then a 0 bit ends the data.
            match_count_ = in.raw() + 8;
            if (match_count_ == 8) return in.bits(1) ? state::M2_READ_TOKEN : state::DONE;
        } else {
            match_count_ = 3; // 1110
        }

        // Offset bits above the low byte: 0, or 1 and a code for 1 to 15.
        u32 high = 0;
        if (in.bits(1)) {
            high = in.bits(1);
            if (in.bits(1)) {
                high = ((high << 1) | in.bits(1)) | 4;
                if (!in.bits(1)) high = (high << 1) | in.bits(1);
            } else if (high == 0) {
                high = in.bits(1) + 2;
            }
        }
        match_offset_ = ((high << 8) | in.raw()) + 1; // Offsets are 1-based
        return state::M2_COPY_MATCH;
    }

    // Moves to the state that carries out the next token. A token the input ends
    // inside leaves the input and the bit buffer at its start and the state
    // unchanged, so the next call decodes it again with more input.
    bool m2_read_token(detail::decode_cursor& io) {
        const byte* const start = io.in;
        const u32 buffer = bit_buffer_;
        const unsigned left = bits_left_;
        m2_token_reader in{*this, io};
        const state next = m2_decode_token(in);
        if (in.short_input) {
            io.in = start;
            bit_buffer_ = buffer;
            bits_left_ = left;
            return false;
        }
        state_ = next;
        return true;
    }

    // ========================= Huffman table operations =========================

    // Build Huffman table from bit depths (method 1)
    void build_huffman_table(std::array<huf_entry, 16>& table, unsigned count) {
        // Build codes using canonical Huffman algorithm
        u32 code = 0;
        u32 div = 0x80000000u;
        for (unsigned bits = 1; bits <= 16; bits++) {
            for (unsigned i = 0; i < count; i++) {
                if (table[i].bit_depth == bits) {
                    // Reverse bits for LSB-first matching
                    u32 reversed = 0;
                    u32 val = code / div;
                    for (unsigned b = 0; b < bits; b++) {
                        reversed = (reversed << 1) | (val & 1);
                        val >>= 1;
                    }
                    table[i].code = reversed;
                    code += div;
                }
            }
            div >>= 1;
        }
    }

    // Reads a table's code count, at most 16, and a 4-bit length per code, and
    // assigns the codes (method 1).
    void m1_read_table(std::array<huf_entry, 16>& table) {
        const unsigned count = std::min(m1_read_bits(5), 16u);
        table = {};
        for (unsigned i = 0; i < count; ++i) {
            table[i].bit_depth = static_cast<u16>(m1_read_bits(4));
        }
        build_huffman_table(table, count);
    }

    // Decode a symbol using a Huffman table (method 1)
    // Mimics the reference implementation's decode_table_data exactly
    int m1_decode_symbol(const std::array<huf_entry, 16>& table) {
        // Ensure we have bits in the buffer
        if (bits_left_ == 0) {
            m1_reload_buffer();
        }

        // Search for matching code by testing each entry
        // The reference iterates through all entries looking for a match
        for (unsigned i = 0; i < 16; i++) {
            if (table[i].bit_depth == 0) continue;

            unsigned depth = table[i].bit_depth;

            // Check if low bits match this code
            // The bit_buffer_ has bits 0-15 as current, bits 16-31 as lookahead
            // So we can check up to 16 bits directly
            if ((bit_buffer_ & ((1u << depth) - 1)) == table[i].code) {
                // Consume the matched bits using m1_read_bits
                // This handles reload if we cross the 16-bit boundary
                m1_read_bits(depth);

                // If index < 2, return directly
                if (i < 2) return static_cast<int>(i);

                // Otherwise, read additional bits to get the full value
                unsigned extra_bits = i - 1;
                return static_cast<int>((1u << extra_bits) | m1_read_bits(extra_bits));
            }
        }
        return -1; // Invalid code (no match found)
    }

    result_t<stream_result> decompress(
        byte_span input,
        mutable_byte_span output,
        bool input_finished
    ) {
        detail::decode_cursor io(input, output);

        while (state_ != state::DONE) {
            switch (state_) {
            case state::READ_HEADER:
                if (!io.fill(header_buf_, header_pos_)) goto need_input;
                {
                    const u32 sig = read_u32_be(header_buf_.data());

                    if ((sig >> 8) != SIGNATURE) {
                        return crate::make_unexpected(error{
                            error_code::InvalidSignature,
                            "Not a valid RNC file"
                        });
                    }

                    method_ = static_cast<u8>(sig & 0xFF);
                    if (method_ > 2) {
                        return crate::make_unexpected(error(
                            error_code::UnsupportedCompression,
                            "Unsupported RNC method"
                        ));
                    }

                    unpacked_size_ = read_u32_be(header_buf_.data() + 4);
                    packed_size_ = read_u32_be(header_buf_.data() + 8);
                    unpacked_crc_ = read_u16_be(header_buf_.data() + 12);
                    // Header bytes 14–17 contain the packed CRC, leeway and chunk
                    // count. This decoder verifies the unpacked CRC at completion.

                    // Method 0 is stored (uncompressed)
                    if (method_ == 0) {
                        raw_length_ = unpacked_size_;
                        state_ = state::M1_COPY_LITERALS;  // Reuse literal copy
                        break;
                    }
                }
                state_ = state::READ_INIT_BITS;
                break;

            case state::READ_INIT_BITS:
                if (method_ == 1) {
                    // Method 1 needs all packed data (complex bit buffer); collect it.
                    while (m1_data_.size() < packed_size_) {
                        if (io.in >= io.in_end) goto need_input;
                        const auto take = std::min(static_cast<size_t>(io.in_end - io.in),
                                                   packed_size_ - m1_data_.size());
                        m1_data_.insert(m1_data_.end(), io.in, io.in + take);
                        io.in += take;
                    }
                    m1_byte_pos_ = 0;

                    // Read initial bits (lock flag, key flag)
                    (void)m1_read_bits(1); // Consume the lock flag.
                    key_required_ = m1_read_bits(1) != 0;
                    state_ = state::M1_READ_TABLES;
                } else {
                    // Method 2
                    if (!m2_ensure_bits(io, 2)) goto need_input;
                    (void)m2_read_bits(1); // Consume the lock flag.
                    key_required_ = m2_read_bits(1) != 0;
                    state_ = state::M2_READ_TOKEN;
                }

                if (key_required_) {
                    return crate::make_unexpected(error(
                        error_code::PasswordRequired,
                        "RNC file is encrypted (key required)"
                    ));
                }
                break;

            // ========================= Method 1 states =========================

            case state::M1_READ_TABLES:
                // Method 1 decodes from its collected data, so nothing here waits for input.
                m1_read_table(raw_table_);
                m1_read_table(offset_table_);
                m1_read_table(length_table_);
                subchunk_count_ = m1_read_bits(16);
                state_ = state::M1_DECODE_RAW_LENGTH;
                break;

            case state::M1_DECODE_RAW_LENGTH:
                {
                    int val = m1_decode_symbol(raw_table_);
                    if (val < 0) {
                        return crate::make_unexpected(error(
                            error_code::CorruptData,
                            "RNC: Invalid Huffman code in raw table"
                        ));
                    }
                    raw_length_ = static_cast<u32>(val);
                }
                state_ = state::M1_COPY_LITERALS;
                break;

            case state::M1_COPY_LITERALS:
                if (!fits(raw_length_)) return overrun();
                if (method_ == 0) {
                    // Method 0: copy directly from input stream (stored data)
                    while (raw_length_ > 0) {
                        if (io.out >= io.out_end) goto need_output;
                        if (io.in >= io.in_end) goto need_input;
                        u8 literal = static_cast<u8>(*io.in++);
                        write_byte(literal, io);
                        raw_length_--;
                    }
                    state_ = state::DONE;
                    break;
                }

                // Method 1: read literals from m1_byte_pos_
                while (raw_length_ > 0) {
                    if (io.out >= io.out_end) goto need_output;
                    u8 literal = m1_read_byte();
                    write_byte(literal, io);
                    raw_length_--;
                }

                // Refill bit buffer with lookahead after literal copy
                m1_refill_after_literals();
                state_ = state::M1_CHECK_SUBCHUNK;
                break;

            case state::M1_CHECK_SUBCHUNK:
                subchunk_count_--;
                if (subchunk_count_ == 0) {
                    // Check if we're done
                    if (window_.written() >= unpacked_size_) {
                        state_ = state::DONE;
                    } else if (m1_bits_left() < 3 * 5 + 16) {
                        // No room for another chunk's three table counts and its
                        // subchunk count: the data ends before the unpacked size.
                        return ends_short();
                    } else {
                        // Read next chunk's tables
                        state_ = state::M1_READ_TABLES;
                    }
                } else {
                    state_ = state::M1_DECODE_OFFSET;
                }
                break;

            case state::M1_DECODE_OFFSET:
                {
                    int val = m1_decode_symbol(offset_table_);
                    if (val < 0) {
                        return crate::make_unexpected(error(
                            error_code::CorruptData,
                            "RNC: Invalid Huffman code in offset table"
                        ));
                    }
                    match_offset_ = static_cast<u32>(val) + 1;
                }
                state_ = state::M1_DECODE_LENGTH;
                break;

            case state::M1_DECODE_LENGTH:
                {
                    int val = m1_decode_symbol(length_table_);
                    if (val < 0) {
                        return crate::make_unexpected(error(
                            error_code::CorruptData,
                            "RNC: Invalid Huffman code in length table"
                        ));
                    }
                    match_count_ = static_cast<u32>(val) + 2;
                }
                state_ = state::M1_COPY_MATCH;
                break;

            case state::M1_COPY_MATCH:
                if (!fits(match_count_)) return overrun();
                if (!copy_match(io)) goto need_output;
                state_ = state::M1_DECODE_RAW_LENGTH;
                break;

            // ========================= Method 2 states =========================

            case state::M2_READ_TOKEN:
                if (!m2_read_token(io)) goto need_input;
                break;

            case state::M2_COPY_LITERAL:
                if (io.out >= io.out_end) goto need_output;
                if (io.in >= io.in_end) goto need_input;
                {
                    u8 literal = static_cast<u8>(*io.in++);
                    write_byte(literal, io);
                }
                state_ = state::M2_READ_TOKEN;
                break;

            case state::M2_COPY_LONG_LITERALS:
                if (!fits(literal_count_)) return overrun();
                while (literal_count_ > 0) {
                    if (io.out >= io.out_end) goto need_output;
                    if (io.in >= io.in_end) goto need_input;
                    u8 literal = static_cast<u8>(*io.in++);
                    write_byte(literal, io);
                    literal_count_--;
                }
                state_ = state::M2_READ_TOKEN;
                break;

            case state::M2_COPY_MATCH:
                if (!fits(match_count_)) return overrun();
                if (!copy_match(io)) goto need_output;
                state_ = state::M2_READ_TOKEN;
                break;

            case state::DONE:
                break;
            }

            // Check if we've output enough
            if (window_.written() >= unpacked_size_ && state_ != state::DONE) {
                state_ = state::DONE;
            }
        }

        release_packed();
        // Method 2's end marker may come first.
        if (window_.written() < unpacked_size_) return ends_short();
        // Verify unpacked CRC
        if (computed_crc_.finalize() != unpacked_crc_) {
            return crate::make_unexpected(error(
                error_code::InvalidChecksum,
                "RNC unpacked CRC mismatch"
            ));
        }

        return io.done();

    need_output:
        return io.need_output();

    need_input:
        if (input_finished) {
            release_packed();
            return crate::make_unexpected(detail::unexpected_end("RNC"));
        }
        return io.need_input();
    }
};

rnc_decompressor::rnc_decompressor()
    : pimpl_(std::make_unique<impl>()) {
}

rnc_decompressor::~rnc_decompressor() = default;

result_t<stream_result> rnc_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    auto result = pimpl_->decompress(input, output, input_finished);
    return noted(std::move(result), pimpl_->unpacked_size_);
}

void rnc_decompressor::reset() {
    pimpl_->reset();
}

}  // namespace crate
