#include <crate/compression/diet.hh>
#include <crate/core/crc.hh>
#include <crate/core/decode_cursor.hh>
#include <crate/core/lz_window.hh>
#include <string>
#include <vector>

namespace crate {
    namespace {
        constexpr size_t DLZ_HEADER_SIZE = 17;
        constexpr size_t HISTORY_SIZE = 65536;
    }

    struct diet_decompressor::impl {
        enum class state {
            READ_HEADER,
            PRIME_BIT_BUFFER,
            READ_TOKEN,
            COPY_LITERAL_BYTE,
            COPY_MATCH,
            DONE
        };

        state state_ = state::READ_HEADER;

        // Header parsing
        std::array <u8, DLZ_HEADER_SIZE> header_buf_{};
        size_t header_pos_ = 0;
        size_t decompressed_size_ = 0;

        // The header's CRC-16 (CRC-16/ARC) of the compressed data after it, and that data's
        // size; the CRC and size of the data read so far.
        u16 stored_crc_ = 0;
        size_t compressed_size_ = 0;
        crc_16_ibm crc_;
        size_t compressed_read_ = 0;

        // Bit buffer (matches original: start with 1 bit from code_word=0)
        u16 code_word_ = 0;
        u8 bits_remaining_ = 1; // Start at 1 to match original behavior

        // The match being copied
        u8 offset_lo_ = 0;
        u8 offset_hi_ = 0;
        u16 match_remaining_ = 0;

        // History for back-references; its position counts the bytes written.
        detail::lz_window <HISTORY_SIZE> history_;

        void reset() {
            state_ = state::READ_HEADER;
            header_pos_ = 0;
            decompressed_size_ = 0;
            stored_crc_ = 0;
            compressed_size_ = 0;
            crc_.reset();
            compressed_read_ = 0;
            code_word_ = 0;
            bits_remaining_ = 1;
            offset_lo_ = 0;
            offset_hi_ = 0;
            match_remaining_ = 0;
            history_.reset();
        }

        // Rotate left through carry
        static void rcl(u8& value, bool carry_in) {
            value = static_cast <u8>((value << 1) | (carry_in ? 1 : 0));
        }

        // Try to get next bit. Returns -1 if need more input.
        // Key insight: reload must happen ATOMICALLY with bit use.
        // If using the last bit would require a reload, we must have 2 bytes available.
        int try_next_bit(const byte*& ptr, const byte* end) {
            // If bit buffer is empty, reload first
            if (bits_remaining_ == 0) {
                if (end - ptr < 2) {
                    return -1;
                }
                u8 lo = static_cast <u8>(*ptr++);
                u8 hi = static_cast <u8>(*ptr++);
                code_word_ = static_cast <u16>((static_cast <unsigned>(hi) << 8) | lo);
                bits_remaining_ = 16;
            }

            // Check: if this is the last bit, we'll need to reload after using it.
            // We must have 2 bytes available for that reload, OR not need to reload yet.
            if (bits_remaining_ == 1 && end - ptr < 2) {
                // Can't use this bit because we won't be able to reload after
                return -1;
            }

            // Use the bit
            bool bit = (code_word_ & 1) != 0;
            code_word_ >>= 1;
            bits_remaining_--;

            // Reload if needed (we've verified above that we have enough bytes)
            if (bits_remaining_ == 0) {
                u8 lo = static_cast <u8>(*ptr++);
                u8 hi = static_cast <u8>(*ptr++);
                code_word_ = static_cast <u16>((static_cast <unsigned>(hi) << 8) | lo);
                bits_remaining_ = 16;
            }

            return bit ? 1 : 0;
        }

        // Try to read a byte. Returns -1 if need more input.
        int try_read_byte(const byte*& ptr, const byte* end) {
            if (ptr >= end) {
                return -1;
            }
            return static_cast <u8>(*ptr++);
        }

        // Reads the bits and raw bytes of one token. Past the end of the input a read
        // returns zero and marks the token short, so a token is decoded straight
        // through and checked once at its end.
        struct token_reader {
            impl& self;
            detail::decode_cursor& io;
            bool short_input = false;

            bool bit() {
                const int value = self.try_next_bit(io.in, io.in_end);
                if (value < 0) short_input = true;
                return value > 0;
            }

            u8 raw() {
                const int value = self.try_read_byte(io.in, io.in_end);
                if (value < 0) {
                    short_input = true;
                    return 0;
                }
                return static_cast <u8>(value);
            }
        };

        // Length of a match with a long offset: 3 to 6 by the position of the first 1
        // in four bits, then 7 or 8 from one bit, 9 to 16 from three bits or 17 to 272
        // from a raw byte.
        static u16 decode_long_length(token_reader& in) {
            for (u16 length = 3; length <= 6; ++length) {
                if (in.bit()) return length;
            }
            if (in.bit()) return in.bit() ? 8 : 7;
            if (in.bit()) return static_cast <u16>(in.raw() + 17);
            u8 value = 0;
            for (int i = 0; i < 3; ++i) rcl(value, in.bit());
            return static_cast <u16>(value + 9);
        }

        // Decodes a token into offset_lo_, offset_hi_ and match_remaining_ and returns
        // the state that carries it out.
        state decode_token(token_reader& in) {
            if (in.bit()) return state::COPY_LITERAL_BYTE;
            const bool long_offset = in.bit();
            offset_hi_ = 0xFF;
            offset_lo_ = in.raw();
            match_remaining_ = 2;
            if (long_offset) {
                rcl(offset_hi_, in.bit());
                if (!in.bit()) {
                    // Up to three more high bits, each after a 0 bit.
                    u8 adjustment = 2;
                    for (int counter = 3; !in.bit();) {
                        rcl(offset_hi_, in.bit());
                        adjustment = static_cast <u8>(adjustment << 1);
                        if (--counter == 0) break;
                    }
                    offset_hi_ -= adjustment;
                }
                match_remaining_ = decode_long_length(in);
            } else if (in.bit()) {
                for (int i = 0; i < 3; ++i) rcl(offset_hi_, in.bit());
                offset_hi_--;
            } else if (offset_lo_ == offset_hi_) {
                // Offset 0xFFFF ends a block; a 1 bit continues with the next token.
                return in.bit() ? state::READ_TOKEN : state::DONE;
            }
            return state::COPY_MATCH;
        }

        // Moves to the state that carries out the next token. A token the input ends
        // inside leaves the input and the bit buffer at its start and the state
        // unchanged, so the next call decodes it again with more input.
        bool read_token(detail::decode_cursor& io) {
            const byte* const start = io.in;
            const u16 word = code_word_;
            const u8 bits = bits_remaining_;
            token_reader in{*this, io};
            const state next = decode_token(in);
            if (in.short_input) {
                io.in = start;
                code_word_ = word;
                bits_remaining_ = bits;
                return false;
            }
            state_ = next;
            return true;
        }

        result_t <void> parse_header() {
            if (header_buf_[6] != 'd' || header_buf_[7] != 'l' || header_buf_[8] != 'z') {
                return crate::make_unexpected(error{
                    error_code::InvalidSignature,
                    "Not a valid DLZ/DIET file"
                });
            }

            const u8 size_hi = header_buf_[14];
            decompressed_size_ = (static_cast <size_t>((size_hi >> 2) & 0x3F) << 16) |
                                 read_u16_le(header_buf_.data() + 15);
            // The low four bits of byte 9 and bytes 10-11 hold the compressed size; the high
            // four are flags.
            compressed_size_ = (static_cast <size_t>(header_buf_[9] & 0x0F) << 16) |
                               read_u16_le(header_buf_.data() + 10);
            stored_crc_ = read_u16_le(header_buf_.data() + 12);

            return {};
        }

        // Adds the compressed data a call read, from `from` on, to its CRC.
        void account(const byte* from, const byte* to) {
            if (state_ == state::READ_HEADER) return;
            crc_.update(byte_span(from, static_cast <size_t>(to - from)));
            compressed_read_ += static_cast <size_t>(to - from);
        }

        // Output past the size the header declares, which a literal or a match of `count`
        // bytes would write.
        [[nodiscard]] bool past_declared_size(size_t count) const {
            return count > decompressed_size_ - std::min(history_.written(), decompressed_size_);
        }

        [[nodiscard]] error longer_than_declared() const {
            return error{
                error_code::CorruptData,
                "DIET: the data unpacks to more than the " + std::to_string(decompressed_size_) +
                    " bytes its header declares"
            };
        }

        // Once the stream has ended: the data it read must be the header's compressed size,
        // with the header's CRC-16.
        [[nodiscard]] result_t <void> check_end() const {
            if (compressed_read_ != compressed_size_) {
                return crate::make_unexpected(error{
                    error_code::CorruptData,
                    "DIET: the stream ends after " + std::to_string(compressed_read_) +
                        " bytes of compressed data, but the header declares " + std::to_string(compressed_size_)
                });
            }
            if (crc_.finalize() != stored_crc_) {
                return crate::make_unexpected(error{
                    error_code::InvalidChecksum,
                    "DIET: CRC-16 of the compressed data mismatch"
                });
            }
            return {};
        }

        result_t <stream_result> decompress(
            byte_span input,
            mutable_byte_span output,
            bool input_finished
        ) {
            detail::decode_cursor io(input, output);
            // Where the compressed data this call reads starts.
            const byte* data_start = io.in;

            int bit;
            int byte_val;

            while (state_ != state::DONE) {
                switch (state_) {
                    case state::READ_HEADER:
                        if (!io.fill(header_buf_, header_pos_)) goto need_input;
                        {
                            auto result = parse_header();
                            if (!result) return crate::make_unexpected(result.error());
                        }
                        data_start = io.in;
                        state_ = state::PRIME_BIT_BUFFER;
                        break;

                    case state::PRIME_BIT_BUFFER:
                        bit = try_next_bit(io.in, io.in_end);
                        if (bit < 0) goto need_input;
                        // Discard the priming bit
                        state_ = state::READ_TOKEN;
                        break;

                    case state::READ_TOKEN:
                        if (!read_token(io)) goto need_input;
                        break;

                    case state::COPY_LITERAL_BYTE:
                        // Before the room check, so that output sized to the header fails
                        // as corrupt data rather than as too small.
                        if (past_declared_size(1)) return crate::make_unexpected(longer_than_declared());
                        if (io.out >= io.out_end) goto need_output;
                        byte_val = try_read_byte(io.in, io.in_end);
                        if (byte_val < 0) goto need_input;
                        *io.out++ = static_cast <u8>(byte_val);
                        history_.put(static_cast <u8>(byte_val));
                        state_ = state::READ_TOKEN;
                        break;

                    // ===== Copy match =====
                    case state::COPY_MATCH: {
                        if (past_declared_size(match_remaining_)) {
                            return crate::make_unexpected(longer_than_declared());
                        }
                        // A match is never empty. Its offset is checked whenever there is
                        // room for a byte; it holds for the rest once the first byte is out.
                        if (io.out >= io.out_end) goto need_output;
                        const i16 offset = static_cast <i16>(
                            (static_cast <u16>(offset_hi_) << 8) | offset_lo_);
                        if (offset >= 0) {
                            return crate::make_unexpected(error{
                                error_code::CorruptData,
                                "DLZ: invalid positive offset"
                            });
                        }
                        const size_t distance = static_cast <size_t>(-static_cast <i32>(offset));
                        if (distance > history_.written()) {
                            return crate::make_unexpected(error{
                                error_code::CorruptData,
                                "DLZ: offset exceeds history"
                            });
                        }
                        if (!history_.copy(io, distance, match_remaining_)) goto need_output;
                        state_ = state::READ_TOKEN;
                        break;
                    }

                    case state::DONE:
                        break;
                }
            }

            account(data_start, io.in);
            if (auto end = check_end(); !end) return crate::make_unexpected(end.error());
            // A stream that ends before the size its header declares has lost its tail.
            if (history_.written() < decompressed_size_) {
                return crate::make_unexpected(detail::unexpected_end("DIET"));
            }
            return io.done();

        need_output:
            account(data_start, io.in);
            return io.need_output();

        need_input:
            if (input_finished) {
                return crate::make_unexpected(detail::unexpected_end("DIET"));
            }
            account(data_start, io.in);
            return io.need_input();
        }
    };

    diet_decompressor::diet_decompressor()
        : pimpl_(std::make_unique <impl>()) {
    }

    diet_decompressor::~diet_decompressor() = default;

    result_t <stream_result> diet_decompressor::decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished
    ) {
        auto result = pimpl_->decompress(input, output, input_finished);
        return noted(std::move(result), pimpl_->decompressed_size_);
    }

    void diet_decompressor::reset() {
        pimpl_->reset();
    }
} // namespace crate
