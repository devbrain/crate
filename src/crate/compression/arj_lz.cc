#include <crate/compression/arj_lz.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

arj_method4_decompressor::arj_method4_decompressor(bool old_format) : old_format_(old_format) {
    init_state();
}

void arj_method4_decompressor::reset() {
    init_state();
}

void arj_method4_decompressor::init_state() {
    window_pos_ = 0;
    std::fill(window_.begin(), window_.end(), u8(0));

    reader_.reset();

    state_ = state::READ_LENGTH_PREFIX;
    length_ones_count_ = 0;
    length_value_ = 0;
    match_length_ = 0;
    match_offset_ = 0;
    match_remaining_ = 0;
    offset_ones_count_ = 0;
}

result_t<stream_result> arj_method4_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_LENGTH_PREFIX: {
                // Read unary prefix: count consecutive 1s until we see a 0 (max 7)
                while (length_ones_count_ < 7) {
                    u32 bit = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) {
                        if (input_finished) {
                            state_ = state::DONE;
                            return io.done();
                        }
                        return io.need_input();
                    }
                    if (bit == 0) {
                        break;  // End of unary prefix
                    }
                    length_ones_count_++;
                }

                // Old format has an extra bit after 7 ones
                if (length_ones_count_ >= 7 && old_format_) {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, extra)) return io.short_input(input_finished);
                    // Extra bit is consumed but not used
                }

                if (length_ones_count_ == 0) {
                    // Literal byte - read 8 bits
                    state_ = state::READ_LITERAL;
                } else {
                    // Match - need to read extra bits for length value
                    state_ = state::READ_LENGTH_EXTRA;
                }
                break;
            }

            case state::READ_LENGTH_EXTRA: {
                // Read 'length_ones_count_' more bits for the length value
                u32 value_bits = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, length_ones_count_, value_bits)) return io.short_input(input_finished);

                // length_value = (1 << ones_count) - 1 + value_bits
                // This gives the length code, actual length = length_code + 2
                length_value_ = ((1u << length_ones_count_) - 1) + value_bits;
                match_length_ = length_value_ + 2;

                // Reset for next code
                length_ones_count_ = 0;

                // Now read offset
                offset_ones_count_ = 0;
                state_ = state::READ_OFFSET_PREFIX;
                break;
            }

            case state::READ_LITERAL: {
                if (io.out == io.out_end) return io.need_output();
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, value)) {
                    if (input_finished) {
                        // End of stream - if we have output, that's success
                        if (io.bytes_written() > 0) {
                            state_ = state::DONE;
                            return io.done();
                        }
                        return crate::make_unexpected(error{error_code::InputBufferUnderflow});
                    }
                    return io.need_input();
                }

                u8 b = static_cast<u8>(value);
                *io.out++ = b;
                window_[window_pos_++ & WINDOW_MASK] = b;

                // Reset for next code
                length_ones_count_ = 0;
                state_ = state::READ_LENGTH_PREFIX;

                // Check if output buffer is full
                if (io.out >= io.out_end) {
                    return io.need_output();
                }
                break;
            }

            case state::READ_OFFSET_PREFIX: {
                // Read unary prefix for offset: count consecutive 1s until 0 (max 4)
                while (offset_ones_count_ < 4) {
                    u32 bit = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) return io.short_input(input_finished);
                    if (bit == 0) {
                        break;
                    }
                    offset_ones_count_++;
                }

                // Old format has an extra bit after 4 ones
                if (offset_ones_count_ >= 4 && old_format_) {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, extra)) return io.short_input(input_finished);
                }

                state_ = state::READ_OFFSET_EXTRA;
                break;
            }

            case state::READ_OFFSET_EXTRA: {
                // Read (9 + offset_ones_count_) bits for offset value
                unsigned extra_bits = 9 + offset_ones_count_;
                u32 value_bits = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, extra_bits, value_bits)) return io.short_input(input_finished);

                // offset = (1 << (9 + ones_count)) - 512 + value_bits
                match_offset_ = ((1u << extra_bits) - 512) + value_bits;
                match_remaining_ = match_length_;

                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                while (match_remaining_ > 0) {
                    if (io.out >= io.out_end) {
                        return io.need_output();
                    }

                    u8 value = window_[(window_pos_ - match_offset_ - 1) & WINDOW_MASK];
                    *io.out++ = value;
                    window_[window_pos_++ & WINDOW_MASK] = value;
                    match_remaining_--;
                }

                // Reset for next code
                length_ones_count_ = 0;
                state_ = state::READ_LENGTH_PREFIX;

                // Check if output buffer is full
                if (io.out >= io.out_end) {
                    return io.need_output();
                }
                break;
            }

            case state::DONE:
                break;
        }
    }

    return io.done();
}

}  // namespace crate
