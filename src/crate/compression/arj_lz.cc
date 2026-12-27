#include <crate/compression/arj_lz.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

arj_method4_decompressor::arj_method4_decompressor(bool old_format) : old_format_(old_format) {
    init_state();
}

void arj_method4_decompressor::reset() {
    init_state();
    clear_expected_output_size();
}

void arj_method4_decompressor::init_state() {
    window_.reset();

    reader_.reset();

    state_ = state::READ_LENGTH_PREFIX;
    length_ones_count_ = 0;
    match_length_ = 0;
    match_offset_ = 0;
    match_remaining_ = 0;
    offset_ones_count_ = 0;
}

result_t<stream_result> arj_method4_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished), expected_output_size());
}

result_t<stream_result> arj_method4_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    // Like ARJ's decode_f, stop at the member size: the zero bits that pad
    // the last byte would otherwise start a literal.
    const auto bounded = bounded_output(output);
    if (!bounded) return crate::make_unexpected(bounded.error());
    detail::decode_cursor io(input, *bounded);
    auto finish = [&](decode_status status) {
        auto result = account_output(io.bytes_read(), io.bytes_written(), status);
        if (result.finished()) state_ = state::DONE;
        return result;
    };
    auto short_input = [&]() -> result_t<stream_result> {
        if (input_finished) return crate::make_unexpected(detail::unexpected_end("ARJ method 4"));
        return finish(decode_status::needs_more_input);
    };

    while (state_ != state::DONE) {
        if (total_output_written() + io.bytes_written() >= expected_output_size()) {
            state_ = state::DONE;
            break;
        }
        switch (state_) {
            case state::READ_LENGTH_PREFIX: {
                // Read unary prefix: count consecutive 1s until we see a 0 (max 7)
                while (length_ones_count_ < 7) {
                    u32 bit = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) {
                        // Input may end between tokens, short of the expected size.
                        if (input_finished && length_ones_count_ == 0) return finish(decode_status::done);
                        return short_input();
                    }
                    if (bit == 0) {
                        break;  // End of unary prefix
                    }
                    length_ones_count_++;
                }

                // Old format has an extra bit after 7 ones
                if (length_ones_count_ >= 7 && old_format_) {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, extra)) return short_input();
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
                if (!reader_.try_read_bits(io.in, io.in_end, length_ones_count_, value_bits)) return short_input();

                // The length code is (1 << ones_count) - 1 + value_bits; the match is 2 longer.
                match_length_ = ((1u << length_ones_count_) - 1) + value_bits + 2;

                // Reset for next code
                length_ones_count_ = 0;

                // Now read offset
                offset_ones_count_ = 0;
                state_ = state::READ_OFFSET_PREFIX;
                break;
            }

            case state::READ_LITERAL: {
                if (io.out == io.out_end) return finish(decode_status::needs_more_output);
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, value)) {
                    // The encoder pads the last byte with 1-7 zero bits, the first
                    // of which reads as a literal prefix. A caller that offers more
                    // output than the member holds reaches them.
                    const unsigned rest = reader_.bits_in_buffer();
                    u32 padding = 0;
                    if (input_finished && rest < 7 && reader_.try_peek_bits(io.in, io.in_end, rest, padding) &&
                        padding == 0) {
                        return finish(decode_status::done);
                    }
                    return short_input();
                }

                u8 b = static_cast<u8>(value);
                *io.out++ = b;
                window_.put(b);

                // Reset for next code
                length_ones_count_ = 0;
                state_ = state::READ_LENGTH_PREFIX;

                break;
            }

            case state::READ_OFFSET_PREFIX: {
                // Read unary prefix for offset: count consecutive 1s until 0 (max 4)
                while (offset_ones_count_ < 4) {
                    u32 bit = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) return short_input();
                    if (bit == 0) {
                        break;
                    }
                    offset_ones_count_++;
                }

                // Old format has an extra bit after 4 ones
                if (offset_ones_count_ >= 4 && old_format_) {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 1, extra)) return short_input();
                }

                state_ = state::READ_OFFSET_EXTRA;
                break;
            }

            case state::READ_OFFSET_EXTRA: {
                // Read (9 + offset_ones_count_) bits for offset value
                unsigned extra_bits = 9 + offset_ones_count_;
                u32 value_bits = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, extra_bits, value_bits)) return short_input();

                // offset = (1 << (9 + ones_count)) - 512 + value_bits
                match_offset_ = ((1u << extra_bits) - 512) + value_bits;
                match_remaining_ = match_length_;

                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                if (!window_.copy(io, match_offset_ + size_t{1}, match_remaining_)) {
                    return finish(decode_status::needs_more_output);
                }

                // Reset for next code
                length_ones_count_ = 0;
                state_ = state::READ_LENGTH_PREFIX;
                break;
            }

            case state::DONE:
                break;
        }
    }

    return finish(decode_status::done);
}

}  // namespace crate
