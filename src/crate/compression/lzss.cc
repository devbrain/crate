#include <crate/compression/lzss.hh>
#include <crate/core/decode_cursor.hh>
#include <algorithm>

namespace crate {

namespace {
    // LArc's ring: a run of 13 of each byte value, the values ascending, then descending,
    // then 128 zeros and 110 spaces. The 18 bytes after them stay zero.
    constexpr std::array<u8, szdd_lzss_decompressor::WINDOW_SIZE> larc_ring = [] {
        std::array<u8, szdd_lzss_decompressor::WINDOW_SIZE> ring{};
        size_t pos = 0;
        for (unsigned value = 0; value < 256; ++value) {
            for (int i = 0; i < 13; ++i) ring[pos++] = static_cast<u8>(value);
        }
        for (unsigned value = 0; value < 256; ++value) ring[pos++] = static_cast<u8>(value);
        for (unsigned value = 0; value < 256; ++value) ring[pos++] = static_cast<u8>(255 - value);
        pos += 128;
        for (int i = 0; i < 110; ++i) ring[pos++] = ' ';
        return ring;
    }();
}

szdd_lzss_decompressor::szdd_lzss_decompressor() {
    init_state();
}

szdd_lzss_decompressor::szdd_lzss_decompressor(const std::array<u8, WINDOW_SIZE>& ring, size_t start)
    : preset_(&ring), start_(start) {
    init_state();
}

larc_lz5_decompressor::larc_lz5_decompressor() : szdd_lzss_decompressor(larc_ring, START) {}

const std::array<u8, szdd_lzss_decompressor::WINDOW_SIZE>& larc_lz5_decompressor::preset() {
    return larc_ring;
}

result_t<stream_result> szdd_lzss_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished));
}

result_t<stream_result> szdd_lzss_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    // The current control bit selects a literal or a match; a used-up byte needs a new one.
    auto next_token = [this]() {
        if (current_bit_ == 8) {
            state_ = state::READ_CONTROL;
        } else {
            state_ = (control_byte_ >> current_bit_) & 1 ? state::READ_LITERAL : state::READ_MATCH_LO;
        }
    };

    // Main state machine loop
    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_CONTROL: {
                if (io.in >= io.in_end) {
                    // Need more input
                    if (input_finished) {
                        // No more input coming - we're done
                        state_ = state::DONE;
                    }
                    goto exit_loop;
                }
                control_byte_ = *io.in++;
                current_bit_ = 0;
                next_token();
                break;
            }

            case state::READ_LITERAL: {
                if (io.in >= io.in_end) {
                    if (input_finished) {
                        // Truncated - expected literal byte
                        state_ = state::DONE;
                    }
                    goto exit_loop;
                }
                if (io.out >= io.out_end) {
                    // Output buffer full
                    goto exit_loop;
                }

                u8 value = *io.in++;
                *io.out++ = value;
                window_.put(value);
                ++current_bit_;
                next_token();
                break;
            }

            case state::READ_MATCH_LO: {
                if (io.in >= io.in_end) {
                    if (input_finished) {
                        state_ = state::DONE;
                    }
                    goto exit_loop;
                }
                match_lo_ = *io.in++;
                state_ = state::READ_MATCH_HI;
                break;
            }

            case state::READ_MATCH_HI: {
                if (io.in >= io.in_end) {
                    if (input_finished) {
                        state_ = state::DONE;
                    }
                    goto exit_loop;
                }
                u8 hi = *io.in++;
                // The match names its source by position in the ring.
                const size_t source = match_lo_ | ((hi & 0xF0) << 4);
                match_distance_ = static_cast<u16>(((window_.written() - source - 1) & WINDOW_MASK) + 1);
                match_remaining_ = (hi & 0x0F) + MIN_MATCH;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                // Output buffer full, need to continue later
                if (!window_.copy(io, match_distance_, match_remaining_)) goto exit_loop;

                ++current_bit_;
                next_token();
                break;
            }

            case state::DONE:
                goto exit_loop;
        }
    }

exit_loop:
    // If input_finished and we consumed all input, we're done
    if (input_finished && io.in >= io.in_end && state_ != state::COPY_MATCH) {
        state_ = state::DONE;
    }

    if (state_ == state::DONE) {
        return io.done();
    }

    // Determine why we stopped: output full or need more input
    // If we're in COPY_MATCH and stopped, output must be full
    // If READ_LITERAL stopped with full output buffer, output is full
    if (io.out >= io.out_end) {
        return io.need_output();
    }
    return io.need_input();
}

void szdd_lzss_decompressor::reset() {
    init_state();
}

void szdd_lzss_decompressor::init_state() {
    window_.reset(' ', start_);
    if (preset_) std::copy(preset_->begin(), preset_->end(), window_.data());
    state_ = state::READ_CONTROL;
    control_byte_ = 0;
    current_bit_ = 0;
    match_lo_ = 0;
    match_distance_ = 0;
    match_remaining_ = 0;
}

result_t<stream_result> kwaj_lzss_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished));
}

result_t<stream_result> kwaj_lzss_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_FLAG: {
                u32 flag = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 1, flag)) {
                    if (input_finished) {
                        state_ = state::DONE;
                        return io.done();
                    }
                    return io.need_input();
                }
                state_ = flag ? state::READ_LITERAL : state::READ_MATCH_LEN;
                break;
            }

            case state::READ_LITERAL: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, value)) return io.short_input(input_finished, "KWAJ LZSS");
                pending_literal_ = static_cast <u8>(value);
                state_ = state::WRITE_LITERAL;
                break;
            }

            case state::WRITE_LITERAL:
                if (io.out >= io.out_end) return io.need_output();
                *io.out++ = pending_literal_;
                window_.put(pending_literal_);
                state_ = state::READ_FLAG;
                break;

            case state::READ_MATCH_LEN: {
                u32 len_bits = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 4, len_bits)) return io.short_input(input_finished, "KWAJ LZSS");
                match_remaining_ = static_cast <u16>(len_bits + 3);
                state_ = state::READ_MATCH_OFF;
                break;
            }

            case state::READ_MATCH_OFF: {
                u32 off_bits = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 12, off_bits)) return io.short_input(input_finished, "KWAJ LZSS");
                match_offset_ = static_cast <u16>(off_bits);
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH:
                if (!window_.copy(io, match_offset_ + size_t{1}, match_remaining_)) return io.need_output();
                state_ = state::READ_FLAG;
                break;

            case state::DONE:
                break;
        }
    }

    return io.done();
}

}  // namespace crate
