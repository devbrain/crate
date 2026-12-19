#include <crate/compression/stuffit_rle.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

void stuffit_rle_decompressor::reset() {
    state_ = state::NORMAL;
    last_byte_ = 0;
    repeat_count_ = 0;
}

result_t<stream_result> stuffit_rle_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    while (true) {
        switch (state_) {
            case state::NORMAL: {
                if (io.in >= io.in_end) {
                    if (input_finished) {
                        return io.done();
                    }
                    return io.need_input();
                }

                byte b = *io.in++;

                if (b == ESCAPE_BYTE) {
                    state_ = state::ESCAPE_PENDING;
                } else {
                    if (io.out >= io.out_end) {
                        // Put byte back, need output space
                        io.in--;
                        return io.need_output();
                    }
                    *io.out++ = b;
                    last_byte_ = b;
                }
                break;
            }

            case state::ESCAPE_PENDING: {
                if (io.in >= io.in_end) {
                    if (input_finished) {
                        // Truncated escape sequence - treat 0x90 as literal at end
                        if (io.out >= io.out_end) {
                            return io.need_output();
                        }
                        *io.out++ = ESCAPE_BYTE;
                        last_byte_ = ESCAPE_BYTE;
                        state_ = state::NORMAL;
                        return io.done();
                    }
                    return io.need_input();
                }

                byte count = *io.in++;

                if (count == 0) {
                    // Literal 0x90
                    if (io.out >= io.out_end) {
                        io.in--;  // Put count back
                        return io.need_output();
                    }
                    *io.out++ = ESCAPE_BYTE;
                    last_byte_ = ESCAPE_BYTE;
                    state_ = state::NORMAL;
                } else {
                    // Repeat last byte (count - 1) more times
                    // (we already output last_byte_ once before seeing the escape)
                    repeat_count_ = count - 1;
                    if (repeat_count_ > 0) {
                        state_ = state::REPEATING;
                    } else {
                        state_ = state::NORMAL;
                    }
                }
                break;
            }

            case state::REPEATING: {
                while (repeat_count_ > 0) {
                    if (io.out >= io.out_end) {
                        return io.need_output();
                    }
                    *io.out++ = last_byte_;
                    repeat_count_--;
                }
                state_ = state::NORMAL;
                break;
            }
        }
    }
}

}  // namespace crate
