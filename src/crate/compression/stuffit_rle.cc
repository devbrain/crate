#include <crate/compression/stuffit_rle.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

void stuffit_rle_decompressor::reset() {
    rle_ = {};
    pending_ = 0;
}

result_t<stream_result> stuffit_rle_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished));
}

result_t<stream_result> stuffit_rle_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    while (true) {
        for (; pending_ > 0; --pending_) {
            if (io.out >= io.out_end) {
                return io.need_output();
            }
            *io.out++ = rle_.value();
        }

        if (io.in >= io.in_end) {
            if (!input_finished) {
                return io.need_input();
            }
            // An escape always has a count byte; even a literal 0x90 is 0x90 0x00.
            if (rle_.escaped()) {
                return crate::make_unexpected(error{error_code::InputBufferUnderflow,
                                                    "StuffIt RLE stream ends inside an escape"});
            }
            return io.done();
        }

        // A full window may be the declared size, which ends the stream, as in The
        // Unarchiver: stop before reading any further byte, an escape included.
        if (io.out >= io.out_end) {
            return io.need_output();
        }

        pending_ = rle_.accept(*io.in++);
    }
}

}  // namespace crate
