#pragma once

#include <crate/core/decompressor.hh>

namespace crate::detail {
    // A cursor belongs to one decompress_some call. Nothing in the decoder
    // retains these pointers after returning to the caller.
    struct decode_cursor {
        decode_cursor(byte_span input, mutable_byte_span output)
            : in(input.data()), in_end(in + input.size()), out(output.data()), out_end(out + output.size()),
              in_start(in), out_start(out) {}

        const byte* in;
        const byte* const in_end;
        byte* out;
        byte* const out_end;

        size_t bytes_read() const { return static_cast<size_t>(in - in_start); }
        size_t bytes_written() const { return static_cast<size_t>(out - out_start); }
        stream_result done() const { return stream_result::done(bytes_read(), bytes_written()); }
        stream_result need_output() const { return stream_result::need_output(bytes_read(), bytes_written()); }
        stream_result need_input() const { return stream_result::need_input(bytes_read(), bytes_written()); }

        result_t<stream_result> short_input(bool final) const {
            if (final) return make_unexpected(error{error_code::InputBufferUnderflow});
            return need_input();
        }

    private:
        const byte* const in_start;
        const byte* const out_start;
    };
}
