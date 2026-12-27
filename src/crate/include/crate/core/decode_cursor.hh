#pragma once

#include <crate/core/decompressor.hh>
#include <algorithm>
#include <array>

#include <string>
#include <string_view>

namespace crate::detail {
    // A compressed stream that ends early at final input.
    inline error unexpected_end(std::string_view codec) {
        return error{error_code::InputBufferUnderflow, "Unexpected end of " + std::string(codec) + " data"};
    }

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

        result_t<stream_result> short_input(bool final, std::string_view codec) const {
            if (final) return make_unexpected(unexpected_end(codec));
            return need_input();
        }

        // Buffers a fixed-size header that may arrive across calls: copies what input
        // there is from `filled` on and reports whether the buffer is complete.
        template<size_t N>
        bool fill(std::array<u8, N>& buffer, size_t& filled) {
            const size_t n = std::min(N - filled, static_cast<size_t>(in_end - in));
            std::copy_n(in, n, buffer.begin() + static_cast<std::ptrdiff_t>(filled));
            in += n;
            filled += n;
            return filled == N;
        }

    private:
        const byte* const in_start;
        const byte* const out_start;
    };
}
