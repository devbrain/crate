#pragma once

#include <crate/compression/rle90.hh>
#include <crate/core/types.hh>
#include <algorithm>

namespace crate::arc {

// RLE90 applies to packed data and to the bytes squeezed and crunched data decode to. An
// escape left at the end of the input stands for nothing.

// Appends the bytes `value` stands for, cut at `limit`, the member's declared size.
inline void append_rle(rle90& decoder, byte value, byte_vector& output, size_t limit) {
    const size_t count = std::min<size_t>(decoder.accept(value), limit - output.size());
    output.insert(output.end(), count, decoder.value());
}

inline byte_vector unpack_rle(byte_span input, size_t limit) {
    byte_vector output;
    output.reserve(std::min(input.size() * 2, limit));
    rle90 decoder;
    for (size_t i = 0; i < input.size() && output.size() < limit; ++i) {
        append_rle(decoder, input[i], output, limit);
    }
    return output;
}

} // namespace crate::arc
