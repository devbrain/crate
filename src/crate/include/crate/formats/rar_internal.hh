#pragma once

#include <bstream/span_reader.hh>
#include <crate/core/types.hh>

namespace crate::rar {

// RAR5 header fields: seven bits per byte, low bits first. A field of ten
// continuation bytes reads as zero, as in unrar. A field that the reader
// ends early throws bstream::eof_error.
inline u64 read_vint(bstream::span_reader& in) {
    u64 value = 0;
    for (unsigned shift = 0; shift < 64; shift += 7) {
        const auto next = in.read<u8>();
        value |= static_cast<u64>(next & 0x7f) << shift;
        if (!(next & 0x80)) return value;
    }
    return 0;
}

} // namespace crate::rar
