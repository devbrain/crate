#pragma once

#include <crate/core/types.hh>

namespace crate::rar {

// RAR5 and Quick Open use the same cursor policy. Truncated or unterminated
// fields consume up to ten bytes and return zero, like a zero-valued field.
inline u64 read_vint(byte_span input, size_t& pos) {
    u64 value = 0;
    for (unsigned shift = 0; shift < 64 && pos < input.size(); shift += 7) {
        const auto next = input[pos++];
        value |= static_cast<u64>(next & 0x7f) << shift;
        if (!(next & 0x80)) return value;
    }
    return 0;
}

} // namespace crate::rar
