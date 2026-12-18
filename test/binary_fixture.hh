#pragma once

#include <crate/core/types.hh>
#include <cstddef>

namespace test {
    using namespace crate;
    // Encode test records independently of the readers under test.
    inline void put_le(byte_vector& data, size_t pos, u64 value, size_t width = 4) {
        for (size_t i = 0; i < width; ++i) {
            data.at(pos + i) = static_cast<u8>(value >> (8 * i));
        }
    }
}
