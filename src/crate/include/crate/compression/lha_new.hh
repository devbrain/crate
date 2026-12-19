#pragma once

#include <crate/compression/lzh.hh>

namespace crate {
    // LHA accepts the full encoded offset alphabet and uses a larger
    // dictionary than ARJ and ZOO for the same method number.
    class lha_new_decompressor final : public lzh_decompressor {
    public:
        lha_new_decompressor(unsigned window_bits, unsigned offset_bits)
            : lzh_decompressor(size_t{1} << window_bits, offset_bits, (1u << offset_bits) - 1) {}
    };
}
