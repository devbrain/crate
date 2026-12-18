#pragma once

#if !__has_include(<bstream/incremental_bit_reader.hh>)
#error "Crate requires lib_bstream 21e1926 or newer. Update the parent bstream target or FETCHCONTENT_SOURCE_DIR_BSTREAM."
#endif
#include <bstream/incremental_bit_reader.hh>

#include <crate/core/types.hh>

namespace crate {
    using msb_reader = bstream::incremental_bit_reader<>;
    using lsb_reader = bstream::incremental_bit_reader<8, bstream::endian::little, bstream::bit_order::lsb_first>;

    // Bind just one input range for a Huffman lookup. The decoder owns the
    // reader and receives any input advance, including on a short peek.
    template<class Reader>
    struct bit_lookahead {
        Reader& reader;
        const byte*& ptr;
        const byte* end;

        bool try_peek_bits(unsigned n, u32& out) { return reader.try_peek_bits(ptr, end, n, out); }
        unsigned bits_in_buffer() const { return reader.bits_in_buffer(); }
        void remove_bits(unsigned n) { reader.remove_bits(n); }
    };
}
