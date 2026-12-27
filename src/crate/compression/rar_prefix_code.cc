#include <crate/compression/rar_common.hh>

namespace crate::rar_codes::layout {

u32 find_call(const u16* slots, unsigned shift, rar_bit_reader& bits, const byte*& in, const byte* end) {
    return find(slots, shift, bits, in, end);
}

} // namespace crate::rar_codes::layout
