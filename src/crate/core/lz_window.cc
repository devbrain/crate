#include <crate/core/lz_window.hh>

namespace crate::detail {

void copy_ring_blocks(u8* ring, size_t size, size_t position, size_t distance,
                      size_t length, byte* output) {
    assert(std::has_single_bit(size));
    const size_t mask = size - 1;
    // LHA can encode offsets larger than its ring. Reduce the repeat
    // period as well as the source index. Zero denotes a full ring.
    distance = ((distance - 1) & mask) + 1;
    size_t period = distance;
    for (size_t done = 0; done < length;) {
        const size_t to = (position + done) & mask;
        const size_t from = (position + done - period) & mask;
        const size_t room = std::min(length - done, size - to);
        // A match repeats its first 'distance' bytes. After each copy the
        // longest complete multiple still in the ring can be copied at once.
        const size_t n = distance == 1 ? room : std::min({period, room, size - from});
        if (distance == 1) std::memset(ring + to, ring[from], n);
        else std::memmove(ring + to, ring + from, n);
        if (output) std::memcpy(output + done, ring + to, n);
        done += n;
        if (done < length && done >= distance) period = distance * (std::min(done, size) / distance);
    }
}

} // namespace crate::detail
