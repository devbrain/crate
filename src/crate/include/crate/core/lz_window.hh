#pragma once

#include <crate/core/decode_cursor.hh>
#include <algorithm>
#include <array>
#include <bit>
#include <cassert>
#include <cstring>
#include <type_traits>
#include <vector>

namespace crate::detail {

CRATE_EXPORT void copy_ring_blocks(u8* ring, size_t size, size_t position, size_t distance,
                                   size_t length, byte* output);

// Copy a match into a power-of-two ring. RAR 2.9 filters consume the ring
// later, so the separate output buffer is optional.
inline void copy_ring_match(u8* ring, size_t size, size_t position, size_t distance,
                            size_t length, byte* output) {
    const size_t at = position & (size - 1);
    if (distance <= at && length <= distance && length <= size - at) {
        std::memcpy(ring + at, ring + (at - distance), length);
        if (output) std::memcpy(output, ring + at, length);
    } else {
        copy_ring_blocks(ring, size, at, distance, length, output);
    }
}

// A window size chosen when the decoder is constructed.
inline constexpr size_t dynamic_window = 0;

struct fixed_window_mask {};

// The last bytes an LZ decoder wrote, in a ring of a power-of-two size. The position
// counts every byte written, so a match source is a distance back from it; a match
// that overlaps its own output repeats the bytes it has just written.
template<size_t Size = dynamic_window>
    requires (Size == dynamic_window || std::has_single_bit(Size))
class lz_window {
public:
    lz_window() = default;

    template<size_t S = Size> requires (S == dynamic_window)
    explicit lz_window(size_t size) : ring_(size), mask_(size - 1) {
        assert(std::has_single_bit(size));
    }

    // Fills the ring and sets the position, which a format may start anywhere in it.
    void reset(u8 fill = 0, size_t start = 0) {
        std::fill(ring_.begin(), ring_.end(), fill);
        pos_ = start;
    }

    // The ring itself, for formats that preset it with more than one value.
    [[nodiscard]] u8* data() { return ring_.data(); }
    [[nodiscard]] size_t size() const { return mask() + 1; }

    void put(u8 value) { ring_[pos_++ & mask()] = value; }

    // A byte written `distance` bytes ago, 1 to the ring size.
    [[nodiscard]] u8 back(size_t distance) const { return ring_[(pos_ - distance) & mask()]; }

    // Bytes written since the start position was set, plus that position.
    [[nodiscard]] size_t written() const { return pos_; }

    // Copies `remaining` bytes from `distance` back to the output and the ring. Returns
    // false when the output fills first; `remaining` keeps the rest.
    template<class Count>
    bool copy(decode_cursor& io, size_t distance, Count& remaining) {
        const size_t n = std::min(static_cast<size_t>(remaining), static_cast<size_t>(io.out_end - io.out));
        copy_block(io.out, distance, n);
        io.out += n;
        remaining = static_cast<Count>(remaining - n);
        return remaining == 0;
    }

    // Where the first `value` lies among the `length` bytes from `distance` back, at most
    // `distance` of them; `length` when none is.
    [[nodiscard]] size_t find(size_t distance, size_t length, u8 value) const {
        assert(length <= distance);
        const size_t size = mask() + 1;
        const size_t from = (pos_ - distance) & mask();
        const size_t first = std::min(length, size - from);
        const u8* const ring = ring_.data();
        if (const void* at = std::memchr(ring + from, value, first)) {
            return static_cast<size_t>(static_cast<const u8*>(at) - (ring + from));
        }
        if (const void* at = std::memchr(ring, value, length - first)) {
            return first + static_cast<size_t>(static_cast<const u8*>(at) - ring);
        }
        return length;
    }

    // Short matches are common in the legacy codecs. Keep those copies
    // inline and let the block routine handle longer runs and wraparound.
    void copy_block(u8* out, size_t distance, size_t length) {
        const size_t m = mask();
        const size_t at = pos_ & m;
        if (length < 32 && distance <= at && length <= m + 1 - at) {
            u8* to = ring_.data() + at;
            for (size_t i = 0; i < length; ++i, ++to) out[i] = *to = *(to - distance);
        } else if (length) {
            copy_ring_match(ring_.data(), m + 1, at, distance, length, out);
        }
        pos_ += length;
    }

private:
    [[nodiscard]] size_t mask() const {
        if constexpr (Size == dynamic_window) {
            return mask_;
        } else {
            return Size - 1;
        }
    }

    std::conditional_t<Size == dynamic_window, std::vector<u8>, std::array<u8, Size>> ring_{};
    [[no_unique_address]] std::conditional_t<Size == dynamic_window, size_t, fixed_window_mask> mask_{};
    size_t pos_ = 0;
};

}  // namespace crate::detail
