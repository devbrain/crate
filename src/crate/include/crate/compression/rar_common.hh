#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/error.hh>
#include <crate/compression/rar_prefix_code.hh>
#include <array>
#include <algorithm>
#include <span>

namespace crate {

// RAR allows a zero-extended lookahead at a payload boundary. A short
// intermediate chunk must retain its bits and wait for real data.
class rar_bit_reader {
public:
    void reset() { *this = {}; }
    void set_final(bool final) { final_ = final; }
    size_t consumed() const { return consumed_; }
    unsigned buffered() const { return reader_.bits_in_buffer(); }

    void align() { discard(buffered() % 8); }

    bool peek_real(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        return reader_.try_peek_bits(ptr, end, n, value);
    }

    bool header_byte(const byte*& ptr, const byte* end, u32& value) {
        if (!reader_.try_read_bits(ptr, end, 8, value)) return false;
        consumed_ += 8;
        return true;
    }

    // Do not read ahead into the next RAR5 block header.
    void limit_block(size_t bytes) { block_end_ = consumed_ + 8 * bytes; }

    bool peek(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        bool pad = final_;
        if (block_end_) {
            const size_t loaded = consumed_ + buffered();
            const size_t left = loaded < block_end_ ? (block_end_ - loaded) / 8 : 0;
            if (left <= static_cast<size_t>(end - ptr)) {
                end = ptr + left;
                pad = true;
            }
        }
        if (peek_real(ptr, end, n, value)) return true;
        if (!pad || n > 32) return false;
        const auto available = buffered();
        if (!peek_real(ptr, end, available, value)) return false;
        if (available) value <<= n - available;
        return true;
    }

    void discard(unsigned n) {
        reader_.remove_bits(std::min(buffered(), n));
        consumed_ += n;
    }

    bool read(const byte*& ptr, const byte* end, unsigned n, u32& value) {
        if (!peek(ptr, end, n, value)) return false;
        discard(n);
        return true;
    }

private:
    msb_reader reader_;
    size_t consumed_ = 0;
    size_t block_end_ = 0;
    bool final_ = false;
};

// The recent match distances RAR 1.5, 2.9 and 5.0 keep, most recent first.
namespace rar_history {

    // A new distance becomes the most recent; the oldest drops out.
    template <class T, size_t N>
    void push_front(std::array<T, N>& recent, T distance) {
        std::copy_backward(recent.begin(), recent.end() - 1, recent.end());
        recent[0] = distance;
    }

    // A distance used again becomes the most recent; those before it move back by one.
    template <class T, size_t N>
    void move_to_front(std::array<T, N>& recent, size_t index) {
        const T distance = recent[index];
        std::copy_backward(recent.begin(), recent.begin() + static_cast<std::ptrdiff_t>(index),
                           recent.begin() + static_cast<std::ptrdiff_t>(index) + 1);
        recent[0] = distance;
    }

}  // namespace rar_history

}  // namespace crate
