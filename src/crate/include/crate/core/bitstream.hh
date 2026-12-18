#pragma once

#include <crate/core/types.hh>
#include <crate/core/error.hh>
#include <crate/core/bit_reader.hh>

namespace crate {
    // Bit order enumeration
    enum class bit_order { LSB, MSB };

    // Adapt the incremental reader to Crate's contiguous, result-returning API.
    template<bit_order Order = bit_order::LSB>
    class bitstream_reader {
        public:
            explicit bitstream_reader(byte_span data)
                : start_(data.data()), ptr_(start_), end_(start_ + data.size()) {}

            bool try_peek_bits(unsigned n, u32& out) { return reader_.try_peek_bits(ptr_, end_, n, out); }
            void remove_bits(unsigned n) { reader_.remove_bits(n); }
            unsigned bits_in_buffer() const { return reader_.bits_in_buffer(); }

            result_t<u32> peek_bits(unsigned n) {
                u32 value = 0;
                if (try_peek_bits(n, value)) return value;
                if (reader_.status() == bstream::bit_read_status::invalid_width) {
                    return crate::make_unexpected(error{error_code::InvalidBlockType, "Cannot read more than 32 bits at once"});
                }
                return crate::make_unexpected(error{error_code::InputBufferUnderflow});
            }

            result_t<u32> read_bits(unsigned n) {
                auto value = peek_bits(n);
                if (value) remove_bits(n);
                return value;
            }

            // Read a single bit
            result_t <bool> read_bit() {
                auto r = read_bits(1);
                if (!r) return crate::make_unexpected(r.error());
                return *r != 0;
            }

            // Read a byte (aligned or unaligned)
            result_t <u8> read_byte() {
                auto r = read_bits(8);
                if (!r) return crate::make_unexpected(r.error());
                return static_cast <u8>(*r);
            }

            // Read u16 little-endian
            result_t <u16> read_u16_le() {
                auto lo = read_byte();
                if (!lo) return crate::make_unexpected(lo.error());
                auto hi = read_byte();
                if (!hi) return crate::make_unexpected(hi.error());
                return static_cast <u16>(*lo | (*hi << 8));
            }

            // Read u32 little-endian
            result_t <u32> read_u32_le() {
                auto lo = read_u16_le();
                if (!lo) return crate::make_unexpected(lo.error());
                auto hi = read_u16_le();
                if (!hi) return crate::make_unexpected(hi.error());
                return static_cast <u32>(*lo | (static_cast <u32>(*hi) << 16));
            }

            void align_to_byte() { reader_.align_to_byte(); }
            [[nodiscard]] bool at_end() const { return ptr_ == end_ && !bits_in_buffer(); }
            [[nodiscard]] size_t remaining_bytes() const { return remaining_bits() / 8; }
            [[nodiscard]] size_t remaining_bits() const {
                return bits_in_buffer() + static_cast<size_t>(end_ - ptr_) * 8;
            }
            [[nodiscard]] size_t byte_position() const { return static_cast<size_t>(ptr_ - start_); }

        private:
            const byte* start_;
            const byte* ptr_;
            const byte* end_;
            std::conditional_t<Order == bit_order::LSB, lsb_reader, msb_reader> reader_;
    };

    // Type aliases
    using lsb_bitstream = bitstream_reader <bit_order::LSB>;
    using msb_bitstream = bitstream_reader <bit_order::MSB>;
} // namespace crate
