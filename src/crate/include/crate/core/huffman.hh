#pragma once

#include <crate/core/types.hh>
#include <crate/core/error.hh>
#include <crate/core/bitstream.hh>
#include <array>
#include <algorithm>

namespace crate {
    // Maximum code length for Huffman codes
    constexpr unsigned MAX_CODE_LENGTH = 16;
    constexpr unsigned HUFFMAN_TABLE_BITS = 10; // Fast lookup table size

    // Huffman decode table entry
    struct CRATE_EXPORT huffman_entry {
        u16 symbol = 0; // Decoded symbol
        u8 length = 0; // Code length
        u8 flags = 0; // 0 = normal, 1 = needs subtable lookup
    };

    // Generic Huffman decoder
    template<size_t MaxSymbols, unsigned TableBits = HUFFMAN_TABLE_BITS>
    class CRATE_EXPORT huffman_decoder {
        public:
            static constexpr size_t TABLE_SIZE = 1u << TableBits;

            huffman_decoder() = default;

            // Build decode table from code lengths (for LSB-first streams)
            result_t <void> build(std::span <const u8> lengths) {
                return build_internal(lengths, false);
            }

            // Build decode table from code lengths (for MSB-first streams like LZX)
            result_t <void> build_msb(std::span <const u8> lengths) {
                return build_internal(lengths, true);
            }

        private:
            // Internal build function
            result_t <void> build_internal(std::span <const u8> lengths, bool msb_order) {
                if (lengths.size() > MaxSymbols) {
                    return crate::make_unexpected(error{
                        error_code::InvalidHuffmanTable,
                        "Too many symbols"
                    });
                }

                // Reset state
                std::fill(table_.begin(), table_.end(), huffman_entry{0, 0, 0});
                overflow_count_ = 0;
                max_length_ = 0;

                // Count codes of each length
                std::array <unsigned, MAX_CODE_LENGTH + 1> count{};
                for (auto len : lengths) {
                    if (len > MAX_CODE_LENGTH) {
                        return crate::make_unexpected(error{
                            error_code::InvalidHuffmanTable,
                            "Code length too large"
                        });
                    }
                    if (len > 0) count[len]++;
                }

                // Find max length
                for (unsigned i = MAX_CODE_LENGTH; i > 0; i--) {
                    if (count[i] > 0) {
                        max_length_ = static_cast <u8>(i);
                        break;
                    }
                }

                if (max_length_ == 0) {
                    // Empty table is valid
                    return {};
                }

                // Generate codes for each length
                std::array <u32, MAX_CODE_LENGTH + 1> next_code{};
                u32 code = 0;
                for (unsigned bits = 1; bits <= MAX_CODE_LENGTH; bits++) {
                    code = (code + count[bits - 1]) << 1;
                    next_code[bits] = code;
                }

                // Fill tables
                for (size_t sym = 0; sym < lengths.size(); sym++) {
                    u8 len = lengths[sym];
                    if (len == 0) continue;

                    u32 c = next_code[len]++;

                    if (len <= TableBits) {
                        // Fits in fast table - replicate entry
                        u32 fill = 1u << (TableBits - len);

                        if (msb_order) {
                            // MSB order: use code shifted left, fill consecutive entries
                            // Code is at the MSB position, so shift it to align with TableBits
                            u32 idx = c << (TableBits - len);
                            for (u32 i = 0; i < fill && (idx + i) < TABLE_SIZE; i++) {
                                table_[idx + i] = huffman_entry{
                                    static_cast <u16>(sym), len, 0
                                };
                            }
                        } else {
                            // LSB order: use reversed code, fill with stride
                            u32 idx = reverse_bits(c, len);

                            for (u32 i = 0; i < fill; i++) {
                                u32 ti = idx | (i << len);
                                if (ti < TABLE_SIZE) {
                                    table_[ti] = huffman_entry{
                                        static_cast <u16>(sym), len, 0
                                    };
                                }
                            }
                        }
                    } else {
                        // Needs secondary table lookup (store in overflow)
                        if (overflow_count_ < overflow_.size()) {
                            overflow_[overflow_count_++] = {
                                static_cast <u16>(sym), len, c
                            };
                        }
                    }
                }

                return {};
            }

        public:
            template<bit_order Order>
            result_t<u16> decode(bitstream_reader<Order>& reader) {
                u16 symbol = 0;
                const auto result = try_decode<Order == bit_order::MSB>(reader, symbol);
                if (!result) return crate::make_unexpected(result.error());
                if (!*result) return crate::make_unexpected(error{error_code::InputBufferUnderflow});
                return symbol;
            }

            template<class Reader>
            result_t<bool> try_decode_lsb(Reader& reader, u16& out) {
                return try_decode<false>(reader, out);
            }

            template<class Reader>
            result_t<bool> try_decode_msb(Reader& reader, u16& out) {
                return try_decode<true>(reader, out);
            }

        private:
            template<bool Msb, class Reader>
            result_t<bool> try_decode(Reader& reader, u16& out) {
                if (!max_length_) return crate::make_unexpected(error{error_code::InvalidHuffmanTable});
                const auto width = std::min<unsigned>(max_length_, TableBits);
                unsigned available = width;
                u32 bits = 0;
                if (!reader.try_peek_bits(width, bits)) {
                    // A replicated short code can finish before the end of the
                    // lookup key. Only accept it if every code bit is present.
                    available = reader.bits_in_buffer();
                    if (!available || !reader.try_peek_bits(available, bits)) return false;
                }
                if constexpr (Msb) bits <<= TableBits - available;
                const auto& entry = table_[bits];
                if (entry.length && entry.length <= available) {
                    reader.remove_bits(entry.length);
                    out = entry.symbol;
                    return true;
                }
                if (available < width) return false;

                // Overflow entries are in symbol order, so a shorter match
                // may follow an entry that requires more input.
                bool incomplete = false;
                for (size_t i = 0; i < overflow_count_; ++i) {
                    const auto& code = overflow_[i];
                    if (!reader.try_peek_bits(code.length, bits)) {
                        incomplete = true;
                        continue;
                    }
                    if constexpr (!Msb) bits = reverse_bits(bits, code.length);
                    if (bits == code.code) {
                        reader.remove_bits(code.length);
                        out = code.symbol;
                        return true;
                    }
                }
                if (incomplete) return false;
                return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "Failed to decode symbol"});
            }

            static constexpr u32 reverse_bits(u32 v, unsigned n) {
                u32 result = 0;
                for (unsigned i = 0; i < n; i++) {
                    result = (result << 1) | (v & 1);
                    v >>= 1;
                }
                return result;
            }

            std::array <huffman_entry, TABLE_SIZE> table_{};

            struct CRATE_EXPORT OverflowEntry {
                u16 symbol = 0;
                u8 length = 0;
                u32 code = 0;
            };

            std::array <OverflowEntry, MaxSymbols> overflow_{};
            size_t overflow_count_ = 0;
            u8 max_length_ = 0;
    };

    // Specialized decoders for common cases
    using literal_decoder = huffman_decoder <288>; // Deflate literal/length
    using distance_decoder = huffman_decoder <32>; // Deflate distance
    using lzx_main_decoder = huffman_decoder <720>; // LZX main tree
    using lzx_length_decoder = huffman_decoder <249>; // LZX length tree
    using lzx_aligned_decoder = huffman_decoder <8>; // LZX aligned offset
} // namespace crate
