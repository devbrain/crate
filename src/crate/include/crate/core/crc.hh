#pragma once

#include <crate/core/types.hh>
#include <array>

namespace crate {
    namespace detail {
        // CRC-32 table generator (IEEE 802.3 polynomial)
        constexpr u32 CRC32_POLYNOMIAL = 0xEDB88320;

        constexpr std::array <u32, 256> generate_crc32_table() {
            std::array <u32, 256> table{};
            for (u32 i = 0; i < 256; i++) {
                u32 crc = i;
                for (int j = 0; j < 8; j++) {
                    if (crc & 1) {
                        crc = (crc >> 1) ^ CRC32_POLYNOMIAL;
                    } else {
                        crc >>= 1;
                    }
                }
                table[i] = crc;
            }
            return table;
        }

        inline constexpr std::array <u32, 256> CRC32_TABLE = generate_crc32_table();

        // Table k maps a byte to the CRC of that byte followed by k zero bytes, so that
        // eight bytes fold into the CRC with eight independent lookups (slicing-by-8).
        constexpr std::array <std::array <u32, 256>, 8> generate_crc32_slices() {
            std::array <std::array <u32, 256>, 8> slices{};
            slices[0] = CRC32_TABLE;
            for (size_t k = 1; k < slices.size(); k++) {
                for (size_t i = 0; i < 256; i++) {
                    const u32 previous = slices[k - 1][i];
                    slices[k][i] = (previous >> 8) ^ CRC32_TABLE[previous & 0xFF];
                }
            }
            return slices;
        }

        inline constexpr std::array <std::array <u32, 256>, 8> CRC32_SLICES = generate_crc32_slices();
    }

    // CRC-32 implementation (IEEE 802.3 polynomial)
    class CRATE_EXPORT crc_32 {
        public:
            static constexpr u32 POLYNOMIAL = detail::CRC32_POLYNOMIAL;

            crc_32()
                : value_(0xFFFFFFFF) {
            }

            void reset() {
                value_ = 0xFFFFFFFF;
            }

            void update(u8 value) {
                value_ = detail::CRC32_TABLE[(value_ ^ value) & 0xFF] ^ (value_ >> 8);
            }

            void update(byte_span data) {
                const auto& t = detail::CRC32_SLICES;
                const byte* p = data.data();
                size_t n = data.size();
                u32 crc = value_;
                for (; n >= 8; p += 8, n -= 8) {
                    // Little-endian words whatever the host's byte order.
                    const u32 low = crc ^ (u32{p[0]} | u32{p[1]} << 8 | u32{p[2]} << 16 | u32{p[3]} << 24);
                    const u32 high = u32{p[4]} | u32{p[5]} << 8 | u32{p[6]} << 16 | u32{p[7]} << 24;
                    // The second word's lookups do not wait for the CRC; pairing the first
                    // word's shortens the chain from one step to the next.
                    const u32 later = t[3][high & 0xFF] ^ t[2][(high >> 8) & 0xFF] ^ t[1][(high >> 16) & 0xFF] ^
                                      t[0][high >> 24];
                    crc = later ^ ((t[7][low & 0xFF] ^ t[6][(low >> 8) & 0xFF]) ^
                                   (t[5][(low >> 16) & 0xFF] ^ t[4][low >> 24]));
                }
                for (; n; ++p, --n) {
                    crc = t[0][(crc ^ *p) & 0xFF] ^ (crc >> 8);
                }
                value_ = crc;
            }

            [[nodiscard]] u32 finalize() const {
                return value_ ^ 0xFFFFFFFF;
            }

            // Get current value without finalizing (for streaming)
            [[nodiscard]] u32 value() const {
                return value_;
            }

        private:
            u32 value_;
    };

    // Convenience function to calculate CRC-32 of a byte span
    inline u32 eval_crc_32(byte_span data) {
        crc_32 crc;
        crc.update(data);
        return crc.finalize();
    }

    // CRC-16-IBM/ANSI implementation (polynomial 0x8005, reflected)
    // Used by: ARC, ZOO, LHA (some variants)
    namespace detail {
        constexpr u16 CRC16_IBM_POLYNOMIAL = 0xA001; // 0x8005 bit-reversed

        constexpr std::array <u16, 256> generate_crc16_ibm_table() {
            std::array <u16, 256> table{};
            for (u32 i = 0; i < 256; i++) {
                u16 crc = static_cast <u16>(i);
                for (int j = 0; j < 8; j++) {
                    if (crc & 1) {
                        crc = (crc >> 1) ^ CRC16_IBM_POLYNOMIAL;
                    } else {
                        crc >>= 1;
                    }
                }
                table[i] = crc;
            }
            return table;
        }

        inline constexpr std::array <u16, 256> CRC16_IBM_TABLE = generate_crc16_ibm_table();
    }

    class CRATE_EXPORT crc_16_ibm {
        public:
            static constexpr u16 POLYNOMIAL = detail::CRC16_IBM_POLYNOMIAL;

            crc_16_ibm()
                : value_(0) {
            }

            void reset() {
                value_ = 0;
            }

            void update(u8 value) {
                value_ = detail::CRC16_IBM_TABLE[(value_ ^ value) & 0xFF] ^ (value_ >> 8);
            }

            void update(byte_span data) {
                for (u8 value : data) {
                    update(value);
                }
            }

            [[nodiscard]] u16 finalize() const {
                return value_;
            }

        private:
            u16 value_;
    };

    /// Convenience function for CRC-16-IBM (used by ARC, ZOO)
    inline u16 eval_crc16_ibm(byte_span data) {
        crc_16_ibm crc;
        crc.update(data);
        return crc.finalize();
    }
} // namespace crate
