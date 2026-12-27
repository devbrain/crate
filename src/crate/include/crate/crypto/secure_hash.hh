#pragma once

#include <crate/core/types.hh>
#include <algorithm>
#include <array>
#include <cstring>

// SHA-1 and SHA-256 as FIPS 180-4 defines them, HMAC-SHA256 (RFC 2104) and
// PBKDF2-HMAC-SHA256 (RFC 8018), with the small helpers that code handling secrets needs.
namespace crate::crypto {
    // Overwrites memory that held a secret. The compiler must not drop the stores as dead
    // writes before the memory is freed or goes out of scope: an empty asm statement that
    // may read the memory stops that on GCC and Clang, volatile stores elsewhere.
    inline void wipe(void* memory, size_t size) {
        if (size == 0) return;
#if defined(__GNUC__) || defined(__clang__)
        std::memset(memory, 0, size);
        __asm__ __volatile__("" : : "r"(memory) : "memory");
#else
        auto* bytes = static_cast<volatile u8*>(memory);
        for (size_t i = 0; i < size; ++i) bytes[i] = 0;
#endif
    }

    // Equality of two secrets without an early exit, so that the time taken does not tell
    // how many leading bytes matched.
    inline bool same_bytes(const u8* a, const u8* b, size_t size) {
        u8 difference = 0;
        for (size_t i = 0; i < size; ++i) difference = static_cast<u8>(difference | (a[i] ^ b[i]));
        return difference == 0;
    }

    namespace sha_detail {
        constexpr u32 rotate_left(u32 value, unsigned bits) {
            return (value << bits) | (value >> (32 - bits));
        }

        constexpr u32 rotate_right(u32 value, unsigned bits) {
            return (value >> bits) | (value << (32 - bits));
        }

        inline u32 big_endian_word(const u8* p) {
            return u32{p[0]} << 24 | u32{p[1]} << 16 | u32{p[2]} << 8 | u32{p[3]};
        }

        inline void put_big_endian_word(u8* p, u32 value) {
            p[0] = static_cast<u8>(value >> 24);
            p[1] = static_cast<u8>(value >> 16);
            p[2] = static_cast<u8>(value >> 8);
            p[3] = static_cast<u8>(value);
        }

        // The message buffering that SHA-1 and SHA-256 share: input is cut into 64-byte
        // blocks, and the end is padded with 0x80, zeros and the message length in bits
        // as a big-endian 64-bit number (FIPS 180-4 section 5.1.1). A block is handed to
        // the compression function as soon as it is complete.
        struct block_queue {
            static constexpr size_t BLOCK = 64;

            std::array<u8, BLOCK> pending{};
            size_t filled = 0;
            u64 total = 0;

            template <typename Compress>
            void push(const u8* data, size_t size, Compress&& compress) {
                // Empty input may come with a null pointer, which memcpy must not see.
                if (size == 0) return;
                total += size;
                if (filled != 0) {
                    const size_t take = std::min(size, BLOCK - filled);
                    std::memcpy(pending.data() + filled, data, take);
                    filled += take;
                    data += take;
                    size -= take;
                    if (filled < BLOCK) return;
                    compress(pending.data());
                    filled = 0;
                }
                for (; size >= BLOCK; data += BLOCK, size -= BLOCK) compress(data);
                if (size != 0) std::memcpy(pending.data(), data, size);
                filled = size;
            }

            template <typename Compress>
            void close(Compress&& compress) {
                const u64 bits = total * 8;
                pending[filled++] = 0x80;
                if (filled > BLOCK - 8) {
                    std::fill(pending.begin() + static_cast<std::ptrdiff_t>(filled), pending.end(), u8{0});
                    compress(pending.data());
                    filled = 0;
                }
                std::fill(pending.begin() + static_cast<std::ptrdiff_t>(filled), pending.end() - 8, u8{0});
                put_big_endian_word(pending.data() + BLOCK - 8, static_cast<u32>(bits >> 32));
                put_big_endian_word(pending.data() + BLOCK - 4, static_cast<u32>(bits));
                compress(pending.data());
                filled = 0;
            }

            void clear() {
                wipe(pending.data(), pending.size());
                filled = 0;
                total = 0;
            }
        };
    } // namespace sha_detail

    // SHA-1 (FIPS 180-4 section 6.1).
    class sha1_hasher {
        public:
            static constexpr size_t DIGEST_SIZE = 20;
            static constexpr size_t BLOCK_SIZE = 64;

            sha1_hasher() { restart(); }
            ~sha1_hasher() { forget(); }
            sha1_hasher(const sha1_hasher&) = default;
            sha1_hasher& operator=(const sha1_hasher&) = default;

            void restart() {
                state_ = {0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0};
                queue_.clear();
            }

            void update(const u8* data, size_t size) {
                queue_.push(data, size, [this](const u8* block) { compress(block, nullptr); });
            }

            // Bytes waiting in the partial block: the total fed so far, modulo 64.
            [[nodiscard]] size_t partial_block_bytes() const { return queue_.filled; }

            // Feeds one whole block straight from block, which must start a block
            // (partial_block_bytes() == 0), and stores words 64 to 79 of its expanded
            // message schedule in last_words. RAR 3.x key derivation needs those words.
            void update_whole_block(const u8* block, std::array<u32, 16>& last_words) {
                queue_.total += BLOCK_SIZE;
                compress(block, &last_words);
            }

            // Pads the message and returns the digest; restart() before reuse.
            std::array<u8, DIGEST_SIZE> finish() {
                queue_.close([this](const u8* block) { compress(block, nullptr); });
                std::array<u8, DIGEST_SIZE> digest{};
                for (size_t i = 0; i < state_.size(); ++i) {
                    sha_detail::put_big_endian_word(digest.data() + 4 * i, state_[i]);
                }
                return digest;
            }

            void forget() {
                wipe(state_.data(), sizeof(state_));
                queue_.clear();
            }

        private:
            void compress(const u8* block, std::array<u32, 16>* last_words) {
                using sha_detail::rotate_left;
                std::array<u32, 80> w{};
                for (size_t t = 0; t < 16; ++t) w[t] = sha_detail::big_endian_word(block + 4 * t);
                for (size_t t = 16; t < 80; ++t) w[t] = rotate_left(w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16], 1);

                u32 a = state_[0], b = state_[1], c = state_[2], d = state_[3], e = state_[4];
                for (size_t t = 0; t < 80; ++t) {
                    u32 f, k;
                    if (t < 20) {
                        f = (b & c) | (~b & d);
                        k = 0x5A827999;
                    } else if (t < 40) {
                        f = b ^ c ^ d;
                        k = 0x6ED9EBA1;
                    } else if (t < 60) {
                        f = (b & c) | (b & d) | (c & d);
                        k = 0x8F1BBCDC;
                    } else {
                        f = b ^ c ^ d;
                        k = 0xCA62C1D6;
                    }
                    const u32 next = rotate_left(a, 5) + f + e + k + w[t];
                    e = d;
                    d = c;
                    c = rotate_left(b, 30);
                    b = a;
                    a = next;
                }
                state_[0] += a;
                state_[1] += b;
                state_[2] += c;
                state_[3] += d;
                state_[4] += e;
                if (last_words) std::copy(w.begin() + 64, w.end(), last_words->begin());
            }

            std::array<u32, 5> state_{};
            sha_detail::block_queue queue_;
    };

    // SHA-256 (FIPS 180-4 section 6.2).
    class sha256_hasher {
        public:
            static constexpr size_t DIGEST_SIZE = 32;
            static constexpr size_t BLOCK_SIZE = 64;

            sha256_hasher() { restart(); }
            ~sha256_hasher() { forget(); }
            sha256_hasher(const sha256_hasher&) = default;
            sha256_hasher& operator=(const sha256_hasher&) = default;

            void restart() {
                state_ = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                          0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
                queue_.clear();
            }

            void update(const u8* data, size_t size) {
                queue_.push(data, size, [this](const u8* block) { compress(block); });
            }

            std::array<u8, DIGEST_SIZE> finish() {
                queue_.close([this](const u8* block) { compress(block); });
                std::array<u8, DIGEST_SIZE> digest{};
                for (size_t i = 0; i < state_.size(); ++i) {
                    sha_detail::put_big_endian_word(digest.data() + 4 * i, state_[i]);
                }
                return digest;
            }

            static std::array<u8, DIGEST_SIZE> digest_of(const u8* data, size_t size) {
                sha256_hasher hasher;
                hasher.update(data, size);
                return hasher.finish();
            }

            void forget() {
                wipe(state_.data(), sizeof(state_));
                queue_.clear();
            }

        private:
            // The first 32 bits of the fractional parts of the cube roots of the first 64
            // primes (FIPS 180-4 section 4.2.2).
            static constexpr u32 ROUND_CONSTANTS[64] = {
                0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
                0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
                0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
                0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
                0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
                0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
                0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
                0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
            };

            void compress(const u8* block) {
                using sha_detail::rotate_right;
                std::array<u32, 64> w{};
                for (size_t t = 0; t < 16; ++t) w[t] = sha_detail::big_endian_word(block + 4 * t);
                for (size_t t = 16; t < 64; ++t) {
                    const u32 s0 = rotate_right(w[t - 15], 7) ^ rotate_right(w[t - 15], 18) ^ (w[t - 15] >> 3);
                    const u32 s1 = rotate_right(w[t - 2], 17) ^ rotate_right(w[t - 2], 19) ^ (w[t - 2] >> 10);
                    w[t] = w[t - 16] + s0 + w[t - 7] + s1;
                }

                // The working variables a..h of FIPS 180-4 section 6.2.2.
                u32 a = state_[0], b = state_[1], c = state_[2], d = state_[3];
                u32 e = state_[4], f = state_[5], g = state_[6], h = state_[7];
                for (size_t t = 0; t < 64; ++t) {
                    const u32 big1 = rotate_right(e, 6) ^ rotate_right(e, 11) ^ rotate_right(e, 25);
                    const u32 choose = (e & f) ^ (~e & g);
                    const u32 t1 = h + big1 + choose + ROUND_CONSTANTS[t] + w[t];
                    const u32 big0 = rotate_right(a, 2) ^ rotate_right(a, 13) ^ rotate_right(a, 22);
                    const u32 majority = (a & b) ^ (a & c) ^ (b & c);
                    const u32 t2 = big0 + majority;
                    h = g;
                    g = f;
                    f = e;
                    e = d + t1;
                    d = c;
                    c = b;
                    b = a;
                    a = t1 + t2;
                }
                state_[0] += a;
                state_[1] += b;
                state_[2] += c;
                state_[3] += d;
                state_[4] += e;
                state_[5] += f;
                state_[6] += g;
                state_[7] += h;
            }

            std::array<u32, 8> state_{};
            sha_detail::block_queue queue_;
    };

    // HMAC with SHA-256 (RFC 2104). The key is absorbed once into an inner and an outer
    // hash state, so that each message costs only the hashing of the message and of the
    // inner digest.
    class sha256_hmac {
        public:
            static constexpr size_t SIZE = sha256_hasher::DIGEST_SIZE;

            sha256_hmac(const u8* key, size_t key_size) {
                std::array<u8, sha256_hasher::BLOCK_SIZE> padded{};
                if (key_size > padded.size()) {
                    auto short_key = sha256_hasher::digest_of(key, key_size);
                    std::copy(short_key.begin(), short_key.end(), padded.begin());
                    wipe(short_key.data(), short_key.size());
                } else if (key_size != 0) {
                    std::memcpy(padded.data(), key, key_size);
                }
                for (auto& b : padded) b ^= 0x36;
                inner_.update(padded.data(), padded.size());
                for (auto& b : padded) b ^= 0x36 ^ 0x5c;
                outer_.update(padded.data(), padded.size());
                wipe(padded.data(), padded.size());
            }

            [[nodiscard]] std::array<u8, SIZE> mac(const u8* message, size_t size) const {
                sha256_hasher inner = inner_;
                inner.update(message, size);
                auto inner_digest = inner.finish();
                sha256_hasher outer = outer_;
                outer.update(inner_digest.data(), inner_digest.size());
                wipe(inner_digest.data(), inner_digest.size());
                return outer.finish();
            }

            // The MAC of a message given in two pieces, for PBKDF2's salt and block number.
            [[nodiscard]] std::array<u8, SIZE> mac(const u8* first, size_t first_size, const u8* second,
                                                   size_t second_size) const {
                sha256_hasher inner = inner_;
                inner.update(first, first_size);
                inner.update(second, second_size);
                auto inner_digest = inner.finish();
                sha256_hasher outer = outer_;
                outer.update(inner_digest.data(), inner_digest.size());
                wipe(inner_digest.data(), inner_digest.size());
                return outer.finish();
            }

        private:
            sha256_hasher inner_;
            sha256_hasher outer_;
    };

    // One 32-byte block of PBKDF2-HMAC-SHA256 output (RFC 8018 section 5.2: the function F)
    // read off at several iteration counts of the same chain. counts must be ascending and
    // nonzero; results[k] receives the block after counts[k] iterations. A longer chain
    // passes through every shorter one, so this costs only the largest count.
    inline void pbkdf2_hmac_sha256_block(const sha256_hmac& prf, const u8* salt, size_t salt_size, u32 block_number,
                                         const u64* counts, std::array<u8, 32>* results, size_t how_many) {
        if (how_many == 0) return;
        const u8 number[4] = {static_cast<u8>(block_number >> 24), static_cast<u8>(block_number >> 16),
                              static_cast<u8>(block_number >> 8), static_cast<u8>(block_number)};
        auto link = prf.mac(salt, salt_size, number, sizeof(number));
        auto sum = link;
        u64 done = 1;
        for (size_t k = 0; k < how_many; ++k) {
            for (; done < counts[k]; ++done) {
                link = prf.mac(link.data(), link.size());
                for (size_t i = 0; i < sum.size(); ++i) sum[i] ^= link[i];
            }
            results[k] = sum;
        }
        wipe(link.data(), link.size());
        wipe(sum.data(), sum.size());
    }

    // PBKDF2-HMAC-SHA256 with any output length (RFC 8018 section 5.2).
    inline void pbkdf2_hmac_sha256(const u8* password, size_t password_size, const u8* salt, size_t salt_size,
                                   u64 iterations, u8* out, size_t out_size) {
        const sha256_hmac prf(password, password_size);
        u32 block_number = 1;
        for (size_t at = 0; at < out_size; at += 32, ++block_number) {
            std::array<u8, 32> block{};
            pbkdf2_hmac_sha256_block(prf, salt, salt_size, block_number, &iterations, &block, 1);
            std::memcpy(out + at, block.data(), std::min<size_t>(32, out_size - at));
            wipe(block.data(), block.size());
        }
    }
} // namespace crate::crypto
