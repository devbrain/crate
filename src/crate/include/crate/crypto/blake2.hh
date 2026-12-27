#pragma once

#include <crate/core/types.hh>
#include <algorithm>
#include <array>
#include <cstring>

// BLAKE2s (RFC 7693) and its 8-way parallel tree mode BLAKE2sp, as the BLAKE2 specification
// defines them. RAR5 stores a member's BLAKE2sp digest in place of its CRC-32 when it is
// archived with rar a -htb.
namespace crate::crypto {
    class blake2s_hasher {
        public:
            static constexpr size_t DIGEST_SIZE = 32;
            static constexpr size_t BLOCK_SIZE = 64;

            // The tree parameters of one node; the defaults give sequential BLAKE2s-256.
            struct parameters {
                u8 digest_length = DIGEST_SIZE;
                u8 key_length = 0;
                u8 fanout = 1;
                u8 depth = 1;
                u32 leaf_length = 0;
                u64 node_offset = 0; // 48 bits
                u8 node_depth = 0;
                u8 inner_length = 0;
                bool last_node = false;
            };

            blake2s_hasher() { init({}); }
            explicit blake2s_hasher(const parameters& p) { init(p); }

            // A key of up to 32 bytes, hashed as the first block of the input.
            void init(const parameters& p, const u8* key = nullptr) {
                const u32 words[4] = {
                    u32{p.digest_length} | u32{p.key_length} << 8 | u32{p.fanout} << 16 | u32{p.depth} << 24,
                    p.leaf_length,
                    static_cast<u32>(p.node_offset),
                    static_cast<u32>(p.node_offset >> 32 & 0xFFFF) | u32{p.node_depth} << 16 |
                        u32{p.inner_length} << 24,
                };
                h_ = IV;
                // Salt and personalization stay zero.
                for (size_t i = 0; i < 4; ++i) h_[i] ^= words[i];
                digest_length_ = p.digest_length;
                last_node_ = p.last_node;
                counter_ = 0;
                buffer_len_ = 0;
                if (p.key_length != 0 && key != nullptr) {
                    u8 block[BLOCK_SIZE] = {};
                    std::memcpy(block, key, std::min<size_t>(p.key_length, DIGEST_SIZE));
                    update(block, BLOCK_SIZE);
                }
            }

            void update(const u8* data, size_t length) {
                while (length > 0) {
                    // The last block is compressed in finalize, flagged as the last.
                    if (buffer_len_ == BLOCK_SIZE) {
                        counter_ += BLOCK_SIZE;
                        compress(buffer_, false);
                        buffer_len_ = 0;
                    }
                    const size_t n = std::min(length, BLOCK_SIZE - buffer_len_);
                    std::memcpy(buffer_ + buffer_len_, data, n);
                    buffer_len_ += n;
                    data += n;
                    length -= n;
                }
            }

            // Writes digest_length bytes.
            void finalize(u8* digest) {
                counter_ += buffer_len_;
                std::memset(buffer_ + buffer_len_, 0, BLOCK_SIZE - buffer_len_);
                compress(buffer_, true);
                for (size_t i = 0; i < digest_length_; ++i) digest[i] = static_cast<u8>(h_[i / 4] >> (8 * (i % 4)));
            }

        private:
            static constexpr std::array<u32, 8> IV = {
                0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
            };
            static constexpr u8 SIGMA[10][16] = {
                {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15},
                {14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3},
                {11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4},
                {7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8},
                {9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13},
                {2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9},
                {12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11},
                {13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10},
                {6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5},
                {10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0},
            };

            static constexpr u32 rotr(u32 x, unsigned n) { return x >> n | x << (32 - n); }

            void compress(const u8* block, bool last) {
                u32 m[16];
                for (size_t i = 0; i < 16; ++i) {
                    m[i] = u32{block[4 * i]} | u32{block[4 * i + 1]} << 8 | u32{block[4 * i + 2]} << 16 |
                           u32{block[4 * i + 3]} << 24;
                }
                u32 v[16];
                for (size_t i = 0; i < 8; ++i) {
                    v[i] = h_[i];
                    v[i + 8] = IV[i];
                }
                v[12] ^= static_cast<u32>(counter_);
                v[13] ^= static_cast<u32>(counter_ >> 32);
                if (last) {
                    v[14] = ~v[14];
                    if (last_node_) v[15] = ~v[15];
                }
                auto g = [&v](size_t a, size_t b, size_t c, size_t d, u32 x, u32 y) {
                    v[a] = v[a] + v[b] + x;
                    v[d] = rotr(v[d] ^ v[a], 16);
                    v[c] = v[c] + v[d];
                    v[b] = rotr(v[b] ^ v[c], 12);
                    v[a] = v[a] + v[b] + y;
                    v[d] = rotr(v[d] ^ v[a], 8);
                    v[c] = v[c] + v[d];
                    v[b] = rotr(v[b] ^ v[c], 7);
                };
                for (const auto& s : SIGMA) {
                    g(0, 4, 8, 12, m[s[0]], m[s[1]]);
                    g(1, 5, 9, 13, m[s[2]], m[s[3]]);
                    g(2, 6, 10, 14, m[s[4]], m[s[5]]);
                    g(3, 7, 11, 15, m[s[6]], m[s[7]]);
                    g(0, 5, 10, 15, m[s[8]], m[s[9]]);
                    g(1, 6, 11, 12, m[s[10]], m[s[11]]);
                    g(2, 7, 8, 13, m[s[12]], m[s[13]]);
                    g(3, 4, 9, 14, m[s[14]], m[s[15]]);
                }
                for (size_t i = 0; i < 8; ++i) h_[i] ^= v[i] ^ v[i + 8];
            }

            std::array<u32, 8> h_{};
            u64 counter_ = 0;
            u8 buffer_[BLOCK_SIZE] = {};
            size_t buffer_len_ = 0;
            size_t digest_length_ = DIGEST_SIZE;
            bool last_node_ = false;
    };

    // BLAKE2sp: the input's 64-byte blocks go in turn to eight BLAKE2s leaves of a tree of
    // depth 2, and a root hashes the eight leaf digests.
    class blake2sp_hasher {
        public:
            static constexpr size_t DIGEST_SIZE = 32;
            static constexpr size_t LEAVES = 8;

            explicit blake2sp_hasher(const u8* key = nullptr, size_t key_length = 0) {
                const auto key_len = static_cast<u8>(key ? std::min(key_length, DIGEST_SIZE) : 0);
                for (size_t i = 0; i < LEAVES; ++i) {
                    leaves_[i].init(node(key_len, i, 0, i == LEAVES - 1), key);
                }
                root_.init(node(key_len, 0, 1, true));
            }

            void update(const u8* data, size_t length) {
                while (length > 0) {
                    const size_t n = std::min(length, blake2s_hasher::BLOCK_SIZE - block_used_);
                    leaves_[leaf_].update(data, n);
                    block_used_ += n;
                    data += n;
                    length -= n;
                    if (block_used_ == blake2s_hasher::BLOCK_SIZE) {
                        block_used_ = 0;
                        leaf_ = (leaf_ + 1) % LEAVES;
                    }
                }
            }

            void finalize(u8* digest) {
                for (auto& leaf : leaves_) {
                    u8 leaf_digest[DIGEST_SIZE];
                    leaf.finalize(leaf_digest);
                    root_.update(leaf_digest, DIGEST_SIZE);
                }
                root_.finalize(digest);
            }

            static std::array<u8, DIGEST_SIZE> hash(const u8* data, size_t length) {
                blake2sp_hasher hasher;
                hasher.update(data, length);
                std::array<u8, DIGEST_SIZE> digest{};
                hasher.finalize(digest.data());
                return digest;
            }

        private:
            static blake2s_hasher::parameters node(u8 key_length, u64 offset, u8 depth, bool last) {
                blake2s_hasher::parameters p;
                p.digest_length = DIGEST_SIZE;
                p.key_length = key_length;
                p.fanout = LEAVES;
                p.depth = 2;
                p.node_offset = offset;
                p.node_depth = depth;
                p.inner_length = DIGEST_SIZE;
                p.last_node = last;
                return p;
            }

            std::array<blake2s_hasher, LEAVES> leaves_;
            blake2s_hasher root_;
            // The leaf that takes the next bytes, and how much of its block it holds.
            size_t leaf_ = 0;
            size_t block_used_ = 0;
    };
}
