#pragma once

#include <crate/core/types.hh>
#include <crate/core/utf16.hh>
#include <crate/crypto/secure_hash.hh>
#include <algorithm>
#include <array>
#include <condition_variable>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

// Keys for RAR encryption: the RAR 3.x derivation (AES-128, an iterated SHA-1 with a twist)
// and the RAR5 derivation (AES-256, PBKDF2-HMAC-SHA256), the RAR5 password check value and
// checksum tweaks, and a per-archive store of derived keys. Section numbers refer to the
// RAR encryption specification (rar-crypto.md).
namespace crate::crypto {
    constexpr size_t RAR3_SALT_BYTES = 8;
    constexpr size_t RAR3_PASSWORD_UNITS = 127; // 16-bit units kept of a RAR 3.x password (2.1)
    constexpr u32 RAR3_HASH_ROUNDS = 0x40000;   // rounds of the RAR 3.x derivation (2.3)

    constexpr size_t RAR5_SALT_BYTES = 16;
    constexpr size_t RAR5_IV_BYTES = 16;
    constexpr size_t RAR5_CHECK_BYTES = 8;      // password check value (3.4)
    constexpr size_t RAR5_CHECK_SUM_BYTES = 4;  // the start of its SHA-256
    constexpr size_t RAR5_PASSWORD_CHARS = 127; // code points kept of a RAR5 password (3.2)
    constexpr u64 RAR5_CIPHER_VERSION = 0;      // the only encryption version defined (1)
    constexpr unsigned RAR5_KDF_COUNT_LIMIT = 24; // Crate's policy for log2 of the iterations (3.3)

    // The 16-bit little-endian units a RAR 3.x password is hashed as (2.1): one unit per
    // character up to U+FFFF, a surrogate pair above it, cut after 127 units even if that
    // splits a pair. A byte that is not part of well-formed UTF-8 counts as the character
    // of the same value. Room for the salt is reserved too, so that appending it never moves
    // the password to a new block and leaves the old one unwiped.
    inline std::vector<u8> rar3_password_units(std::string_view password) {
        std::vector<u8> units;
        units.reserve(2 * RAR3_PASSWORD_UNITS + RAR3_SALT_BYTES);
        auto put = [&](char32_t unit) {
            if (units.size() == 2 * RAR3_PASSWORD_UNITS) return;
            units.push_back(static_cast<u8>(unit & 0xFF));
            units.push_back(static_cast<u8>(unit >> 8));
        };
        const auto* text = reinterpret_cast<const unsigned char*>(password.data());
        for (size_t at = 0; at < password.size() && units.size() < 2 * RAR3_PASSWORD_UNITS;) {
            const auto c = detail::next_utf8_char(text, password.size(), at);
            at += c.length;
            if (c.code > 0xFFFF) {
                const char32_t above = c.code - 0x10000;
                put(0xD800 + (above >> 10));
                put(0xDC00 + (above & 0x3FF));
            } else {
                put(c.code);
            }
        }
        return units;
    }

    // The bytes a RAR5 password is hashed as (3.2): its UTF-8 up to the end of the 127th
    // code point. A byte that is not part of well-formed UTF-8 counts as one character and
    // is kept as it is.
    inline std::string rar5_password_bytes(std::string_view password) {
        const auto* text = reinterpret_cast<const unsigned char*>(password.data());
        size_t end = 0;
        for (size_t chars = 0; end < password.size() && chars < RAR5_PASSWORD_CHARS; ++chars) {
            end += detail::next_utf8_char(text, password.size(), end).length;
        }
        return std::string(password.substr(0, end));
    }

    // Feeds the RAR 3.x hashed buffer to the running SHA-1 the way RAR does (2.3). The bytes
    // that complete the block already begun are hashed as they are. Every later block that
    // lies wholly inside the buffer is hashed and then overwritten in the buffer by words 64
    // to 79 of its SHA-1 message schedule, each stored little-endian. The rest is hashed as
    // it is. The next round therefore hashes the changed buffer.
    inline void rar3_hash_and_rewrite(sha1_hasher& sha1, u8* buffer, size_t size) {
        const size_t head = std::min(size, sha1_hasher::BLOCK_SIZE - sha1.partial_block_bytes());
        sha1.update(buffer, head);
        size_t at = head;
        for (; size - at >= sha1_hasher::BLOCK_SIZE; at += sha1_hasher::BLOCK_SIZE) {
            std::array<u32, 16> words{};
            sha1.update_whole_block(buffer + at, words);
            for (size_t i = 0; i < words.size(); ++i) {
                for (size_t b = 0; b < 4; ++b) buffer[at + 4 * i + b] = static_cast<u8>(words[i] >> (8 * b));
            }
            wipe(words.data(), sizeof(words));
        }
        sha1.update(buffer + at, size - at);
    }

    // Copies wipe themselves when they go.
    struct rar3_keys {
        std::array<u8, 16> key{}; // AES-128
        std::array<u8, 16> iv{};

        rar3_keys() = default;
        rar3_keys(const rar3_keys&) = default;
        rar3_keys& operator=(const rar3_keys&) = default;
        ~rar3_keys() { forget(); }

        void forget() {
            wipe(key.data(), key.size());
            wipe(iv.data(), iv.size());
        }
    };

    // RAR 3.x key and IV from the password and an optional 8-byte salt (2.3, 2.4). The
    // buffer is the password units followed by the salt; each round hashes it and the three
    // low bytes of the round number. Sixteen snapshots of the running digest, one every
    // 16384 rounds, give the IV bytes; the final digest gives the key.
    inline rar3_keys derive_rar3_keys(std::string_view password, const u8* salt) {
        std::vector<u8> buffer = rar3_password_units(password);
        if (salt) buffer.insert(buffer.end(), salt, salt + RAR3_SALT_BYTES);

        constexpr u32 SNAPSHOT_EVERY = RAR3_HASH_ROUNDS / 16;
        rar3_keys out;
        sha1_hasher sha1;
        for (u32 round = 0; round < RAR3_HASH_ROUNDS; ++round) {
            rar3_hash_and_rewrite(sha1, buffer.data(), buffer.size());
            const u8 number[3] = {static_cast<u8>(round), static_cast<u8>(round >> 8), static_cast<u8>(round >> 16)};
            sha1.update(number, sizeof(number));
            if (round % SNAPSHOT_EVERY == 0) {
                sha1_hasher snapshot = sha1;
                auto digest = snapshot.finish();
                out.iv[round / SNAPSHOT_EVERY] = digest[19];
                wipe(digest.data(), digest.size());
            }
        }
        auto digest = sha1.finish();
        // The first four digest words, each stored little-endian.
        for (size_t i = 0; i < out.key.size(); ++i) out.key[i] = digest[i - i % 4 + 3 - i % 4];
        wipe(digest.data(), digest.size());
        wipe(buffer.data(), buffer.size());
        return out;
    }

    struct rar5_keys {
        std::array<u8, 32> key{};          // AES-256 key: PBKDF2 at N iterations
        std::array<u8, 32> checksum_key{}; // HMAC key for tweaked checksums: N + 16
        std::array<u8, 32> check_source{}; // folded into the password check value: N + 32

        rar5_keys() = default;
        rar5_keys(const rar5_keys&) = default;
        rar5_keys& operator=(const rar5_keys&) = default;
        ~rar5_keys() { forget(); }

        void forget() {
            wipe(key.data(), key.size());
            wipe(checksum_key.data(), checksum_key.size());
            wipe(check_source.data(), check_source.size());
        }
    };

    // RAR5 values from the password, the 16-byte salt and the KDF count, log2 of the
    // iteration count N (3.3). Nothing is derived above the limit of 24.
    inline std::optional<rar5_keys> derive_rar5_keys(std::string_view password, const u8* salt, unsigned kdf_count) {
        if (kdf_count > RAR5_KDF_COUNT_LIMIT) return std::nullopt;
        std::string bytes = rar5_password_bytes(password);
        const sha256_hmac prf(reinterpret_cast<const u8*>(bytes.data()), bytes.size());
        wipe(bytes.data(), bytes.size());
        const u64 n = u64{1} << kdf_count;
        const u64 counts[3] = {n, n + 16, n + 32};
        std::array<std::array<u8, 32>, 3> blocks{};
        pbkdf2_hmac_sha256_block(prf, salt, RAR5_SALT_BYTES, 1, counts, blocks.data(), blocks.size());
        std::optional<rar5_keys> out(std::in_place);
        out->key = blocks[0];
        out->checksum_key = blocks[1];
        out->check_source = blocks[2];
        wipe(blocks.data(), sizeof(blocks));
        return out;
    }

    // The 8-byte password check value: byte i is the XOR of check source bytes i, i + 8,
    // i + 16 and i + 24 (3.4).
    inline std::array<u8, RAR5_CHECK_BYTES> rar5_check_value(const rar5_keys& keys) {
        std::array<u8, RAR5_CHECK_BYTES> value{};
        for (size_t i = 0; i < keys.check_source.size(); ++i) value[i % RAR5_CHECK_BYTES] ^= keys.check_source[i];
        return value;
    }

    // A stored check value counts only when its checksum, the first four bytes of its
    // SHA-256, matches (3.4).
    inline bool rar5_check_value_usable(const u8* check_value, const u8* check_sum) {
        const auto digest = sha256_hasher::digest_of(check_value, RAR5_CHECK_BYTES);
        return std::equal(digest.begin(), digest.begin() + RAR5_CHECK_SUM_BYTES, check_sum);
    }

    inline bool rar5_check_value_matches(const rar5_keys& keys, const u8* stored) {
        auto derived = rar5_check_value(keys);
        const bool same = same_bytes(derived.data(), stored, derived.size());
        wipe(derived.data(), derived.size());
        return same;
    }

    // Whether password, with the salt and KDF count given, yields the stored check value.
    inline bool rar5_password_matches(std::string_view password, const u8* salt, unsigned kdf_count,
                                      const u8* stored_check_value) {
        auto keys = derive_rar5_keys(password, salt, kdf_count);
        if (!keys) return false;
        return rar5_check_value_matches(*keys, stored_check_value);
    }

    // The stored form of a CRC-32 under checksum tweaking (3.6): HMAC-SHA256 of the CRC's
    // four little-endian bytes, folded to 32 bits by XORing byte i into bits 8 * (i mod 4).
    inline u32 rar5_tweaked_crc(const rar5_keys& keys, u32 crc) {
        const u8 bytes[4] = {static_cast<u8>(crc), static_cast<u8>(crc >> 8), static_cast<u8>(crc >> 16),
                             static_cast<u8>(crc >> 24)};
        const sha256_hmac prf(keys.checksum_key.data(), keys.checksum_key.size());
        const auto mac = prf.mac(bytes, sizeof(bytes));
        u32 folded = 0;
        for (size_t i = 0; i < mac.size(); ++i) folded ^= u32{mac[i]} << (8 * (i % 4));
        return folded;
    }

    // The stored form of a BLAKE2sp digest under checksum tweaking (3.6).
    inline std::array<u8, 32> rar5_tweaked_digest(const rar5_keys& keys, const std::array<u8, 32>& digest) {
        const sha256_hmac prf(keys.checksum_key.data(), keys.checksum_key.size());
        return prf.mac(digest.data(), digest.size());
    }

    // The keys one archive has derived from its password, by salt. Archivers give many
    // members the same salt (RAR5 writes one per archive, RAR 3.x archives may share one),
    // and each derivation costs 262144 SHA-1 rounds or 2^count HMAC rounds, so keys are
    // derived once per salt. The store holds up to CAPACITY salts and forgets the one used
    // least recently when full. Derivation runs outside the lock, so threads extracting
    // members with different salts do not wait for one another; threads that ask for keys
    // already being derived wait for that derivation instead of repeating it.
    class rar_key_store {
        public:
            static constexpr size_t CAPACITY = 32;

            rar_key_store() = default;
            rar_key_store(const rar_key_store&) = delete;
            rar_key_store& operator=(const rar_key_store&) = delete;
            ~rar_key_store() { use_password({}); }

            // Forgets every key and sets the password later lookups derive from.
            void use_password(std::string_view password) {
                std::lock_guard lock(mutex_);
                slots_.clear();
                wipe(password_.data(), password_.size());
                password_.assign(password);
                ++generation_;
                // Requests waiting for a derivation under the old password go on at once.
                derived_.notify_all();
            }

            rar3_keys rar3(const u8* salt) {
                key_id id{};
                id.is_rar5 = false;
                id.has_salt = salt != nullptr;
                if (salt) std::copy(salt, salt + RAR3_SALT_BYTES, id.salt.begin());
                slot found = lookup_or_derive(id, [&](const std::string& password, slot& fresh) {
                    fresh.rar3 = derive_rar3_keys(password, salt);
                    return true;
                });
                return found.rar3;
            }

            // Nothing for a KDF count above the limit.
            std::optional<rar5_keys> rar5(const u8* salt, unsigned kdf_count) {
                if (kdf_count > RAR5_KDF_COUNT_LIMIT) return std::nullopt;
                key_id id{};
                id.is_rar5 = true;
                id.has_salt = true;
                id.kdf_count = kdf_count;
                std::copy(salt, salt + RAR5_SALT_BYTES, id.salt.begin());
                slot found = lookup_or_derive(id, [&](const std::string& password, slot& fresh) {
                    auto keys = derive_rar5_keys(password, salt, kdf_count);
                    if (!keys) return false;
                    fresh.rar5 = *keys;
                    return true;
                });
                if (!found.valid) return std::nullopt;
                return found.rar5;
            }

            // How many derivations the store has run, for tests of its reuse.
            [[nodiscard]] u64 derivations() const {
                std::lock_guard lock(mutex_);
                return derivations_;
            }

        private:
            struct key_id {
                bool is_rar5 = false;
                bool has_salt = false;
                unsigned kdf_count = 0;
                std::array<u8, 16> salt{};

                bool operator==(const key_id&) const = default;
            };

            struct slot {
                key_id id;
                bool valid = false;
                u64 last_use = 0;
                rar3_keys rar3;
                rar5_keys rar5;
            };

            // One derivation in progress, so that others asking for the same keys wait for it.
            struct in_progress {
                key_id id;
                u64 generation = 0;
            };

            bool deriving(const key_id& id) const {
                return std::any_of(running_.begin(), running_.end(), [&](const in_progress& r) {
                    return r.id == id && r.generation == generation_;
                });
            }

            void finish(const key_id& id, u64 generation) {
                const auto it = std::find_if(running_.begin(), running_.end(), [&](const in_progress& r) {
                    return r.id == id && r.generation == generation;
                });
                if (it != running_.end()) running_.erase(it);
                derived_.notify_all();
            }

            template <typename Derive>
            slot lookup_or_derive(const key_id& id, Derive&& derive) {
                // The copy of the password, wiped however this function ends.
                struct password_copy {
                    std::string text;
                    ~password_copy() { wipe(text.data(), text.size()); }
                } password;
                // Ends the in-progress mark once it is set, also when something after it
                // throws, so that no thread waits for a result that will not come. It becomes
                // active only as the last step under the lock, so its destructor never runs
                // while this thread holds the lock.
                struct mark_guard {
                    rar_key_store& store;
                    const key_id& id;
                    u64 generation = 0;
                    bool active = false;
                    ~mark_guard() {
                        if (!active) return;
                        std::lock_guard lock(store.mutex_);
                        store.finish(id, generation);
                    }
                } mark{*this, id};
                {
                    std::unique_lock lock(mutex_);
                    for (;;) {
                        for (auto& s : slots_) {
                            if (s.id == id) {
                                s.last_use = ++clock_;
                                return s;
                            }
                        }
                        // Another thread derives these keys for the current password: wait
                        // for its result instead of deriving them again.
                        if (!deriving(id)) break;
                        derived_.wait(lock);
                    }
                    // What can throw comes before the mark: a request that fails here
                    // leaves nothing for others to wait on.
                    password.text = password_;
                    running_.push_back({id, generation_});
                    mark.generation = generation_;
                    mark.active = true;
                }

                slot fresh;
                fresh.id = id;
                fresh.valid = derive(password.text, fresh);
                std::lock_guard lock(mutex_);
                ++derivations_;
                // Keep it only if the password did not change meanwhile (and, as a safeguard,
                // if the salt is not stored already).
                const bool present = std::any_of(slots_.begin(), slots_.end(), [&](const slot& s) { return s.id == id; });
                if (fresh.valid && mark.generation == generation_ && !present) {
                    fresh.last_use = ++clock_;
                    if (slots_.size() < CAPACITY) {
                        slots_.push_back(fresh);
                    } else {
                        auto oldest = std::min_element(slots_.begin(), slots_.end(), [](const slot& a, const slot& b) {
                            return a.last_use < b.last_use;
                        });
                        *oldest = fresh;
                    }
                }
                finish(id, mark.generation);
                mark.active = false;
                return fresh;
            }

            mutable std::mutex mutex_;
            std::condition_variable derived_; // a derivation in running_ ended
            std::string password_;
            std::vector<slot> slots_;
            std::vector<in_progress> running_;
            u64 generation_ = 0;
            u64 clock_ = 0;
            u64 derivations_ = 0;
    };
} // namespace crate::crypto
