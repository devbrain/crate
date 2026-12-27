#pragma once

/// @file Feeds data of any size to MD5_Update (md5.h), whose size is an
/// unsigned long: 32 bits on Windows, narrower than size_t.

#include <crate/core/types.hh>
#include <cstddef>
#include <cstdio>
#include <limits>
#include <string>

#include "md5.h"

inline void md5_update(MD5_CTX& ctx, const void* data, std::size_t size) {
    constexpr std::size_t max_piece = std::numeric_limits<unsigned long>::max();
    const auto* p = static_cast<const unsigned char*>(data);
    while (size > 0) {
        const std::size_t piece = size < max_piece ? size : max_piece;
        MD5_Update(&ctx, p, static_cast<unsigned long>(piece));
        p += piece;
        size -= piece;
    }
}

inline std::string md5_finish_hex(MD5_CTX& ctx) {
    unsigned char digest[16];
    MD5_Final(digest, &ctx);
    char hex[33];
    for (int i = 0; i < 16; ++i) std::snprintf(hex + 2 * i, 3, "%02x", digest[i]);
    return hex;
}

// The MD5 digest of `size` bytes as 32 lowercase hex digits.
inline std::string md5_hex(const void* data, std::size_t size) {
    MD5_CTX ctx;
    MD5_Init(&ctx);
    md5_update(ctx, data, size);
    return md5_finish_hex(ctx);
}

inline std::string md5_hex(crate::byte_span data) {
    return md5_hex(data.data(), data.size());
}
