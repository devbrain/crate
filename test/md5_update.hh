#pragma once

/// @file Feeds data of any size to MD5_Update (md5.h), whose size is an
/// unsigned long: 32 bits on Windows, narrower than size_t.

#include <cstddef>
#include <limits>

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
