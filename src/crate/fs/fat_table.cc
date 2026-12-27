#include <crate/fs/fat_table.hh>
#include <string>

namespace crate::fs {

fat_table::fat_table(byte_span fat_data, fat_type type, u32 cluster_count)
    : data_(fat_data)
    , type_(type)
    , cluster_count_(cluster_count) {

    // Set end-of-chain and bad cluster markers based on FAT type
    if (type_ == fat_type::FAT12) {
        eoc_min_ = 0xFF8;
        bad_cluster_ = 0xFF7;
    } else {
        eoc_min_ = 0xFFF8;
        bad_cluster_ = 0xFFF7;
    }
}

u32 fat_table::get(u32 cluster) const {
    if (cluster >= cluster_count_ + 2) {
        return 0;  // Invalid cluster
    }

    const u8* p = data_.data();

    if (type_ == fat_type::FAT12) {
        // FAT12: 12-bit entries packed into 1.5 bytes each
        // Two entries (cluster N and N+1) occupy 3 bytes starting at offset (N/2)*3
        // Entry N (even): bits 0-11 of the 3 bytes
        // Entry N+1 (odd): bits 12-23 of the 3 bytes
        size_t offset = (cluster / 2) * 3;

        if (offset + 2 >= data_.size()) {
            return 0;
        }

        u8 b0 = p[offset];
        u8 b1 = p[offset + 1];
        u8 b2 = p[offset + 2];

        if (cluster % 2 == 0) {
            // Even cluster: low 8 bits of b0 + low 4 bits of b1
            return static_cast<u32>(b0) | ((static_cast<u32>(b1) & 0x0F) << 8);
        } else {
            // Odd cluster: high 4 bits of b1 + all 8 bits of b2
            return (static_cast<u32>(b1) >> 4) | (static_cast<u32>(b2) << 4);
        }
    } else {
        // FAT16: 16-bit entries, little-endian
        size_t offset = cluster * 2;

        if (offset + 1 >= data_.size()) {
            return 0;
        }

        return read_u16_le(p + offset);
    }
}

std::optional<u32> fat_table::next(u32 cluster) const {
    u32 value = get(cluster);

    if (value == 0 || value == bad_cluster_ || value >= eoc_min_) {
        return std::nullopt;
    }

    if (value < 2 || value >= cluster_count_ + 2) {
        return std::nullopt;  // Invalid cluster reference
    }

    return value;
}

error chain_loop_error(u32 first_cluster, u32 cluster, size_t walked) {
    return error{error_code::CorruptData, "FAT cluster chain from cluster " +
        std::to_string(first_cluster) + " loops back to cluster " + std::to_string(cluster) +
        " after " + std::to_string(walked) + " clusters"};
}

} // namespace crate::fs
