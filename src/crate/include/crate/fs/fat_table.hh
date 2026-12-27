#pragma once

// FAT12/FAT16 allocation table reader

#include <crate/core/types.hh>
#include <crate/fs/fat_bpb.hh>
#include <atomic>
#include <optional>

namespace crate::fs {

class CRATE_EXPORT fat_table {
public:
    // Construct FAT table reader
    // fat_data: raw FAT table bytes
    // type: FAT12 or FAT16
    // cluster_count: total number of data clusters
    fat_table(byte_span fat_data, fat_type type, u32 cluster_count);

    // Get raw cluster value at index
    [[nodiscard]] u32 get(u32 cluster) const;

    // Get next cluster in chain, or nullopt if end/bad/free
    [[nodiscard]] std::optional<u32> next(u32 cluster) const;

private:
    byte_span data_;
    fat_type type_;
    u32 cluster_count_;

    // End-of-chain marker thresholds
    u32 eoc_min_;       // Minimum value for end-of-chain
    u32 bad_cluster_;   // Bad cluster marker
};

// The error for a chain from first_cluster that returns to cluster after walking walked clusters
[[nodiscard]] error chain_loop_error(u32 first_cluster, u32 cluster, size_t walked);

// Clusters that file extraction has stepped through along FAT chains, summed over all images.
// Only tests read it, to check that files sharing a damaged chain do not each walk it again
CRATE_EXPORT extern std::atomic<u64> chain_steps;

} // namespace crate::fs
