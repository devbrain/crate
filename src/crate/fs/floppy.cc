#include <crate/formats/floppy.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <crate/fs/fat_bpb.hh>
#include <crate/fs/fat_table.hh>
#include <crate/fs/fat_directory.hh>

namespace crate {

namespace fs {
    size_t max_listing_path_bytes = size_t{256} << 20;
    std::atomic<u64> chain_steps{0};
}

struct floppy_image::impl {
    static result_t<std::unique_ptr<floppy_image>> open_owned(result_t<byte_vector> input);

    byte_vector data;
    fs::bpb bpb;
    std::unique_ptr<fs::fat_table> fat;
    std::vector<file_entry> files;

    // Internal entry info for extraction
    struct internal_entry {
        u32 first_cluster;
        u32 size;
    };
    std::vector<internal_entry> internal_entries;

    // Bytes of all paths built so far, held against fs::max_listing_path_bytes
    size_t path_bytes = 0;

    // For each cluster, the directory that read it (0 for none, otherwise an index into
    // directories) and its place in that directory's chain. A cluster is read for one
    // directory at most, which bounds the whole scan by the cluster count.
    std::vector<u32> directory_owner;
    std::vector<u32> directory_place;

    struct directory_state {
        bool open;          // Still being listed
        u32 entry_place;    // Place in the chain of the cluster holding the entry being listed
    };
    std::vector<directory_state> directories;

    // How a file's walk along the FAT from a cluster ends. Recorded for every cluster of a
    // walk that finds out, so that files sharing a damaged chain do not walk it again.
    enum class chain_end : u8 {
        unknown,
        walking,    // On the walk in progress, at place reach
        last,       // The chain ends
        loop,       // The chain returns to cluster
        truncated,  // The chain reaches cluster, which lies past the end of the image
    };
    struct chain_stop {
        u32 reach = 0;      // Clusters a walk from here reads before it ends
        u32 cluster = 0;
        chain_end end = chain_end::unknown;
    };
    std::vector<chain_stop> chain_stops;  // Per cluster, sized by the first extraction

    // Scan directory recursively
    result_t<void> scan_directory(u32 cluster, const std::string& prefix, int depth);

    // Whether the image holds size bytes at a layout offset, which may lie anywhere below 2^64
    bool holds(u64 offset, u64 size) const;

    // Bytes of the image at a layout offset
    result_t<byte_span> image_bytes(u64 offset, u64 size, const char* what) const;

    // Read cluster data
    result_t<byte_span> read_cluster(u32 cluster) const;

    // Read directory data (root or subdirectory), marking its clusters as read by owner;
    // nothing for a subdirectory to skip. The root is a view of the image; a subdirectory's
    // clusters are gathered in storage.
    result_t<std::optional<byte_span>> read_directory_data(u32 cluster, u32 owner, byte_vector& storage);

    // The first needed clusters of the chain from first, a data cluster: none repeated and
    // all in the image. Otherwise why a file of size bytes cannot be read along it.
    result_t<std::vector<u32>> file_clusters(u32 first, u32 needed, u32 size);
};

namespace {
    error invalid_cluster(u32 cluster) {
        return error{error_code::CorruptData, "Invalid FAT cluster " + std::to_string(cluster)};
    }
}

bool floppy_image::impl::holds(u64 offset, u64 size) const {
    const auto start = checked_cast<size_t>(offset);
    const auto length = checked_cast<size_t>(size);
    return start && length && has_bytes(data.size(), *start, *length);
}

result_t<byte_span> floppy_image::impl::image_bytes(u64 offset, u64 size, const char* what) const {
    if (!holds(offset, size)) {
        return crate::make_unexpected(error{error_code::TruncatedArchive,
            std::string(what) + " lies past the end of the image"});
    }
    return byte_span(data.data() + offset, static_cast<size_t>(size));
}

result_t<byte_span> floppy_image::impl::read_cluster(u32 cluster) const {
    if (cluster < 2 || cluster >= bpb.cluster_count + 2) {
        return crate::make_unexpected(invalid_cluster(cluster));
    }
    return image_bytes(fs::cluster_offset(bpb, cluster), bpb.bytes_per_cluster, "FAT cluster");
}

result_t<std::vector<u32>> floppy_image::impl::file_clusters(u32 first, u32 needed, u32 size) {
    if (chain_stops.empty()) {
        chain_stops.resize(static_cast<size_t>(bpb.cluster_count) + 2);
    }

    // Walk until the file has its clusters, or the chain ends, returns to a cluster of this
    // walk, leaves the image, or meets a cluster whose end an earlier walk found. In all but
    // the first case, record the end for every cluster walked: each cluster is then walked
    // this way once per image, so files sharing a damaged chain take a step or two each.
    std::vector<u32> path;
    u64 steps = 0;
    // The first count clusters of path lead to a cluster whose walk ends as after does
    auto settle = [&](size_t count, chain_stop after) {
        for (size_t i = 0; i < count; ++i) {
            chain_stops[path[i]] = {static_cast<u32>(count - i) + after.reach, after.cluster,
                                    after.end};
        }
    };
    for (u32 cluster = first;;) {
        ++steps;
        const chain_stop stop = chain_stops[cluster];
        if (stop.end == chain_end::walking) {
            // The clusters from its place on form the loop; those before it lead into it
            const size_t start = stop.reach;
            const auto length = static_cast<u32>(path.size() - start);
            for (size_t i = start; i < path.size(); ++i) {
                chain_stops[path[i]] = {length, path[i], chain_end::loop};
            }
            settle(start, {length, cluster, chain_end::loop});
            break;
        }
        if (stop.end != chain_end::unknown) {
            settle(path.size(), stop);
            break;
        }
        if (!holds(fs::cluster_offset(bpb, cluster), bpb.bytes_per_cluster)) {
            chain_stops[cluster] = {0, cluster, chain_end::truncated};
            settle(path.size(), chain_stops[cluster]);
            break;
        }
        if (path.empty()) {
            // Allocate before marking a cluster, so that nothing throws while one is marked
            path.reserve(needed);
        }
        chain_stops[cluster] = {static_cast<u32>(path.size()), 0, chain_end::walking};
        path.push_back(cluster);
        if (path.size() == needed) {
            // What follows the file's last cluster does not matter to it
            for (const u32 c : path) {
                chain_stops[c].end = chain_end::unknown;
            }
            fs::chain_steps += steps;
            return path;
        }
        const auto next = fat->next(cluster);
        if (!next) {
            settle(path.size(), {0, 0, chain_end::last});
            break;
        }
        cluster = *next;
    }

    const chain_stop found = chain_stops[first];
    if (found.reach >= needed) {
        // An earlier walk found the chain from here long enough
        path.clear();
        path.reserve(needed);
        for (std::optional<u32> c = first; c && path.size() < needed; c = fat->next(*c)) {
            ++steps;
            path.push_back(*c);
        }
        fs::chain_steps += steps;
        return path;
    }
    fs::chain_steps += steps;
    switch (found.end) {
        case chain_end::loop:
            return crate::make_unexpected(fs::chain_loop_error(first, found.cluster, found.reach));
        case chain_end::truncated:
            return crate::make_unexpected(read_cluster(found.cluster).error());
        default:
            return crate::make_unexpected(error{error_code::CorruptData,
                "File size mismatch: expected " + std::to_string(size) + ", got " +
                std::to_string(static_cast<u64>(found.reach) * bpb.bytes_per_cluster)});
    }
}

result_t<std::optional<byte_span>> floppy_image::impl::read_directory_data(u32 cluster, u32 owner,
                                                                           byte_vector& storage) {
    if (cluster == 0) {
        // Root directory - fixed location and size
        auto root = image_bytes(bpb.root_dir_offset, bpb.root_dir_size, "Root directory");
        if (!root) {
            return crate::make_unexpected(root.error());
        }
        return std::optional<byte_span>(*root);
    }

    // Subdirectory - follow cluster chain. Damage that hides a subdirectory skips it and keeps
    // the rest of the listing; so does a link to clusters some directory has read already.
    // Only a link that would list again the entry being listed in an open directory, or a
    // chain that returns to itself, would make the listing endless and fails.
    if (cluster >= bpb.cluster_count + 2) {
        return std::optional<byte_span>();
    }
    if (const u32 previous = directory_owner[cluster]; previous != 0) {
        // The entry lies in the cluster at entry_place, so a link to that cluster or one before
        // it in the chain leads back to the entry. A later cluster does not hold it.
        if (directories[previous].open &&
            directory_place[cluster] <= directories[previous].entry_place) {
            return crate::make_unexpected(error{error_code::CorruptData,
                "FAT directory at cluster " + std::to_string(cluster) + " contains itself"});
        }
        return std::optional<byte_span>();
    }

    size_t walked = 0;
    for (std::optional<u32> c = cluster; c; c = fat->next(*c)) {
        if (directory_owner[*c] == owner) {
            return crate::make_unexpected(fs::chain_loop_error(cluster, *c, walked));
        }
        // Stop where the chain joins another directory or runs past the end of the image
        if (directory_owner[*c] != 0) {
            break;
        }
        auto cluster_data = read_cluster(*c);
        if (!cluster_data) {
            break;
        }
        directory_owner[*c] = owner;
        directory_place[*c] = static_cast<u32>(walked);
        storage.insert(storage.end(), cluster_data->begin(), cluster_data->end());
        ++walked;
    }

    return std::optional<byte_span>(storage);
}

result_t<void> floppy_image::impl::scan_directory(u32 cluster, const std::string& prefix, int depth) {
    // Bound the stack; directory_owner already stops loops
    if (depth > 256) {
        return {};
    }

    const auto owner = static_cast<u32>(directories.size());
    byte_vector storage;
    auto dir_data = read_directory_data(cluster, owner, storage);
    if (!dir_data) {
        return crate::make_unexpected(dir_data.error());
    }
    if (!*dir_data) {
        return {};
    }
    directories.push_back({true, 0});

    u32 max_entries = (cluster == 0) ? bpb.root_entry_count : 0;
    fs::directory_reader reader(**dir_data, max_entries);

    while (auto entry = reader.next()) {
        std::string full_path = prefix.empty() ? entry->name : prefix + "/" + entry->name;
        path_bytes += full_path.size();
        if (path_bytes > fs::max_listing_path_bytes) {
            return crate::make_unexpected(error{error_code::CorruptData,
                "FAT listing holds more than " + std::to_string(fs::max_listing_path_bytes) +
                " bytes of paths"});
        }

        if (entry->is_directory) {
            // Recurse into subdirectory
            if (entry->first_cluster >= 2) {
                directories[owner].entry_place =
                    static_cast<u32>(reader.entry_offset() / bpb.bytes_per_cluster);
                auto scanned = scan_directory(entry->first_cluster, full_path, depth + 1);
                if (!scanned) {
                    return scanned;
                }
            }
        } else {
            // Add file entry
            file_entry fe;
            fe.name = sanitize_path(full_path);
            fe.uncompressed_size = entry->size;
            fe.compressed_size = entry->size;  // No compression
            fe.datetime = entry->datetime;
            fe.attribs = entry->attribs;
            fe.is_directory = false;
            fe.is_encrypted = false;
            fe.folder_index = static_cast<u32>(internal_entries.size());

            internal_entry ie;
            ie.first_cluster = entry->first_cluster;
            ie.size = entry->size;

            files.push_back(std::move(fe));
            internal_entries.push_back(ie);
        }
    }

    directories[owner].open = false;
    return {};
}

floppy_image::floppy_image()
    : pimpl_(std::make_unique<impl>()) {}

floppy_image::~floppy_image() = default;

result_t<std::unique_ptr<floppy_image>> floppy_image::impl::open_owned(result_t<byte_vector> input) {
    if (!input) return make_unexpected(input.error());
    auto& data = *input;
    // Parse BPB
    auto bpb_result = fs::parse_bpb(data);
    if (!bpb_result) {
        return crate::make_unexpected(bpb_result.error());
    }

    auto image = std::unique_ptr<floppy_image>(new floppy_image());
    image->pimpl_->data = std::move(data);
    image->pimpl_->bpb = *bpb_result;

    // Create FAT table reader
    // FAT views must point into the final, owned buffer.
    const auto& bpb = image->pimpl_->bpb;
    auto fat_data = image->pimpl_->image_bytes(
        bpb.fat_offset, static_cast<u64>(bpb.sectors_per_fat) * bpb.bytes_per_sector, "FAT table");
    if (!fat_data) {
        return crate::make_unexpected(fat_data.error());
    }

    image->pimpl_->fat = std::make_unique<fs::fat_table>(*fat_data, bpb.type, bpb.cluster_count);
    image->pimpl_->directory_owner.assign(bpb.cluster_count + 2, 0);
    image->pimpl_->directory_place.assign(bpb.cluster_count + 2, 0);
    image->pimpl_->directories.assign(1, {false, 0});  // Owner 0 stands for no directory

    // Scan all files starting from root directory
    auto scanned = image->pimpl_->scan_directory(0, "", 0);
    if (!scanned) {
        return crate::make_unexpected(scanned.error());
    }

    return image;
}

result_t<std::unique_ptr<floppy_image>> floppy_image::open(byte_span data) {
    return impl::open_owned(byte_vector(data.begin(), data.end()));
}

result_t<std::unique_ptr<floppy_image>> floppy_image::open(const std::filesystem::path& path) {
    return impl::open_owned(detail::read_file(path));
}

result_t<std::unique_ptr<floppy_image>> floppy_image::open(std::istream& stream) {
    return impl::open_owned(read_stream(stream));
}

const std::vector<file_entry>& floppy_image::files() const {
    return pimpl_->files;
}

result_t<byte_vector> floppy_image::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->internal_entries.size()) {
        return crate::make_unexpected(detail::member_not_found());
    }

    const auto& ie = pimpl_->internal_entries[entry.folder_index];

    // Empty file
    if (ie.size == 0) {
        detail::report_member(byte_progress_cb_, entry, 0);
        return byte_vector{};
    }

    // Read the clusters the size needs, so damage after the last one does not matter; a
    // non-empty file starting at cluster 0 or 1 fails here, and so does one that needs more
    // clusters than the volume has, whatever its chain
    const auto& bpb = pimpl_->bpb;
    if (ie.first_cluster < 2 || ie.first_cluster >= bpb.cluster_count + 2) {
        return crate::make_unexpected(invalid_cluster(ie.first_cluster));
    }
    const u64 needed = (static_cast<u64>(ie.size) + bpb.bytes_per_cluster - 1) /
                       bpb.bytes_per_cluster;
    if (needed > bpb.cluster_count) {
        return crate::make_unexpected(error{error_code::CorruptData,
            "FAT file of " + std::to_string(ie.size) + " bytes needs " + std::to_string(needed) +
            " clusters but the volume has " + std::to_string(bpb.cluster_count)});
    }
    auto chain = pimpl_->file_clusters(ie.first_cluster, static_cast<u32>(needed), ie.size);
    if (!chain) {
        return crate::make_unexpected(chain.error());
    }

    byte_vector result;
    // The clusters are distinct and lie in the image, which bounds the size
    result.reserve(ie.size);

    u32 remaining = ie.size;

    for (u32 cluster : *chain) {
        auto cluster_data = pimpl_->read_cluster(cluster);
        if (!cluster_data) {
            return crate::make_unexpected(cluster_data.error());
        }

        u32 to_copy = std::min(remaining, static_cast<u32>(cluster_data->size()));
        result.insert(result.end(), cluster_data->begin(), cluster_data->begin() + to_copy);
        remaining -= to_copy;

        if (remaining == 0) {
            break;
        }
    }

    if (result.size() != ie.size) {
        return crate::make_unexpected(error{error_code::CorruptData,
            "File size mismatch: expected " + std::to_string(ie.size) +
            ", got " + std::to_string(result.size())});
    }

    detail::report_member(byte_progress_cb_, entry, result.size());
    return result;
}

} // namespace crate
