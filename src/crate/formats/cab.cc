#include <crate/formats/cab.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/lru_cache.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <crate/compression/mszip.hh>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <bstream/span_reader.hh>
#include <algorithm>
#include <cstring>
#include <optional>
#include <string>
#include <utility>

namespace crate {

    // CAB file header structures
    namespace cab {
        constexpr u8 SIGNATURE[] = {'M', 'S', 'C', 'F'};
        constexpr size_t HEADER_SIZE = 36;
        // A file attribute bit of CAB's own, beside the DOS ones
        constexpr u16 ATTRIBUTE_NAME_IS_UTF8 = 0x80;

        // Header flags
        enum flags : u16 {
            PREV_CABINET = 0x0001,
            NEXT_CABINET = 0x0002,
            RESERVE_PRESENT = 0x0004
        };

        struct header {
            u32 cabinet_size = 0;
            u32 files_offset = 0;
            u8 version_minor = 0;
            u8 version_major = 0;
            u16 num_folders = 0;
            u16 num_files = 0;
            u16 flags = 0;
            u16 set_id = 0;
            u16 cabinet_index = 0;
            u16 header_reserve_size = 0;
            u8 folder_reserve_size = 0;
            u8 data_reserve_size = 0;
        };

        struct folder {
            u32 data_offset = 0;
            u16 num_blocks = 0;
            u16 comp_type = 0;
            u64 extent = 0;
        };

        // A decoded folder: the bytes of its blocks up to the first that fails its
        // checksum, and that failure, which members past those bytes report.
        struct decoded_folder {
            byte_vector bytes;
            std::optional <error> damage;
        };

        // The MS-CAB checksum of a data block, as libmspack computes it: the XOR of the
        // data's little-endian 32-bit words and of its last one to three bytes taken as
        // one value with the first byte highest, then of the word that holds the block's
        // two sizes. The reserved bytes are not covered.
        u32 block_checksum(byte_span data, u16 compressed_size, u16 uncompressed_size) {
            u32 sum = 0;
            size_t i = 0;
            for (; i + 4 <= data.size(); i += 4) {
                sum ^= static_cast <u32>(data[i]) | static_cast <u32>(data[i + 1]) << 8 |
                       static_cast <u32>(data[i + 2]) << 16 | static_cast <u32>(data[i + 3]) << 24;
            }
            u32 tail = 0;
            for (; i < data.size(); ++i) tail = tail << 8 | data[i];
            return sum ^ tail ^ (static_cast <u32>(compressed_size) | static_cast <u32>(uncompressed_size) << 16);
        }
    }

    // PIMPL implementation struct for cab_archive
    struct cab_archive::impl {
        static constexpr size_t DEFAULT_FOLDER_CACHE_SIZE = 4;
        byte_vector data_;
        cab::header header_{};
        std::vector <cab::folder> folders_;
        std::vector <file_entry> files_;
        // The folders listed members name that the cabinet lacks, continuations aside,
        // in order.
        std::vector <u32> missing_folders_;
        lru_cache <u32, cab::decoded_folder> folder_cache{DEFAULT_FOLDER_CACHE_SIZE};
        // Set by decompress_folder when a data block fails its checksum.
        std::optional <error> block_damage;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(cab_archive)

    result_t <byte_vector> cab_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->folders_.size()) {
            // 0xFFFD, 0xFFFE and 0xFFFF mark a member that starts in the previous cabinet,
            // ends in the next, or both: valid in a set, but each cabinet is read alone.
            if (entry.folder_index >= 0xFFFD && entry.folder_index <= 0xFFFF) {
                return make_unexpected(error{error_code::FileNotInArchive,
                    "CAB member continues in another cabinet, which this reader does not join"});
            }
            // A listed member naming a folder the cabinet lacks has a damaged entry; any
            // other folder index is one no member has.
            const auto& missing = pimpl_->missing_folders_;
            if (std::binary_search(missing.begin(), missing.end(), entry.folder_index)) {
                return make_unexpected(error{error_code::InvalidHeader, "CAB member names a folder the cabinet does not have"});
            }
            return make_unexpected(detail::member_not_found());
        }
        auto& cache = pimpl_->folder_cache;
        auto* folder = cache.get(entry.folder_index);
        if (!folder) {
            // A folder is decoded whole, so the members' extent in it is what memory holds.
            const auto extent = pimpl_->folders_[entry.folder_index].extent;
            if (auto size = detail::check_member_size(extent); !size) return make_unexpected(size.error());
            pimpl_->block_damage.reset();
            auto decoded = decompress_folder(entry.folder_index, static_cast<size_t>(extent));
            if (!decoded) return make_unexpected(decoded.error());
            folder = &cache.put(entry.folder_index,
                                cab::decoded_folder{std::move(*decoded), std::exchange(pimpl_->block_damage, std::nullopt)});
        }
        const auto* bytes = &folder->bytes;
        if (!has_bytes(*bytes, entry.folder_offset, entry.uncompressed_size)) {
            if (folder->damage) return make_unexpected(*folder->damage);
            return make_unexpected(error{error_code::CorruptData, "File extends beyond folder data"});
        }
        // A progress callback can extract another member and evict the folder.
        const auto member = byte_span(*bytes).subspan(static_cast<size_t>(entry.folder_offset),
                                                      static_cast<size_t>(entry.uncompressed_size));
        auto result = detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
            return byte_vector(member.begin(), member.end());
        });
        if (result) detail::report_member(byte_progress_cb_, entry, result->size());
        return result;
    }

    void_result_t cab_archive::parse() {
        const char* cut = "CAB header extends beyond the input";
        try {
            auto result = parse_header();
            if (!result) return result;

            cut = "CAB folder entries extend beyond the input";
            result = parse_folders();
            if (!result) return result;

            cut = "CAB file entries extend beyond the input";
            return parse_files();
        } catch (const bstream::eof_error&) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, cut});
        }
    }

    void_result_t cab_archive::parse_header() {
        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        if (reader.remaining() < sizeof(cab::SIGNATURE) ||
            std::memcmp(reader.current_ptr(), cab::SIGNATURE, sizeof(cab::SIGNATURE)) != 0) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a valid CAB file"});
        }

        auto& header = pimpl_->header_;
        reader.skip(8); // Signature and first reserved field
        reader >> header.cabinet_size;
        reader.skip(4); // Reserved
        reader >> header.files_offset;
        reader.skip(4); // Reserved
        reader >> header.version_minor >> header.version_major;
        reader >> header.num_folders >> header.num_files >> header.flags;
        reader >> header.set_id >> header.cabinet_index;

        if (header.flags & cab::RESERVE_PRESENT) {
            reader >> header.header_reserve_size >> header.folder_reserve_size >> header.data_reserve_size;
        }
        return {};
    }

    void_result_t cab_archive::parse_folders() {
        const auto& header = pimpl_->header_;
        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.seek(cab::HEADER_SIZE);
        if (header.flags & cab::RESERVE_PRESENT) {
            reader.skip(4 + header.header_reserve_size);
        }

        // Skip linked cabinet and disk names without allocating copies.
        auto skip_name = [&reader]() {
            while (!reader.eof()) {
                if (reader.read<u8>() == 0) return true;
            }
            return false;
        };
        for (auto flag : {cab::PREV_CABINET, cab::NEXT_CABINET}) {
            if (!(header.flags & flag)) continue;
            const bool prev = flag == cab::PREV_CABINET;
            if (!skip_name()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                    prev ? "Truncated previous cabinet name" : "Truncated next cabinet name"});
            }
            if (!skip_name()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                    prev ? "Truncated previous disk name" : "Truncated next disk name"});
            }
        }

        pimpl_->folders_.reserve(header.num_folders);
        for (u16 i = 0; i < header.num_folders; ++i) {
            cab::folder folder;
            reader >> folder.data_offset >> folder.num_blocks >> folder.comp_type;
            reader.skip(header.folder_reserve_size);
            pimpl_->folders_.push_back(folder);
        }
        return {};
    }

    void_result_t cab_archive::parse_files() {
        const auto& header = pimpl_->header_;
        if (header.num_files == 0) return {};

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.seek(header.files_offset);
        pimpl_->files_.reserve(header.num_files);
        for (u16 i = 0; i < header.num_files; ++i) {
            file_entry entry;
            entry.uncompressed_size = reader.read<u32>();
            entry.folder_offset = reader.read<u32>();
            entry.folder_index = reader.read<u16>();
            reader >> entry.datetime.date >> entry.datetime.time;
            const auto attribs = reader.read<u16>();
            entry.attribs = detail::dos_attributes(attribs);
            entry.attribs.name_is_utf8 = (attribs & cab::ATTRIBUTE_NAME_IS_UTF8) != 0;

            try {
                entry.name = sanitize_path(reader.read_cstring());
            } catch (const bstream::eof_error&) {
                return crate::make_unexpected(error{error_code::TruncatedArchive, "Truncated filename in file entry"});
            }
            // A member continued from or into another cabinet names no folder of this one;
            // it is listed, and extracting it fails.
            if (entry.folder_index < pimpl_->folders_.size()) {
                auto& extent = pimpl_->folders_[entry.folder_index].extent;
                extent = std::max(extent, entry.folder_offset + entry.uncompressed_size);
            } else if (entry.folder_index < 0xFFFD) {
                pimpl_->missing_folders_.push_back(entry.folder_index);
            }
            pimpl_->files_.push_back(std::move(entry));
        }
        auto& missing = pimpl_->missing_folders_;
        std::sort(missing.begin(), missing.end());
        missing.erase(std::unique(missing.begin(), missing.end()), missing.end());

        return {};
    }

    result_t <byte_vector> cab_archive::decompress_folder(u32 folder_index, size_t max_size) try {
        const auto& folder = pimpl_->folders_[folder_index];
        auto comp = static_cast <CompressionType>(folder.comp_type & 0x000F);

        // Create appropriate decompressor
        std::unique_ptr<decompressor> decompressor;
        mszip_decompressor* mszip = nullptr;
        switch (comp) {
            case CompressionType::None:
                break;
            case CompressionType::MSZIP: {
                auto frames = std::make_unique<mszip_decompressor>();
                mszip = frames.get();
                decompressor = std::move(frames);
                break;
            }
            case CompressionType::LZX: {
                unsigned window_bits = lzx_window_bits(folder.comp_type);
                if (window_bits < 15 || window_bits > 21)
                    window_bits = 21;
                decompressor = std::make_unique <lzx_decompressor>(window_bits);
                break;
            }
            case CompressionType::Quantum: {
                // As in libmspack, a folder with any other window size cannot be decoded.
                const unsigned window_bits = (folder.comp_type >> 8) & 0x1F;
                if (window_bits < 10 || window_bits > 21)
                    return crate::make_unexpected(error{error_code::CorruptData, "Quantum window size must be 10-21 bits"});
                decompressor = std::make_unique <quantum_decompressor>(window_bits);
                break;
            }
            default:
                return crate::make_unexpected(error{error_code::UnsupportedCompression,
                    "CAB folder uses unsupported compression type " + std::to_string(folder.comp_type & 0x000F)});
        }

        // The output grows with the decoded blocks; the members' extent only ends decoding.
        byte_vector output;

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        if (folder.num_blocks != 0) reader.seek(folder.data_offset);
        for (u16 block = 0; block < folder.num_blocks; ++block) {
            const auto checksum = reader.read<u32>();
            const auto compressed_size = reader.read<u16>();
            const auto uncompressed_size = reader.read<u16>();
            reader.skip(pimpl_->header_.data_reserve_size);
            const auto compressed = reader.read_span(compressed_size);
            // Zero means the block has no checksum. On a mismatch the folder ends before
            // the block: members in the blocks before it still extract, as with cabextract.
            if (checksum != 0 && checksum != cab::block_checksum(compressed, compressed_size, uncompressed_size)) {
                pimpl_->block_damage = error{error_code::InvalidChecksum,
                    "CAB data block " + std::to_string(block) + " of folder " + std::to_string(folder_index) +
                    " fails its checksum"};
                break;
            }

            if (comp == CompressionType::None) {
                output.insert(output.end(), compressed.begin(), compressed.end());
            } else {
                // Each MSZIP block is a complete frame; later frames of a folder keep its history.
                if (mszip && block) mszip->next_frame();
                // Decode in place after the folder's earlier blocks.
                const auto start = output.size();
                output.resize(start + uncompressed_size);
                auto result = decompressor->decompress(compressed, mutable_byte_span(output.data() + start, uncompressed_size));
                if (!result)
                    return crate::make_unexpected(result.error());
                if (mszip && *result != uncompressed_size)
                    return crate::make_unexpected(error{error_code::CorruptData, "MSZIP block length mismatch"});
                output.resize(start + *result);
            }

            if (output.size() >= max_size)
                break;
        }

        return output;
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "CAB data block extends beyond the input"});
    } catch (const std::bad_alloc&) {
        return crate::make_unexpected(error{error_code::AllocationLimitExceeded, "Out of memory for the decoded folder"});
    }

} // namespace crate
