#include <crate/formats/cab.hh>
#include <crate/core/lru_cache.hh>
#include <crate/core/path.hh>
#include <crate/compression/mszip.hh>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <bstream/span_reader.hh>
#include <algorithm>
#include <cstring>

namespace crate {

namespace {
    // Maximum size for folder decompression to prevent zip bomb attacks
    constexpr size_t MAX_FOLDER_SIZE = 1ULL * 1024 * 1024 * 1024; // 1GB
}
    // CAB file header structures
    namespace cab {
        constexpr u8 SIGNATURE[] = {'M', 'S', 'C', 'F'};
        constexpr size_t HEADER_SIZE = 36;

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
        };
    }

    // PIMPL implementation struct for cab_archive
    struct cab_archive::impl {
        static constexpr size_t DEFAULT_FOLDER_CACHE_SIZE = 4;
        byte_vector data_;
        cab::header header_{};
        std::vector <cab::folder> folders_;
        std::vector <file_entry> files_;
        lru_cache <u32, byte_vector> folder_cache{DEFAULT_FOLDER_CACHE_SIZE};
    };

    cab_archive::cab_archive()
        : pimpl_(std::make_unique <impl>()) {
    }

    result_t <std::unique_ptr <cab_archive>> cab_archive::open(byte_span data) {
        auto archive = std::unique_ptr <cab_archive>(new cab_archive());
        archive->pimpl_->data_.assign(data.begin(), data.end());

        auto result = archive->parse();
        if (!result) return crate::make_unexpected(result.error());

        return archive;
    }

    result_t <std::unique_ptr <cab_archive>> cab_archive::open(const std::filesystem::path& path) {
        auto file = file_input_stream::open(path);
        if (!file) return crate::make_unexpected(file.error());

        auto size = file->size();
        if (!size) return crate::make_unexpected(size.error());

        byte_vector data(*size);
        auto read = file->read(data);
        if (!read) return crate::make_unexpected(read.error());

        return open(data);
    }

    result_t <std::unique_ptr <cab_archive>> cab_archive::open(std::istream& stream) {
        auto data = read_stream(stream);
        if (!data) return crate::make_unexpected(data.error());
        return open(*data);
    }

    const std::vector <file_entry>& cab_archive::files() const { return pimpl_->files_; }

    result_t <byte_vector> cab_archive::extract(const file_entry& entry) {
        // Find total folder size for decompression
        size_t folder_size = 0;
        for (const auto& f : pimpl_->files_) {
            if (f.folder_index == entry.folder_index) {
                auto end = f.folder_offset + f.uncompressed_size;
                if (end > folder_size) folder_size = end;
            }
        }

        // Guard against cab bombs - reject unreasonably large allocations
        if (folder_size > MAX_FOLDER_SIZE) {
            return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
                "Folder size exceeds maximum allowed (" + std::to_string(folder_size) + " bytes)"});
        }

        auto folder_data = decompress_folder(entry.folder_index, folder_size);
        if (!folder_data) return crate::make_unexpected(folder_data.error());

        if (entry.folder_offset + entry.uncompressed_size > folder_data->size()) {
            return crate::make_unexpected(error{
                error_code::CorruptData,
                "File extends beyond folder data"
            });
        }

        byte_vector result(entry.uncompressed_size);
        std::copy_n(folder_data->begin() + static_cast <std::ptrdiff_t>(entry.folder_offset),
                    entry.uncompressed_size, result.begin());

        if (byte_progress_cb_) {
            byte_progress_cb_(entry, result.size(), result.size());
        }

        return result;
    }

    void_result_t cab_archive::parse() try {
        auto result = parse_header();
        if (!result) return result;

        result = parse_folders();
        if (!result) return result;

        return parse_files();
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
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
            entry.attribs.readonly = attribs & 0x01;
            entry.attribs.hidden = attribs & 0x02;
            entry.attribs.system = attribs & 0x04;
            entry.attribs.archive = attribs & 0x20;
            entry.attribs.name_is_utf8 = attribs & 0x80;

            try {
                entry.name = sanitize_path(reader.read_cstring());
            } catch (const bstream::eof_error&) {
                return crate::make_unexpected(error{error_code::TruncatedArchive, "Truncated filename in file entry"});
            }
            pimpl_->files_.push_back(std::move(entry));
        }

        return {};
    }

    result_t <byte_vector> cab_archive::decompress_folder(u32 folder_index, size_t max_size) try {
        if (folder_index >= pimpl_->folders_.size()) {
            return crate::make_unexpected(error{error_code::FolderNotFound});
        }

        // Check cache
        if (auto cached = pimpl_->folder_cache.get(folder_index)) {
            return **cached;
        }

        const auto& folder = pimpl_->folders_[folder_index];
        auto comp = static_cast <CompressionType>(folder.comp_type & 0x000F);

        // Create appropriate decompressor
        std::unique_ptr <decompressor> decompressor;
        switch (comp) {
            case CompressionType::None:
                break;
            case CompressionType::MSZIP:
                decompressor = std::make_unique <mszip_decompressor>();
                break;
            case CompressionType::LZX: {
                unsigned window_bits = lzx_window_bits(folder.comp_type);
                if (window_bits < 15 || window_bits > 21)
                    window_bits = 21;
                decompressor = std::make_unique <lzx_decompressor>(window_bits);
                break;
            }
            case CompressionType::Quantum: {
                unsigned window_bits = (folder.comp_type >> 8) & 0x1F;
                if (window_bits < 10 || window_bits > 21)
                    window_bits = 21;
                decompressor = std::make_unique <quantum_decompressor>(window_bits);
                break;
            }
            default:
                return crate::make_unexpected(error{error_code::UnsupportedCompression});
        }

        byte_vector output;
        output.reserve(max_size);

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        if (folder.num_blocks != 0) reader.seek(folder.data_offset);
        for (u16 block = 0; block < folder.num_blocks; ++block) {
            reader.skip(4); // Checksum
            const auto compressed_size = reader.read<u16>();
            const auto uncompressed_size = reader.read<u16>();
            reader.skip(pimpl_->header_.data_reserve_size);
            const auto compressed = reader.read_span(compressed_size);

            if (comp == CompressionType::None) {
                output.insert(output.end(), compressed.begin(), compressed.end());
            } else {
                byte_vector block_output(uncompressed_size);
                auto result = decompressor->decompress(compressed, block_output);
                if (!result)
                    return crate::make_unexpected(result.error());
                output.insert(output.end(), block_output.begin(),
                              block_output.begin() + static_cast <std::ptrdiff_t>(*result));
            }

            if (output.size() >= max_size)
                break;
        }

        pimpl_->folder_cache.put(folder_index, output);
        return output;
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }

    cab_archive::~cab_archive() = default;
} // namespace crate
