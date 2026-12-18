#include <crate/formats/zip.hh>
#include <crate/compression/inflate.hh>
#include <crate/core/crc.hh>
#include <crate/core/path.hh>
#include <bstream/span_reader.hh>
#include <cstring>
#include <fstream>

namespace crate {

namespace {
    // Maximum size for a single file extraction to prevent zip bomb attacks
    // 1GB is a reasonable limit for in-memory extraction
    constexpr size_t MAX_EXTRACTION_SIZE = 1ULL * 1024 * 1024 * 1024;
}

namespace zip {
    // Signatures
    constexpr u32 LOCAL_FILE_SIGNATURE = 0x04034b50;
    constexpr u32 CENTRAL_DIR_SIGNATURE = 0x02014b50;
    constexpr u32 END_OF_CENTRAL_DIR_SIGNATURE = 0x06054b50;
    constexpr u32 ZIP64_END_OF_CENTRAL_DIR_SIGNATURE = 0x06064b50;
    constexpr u32 ZIP64_END_OF_CENTRAL_DIR_LOCATOR_SIGNATURE = 0x07064b50;

    // Compression methods
    enum compression_method : u16 {
        STORED = 0,
        SHRUNK = 1,
        REDUCED_1 = 2,
        REDUCED_2 = 3,
        REDUCED_3 = 4,
        REDUCED_4 = 5,
        IMPLODED = 6,
        DEFLATED = 8,
        DEFLATE64 = 9,
        BZIP2 = 12,
        LZMA = 14,
        ZSTD = 93,
        XZ = 95,
        PPMD = 98
    };

    // General purpose bit flags
    enum flags : u16 {
        ENCRYPTED = 0x0001,
        DATA_DESCRIPTOR = 0x0008,
        UTF8_NAMES = 0x0800
    };

    struct central_dir_entry {
        u16 flags = 0;
        u16 compression = 0;
        u16 mod_time = 0;
        u16 mod_date = 0;
        u32 crc32 = 0;
        u64 compressed_size = 0;
        u64 uncompressed_size = 0;
        u64 local_header_offset = 0;
        std::string filename;
    };

}

struct zip_archive::impl {
    byte_vector data_;
    std::vector<zip::central_dir_entry> entries_;
    std::vector<file_entry> files_;
    size_t directory_offset_ = 0;
};

zip_archive::zip_archive()
    : pimpl_(std::make_unique<impl>()) {
}

zip_archive::~zip_archive() = default;

result_t<std::unique_ptr<zip_archive>> zip_archive::open(byte_span data) {
    auto archive = std::unique_ptr<zip_archive>(new zip_archive());
    archive->pimpl_->data_.assign(data.begin(), data.end());

    auto result = archive->parse();
    if (!result) {
        return crate::make_unexpected(result.error());
    }

    return archive;
}

result_t<std::unique_ptr<zip_archive>> zip_archive::open(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        return crate::make_unexpected(error{error_code::FileNotFound, "Cannot open file"});
    }

    file.seekg(0, std::ios::end);
    auto size = file.tellg();
    file.seekg(0, std::ios::beg);

    byte_vector data(static_cast<size_t>(size));
    file.read(reinterpret_cast<char*>(data.data()), size);

    return open(data);
}

result_t<std::unique_ptr<zip_archive>> zip_archive::open(std::istream& stream) {
    auto data = read_stream(stream);
    if (!data) return crate::make_unexpected(data.error());
    return open(*data);
}

const std::vector<file_entry>& zip_archive::files() const {
    return pimpl_->files_;
}

void_result_t zip_archive::parse() try {
    const auto& data = pimpl_->data_;

    if (data.size() < 22) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "File too small for ZIP"});
    }

    // Find End of Central Directory record (search from end)
    size_t eocd_offset = 0;
    bool found = false;

    // EOCD must be within last 65557 bytes (22 byte EOCD + 65535 max comment)
    size_t search_start = data.size() > 65557 ? data.size() - 65557 : 0;

    for (size_t i = data.size() - 22; i >= search_start; --i) {
        if (read_u32_le(data.data() + i) == zip::END_OF_CENTRAL_DIR_SIGNATURE) {
            eocd_offset = i;
            found = true;
            break;
        }
        if (i == 0) break;
    }

    if (!found) {
        return crate::make_unexpected(error{error_code::InvalidSignature, "ZIP EOCD signature not found"});
    }

    bstream::span_reader reader(data, bstream::endian::little);
    reader.seek(eocd_offset + 10); // Signature, disk numbers and count on this disk
    u64 count = reader.read<u16>();
    u64 size = reader.read<u32>();
    u64 offset = reader.read<u32>();
    const auto comment_size = reader.read<u16>();
    if (comment_size > reader.remaining()) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP comment truncated"});
    }

    size_t directory_end = eocd_offset;
    if (offset == 0xFFFFFFFF || count == 0xFFFF || size == 0xFFFFFFFF) {
        // A 16-bit entry count of exactly 65535 is also legal in a plain ZIP.
        if (eocd_offset >= 20) {
            reader.seek(eocd_offset - 20);
            if (reader.read<u32>() == zip::ZIP64_END_OF_CENTRAL_DIR_LOCATOR_SIGNATURE) {
                reader.skip(4);
                const auto record = reader.read<u64>();
                if (record > eocd_offset - 20 || eocd_offset - 20 - record < 56) {
                    return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP64 end record truncated"});
                }
                directory_end = static_cast<size_t>(record);
                reader.seek(directory_end);
                if (reader.read<u32>() != zip::ZIP64_END_OF_CENTRAL_DIR_SIGNATURE) {
                    return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid ZIP64 end record"});
                }
                const auto length = reader.read<u64>();
                if (length < 44 || length > eocd_offset - 20 - directory_end - 12) {
                    return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP64 end record truncated"});
                }
                reader.skip(20);
                reader >> count >> size >> offset;
            }
        }
    }

    if (offset > directory_end || size > directory_end - offset) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "Central directory truncated"});
    }
    pimpl_->directory_offset_ = static_cast<size_t>(offset);
    reader.seek(pimpl_->directory_offset_);
    auto directory = reader.subreader(static_cast<size_t>(size));
    for (u64 i = 0; i < count; ++i) {
        if (directory.read<u32>() != zip::CENTRAL_DIR_SIGNATURE) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid central directory entry"});
        }
        zip::central_dir_entry entry;
        directory.skip(4); // Versions
        directory >> entry.flags >> entry.compression >> entry.mod_time >> entry.mod_date >> entry.crc32;
        entry.compressed_size = directory.read<u32>();
        entry.uncompressed_size = directory.read<u32>();
        const auto name_len = directory.read<u16>();
        const auto extra_len = directory.read<u16>();
        const auto comment_len = directory.read<u16>();
        directory.skip(8); // Disk and attributes
        entry.local_header_offset = directory.read<u32>();
        entry.filename = directory.read_fixed_string(name_len, false);
        auto extra = directory.subreader(extra_len);
        directory.skip(comment_len);

        while (extra.remaining() >= 4) {
            const auto id = extra.read<u16>();
            const auto length = extra.read<u16>();
            if (length > extra.remaining()) break;
            auto field = extra.subreader(length);
            if (id != 1) continue;
            // ZIP64 stores only the fields with sentinel values, in this order.
            for (auto* value : {&entry.uncompressed_size, &entry.compressed_size, &entry.local_header_offset}) {
                if (*value == 0xFFFFFFFF && field.remaining() >= 8) field >> *value;
            }
        }

        // Create file_entry
        file_entry fe;
        fe.name = sanitize_path(entry.filename);
        fe.compressed_size = entry.compressed_size;
        fe.uncompressed_size = entry.uncompressed_size;
        fe.is_directory = !entry.filename.empty() && entry.filename.back() == '/';
        fe.is_encrypted = (entry.flags & zip::ENCRYPTED) != 0;

        // DOS datetime - store raw values (dos_date_time has decoder methods)
        fe.datetime.date = entry.mod_date;
        fe.datetime.time = entry.mod_time;

        // Store index for extraction
        fe.folder_index = static_cast<u32>(pimpl_->entries_.size());

        pimpl_->entries_.push_back(std::move(entry));
        pimpl_->files_.push_back(std::move(fe));
    }

    return {};
} catch (const bstream::eof_error&) {
    return crate::make_unexpected(error{error_code::TruncatedArchive, "Central directory entry truncated"});
}

result_t<byte_vector> zip_archive::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->entries_.size()) {
        return crate::make_unexpected(error{error_code::InvalidParameter, "Invalid entry index"});
    }

    const auto& cd_entry = pimpl_->entries_[entry.folder_index];
    const auto& data = pimpl_->data_;

    if (cd_entry.flags & zip::ENCRYPTED) {
        return crate::make_unexpected(error{error_code::EncryptionError, "Encrypted ZIP not supported"});
    }

    // A local record cannot borrow bytes from the central directory.
    bstream::span_reader reader(byte_span(data).first(pimpl_->directory_offset_), bstream::endian::little);
    if (cd_entry.local_header_offset > reader.remaining() || reader.remaining() - cd_entry.local_header_offset < 30) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "Local header truncated"});
    }
    reader.seek(static_cast<size_t>(cd_entry.local_header_offset));
    if (reader.read<u32>() != zip::LOCAL_FILE_SIGNATURE) {
        return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid local file header"});
    }
    reader.skip(22);
    const auto name_len = reader.read<u16>();
    const auto extra_len = reader.read<u16>();
    const size_t skip = name_len + extra_len;
    if (skip > reader.remaining() || cd_entry.compressed_size > reader.remaining() - skip) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "File data truncated"});
    }
    if (cd_entry.uncompressed_size > MAX_EXTRACTION_SIZE) {
        return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
            "Uncompressed size exceeds maximum allowed (" + std::to_string(cd_entry.uncompressed_size) + " bytes)"});
    }
    reader.skip(skip);
    const auto compressed_size = static_cast<size_t>(cd_entry.compressed_size);
    const auto uncompressed_size = static_cast<size_t>(cd_entry.uncompressed_size);
    const auto compressed = reader.read_span(compressed_size);
    byte_vector output(uncompressed_size);

    switch (cd_entry.compression) {
        case zip::STORED:
            if (compressed_size != uncompressed_size) {
                return crate::make_unexpected(error{error_code::CorruptData, "Size mismatch for stored file"});
            }
            if (compressed_size) std::memcpy(output.data(), compressed.data(), compressed_size);
            break;

        case zip::DEFLATED: {
            inflate_decompressor inflater;
            auto result = inflater.decompress(compressed, output);
            if (!result) {
                return crate::make_unexpected(result.error());
            }
            if (*result != uncompressed_size) {
                return crate::make_unexpected(error{error_code::CorruptData, "Decompressed size mismatch"});
            }
            break;
        }

        default:
            return crate::make_unexpected(error{error_code::UnsupportedCompression,
                "Unsupported ZIP compression method: " + std::to_string(cd_entry.compression)});
    }

    // Verify CRC32
    u32 calc_crc = eval_crc_32(output);
    if (calc_crc != cd_entry.crc32) {
        return crate::make_unexpected(error{error_code::InvalidChecksum, "ZIP CRC32 mismatch"});
    }

    if (byte_progress_cb_) {
        byte_progress_cb_(entry, output.size(), output.size());
    }

    return output;
}

} // namespace crate
