#include <crate/formats/zip.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/growing_output.hh>
#include <crate/compression/inflate.hh>
#include <crate/core/crc.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <bstream/span_reader.hh>
#include <utility>

namespace crate {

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

    // Hosts whose external attributes are DOS attributes: FAT, HPFS, NTFS (10 in the
    // application note, 11 for Info-ZIP) and VFAT. The others store their own mode.
    constexpr bool stores_dos_attributes(u8 host) {
        return host == 0 || host == 6 || host == 10 || host == 11 || host == 14;
    }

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
    detail::member_table<zip::central_dir_entry> members_;
    size_t directory_offset_ = 0;
};

CRATE_DEFINE_BUFFERED_ARCHIVE(zip_archive)

namespace {
    // The end of central directory record, before its comment.
    constexpr size_t EOCD_SIZE = 22;
    constexpr size_t MAX_COMMENT_SIZE = 65535;
    // The ZIP64 locator, which comes just before the end record.
    constexpr size_t ZIP64_LOCATOR_SIZE = 20;
    // The ZIP64 end record: signature and length field, then at least 44 bytes of fields.
    constexpr size_t ZIP64_END_PREFIX = 12;
    constexpr size_t ZIP64_END_MIN_FIELDS = 44;
    constexpr u32 SENTINEL_32 = 0xFFFFFFFF;
    constexpr u16 SENTINEL_16 = 0xFFFF;
    constexpr u16 ZIP64_EXTRA_ID = 1;

    // Where the directory is, as the end records give it.
    struct directory_extent {
        u64 count = 0;
        u64 size = 0;
        u64 offset = 0;
        size_t end = 0; // The directory ends before this offset.
    };

    // The offset of the end of central directory record, searching back from the end:
    // the record and at most a full comment follow it.
    result_t<size_t> find_eocd(byte_span data) {
        const size_t search_start = data.size() > EOCD_SIZE + MAX_COMMENT_SIZE ? data.size() - EOCD_SIZE - MAX_COMMENT_SIZE : 0;
        for (size_t end = data.size(); end >= search_start + EOCD_SIZE; --end) {
            if (read_u32_le(data.data() + end - EOCD_SIZE) == zip::END_OF_CENTRAL_DIR_SIGNATURE) return end - EOCD_SIZE;
        }
        // The record that names a ZIP comes last, so a cut one is told by its first local header.
        if (data.size() >= 4 && read_u32_le(data.data()) == zip::LOCAL_FILE_SIGNATURE) {
            return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                "ZIP archive ends before its end of central directory record"});
        }
        return crate::make_unexpected(error{error_code::InvalidSignature, "ZIP EOCD signature not found"});
    }

    // Replaces the extent with the ZIP64 end record's, when a locator precedes the record at
    // eocd_offset; without one, the 32-bit fields stand.
    void_result_t read_zip64_end(bstream::span_reader& reader, size_t eocd_offset, directory_extent& extent) {
        if (eocd_offset < ZIP64_LOCATOR_SIZE) return {};
        const size_t locator = eocd_offset - ZIP64_LOCATOR_SIZE;
        reader.seek(locator);
        if (reader.read<u32>() != zip::ZIP64_END_OF_CENTRAL_DIR_LOCATOR_SIGNATURE) return {};
        reader.skip(4); // Disk with the end record
        const auto record = reader.read<u64>();
        if (record > locator || locator - record < ZIP64_END_PREFIX + ZIP64_END_MIN_FIELDS) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP64 end record truncated"});
        }
        extent.end = static_cast<size_t>(record);
        reader.seek(extent.end);
        if (reader.read<u32>() != zip::ZIP64_END_OF_CENTRAL_DIR_SIGNATURE) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid ZIP64 end record"});
        }
        const auto length = reader.read<u64>();
        if (length < ZIP64_END_MIN_FIELDS || length > locator - extent.end - ZIP64_END_PREFIX) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP64 end record truncated"});
        }
        reader.skip(20); // Versions, disk numbers and the count on this disk
        reader >> extent.count >> extent.size >> extent.offset;
        return {};
    }

    // ZIP64 stores only the fields with sentinel values, in this order.
    void read_zip64_extra(bstream::span_reader extra, zip::central_dir_entry& entry) {
        while (extra.remaining() >= 4) {
            const auto id = extra.read<u16>();
            const auto length = extra.read<u16>();
            if (length > extra.remaining()) break;
            auto field = extra.subreader(length);
            if (id != ZIP64_EXTRA_ID) continue;
            for (auto* value : {&entry.uncompressed_size, &entry.compressed_size, &entry.local_header_offset}) {
                if (*value == SENTINEL_32 && field.remaining() >= 8) field >> *value;
            }
        }
    }

    // One central directory entry into `entry`, and its listing into `fe`.
    void_result_t read_central_entry(bstream::span_reader& directory, zip::central_dir_entry& entry, file_entry& fe) {
        if (directory.read<u32>() != zip::CENTRAL_DIR_SIGNATURE) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid central directory entry"});
        }
        const auto host = static_cast<u8>(directory.read<u16>() >> 8);
        directory.skip(2); // Version needed
        directory >> entry.flags >> entry.compression >> entry.mod_time >> entry.mod_date >> entry.crc32;
        entry.compressed_size = directory.read<u32>();
        entry.uncompressed_size = directory.read<u32>();
        const auto name_len = directory.read<u16>();
        const auto extra_len = directory.read<u16>();
        const auto comment_len = directory.read<u16>();
        directory.skip(4); // Disk, internal attributes
        const auto attributes = directory.read<u32>();
        entry.local_header_offset = directory.read<u32>();
        entry.filename = directory.read_fixed_string(name_len, false);
        read_zip64_extra(directory.subreader(extra_len), entry);
        directory.skip(comment_len);

        fe.name = sanitize_path(entry.filename);
        fe.compressed_size = entry.compressed_size;
        fe.uncompressed_size = entry.uncompressed_size;
        fe.is_directory = !entry.filename.empty() && entry.filename.back() == '/';
        fe.is_encrypted = (entry.flags & zip::ENCRYPTED) != 0;
        if (zip::stores_dos_attributes(host)) fe.attribs = detail::dos_attributes(attributes);
        fe.attribs.name_is_utf8 = (entry.flags & zip::UTF8_NAMES) != 0;
        // DOS datetime - store raw values (dos_date_time has decoder methods)
        fe.datetime.date = entry.mod_date;
        fe.datetime.time = entry.mod_time;
        return {};
    }
} // namespace

void_result_t zip_archive::parse() try {
    const auto& data = pimpl_->data_;
    auto eocd_offset = find_eocd(data);
    if (!eocd_offset) return crate::make_unexpected(eocd_offset.error());

    bstream::span_reader reader(data, bstream::endian::little);
    reader.seek(*eocd_offset + 10); // Signature, disk numbers and count on this disk
    directory_extent extent;
    extent.count = reader.read<u16>();
    extent.size = reader.read<u32>();
    extent.offset = reader.read<u32>();
    extent.end = *eocd_offset;
    const auto comment_size = reader.read<u16>();
    if (comment_size > reader.remaining()) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "ZIP comment truncated"});
    }
    // A 16-bit entry count of exactly 65535 is also legal in a plain ZIP.
    if (extent.offset == SENTINEL_32 || extent.count == SENTINEL_16 || extent.size == SENTINEL_32) {
        if (auto zip64 = read_zip64_end(reader, *eocd_offset, extent); !zip64) return zip64;
    }

    if (extent.offset > extent.end || extent.size > extent.end - extent.offset) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "Central directory truncated"});
    }
    pimpl_->directory_offset_ = static_cast<size_t>(extent.offset);
    reader.seek(pimpl_->directory_offset_);
    auto directory = reader.subreader(static_cast<size_t>(extent.size));
    for (u64 i = 0; i < extent.count; ++i) {
        zip::central_dir_entry entry;
        file_entry fe;
        if (auto read = read_central_entry(directory, entry, fe); !read) return read;
        pimpl_->members_.add(std::move(entry), std::move(fe));
    }
    return {};
} catch (const bstream::eof_error&) {
    return crate::make_unexpected(error{error_code::TruncatedArchive, "Central directory entry truncated"});
}

result_t<byte_vector> zip_archive::extract(const file_entry& entry) {
    auto found = pimpl_->members_.lookup(entry);
    if (!found) return crate::make_unexpected(found.error());
    const auto& cd_entry = **found;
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
    if (auto size = detail::check_member_size(cd_entry.uncompressed_size); !size) {
        return crate::make_unexpected(size.error());
    }
    reader.skip(skip);
    const auto compressed_size = static_cast<size_t>(cd_entry.compressed_size);
    const auto uncompressed_size = static_cast<size_t>(cd_entry.uncompressed_size);
    const auto compressed = reader.read_span(compressed_size);
    byte_vector output;

    switch (cd_entry.compression) {
        case zip::STORED:
            if (compressed_size != uncompressed_size) {
                return crate::make_unexpected(error{error_code::CorruptData, "Size mismatch for stored file"});
            }
            output.assign(compressed.begin(), compressed.end());
            break;

        case zip::DEFLATED: {
            inflate_decompressor inflater;
            // Even an empty member must contain a complete stream with no output.
            auto result = detail::decode_member(inflater, compressed, uncompressed_size,
                                                detail::member_end::must_finish, output);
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

    if (auto sum = detail::check_checksum(eval_crc_32(output), cd_entry.crc32, "ZIP CRC-32"); !sum) {
        return crate::make_unexpected(sum.error());
    }
    detail::report_member(byte_progress_cb_, entry, output.size());
    return output;
}

} // namespace crate
