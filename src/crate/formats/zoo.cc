#include <bstream/span_reader.hh>
#include <crate/formats/zoo.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/crc.hh>
#include <crate/core/crc_output_stream.hh>
#include <crate/compression/lzh.hh>
#include <crate/compression/lzw.hh>
#include <unordered_set>
#include <cstring>
#include <utility>

namespace crate {
    namespace zoo {
        constexpr u32 ZOO_TAG = 0xFDC4A7DC;
        constexpr size_t HEADER_TEXT_SIZE = 20;
        constexpr size_t HEADER_SIZE = 46; // 20 + 4 + 22
        constexpr size_t FNAMESIZE = 13;
        constexpr size_t DIRENT_SIZE = 59;

        enum method : u8 {
            STORED = 0,
            LZW = 1,
            LH5 = 2
        };

        struct archive_header {
            u32 zoo_start = 0; // Where directory entries begin
            u32 zoo_minus = 0; // Consistency check
            u8 major_ver = 0;
            u8 minor_ver = 0;
            u32 cmt_pos = 0;
            u32 cmt_len = 0;
            u32 vdata = 0;
        };

        struct dir_entry {
            u8 method = 0;
            u32 next = 0; // Position of next entry
            u32 offset = 0; // Position of file data
            dos_date_time datetime{};
            u16 crc16 = 0;
            u32 original_size = 0;
            u32 compressed_size = 0;
            std::string filename;
            bool deleted = false;
        };

    }

    struct zoo_archive::impl {
        byte_vector data_;
        zoo::archive_header header_;
        std::vector <zoo::dir_entry> members_;
        std::vector <file_entry> files_;
    };

    zoo_archive::zoo_archive()
        : pimpl_(std::make_unique <impl>()) {}

    zoo_archive::~zoo_archive() = default;

    result_t<std::unique_ptr<zoo_archive>> zoo_archive::open(byte_span data) {
        return archive_loader::open<zoo_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<zoo_archive>> zoo_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<zoo_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<zoo_archive>> zoo_archive::open(std::istream& stream) {
        return archive_loader::open<zoo_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& zoo_archive::files() const { return pimpl_->files_; }

    result_t <byte_vector> zoo_archive::extract(const file_entry& entry) {
        vector_output_stream output(entry.uncompressed_size);
        auto result = extract_to(entry, output);
        if (!result) return crate::make_unexpected(result.error());
        return output.take();
    }

    result_t <size_t> zoo_archive::extract_to(const file_entry& entry, output_stream& dest) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = pimpl_->members_[entry.folder_index];
        if (member.offset + member.compressed_size > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        byte_span compressed(pimpl_->data_.data() + member.offset, member.compressed_size);
        memory_input_stream input(compressed);
        detail::crc_output_stream<crc_16_ibm> crc_dest(dest);
        size_t written = 0;

        switch (member.method) {
            case zoo::STORED: {
                auto write = crc_dest.write(compressed);
                if (!write) return crate::make_unexpected(write.error());
                written = compressed.size();
                break;
            }

            case zoo::LZW: {
                lzw_decompressor decomp(lzw_decompressor::format::zoo);
                auto result = decomp.decompress_stream(input, crc_dest, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                written = *result;
                break;
            }

            case zoo::LH5: {
                lzh_decompressor decomp(lzh_format::LH5);
                auto result = decomp.decompress_stream(input, crc_dest, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                written = *result;
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unsupported ZOO compression method"
                });
        }

        // Verify CRC (using CRC-16-IBM)
        if (crc_dest.crc.finalize() != member.crc16) {
            return crate::make_unexpected(error{error_code::InvalidChecksum, "CRC-16 mismatch"});
        }

        // Report byte-level progress
        if (byte_progress_cb_) {
            byte_progress_cb_(entry, written, member.original_size);
        }

        return written;
    }

    void_result_t zoo_archive::parse() {
        // Check minimum size for header
        if (pimpl_->data_.size() < zoo::HEADER_SIZE) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        // Check signature "ZOO 2.10 Archive."
        const char* expected = "ZOO 2.10 Archive.";
        if (std::memcmp(pimpl_->data_.data(), expected, 17) != 0) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a ZOO archive"});
        }

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.skip(zoo::HEADER_TEXT_SIZE);
        if (reader.read<u32>() != zoo::ZOO_TAG) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Invalid ZOO tag"});
        }
        auto& header = pimpl_->header_;
        reader >> header.zoo_start >> header.zoo_minus >> header.major_ver >> header.minor_ver;
        reader >> header.cmt_pos >> header.cmt_len >> header.vdata;

        std::unordered_set<u32> visited;
        u32 pos = header.zoo_start;
        while (pos <= pimpl_->data_.size() && zoo::DIRENT_SIZE <= pimpl_->data_.size() - pos) {
            if (!visited.insert(pos).second) break;
            reader.seek(pos);
            auto record = reader.subreader(zoo::DIRENT_SIZE);
            if (record.read<u32>() != zoo::ZOO_TAG) break;
            record.skip(1); // Directory type
            zoo::dir_entry entry;
            record >> entry.method >> entry.next >> entry.offset >> entry.datetime.date >> entry.datetime.time;
            record >> entry.crc16 >> entry.original_size >> entry.compressed_size;
            record.skip(2); // Version
            entry.deleted = record.read<u8>() != 0;
            record.skip(7); // Structure and comment fields
            entry.filename = record.read_fixed_string(zoo::FNAMESIZE);

            if (!entry.deleted) {
                file_entry file_entry;
                file_entry.name = entry.filename;
                file_entry.uncompressed_size = entry.original_size;
                file_entry.compressed_size = entry.compressed_size;
                file_entry.datetime = entry.datetime;
                file_entry.folder_index = static_cast <u32>(pimpl_->members_.size());
                file_entry.folder_offset = entry.offset;

                pimpl_->files_.push_back(file_entry);
                pimpl_->members_.push_back(entry);
            }

            // Navigate to next entry
            if (entry.next == 0) break;
            pos = entry.next;
        }

        return {};
    }
} // namespace crate
