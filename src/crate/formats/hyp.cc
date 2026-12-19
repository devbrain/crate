#include <crate/formats/hyp.hh>
#include <crate/core/archive_input.hh>
#include <bstream/span_reader.hh>
#include <crate/formats/decode_member.hh>
#include <crate/formats/hyp_internal.hh>
#include <crate/compression/hyp.hh>
#include <cstring>
#include <utility>
#include <vector>

namespace crate {
    namespace hyp {
        constexpr u8 HYP_ID = 0x1A;
        constexpr u16 STORED_MAGIC = 0x5453; // "ST" in little-endian
        constexpr u16 COMPRESSED_MAGIC = 0x5048; // "HP" in little-endian
        constexpr size_t HEADER_SIZE = 21;

        enum method : u16 {
            STORED = STORED_MAGIC,
            COMPRESSED = COMPRESSED_MAGIC
        };

        struct CRATE_EXPORT file_header {
            u16 method = 0;
            u8 version = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            dos_date_time datetime{};
            u32 checksum = 0;
            u8 attribute = 0;
            std::string name;
        };
    }

    struct hyp_archive::impl {
        byte_vector data_;
        std::vector <hyp::file_header> members_;
        std::vector <file_entry> files_;
    };

    hyp_archive::hyp_archive()
        : pimpl_(std::make_unique <impl>()) {
    }

    hyp_archive::~hyp_archive() = default;

    result_t<std::unique_ptr<hyp_archive>> hyp_archive::open(byte_span data) {
        return archive_loader::open<hyp_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<hyp_archive>> hyp_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<hyp_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<hyp_archive>> hyp_archive::open(std::istream& stream) {
        return archive_loader::open<hyp_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& hyp_archive::files() const { return pimpl_->files_; }

    result_t <byte_vector> hyp_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = pimpl_->members_[entry.folder_index];
        if (entry.folder_offset + member.compressed_size > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        byte_span compressed(pimpl_->data_.data() + entry.folder_offset, member.compressed_size);

        // Verify checksum on compressed data
        u32 calc_checksum = hyp::hyp_checksum(compressed);
        if (calc_checksum != member.checksum) {
            return crate::make_unexpected(error{error_code::InvalidChecksum, "HYP checksum mismatch"});
        }

        byte_vector output;

        switch (member.method) {
            case hyp::STORED:
                output.assign(compressed.begin(), compressed.end());
                break;

            case hyp::COMPRESSED: {
                auto result = detail::decode_member(hp_decompressor{member.original_size, member.version},
                                                     compressed, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                output = std::move(*result);
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unknown HYP compression method"
                });
        }

        // Report byte-level progress
        if (byte_progress_cb_) {
            byte_progress_cb_(entry, output.size(), output.size());
        }

        return output;
    }

    void_result_t hyp_archive::parse() try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        while (input.remaining() > 1 + hyp::HEADER_SIZE && input.read<u8>() == hyp::HYP_ID) {
            hyp::file_header member;
            member.method = input.read<u16>();
            member.version = input.read<u8>();
            member.compressed_size = input.read<u32>();
            member.original_size = input.read<u32>();
            member.datetime.date = input.read<u16>();
            member.datetime.time = input.read<u16>();
            member.checksum = input.read<u32>();
            member.attribute = input.read<u8>();
            member.name = input.read_pascal_string();

            file_entry entry;
            entry.name = member.name;
            entry.uncompressed_size = member.original_size;
            entry.compressed_size = member.compressed_size;
            entry.datetime = member.datetime;
            entry.folder_index = static_cast <u32>(pimpl_->members_.size());
            entry.folder_offset = input.tell();

            pimpl_->files_.push_back(std::move(entry));
            const auto size = member.compressed_size;
            pimpl_->members_.push_back(std::move(member));
            // Keep incomplete payloads visible for extract() to diagnose.
            if (size > input.remaining()) break;
            input.skip(size);
        }

        // If no files found, this is not a valid HYP archive
        if (pimpl_->files_.empty()) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a HYP archive"});
        }

        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive});
    }
} // namespace crate
