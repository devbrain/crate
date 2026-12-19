#include <crate/formats/ha.hh>
#include <crate/core/archive_input.hh>
#include <bstream/span_reader.hh>
#include <crate/formats/decode_member.hh>
#include <crate/compression/ha.hh>
#include <crate/core/crc.hh>
#include <utility>
#include <vector>

namespace crate {
    namespace ha {
        constexpr u8 MAGIC[2] = {'H', 'A'};

        enum Method : u8 {
            CPY = 0, // Stored (copy)
            ASC = 1, // LZ77 + Arithmetic coding
            HSC = 2, // PPM + Arithmetic coding
            DIR = 0x0E, // Directory entry
            SPECIAL = 0x0F // Special entry (symlink, device, etc.)
        };

        struct FileHeader {
            u8 version = 0;
            u8 method = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            u32 crc32 = 0;
            dos_date_time datetime{};
            std::string path;
            std::string name;

            [[nodiscard]] std::string full_path() const {
                if (path.empty()) return name;
                return path + "/" + name;
            }

            [[nodiscard]] bool is_directory() const {
                return method == DIR;
            }
        };
    }

    struct ha_archive::impl {
        byte_vector data_;
        std::vector <ha::FileHeader> members_;
        std::vector <file_entry> files_;
    };

    ha_archive::ha_archive()
        : pimpl_(std::make_unique <impl>()) {}

    ha_archive::~ha_archive() = default;

    result_t<std::unique_ptr<ha_archive>> ha_archive::open(byte_span data) {
        return archive_loader::open<ha_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<ha_archive>> ha_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<ha_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<ha_archive>> ha_archive::open(std::istream& stream) {
        return archive_loader::open<ha_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& ha_archive::files() const { return pimpl_->files_; }

    result_t <byte_vector> ha_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = pimpl_->members_[entry.folder_index];
        if (entry.folder_offset + member.compressed_size > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        byte_span compressed(pimpl_->data_.data() + entry.folder_offset, member.compressed_size);
        byte_vector output;

        switch (member.method) {
            case ha::CPY:
                output.assign(compressed.begin(), compressed.end());
                break;

            case ha::DIR:
                // Directory entry, no data
                return byte_vector{};

            case ha::ASC: {
                auto result = detail::decode_member(ha_asc_decompressor{},
                                                     compressed, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                output = std::move(*result);
                break;
            }

            case ha::HSC: {
                auto result = detail::decode_member(ha_hsc_decompressor{},
                                                     compressed, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                output = std::move(*result);
                break;
            }

            case ha::SPECIAL:
                // Special entry (symlink, etc.), skip
                return byte_vector{};

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unsupported HA compression method"
                });
        }

        // Verify CRC-32
        u32 calc_crc = eval_crc_32(output);
        if (calc_crc != member.crc32) {
            return crate::make_unexpected(error{error_code::InvalidChecksum, "CRC-32 mismatch"});
        }

        // Report byte-level progress
        if (byte_progress_cb_) {
            byte_progress_cb_(entry, output.size(), output.size());
        }

        return output;
    }

    void_result_t ha_archive::parse() try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        if (input.remaining() < 4) return make_unexpected(error{error_code::TruncatedArchive});
        if (input.read<u8>() != ha::MAGIC[0] || input.read<u8>() != ha::MAGIC[1]) {
            return make_unexpected(error{error_code::InvalidSignature, "Not a HA archive"});
        }
        const auto file_count = input.read<u16>();
        for (u16 i = 0; i < file_count && input.remaining(); ++i) {
            ha::FileHeader member;
            const auto type = input.read<u8>();
            member.version = type >> 4;
            member.method = type & 0x0f;
            member.compressed_size = input.read<u32>();
            member.original_size = input.read<u32>();
            member.crc32 = input.read<u32>();
            member.datetime.date = input.read<u16>();
            member.datetime.time = input.read<u16>();
            member.path = input.read_cstring();
            member.name = input.read_cstring();
            input.skip(input.read<u8>()); // Machine-specific data

            if (!member.is_directory() && member.method != ha::SPECIAL) {
                file_entry entry;
                entry.name = member.full_path();
                entry.uncompressed_size = member.original_size;
                entry.compressed_size = member.compressed_size;
                entry.datetime = member.datetime;
                entry.folder_index = static_cast <u32>(pimpl_->members_.size());
                entry.folder_offset = input.tell();

                pimpl_->files_.push_back(std::move(entry));
            }

            const auto size = member.compressed_size;
            pimpl_->members_.push_back(std::move(member));
            // Keep incomplete payloads visible for extract() to diagnose.
            if (size > input.remaining()) break;
            input.skip(size);
        }

        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive});
    }
} // namespace crate
