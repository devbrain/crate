#include <crate/formats/ha.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <bstream/span_reader.hh>
#include <crate/core/growing_output.hh>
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

        // What extraction needs; the path, name and time live only in the listing.
        struct FileHeader {
            u8 method = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            u32 crc32 = 0;
            u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.
        };
    }

    struct ha_archive::impl {
        byte_vector data_;
        detail::member_table<ha::FileHeader> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(ha_archive)

    result_t <byte_vector> ha_archive::extract(const file_entry& entry) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;
        auto compressed = detail::member_payload(pimpl_->data_, member.data_offset, member.compressed_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        if (auto size = detail::check_member_size(member.original_size); !size) {
            return crate::make_unexpected(size.error());
        }

        byte_vector output;

        switch (member.method) {
            case ha::CPY: {
                auto stored = detail::copy_stored(*compressed, member.original_size, "HA");
                if (!stored) return crate::make_unexpected(stored.error());
                output = std::move(*stored);
                break;
            }

            // Directories and special entries (links, devices) hold no data.
            case ha::DIR:
            case ha::SPECIAL:
                detail::report_member(byte_progress_cb_, entry, 0);
                return byte_vector{};

            // As in HA, a member that declares no bytes is not decoded.
            case ha::ASC: {
                if (!member.original_size) break;
                ha_asc_decompressor decoder;
                auto result = detail::decode_member(decoder, *compressed, member.original_size,
                                                    detail::member_end::exact, output);
                if (!result) return crate::make_unexpected(result.error());
                break;
            }

            case ha::HSC: {
                if (!member.original_size) break;
                ha_hsc_decompressor decoder;
                auto result = detail::decode_member(decoder, *compressed, member.original_size,
                                                    detail::member_end::exact, output);
                if (!result) return crate::make_unexpected(result.error());
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unsupported HA compression method"
                });
        }

        if (auto sum = detail::check_checksum(eval_crc_32(output), member.crc32, "HA CRC-32"); !sum) {
            return crate::make_unexpected(sum.error());
        }
        detail::report_member(byte_progress_cb_, entry, output.size());
        return output;
    }

    void_result_t ha_archive::parse() try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        if (input.remaining() < 2 || input.read<u8>() != ha::MAGIC[0] || input.read<u8>() != ha::MAGIC[1]) {
            return make_unexpected(error{error_code::InvalidSignature, "Not a HA archive"});
        }
        if (input.remaining() < 2) {
            return make_unexpected(error{error_code::TruncatedArchive, "HA archive ends before its member count"});
        }
        const auto file_count = input.read<u16>();
        for (u16 i = 0; i < file_count && input.remaining(); ++i) {
            ha::FileHeader member;
            file_entry entry;
            member.method = input.read<u8>() & 0x0f; // The high four bits hold the version.
            member.compressed_size = input.read<u32>();
            member.original_size = input.read<u32>();
            member.crc32 = input.read<u32>();
            entry.datetime = detail::unix_to_dos_datetime(input.read<u32>());
            const auto path = input.read_cstring();
            const auto name = input.read_cstring();
            input.skip(input.read<u8>()); // Machine-specific data
            member.data_offset = input.tell();

            const auto size = member.compressed_size;
            if (member.method != ha::DIR && member.method != ha::SPECIAL) {
                entry.name = sanitize_path(path.empty() ? name : path + "/" + name);
                entry.uncompressed_size = member.original_size;
                entry.compressed_size = member.compressed_size;
                entry.folder_offset = member.data_offset;
                pimpl_->members_.add(std::move(member), std::move(entry));
            } else {
                pimpl_->members_.add(std::move(member));
            }
            // Keep incomplete payloads visible for extract() to diagnose.
            if (size > input.remaining()) break;
            input.skip(size);
        }

        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive, "HA member header is cut short"});
    }
} // namespace crate
