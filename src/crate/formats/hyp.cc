#include <crate/formats/hyp.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <bstream/span_reader.hh>
#include <crate/core/growing_output.hh>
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

        // What extraction needs; the name, stamp and attribute live only in the listing.
        struct file_header {
            u16 method = 0;
            u8 version = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            u32 checksum = 0;
            u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.
        };
    }

    struct hyp_archive::impl {
        byte_vector data_;
        detail::member_table<hyp::file_header> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(hyp_archive)

    result_t <byte_vector> hyp_archive::extract(const file_entry& entry) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;
        auto compressed = detail::member_payload(pimpl_->data_, member.data_offset, member.compressed_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        if (auto size = detail::check_member_size(member.original_size); !size) {
            return crate::make_unexpected(size.error());
        }

        // The checksum covers the stored bytes.
        if (auto sum = detail::check_checksum(hyp::hyp_checksum(*compressed), member.checksum, "HYP checksum"); !sum) {
            return crate::make_unexpected(sum.error());
        }

        byte_vector output;

        switch (member.method) {
            case hyp::STORED: {
                auto stored = detail::copy_stored(*compressed, member.original_size, "HYP");
                if (!stored) return crate::make_unexpected(stored.error());
                output = std::move(*stored);
                break;
            }

            case hyp::COMPRESSED: {
                hp_decompressor decoder(member.original_size, member.version);
                auto result = detail::decode_member(decoder, *compressed, member.original_size,
                                                    detail::member_end::exact, output);
                if (!result) return crate::make_unexpected(result.error());
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unknown HYP compression method"
                });
        }

        detail::report_member(byte_progress_cb_, entry, output.size());
        return output;
    }

    void_result_t hyp_archive::parse() try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        while (input.remaining() > 1 + hyp::HEADER_SIZE && *input.current_ptr() == hyp::HYP_ID) {
            input.skip(1);
            hyp::file_header member;
            file_entry entry;
            member.method = input.read<u16>();
            member.version = input.read<u8>();
            member.compressed_size = input.read<u32>();
            member.original_size = input.read<u32>();
            // A DOS stamp with the time in the low word.
            entry.datetime.time = input.read<u16>();
            entry.datetime.date = input.read<u16>();
            member.checksum = input.read<u32>();
            entry.attribs = detail::dos_attributes(input.read<u8>());
            entry.name = sanitize_path(input.read_pascal_string());
            entry.uncompressed_size = member.original_size;
            entry.compressed_size = member.compressed_size;
            member.data_offset = input.tell();
            entry.folder_offset = member.data_offset;
            const auto size = member.compressed_size;
            pimpl_->members_.add(std::move(member), std::move(entry));
            // Keep incomplete payloads visible for extract() to diagnose.
            if (size > input.remaining()) break;
            input.skip(size);
        }

        // Fewer bytes than a header that start like one are a member header cut short.
        const auto rest = input.read_span(input.remaining());
        if (rest.size() >= 3 && rest.size() <= hyp::HEADER_SIZE + 1 && rest[0] == hyp::HYP_ID &&
            (read_u16_le(&rest[1]) == hyp::STORED_MAGIC || read_u16_le(&rest[1]) == hyp::COMPRESSED_MAGIC)) {
            return make_unexpected(error{error_code::TruncatedArchive, "HYP member header is cut short"});
        }

        // If no files found, this is not a valid HYP archive
        if (pimpl_->members_.files().empty()) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a HYP archive"});
        }

        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive, "HYP member header is cut short"});
    }
} // namespace crate
