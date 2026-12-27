#include <bstream/span_reader.hh>
#include <crate/formats/zoo.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <crate/core/crc.hh>
#include <crate/core/crc_output_stream.hh>
#include <crate/compression/lzh.hh>
#include <crate/compression/lzw.hh>
#include <string>
#include <unordered_set>
#include <algorithm>
#include <cstring>
#include <utility>

namespace crate {
    namespace zoo {
        constexpr u32 ZOO_TAG = 0xFDC4A7DC;
        constexpr size_t HEADER_TEXT_SIZE = 20;
        constexpr size_t HEADER_SIZE = 46; // 20 + 4 + 22
        constexpr size_t FNAMESIZE = 13;
        constexpr size_t DIRENT_SIZE = 59;
        constexpr size_t VARIABLE_LENGTH = 51; // Where a type 2 entry's variable part length is
        constexpr size_t VARIABLE_PART = 56; // Where that part starts

        enum method : u8 {
            STORED = 0,
            LZW = 1,
            LH5 = 2
        };

        // What extraction needs from a live directory entry; its name and timestamp
        // live only in the listing.
        struct dir_entry {
            u8 method = 0;
            u32 offset = 0; // Position of file data
            u16 crc16 = 0;
            u32 original_size = 0;
            u32 compressed_size = 0;
        };
    }

    namespace {
        // A type 2 entry's name: its directory and long name come from the variable part,
        // which ends the entry. The short name stands in for a missing long name.
        std::string entry_name(byte_span data, size_t pos, u8 type, std::string short_name) {
            bstream::span_reader reader(data, bstream::endian::little);
            reader.seek(pos + zoo::VARIABLE_LENGTH);
            const auto length = reader.read<i16>();
            if (type != 2 || length < 2 || static_cast<size_t>(length) > data.size() - pos - zoo::VARIABLE_PART) {
                return short_name;
            }
            reader.seek(pos + zoo::VARIABLE_PART);
            auto part = reader.subreader(static_cast<size_t>(length));
            const auto name_length = part.read<u8>();
            const auto dir_length = part.read<u8>();
            if (name_length + dir_length > part.remaining()) return short_name;
            // Both fields count their NUL.
            auto long_name = part.read_fixed_string(name_length);
            auto directory = part.read_fixed_string(dir_length);
            if (long_name.empty()) long_name = std::move(short_name);
            return directory.empty() ? long_name : directory + "/" + long_name;
        }
    }

    struct zoo_archive::impl {
        byte_vector data_;
        detail::member_table<zoo::dir_entry> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(zoo_archive)

    result_t <byte_vector> zoo_archive::extract(const file_entry& entry) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        if (auto size = detail::check_member_size((*found)->original_size); !size) {
            return crate::make_unexpected(size.error());
        }

        // The output grows with the decoded bytes, up to the declared size that bounds them.
        return detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
            detail::member_output_stream output(static_cast<size_t>((*found)->original_size));
            auto result = extract_to(entry, output);
            if (!result) return crate::make_unexpected(result.error());
            return output.take();
        });
    }

    result_t <size_t> zoo_archive::extract_to(const file_entry& entry, output_stream& dest) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;
        auto compressed = detail::member_payload(pimpl_->data_, member.offset, member.compressed_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        detail::crc_output_stream<crc_16_ibm> crc_dest(dest);
        size_t written = 0;

        switch (member.method) {
            case zoo::STORED: {
                // As in lsar and unar, the declared size takes the member from a longer
                // payload; one that holds fewer bytes is short.
                if (compressed->size() < member.original_size) {
                    return crate::make_unexpected(
                        detail::check_stored_size(*compressed, member.original_size, "ZOO").error());
                }
                const auto stored = compressed->first(static_cast<size_t>(member.original_size));
                auto write = crc_dest.write(stored);
                if (!write) return crate::make_unexpected(write.error());
                written = stored.size();
                break;
            }

            case zoo::LZW: {
                lzw_decompressor decomp(lzw_decompressor::format::zoo);
                memory_input_stream input(*compressed);
                auto result = decomp.decompress_stream(input, crc_dest, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                // Its end code may come before the member's declared size.
                if (*result < member.original_size) return crate::make_unexpected(detail::short_member("LZW"));
                written = *result;
                break;
            }

            case zoo::LH5: {
                // An LZH stream has no end marker of its own: the member's declared size ends it.
                lzh_decompressor decomp(lzh_format::LH5);
                auto result = detail::stream_member(decomp, *compressed, member.original_size, crc_dest, "LZH");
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

        if (auto sum = detail::check_checksum(crc_dest.crc.finalize(), member.crc16, "ZOO CRC-16"); !sum) {
            return crate::make_unexpected(sum.error());
        }

        detail::report_member(byte_progress_cb_, entry, written);
        return written;
    }

    void_result_t zoo_archive::parse() {
        // The text "ZOO 2.10 Archive." starts the header; input that holds only its start is
        // an archive cut short.
        const char* expected = "ZOO 2.10 Archive.";
        const size_t text = std::min<size_t>(pimpl_->data_.size(), 17);
        if (text == 0 || std::memcmp(pimpl_->data_.data(), expected, text) != 0) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a ZOO archive"});
        }
        if (pimpl_->data_.size() < zoo::HEADER_SIZE) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "ZOO archive header is cut short"});
        }

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.skip(zoo::HEADER_TEXT_SIZE);
        if (reader.read<u32>() != zoo::ZOO_TAG) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Invalid ZOO tag"});
        }
        // Only the directory start is used from the rest of the header.
        u32 pos = reader.read<u32>();

        // zoo ends the directory with an entry whose next pointer is 0, after the last
        // member; that entry is never a member, whatever bytes follow it. Every entry up to
        // it must be in the input: a cut archive, or a pointer past its end, fails rather
        // than listing the members before the cut. A pointer that reaches no entry tag, or
        // an entry already read, fails too, since the chain cannot end there.
        const size_t size = pimpl_->data_.size();
        std::unordered_set<u32> visited;
        for (;;) {
            const auto cut = [&] {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                    "ZOO directory entry at offset " + std::to_string(pos) + " runs past the end of the input"});
            };
            const auto damaged = [&](const char* what) {
                return crate::make_unexpected(error{error_code::InvalidHeader,
                    "ZOO directory entry at offset " + std::to_string(pos) + what});
            };
            // No entry is shorter than its fixed part.
            if (pos > size || size - pos < zoo::VARIABLE_LENGTH) return cut();
            if (!visited.insert(pos).second) return damaged(" is reached a second time");
            reader.seek(pos);
            if (reader.read<u32>() != zoo::ZOO_TAG) return damaged(" has no tag");
            const auto type = reader.read<u8>();
            reader.skip(1);
            if (reader.read<u32>() == 0) {
                // The closing entry needs only its fixed part, a type 2 one also the
                // length, time zone and CRC that follow it.
                if (type == 2 && size - pos < zoo::VARIABLE_PART) return cut();
                return {};
            }
            if (size - pos < zoo::DIRENT_SIZE) return cut();
            reader.seek(pos);
            auto record = reader.subreader(zoo::DIRENT_SIZE);
            record.skip(5); // Tag and type
            zoo::dir_entry entry;
            file_entry listing;
            u32 next = 0; // Position of next entry
            record >> entry.method >> next >> entry.offset >> listing.datetime.date >> listing.datetime.time;
            record >> entry.crc16 >> entry.original_size >> entry.compressed_size;
            record.skip(2); // Version
            const bool deleted = record.read<u8>() != 0;
            record.skip(7); // Structure and comment fields

            if (!deleted) {
                if (entry.offset > size || entry.compressed_size > size - entry.offset) {
                    return crate::make_unexpected(error{error_code::TruncatedArchive,
                        "ZOO member data at offset " + std::to_string(entry.offset) + " runs past the end of the input"});
                }
                listing.name = sanitize_path(entry_name(pimpl_->data_, pos, type,
                                                        record.read_fixed_string(zoo::FNAMESIZE)));
                listing.uncompressed_size = entry.original_size;
                listing.compressed_size = entry.compressed_size;
                listing.folder_offset = entry.offset;
                pimpl_->members_.add(entry, std::move(listing));
            }

            pos = next;
        }
    }
} // namespace crate
