#include <crate/formats/ace.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <algorithm>
#include <cstring>
#include <bstream/span_reader.hh>
#include <crate/core/crc.hh>
#include <crate/core/growing_output.hh>
#include <crate/compression/ace_lz.hh>

namespace crate {

    namespace ace {
        constexpr u8 SIGNATURE[7] = {'*', '*', 'A', 'C', 'E', '*', '*'};
        constexpr size_t SIG_OFFSET = 7; // Signature is at offset 7 in main header

        // Block types. Recovery records (2, 4 and 5) and unknown types are skipped.
        enum header_type : u8 { MAIN_HEADER = 0, FILE_HEADER = 1, FILE_HEADER_64 = 3 };

        enum compression : u8 {
            STORED = 0,
            LZ77_V1 = 1, // ACE 1.0 LZ77
            LZ77_V2 = 2 // ACE 2.0 blocked LZ77
        };

        // Header flags (common)
        constexpr u16 FLAG_ADDSIZE = 0x0001; // ADDSIZE field present
        constexpr u16 FLAG_COMMENT = 0x0002; // Comment present

        // Main header flags
        constexpr u16 FLAG_AV_STRING = 0x1000; // AV string present
        constexpr u16 FLAG_SOLID = 0x8000; // Solid archive

        // File header flags, as unace defines them
        constexpr u16 FLAG_64BIT = 0x0004; // Sizes are 64-bit (file headers and ADDSIZE fields)
        constexpr u16 FLAG_CONTINUED_PREV = 0x1000; // Continued from previous volume
        constexpr u16 FLAG_CONTINUED_NEXT = 0x2000; // Continued in next volume
        constexpr u16 FLAG_ENCRYPTED = 0x4000; // File is encrypted with a password
        constexpr u16 FLAG_SOLID_FILE = 0x8000; // Solid file (depends on previous)

        // What extraction needs; the name, stamp and attributes live only in the listing.
        struct file_header {
            u16 flags = 0;
            u64 pack_size = 0;
            u64 orig_size = 0;
            u32 file_crc = 0;
            u8 compression = 0;
            u16 params = 0;
            u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.
        };

        // ACE CRC-32: standard polynomial but NO final inversion
        // Uses core crc_32::value() which returns the unfinalised CRC
        inline u32 ace_crc32(byte_span data) {
            crc_32 crc;
            crc.update(data);
            return crc.value(); // ACE uses unfinalised CRC (no final XOR)
        }

        // CRC-16 for ACE headers (lower 16 bits of ACE CRC-32)
        inline u16 ace_crc16(byte_span data) {
            return static_cast <u16>(ace_crc32(data) & 0xFFFF);
        }
    } // namespace ace

    struct ace_archive::impl {
        byte_vector data_;
        bool solid_ = false; // The main header's solid flag
        detail::member_table<ace::file_header> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(ace_archive)

    result_t <byte_vector> ace_archive::extract(const file_entry& entry) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;

        // Check if solid archive - requires sequential decompression
        // For solid archives, we can only extract if this is the first file
        // (or we've extracted all previous files in order)
        if (pimpl_->solid_ && entry.folder_index > 0) {
            // Check if this file depends on previous files (SOLID flag per file)
            if (member.flags & ace::FLAG_SOLID_FILE) {
                return crate::make_unexpected(
                    error{error_code::UnsupportedCompression, "ACE solid archives require sequential decompression"});
            }
        }

        // Check if file is encrypted
        if (member.flags & ace::FLAG_ENCRYPTED) {
            return crate::make_unexpected(error{error_code::EncryptionError, "ACE encrypted files not supported"});
        }

        // Check if file spans volumes
        if (member.flags & (ace::FLAG_CONTINUED_PREV | ace::FLAG_CONTINUED_NEXT)) {
            return crate::make_unexpected(error{error_code::UnsupportedCompression, "ACE multi-volume files not supported"});
        }

        auto compressed = detail::member_payload(pimpl_->data_, member.data_offset, member.pack_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        if (auto size = detail::check_member_size(member.orig_size); !size) {
            return crate::make_unexpected(size.error());
        }

        byte_vector output;

        switch (member.compression) {
            case ace::STORED: {
                auto stored = detail::copy_stored(*compressed, member.orig_size, "ACE");
                if (!stored) return crate::make_unexpected(stored.error());
                output = std::move(*stored);
                break;
            }

            case ace::LZ77_V1:
            case ace::LZ77_V2: {
                // The stream has no end marker, so decoding stops at the declared size.
                ace_lz_decompressor decompressor;
                if (member.params > 0) {
                    // As in unace, the low four bits give the dictionary size.
                    const unsigned dic_bits = 10 + (member.params & 15u);
                    decompressor.set_dictionary_size(size_t{1} << dic_bits);
                }
                auto result = detail::decode_member(decompressor, *compressed, static_cast<size_t>(member.orig_size),
                                                    detail::member_end::must_finish, output);
                if (!result) {
                    return crate::make_unexpected(result.error());
                }
                break;
            }

            default:
                return crate::make_unexpected(error{error_code::UnsupportedCompression, "Unknown ACE compression method"});
        }

        // ACE's own CRC-32, which skips the final inversion
        if (auto sum = detail::check_checksum(ace::ace_crc32(output), member.file_crc, "ACE CRC-32"); !sum) {
            return crate::make_unexpected(sum.error());
        }
        detail::report_member(byte_progress_cb_, entry, output.size());
        return output;
    }

    void_result_t ace_archive::parse() {
        // Find signature "**ACE**"
        size_t sig_pos = find_signature();
        if (sig_pos == std::string::npos) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "ACE signature not found"});
        }

        // Main header starts at sig_pos - 7
        if (sig_pos < ace::SIG_OFFSET) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Invalid ACE header position"});
        }

        size_t pos = sig_pos - ace::SIG_OFFSET;

        // Parse main header
        auto main_result = parse_main_header(pos);
        if (!main_result)
            return crate::make_unexpected(main_result.error());

        // Every block up to the end of the input must be read: one that cannot be fails
        // the archive rather than ending the listing early. Trailing bytes too short for a
        // block's CRC, size, type and flags, and 0x1A or zero padding as XMODEM transfers and
        // disk copies leave it, end the archive.
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        input.skip(pos);
        const auto truncated = [](const char* what) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, what});
        };
        const auto padding = [](byte_span rest) {
            return (rest.front() == 0 || rest.front() == 0x1A) &&
                   std::all_of(rest.begin(), rest.end(), [&](byte b) { return b == rest.front(); });
        };
        while (input.remaining() >= 7 && !padding(byte_span(pimpl_->data_).subspan(input.tell()))) {
            const auto crc = input.read<u16>();
            const auto size = input.read<u16>();
            if (size < 3) return truncated("ACE block too short for its type and flags");
            if (size > input.remaining()) return truncated("ACE block runs past the end of the archive");
            const auto bytes = input.read_span(size);
            if (ace::ace_crc16(bytes) != crc) {
                return crate::make_unexpected(error{error_code::InvalidChecksum, "ACE block header CRC mismatch"});
            }

            bstream::span_reader block(bytes, bstream::endian::little);
            const auto type = block.read<u8>();
            const auto flags = block.read<u16>();
            // As acefile reads them, the flag widens the sizes in every block type.
            const bool wide = (flags & ace::FLAG_64BIT) != 0;
            const auto read_size = [&] { return wide ? block.read<u64>() : u64{block.read<u32>()}; };
            u64 packed = 0;
            if (type == ace::FILE_HEADER || type == ace::FILE_HEADER_64) {
                if (block.remaining() < (wide ? 16u : 8u) + 20u) return truncated("ACE file header truncated");
                ace::file_header member;
                file_entry entry;
                member.flags = flags;
                member.pack_size = read_size();
                member.orig_size = read_size();
                entry.datetime.time = block.read<u16>();
                entry.datetime.date = block.read<u16>();
                const auto attributes = block.read<u32>();
                member.file_crc = block.read<u32>();
                member.compression = block.read<u8>();
                block.skip(1); // Quality
                member.params = block.read<u16>();
                block.skip(2); // Reserved
                const auto length = block.read<u16>();
                if (length > block.remaining()) return truncated("ACE file name runs past its header");
                entry.name = sanitize_path(block.read_fixed_string(length, false));
                packed = member.pack_size;

                entry.uncompressed_size = member.orig_size;
                entry.compressed_size = packed;
                // Attributes as DOS and Windows define them, whatever the host.
                entry.attribs = detail::dos_attributes(attributes);
                entry.is_directory = (attributes & detail::dos_attr::DIRECTORY) != 0;
                entry.is_encrypted = (member.flags & ace::FLAG_ENCRYPTED) != 0;
                member.data_offset = input.tell();
                entry.folder_offset = member.data_offset;
                pimpl_->members_.add(std::move(member), std::move(entry));
            } else if (flags & ace::FLAG_ADDSIZE) {
                if (block.remaining() < (wide ? 8u : 4u)) return truncated("ACE block size field truncated");
                packed = read_size();
                // No member here for extract() to report: a size past the end would hide
                // every member after it.
                if (packed > input.remaining()) return truncated("ACE block data runs past the end of the archive");
            }
            // A member whose data runs past the end stays listed for extract() to report;
            // nothing can follow it.
            if (packed > input.remaining()) break;
            input.skip(static_cast<size_t>(packed));
        }

        return {};
    }

    size_t ace_archive::find_signature() const {
        for (size_t i = ace::SIG_OFFSET; i + 7 <= pimpl_->data_.size(); i++) {
            if (std::memcmp(pimpl_->data_.data() + i, ace::SIGNATURE, 7) == 0) {
                return i;
            }
        }
        return std::string::npos;
    }

    void_result_t ace_archive::parse_main_header(size_t& pos) try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        input.skip(pos);
        input.skip(2); // Header CRC
        auto fields = input.subreader(input.read<u16>());
        if (fields.read<u8>() != ace::MAIN_HEADER) {
            return make_unexpected(error{error_code::InvalidSignature, "Expected ACE main header"});
        }
        // Only the solid flag matters to extraction. The signature, versions, host, volume
        // number, creation time and optional strings must still fit in the header.
        const auto flags = fields.read<u16>();
        fields.skip(sizeof(ace::SIGNATURE) + 8);
        if (flags & (ace::FLAG_AV_STRING | ace::FLAG_COMMENT)) {
            fields.skip(8); // Reserved before optional strings
            if (flags & ace::FLAG_AV_STRING) fields.skip(fields.read<u8>());
            if (flags & ace::FLAG_COMMENT) fields.skip(fields.read<u16>());
        }
        pimpl_->solid_ = (flags & ace::FLAG_SOLID) != 0;
        pos = input.tell();
        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive, "ACE main header is cut short"});
    }
} // namespace crate
