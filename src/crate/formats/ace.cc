#include <crate/formats/ace.hh>
#include <crate/core/archive_input.hh>
#include <cstring>
#include <bstream/span_reader.hh>
#include <crate/core/crc.hh>
#include <crate/compression/ace_lz.hh>

namespace crate {

    namespace ace {
        constexpr u8 SIGNATURE[7] = {'*', '*', 'A', 'C', 'E', '*', '*'};
        constexpr size_t SIG_OFFSET = 7; // Signature is at offset 7 in main header

        enum header_type : u8 { MAIN_HEADER = 0, FILE_HEADER = 1, RECOVERY_RECORD = 2 };

        enum compression : u8 {
            STORED = 0,
            LZ77_V1 = 1, // ACE 1.0 LZ77
            LZ77_V2 = 2 // ACE 2.0 blocked LZ77
        };

        // Header flags (common)
        constexpr u16 FLAG_ADDSIZE = 0x0001; // ADDSIZE field present
        constexpr u16 FLAG_COMMENT = 0x0002; // Comment present (main) / passwd (file)

        // Main header flags
        constexpr u16 FLAG_AV_STRING = 0x1000; // AV string present
        constexpr u16 FLAG_SOLID = 0x8000; // Solid archive

        // File header flags
        constexpr u16 FLAG_ENCRYPTED = 0x0004; // File is encrypted
        constexpr u16 FLAG_CONTINUED_PREV = 0x0008; // Continued from previous volume
        constexpr u16 FLAG_CONTINUED_NEXT = 0x0010; // Continued in next volume
        constexpr u16 FLAG_SOLID_FILE = 0x8000; // Solid file (depends on previous)

        struct main_header {
            u16 crc = 0;
            u16 size = 0;
            u8 type = 0;
            u16 flags = 0;
            u8 ver_extract = 0;
            u8 ver_created = 0;
            u8 host_created = 0;
            u8 volume_num = 0;
            u32 creation_time = 0;
            std::string av_string;
            std::string comment;
        };

        struct file_header {
            u16 flags = 0;
            u32 pack_size = 0;
            u32 orig_size = 0;
            dos_date_time datetime{};
            u32 attributes = 0;
            u32 file_crc = 0;
            u8 compression = 0;
            u8 quality = 0;
            u16 params = 0;
            std::string name;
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
        ace::main_header main_header_;
        std::vector <ace::file_header> members_;
        std::vector <file_entry> files_;
    };

    ace_archive::ace_archive()
        : pimpl_(std::make_unique<impl>()) {

    }

    ace_archive::~ace_archive() = default;

    result_t<std::unique_ptr<ace_archive>> ace_archive::open(byte_span data) {
        return archive_loader::open<ace_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<ace_archive>> ace_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<ace_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<ace_archive>> ace_archive::open(std::istream& stream) {
        return archive_loader::open<ace_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& ace_archive::files() const {
        return pimpl_->files_;
    }

    result_t <byte_vector> ace_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = pimpl_->members_[entry.folder_index];

        // Check if solid archive - requires sequential decompression
        // For solid archives, we can only extract if this is the first file
        // (or we've extracted all previous files in order)
        if ((pimpl_->main_header_.flags & ace::FLAG_SOLID) && entry.folder_index > 0) {
            // Check if this file depends on previous files (SOLID flag per file)
            if (member.flags & ace::FLAG_SOLID_FILE) {
                return crate::make_unexpected(
                    error{error_code::UnsupportedCompression, "ACE solid archives require sequential decompression"});
            }
        }

        // Check if file is encrypted
        if (member.flags & ace::FLAG_ENCRYPTED) {
            return crate::make_unexpected(error{error_code::UnsupportedCompression, "ACE encrypted files not supported"});
        }

        // Check if file spans volumes
        if (member.flags & (ace::FLAG_CONTINUED_PREV | ace::FLAG_CONTINUED_NEXT)) {
            return crate::make_unexpected(error{error_code::UnsupportedCompression, "ACE multi-volume files not supported"});
        }

        if (entry.folder_offset + member.pack_size > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        byte_span compressed(pimpl_->data_.data() + entry.folder_offset, member.pack_size);
        byte_vector output;

        switch (member.compression) {
            case ace::STORED:
                output.assign(compressed.begin(), compressed.end());
                break;

            case ace::LZ77_V1:
            case ace::LZ77_V2: {
                ace_lz_decompressor decompressor;
                if (member.params > 0) {
                    size_t dic_bits = 10 + member.params;
                    decompressor.set_dictionary_size(size_t{1} << dic_bits);
                }
                memory_input_stream input(compressed);
                vector_output_stream output_stream(member.orig_size);
                auto result = decompressor.decompress_stream(input, output_stream, member.orig_size);
                if (!result) {
                    return crate::make_unexpected(result.error());
                }
                output = output_stream.take();
                break;
            }

            default:
                return crate::make_unexpected(error{error_code::UnsupportedCompression, "Unknown ACE compression method"});
        }

        // Verify ACE CRC-32 (different from standard CRC-32)
        u32 calc_crc = ace::ace_crc32(output);
        if (calc_crc != member.file_crc) {
            return crate::make_unexpected(error{
                error_code::InvalidChecksum,
                "CRC-32 mismatch (expected 0x" + std::to_string(member.file_crc) + ", got 0x" +
                std::to_string(calc_crc) + ", size=" + std::to_string(output.size()) + ")"
            });
        }

        // Report byte-level progress
        if (byte_progress_cb_) {
            byte_progress_cb_(entry, output.size(), output.size());
        }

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

        // The first incomplete or unrecognized trailing block ends the listing.
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        input.skip(pos);
        while (input.remaining() >= 7) {
            const auto crc = input.read<u16>();
            const auto size = input.read<u16>();
            if (size < 3 || size > input.remaining()) break;
            const auto bytes = input.read_span(size);
            if (ace::ace_crc16(bytes) != crc) break;

            bstream::span_reader block(bytes, bstream::endian::little);
            const auto type = block.read<u8>();
            const auto flags = block.read<u16>();
            size_t packed = 0;
            if (type == ace::FILE_HEADER) {
                if (block.remaining() < 28) break;
                ace::file_header member;
                member.flags = flags;
                member.pack_size = block.read<u32>();
                member.orig_size = block.read<u32>();
                member.datetime.time = block.read<u16>();
                member.datetime.date = block.read<u16>();
                member.attributes = block.read<u32>();
                member.file_crc = block.read<u32>();
                member.compression = block.read<u8>();
                member.quality = block.read<u8>();
                member.params = block.read<u16>();
                block.skip(2); // Reserved
                const auto length = block.read<u16>();
                if (length > block.remaining()) break;
                member.name = block.read_fixed_string(length, false);
                packed = member.pack_size;

                file_entry entry;
                entry.name = member.name;
                entry.uncompressed_size = member.orig_size;
                entry.compressed_size = packed;
                entry.datetime = member.datetime;
                entry.folder_index = static_cast<u32>(pimpl_->members_.size());
                entry.folder_offset = input.tell();
                pimpl_->files_.push_back(std::move(entry));
                pimpl_->members_.push_back(std::move(member));
            } else if (type == ace::RECOVERY_RECORD) {
                if (flags & ace::FLAG_ADDSIZE) {
                    if (block.remaining() < 4) break;
                    packed = block.read<u32>();
                }
            } else {
                break;
            }
            if (packed > input.remaining()) break;
            input.skip(packed);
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
        auto& header = pimpl_->main_header_;
        header.crc = input.read<u16>();
        header.size = input.read<u16>();
        auto fields = input.subreader(header.size);
        header.type = fields.read<u8>();
        if (header.type != ace::MAIN_HEADER) {
            return make_unexpected(error{error_code::InvalidSignature, "Expected ACE main header"});
        }
        header.flags = fields.read<u16>();
        fields.skip(sizeof(ace::SIGNATURE));
        header.ver_extract = fields.read<u8>();
        header.ver_created = fields.read<u8>();
        header.host_created = fields.read<u8>();
        header.volume_num = fields.read<u8>();
        header.creation_time = fields.read<u32>();
        if (header.flags & (ace::FLAG_AV_STRING | ace::FLAG_COMMENT)) {
            fields.skip(8); // Reserved before optional strings
            if (header.flags & ace::FLAG_AV_STRING) header.av_string = fields.read_pascal_string();
            if (header.flags & ace::FLAG_COMMENT) header.comment = fields.read_pascal_string<u16>();
        }
        pos = input.tell();
        return {};
    } catch (const bstream::eof_error&) {
        return make_unexpected(error{error_code::TruncatedArchive});
    }
} // namespace crate
