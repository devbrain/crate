#include <crate/formats/ace.hh>
#include <cstring>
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

        enum quality : u8 { FASTEST = 0, FAST = 1, NORMAL = 2, GOOD = 3, BEST = 4 };

        // Header flags (common)
        constexpr u16 FLAG_ADDSIZE = 0x0001; // ADDSIZE field present
        constexpr u16 FLAG_COMMENT = 0x0002; // Comment present (main) / passwd (file)

        // Main header flags
        [[maybe_unused]] constexpr u16 FLAG_SFX = 0x0200; // Self-extracting archive
        [[maybe_unused]] constexpr u16 FLAG_MULTIVOLUME = 0x0800; // Multi-volume archive
        constexpr u16 FLAG_AV_STRING = 0x1000; // AV string present
        [[maybe_unused]] constexpr u16 FLAG_RECOVERY = 0x2000; // Recovery record present
        [[maybe_unused]] constexpr u16 FLAG_LOCKED = 0x4000; // Archive is locked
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
            u16 crc = 0;
            u16 size = 0;
            u8 type = 0;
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
        : m_pimpl(std::make_unique<impl>()) {

    }

    ace_archive::~ace_archive() = default;

    result_t <std::unique_ptr <ace_archive>> ace_archive::open(byte_span data) {
        auto archive = std::unique_ptr <ace_archive>(new ace_archive());
        archive->m_pimpl->data_.assign(data.begin(), data.end());

        auto result = archive->parse();
        if (!result)
            return crate::make_unexpected(result.error());

        return archive;
    }

    result_t <std::unique_ptr <ace_archive>> ace_archive::open(const std::filesystem::path& path) {
        auto file = file_input_stream::open(path);
        if (!file)
            return crate::make_unexpected(file.error());

        auto size = file->size();
        if (!size)
            return crate::make_unexpected(size.error());

        byte_vector data(*size);
        auto read = file->read(data);
        if (!read)
            return crate::make_unexpected(read.error());

        return open(data);
    }

    result_t <std::unique_ptr <ace_archive>> ace_archive::open(std::istream& stream) {
        auto data = read_stream(stream);
        if (!data) return crate::make_unexpected(data.error());
        return open(*data);
    }

    const std::vector <file_entry>& ace_archive::files() const {
        return m_pimpl->files_;
    }

    result_t <byte_vector> ace_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= m_pimpl->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = m_pimpl->members_[entry.folder_index];

        // Check if solid archive - requires sequential decompression
        // For solid archives, we can only extract if this is the first file
        // (or we've extracted all previous files in order)
        if ((m_pimpl->main_header_.flags & ace::FLAG_SOLID) && entry.folder_index > 0) {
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

        if (entry.folder_offset + member.pack_size > m_pimpl->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        byte_span compressed(m_pimpl->data_.data() + entry.folder_offset, member.pack_size);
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
                decompressor.set_expected_output_size(member.orig_size);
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

        // Parse file headers
        while (pos < m_pimpl->data_.size()) {
            // Check if we have enough for block header
            if (pos + 7 > m_pimpl->data_.size())
                break;

            u16 crc = read_u16_le(m_pimpl->data_.data() + pos);
            u16 size = read_u16_le(m_pimpl->data_.data() + pos + 2);
            u8 type = m_pimpl->data_[pos + 4];
            u16 flags = read_u16_le(m_pimpl->data_.data() + pos + 5);

            if (size == 0)
                break;

            // Verify CRC of header
            if (pos + 4 + size > m_pimpl->data_.size())
                break;
            byte_span header_data(m_pimpl->data_.data() + pos + 4, size);
            u16 calc_crc = ace::ace_crc16(header_data);
            if (calc_crc != crc) {
                // CRC mismatch, might be end of archive
                break;
            }

            if (type == ace::FILE_HEADER) {
                auto file_result = parse_file_header(pos);
                if (!file_result)
                    break;
            } else if (type == ace::RECOVERY_RECORD) {
                // Skip recovery record
                size_t block_size = 4 + size;
                if (flags & ace::FLAG_ADDSIZE) {
                    if (pos + 7 + 4 > m_pimpl->data_.size())
                        break;
                    u32 addsize = read_u32_le(m_pimpl->data_.data() + pos + 7);
                    block_size += addsize;
                }
                pos += block_size;
            } else {
                break;
            }
        }

        return {};
    }

    size_t ace_archive::find_signature() const {
        for (size_t i = ace::SIG_OFFSET; i + 7 <= m_pimpl->data_.size(); i++) {
            if (std::memcmp(m_pimpl->data_.data() + i, ace::SIGNATURE, 7) == 0) {
                return i;
            }
        }
        return std::string::npos;
    }

    void_result_t ace_archive::parse_main_header(size_t& pos) {
        if (pos + 7 > m_pimpl->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        m_pimpl->main_header_.crc = read_u16_le(m_pimpl->data_.data() + pos);
        m_pimpl->main_header_.size = read_u16_le(m_pimpl->data_.data() + pos + 2);
        m_pimpl->main_header_.type = m_pimpl->data_[pos + 4];
        m_pimpl->main_header_.flags = read_u16_le(m_pimpl->data_.data() + pos + 5);

        if (m_pimpl->main_header_.type != ace::MAIN_HEADER) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Expected ACE main header"});
        }

        size_t header_end = pos + 4 + m_pimpl->main_header_.size;
        if (header_end > m_pimpl->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        // Skip signature (7 bytes)
        size_t field_pos = pos + 7 + 7;

        if (field_pos + 8 > header_end) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        m_pimpl->main_header_.ver_extract = m_pimpl->data_[field_pos++];
        m_pimpl->main_header_.ver_created = m_pimpl->data_[field_pos++];
        m_pimpl->main_header_.host_created = m_pimpl->data_[field_pos++];
        m_pimpl->main_header_.volume_num = m_pimpl->data_[field_pos++];
        m_pimpl->main_header_.creation_time = read_u32_le(m_pimpl->data_.data() + field_pos);
        field_pos += 4;

        // Skip reserved bytes (8 bytes in ACE 2.0)
        field_pos += 8;

        // AV string if present
        if (m_pimpl->main_header_.flags & ace::FLAG_AV_STRING) {
            if (field_pos >= header_end) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            u8 av_len = m_pimpl->data_[field_pos++];
            if (field_pos + av_len > header_end) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            m_pimpl->main_header_.av_string.assign(reinterpret_cast <const char*>(m_pimpl->data_.data() + field_pos), av_len);
            field_pos += av_len;
        }

        // Comment if present
        if (m_pimpl->main_header_.flags & ace::FLAG_COMMENT) {
            if (field_pos + 2 > header_end) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            u16 comment_len = read_u16_le(m_pimpl->data_.data() + field_pos);
            field_pos += 2;
            if (field_pos + comment_len > header_end) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            m_pimpl->main_header_.comment.assign(reinterpret_cast <const char*>(m_pimpl->data_.data() + field_pos), comment_len);
            field_pos += comment_len;
        }

        pos = header_end;
        return {};
    }

    void_result_t ace_archive::parse_file_header(size_t& pos) {
        if (pos + 7 > m_pimpl->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        ace::file_header member;
        member.crc = read_u16_le(m_pimpl->data_.data() + pos);
        member.size = read_u16_le(m_pimpl->data_.data() + pos + 2);
        member.type = m_pimpl->data_[pos + 4];
        member.flags = read_u16_le(m_pimpl->data_.data() + pos + 5);

        size_t header_end = pos + 4 + member.size;
        if (header_end > m_pimpl->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        size_t field_pos = pos + 7;

        if (field_pos + 20 > header_end) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        member.pack_size = read_u32_le(m_pimpl->data_.data() + field_pos);
        field_pos += 4;
        member.orig_size = read_u32_le(m_pimpl->data_.data() + field_pos);
        field_pos += 4;

        u32 ftime = read_u32_le(m_pimpl->data_.data() + field_pos);
        member.datetime.time = static_cast <u16>(ftime & 0xFFFF);
        member.datetime.date = static_cast <u16>((ftime >> 16) & 0xFFFF);
        field_pos += 4;

        member.attributes = read_u32_le(m_pimpl->data_.data() + field_pos);
        field_pos += 4;
        member.file_crc = read_u32_le(m_pimpl->data_.data() + field_pos);
        field_pos += 4;

        if (field_pos + 4 > header_end) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        // TECH info - compression type and quality
        u32 tech = read_u32_le(m_pimpl->data_.data() + field_pos);
        member.compression = static_cast <u8>(tech & 0xFF);
        member.quality = static_cast <u8>((tech >> 8) & 0xFF);
        member.params = static_cast <u16>((tech >> 16) & 0xFFFF);
        field_pos += 4;

        // Reserved (2 bytes)
        field_pos += 2;

        if (field_pos + 2 > header_end) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        // Filename
        u16 fname_len = read_u16_le(m_pimpl->data_.data() + field_pos);
        field_pos += 2;

        if (field_pos + fname_len > header_end) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }

        member.name.assign(reinterpret_cast <const char*>(m_pimpl->data_.data() + field_pos), fname_len);
        field_pos += fname_len;

        // Data follows the header
        size_t data_offset = header_end;

        file_entry entry;
        entry.name = member.name;
        entry.uncompressed_size = member.orig_size;
        entry.compressed_size = member.pack_size;
        entry.datetime = member.datetime;
        entry.folder_index = static_cast <u32>(m_pimpl->members_.size());
        entry.folder_offset = data_offset;

        m_pimpl->files_.push_back(entry);
        m_pimpl->members_.push_back(member);

        pos = header_end + member.pack_size;
        return {};
    }
} // namespace crate
