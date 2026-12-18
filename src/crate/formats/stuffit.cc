// StuffIt archive format
// Based on deark by Jason Summers (MIT License)
// Compression algorithms based on XADMaster (LGPL v2.1)

#include <bstream/span_reader.hh>
#include <crate/formats/stuffit.hh>
#include <crate/core/crc.hh>
#include <crate/compression/inflate.hh>
#include <crate/compression/stuffit_rle.hh>
#include <crate/compression/stuffit_huffman.hh>
#include <crate/compression/stuffit_lzw.hh>
#include <crate/compression/stuffit_method13.hh>
#include <crate/compression/stuffit_arsenic.hh>
#include <cstring>
#include <algorithm>
#include <memory>
#include <vector>

namespace crate {
    namespace {
        // Signatures
        constexpr u8 SIG_OLD[] = {'S', 'I', 'T', '!'};
        constexpr u8 SIG_V5[] = {'S', 't', 'u', 'f', 'f', 'I', 't', ' '};

        // Old format member header size
        constexpr size_t OLD_MEMBER_HEADER_SIZE = 112;

        // Maximum nesting level for folders
        constexpr int MAX_NESTING_LEVEL = 32;

        // Mac timestamp epoch: 1904-01-01
        constexpr i64 MAC_EPOCH_OFFSET = 2082844800;

        dos_date_time mac_time_to_dos(u32 mac_time) {
            if (mac_time == 0) return {};

            // Convert Mac time (seconds since 1904) to Unix time
            i64 unix_time = static_cast <i64>(mac_time) - MAC_EPOCH_OFFSET;
            if (unix_time < 0) return {};

            // Convert to DOS date/time (simplified)
            // This is approximate - proper conversion would use gmtime
            dos_date_time dt{};
            // For now, store raw values - proper implementation would convert
            return dt;
        }

    } // anonymous namespace

    // Internal fork data
    struct fork_info {
        stuffit::compression_method method = stuffit::compression_method::none;
        bool is_encrypted = false;
        u32 crc_reported = 0;
        u64 uncompressed_size = 0;
        u64 compressed_size = 0;
        u64 data_offset = 0;
    };

    // Internal member data
    struct member_info {
        std::string name;
        std::string full_path;
        bool is_folder = false;
        bool is_end_marker = false;
        u32 filetype = 0;
        u32 creator = 0;
        u16 finder_flags = 0;
        u32 create_time = 0;
        u32 mod_time = 0;
        fork_info data_fork;
        fork_info rsrc_fork;

        // v5 specific
        u64 v5_next_member_pos = 0;
        u64 v5_first_entry_pos = 0;
        u64 v5_num_files = 0;
    };

    struct stuffit_archive::impl {
        byte_vector stream_data_;
        byte_span data_;
        stuffit::format_version format_ = stuffit::format_version::old_format;
        std::vector <file_entry> entries_;
        std::vector <member_info> members_;

        // Archive header info
        int num_root_members_ = 0;
        u64 archive_size_ = 0;
        u8 version_ = 0;

        // v5 specific
        u64 v5_first_entry_pos_ = 0;

        result_t <void> parse();
        result_t <void> parse_old_format();
        result_t <void> parse_v5_format();

        result_t <void> parse_old_member(u64 pos, u64& bytes_consumed,
                                         std::vector <std::string>& path_stack, int& subdir_level);
        result_t <void> parse_v5_member(u64 pos, std::vector <std::string>& path_stack,
                                        u64& next_pos);

        result_t <byte_vector> decompress_fork(const fork_info& fork);

        void add_entry(const member_info& member);
    };

    result_t <void> stuffit_archive::impl::parse() {
        if (data_.size() < 22) {
            return crate::make_unexpected(error{error_code::CorruptData, "File too small"});
        }

        // Check signature
        if (std::memcmp(data_.data(), SIG_OLD, 4) == 0) {
            format_ = stuffit::format_version::old_format;
            return parse_old_format();
        } else if (data_.size() >= 8 && std::memcmp(data_.data(), SIG_V5, 8) == 0) {
            format_ = stuffit::format_version::v5_format;
            return parse_v5_format();
        }

        return crate::make_unexpected(error{error_code::CorruptData, "Unknown StuffIt format"});
    }

    result_t <void> stuffit_archive::impl::parse_old_format() {
        // Master header: 22 bytes
        // 0-3: signature "SIT!"
        // 4-5: number of members
        // 6-9: archive size
        // 10-13: expected "rLau"
        // 14: version
        // 15-21: reserved

        bstream::span_reader reader(data_, bstream::endian::big);
        reader.skip(4);
        num_root_members_ = reader.read<u16>();
        archive_size_ = reader.read<u32>();
        reader.skip(4);
        version_ = reader.read<u8>();

        u64 pos = 22;
        std::vector <std::string> path_stack;
        int subdir_level = 0;

        while (pos + OLD_MEMBER_HEADER_SIZE <= data_.size()) {
            u64 bytes_consumed = 0;
            auto result = parse_old_member(pos, bytes_consumed, path_stack, subdir_level);
            if (!result) {
                // Stop on error, but don't fail if we got some files
                if (entries_.empty()) {
                    return result;
                }
                break;
            }
            if (bytes_consumed == 0) break;
            pos += bytes_consumed;
        }

        return {};
    }

    result_t <void> stuffit_archive::impl::parse_old_member(u64 pos, u64& bytes_consumed,
                                                            std::vector <std::string>& path_stack,
                                                            int& subdir_level) {
        bytes_consumed = 0;

        if (pos + OLD_MEMBER_HEADER_SIZE > data_.size()) {
            return crate::make_unexpected(error{error_code::InputBufferUnderflow, "Truncated member header"});
        }

        bstream::span_reader header(data_.subspan(static_cast<size_t>(pos), OLD_MEMBER_HEADER_SIZE),
                                    bstream::endian::big);
        member_info member;
        const auto rsrc_cmpr = header.read<u8>();
        const auto data_cmpr = header.read<u8>();

        // Decode compression method (old format uses values 0-15 + encrypted flag)
        auto decode_cmpr = [](u8 value, fork_info& fork) {
            if (value >= 32) {
                // Special values: 32=folder, 33=end of folder
                return;
            }
            if (value & 0x10) {
                fork.is_encrypted = true;
                value &= 0x0F;
            }
            fork.method = static_cast <stuffit::compression_method>(value);
        };

        decode_cmpr(rsrc_cmpr, member.rsrc_fork);
        decode_cmpr(data_cmpr, member.data_fork);

        // Check for folder/end marker
        if (rsrc_cmpr == 32 || data_cmpr == 32) {
            member.is_folder = true;
        } else if (rsrc_cmpr == 33 || data_cmpr == 33) {
            member.is_end_marker = true;
            bytes_consumed = OLD_MEMBER_HEADER_SIZE;
            if (subdir_level > 0) {
                subdir_level--;
                if (!path_stack.empty()) path_stack.pop_back();
            }
            return {};
        }

        const auto length = std::min<u8>(header.read<u8>(), 63);
        member.name = header.read_fixed_string(length, false);
        header.seek(66);
        header >> member.filetype >> member.creator >> member.finder_flags >> member.create_time >> member.mod_time;
        member.rsrc_fork.uncompressed_size = header.read<u32>();
        member.data_fork.uncompressed_size = header.read<u32>();
        member.rsrc_fork.compressed_size = header.read<u32>();
        member.data_fork.compressed_size = header.read<u32>();
        member.rsrc_fork.crc_reported = header.read<u16>();
        member.data_fork.crc_reported = header.read<u16>();

        // Build full path
        path_stack.push_back(member.name);
        member.full_path = "";
        for (size_t i = 0; i < path_stack.size(); i++) {
            if (i > 0) member.full_path += "/";
            member.full_path += path_stack[i];
        }

        bytes_consumed = OLD_MEMBER_HEADER_SIZE;

        // Fork data positions
        u64 data_pos = pos + OLD_MEMBER_HEADER_SIZE;
        member.rsrc_fork.data_offset = data_pos;
        data_pos += member.rsrc_fork.compressed_size;
        member.data_fork.data_offset = data_pos;

        bytes_consumed += member.rsrc_fork.compressed_size + member.data_fork.compressed_size;

        if (member.is_folder) {
            if (subdir_level >= MAX_NESTING_LEVEL) {
                return crate::make_unexpected(error{error_code::CorruptData, "Too many nested folders"});
            }
            subdir_level++;
            // Don't pop path for folders - they stay on stack until end marker
        } else {
            path_stack.pop_back();
        }

        // Store member and create file entry
        members_.push_back(member);
        add_entry(member);

        return {};
    }

    result_t <void> stuffit_archive::impl::parse_v5_format() {
        // v5 archive header starts at offset 0
        // 0-79: text header
        // 80-81: unknown
        // 82: archive version (should be 5)
        // 83: archive flags
        // 84-87: archive size
        // 88-91: unknown
        // 92-93: number of root members
        // 94-97: offset to first root member
        // 98-99: archive CRC

        if (data_.size() < 100) {
            return crate::make_unexpected(error{error_code::CorruptData, "File too small for v5 header"});
        }

        bstream::span_reader reader(data_, bstream::endian::big);
        reader.skip(82);
        version_ = reader.read<u8>();
        reader.skip(1); // Flags
        archive_size_ = reader.read<u32>();
        reader.skip(4);
        num_root_members_ = reader.read<u16>();
        v5_first_entry_pos_ = reader.read<u32>();

        std::vector <std::string> path_stack;
        u64 pos = v5_first_entry_pos_;

        for (int i = 0; i < num_root_members_ && pos != 0; i++) {
            u64 next_pos = 0;
            auto result = parse_v5_member(pos, path_stack, next_pos);
            if (!result) {
                if (entries_.empty()) return result;
                break;
            }
            pos = next_pos;
        }

        return {};
    }

    result_t <void> stuffit_archive::impl::parse_v5_member(u64 pos,
                                                           std::vector <std::string>& path_stack,
                                                           u64& next_pos) try {
        next_pos = 0;

        if (pos == 0 || pos + 48 > data_.size()) {
            return crate::make_unexpected(error{error_code::InputBufferUnderflow, "Invalid member position"});
        }

        bstream::span_reader reader(data_.subspan(static_cast<size_t>(pos)), bstream::endian::big);
        if (reader.read<u32>() != 0xa5a5a5a5) {
            return crate::make_unexpected(error{error_code::CorruptData, "Invalid v5 member magic"});
        }
        const auto version = reader.read<u8>();
        reader.skip(1);
        const auto hdr_size = reader.read<u16>();
        if (hdr_size < 48 || pos + hdr_size > data_.size()) {
            return crate::make_unexpected(error{error_code::CorruptData, "Invalid header size"});
        }

        member_info member;
        auto header = reader.subreader(hdr_size - 8);
        header.skip(1);
        const auto flags = header.read<u8>();
        member.is_folder = (flags & 0x40) != 0;
        const bool is_encrypted = (flags & 0x20) != 0;
        header >> member.create_time >> member.mod_time;
        header.skip(4); // Previous entry
        next_pos = header.read<u32>();
        header.skip(4);
        const auto fnlen = std::min<u16>(header.read<u16>(), 1024);
        header.skip(2);
        const auto data_length = header.read<u32>();
        const auto data_complen = header.read<u32>();
        const auto crc = header.read<u16>();
        header.skip(2);
        if (member.is_folder) {
            member.v5_num_files = header.read<u16>();
            member.v5_first_entry_pos = data_length;
            if (data_length == 0xffffffff) return {};
        } else {
            member.data_fork.uncompressed_size = data_length;
            member.data_fork.compressed_size = data_complen;
            member.data_fork.crc_reported = crc;
            member.data_fork.method = static_cast<stuffit::compression_method>(header.read<u8>());
            member.data_fork.is_encrypted = is_encrypted;
            const auto password_length = header.read<u8>();
            if (is_encrypted && data_length > 0) header.skip(password_length);
        }
        member.name = header.read_fixed_string(fnlen, false);

        if (!member.is_folder) {
            u32 resource_size = 0;
            if (reader.remaining() >= 22) {
                const bool has_resource = (reader.read<u16>() & 1) != 0;
                reader.skip(version == 1 ? 34 : 30); // Finder metadata
                if (has_resource) {
                    reader.skip(4);
                    resource_size = reader.read<u32>();
                    reader.skip(5);
                    const auto password_length = reader.read<u8>();
                    if (is_encrypted) reader.skip(password_length);
                }
            }
            member.data_fork.data_offset = pos + reader.tell() + resource_size;
        }

        // Build path
        path_stack.push_back(member.name);
        member.full_path = "";
        for (size_t i = 0; i < path_stack.size(); i++) {
            if (i > 0) member.full_path += "/";
            member.full_path += path_stack[i];
        }

        members_.push_back(member);
        add_entry(member);

        path_stack.pop_back();

        return {};
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::InputBufferUnderflow, "Truncated v5 member"});
    }

    void stuffit_archive::impl::add_entry(const member_info& member) {
        file_entry entry;
        entry.name = member.full_path;
        entry.is_directory = member.is_folder;
        entry.uncompressed_size = member.data_fork.uncompressed_size;
        entry.compressed_size = member.data_fork.compressed_size;
        entry.datetime = mac_time_to_dos(member.mod_time);
        entry.folder_index = static_cast <u32>(members_.size() - 1);
        entries_.push_back(entry);
    }

    result_t <byte_vector> stuffit_archive::impl::decompress_fork(const fork_info& fork) {
        if (fork.compressed_size == 0) {
            return byte_vector{};
        }

        if (fork.data_offset + fork.compressed_size > data_.size()) {
            return crate::make_unexpected(error{error_code::InputBufferUnderflow, "Fork data out of bounds"});
        }

        if (fork.is_encrypted) {
            return crate::make_unexpected(error{error_code::PasswordRequired, "Encrypted files not supported"});
        }

        byte_span compressed(data_.data() + fork.data_offset, fork.compressed_size);
        byte_vector output(fork.uncompressed_size);

        switch (fork.method) {
            case stuffit::compression_method::none:
                if (fork.compressed_size != fork.uncompressed_size) {
                    return crate::make_unexpected(error{error_code::CorruptData, "Size mismatch for uncompressed"});
                }
                std::memcpy(output.data(), compressed.data(), fork.uncompressed_size);
                break;

            case stuffit::compression_method::rle: {
                stuffit_rle_decompressor decompressor;
                auto result = decompressor.decompress_some(compressed, output, true);
                if (!result) return crate::make_unexpected(result.error());
                if (result->bytes_written != fork.uncompressed_size) {
                    output.resize(result->bytes_written);
                }
                break;
            }

            case stuffit::compression_method::huffman: {
                stuffit_huffman_decompressor decompressor;
                auto result = decompressor.decompress_some(compressed, output, true);
                if (!result) return crate::make_unexpected(result.error());
                if (result->bytes_written != fork.uncompressed_size) {
                    output.resize(result->bytes_written);
                }
                break;
            }

            case stuffit::compression_method::lz_huffman: {
                stuffit_method13_decompressor decompressor;
                auto result = decompressor.decompress_some(compressed, output, true);
                if (!result) return crate::make_unexpected(result.error());
                if (result->bytes_written != fork.uncompressed_size) {
                    output.resize(result->bytes_written);
                }
                break;
            }

            case stuffit::compression_method::arsenic: {
                stuffit_arsenic_decompressor decompressor;
                auto result = decompressor.decompress_some(compressed, output, true);
                if (!result) return crate::make_unexpected(result.error());
                if (result->bytes_written != fork.uncompressed_size) {
                    output.resize(result->bytes_written);
                }
                break;
            }

            case stuffit::compression_method::lzw: {
                stuffit_lzw_decompressor decompressor;
                auto result = decompressor.decompress_some(compressed, output, true);
                if (!result) return crate::make_unexpected(result.error());
                if (result->bytes_written != fork.uncompressed_size) {
                    output.resize(result->bytes_written);
                }
                break;
            }

            case stuffit::compression_method::deflate: {
                // Method 14 in v5 format uses raw Deflate (RFC 1951)
                inflate_decompressor inflater;
                auto result = inflater.decompress(compressed, output);
                if (!result) return crate::make_unexpected(result.error());
                if (*result != fork.uncompressed_size) {
                    output.resize(*result);
                }
                break;
            }

            case stuffit::compression_method::lzah:
            case stuffit::compression_method::fixed_huffman:
            case stuffit::compression_method::mw:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Compression method not yet implemented"
                });

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unknown compression method"
                });
        }

        return output;
    }

    // Public interface

    stuffit_archive::stuffit_archive()
        : pimpl_(std::make_unique <impl>()) {
    }

    stuffit_archive::~stuffit_archive() = default;

    result_t <std::unique_ptr <stuffit_archive>> stuffit_archive::open(byte_span data) {
        auto archive = std::unique_ptr <stuffit_archive>(new stuffit_archive());
        archive->pimpl_->data_ = data;

        auto result = archive->pimpl_->parse();
        if (!result) {
            return crate::make_unexpected(result.error());
        }

        return archive;
    }

    result_t <std::unique_ptr <stuffit_archive>> stuffit_archive::open(std::istream& stream) {
        auto data = read_stream(stream);
        if (!data) return crate::make_unexpected(data.error());
        auto archive = open(*data);
        if (archive) {
            auto& parsed = *(*archive)->pimpl_;
            parsed.stream_data_ = std::move(*data);
            parsed.data_ = parsed.stream_data_;
        }
        return archive;
    }

    const std::vector <file_entry>& stuffit_archive::files() const {
        return pimpl_->entries_;
    }

    result_t <byte_vector> stuffit_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::InvalidParameter, "Invalid entry"});
        }

        const auto& member = pimpl_->members_[entry.folder_index];

        if (member.is_folder) {
            return byte_vector{};
        }

        // Extract data fork (most common use case)
        auto result = pimpl_->decompress_fork(member.data_fork);

        // Report byte-level progress
        if (result.has_value() && byte_progress_cb_) {
            byte_progress_cb_(entry, result->size(), result->size());
        }

        return result;
    }

    stuffit::format_version stuffit_archive::format() const {
        return pimpl_->format_;
    }
} // namespace crate
