#include <bstream/span_reader.hh>
#include <crate/formats/chm.hh>
#include <crate/core/archive_input.hh>
#include <crate/compression/lzx.hh>
#include <crate/core/path.hh>
#include <algorithm>
#include <cstring>
#include <unordered_map>

namespace crate {
    namespace chm {
        constexpr u8 ITSF_SIGNATURE[] = {'I', 'T', 'S', 'F'};
        constexpr u8 ITSP_SIGNATURE[] = {'I', 'T', 'S', 'P'};
        constexpr u8 PMGL_SIGNATURE[] = {'P', 'M', 'G', 'L'};
        [[maybe_unused]] constexpr u8 PMGI_SIGNATURE[] = {'P', 'M', 'G', 'I'};

        struct itsf_header {
            u32 version = 0;
            u32 header_len = 0;
            u32 unknown1 = 0;
            u32 timestamp = 0;
            u32 language_id = 0;
            u64 section0_offset = 0;
            u64 section0_length = 0;
            u64 section1_offset = 0;
            u64 section1_length = 0;
        };

        struct itsp_header {
            u32 version = 0;
            u32 header_len = 0;
            u32 unknown1 = 0;
            u32 chunk_size = 0;
            u32 density = 0;
            u32 depth = 0;
            u32 root_chunk = 0;
            u32 first_pmgl = 0;
            u32 last_pmgl = 0;
            u32 unknown2 = 0;
            u32 dir_chunks = 0;
        };

        struct lzxc_header {
            u32 version = 0;
            u32 reset_interval = 0;
            u32 window_size = 0;
            u32 cache_size = 0;
        };
    }

    struct chm_archive::impl {
        byte_vector data_;
        chm::itsf_header itsf_{};
        chm::itsp_header itsp_{};
        chm::lzxc_header lzxc_{};

        // Base offset for section 0 content (comes after section 1)
        u64 content_base_offset_ = 0;

        // Compressed content info
        u64 compressed_offset_ = 0;
        u64 compressed_length_ = 0;
        u64 uncompressed_length_ = 0;
        unsigned lzx_window_bits_ = 15;

        // Reset table for LZX decompression
        std::vector <u64> reset_table_;
        u64 reset_block_size_ = 0;

        // Cached decompressed content (lazily populated)
        byte_vector decompressed_content_;

        std::vector<file_entry> files_;
        // Built after parsing, when the file names and addresses are stable.
        std::unordered_multimap<std::string_view, const file_entry*> by_name_;

        // Internal file entry with additional CHM-specific data
        struct internal_entry {
            std::string name;
            u64 offset = 0;
            u64 length = 0;
            u32 section = 0;
        };

        std::vector <internal_entry> internal_entries_;
    };

    result_t<std::unique_ptr<chm_archive>> chm_archive::open(byte_span data) {
        return archive_loader::open<chm_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<chm_archive>> chm_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<chm_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<chm_archive>> chm_archive::open(std::istream& stream) {
        return archive_loader::open<chm_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& chm_archive::files() const { return pimpl_->files_; }

    void_result_t chm_archive::decompress_content() {
        if (!pimpl_->decompressed_content_.empty()) {
            return {};
        }

        if (pimpl_->compressed_length_ == 0 || pimpl_->uncompressed_length_ == 0) {
            return crate::make_unexpected(error{
                error_code::UnsupportedCompression,
                "CHM missing compression metadata"
            });
        }

        auto dec = lzx_decompressor::create(pimpl_->lzx_window_bits_, lzx_mode::chm);
        if (!dec) {
            return crate::make_unexpected(dec.error());
        }

        size_t comp_total = static_cast<size_t>(pimpl_->compressed_length_);
        size_t uncomp_total = static_cast<size_t>(pimpl_->uncompressed_length_);

        if (pimpl_->compressed_length_ > pimpl_->data_.size() - pimpl_->compressed_offset_) {
            return crate::make_unexpected(error{error_code::TruncatedArchive,
                "Compressed content extends beyond archive data"});
        }

        constexpr size_t MAX_UNCOMPRESSED = 1ULL << 30; // 1 GB
        if (uncomp_total > MAX_UNCOMPRESSED) {
            return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
                "Uncompressed size exceeds maximum allowed"});
        }

        const u8* comp_base = pimpl_->data_.data() + pimpl_->compressed_offset_;
        pimpl_->decompressed_content_.resize(uncomp_total);

        auto& reset_table = pimpl_->reset_table_;

        if (reset_table.empty()) {
            // No reset table — decompress everything in one pass
            (*dec)->set_expected_output_size(uncomp_total);
            auto result = (*dec)->decompress_some(
                byte_span(comp_base, comp_total),
                pimpl_->decompressed_content_,
                true);
            if (!result) {
                pimpl_->decompressed_content_.clear();
                return crate::make_unexpected(result.error());
            }
            return {};
        }

        // LZXC reset_interval: number of 32K frames between decoder resets
        // Version 2: raw value is already in frame units
        // Version 1: raw value is in bytes, divide by 32768
        unsigned reset_interval_frames = pimpl_->lzxc_.reset_interval;
        if (pimpl_->lzxc_.version == 1 && reset_interval_frames >= 32768) {
            reset_interval_frames /= 32768;
        }
        if (reset_interval_frames == 0) reset_interval_frames = 1;

        // Each reset table entry covers one 32K frame.
        // Reset intervals span multiple frames (e.g., 2 entries per reset).
        // Decompress one reset interval at a time.
        size_t output_pos = 0;
        size_t entry_idx = 0;

        while (entry_idx < reset_table.size() && output_pos < uncomp_total) {
            // This reset interval starts at entry_idx and covers reset_interval_frames entries
            size_t interval_start = entry_idx;
            size_t interval_end = std::min(entry_idx + reset_interval_frames, reset_table.size());

            // Compressed data range for this reset interval
            auto comp_start_off = static_cast<size_t>(reset_table[interval_start]);
            auto comp_end_off = (interval_end < reset_table.size())
                ? static_cast<size_t>(reset_table[interval_end])
                : comp_total;

            if (comp_start_off >= comp_total) break;
            if (comp_end_off > comp_total) comp_end_off = comp_total;
            if (comp_end_off <= comp_start_off) break;

            const u8* interval_ptr = comp_base + comp_start_off;
            size_t interval_len = comp_end_off - comp_start_off;

            // Output size: frames * 32768, clamped to remaining
            size_t interval_output = std::min(
                static_cast<size_t>(reset_interval_frames) * 32768,
                uncomp_total - output_pos);

            if (interval_start > 0) {
                (*dec)->reset_at_interval();
            }
            (*dec)->set_expected_output_size(interval_output);

            mutable_byte_span output_span(
                pimpl_->decompressed_content_.data() + output_pos,
                interval_output);

            auto result = (*dec)->decompress_some(
                byte_span(interval_ptr, interval_len),
                output_span,
                true);

            if (!result) {
                pimpl_->decompressed_content_.clear();
                return crate::make_unexpected(result.error());
            }

            output_pos += result->bytes_written;
            entry_idx = interval_end;
        }

        if (output_pos < uncomp_total) {
            pimpl_->decompressed_content_.clear();
            return crate::make_unexpected(error{
                error_code::CorruptData,
                "LZX decompression incomplete: wrote " + std::to_string(output_pos) +
                " of " + std::to_string(uncomp_total) + " bytes"
            });
        }

        return {};
    }

    result_t <byte_vector> chm_archive::extract(const file_entry& entry) {
        auto [first, last] = pimpl_->by_name_.equal_range(entry.name);
        if (first == last) return make_unexpected(error{error_code::FileNotInArchive});

        // Preserve lookup by name for unique entries. Normalization can make
        // two names equal, so disambiguate using the parsed section and range.
        if (std::next(first) != last) {
            first = std::find_if(first, last, [&](const auto& item) {
                const auto& f = *item.second;
                return f.folder_index == entry.folder_index && f.folder_offset == entry.folder_offset &&
                       f.uncompressed_size == entry.uncompressed_size;
            });
            if (first == last) return make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& file = *first->second;
        byte_span content;
        if (file.folder_index == 0) {
            content = byte_span(pimpl_->data_).subspan(pimpl_->content_base_offset_);
        } else {
            auto decoded = decompress_content();
            if (!decoded) return make_unexpected(decoded.error());
            content = pimpl_->decompressed_content_;
        }
        if (file.folder_offset > content.size() ||
            file.uncompressed_size > content.size() - file.folder_offset) {
            return make_unexpected(error{error_code::TruncatedArchive});
        }
        auto bytes = content.subspan(file.folder_offset, file.uncompressed_size);
        byte_vector result(bytes.begin(), bytes.end());
        if (byte_progress_cb_) byte_progress_cb_(entry, result.size(), result.size());
        return result;
    }

    void_result_t chm_archive::extract(const file_entry& entry, const std::filesystem::path& dest) {
        auto data = extract(entry);
        if (!data) return crate::make_unexpected(data.error());

        auto output = file_output_stream::create(dest);
        if (!output) return crate::make_unexpected(output.error());

        return output->write(*data);
    }

    void_result_t chm_archive::extract_all(const std::filesystem::path& dest_dir) {
        return archive::extract_all(dest_dir);
    }

    chm_archive::chm_archive()
        : pimpl_(std::make_unique <impl>()) {
    }

    chm_archive::~chm_archive() = default;

    void_result_t chm_archive::parse() try {
        auto result = parse_itsf_header();
        if (!result) return result;

        result = parse_directory();
        if (!result) return result;

        for (const auto& file : pimpl_->files_) pimpl_->by_name_.emplace(file.name, &file);
        return parse_reset_table();
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }

    void_result_t chm_archive::parse_itsf_header() {
        // Check signature first (only need 4 bytes)
        if (pimpl_->data_.size() < 4 ||
            std::memcmp(pimpl_->data_.data(), chm::ITSF_SIGNATURE, 4) != 0) {
            return crate::make_unexpected(error{
                error_code::InvalidSignature,
                "Not a valid CHM file"
            });
        }

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        auto& header = pimpl_->itsf_;
        reader.skip(4);
        reader >> header.version >> header.header_len >> header.unknown1 >> header.timestamp >> header.language_id;
        reader.skip(32); // GUIDs
        reader >> header.section0_offset >> header.section0_length >> header.section1_offset >> header.section1_length;
        if (header.section1_offset > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }
        // A truncated archive may still contain complete directory pages.
        const auto available = pimpl_->data_.size() - header.section1_offset;
        pimpl_->content_base_offset_ = header.section1_offset + std::min(header.section1_length, available);
        return {};
    }

    result_t <u64> chm_archive::read_encint(byte_span data, size_t& pos) {
        u64 result = 0;
        u8 value = 0;
        do {
            if (pos >= data.size()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            value = data[pos++];
            result = (result << 7) | (value & 0x7F);
        }
        while (value & 0x80);
        return result;
    }

    void_result_t chm_archive::parse_directory() {
        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.seek(static_cast<size_t>(pimpl_->itsf_.section1_offset));
        auto directory = reader.subreader(reader.remaining());
        if (directory.remaining() < 84) {
            return crate::make_unexpected(error{error_code::TruncatedArchive});
        }
        if (std::memcmp(directory.read_span(4).data(), chm::ITSP_SIGNATURE, 4) != 0) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid ITSP header"});
        }
        auto& header = pimpl_->itsp_;
        directory >> header.version >> header.header_len >> header.unknown1 >> header.chunk_size;
        directory >> header.density >> header.depth >> header.root_chunk >> header.first_pmgl;
        directory >> header.last_pmgl >> header.unknown2 >> header.dir_chunks;
        directory.seek(header.header_len);
        // Some producers count only the ITSP header in section1_length.
        const auto declared = pimpl_->itsf_.section1_length;
        const auto available = declared > header.header_len
            ? std::min<u64>(directory.remaining(), declared - header.header_len)
            : directory.remaining();

        for (u32 chunk = header.first_pmgl; chunk <= header.last_pmgl && chunk < header.dir_chunks;) {
            if (header.chunk_size < 22 || chunk >= available / header.chunk_size) {
                if (chunk == header.first_pmgl) return crate::make_unexpected(error{error_code::TruncatedArchive});
                break;
            }
            directory.seek(header.header_len + static_cast<size_t>(chunk) * header.chunk_size);
            auto block = directory.subreader(header.chunk_size);
            if (std::memcmp(block.read_span(4).data(), chm::PMGL_SIGNATURE, 4) == 0) {
                // The PMGL free space includes the quick-reference area and entry count.
                const auto free_space = block.read<u32>();
                block.skip(8);
                const auto next = block.read<i32>();
                // An inconsistent free-space count does not invalidate earlier
                // entries. Still keep the trailing count outside the entry data.
                const auto reserved = free_space >= 2 && free_space <= block.remaining() ? free_space : 2u;
                const auto chunk_data = block.read_span(block.remaining() - reserved);
                // Preserve Crate's listing boundary for names near the end of a
                // page. Encoded fields still have the full, bounded entry area.
                block.seek(header.chunk_size - 2);
                const auto tail = block.read<u16>();
                if (tail > header.chunk_size - 22) break;
                const auto entries_end = std::min<size_t>(chunk_data.size(), header.chunk_size - 22 - tail);
                size_t pos = 0;
                while (pos < entries_end) {
                    // Read entry name
                    auto name_len = read_encint(chunk_data, pos);
                    if (!name_len) return crate::make_unexpected(name_len.error());

                    if (pos > entries_end || *name_len > entries_end - pos) break;

                    std::string name(reinterpret_cast <const char*>(chunk_data.data() + pos),
                                     static_cast <size_t>(*name_len));
                    pos += static_cast <size_t>(*name_len);

                    // Read section
                    auto section = read_encint(chunk_data, pos);
                    if (!section) return crate::make_unexpected(section.error());

                    // Read offset
                    auto offset = read_encint(chunk_data, pos);
                    if (!offset) return crate::make_unexpected(offset.error());

                    // Read length
                    auto length = read_encint(chunk_data, pos);
                    if (!length) return crate::make_unexpected(length.error());

                    impl::internal_entry entry;
                    entry.name = name;
                    entry.section = static_cast <u32>(*section);
                    entry.offset = *offset;
                    entry.length = *length;
                    pimpl_->internal_entries_.push_back(entry);

                    // Also add to public file list (skip meta files and directories)
                    if (entry.length > 0 && !name.empty() &&
                        name[0] == '/' && name.back() != '/') {
                        auto safe_name = sanitize_path(name.substr(1));
                        if (!safe_name.empty()) {
                            file_entry fe;
                            fe.name = std::move(safe_name);
                            fe.uncompressed_size = entry.length;
                            fe.compressed_size = 0;
                            fe.folder_index = entry.section;
                            fe.folder_offset = entry.offset;
                            pimpl_->files_.push_back(std::move(fe));
                        }
                    }
                }

                if (next < 0 || static_cast<u32>(next) <= chunk) break;
                chunk = static_cast<u32>(next);
            } else {
                ++chunk;
            }
        }

        return {};
    }

    void_result_t chm_archive::parse_reset_table() {
        // Find and parse compression metadata from section 0 entries
        for (const auto& entry : pimpl_->internal_entries_) {
            if (entry.section != 0) continue;

            const auto content = byte_span(pimpl_->data_).subspan(static_cast<size_t>(pimpl_->content_base_offset_));
            if (entry.offset > content.size() || entry.length > content.size() - entry.offset) continue;
            bstream::span_reader reader(content.subspan(static_cast<size_t>(entry.offset),
                                                       static_cast<size_t>(entry.length)), bstream::endian::little);

            if (entry.name.find("ControlData") != std::string::npos && entry.length >= 28) {
                if (reader.read<u32>() >= 6 && std::memcmp(reader.read_span(4).data(), "LZXC", 4) == 0) {
                    auto& control = pimpl_->lzxc_;
                    reader >> control.version >> control.reset_interval >> control.window_size >> control.cache_size;

                    // Convert window size to window bits
                    // Version 2: window_size is in 32KB units
                    u32 ws = (pimpl_->lzxc_.version == 2)
                        ? pimpl_->lzxc_.window_size * 0x8000
                        : pimpl_->lzxc_.window_size;
                    for (unsigned i = 15; i <= 21; i++) {
                        if ((1u << i) == ws) {
                            pimpl_->lzx_window_bits_ = i;
                            break;
                        }
                    }
                }
            } else if (entry.name.find("ResetTable") != std::string::npos && entry.length >= 40) {
                reader.skip(4); // Version
                const auto count = reader.read<u32>();
                const auto stride = reader.read<u32>();
                const auto header_len = reader.read<u32>();
                reader >> pimpl_->uncompressed_length_ >> pimpl_->compressed_length_ >> pimpl_->reset_block_size_;

                pimpl_->reset_table_.clear();
                if (stride >= 8 && header_len >= reader.tell() && header_len <= entry.length) {
                    reader.seek(header_len);
                    for (u32 i = 0; i < count && reader.remaining() >= stride; ++i) {
                        pimpl_->reset_table_.push_back(reader.subreader(stride).read<u64>());
                    }
                }
            } else if (entry.name.find("Content") != std::string::npos &&
                       entry.name.find("MSCompressed") != std::string::npos) {
                // Store compressed content location
                pimpl_->compressed_offset_ = pimpl_->content_base_offset_ + entry.offset;
                // Note: Don't overwrite compressed_length_ here - use the value from ResetTable
                // entry.length may be larger (allocated space) vs actual compressed size
            }
        }
        return {};
    }
} // namespace crate::chm
