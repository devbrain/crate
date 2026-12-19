#include <crate/formats/arc.hh>
#include <crate/core/archive_input.hh>
#include <crate/formats/arc_internal.hh>
#include <crate/compression/lzw.hh>
#include <crate/core/crc.hh>
#include <cstring>
#include <array>

namespace crate {

    namespace arc {
        constexpr u8 HEADER_ID = 0x1A; // Header identifier byte
        constexpr size_t MAX_FILENAME_LEN = 13;

        enum method : u8 {
            END_OF_ARCHIVE = 0,
            UNPACKED_OLD = 1,
            UNPACKED = 2,
            PACKED = 3, // RLE90 only
            SQUEEZED = 4, // RLE + Huffman
            CRUNCHED_5 = 5, // LZW (12-bit)
            CRUNCHED_6 = 6, // LZW (12-bit)
            CRUNCHED_7 = 7, // LZW (12-bit)
            CRUNCHED = 8, // LZW (12-bit) + RLE
            SQUASHED = 9, // LZW (13-bit), no RLE
            CRUSHED = 10, // Not supported
            DISTILLED = 11 // Not supported
        };

        struct  member_header {
            u8 method = 0;
            std::string filename;
            u32 compressed_size = 0;
            u32 original_size = 0;
            dos_date_time datetime{};
            u16 crc16 = 0;
        };

        // Squeezed (Huffman) decompression
        inline result_t <byte_vector> unsqueeze(byte_span input) {
            if (input.size() < 2) {
                return crate::make_unexpected(error{error_code::CorruptData, "Squeezed data too short"});
            }

            // Read number of nodes
            u16 num_nodes = read_u16_le(input.data());
            if (num_nodes > 257) {
                return crate::make_unexpected(error{error_code::CorruptData, "Invalid Huffman tree"});
            }

            size_t pos = 2;
            if (pos + num_nodes * 4 > input.size()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }

            // Read Huffman tree (array of node pairs)
            std::vector <std::array <i16, 2>> tree(num_nodes);
            for (u16 i = 0; i < num_nodes; i++) {
                tree[i][0] = static_cast<i16>(read_u16_le(input.data() + pos));
                tree[i][1] = static_cast<i16>(read_u16_le(input.data() + pos + 2));
                pos += 4;
            }

            // Decode using bit-by-bit traversal
            byte_vector output;
            size_t bit_pos = 0;
            const u8* data = input.data() + pos;
            size_t data_len = input.size() - pos;

            constexpr i16 SPEOF = 256;

            while (true) {
                i16 node = 0;
                while (node >= 0) {
                    if (bit_pos / 8 >= data_len) break;
                    u8 value = data[bit_pos / 8];
                    int bit = (value >> (bit_pos % 8)) & 1;
                    bit_pos++;
                    if (node < 0 || static_cast <size_t>(node) >= tree.size()) {
                        return output;
                    }
                    node = tree[static_cast <size_t>(node)][static_cast <size_t>(bit)];
                }

                if (node >= 0) break; // Input exhausted mid-symbol
                if (node == -(SPEOF + 1)) break; // End of file
                if (node < -256) break; // Invalid

                output.push_back(static_cast <u8>(-(node + 1)));
            }

            // Apply RLE decompression
            return unpack_rle(output);
        }

    }

    struct arc_archive::impl {
        byte_vector data_;
        std::vector <arc::member_header> members_;
        std::vector <file_entry> files_;
    };

    result_t<std::unique_ptr<arc_archive>> arc_archive::open(byte_span data) {
        return archive_loader::open<arc_archive>(byte_vector(data.begin(), data.end()));
    }

    result_t<std::unique_ptr<arc_archive>> arc_archive::open(const std::filesystem::path& path) {
        return archive_loader::open<arc_archive>(detail::read_file(path));
    }

    result_t<std::unique_ptr<arc_archive>> arc_archive::open(std::istream& stream) {
        return archive_loader::open<arc_archive>(read_stream(stream));
    }

    const std::vector <file_entry>& arc_archive::files() const { return pimpl_->files_; }

    result_t <byte_vector> arc_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) {
            return crate::make_unexpected(error{error_code::FileNotInArchive});
        }

        const auto& member = pimpl_->members_[entry.folder_index];
        byte_span compressed(pimpl_->data_.data() + entry.folder_offset, member.compressed_size);

        byte_vector output;

        switch (member.method) {
            case arc::UNPACKED_OLD:
            case arc::UNPACKED:
                output.assign(compressed.begin(), compressed.end());
                break;

            case arc::PACKED:
                output = arc::unpack_rle(compressed);
                break;

            case arc::SQUEEZED: {
                auto result = arc::unsqueeze(compressed);
                if (!result) return crate::make_unexpected(result.error());
                output = std::move(*result);
                break;
            }

            case arc::CRUNCHED_5:
            case arc::CRUNCHED_6:
            case arc::CRUNCHED_7:
            case arc::CRUNCHED:
            case arc::SQUASHED: {
                if (!member.original_size) break;
                using format = lzw_decompressor::format;
                lzw_decompressor decomp(member.method == arc::SQUASHED ? format::squashed : format::crunched);
                memory_input_stream input(compressed);
                vector_output_stream output_stream(member.original_size);
                auto result = decomp.decompress_stream(input, output_stream, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                output = output_stream.take();
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unsupported ARC compression method"
                });
        }

        // Verify CRC (using CRC-16-IBM)
        u16 crc = eval_crc16_ibm(output);
        if (crc != member.crc16) {
            return crate::make_unexpected(error{error_code::InvalidChecksum, "CRC-16 mismatch"});
        }

        // Report byte-level progress
        if (byte_progress_cb_) {
            byte_progress_cb_(entry, output.size(), output.size());
        }

        return output;
    }

    // const std::vector <arc::member_header>& arc_archive::members() const { return pimpl_->members_; }

    arc_archive::arc_archive()
        : pimpl_(std::make_unique<impl>()) {}

    arc_archive::~arc_archive() = default;

    void_result_t arc_archive::parse() {
        // ARC header format (28 bytes after ID byte):
        // - compression_method (1 byte)
        // - name (13 bytes, null-terminated)
        // - compressed_size (4 bytes)
        // - date_time (4 bytes)
        // - crc16 (2 bytes)
        // - original_size (4 bytes)
        constexpr size_t HEADER_SIZE = 28;

        size_t pos = 0;

        while (pos + 1 < pimpl_->data_.size()) {
            // Look for header ID
            if (pimpl_->data_[pos] != arc::HEADER_ID) {
                pos++;
                continue;
            }
            pos++; // Skip ID byte

            // Check method byte first (it's always present after ID)
            if (pos >= pimpl_->data_.size()) break;
            u8 method = pimpl_->data_[pos];
            if (method == arc::END_OF_ARCHIVE) break;
            pos++;

            // Now need at least the rest of the header
            if (pos + HEADER_SIZE - 1 > pimpl_->data_.size()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }

            // Read filename (null-terminated, max 13 bytes)
            std::string filename;
            size_t name_start = pos;
            while (pos < pimpl_->data_.size() && pos < name_start + arc::MAX_FILENAME_LEN && pimpl_->data_[pos] != 0) {
                filename += static_cast <char>(pimpl_->data_[pos]);
                pos++;
            }
            pos = name_start + arc::MAX_FILENAME_LEN; // Skip to fixed position

            arc::member_header member;
            member.method = method;
            member.filename = filename;
            member.compressed_size = read_u32_le(pimpl_->data_.data() + pos);
            pos += 4;

            member.datetime.date = read_u16_le(pimpl_->data_.data() + pos);
            member.datetime.time = read_u16_le(pimpl_->data_.data() + pos + 2);
            pos += 4;

            member.crc16 = read_u16_le(pimpl_->data_.data() + pos);
            pos += 2;

            // original_size is always present in the header
            member.original_size = read_u32_le(pimpl_->data_.data() + pos);
            pos += 4;

            file_entry entry;
            entry.name = member.filename;
            entry.uncompressed_size = member.original_size;
            entry.compressed_size = member.compressed_size;
            entry.datetime = member.datetime;
            entry.folder_index = static_cast <u32>(pimpl_->members_.size());
            entry.folder_offset = pos;

            pimpl_->files_.push_back(entry);
            pimpl_->members_.push_back(member);

            pos += member.compressed_size;
        }

        return {};
    }
} // namespace crate::arc
