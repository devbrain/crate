#include <crate/formats/arc.hh>
#include <bstream/span_reader.hh>
#include <crate/core/archive_input.hh>
#include <crate/formats/member_table.hh>
#include <crate/core/path.hh>
#include <crate/formats/arc_internal.hh>
#include <crate/compression/lzw.hh>
#include <crate/core/crc.hh>
#include <crate/core/growing_output.hh>
#include <array>

namespace crate {

    namespace arc {
        constexpr u8 HEADER_ID = 0x1A; // Header identifier byte
        constexpr size_t MAX_FILENAME_LEN = 13;
        // A header's fields after its method byte: the name, sizes, stamp and CRC-16, with
        // the original size last, which method 1 leaves out.
        constexpr size_t HEADER_FIELDS = MAX_FILENAME_LEN + 14;
        constexpr size_t OLD_HEADER_FIELDS = HEADER_FIELDS - 4;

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

        // What extraction needs; the name and timestamp live only in the listing.
        struct member_header {
            u8 method = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            u16 crc16 = 0;
            u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.
        };

        // Squeezed: Huffman codes for RLE90 bytes. Output stops at `limit` bytes.
        inline result_t <byte_vector> unsqueeze(byte_span input, size_t limit) {
            // The node count and table are part of the stream, so data that ends in them is
            // cut short like codes that end before the end symbol.
            if (input.size() < 2) {
                return crate::make_unexpected(error{error_code::InputBufferUnderflow,
                                                    "ARC: squeezed data ends before its node count"});
            }

            // The node count, then each node's two children.
            bstream::span_reader reader(input, bstream::endian::little);
            const auto num_nodes = reader.read<u16>();
            if (num_nodes > 257) {
                return crate::make_unexpected(error{error_code::CorruptData, "Invalid Huffman tree"});
            }
            if (reader.remaining() < num_nodes * size_t{4}) {
                return crate::make_unexpected(error{error_code::InputBufferUnderflow,
                                                    "ARC: squeezed data ends inside its node table"});
            }
            std::vector <std::array <i16, 2>> tree(num_nodes);
            for (auto& node : tree) node = {reader.read<i16>(), reader.read<i16>()};

            // Decode using bit-by-bit traversal
            byte_vector output;
            // As in SQ, a tree without nodes holds only the end symbol.
            if (num_nodes == 0) return output;
            const auto codes = reader.read_span(reader.remaining());
            const u8* data = codes.data();
            const size_t bits = codes.size() * 8;
            size_t bit_pos = 0;
            rle90 rle;

            constexpr i16 SPEOF = 256;

            while (output.size() < limit) {
                i16 node = 0;
                while (node >= 0) {
                    if (bit_pos == bits) {
                        return crate::make_unexpected(error{error_code::InputBufferUnderflow,
                                                            "ARC: squeezed data ends before its end symbol"});
                    }
                    const int bit = (data[bit_pos / 8] >> (bit_pos % 8)) & 1;
                    bit_pos++;
                    node = tree[static_cast <size_t>(node)][static_cast <size_t>(bit)];
                    if (node >= num_nodes || node < -(SPEOF + 1)) {
                        return crate::make_unexpected(error{error_code::CorruptData, "Invalid Huffman tree node"});
                    }
                }

                if (node == -(SPEOF + 1)) break; // End of file
                append_rle(rle, static_cast <u8>(-(node + 1)), output, limit);
            }
            return output;
        }

    }

    struct arc_archive::impl {
        byte_vector data_;
        detail::member_table<arc::member_header> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(arc_archive)

    result_t <byte_vector> arc_archive::extract(const file_entry& entry) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;
        // The listing keeps a last member whose data the archive cuts short.
        auto compressed = detail::member_payload(pimpl_->data_, member.data_offset, member.compressed_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        if (auto size = detail::check_member_size(member.original_size); !size) {
            return crate::make_unexpected(size.error());
        }

        byte_vector output;

        switch (member.method) {
            case arc::UNPACKED_OLD:
            case arc::UNPACKED: {
                auto stored = detail::copy_stored(*compressed, member.original_size, "ARC");
                if (!stored) return crate::make_unexpected(stored.error());
                output = std::move(*stored);
                break;
            }

            // Output stops at the declared size; the CRC judges what was decoded.
            case arc::PACKED:
                output = arc::unpack_rle(*compressed, member.original_size);
                break;

            case arc::SQUEEZED: {
                auto result = arc::unsqueeze(*compressed, member.original_size);
                if (!result) return crate::make_unexpected(result.error());
                output = std::move(*result);
                break;
            }

            case arc::CRUNCHED_5:
            case arc::CRUNCHED_6:
            case arc::CRUNCHED_7:
            case arc::CRUNCHED:
            case arc::SQUASHED: {
                using format = lzw_decompressor::format;
                lzw_decompressor decomp(member.method == arc::SQUASHED ? format::squashed : format::crunched);
                // Output may end before the declared size; the CRC covers what was decoded.
                auto result = detail::decode_member(decomp, *compressed, member.original_size,
                                                    detail::member_end::must_finish, output);
                if (!result) return crate::make_unexpected(result.error());
                break;
            }

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unsupported ARC compression method"
                });
        }

        if (auto sum = detail::check_checksum(eval_crc16_ibm(output), member.crc16, "ARC CRC-16"); !sum) {
            return crate::make_unexpected(sum.error());
        }
        detail::report_member(byte_progress_cb_, entry, output.size());
        return output;
    }

    void_result_t arc_archive::parse() try {
        bstream::span_reader input(pimpl_->data_, bstream::endian::little);
        // Bytes before a header's ID byte are skipped, as long as an ID and a method fit;
        // input without any is not an ARC archive.
        bool headed = false;
        while (input.remaining() > 1) {
            if (input.read<u8>() != arc::HEADER_ID) continue;
            headed = true;
            const auto method = input.read<u8>();
            if (method == arc::END_OF_ARCHIVE) break;
            auto header = input.subreader(method == arc::UNPACKED_OLD ? arc::OLD_HEADER_FIELDS : arc::HEADER_FIELDS);

            // The name field holds up to 13 bytes, NUL-terminated when shorter.
            file_entry entry;
            entry.name = sanitize_path(header.read_fixed_string(arc::MAX_FILENAME_LEN));
            arc::member_header member;
            member.method = method;
            header >> member.compressed_size >> entry.datetime.date >> entry.datetime.time >> member.crc16;
            // Method 1 stores the member as is and has no original_size field.
            member.original_size = method == arc::UNPACKED_OLD ? member.compressed_size : header.read<u32>();

            entry.uncompressed_size = member.original_size;
            entry.compressed_size = member.compressed_size;
            member.data_offset = input.tell();
            entry.folder_offset = member.data_offset;
            pimpl_->members_.add(member, std::move(entry));

            // A member whose data runs past the end stays listed for extract() to report.
            if (member.compressed_size > input.remaining()) break;
            input.skip(member.compressed_size);
        }

        if (!headed) {
            // The ID byte alone starts an archive that ends there.
            if (pimpl_->data_.size() == 1 && pimpl_->data_[0] == arc::HEADER_ID) {
                return crate::make_unexpected(error{error_code::TruncatedArchive, "ARC archive ends after its first ID byte"});
            }
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not an ARC archive: no header found"});
        }
        return {};
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "ARC member header is cut short"});
    }
} // namespace crate
