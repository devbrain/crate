#include <bstream/span_reader.hh>
#include <crate/formats/arj.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/formats/member_table.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/lzh.hh>
#include <crate/core/crc.hh>
#include <crate/core/crc_output_stream.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/path.hh>
#include <algorithm>
#include <cstring>
#include <limits>

namespace crate {

    namespace arj {
        constexpr u8 SIGNATURE[] = {0x60, 0xEA};
        constexpr size_t MIN_HEADER_SIZE = 30;
        constexpr size_t MAX_HEADER_SIZE = 2600;

        // File types
        enum file_type : u8 {
            BINARY = 0,
            TEXT = 1,
            MAIN_HEADER = 2,
            DIRECTORY = 3,
            VOLUME_LABEL = 4,
            CHAPTER_LABEL = 5
        };

        // Compression methods
        enum method : u8 {
            STORED = 0,
            METHOD_1 = 1, // LZH (LH6)
            METHOD_2 = 2, // LZH (LH6)
            METHOD_3 = 3, // LZH (LH6)
            METHOD_4 = 4 // Custom LZ77
        };

        // Host OS
        enum host_os : u8 {
            OS_DOS = 0,
            OS_PRIMOS = 1,
            OS_UNIX = 2,
            OS_AMIGA = 3,
            OS_MACOS = 4,
            OS_OS2 = 5,
            OS_APPLEIIGS = 6,
            OS_ATARIST = 7,
            OS_NEXT = 8,
            OS_VMS = 9,
            OS_WIN95 = 10,
            OS_WIN32 = 11
        };

        // Flags
        enum flags : u8 {
            GARBLED = 0x01,
            ANSIPAGE = 0x02, // or OLD_SECURED for older versions
            VOLUME = 0x04,
            EXTFILE = 0x08, // or ARJPROT for main header
            PATHSYM = 0x10,
            SECURED = 0x40, // main header only
            ALTNAME = 0x80 // main header only
        };

        // What extraction needs; names, times and attributes live only in the listing.
        struct member_header {
            u8 archiver_version = 0;
            u8 min_version = 0;
            u8 flags = 0;
            u8 method = 0;
            u8 file_type = 0;
            u32 compressed_size = 0;
            u32 original_size = 0;
            u32 crc = 0;
            u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.
        };
    }
    namespace {
        // What parse_member returns for the end-of-archive marker.
        constexpr size_t END_OF_ARCHIVE = std::numeric_limits<size_t>::max();

        // Consume a NUL-terminated string without keeping it; a missing terminator throws.
        void skip_cstring(bstream::span_reader& reader) {
            const auto rest = reader.read_span(reader.remaining());
            const auto end = std::find(rest.begin(), rest.end(), u8{0});
            if (end == rest.end()) throw bstream::eof_error("ARJ string without terminator");
            reader.seek(reader.tell() - rest.size() + static_cast<size_t>(end - rest.begin()) + 1);
        }

        error header_crc_error(const std::string& header) {
            return error{error_code::InvalidChecksum, "ARJ " + header + " fails its CRC-32"};
        }

        // The `size` bytes of the basic header that follow its size field, which the reader
        // is at, once the CRC-32 after them matches; the reader moves past the CRC. A header
        // that runs past the archive throws bstream::eof_error.
        result_t<bstream::span_reader> checked_header(bstream::span_reader& reader, size_t size,
                                                       const std::string& header) {
            const auto body = reader.read_span(size);
            if (reader.read<u32>() != eval_crc_32(body)) return make_unexpected(header_crc_error(header));
            return bstream::span_reader(body, bstream::endian::little);
        }

        // Where the data after the extended headers at pos starts, once each one's CRC-32
        // matches. Headers that run past the archive throw bstream::eof_error.
        result_t<size_t> skip_extended_headers(byte_span data, size_t pos) {
            bstream::span_reader reader(data, bstream::endian::little);
            reader.seek(pos);
            for (;;) {
                const size_t at = reader.tell();
                const auto size = reader.read<u16>();
                if (!size) return reader.tell();
                const auto body = reader.read_span(size);
                if (reader.read<u32>() != eval_crc_32(body)) {
                    return make_unexpected(header_crc_error("extended header at offset " + std::to_string(at)));
                }
            }
        }

        // ARJZ (ARJ32 with LH7) writes this minimum version; ARJ 1 wrote the old method 4.
        constexpr u8 ARJZ_MIN_VERSION = 51;
        constexpr u8 OLD_METHOD_4_VERSION = 1;

        // Decodes the member's stored bytes into dest; the bytes written.
        result_t<size_t> decode_member(const arj::member_header& member, byte_span compressed, output_stream& dest) {
            switch (member.method) {
                case arj::STORED: {
                    if (compressed.size() != member.original_size) {
                        return crate::make_unexpected(error{error_code::CorruptData, "Stored data size mismatch"});
                    }
                    auto write = dest.write(compressed);
                    if (!write) return crate::make_unexpected(write.error());
                    return compressed.size();
                }
                case arj::METHOD_1:
                case arj::METHOD_2:
                case arj::METHOD_3: {
                    // LZH (LH6 or LH7) has no end marker: the member's declared size ends it.
                    lzh_decompressor decompressor(member.min_version == ARJZ_MIN_VERSION ? lzh_format::LH7 : lzh_format::LH6);
                    return detail::stream_member(decompressor, compressed, member.original_size, dest, "LZH");
                }
                case arj::METHOD_4: {
                    // Custom LZ77, bounded by the member size; the CRC checks an empty member.
                    if (!member.original_size) return 0;
                    arj_method4_decompressor decompressor(member.archiver_version == OLD_METHOD_4_VERSION);
                    memory_input_stream input(compressed);
                    auto result = decompressor.decompress_stream(input, dest, member.original_size);
                    if (!result) return crate::make_unexpected(result.error());
                    // Its tokens may end with the input, short of the member.
                    if (*result < member.original_size) return crate::make_unexpected(detail::short_member("ARJ method 4"));
                    return *result;
                }
                default:
                    return crate::make_unexpected(error{error_code::UnsupportedCompression, "Unknown ARJ compression method"});
            }
        }
    }

    struct arj_archive::impl {
        byte_vector data_;
        detail::member_table<arj::member_header> members_;
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(arj_archive)

    result_t <byte_vector> arj_archive::extract(const file_entry& entry) {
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

    result_t <size_t> arj_archive::extract_to(const file_entry& entry, output_stream& dest) {
        auto found = pimpl_->members_.lookup(entry);
        if (!found) return crate::make_unexpected(found.error());
        const auto& member = **found;

        if (member.file_type == arj::DIRECTORY) {
            detail::report_member(byte_progress_cb_, entry, 0);
            return 0;
        }

        if (member.flags & arj::GARBLED) {
            return crate::make_unexpected(error{error_code::EncryptionError, "Encrypted ARJ files are not supported"});
        }

        auto compressed = detail::member_payload(pimpl_->data_, member.data_offset, member.compressed_size);
        if (!compressed) return crate::make_unexpected(compressed.error());
        detail::crc_output_stream<crc_32> crc_dest(dest);
        auto written = decode_member(member, *compressed, crc_dest);
        if (!written) return crate::make_unexpected(written.error());

        if (auto sum = detail::check_checksum(crc_dest.crc.finalize(), member.crc, "ARJ CRC-32"); !sum) {
            return crate::make_unexpected(sum.error());
        }

        detail::report_member(byte_progress_cb_, entry, *written);
        return *written;
    }


    void_result_t arj_archive::parse() {
        size_t pos = 0;

        // Find and parse main header
        auto main_result = find_and_parse_main_header(pos);
        if (!main_result) return crate::make_unexpected(main_result.error());
        pos = *main_result;

        // Every member header and the end-of-archive marker must be in the input. As arj
        // does, a cut archive fails, rather than listing the members before the cut; bytes
        // after the marker are ignored.
        for (;;) {
            if (pos + 2 > pimpl_->data_.size()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                    "ARJ archive ends before its end-of-archive marker"});
            }
            auto member_result = parse_member(pos);
            if (!member_result) return crate::make_unexpected(member_result.error());
            if (*member_result == END_OF_ARCHIVE) return {};
            pos = *member_result;
        }
    }

    result_t <size_t> arj_archive::find_and_parse_main_header(size_t pos) try {
        // Check signature
        if (pos + 2 > pimpl_->data_.size() ||
            std::memcmp(pimpl_->data_.data() + pos, arj::SIGNATURE, 2) != 0) {
            return crate::make_unexpected(error{
                error_code::InvalidSignature,
                "Not a valid ARJ file"
            });
        }
        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.seek(pos + 2);
        const auto basic_header_size = reader.read<u16>();

        if (basic_header_size == 0) {
            return crate::make_unexpected(error{
                error_code::InvalidHeader,
                "Invalid main header"
            });
        }

        if (basic_header_size < arj::MIN_HEADER_SIZE ||
            basic_header_size > arj::MAX_HEADER_SIZE) {
            return crate::make_unexpected(error{
                error_code::InvalidHeader,
                "Invalid header size"
            });
        }

        // Nothing in the main header is kept. Its CRC-32 and type must match and the archive
        // name and comment must end inside the header.
        auto checked = checked_header(reader, basic_header_size, "main header");
        if (!checked) return crate::make_unexpected(checked.error());
        auto& header = *checked;
        const auto fixed = header.read<u8>();
        header.skip(5); // Versions, host, flags and security version
        if (header.read<u8>() != arj::MAIN_HEADER) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Expected main header"});
        }
        header.skip(21); // Reserved byte, times, archive size and security fields
        header.seek(fixed);
        skip_cstring(header);
        skip_cstring(header);
        return skip_extended_headers(pimpl_->data_, reader.tell());
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "ARJ main header is cut short"});
    }

    result_t <size_t> arj_archive::parse_member(size_t pos) try {
        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        reader.seek(pos);
        if (std::memcmp(reader.read_span(2).data(), arj::SIGNATURE, 2) != 0) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Invalid member signature"});
        }
        const auto size = reader.read<u16>();
        if (!size) return END_OF_ARCHIVE;

        auto checked = checked_header(reader, size, "member header at offset " + std::to_string(pos));
        if (!checked) return crate::make_unexpected(checked.error());
        auto& header = *checked;
        arj::member_header member;
        file_entry entry;
        u8 host_os = 0;
        u16 file_mode = 0;
        const auto fixed = header.read<u8>();
        header >> member.archiver_version >> member.min_version >> host_os >> member.flags
               >> member.method >> member.file_type;
        header.skip(1);
        const auto stamp = header.read<u32>();
        header >> member.compressed_size >> member.original_size >> member.crc;
        header.skip(2); // Filespec position
        header >> file_mode;
        header.skip(2); // First and last chapter
        header.seek(fixed);
        // Sanitize filename (convert backslashes, remove path traversal)
        entry.name = sanitize_path(header.read_cstring());
        skip_cstring(header); // The comment is not exposed but must end inside the header.
        const auto extended = skip_extended_headers(pimpl_->data_, reader.tell());
        if (!extended) return crate::make_unexpected(extended.error());
        const auto data_pos = *extended;

        entry.uncompressed_size = member.original_size;
        entry.compressed_size = member.compressed_size;
        entry.is_directory = member.file_type == arj::DIRECTORY;
        entry.is_encrypted = (member.flags & arj::GARBLED) != 0;
        // As in arj, Unix and NeXT hosts store a Unix time, the others a DOS stamp with
        // the time in the low word.
        if (host_os == arj::OS_UNIX || host_os == arj::OS_NEXT) {
            entry.datetime = detail::unix_to_dos_datetime(stamp);
        } else {
            entry.datetime.time = static_cast<u16>(stamp);
            entry.datetime.date = static_cast<u16>(stamp >> 16);
        }
        member.data_offset = data_pos;
        entry.folder_offset = data_pos;

        // Other hosts store their own file mode.
        if (host_os == arj::OS_DOS || host_os == arj::OS_OS2 || host_os == arj::OS_WIN95 || host_os == arj::OS_WIN32) {
            entry.attribs = detail::dos_attributes(file_mode);
        }

        pimpl_->members_.add(member, std::move(entry));

        if (member.compressed_size > pimpl_->data_.size() - data_pos) {
            return crate::make_unexpected(error{error_code::TruncatedArchive,
                "ARJ member data at offset " + std::to_string(data_pos) + " runs past the end of the input"});
        }
        return data_pos + member.compressed_size;
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive,
                                            "ARJ member header at offset " + std::to_string(pos) + " is cut short"});
    }

} // namespace crate
