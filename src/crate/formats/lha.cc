#include <crate/formats/lha.hh>
#include <bstream/span_reader.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/compression/lha_lh1.hh>
#include <crate/compression/lha_new.hh>
#include <crate/compression/lzss.hh>
#include <crate/core/crc.hh>
#include <crate/core/bit_reader.hh>
#include <crate/core/decode_cursor.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <utility>
#include <vector>

namespace crate {

namespace lha {
    // Compression method identifiers
    constexpr char METHOD_LH0[] = "-lh0-";  // Stored (no compression)
    constexpr char METHOD_LH1[] = "-lh1-";  // LZ77 + Huffman (4KB window)
    constexpr char METHOD_LH4[] = "-lh4-";  // LZ77 + Huffman (4KB window, newer)
    constexpr char METHOD_LH5[] = "-lh5-";  // LZ77 + Huffman (8KB window)
    constexpr char METHOD_LH6[] = "-lh6-";  // LZ77 + Huffman (32KB window)
    constexpr char METHOD_LH7[] = "-lh7-";  // LZ77 + Huffman (64KB window)
    constexpr char METHOD_LHD[] = "-lhd-";  // Directory
    constexpr char METHOD_LZS[] = "-lzs-";  // LArc (2KB window)
    constexpr char METHOD_LZ4[] = "-lz4-";  // LArc stored
    constexpr char METHOD_LZ5[] = "-lz5-";  // LArc (4KB window)
    constexpr char METHOD_PM0[] = "-pm0-";  // PMarc stored

    // What extraction needs; the member table keeps only this part of a parsed header.
    struct member_header {
        u8 header_level = 0;
        char method[6] = {0};
        u64 compressed_size = 0;
        u64 original_size = 0;
        u16 crc = 0;
        u8 os_type = 0;
        u64 data_offset = 0; // Where the stored bytes start; the caller's entry does not decide.

        [[nodiscard]] bool is_directory() const {
            return std::memcmp(method, METHOD_LHD, 5) == 0;
        }
    };

    // A parsed header: the name, stamp and attributes go only into the listing.
    struct file_header : member_header {
        u16 attribute = 0;      // MS-DOS attributes, or an Amiga host's protection bits
        u32 stamp = 0;          // A DOS stamp with the time in the low word, or a Unix time
        bool unix_time = false; // Whether stamp is a Unix time
        std::string path;
        std::string filename;

        [[nodiscard]] std::string full_path() const {
            if (path.empty()) return filename;
            return path + filename;
        }

        [[nodiscard]] file_attributes attributes() const {
            if (os_type == 'A') return {};
            return detail::dos_attributes(attribute);
        }

        [[nodiscard]] dos_date_time datetime() const {
            if (unix_time) return detail::unix_to_dos_datetime(stamp);
            return {static_cast<u16>(stamp >> 16), static_cast<u16>(stamp)};
        }
    };

    // Huffman tree for LHA decompression
    template<size_t MaxCodes>
    class huffman_tree {
    public:
        static constexpr u16 LEAF = 0x8000;

        void init() {
            std::fill(tree_.begin(), tree_.end(), LEAF);
        }

        void set_single(u16 code) {
            tree_[0] = code | LEAF;
        }

        bool build(const u8* lengths, size_t num_codes) {
            if (num_codes > MaxCodes) return false;

            init();

            // Find max length
            u8 max_len = 0;
            for (size_t i = 0; i < num_codes; i++) {
                if (lengths[i] > max_len) max_len = lengths[i];
            }

            if (max_len == 0) return true;

            // Build tree level by level
            size_t next_entry = 0;
            size_t allocated = 1;

            for (u8 len = 1; len <= max_len; len++) {
                // Expand queue - allocate children for pending nodes
                size_t end_offset = allocated;
                while (next_entry < end_offset) {
                    if (allocated + 2 > tree_.size()) return false;
                    tree_[next_entry] = static_cast<u16>(allocated);
                    allocated += 2;
                    next_entry++;
                }

                // Add codes with this length
                for (size_t i = 0; i < num_codes; i++) {
                    if (lengths[i] == len) {
                        if (next_entry >= allocated) return false;
                        tree_[next_entry++] = static_cast<u16>(i) | LEAF;
                    }
                }
            }

            return true;
        }

        int read(bit_reader& reader) const {
            u16 code = tree_[0];

            while ((code & LEAF) == 0) {
                int bit = reader.read_bit();
                if (bit < 0) return -1;
                code = tree_[static_cast <size_t>(code) + static_cast <size_t>(bit)];
            }

            return code & ~LEAF;
        }

    private:
        std::array<u16, MaxCodes * 2> tree_;
    };

    // LZS decoder (LArc, 2KB window)
    class lzs_decoder {
    public:
        static constexpr size_t RING_SIZE = 2048;
        static constexpr size_t OFFSET_MASK = RING_SIZE - 1;
        static constexpr size_t START_OFFSET = 17;
        static constexpr size_t THRESHOLD = 2;

        // The stream has no end mark, so one that runs out before the declared size is
        // cut short.
        static result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;

            std::array<u8, RING_SIZE> ringbuf{};
            std::fill(ringbuf.begin(), ringbuf.end(), ' ');
            size_t ringbuf_pos = RING_SIZE - START_OFFSET;

            while (output.size() < output_size) {
                int bit = reader.read_bit();
                if (bit < 0) return crate::make_unexpected(detail::unexpected_end("LArc LZS"));

                if (bit == 1) {
                    // Literal byte
                    int value = reader.read_bits(8);
                    if (value < 0) return crate::make_unexpected(detail::unexpected_end("LArc LZS"));

                    output.push_back(static_cast<u8>(value));
                    ringbuf[ringbuf_pos] = static_cast<u8>(value);
                    ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                } else {
                    // Copy from history - pos is absolute position
                    int pos = reader.read_bits(11);
                    if (pos < 0) return crate::make_unexpected(detail::unexpected_end("LArc LZS"));

                    int length = reader.read_bits(4);
                    if (length < 0) return crate::make_unexpected(detail::unexpected_end("LArc LZS"));
                    size_t length_value = static_cast <size_t>(length) + THRESHOLD;

                    size_t pos_value = static_cast <size_t>(pos);
                    for (size_t i = 0; i < length_value && output.size() < output_size; i++) {
                        u8 value = ringbuf[(pos_value + i) & OFFSET_MASK];
                        output.push_back(value);
                        ringbuf[ringbuf_pos] = value;
                        ringbuf_pos = (ringbuf_pos + 1) & OFFSET_MASK;
                    }
                }
            }

            return output;
        }
    };

    // LK7 decoder (LHark's -lh7- variant)
    // Uses different offset encoding and copy count decoding
    class lk7_decoder {
    public:
        static constexpr size_t RING_SIZE = 1 << 16;  // 64KB
        static constexpr size_t NUM_CODES = 289;
        static constexpr size_t MAX_TEMP_CODES = 31;
        static constexpr size_t MAX_OFFSET_CODES = 63;  // 6 bits
        static constexpr size_t COPY_THRESHOLD = 3;

        lk7_decoder() { reset(); }

        void reset() {
            std::fill(ringbuf_.begin(), ringbuf_.end(), ' ');
            ringbuf_pos_ = 0;
            block_remaining_ = 0;
        }

        result_t<byte_vector> decompress(byte_span input, size_t output_size) {
            bit_reader reader(input);
            byte_vector output;

            while (output.size() < output_size) {
                // Start new block if needed
                while (block_remaining_ == 0) {
                    if (!start_new_block(reader)) {
                        if (output.size() >= output_size) break;
                        return crate::make_unexpected(failure(reader, "Failed to read LK7 block"));
                    }
                }

                if (block_remaining_ == 0) break;
                block_remaining_--;

                // Read code
                int code = code_tree_.read(reader);
                if (code < 0) {
                    return crate::make_unexpected(failure(reader, "Failed to read LK7 code"));
                }

                if (code < 256) {
                    // Literal byte
                    output_byte(output, static_cast<u8>(code));
                } else {
                    // Copy from history - LHark uses different copy count encoding
                    int copy_count = decode_copy_count(reader, code);
                    if (copy_count < 0) {
                        return crate::make_unexpected(failure(reader, "Failed to decode LK7 copy count"));
                    }

                    int offset = read_offset(reader);
                    if (offset < 0) {
                        return crate::make_unexpected(failure(reader, "Failed to read LK7 offset"));
                    }

                    // Validate offset is within ring buffer bounds
                    if (static_cast<size_t>(offset) >= RING_SIZE) {
                        return crate::make_unexpected(error{error_code::CorruptData, "LK7 offset exceeds ring buffer size"});
                    }

                    size_t start = (ringbuf_pos_ + RING_SIZE - static_cast <size_t>(offset) - 1) % RING_SIZE;
                    for (size_t i = 0; i < static_cast <size_t>(copy_count) &&
                                       output.size() < output_size; i++) {
                        output_byte(output, ringbuf_[(start + i) % RING_SIZE]);
                    }
                }
            }

            return output;
        }

    private:
        // A field that could not be read means the input ran out; anything else, such as
        // a tree that cannot be built, is corrupt.
        static error failure(const bit_reader& reader, const char* message) {
            if (reader.exhausted()) return detail::unexpected_end("LHark");
            return error{error_code::CorruptData, message};
        }

        void output_byte(byte_vector& output, u8 value) {
            output.push_back(value);
            ringbuf_[ringbuf_pos_] = value;
            ringbuf_pos_ = (ringbuf_pos_ + 1) % RING_SIZE;
        }

        // LHark-specific copy count decoding
        static int decode_copy_count(bit_reader& reader, int code) {
            if (code < 264) {
                return code - 256 + static_cast <int>(COPY_THRESHOLD);
            } else if (code < 288) {
                int num_low_bits = (code - 260) / 4;
                int low_bits = reader.read_bits(static_cast <unsigned>(num_low_bits));
                if (low_bits < 0) return -1;
                return ((4 + (code % 4)) << num_low_bits) + low_bits + 3;
            } else {
                return 514;
            }
        }

        bool start_new_block(bit_reader& reader) {
            int len = reader.read_bits(16);
            if (len < 0) return false;

            block_remaining_ = static_cast<size_t>(len);

            if (!read_length_table(reader, temp_tree_, 5, 2)) return false;
            if (!read_code_table(reader)) return false;
            if (!read_length_table(reader, offset_tree_, 6, -1)) return false;

            return true;
        }

        static int read_length_value(bit_reader& reader) {
            int len = reader.read_bits(3);
            if (len < 0) return -1;

            if (len == 7) {
                for (;;) {
                    int bit = reader.read_bit();
                    if (bit < 0) return -1;
                    if (bit == 0) break;
                    len++;
                }
            }
            return len;
        }

        // Reads a tree's code lengths after an n-bit count. A count of 0 is followed by
        // the single code. The temporary table has a 2-bit count of zero lengths after
        // its third; skip_at gives that index, or -1.
        template<size_t MaxCodes>
        static bool read_length_table(bit_reader& reader, huffman_tree<MaxCodes>& tree, unsigned count_bits,
                                      int skip_at) {
            int n = reader.read_bits(count_bits);
            if (n < 0) return false;

            if (n == 0) {
                int code = reader.read_bits(count_bits);
                if (code < 0) return false;
                tree.set_single(static_cast<u16>(code));
                return true;
            }

            if (static_cast<size_t>(n) > MaxCodes) n = MaxCodes;

            u8 lengths[MaxCodes] = {0};
            for (int i = 0; i < n; i++) {
                int len = read_length_value(reader);
                if (len < 0) return false;
                lengths[i] = static_cast<u8>(len);

                if (i == skip_at) {
                    int skip = reader.read_bits(2);
                    if (skip < 0) return false;
                    for (int j = 0; j < skip && i + 1 < n; j++) {
                        i++;
                        lengths[i] = 0;
                    }
                }
            }

            return tree.build(lengths, static_cast <size_t>(n));
        }

        bool read_code_table(bit_reader& reader) {
            int n = reader.read_bits(9);
            if (n < 0) return false;

            if (n == 0) {
                int code = reader.read_bits(9);
                if (code < 0) return false;
                code_tree_.set_single(static_cast<u16>(code));
                return true;
            }

            if (static_cast<size_t>(n) > NUM_CODES) n = NUM_CODES;

            u8 lengths[NUM_CODES] = {0};
            int i = 0;

            while (i < n) {
                int code = temp_tree_.read(reader);
                if (code < 0) return false;

                if (code <= 2) {
                    int skip_count;
                    if (code == 0) {
                        skip_count = 1;
                    } else if (code == 1) {
                        int extra = reader.read_bits(4);
                        if (extra < 0) return false;
                        skip_count = extra + 3;
                    } else {
                        int extra = reader.read_bits(9);
                        if (extra < 0) return false;
                        skip_count = extra + 20;
                    }

                    for (int j = 0; j < skip_count && i < n; j++) {
                        lengths[i++] = 0;
                    }
                } else {
                    lengths[i++] = static_cast<u8>(code - 2);
                }
            }

            return code_tree_.build(lengths, static_cast <size_t>(n));
        }

        // LHark-specific offset decoding
        int read_offset(bit_reader& reader) const {
            int bits = offset_tree_.read(reader);
            if (bits < 0) return -1;

            if (bits < 4) return bits;

            // LHark offset expansion
            int num_low_bits = (bits - 2) / 2;
            int low_bits = reader.read_bits(static_cast <unsigned>(num_low_bits));
            if (low_bits < 0) return -1;

            return ((2 + (bits % 2)) << num_low_bits) + low_bits;
        }

        std::array<u8, RING_SIZE> ringbuf_{};
        size_t ringbuf_pos_ = 0;
        size_t block_remaining_ = 0;

        huffman_tree<MAX_TEMP_CODES> temp_tree_;
        huffman_tree<NUM_CODES> code_tree_;
        huffman_tree<MAX_OFFSET_CODES> offset_tree_;
    };

}  // namespace lha

namespace {
    // How far in a first header may start behind a self-extracting stub. lhasa 0.4.0 looks
    // 65,543 bytes in; the lhasa test suite lists ExpLZH's Unicode stub, whose archive starts
    // 66,532 bytes in, so later versions look further.
    constexpr size_t MAX_STUB_SIZE = size_t{128} << 10;

    // Whether a header could start at `pos`: it holds one of the methods lhasa looks for,
    // "-lh?-", "-lz?-" or "-pm?-", 2 bytes in. PMarc's self-extracting stub starts with a
    // "-pms-" header that is not a member, and lhasa passes over it.
    bool method_at(byte_span data, size_t pos) {
        if (data.size() < pos + 7) return false;
        const auto m = data.subspan(pos + 2, 5);
        if (m[0] != '-' || m[4] != '-') return false;
        if (m[1] == 'p') return m[2] == 'm' && m[3] != 's';
        return m[1] == 'l' && (m[2] == 'h' || m[2] == 'z');
    }

    // Whether the bytes at `pos` frame a method, "-xxx-", 2 bytes in.
    bool method_frame(byte_span data, size_t pos) {
        return data.size() >= pos + 7 && data[pos + 2] == '-' && data[pos + 6] == '-';
    }

    // Whether a zero byte at `pos` is the end of the archive: it is not when it starts a
    // level 2 header, whose 16-bit length is then a multiple of 256, which lhasa reads.
    bool ends_archive(byte_span data, size_t pos) {
        if (data[pos] != 0) return false;
        if (data.size() < pos + 22) return true;
        return data[pos + 20] != 2 || data[pos + 2] != '-' || data[pos + 6] != '-';
    }
}

struct lha_archive::impl {
    byte_vector data_;
    detail::member_table<lha::member_header> members_;

    result_t<std::pair<lha::file_header, size_t>> parse_header(size_t pos);
};

namespace {
    // Where the bytes at `pos`, read as a header of level 0 to 3, end, whatever their
    // method and checksum say.
    std::optional<u64> header_end(byte_span data, size_t pos) {
        const auto bytes = data.subspan(pos);
        if (bytes.size() < 22 || bytes[20] > 3 || (bytes[20] == 3 && bytes.size() < 28)) return std::nullopt;
        bstream::span_reader fields(bytes, bstream::endian::little);
        if (bytes[20] < 2) return pos + u64{bytes[0]} + 2;
        if (bytes[20] == 2) return pos + fields.read<u16>() + (bytes[23] == 'K' ? 2u : 0u);
        fields.seek(24);
        return pos + fields.read<u32>();
    }

    // Where those bytes place the next header: behind the member's data.
    std::optional<u64> declared_end(byte_span data, size_t pos) {
        const auto end = header_end(data, pos);
        if (!end) return std::nullopt;
        bstream::span_reader fields(data.subspan(pos), bstream::endian::little);
        fields.seek(7);
        return *end + fields.read<u32>();
    }

    // How the headers from a position read on.
    struct header_run {
        size_t headers = 0;    // the headers read whole
        bool to_end = false;   // they end with the input, or with an end marker that is its last byte
        bool at_zero = false;  // they end at a zero byte, an end marker
        bool joined = false;   // they reach a header an earlier run read, and so fail as it did
        std::optional<error> cut;  // a header or a member's data runs past the end of the input
    };

    // Reads the headers from `pos` on with `parse`, marking in `read` where each starts.
    template<class Parse>
    header_run read_run(byte_span data, size_t pos, Parse& parse, std::vector<bool>& read) {
        header_run run;
        while (pos < data.size()) {
            if (read[pos]) {
                run.joined = true;
                return run;
            }
            auto header = parse(pos);
            if (!header) {
                // A first header that does not read is cut only when the input ends inside
                // its own bytes: past them, its packed size is as likely chance as a cut.
                const auto end = run.headers ? declared_end(data, pos) : header_end(data, pos);
                if (header.error().code() == error_code::TruncatedArchive && (!end || *end > data.size())) {
                    run.cut = header.error();
                }
                break;
            }
            read[pos] = true;
            ++run.headers;
            pos = header->second;
        }
        if (pos > data.size()) {
            run.cut = error{error_code::TruncatedArchive,
                            "LHA archive behind a self-extracting stub runs past the end of the input"};
        }
        run.to_end = pos == data.size() || (pos + 1 == data.size() && data[pos] == 0);
        run.at_zero = pos < data.size() && ends_archive(data, pos);
        return run;
    }

    // Where the first header is: at the start, whose errors then stand, or behind a
    // self-extracting stub. There, as lhasa lists the stubs of its test suite, the archive
    // is the first whose headers read whole up to the end of the input, as an appended
    // archive's do, which passes over the archive Amiga LhA keeps inside its stub. Failing
    // that, an archive whose headers or data run past the end of the input is one cut
    // short, and so is a first header the input ends inside where another header reads,
    // as in Amiga LhA's stub (else a text naming a method near its end would be one);
    // failing that too, as for Atari LHarc's stub, which follows its archive, it is
    // the first whose headers read whole up to an end marker, or for two headers at least.
    // A run that
    // reaches a header an earlier one read is not read again, which keeps the search
    // linear. Bytes at the start that read as a header placing the next one where a header
    // reads, at the end of the input or at its final end marker are a damaged first
    // member, not a stub: the archive starts there and its error stands, but for PMarc's
    // "-pms-" stub header.
    template<class Parse>
    result_t<size_t> find_archive(byte_span data, Parse parse) {
        if (method_at(data, 0) && !ends_archive(data, 0)) return 0;
        const bool pmarc_stub = data.size() >= 7 && std::memcmp(data.data() + 2, "-pms-", 5) == 0;
        // A zero byte before a method frame starts a header whose level or size is
        // damaged, not an empty archive.
        if (!data.empty() && data[0] == 0 && method_frame(data, 0) && !pmarc_stub) {
            if (auto first = parse(0); !first) return make_unexpected(first.error());
            return 0;
        }
        if (const auto next = declared_end(data, 0); next && !pmarc_stub) {
            const bool ends = *next == data.size() || (*next + 1 == data.size() && data.back() == 0);
            if (ends || (*next < data.size() && method_at(data, static_cast<size_t>(*next)) &&
                         parse(static_cast<size_t>(*next)))) {
                // A header there that reads as an end marker is damaged, not the end.
                if (auto first = parse(0); !first) return make_unexpected(first.error());
                return 0;
            }
        }
        std::optional<size_t> found;
        std::optional<size_t> fallback;
        std::optional<error> cut;
        std::optional<error> header_cut;
        bool any_header = false;
        std::vector<bool> read;
        for (size_t pos = 1; pos <= std::min(MAX_STUB_SIZE, data.size()); ++pos) {
            if (!method_at(data, pos) || (!read.empty() && read[pos])) continue;
            if (read.empty()) read.resize(data.size());
            const auto run = read_run(data, pos, parse, read);
            if (!run.headers) {
                if (!header_cut) header_cut = run.cut;
                continue;
            }
            any_header = true;
            if (!cut) cut = run.cut;
            if (run.to_end) {
                found = pos;
                break;
            }
            if (!fallback && !run.joined && (run.headers >= 2 || run.at_zero)) fallback = pos;
        }
        if (found) return *found;
        if (cut) return make_unexpected(*cut);
        if (header_cut && any_header) return make_unexpected(*header_cut);
        if (fallback) return *fallback;
        return make_unexpected(error{error_code::InvalidSignature, "Not an LHA archive: no header found"});
    }
}

CRATE_DEFINE_BUFFERED_ARCHIVE(lha_archive)

result_t<byte_vector> lha_archive::extract(const file_entry& entry) {
    auto found = pimpl_->members_.lookup(entry);
    if (!found) return crate::make_unexpected(found.error());
    const auto& member = **found;

    if (member.is_directory()) {
        detail::report_member(byte_progress_cb_, entry, 0);
        return byte_vector{};
    }

    if (auto size = detail::check_member_size(member.original_size); !size) {
        return crate::make_unexpected(size.error());
    }

    auto stored = detail::member_payload(pimpl_->data_, member.data_offset, member.compressed_size);
    if (!stored) return crate::make_unexpected(stored.error());
    const byte_span compressed = *stored;

    // The -lh4- to -lh7- streams have no end marker: the declared size ends them, and, as in
    // lhasa, a stream that ends before it fails whatever the CRC-16 says.
    auto decode_new = [&](unsigned window_bits, unsigned offset_bits) -> result_t<byte_vector> {
        lha_new_decompressor decoder(window_bits, offset_bits);
        auto output = detail::decode_member(decoder, compressed, member.original_size, detail::member_end::allow_short);
        if (output && output->size() < member.original_size) return crate::make_unexpected(detail::short_member("LZH"));
        return output;
    };

    // Decompress based on method
    result_t<byte_vector> output;

    if (std::memcmp(member.method, lha::METHOD_LH0, 5) == 0 ||
        std::memcmp(member.method, lha::METHOD_LZ4, 5) == 0 ||
        std::memcmp(member.method, lha::METHOD_PM0, 5) == 0) {
        output = detail::copy_stored(compressed, member.original_size, "LHA");
    }
    else if (std::memcmp(member.method, lha::METHOD_LH5, 5) == 0 ||
             std::memcmp(member.method, lha::METHOD_LH4, 5) == 0) {
        // LH5/LH4: 14-bit window (16KB), 4 offset bits
        output = decode_new(14, 4);
    }
    else if (std::memcmp(member.method, lha::METHOD_LH6, 5) == 0) {
        // LH6: 16-bit window (64KB), 5 offset bits
        output = decode_new(16, 5);
    }
    else if (std::memcmp(member.method, lha::METHOD_LH7, 5) == 0) {
        // Detect LHark format: level 1, OS type = ' ' (0x20)
        if (member.header_level == 1 && member.os_type == ' ') {
            lha::lk7_decoder decoder;
            output = detail::catch_out_of_memory([&] { return decoder.decompress(compressed, member.original_size); });
        } else {
            // LH7: 17-bit window (128KB), 5 offset bits
            output = decode_new(17, 5);
        }
    }
    else if (std::memcmp(member.method, lha::METHOD_LZS, 5) == 0) {
        output = detail::catch_out_of_memory([&] { return lha::lzs_decoder::decompress(compressed, member.original_size); });
    }
    else if (std::memcmp(member.method, lha::METHOD_LZ5, 5) == 0) {
        larc_lz5_decompressor decoder;
        output = detail::decode_member(decoder, compressed, member.original_size, detail::member_end::allow_short);
        // SZDD's tokens end quietly with the input; short of the declared size, the stream
        // ended early.
        if (output && output->size() < member.original_size) {
            output = crate::make_unexpected(detail::unexpected_end("LArc LZ5"));
        }
    }
    else if (std::memcmp(member.method, lha::METHOD_LH1, 5) == 0) {
        lha::lh1_decoder decoder;
        output = detail::catch_out_of_memory([&] { return decoder.decompress(compressed, member.original_size); });
    }
    else {
        return crate::make_unexpected(error{error_code::UnsupportedCompression,
            std::string("Unsupported LHA method: ") + member.method});
    }

    if (!output) return output;

    if (auto sum = detail::check_checksum(eval_crc16_ibm(*output), member.crc, "LHA CRC-16"); !sum) {
        return crate::make_unexpected(sum.error());
    }
    detail::report_member(byte_progress_cb_, entry, output->size());
    return output;
}

void_result_t lha_archive::parse() {
    auto start = find_archive(pimpl_->data_, [this](size_t pos) { return pimpl_->parse_header(pos); });
    if (!start) return crate::make_unexpected(start.error());
    size_t pos = *start;

    while (pos < pimpl_->data_.size()) {
        auto header_result = pimpl_->parse_header(pos);
        if (!header_result) {
            // What follows the members without looking like a header ends the archive.
            if (header_result.error().code() == error_code::InvalidSignature) break;
            return crate::make_unexpected(header_result.error());
        }

        auto& [header, next_pos] = *header_result;

        // A member without a file name is a directory: Amiga LHA 1.22 stores empty
        // directories as nameless -lh0- members.
        auto safe_name = header.is_directory() || header.filename.empty()
                             ? std::string() : sanitize_path(header.full_path());
        if (!safe_name.empty()) {
            file_entry entry;
            entry.name = std::move(safe_name);
            entry.uncompressed_size = header.original_size;
            entry.compressed_size = header.compressed_size;
            entry.datetime = header.datetime();
            entry.attribs = header.attributes();
            entry.folder_offset = header.data_offset;
            pimpl_->members_.add(std::move(header), std::move(entry));
        } else {
            pimpl_->members_.add(std::move(header));
        }
        pos = next_pos;
    }

    return {};
}

namespace {
    // LHa for Unix ('U') and OS-9/68k LHa ('K') follow a level 0 header's CRC with an
    // extended area: the system, a zero minor version and the Unix time, then the mode,
    // user and group. PMarc keeps comments there instead.
    void read_level0_extended_area(bstream::span_reader& fields, lha::file_header& header) {
        if (fields.remaining() < 12 || std::memcmp(header.method, "-pm", 3) == 0) return;
        const auto system = fields.read<u8>();
        if ((system != 'U' && system != 'K') || fields.read<u8>() != 0) return;
        header.stamp = fields.read<u32>();
        header.unix_time = true;
    }

    // Where a header's common extension (type 0) keeps the CRC-16 of the whole header,
    // if it has one.
    struct header_crc {
        bool present = false;
        size_t at = 0; // From the start of the header
        u16 value = 0;
    };

    // One extension, `start` bytes into its header: its type, then its data.
    void read_extension(bstream::span_reader& field, lha::file_header& header, header_crc& crc, size_t start) {
        const auto type = field.read<u8>();
        if (!field.remaining()) return;
        if (type == 0 && field.remaining() >= 2) {
            crc.present = true;
            crc.at = start + 1;
            crc.value = field.read<u16>();
        } else if (type == 1) {
            header.filename = field.read_fixed_string(field.remaining(), false);
        } else if (type == 2) {
            header.path = field.read_fixed_string(field.remaining(), false);
            std::replace(header.path.begin(), header.path.end(), static_cast<char>(0xff), '/');
            if (header.path.back() != '/') header.path += '/';
        } else if (type == 0x40 && field.remaining() >= 2) {
            // MS-DOS attributes replace the header byte, which levels 2 and 3 reserve, as
            // in LHa for Unix.
            header.attribute = field.read<u16>();
        } else if (type == 0x54 && field.remaining() >= 4) {
            // A Unix modification time replaces the header's stamp.
            header.stamp = field.read<u32>();
            header.unix_time = true;
        }
    }

    // The extensions of a level 2 or 3 header, whose fields start `base` bytes into it.
    // False if one runs past the header, which would hide the rest of the chain and the
    // CRC-16 with it; a size of 0 ends the chain, and padding may follow.
    template<class Size>
    bool read_extensions(bstream::span_reader& fields, lha::file_header& header, header_crc& crc, size_t base) {
        for (;;) {
            if (fields.remaining() < sizeof(Size)) return false;
            const auto length = fields.read<Size>();
            if (length == 0) return true;
            if (length <= sizeof(Size) || length - sizeof(Size) > fields.remaining()) return false;
            const size_t start = base + fields.tell();
            bstream::span_reader field = fields.subreader(length - sizeof(Size));
            read_extension(field, header, crc, start);
        }
    }

    // The CRC-16 of the header's `length` bytes, with the two that hold it as zeros.
    bool header_crc_matches(byte_span bytes, size_t length, const header_crc& crc) {
        const auto whole = bytes.first(length);
        const u8 zeros[2] = {0, 0};
        crc_16_ibm sum;
        sum.update(whole.first(crc.at));
        sum.update(byte_span(zeros, 2));
        sum.update(whole.subspan(crc.at + 2));
        return sum.finalize() == crc.value;
    }
}

result_t<std::pair<lha::file_header, size_t>> lha_archive::impl::parse_header(size_t pos) try {
    const auto bytes = byte_span(data_).subspan(pos);
    const auto at = [pos](const std::string& what) { return "LHA header at offset " + std::to_string(pos) + " " + what; };
    // A zero size ends the archive, but first in the input before a method frame, where it
    // is a damaged header; bytes without a method are not a header.
    const bool end_marker = !bytes.empty() && ends_archive(bytes, 0) && (pos != 0 || !method_frame(bytes, 0));
    if (bytes.empty() || end_marker || (!method_at(bytes, 0) && (bytes.size() < 22 || bytes[20] > 3))) {
        return make_unexpected(error{error_code::InvalidSignature, at("is not a header")});
    }
    if (bytes.size() < 22) {
        return make_unexpected(error{error_code::TruncatedArchive, at("runs past the end of the input")});
    }
    if (bytes[20] > 3) {
        return make_unexpected(error{error_code::InvalidHeader,
                                     at("has level " + std::to_string(bytes[20]) + "; only levels 0 to 3 exist")});
    }

    bstream::span_reader input(bytes, bstream::endian::little);
    const auto level = bytes[20];
    size_t length = 0;
    if (level < 2) {
        length = static_cast<size_t>(input.read<u8>()) + 2;
        const auto checksum = input.read<u8>();
        if (length > bytes.size()) {
            return make_unexpected(error{error_code::TruncatedArchive, at("runs past the end of the input")});
        }
        u8 sum = 0;
        for (byte value : bytes.subspan(2, length - 2)) sum += value;
        if (sum != checksum) {
            return make_unexpected(error{error_code::InvalidChecksum, "LHA header checksum mismatch"});
        }
    } else if (level == 2) {
        length = input.read<u16>();
        if (length < 26) return make_unexpected(error{error_code::TruncatedArchive, at("declares fewer bytes than its fields")});
        if (length > bytes.size()) {
            return make_unexpected(error{error_code::TruncatedArchive, at("runs past the end of the input")});
        }
        // OS-9/68k excludes the length word from the reported length.
        if (bytes[23] == 'K') length += 2;
    } else {
        if (bytes.size() < 32) {
            return make_unexpected(error{error_code::TruncatedArchive, at("runs past the end of the input")});
        }
        // The word size, which is always 4; another value is a damaged header, not the
        // end of the archive.
        if (input.read<u16>() != 4) {
            return make_unexpected(error{error_code::InvalidHeader, "LHA level 3 header does not start with the word size 4"});
        }
        bstream::span_reader size_field(bytes.subspan(24), bstream::endian::little);
        length = size_field.read<u32>();
        if (length < 32) return make_unexpected(error{error_code::TruncatedArchive, at("declares fewer bytes than its fields")});
    }

    auto fields = input.subreader(length - 2);
    lha::file_header header;
    header_crc crc;
    std::memcpy(header.method, fields.read_span(5).data(), 5);
    header.compressed_size = fields.read<u32>();
    header.original_size = fields.read<u32>();
    // Levels 0 and 1 store a DOS stamp, levels 2 and 3 a Unix time.
    header.stamp = fields.read<u32>();
    header.unix_time = level >= 2;
    header.attribute = fields.read<u8>();
    header.header_level = fields.read<u8>();
    if (level < 2) {
        // As lhasa does, split the stored name so that extensions can replace either part.
        header.filename = fields.read_pascal_string();
        std::replace(header.filename.begin(), header.filename.end(), '\\', '/');
        if (const auto split = header.filename.rfind('/'); split != std::string::npos) {
            header.path = header.filename.substr(0, split + 1);
            header.filename.erase(0, split + 1);
        }
        header.crc = fields.read<u16>();
        if (level == 0) read_level0_extended_area(fields, header);
        if (level == 1) {
            // These extensions count towards the packed length. Each ends
            // with the size of the following extension.
            if (fields.remaining() >= 3) header.os_type = fields.read<u8>();
            if (fields.remaining() < 2) {
                return make_unexpected(error{error_code::TruncatedArchive, at("has no room for its first extension size")});
            }
            fields.skip(fields.remaining() - 2);
            auto size = fields.read<u16>();
            while (size) {
                if (size < 3 || size > header.compressed_size) {
                    return make_unexpected(error{error_code::TruncatedArchive,
                                                 at("has an extension that does not fit its packed size")});
                }
                header.compressed_size -= size;
                const size_t start = input.tell();
                auto field = input.subreader(size - 2u);
                read_extension(field, header, crc, start);
                size = input.read<u16>();
            }
            // These extensions end the header.
            length = input.tell();
        }
    } else {
        header.crc = fields.read<u16>();
        header.os_type = fields.read<u8>();
        if (level == 3) fields.skip(4); // Header length
        const bool chained = level == 2 ? read_extensions<u16>(fields, header, crc, 2)
                                        : read_extensions<u32>(fields, header, crc, 2);
        if (!chained) {
            return make_unexpected(error{error_code::InvalidHeader, "LHA header extensions run past their header"});
        }
    }
    // As lhasa does, a header whose common extension holds a CRC-16 must match it, before
    // its member is listed.
    if (crc.present && !header_crc_matches(bytes, length, crc)) {
        return make_unexpected(error{error_code::InvalidChecksum, "LHA header CRC-16 mismatch"});
    }

    header.data_offset = pos + input.tell();
    const auto next_pos = header.data_offset + header.compressed_size;
    return std::make_pair(std::move(header), static_cast<size_t>(next_pos));
} catch (const bstream::eof_error&) {
    return make_unexpected(error{error_code::TruncatedArchive,
                                 "LHA header at offset " + std::to_string(pos) + " is cut short"});
}

}  // namespace crate
