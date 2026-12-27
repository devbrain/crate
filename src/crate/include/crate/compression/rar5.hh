#pragma once

// RAR 5.0 and RAR 7.0 decompression (unpack versions 50 and 70), written from the clean-room
// specification rar5.md (section numbers in this file and in rar5.cc are that document's)
// and the shared conventions of common.md.

#include <crate/compression/rar_prefix_code.hh>
#include <crate/core/decompressor.hh>

#include <array>
#include <deque>
#include <optional>
#include <span>
#include <vector>

namespace crate {

namespace detail {
    struct decode_cursor;
}

namespace rar5 {
    // What the compression information of a file header tells the decoder (§2).
    struct stream_format {
        u64 dictionary = u64{128} << 10; // S, the declared dictionary size
        unsigned distance_slots = 64;    // 64 for the version 50 layout, 80 for version 70
    };

    // The format of a file header's compression information field. Algorithm versions other
    // than 0 (RAR 5.0) and 1 (RAR 7.0), and version 1 dictionaries above 64 GiB, are
    // UnsupportedVersion (§9). Version 1 with bit 20 set is version 50 data with the
    // version 70 dictionary size.
    CRATE_EXPORT result_t<stream_format> format_of(u64 compression_info);

    // The filters of §7, applied to one filter block. `file_offset` is the file position of
    // the block's first byte.
    // Delta (§7.3): `stored` holds the block's bytes channel by channel; `out` receives the
    // block, of the same size.
    CRATE_EXPORT void delta_decode(std::span<const u8> stored, std::span<u8> out, unsigned channels);
    // x86 calls (§7.4): operands after E8, and after E9 too when `jumps`.
    CRATE_EXPORT void x86_decode(std::span<u8> block, u64 file_offset, bool jumps);
    // ARM branch-and-link (§7.5).
    CRATE_EXPORT void arm_decode(std::span<u8> block, u64 file_offset);
} // namespace rar5

// RAR 5.0 decompressor for the data of one file after another. Each file's format comes
// from set_format and its unpacked size from set_expected_output_size, which starts the
// file. In solid mode a file continues the sequence that the files before it decoded
// (§10); otherwise every file starts a sequence of its own.
//
// A file's data is read to the end of its last block, also after its last output byte
// (§9). A disallowed match distance or a refused filter fails the file but its data is
// still decoded to its end, so that a solid file after it starts from the state the stream
// gives; every other error stops at the item that fails. Either way the error comes back
// from decompress_some, unless the file's output was complete before it.
class CRATE_EXPORT rar5_decompressor : public bounded_decompressor {
public:
    // The most bytes one item appends: the longest match, 4097, with its length bonus of 3.
    static constexpr unsigned longest_item = 4100;
    // History kept at most (§9): matches further back fail with AllocationLimitExceeded.
    static constexpr u64 history_cap = u64{1} << 30;

    rar5_decompressor();

    [[nodiscard]] result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                                          bool input_finished = false) override;

    // Discard sequence state and leave solid mode. Keep the configured stream format.
    void reset() override;

    // No match may span the unknown output of a refused solid predecessor (§10).
    void skip_refused_member() { history_start_ = pos_; }

    // Starts a file of `size` unpacked bytes, in the format given last to set_format.
    void set_expected_output_size(size_t size) override;

    void set_solid_mode(bool solid) { solid_ = solid; }

    // The format of the next file (§2). Files start in the default format otherwise.
    void set_format(const rar5::stream_format& format) { next_format_ = format; }

    // The next file's header does not give its unpacked size: only its last block ends it,
    // and the size given to set_expected_output_size is the most it may produce.
    void set_size_unknown(bool unknown) { next_size_unknown_ = unknown; }

    // Bytes of history held for the current sequence (it grows with the decoded bytes).
    [[nodiscard]] size_t history_bytes() const { return ring_.size(); }

private:
    // Bit input over one block body held whole in memory (§3); bits past its end read as
    // 0 (common.md §1), and the caller compares position() with the bits it may use.
    struct body_bits {
        const byte* base = nullptr;
        const byte* next = nullptr;
        const byte* end = nullptr;
        u64 buffer = 0;     // the next bit is bit 63
        unsigned count = 0; // bits held in `buffer`
        u64 padding = 0;    // zero bits loaded past `end`

        void start(const byte* data, size_t size, u64 bit);
        void refill();
        [[nodiscard]] u64 position() const { return static_cast<u64>(next - base) * 8 + padding - count; }
        // n is 1 to 56.
        u64 take(unsigned n) {
            if (count < n) refill();
            const u64 value = buffer >> (64 - n);
            buffer <<= n;
            count -= n;
            return value;
        }
        // The interface of rar_codes::prefix_code and length_list_reader, whose input
        // pointers this reader does not need: it always has the bits.
        bool peek(const byte*&, const byte*, unsigned n, u32& value) {
            if (count < n) refill();
            value = static_cast<u32>(buffer >> (64 - n));
            return true;
        }
        void discard(unsigned n) {
            buffer <<= n;
            count -= n;
        }
        bool read(const byte*&, const byte*, unsigned n, u32& value) {
            value = static_cast<u32>(take(n));
            return true;
        }
    };

    // A filter whose block is not yet output (§7.1), its block in stream positions.
    struct pending_filter {
        u64 start;
        u64 end;
        u8 type;
        u8 channels;
    };

    // How a run of symbols ended.
    enum class run_end : u8 { block_end, no_room, failed };
    // Where the current file's data is.
    enum class phase : u8 { header, body, ended };

    void new_sequence(const rar5::stream_format& format);
    void start_file(size_t size);
    result_t<stream_result> finish(detail::decode_cursor& io, decode_status status);

    // Block layer (§3).
    bool gather_block_header(detail::decode_cursor& io);
    bool open_block();
    void leave_body(detail::decode_cursor& io, bool in_place);
    void keep_body_rest(detail::decode_cursor& io);
    bool load_code_tables(body_bits& bits, u64 limit);

    // Symbols (§5, §6, §7.1).
    run_end decode_run(body_bits& bits, u64 limit);
    bool queue_filter(body_bits& bits, u64 limit);
    [[nodiscard]] bool filters_wait_for_output() const;
    bool copy_match(u64 distance, u32 length);
    bool grow_history();

    // A stopping error, or the end of the file's data when its output is complete.
    void stop(error_code code, std::string message);
    void fail(error_code code, std::string message);
    void end_of_data();
    [[nodiscard]] bool output_complete() const;
    [[nodiscard]] u64 file_end() const { return file_start_ + file_size_; }

    // Output (§7.2, §8).
    void flush(detail::decode_cursor& io);
    void filter_block_out(const pending_filter& filter);
    void copy_out(u64 from, size_t n, u8* out) const;
    void update_room();

    bool solid_ = false;
    rar5::stream_format next_format_{};
    bool next_size_unknown_ = false;

    // The sequence (§10): kept from file to file in solid mode.
    bool in_sequence_ = false;
    u64 sequence_dictionary_ = 0;
    u64 reach_ = 0;         // R (§2)
    size_t ring_limit_ = 0; // the history the sequence may need, plus one item
    std::vector<u8> ring_;  // decoded bytes; stream position p is at index head_
    size_t head_ = 0;
    u64 pos_ = 0;
    u64 history_start_ = 0;
    std::array<u64, 4> history_{};
    u32 previous_length_ = 0;
    rar_codes::v5_code_set codes_;
    bool have_tables_ = false;

    // The current file.
    unsigned distance_slots_ = 64;
    u64 file_start_ = 0;
    u64 file_size_ = 0;
    bool size_unknown_ = false;
    u64 past_limit_ = 0; // decoding a byte at this stream position or beyond is an error
    u64 out_pos_ = 0;    // stream position of the next byte to output
    u64 room_end_ = 0;   // an item may start below this stream position
    std::deque<pending_filter> filters_;
    u64 last_filter_end_ = 0;
    std::vector<u8> filtered_; // a filtered block being output
    size_t filtered_at_ = 0;
    std::vector<u8> scratch_;
    phase phase_ = phase::header;
    std::optional<error> failure_; // the file fails, but its data is still decoded
    std::optional<error> stopped_; // decoding of the file has stopped with this error
    bool decoding_failed_ = false; // failure_ was set while the output was not complete

    // The current block.
    std::array<u8, 5> header_{};
    size_t header_filled_ = 0;
    size_t body_size_ = 0;
    u64 body_bits_ = 0;   // valid bits of the body
    u64 body_bit_ = 0;    // where decoding resumes in the body
    bool tables_pending_ = false;
    bool last_block_ = false;
    std::vector<u8> body_;   // the body, from byte body_from_ on, when it is not in the input
    size_t body_from_ = 0;
    bool body_buffered_ = false;
    bool body_truncated_ = false; // the input ended inside the body
    rar_codes::length_list_reader<rar_codes::v5_lists> lists_;
};

} // namespace crate
