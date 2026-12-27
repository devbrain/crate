#pragma once

// RAR 2.9-4.x compressed data, unpack versions 29 and 36: LZ blocks, PPM blocks and RAR 3.x
// filters. Written from the RAR clean-room specifications rar29-lz.md, rar29-filters.md,
// rar29-ppmd.md and common.md, on the shared prefix codes (rar_prefix_code.hh), the PPM
// layer (rar_29_ppm.hh) and the filters (rar_29_filters.hh).

#include <crate/core/decode_cursor.hh>
#include <crate/core/decompressor.hh>
#include <crate/compression/rar_prefix_code.hh>
#include <crate/compression/rar_29_filters.hh>
#include <crate/compression/rar_29_ppm.hh>

#include <array>
#include <memory>
#include <optional>
#include <vector>

namespace crate {

// RAR 2.9 decompressor. A member is started with set_expected_output_size, which gives its
// unpacked size; its packed data follows in decompress_some calls. The data is read through
// its end code (rar29-lz.md §11.1): once the output is complete the decoder still reads on,
// writing nothing, to where the data ends, so a solid member after it starts from the right
// state, and it reports done once the input is final.
//
// In solid mode a member continues the stream the member before it left, as rar29-lz.md
// §9 and §11.3 say, also after a member that failed. Otherwise every member starts from
// the initial state.
//
// A member fails with the first error it meets. Errors after which the specification
// decodes on (a match distance that is not allowed, a filter the filter layer refuses) are
// kept until the member's data ends; the member writes nothing more meanwhile. Every
// decompress_some call after a member has failed returns the same error, until reset() or
// the next set_expected_output_size.
class CRATE_EXPORT rar_29_decompressor : public bounded_decompressor {
public:
    // The window (rar29-lz.md §10): every allowed distance and every filter block fits.
    static constexpr size_t window_size = size_t{1} << 22;
    // The smallest allowed window W (common.md §7).
    static constexpr size_t min_window = size_t{1} << 18;
    // Bytes a member may decode past its unpacked size before its end (§11.1).
    static constexpr size_t past_size_limit = 65536;

    // Not solid.
    rar_29_decompressor();
    explicit rar_29_decompressor(bool solid);
    ~rar_29_decompressor() override;
    rar_29_decompressor(const rar_29_decompressor&) = delete;
    rar_29_decompressor& operator=(const rar_29_decompressor&) = delete;

    [[nodiscard]] result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                                          bool input_finished = false) override;

    // Returns the decoder to the state the default constructor gives: not solid, no member
    // started, nothing in the window, no codes, no PPM model, no filter definitions, and the
    // dictionary size not set.
    void reset() override;

    // Starts a member of `size` unpacked bytes. A member above the 1 GiB member cap is
    // refused before anything is decoded.
    void set_expected_output_size(size_t size) override;

    void set_solid_mode(bool solid) { solid_ = solid; }

    // The dictionary size the next member's file header declares (rar29-lz.md §10). With S
    // the largest size declared in the solid group so far, matches may reach back
    // max(S, 256 KiB) bytes (§6.7). Without a declaration a member counts as declaring 4 MiB.
    void set_dictionary_size(size_t bytes) { next_dictionary_ = bytes; }

private:
    // Where the decoder is in the stream.
    enum class phase : u8 {
        header, // a block header comes next (§3)
        lz,     // LZ items with the codes in force (§5)
        ppm,    // PPM symbols (§8)
    };

    // How the member's data ended (§11.1).
    enum class ending : u8 { end_code, ran_out, ran_out_ppm, stopped };

    // Why a decoding step returned.
    enum class pause : u8 {
        next,  // the block kind changed: go on with the next one
        limit, // the decode position reached the limit asked for
        input, // the input is used up and not final; what is left of it is kept
        ended, // the member's data has ended
    };

    // MSB-first bits of a member's packed data (common.md §1): the bytes kept from earlier
    // calls first, then the call's input. At final input it reads zeros past the end and
    // counts them, so a decoder can tell that an item used bits the data does not hold.
    // Trivially copyable, so a decoding loop can keep it in registers.
    struct bit_feed {
        u64 reg = 0;        // the next bit is bit 63
        unsigned count = 0; // bits of real data in reg
        u64 padding = 0;    // zero bits read past the end of the final input
        bool final = false;
        const u8* held = nullptr; // bytes kept from earlier calls, up to held_end
        const u8* held_end = nullptr;

        // The prefix-code layer's reader interface.
        bool peek(const byte*& in, const byte* end, unsigned n, u32& value) {
            if (count < n) fill(in, end);
            if (count < n && !final) return false;
            value = n ? static_cast<u32>(reg >> (64 - n)) : 0;
            return true;
        }
        void discard(unsigned n) {
            if (n <= count) {
                count -= n;
            } else {
                padding += n - count;
                count = 0;
            }
            reg <<= n;
        }
        bool read(const byte*& in, const byte* end, unsigned n, u32& value) {
            if (!peek(in, end, n, value)) return false;
            discard(n);
            return true;
        }
        // Bits of real data not yet read, with the input from `in` to `end`.
        [[nodiscard]] size_t available(const byte* in, const byte* end) const {
            return count + 8 * (static_cast<size_t>(held_end - held) + static_cast<size_t>(end - in));
        }
        // Skips to the next byte boundary (§3).
        void align() { discard(count % 8); }
        void fill(const byte*& in, const byte* end);
    };

    void start_stream();
    void start_member();
    [[nodiscard]] u64 allowed_window() const;
    [[nodiscard]] bool output_complete() const { return pos_ - member_start_ >= member_size_; }
    [[nodiscard]] u64 member_end() const { return member_start_ + member_size_; }
    [[nodiscard]] u64 next_event(u64 limit) const;

    pause decode(detail::decode_cursor& io, u64 limit);
    pause decode_header(detail::decode_cursor& io);
    pause decode_lz(detail::decode_cursor& io, u64 limit);
    pause decode_ppm(detail::decode_cursor& io, u64 limit);
    pause decode_record(detail::decode_cursor& io);
    void take_record(u8 flags, std::span<const u8> body);
    bool check_position(u64 limit, pause& why);

    // Keeps the rest of the call's input for the next call.
    void hold_input(detail::decode_cursor& io);
    // At a byte boundary: the bytes in the bit register go back to the kept bytes, so that
    // the PPM layer's byte reader goes on from there.
    void return_bytes();

    void flush(detail::decode_cursor& io);
    [[nodiscard]] bool output_waits() const;
    void copy_out(detail::decode_cursor& io, u64 upto);
    void read_window(u64 from, std::span<u8> into) const;

    void put(u8 value) { ring_[pos_++ & (window_size - 1)] = value; }
    void ppm_match(u32 distance, u32 length);
    // A match whose distance is not allowed (§6.7): its bytes are zeros.
    void bad_match(u32 distance, u32 length);

    // Failures (§11.3): defer() for those after which decoding goes on, stop() for the
    // others. Neither is an error once the output is complete.
    void defer(error e);
    void stop(error e);
    void end_member(ending how);

    result_t<stream_result> finish_call(detail::decode_cursor& io, decode_status status);

    // The window: the stream's bytes, at positions modulo window_size.
    std::unique_ptr<u8[]> ring_;
    u64 pos_ = 0; // the decode position (§1)

    // Stream state, carried by a solid member (§9.2).
    std::array<u32, 4> recent_{}; // most recent first; 0 is a distance not set
    u32 last_length_ = 0;
    unsigned low_count_ = 0; // the low-bits state (§6.3)
    unsigned low_value_ = 0;
    rar_codes::v29_code_set codes_;
    rar_codes::length_list_reader<rar_codes::v29_lists> lengths_;
    rar29_ppm ppm_;
    // The PPM layer's range decoder keeps a pointer to the bytes it reads from.
    ppmd7_byte_source ppm_source_;
    rar29::filter_stream filters_;
    phase phase_ = phase::header;
    bool solid_ = false;
    bool started_ = false;
    size_t group_dictionary_ = 0;
    size_t next_dictionary_ = 0;

    // Member state.
    u64 member_start_ = 0;
    size_t member_size_ = 0;
    u64 flushed_ = 0; // the stream position up to which the output has gone
    u64 window_ = 0;  // the allowed window W (§6.7)
    bit_feed bits_;
    std::vector<u8> held_; // storage of the kept bytes
    std::optional<error> failure_;
    bool quiet_ = false;  // a failed member: nothing more is output
    bool ended_ = false;  // the member's data has ended
    bool refused_ = false;
    bool in_header_ = false; // inside a block header: the selector bit is read
    bool header_lz_ = false; // an LZ header's code lengths are being read

    // A filter record being read from an LZ block (rar29-filters.md §2.1).
    bool in_record_ = false;
    unsigned record_step_ = 0;
    u8 record_flags_ = 0;
    u32 record_size_ = 0;
    std::vector<u8> record_;
};

} // namespace crate
