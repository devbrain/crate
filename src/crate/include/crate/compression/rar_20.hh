#pragma once

#include <crate/compression/rar_prefix_code.hh>
#include <crate/core/decompressor.hh>
#include <crate/core/lz_window.hh>

#include <array>
#include <optional>
#include <string>

namespace crate {

// RAR 2.0 decompressor: the format of unpack versions 20 and 26 in RAR 1.5-4.x archives,
// with its LZ and audio (multimedia) modes. The stream has no end code, so each member's
// unpacked size is given with set_expected_output_size before its data, which also starts
// the member; its declared dictionary comes first with set_dictionary_size. In solid mode
// a member continues the state the member before it left; otherwise every member starts
// from the initial state.
//
// A member that fails (data that ends early, a bad table, a code the stream does not
// define, a match distance outside the window) still decodes the rest of its data as the
// format's specification says for damaged members, writing nothing more to the output,
// so that a solid member after it starts from that state; its first error is returned
// when the member ends.
class CRATE_EXPORT rar_20_decompressor : public bounded_decompressor {
public:
    // The window W is the declared dictionary, at least 256 KiB and at most 1 MiB, the
    // longest distance the format can express.
    static constexpr size_t smallest_window = size_t{1} << 18;
    static constexpr size_t largest_window = size_t{1} << 20;
    // The most bits one item of LZ mode reads (15 + 5 + 15 + 16), and of audio mode.
    static constexpr unsigned max_lz_item_bits = 51;
    static constexpr unsigned max_audio_item_bits = rar_codes::longest_code;

    rar_20_decompressor();

    [[nodiscard]] result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                                          bool input_finished = false) override;

    void reset() override;

    // Starts a member of `size` unpacked bytes.
    void set_expected_output_size(size_t size) override;

    // The dictionary size the next member declares in its file header. Without one the
    // window is the largest.
    void set_dictionary_size(u64 size) { dictionary_ = size; }

    void set_solid_mode(bool solid) { solid_ = solid; }
    [[nodiscard]] bool is_solid_mode() const { return solid_; }

    // The next member of the solid group is refused and not decoded. The state stays as
    // it is, but the members after it may copy only bytes decoded after it; a match that
    // reaches further back is InvalidMatchDistance. A member refused by its size in
    // set_expected_output_size counts the same.
    void skip_refused_member();

private:
    // One member's packed data as bits, most significant first. A whole LZ or audio item
    // is decoded once its longest form is buffered or the input is final; a table header
    // is read piece by piece. At final input the bits past the end read as 0, and
    // past_end counts those consumed. peek, discard and read serve the prefix-code layer.
    struct bit_input {
        u64 bits = 0;      // the next bit is bit 63
        unsigned held = 0; // bits of real data in `bits`
        u64 past_end = 0;
        bool final = false;

        void fill(const byte*& in, const byte* end) {
            while (held <= 56 && in != end) {
                bits |= u64{*in++} << (56 - held);
                held += 8;
            }
        }
        // The next n bits (1 to 16), or false when the input is not final and holds fewer.
        bool peek(const byte*& in, const byte* end, unsigned n, u32& value) {
            if (held < n) {
                fill(in, end);
                if (held < n && !final) return false;
            }
            value = static_cast<u32>(bits >> (64 - n));
            return true;
        }
        void discard(unsigned n) {
            bits <<= n;
            if (n <= held) {
                held -= n;
            } else {
                past_end += n - held;
                held = 0;
            }
        }
        bool read(const byte*& in, const byte* end, unsigned n, u32& value) {
            if (n == 0) {
                value = 0;
                return true;
            }
            if (!peek(in, end, n, value)) return false;
            discard(n);
            return true;
        }
        // n bits (0 to 16) that are known to be buffered, or past the end at final input.
        u32 take(unsigned n) {
            if (n == 0) return 0;
            const auto value = static_cast<u32>(bits >> (64 - n));
            discard(n);
            return value;
        }
    };

    // Audio prediction state of one channel (rar20.md section 6.1).
    struct channel_state {
        std::array<int, 5> weights{};
        std::array<int, 4> deltas{}; // of the last four bytes, newest first
        int previous = 0;            // the last byte
        std::array<u32, 11> errors{};
        u32 count = 0;               // bytes decoded in the channel
    };

    enum class phase : u8 {
        start,    // a table header first, if one is due
        symbols,  // items in the mode in force
        header,   // inside a table header
        trailing, // after the output, the look for a trailing table header
        ended,
    };
    // Where a table header comes from, which decides what follows it.
    enum class header_origin : u8 { first, inside, trailing };
    enum class header_step : u8 { fields, lengths, repeat_count };

    void init_state();
    void start_member();
    result_t<stream_result> finish(detail::decode_cursor& io, decode_status status);
    void fail(error_code code, std::string message);
    void fail(const error& e);

    void begin_header(header_origin origin);
    bool read_header(detail::decode_cursor& io);
    void header_failed(const error& e);
    void header_done();
    bool trailing_look(detail::decode_cursor& io);

    void lz_item(detail::decode_cursor& io);
    void audio_item(detail::decode_cursor& io);
    u8 predict(unsigned symbol);
    void undefined_code();
    void check_input_end();
    void record(u32 length, u32 distance);
    void put_byte(detail::decode_cursor& io, u8 value);
    void copy_match(detail::decode_cursor& io, u32 length, u32 distance);
    bool copy_pending(detail::decode_cursor& io);

    detail::lz_window<> window_;
    bit_input bits_;
    bool solid_ = false;
    u64 dictionary_ = largest_window;

    // Carried from member to member in solid mode (rar20.md section 9).
    rar_codes::v20_code_set codes_;
    rar_codes::length_list_reader<rar_codes::v20_lists> lists_;
    bool tables_read_ = false;
    bool audio_ = false;
    unsigned channels_ = 1;
    unsigned current_channel_ = 0;
    std::array<channel_state, rar_codes::v20::max_channels> channel_states_{};
    int cross_delta_ = 0;
    std::array<u32, 4> history_{};
    u32 last_length_ = 0;
    u32 last_distance_ = 0;
    size_t window_limit_ = smallest_window;
    // The window position from which matches may copy: 0, or where a refused member was.
    size_t reachable_from_ = 0;

    // The table header being read.
    header_origin header_origin_ = header_origin::first;
    header_step header_step_ = header_step::fields;
    bool header_audio_ = false;
    unsigned header_channels_ = 1;
    std::optional<error> header_error_;

    // Reset at the start of every member.
    phase phase_ = phase::start;
    u32 pending_length_ = 0;
    u32 pending_distance_ = 0;
    size_t member_size_ = 0;
    size_t produced_ = 0;
    bool refused_ = false;
    std::optional<error> failure_;
};

}  // namespace crate
