#pragma once

#include <crate/core/decompressor.hh>
#include <crate/core/lz_window.hh>

#include <array>
#include <optional>

namespace crate {

// RAR 1.5 decompressor: the format of unpack versions 13 to 15, in RAR 1.4 archives and
// in RAR 1.5-4.x archives. The stream has no end code, so each member's unpacked size is
// given with set_expected_output_size before its data, which also starts the member. In
// solid mode a member continues the state the member before it left; otherwise every
// member starts from the initial state.
//
// A member that fails (data that ends early, an invalid flag byte, a match distance
// outside the decoded bytes) still decodes the rest of its data as the format's
// specification says for damaged members, writing nothing more to the output, so that a
// solid member after it starts from that state; its first error is returned when the
// member ends.
class CRATE_EXPORT rar_15_decompressor : public bounded_decompressor {
public:
    // Matches reach at most 65,535 bytes back.
    static constexpr size_t window_size = size_t{1} << 16;
    // The most bits one item reads from the stream, its flag byte included.
    static constexpr unsigned max_item_bits = 47;

    rar_15_decompressor();

    [[nodiscard]] result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                                          bool input_finished = false) override;

    void reset() override;

    // Starts a member of `size` unpacked bytes.
    void set_expected_output_size(size_t size) override;

    void set_solid_mode(bool solid) { solid_ = solid; }

    // The next member of the solid group is refused and not decoded. The state stays as
    // it is, but the members after it may copy only bytes decoded after it; a match that
    // reaches further back is InvalidMatchDistance (§12.1). A member refused by its size
    // in set_expected_output_size counts the same.
    void skip_refused_member();
    [[nodiscard]] bool is_solid_mode() const { return solid_; }

    // A list of 256 slots, each holding a distinct byte value and a use count, in which a
    // value moves towards slot 0 as it is used.
    class counted_list {
    public:
        // Slot i holds values[i]; the counts are all 0, or the band counts if `banded`.
        void init(const std::array<u8, 256>& values, bool banded, unsigned limit);
        // Yields the value in `slot` and promotes it.
        u8 use(unsigned slot);
        [[nodiscard]] u8 value(unsigned slot) const { return values_[slot & 0xFF]; }
        [[nodiscard]] u8 count(unsigned slot) const { return counts_[slot & 0xFF]; }

    private:
        void set_band_counts();

        std::array<u8, 256> values_{};
        std::array<u8, 256> counts_{};
        // The slots that share one count are consecutive: the first of them for each
        // count, and how many there are.
        std::array<u8, 256> first_with_count_{};
        std::array<u16, 256> slots_with_count_{};
        unsigned limit_ = 0;
    };

private:
    // Bits of one member's packed data, most significant first. A whole item is decoded
    // from the buffer once max_item_bits are held or the input is final; at final input
    // the bits past the end read as 0, and past_end counts those consumed.
    struct bit_input {
        u64 bits = 0;      // the next bit is bit 63
        unsigned held = 0; // bits of real data in `bits`
        u64 past_end = 0;

        void fill(const byte*& in, const byte* end) {
            while (held <= 56 && in != end) {
                bits |= u64{*in++} << (56 - held);
                held += 8;
            }
        }
        [[nodiscard]] u32 peek(unsigned n) const { return static_cast<u32>(bits >> (64 - n)); }
        void skip(unsigned n) {
            bits <<= n;
            if (n <= held) {
                held -= n;
            } else {
                past_end += n - held;
                held = 0;
            }
        }
        u32 read(unsigned n) {
            const u32 value = peek(n);
            skip(n);
            return value;
        }
    };

    void init_state();
    void start_member();
    result_t<stream_result> finish(detail::decode_cursor& io, decode_status status);
    void fail(error_code code, std::string message);

    bool flag_bit();
    void decode_item(detail::decode_cursor& io);
    void literal(detail::decode_cursor& io);
    void run_item(detail::decode_cursor& io);
    void long_match(detail::decode_cursor& io);
    void short_match(detail::decode_cursor& io);
    unsigned symbol(const std::array<u16, 4096>& code);
    void check_input_end();
    void record(u32 length, u32 distance);
    void put_literal(detail::decode_cursor& io, u8 value);
    void copy_match(detail::decode_cursor& io, u32 length, u32 distance);
    bool copy_pending(detail::decode_cursor& io);

    detail::lz_window<window_size> window_;
    bit_input bits_;
    bool solid_ = false;

    // Adaptive state, carried from member to member in solid mode (rar15.md §4).
    counted_list literals_;
    counted_list distance_parts_;
    counted_list flag_bytes_;
    std::array<u8, 256> short_distances_{};
    unsigned literal_weight_ = 0;
    unsigned long_weight_ = 0;
    unsigned literal_streak_ = 0; // saturates at 16, the only count that matters
    u32 literal_average_ = 0;
    u32 long_length_average_ = 0;
    u32 distance_average_ = 0;
    u32 near_tally_ = 0;
    u32 far_threshold_ = 0;
    u32 short_length_average_ = 0;
    unsigned variant_ = 0;
    std::array<u32, 4> history_{};
    u32 last_length_ = 0;
    u32 last_distance_ = 0;

    // Reset at the start of every member.
    unsigned flag_byte_ = 0;
    unsigned flag_bits_left_ = 0;
    bool run_mode_ = false;
    unsigned repeat_streak_ = 0;
    u32 pending_length_ = 0;
    u32 pending_distance_ = 0;
    size_t member_size_ = 0;
    size_t produced_ = 0;
    // The window position from which matches may copy: 0, or where a refused member was.
    size_t reachable_from_ = 0;
    bool refused_ = false;
    std::optional<error> failure_;
};

}  // namespace crate
