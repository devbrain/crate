#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <crate/core/lz_window.hh>
#include <array>
#include <span>
#include <vector>

namespace crate {

namespace stuffit14 {
    // The order in which a method 14 table hands out its codes: the symbols 0..n-1 sorted
    // by code length with the format's quicksort, whose order for equal lengths decides
    // which of those symbols gets which code. Symbols without a code take part too.
    CRATE_EXPORT std::vector<u16> code_order(std::span<const u8> lengths);
}

// StuffIt method 14, the "Installer" coder: a count of blocks, each with its own
// literal/length and distance codes, over a window that blocks share. The stream does not
// mark where the output ends, so the fork's size must be set before decoding.
class CRATE_EXPORT stuffit_method14_decompressor : public bounded_decompressor {
public:
    stuffit_method14_decompressor();

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    void reset() override;

    // Also sizes the window: a fork shorter than it needs no more than its own length.
    void set_expected_output_size(size_t size) override;

    static constexpr size_t WINDOW_SIZE = size_t{1} << 20;
    static constexpr unsigned LITERAL_SYMBOLS = 308;
    static constexpr unsigned DISTANCE_SYMBOLS = 75;
    // Each level of meta tables costs a pending header byte; the cap holds them to the
    // window's size, deeper than The Unarchiver gets (seen to decode 65537 levels and to
    // crash at 300000).
    static constexpr size_t MAX_META_DEPTH = size_t{1} << 20;

    // A code read from a table: canonical in the table's own symbol order.
    class code {
    public:
        static constexpr unsigned MAX_LENGTH = 32;
        static constexpr unsigned FAST_BITS = 10;

        // False if a length is above MAX_LENGTH or the lengths over-subscribe the code
        // space. Fewer codes than the space holds, one code or none are valid.
        [[nodiscard]] bool build(std::span<const u8> lengths);

        [[nodiscard]] unsigned max_length() const { return max_length_; }

    private:
        friend class stuffit_method14_decompressor;

        std::array<u16, LITERAL_SYMBOLS> symbols_{};  // symbols with a code, in code order
        std::array<u64, MAX_LENGTH + 1> first_{};     // the first code of each length
        std::array<u64, MAX_LENGTH + 1> last_prefix_{};  // the largest prefix of that length
        std::array<u16, MAX_LENGTH + 1> count_{};
        std::array<u16, MAX_LENGTH + 1> offset_{};    // where each length starts in symbols_
        unsigned max_length_ = 0;                     // 0: no codes
        unsigned fast_bits_ = 0;
        // By the next fast_bits_ input bits: length << 9 | symbol, or 0 to go bit by bit.
        std::array<u16, size_t{1} << FAST_BITS> fast_{};
    };

private:
    enum class state : u8 {
        READ_COUNT,
        BLOCK_START,
        READ_PACKED_SIZE,
        READ_BLOCK_SIZE,
        TABLE_HEADER,
        TABLE_VALUES,
        SYMBOL,
        LENGTH_EXTRA,
        DISTANCE_SYMBOL,
        DISTANCE_EXTRA,
        COPY,
    };

    // True with `symbol` set, false when the input runs out first and more may follow.
    result_t<bool> decode_symbol(const code& table, const byte*& ptr, const byte* end, bool final, u16& symbol);
    result_t<bool> read_bits(const byte*& ptr, const byte* end, bool final, unsigned count, u32& value);
    result_t<bool> read_table_value(const byte*& ptr, const byte* end, bool final, u32& value);
    // Starts reading a table whose lengths follow `header`.
    void start_level(u8 header, bool meta);
    [[nodiscard]] size_t level_alphabet() const;
    // After a table's last length: its code, then the table that used it as meta code.
    result_t<void> finish_level();

    state state_ = state::READ_COUNT;
    lsb_reader reader_;
    detail::lz_window<> window_;
    size_t window_size_ = 0;

    u32 blocks_left_ = 0;
    u64 block_owes_ = 0;

    // The table being read. Headers of tables waiting for their meta table, outermost
    // first; the one being read has no entry.
    bool distance_table_ = false;
    std::vector<u8> pending_;
    u8 header_ = 0;
    bool meta_ = false;
    bool repeat_ = false;
    size_t filled_ = 0;
    std::array<u8, LITERAL_SYMBOLS> lengths_{};

    code literal_code_;
    code distance_code_;
    code meta_code_;

    // A code being read bit by bit.
    u64 partial_code_ = 0;
    unsigned partial_length_ = 0;

    u32 match_length_ = 0;
    u32 match_distance_ = 0;
    unsigned extra_bits_ = 0;
    u32 copy_remaining_ = 0;
};

}  // namespace crate
