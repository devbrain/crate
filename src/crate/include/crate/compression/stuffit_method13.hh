#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <array>
#include <vector>

namespace crate {

// StuffIt Method 13: LZSS + Huffman compression
// Uses three Huffman tables: first_code, second_code, offset_code
// Plus a 64KB sliding window for LZSS matches
class CRATE_EXPORT stuffit_method13_decompressor : public decompressor {
public:
    stuffit_method13_decompressor();

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    void reset() override;

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    static constexpr size_t WINDOW_SIZE = 65536;
    // Longer codes cannot be decoded (XADMaster drops such symbols), so a
    // table that assigns one is rejected.
    static constexpr int MAX_CODE_LENGTH = 32;
    static constexpr size_t MAX_TABLE_SYMBOLS = 321;
    // Child slots, two per internal node. A canonical code of n symbols with no code
    // longer than MAX_CODE_LENGTH has at most n - 1 + MAX_CODE_LENGTH internal nodes:
    // each depth has at most one unused slot.
    static constexpr size_t TREE_SLOTS = 2048;
    static_assert(TREE_SLOTS >= 2 * (MAX_TABLE_SYMBOLS - 1 + MAX_CODE_LENGTH));

    // Huffman table for Method 13
    class huffman_table {
    public:
        huffman_table();
        void clear();
        // False if a length is above MAX_CODE_LENGTH or the lengths over-subscribe the
        // code space.
        [[nodiscard]] bool init_from_lengths(const int* lengths, size_t num_symbols);
        void init_from_explicit_codes(const int* codes, const int* lengths, size_t num_symbols);

        // Sets `symbol` and returns true, or returns false when the input runs out
        // first.
        template<typename Reader>
        result_t<bool> decode(Reader& reader, int& symbol) const;

    private:
        void add_code(u32 code, int len, int symbol);

        // A slot holds 0 when empty, an internal node's first slot below TREE_SLOTS,
        // or TREE_SLOTS + symbol for a leaf.
        std::vector<int> tree_;
        int next_free_ = 2;
    };

    // Dynamic table parsing state
    struct dynamic_parse_state {
        size_t index = 0;
        size_t num_codes = 0;
        int length = 0;
        std::vector<int> lengths;
        int meta_value = -1;  // Current meta-code value being processed
        int repeat_count = 0;
        bool reading_extra = false;
        int extra_bits_needed = 0;
    };

    // True once the table is complete, false when the input runs out first.
    result_t<bool> try_parse_dynamic_table(const byte*& ptr, const byte* end,
                                           huffman_table& table, size_t num_codes);

    // State machine
    enum class state : u8 {
        READ_HEADER,
        BUILD_STATIC_TABLES,
        BUILD_META_TABLE,
        PARSE_FIRST_CODE,
        PARSE_SECOND_CODE,
        PARSE_OFFSET_CODE,
        DECODE_SYMBOL,
        OUTPUT_LITERAL,
        READ_MATCH_LENGTH,  // 10- or 15-bit extended length
        DECODE_OFFSET,
        READ_OFFSET_EXTRA,
        COPY_MATCH,
        DONE
    };

    state state_ = state::READ_HEADER;

    // Bit buffer (LSB first)
    lsb_reader reader_;

    // Header info
    u8 header_byte_ = 0;
    int code_type_ = 0;
    bool reuse_first_as_second_ = false;
    size_t offset_code_size_ = 0;

    // Huffman tables
    huffman_table meta_code_;
    huffman_table first_code_;
    huffman_table second_code_;
    huffman_table offset_code_;
    bool use_first_code_ = true;  // Toggle between first and second

    // Dynamic parsing state
    dynamic_parse_state dyn_state_;

    // LZSS window
    std::vector<byte> window_;
    size_t window_pos_ = 0;

    byte literal_ = 0;

    // Match state
    unsigned match_length_bits_ = 0;
    size_t match_length_ = 0;
    size_t match_offset_ = 0;
    size_t match_copied_ = 0;
    int offset_bits_ = 0;
};

}  // namespace crate
