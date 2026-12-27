#pragma once

#include <crate/core/huffman.hh>
#include <crate/core/lz_window.hh>
#include <optional>

#include <algorithm>
#include <array>
#include <crate/core/decompressor.hh>
#include <crate/core/types.hh>
#include <vector>

namespace crate {

// LZH format variant
enum class lzh_format {
    LH5,  // 8KB window
    LH6,  // 32KB window (used by ARJ method 1-3)
    LH7   // 64KB window (used by ARJZ)
};

// LZH stores a constant tree as a symbol without any coded bits.
class lzh_huffman_tree {
public:
    bool build_from_lengths(const std::vector<u8>& lengths) {
        single_.reset();
        return std::any_of(lengths.begin(), lengths.end(), [](u8 n) { return n != 0; }) &&
               table_.build_msb(lengths).has_value();
    }

    void build_single(unsigned symbol) { single_ = static_cast<u16>(symbol); }

    template<typename Reader>
    result_t<bool> try_decode(Reader& reader, u16& out) {
        if (!single_) {
            auto decoded = table_.try_decode_msb(reader, out);
            if (!decoded) {
                return make_unexpected(error{decoded.error().code(), "LZH " + std::string(decoded.error().message())});
            }
            return decoded;
        }
        out = *single_;
        return true;
    }

private:
    huffman_decoder<510> table_;
    std::optional<u16> single_;
};

// LZH (LH5/LH6/LH7) decompressor - true streaming implementation
// Used by ARJ methods 1-3 and LHA archives
class CRATE_EXPORT lzh_decompressor : public decompressor {
public:
    explicit lzh_decompressor(lzh_format format = lzh_format::LH6);

    // Constructor with explicit window size parameters for LHA archives
    // LHA uses different window sizes than ARJ for the same method names:
    //   LHA LH5: 16KB window (14 bits), 4 offset bits
    //   LHA LH6: 64KB window (16 bits), 5 offset bits
    //   LHA LH7: 128KB window (17 bits), 5 offset bits
    // The window size must be a power of two.
    lzh_decompressor(size_t window_size, unsigned offset_bits, unsigned max_offset_codes);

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

    void init_state();

    // State machine states
    enum class state : u8 {
        READ_BLOCK_SIZE,         // Read 16-bit code count
        READ_CL_TREE_NCODES,     // Read 5 bits for codelengths tree size
        READ_CL_TREE_SINGLE,     // Read single value (if ncodes == 0)
        READ_CL_TREE_LENGTH,     // Read a code length (3 bits)
        READ_CL_TREE_SKIP,       // Read optional skip after position 2
        BUILD_CL_TREE,           // Build the codelengths tree
        READ_LIT_TREE_NCODES,    // Read 9 bits for literals tree size
        READ_LIT_TREE_SINGLE,    // Read single value (if ncodes == 0)
        READ_LIT_TREE_CODE,      // Decode a code using codelengths tree
        READ_LIT_TREE_SKIP,      // Read skip length for codes 0-2
        BUILD_LIT_TREE,          // Build the literals tree
        READ_OFF_TREE_NCODES,    // Read offset tree size
        READ_OFF_TREE_SINGLE,    // Read single value (if ncodes == 0)
        READ_OFF_TREE_LENGTH,    // Read code lengths for offsets tree
        BUILD_OFF_TREE,          // Build the offsets tree
        DECODE_SYMBOL,           // Decode a symbol from literals tree
        DECODE_OFFSET,           // Decode offset for a match
        READ_EXTRA_BITS,         // Read extra bits for offset
        COPY_MATCH,              // Copy bytes from window
        DONE                     // Finished
    };

    void begin_tree(unsigned count, state single, state lengths);

    // Format parameters
    bool lha_ = false;
    unsigned offsets_bits_ = 0;
    unsigned max_offset_codes_ = 0;

    detail::lz_window<> window_;

    // Huffman trees
    lzh_huffman_tree codelengths_tree_;
    lzh_huffman_tree literals_tree_;
    lzh_huffman_tree offsets_tree_;

    // Bit buffer for streaming
    msb_reader reader_;

    // State machine
    state state_ = state::READ_BLOCK_SIZE;

    // Block state
    unsigned block_codes_total_ = 0;    // Total codes in current block
    unsigned block_codes_done_ = 0;     // Codes processed in current block

    // Tree building state
    unsigned tree_ncodes_ = 0;          // Number of codes for current tree
    unsigned tree_index_ = 0;           // Current position in tree building
    std::vector<u8> tree_lengths_; // Code lengths being built

    // Code length reading state (for 3-bit + extension)
    unsigned code_length_value_ = 0;    // Current code length being read

    // Skip state
    unsigned skip_code_ = 0;            // Skip code (0, 1, or 2)

    // Match state
    unsigned match_length_ = 0;
    unsigned match_offset_ = 0;
    unsigned match_remaining_ = 0;
    unsigned extra_bits_needed_ = 0;
};

}  // namespace crate
