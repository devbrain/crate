#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/lz_window.hh>

#include <array>
#include <crate/core/decompressor.hh>
#include <crate/core/types.hh>

namespace crate {

// ARJ Method 4 LZ77 decompressor - streaming implementation
// This is a custom LZ77 algorithm with variable-length encoding for lengths and offsets.
// It needs the member's size, as the stream has no end marker.
class CRATE_EXPORT arj_method4_decompressor : public bounded_decompressor {
public:
    static constexpr size_t WINDOW_SIZE = 16384;  // 16KB window

    explicit arj_method4_decompressor(bool old_format = false);

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    void reset() override;

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    void init_state();

    // State machine states
    enum class state : u8 {
        READ_LENGTH_PREFIX,    // Reading unary prefix (1s) for length
        READ_LENGTH_EXTRA,     // Reading extra bits for length value
        READ_LITERAL,          // Reading 8-bit literal byte
        READ_OFFSET_PREFIX,    // Reading unary prefix for offset
        READ_OFFSET_EXTRA,     // Reading extra bits for offset value
        COPY_MATCH,            // Copying bytes from window
        DONE                   // Finished
    };

    detail::lz_window<WINDOW_SIZE> window_;

    // Bit buffer for streaming
    msb_reader reader_;

    // State machine
    state state_ = state::READ_LENGTH_PREFIX;

    // Length reading state
    unsigned length_ones_count_ = 0;

    // Match state
    unsigned match_length_ = 0;
    unsigned match_offset_ = 0;
    unsigned match_remaining_ = 0;

    // Offset reading state
    unsigned offset_ones_count_ = 0;

    // Format flag
    bool old_format_ = false;
};

}  // namespace crate
