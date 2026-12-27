#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <crate/core/lz_window.hh>
#include <crate/core/types.hh>

namespace crate {

// LZSS decompressor for SZDD format - true streaming implementation
class CRATE_EXPORT szdd_lzss_decompressor : public decompressor {
public:
    static constexpr size_t WINDOW_SIZE = 4096;
    static constexpr size_t WINDOW_MASK = WINDOW_SIZE - 1;
    static constexpr size_t INITIAL_POS = WINDOW_SIZE - 16;
    static constexpr unsigned MIN_MATCH = 3;
    static constexpr unsigned MAX_MATCH = 18;

    szdd_lzss_decompressor();

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    void reset() override;

protected:
    // For formats with these tokens whose ring starts with other contents, and whose
    // first byte goes to another position in it.
    szdd_lzss_decompressor(const std::array<u8, WINDOW_SIZE>& ring, size_t start);

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    void init_state();

    const std::array<u8, WINDOW_SIZE>* preset_ = nullptr;  // spaces when null
    size_t start_ = INITIAL_POS;

    // State machine states
    enum class state : u8 {
        READ_CONTROL,   // Need to read control byte
        READ_LITERAL,   // Need to read literal byte (bit was 1)
        READ_MATCH_LO,  // Need to read match low byte (bit was 0)
        READ_MATCH_HI,  // Need to read match high byte
        COPY_MATCH,     // Copying bytes from window
        DONE            // Decompression complete
    };

    detail::lz_window<WINDOW_SIZE> window_;

    // State machine
    state state_ = state::READ_CONTROL;
    u8 control_byte_ = 0;       // Current control byte
    u8 current_bit_ = 0;        // Control bit for the next token; 8 when the group is spent

    // Match state (for COPY_MATCH)
    u8 match_lo_ = 0;           // Low byte of match reference
    u16 match_distance_ = 0;    // How far back the match source is, 1 to 4096
    u8 match_remaining_ = 0;    // Bytes remaining to copy
};

// LArc's -lz5- method, also read by LHA: SZDD's tokens over a ring preset with runs
// of every byte value, whose first byte goes 18 bytes before its end.
class CRATE_EXPORT larc_lz5_decompressor final : public szdd_lzss_decompressor {
public:
    static constexpr size_t START = WINDOW_SIZE - 18;

    larc_lz5_decompressor();

    // The ring before the first byte, which goes to START. The Unarchiver starts the
    // window of StuffIt's LZAH (-lh1-) data with it too.
    static const std::array<u8, WINDOW_SIZE>& preset();
};

// LZSS + Huffman decompressor for KWAJ format
class CRATE_EXPORT kwaj_lzss_decompressor : public decompressor {
public:
    static constexpr size_t WINDOW_SIZE = 4096;

    kwaj_lzss_decompressor() { init_state(); }

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    void reset() override { init_state(); }

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    enum class state : u8 {
        READ_FLAG,
        READ_LITERAL,
        WRITE_LITERAL,
        READ_MATCH_LEN,
        READ_MATCH_OFF,
        COPY_MATCH,
        DONE
    };

    void init_state() {
        window_.reset();
        state_ = state::READ_FLAG;
        reader_.reset();
        pending_literal_ = 0;
        match_offset_ = 0;
        match_remaining_ = 0;
    }
    detail::lz_window<WINDOW_SIZE> window_;
    state state_ = state::READ_FLAG;
    lsb_reader reader_;
    u8 pending_literal_ = 0;
    u16 match_offset_ = 0;
    u16 match_remaining_ = 0;
};

}  // namespace crate
