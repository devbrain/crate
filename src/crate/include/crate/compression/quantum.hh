#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/lz_window.hh>

#include <array>
#include <crate/core/decompressor.hh>
#include <crate/core/types.hh>

namespace crate {

// Quantum constants
namespace quantum {
// Valid window size range (in bits)
constexpr unsigned MIN_WINDOW_BITS = 10;  // 1KB minimum
constexpr unsigned MAX_WINDOW_BITS = 21;  // 2MB maximum
}  // namespace quantum

// Quantum arithmetic coding model
struct CRATE_EXPORT quantum_model {
    static constexpr size_t MAX_SYMBOLS = 65;

    struct CRATE_EXPORT symbol_info {
        u16 symbol = 0;
        u16 cumfreq = 0;
    };

    std::array<symbol_info, MAX_SYMBOLS> symbols{};
    unsigned entries = 0;
    unsigned shifts_left = 4;

    void init(u16 start, unsigned len);

    // Records that symbols[decoded] was decoded.
    void update(unsigned decoded);
};

class CRATE_EXPORT quantum_decompressor : public bounded_decompressor {
public:
    /// Create a Quantum decompressor with validation
    /// @param window_bits Window size in bits (10-21)
    /// @return Decompressor or error if window_bits is invalid
    static result_t<std::unique_ptr<quantum_decompressor>> create(unsigned window_bits) {
        if (window_bits < quantum::MIN_WINDOW_BITS || window_bits > quantum::MAX_WINDOW_BITS) {
            return crate::make_unexpected(error{error_code::InvalidParameter, "Quantum window_bits must be 10-21"});
        }
        return std::unique_ptr<quantum_decompressor>(new quantum_decompressor(window_bits));
    }

    /// Constructor (prefer using create() for validation)
    /// @param window_bits Window size in bits (10-21, unchecked)
    explicit quantum_decompressor(unsigned window_bits)
        : window_bits_(window_bits),
          window_(size_t{1} << window_bits) {
        init_state();
    }

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    void reset() override { init_state(); }

    // Prepare for a new CAB block (resets bitstream but keeps window/models)
    void set_expected_output_size(size_t size) override;

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    enum class state : u8 {
        READ_INIT,
        READ_SELECTOR,
        READ_LITERAL,
        WRITE_LITERAL,
        READ_MATCH_LEN,
        READ_LENGTH_BITS,
        READ_MATCH_OFFSET_SYMBOL,
        READ_OFFSET_BITS,
        COPY_MATCH,
        DONE
    };

    void init_state();
    void reset_block();

    bool try_read_bit(const byte*& ptr, const byte* end, bool input_finished, u8& out);
    bool try_read_extra(const byte*& ptr, const byte* end, bool input_finished);

    bool try_renorm(const byte*& ptr, const byte* end, bool input_finished);

    bool try_get_symbol(
        quantum_model& model,
        u16& symbol,
        const byte*& ptr,
        const byte* end,
        bool input_finished
    );

    unsigned window_bits_ = 0;
    detail::lz_window<> window_;

    state state_ = state::READ_INIT;
    u16 init_word_ = 0;
    unsigned init_bytes_read_ = 0;
    msb_reader reader_;
    bool pending_symbol_ = false;
    u16 pending_symbol_value_ = 0;

    u8 selector_ = 0;
    u8 literal_value_ = 0;
    unsigned match_length_ = 0;
    u32 match_offset_ = 0;
    unsigned match_remaining_ = 0;
    unsigned offset_model_ = 0;  // index into offset_models_

    // Extra bits after a length or offset symbol, read most significant first.
    unsigned extra_bits_ = 0;
    unsigned extra_bits_read_ = 0;
    u32 extra_value_ = 0;
    u32 offset_base_ = 0;
    u8 length_symbol_ = 0;

    u16 H_ = 0, L_ = 0, C_ = 0;
    bool renorm_waiting_for_bit_ = false;

    // Literals for selectors 0-3; match offsets for selectors 4, 5 and 6.
    std::array<quantum_model, 4> literal_models_;
    std::array<quantum_model, 3> offset_models_;
    quantum_model model6len_, model7_;
};

}  // namespace crate
