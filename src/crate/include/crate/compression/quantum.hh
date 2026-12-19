#pragma once

#include <crate/core/bit_reader.hh>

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

    void update(unsigned i);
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
    explicit quantum_decompressor(unsigned window_bits) : window_size_(1u << window_bits), window_(window_size_, 0) {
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
    enum class state : u8 {
        READ_INIT,
        READ_SELECTOR,
        READ_LITERAL,
        WRITE_LITERAL,
        READ_MATCH_LEN,
        READ_MATCH_OFFSET_SYMBOL,
        READ_OFFSET_BITS,
        COPY_MATCH,
        DONE
    };

    void init_state();
    void reset_block();

    bool try_read_bit(const byte*& ptr, const byte* end, bool input_finished, u8& out);

    bool try_renorm(const byte*& ptr, const byte* end, bool input_finished);

    bool try_get_symbol(
        quantum_model& model,
        u16& symbol,
        const byte*& ptr,
        const byte* end,
        bool input_finished
    );

    u32 window_size_ = 0;
    byte_vector window_;
    u32 window_pos_ = 0;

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
    quantum_model* offset_model_ = nullptr;

    unsigned offset_extra_bits_ = 0;
    unsigned offset_bits_read_ = 0;
    u32 offset_base_ = 0;
    u32 offset_extra_value_ = 0;

    u16 H_ = 0, L_ = 0, C_ = 0;
    bool renorm_waiting_for_bit_ = false;

    quantum_model model0_, model1_, model2_, model3_;
    quantum_model model4_, model5_, model6_, model6len_, model7_;
};

}  // namespace crate
