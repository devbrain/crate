#pragma once

// RAR PPMd Decoder - Modern C++ port with simplified allocator
// Based on PPMd by Dmitry Shkarin (public domain, 1997-2000)

#include <crate/core/types.hh>
#include <cstring>
#include <limits>
#include <memory>
#include <vector>
#include <stdexcept>

namespace crate::rar::ppm {
    inline u8 clamp_u8(unsigned value) {
        return value > std::numeric_limits<u8>::max()
            ? std::numeric_limits<u8>::max()
            : static_cast<u8>(value);
    }

    inline u16 clamp_u16(unsigned value) {
        return value > std::numeric_limits<u16>::max()
            ? std::numeric_limits<u16>::max()
            : static_cast<u16>(value);
    }
    // Constants
    constexpr int MAX_O = 64; // Maximum model order
    constexpr u32 TOP = 1u << 24;
    constexpr u32 BOT = 1u << 15;
    constexpr int INT_BITS = 7;
    constexpr int PERIOD_BITS = 7;
    constexpr int TOT_BITS = INT_BITS + PERIOD_BITS;
    constexpr int INTERVAL = 1 << INT_BITS;
    constexpr int BIN_SCALE = 1 << TOT_BITS;
    constexpr int MAX_FREQ = 124;
    // Note: Original PPMd used UNIT_SIZE=12 assuming 32-bit pointers.
    // On 64-bit systems, sizeof(State) = 16 due to pointer alignment.

    // Forward declarations
    class CRATE_EXPORT model_ppm;

    // PPM context node (forward declare for State)
    struct CRATE_EXPORT context;

    // PPM state (symbol + frequency + successor pointer)
    // Must be defined before SubAllocator which uses sizeof(State)
    struct CRATE_EXPORT state {
        u8 symbol = 0;
        u8 freq = 0;
        context* successor = nullptr;
    };

    // Simplified SubAllocator using new/delete
    // The original used a complex memory pool; modern allocators are fast enough
    class CRATE_EXPORT sub_allocator {
        public:
            sub_allocator() = default;
            ~sub_allocator();

            void start(int size_mb);

            void stop();

            void init();

            // Linear text area (for storing symbol history)
            u8* text();
            u8* text_start();

            // Check if we've used too much text space (7/8 of heap)
            u8* fake_units_start();

            u8* heap_end();

            void advance_text(size_t n = 1);
            void retreat_text(size_t n = 1);

            // Allocate a Context object (size determined at runtime since Context is forward-declared)
            void* alloc_context(); // Implementation after Context is defined

            // Allocate space for 'count' State objects
            void* alloc_units(int count);

            // Free units (simplified - we track but don't actually reuse)
            static void free_units(void* ptr, int /*count*/);

            // Expand allocation by one unit
            void* expand_units(void* old_ptr, int old_count);

            // Shrink allocation (no-op in simplified version)
            static void* shrink_units(void* ptr, int /*old_count*/, int /*new_count*/);

            [[nodiscard]] long allocated_memory() const;

        private:
            std::vector <u8> heap_;
            size_t heap_size_ = 0;
            size_t text_pos_ = 0;
            std::vector <void*> allocated_; // Track allocations for cleanup
    };

    // SEE2 context for PPM contexts with masked symbols
    struct CRATE_EXPORT see2_context {
        u16 summ = 0;
        u8 shift = 0;
        u8 count = 0;

        void init(int init_val);

        unsigned get_mean();

        void update();
    };

    // PPM context node
    struct CRATE_EXPORT context {
        u16 num_stats = 0;

        struct CRATE_EXPORT FreqData {
            u16 summ_freq = 0;
            state* stats = nullptr;
        };

        union {
            FreqData u;
            state one_state;
        };

        context* suffix = nullptr;

        // Decode methods (implemented in ModelPPM)
        void decode_bin_symbol(model_ppm* model);
        bool decode_symbol1(model_ppm* model);
        bool decode_symbol2(model_ppm* model);
        void update1(model_ppm* model, state* p);
        void update2(model_ppm* model, state* p);
        void rescale(model_ppm* model);
        context* create_child(model_ppm* model, state* pstats, state& first_state);
        see2_context* make_esc_freq2(model_ppm* model, int diff) const;
    };

    // Input adapter - abstracts byte reading
    class CRATE_EXPORT input_adapter {
        public:
            virtual ~input_adapter() = default;
            virtual u8 get_byte() = 0;
    };

    // Span-based input adapter (for byte-aligned input)
    class CRATE_EXPORT span_input : public input_adapter {
        public:
            span_input(byte_span data)
                : data_(data), pos_(0) {
            }

            u8 get_byte() override {
                if (pos_ < data_.size()) {
                    return data_[pos_++];
                }
                return 0;
            }

            void skip(size_t n) { pos_ += n; }
            [[nodiscard]] size_t position() const { return pos_; }

        private:
            byte_span data_;
            size_t pos_;
    };

    // Forward declaration for bit stream input
    class CRATE_EXPORT rar_bit_input_base;

    // Bit-stream input adapter (reads 8 bits at a time from bit stream)
    // Used for PPM which requires byte-aligned reads from a non-aligned position
    class CRATE_EXPORT bit_stream_input : public input_adapter {
        public:
            bit_stream_input(byte_span data, size_t byte_pos, unsigned bit_pos)
                : data_(data), byte_pos_(byte_pos), bit_pos_(bit_pos) {
            }

            // This matches unrar's GetChar() behavior:
            // 1. Advance 8 bits
            // 2. Return the byte at position BEFORE the new position
            // This effectively reads whole bytes, NOT bit-extracted bytes
            u8 get_byte() override {
                // Save current byte position BEFORE advancing
                size_t result_pos = byte_pos_;

                // Advance by 8 bits (like unrar's AddBits(8))
                bit_pos_ += 8;
                byte_pos_ += bit_pos_ >> 3;
                bit_pos_ &= 7;

                // Return the byte at the ORIGINAL position (like unrar's InBuf[InAddr-1])
                if (result_pos >= data_.size()) {
                    return 0;
                }

                return data_[result_pos];
            }


        private:
            byte_span data_;
            size_t byte_pos_;
            unsigned bit_pos_;
    };

    // Range coder (arithmetic decoder)
    class CRATE_EXPORT range_coder {
        public:
            struct CRATE_EXPORT SubRange {
                u32 low_count = 0;
                u32 high_count = 0;
                u32 scale = 0;
            };

            void init(input_adapter* input) {
                input_ = input;
                low_ = code_ = 0;
                range_ = 0xFFFFFFFF;
                for (int i = 0; i < 4; i++) {
                    code_ = (code_ << 8) | input_->get_byte();
                }
            }

            int get_current_count() {
                range_ /= sub_range.scale;
                return static_cast <int>((code_ - low_) / range_);
            }

            unsigned get_current_shift_count(unsigned shift) {
                range_ >>= shift;
                return (code_ - low_) / range_;
            }

            void decode() {
                low_ += range_ * sub_range.low_count;
                range_ *= sub_range.high_count - sub_range.low_count;
            }

            void normalize() {
                while ((low_ ^ (low_ + range_)) < TOP ||
                       (range_ < BOT && ((range_ = (0u - low_) & (BOT - 1)), true))) {
                    code_ = (code_ << 8) | input_->get_byte();
                    range_ <<= 8;
                    low_ <<= 8;
                }
            }

            u8 get_byte() { return input_->get_byte(); }

            SubRange sub_range;

        private:
            input_adapter* input_ = nullptr;
            u32 low_ = 0;
            u32 code_ = 0;
            u32 range_ = 0;
    };

    // Main PPM model
    class CRATE_EXPORT model_ppm {
        friend struct context;

        public:
            model_ppm() = default;

            // Initialize decoder from input stream
            // Returns escape character via esc_char parameter
            bool decode_init(input_adapter* input, int& esc_char);

            // Decode single character
            int decode_char();

            void cleanup();

        private:
            bool restart_model_rare();

            bool start_model_rare(int max_order);

            context* create_successors(bool skip, state* p1);
            void update_model();

            void clear_mask();

            // Member variables
            see2_context see2_cont_[25][16];
            see2_context dummy_see2_cont_;

            context* min_context_ = nullptr;
            context* max_context_ = nullptr;
            state* found_state_ = nullptr;

            int num_masked_ = 0;
            int init_esc_ = 0;
            int order_fall_ = 0;
            int max_order_ = 0;
            int run_length_ = 0;
            int init_rl_ = 0;

            u8 char_mask_[256] = {};
            u8 ns2_indx_[256] = {};
            u8 ns2bs_indx_[256] = {};
            u8 hb2_flag_[256] = {};

            u8 esc_count_ = 0;
            u8 prev_success_ = 0;
            u8 hi_bits_flag_ = 0;

            u16 bin_summ_[128][64] = {};

            range_coder coder_;
            sub_allocator sub_alloc_;
    };

    // Tabulated escapes for exponential symbol distribution
    inline constexpr u8 exp_escape[16] = {25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2};
} // namespace crate::rar::ppm
