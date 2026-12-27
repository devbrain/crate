#pragma once

// PPMd variant H (PPMd7) model with the carryless range decoder that RAR 2.9 uses.
//
// Adapted to C++ from 7-Zip's C/Ppmd7.c, Ppmd7.h, Ppmd.h and Ppmd7aDec.c
// (7-Zip 26.06 tree, files dated 2023-09-07 / 2023-04-02 / 2023-03-05) by Igor Pavlov,
// which are in the public domain. That code is based on PPMd var.H (2001) by Dmitry
// Shkarin and on the carryless range coder (1999) by Dmitry Subbotin, both in the public
// domain. This adaptation is in the public domain as well.

#include <crate/core/types.hh>
#include <array>
#include <cstring>

namespace crate {

// The bytes a range decoder reads: a first piece (bytes kept from earlier calls), then a
// second (the caller's input). Past both it reads zeros and notes that it ran past them.
class ppmd7_byte_source {
public:
    void set(const u8* first, const u8* first_end, const u8* second, const u8* second_end) {
        first_ = first;
        first_end_ = first_end;
        second_ = second;
        second_end_ = second_end;
        overrun_ = false;
    }

    u8 get() {
        if (first_ != first_end_) return *first_++;
        if (second_ != second_end_) return *second_++;
        overrun_ = true;
        return 0;
    }

    [[nodiscard]] size_t available() const {
        return static_cast<size_t>(first_end_ - first_) + static_cast<size_t>(second_end_ - second_);
    }
    [[nodiscard]] bool overrun() const { return overrun_; }
    [[nodiscard]] const u8* first_position() const { return first_; }
    [[nodiscard]] const u8* second_position() const { return second_; }

private:
    const u8* first_ = nullptr;
    const u8* first_end_ = nullptr;
    const u8* second_ = nullptr;
    const u8* second_end_ = nullptr;
    bool overrun_ = false;
};

// Subbotin's carryless range decoder as RAR uses it (7-Zip: Ppmd7a_RangeDec_*).
// low, code and range are 32-bit; code holds the distance from low.
struct CRATE_EXPORT ppmd7_range_decoder {
    u32 range = 0;
    u32 code = 0;
    u32 low = 0;
    ppmd7_byte_source* in = nullptr;

    // Reads the four start bytes. False for FF FF FF FF, which can start no valid stream.
    bool start(ppmd7_byte_source& source);

    u32 threshold(u32 total) {
        range /= total;
        return code / range;
    }
    void decode(u32 start, u32 size) {
        start *= range;
        low += start;
        code -= start;
        range *= size;
    }
    void normalize() {
        constexpr u32 top = u32{1} << 24;
        constexpr u32 bottom = u32{1} << 15;
        for (;;) {
            if ((low ^ (low + range)) >= top) {
                if (range >= bottom) break;
                range = (0 - low) & (bottom - 1);
            }
            code = (code << 8) | in->get();
            range <<= 8;
            low <<= 8;
        }
    }
};

// The PPMd var.H model and its memory, counted in 12-byte units exactly as Ppmd7.c counts
// them, so the model restarts at the same moment. All references inside the memory are
// 32-bit offsets from its start, as Ppmd7.c stores them, on every host.
class CRATE_EXPORT ppmd7_model {
public:
    static constexpr unsigned min_order = 2;
    static constexpr unsigned max_order = 64;
    // Model memory 7-Zip accepts (PPMD7_MIN_MEM_SIZE, PPMD7_MAX_MEM_SIZE): the order-0
    // context and its 256 states must fit, and every offset must fit in 32 bits.
    static constexpr u32 min_memory = u32{1} << 11;
    static constexpr u32 max_memory = 0xFFFFFFFF - 12 * 3;
    // decode_symbol: the end marker (an escape out of the order-0 context) and a data error.
    static constexpr int end_marker = -1;
    static constexpr int data_error = -2;

    ppmd7_model();
    ~ppmd7_model();
    ppmd7_model(const ppmd7_model&) = delete;
    ppmd7_model& operator=(const ppmd7_model&) = delete;

    // Provides `size` bytes of model memory (min_memory to max_memory). A block already
    // big enough is kept, so streams that change the size reuse it; the model counts only
    // `size` bytes of it, so it restarts where a block of exactly that size would. The
    // block is not cleared: like 7-Zip's model, this one reads no byte it has not written.
    // False for a size outside the range, which leaves the memory as it was, or when the
    // memory cannot be had. How much of a large block becomes resident before the model
    // writes to it depends on the allocator.
    [[nodiscard]] bool allocate(u32 size);
    void release();
    [[nodiscard]] bool allocated() const { return base_ != nullptr; }
    [[nodiscard]] u32 memory_size() const { return size_; }

    // Starts a fresh model of the given order (min_order to max_order) in the memory.
    // False, changing nothing, for another order or without memory.
    [[nodiscard]] bool init(unsigned order);

    // The next symbol (0-255), end_marker or data_error.
    int decode_symbol(ppmd7_range_decoder& rc);

private:
    // The tests' encoder (test/ppmd7_test_encoder.hh) codes symbols through this state.
    friend class ppmd7_test_encoder;

    static constexpr unsigned num_indexes = 4 + 4 + 4 + 26;
    static constexpr u32 unit_size = 12;

    struct see_context {
        u16 summ = 0;  // escape frequency, scaled
        u8 shift = 0;  // speed of its change
        u8 count = 0;  // symbols until the shift changes
    };

    // Memory access. Contexts are 12 bytes: number of states (u16), total frequency (u16)
    // or the symbol and frequency of a single state, the offset of the states (u32) or the
    // single state's successor, the offset of the suffix context (u32). States are 6
    // bytes: symbol, frequency, successor (u32 at byte 2). Free units start with the
    // offset of the next free unit; while gluing they hold a stamp (0 for free), their
    // length in units and the next free block.
    [[nodiscard]] u8 ld8(u32 at) const { return base_[at]; }
    [[nodiscard]] u16 ld16(u32 at) const {
        u16 v;
        std::memcpy(&v, base_ + at, 2);
        return v;
    }
    [[nodiscard]] u32 ld32(u32 at) const {
        u32 v;
        std::memcpy(&v, base_ + at, 4);
        return v;
    }
    void st8(u32 at, u8 v) { base_[at] = v; }
    void st16(u32 at, u16 v) { std::memcpy(base_ + at, &v, 2); }
    void st32(u32 at, u32 v) { std::memcpy(base_ + at, &v, 4); }

    [[nodiscard]] unsigned num_stats(u32 ctx) const { return ld16(ctx); }
    void set_num_stats(u32 ctx, unsigned n) { st16(ctx, static_cast<u16>(n)); }
    [[nodiscard]] unsigned summ_freq(u32 ctx) const { return ld16(ctx + 2); }
    void set_summ_freq(u32 ctx, unsigned v) { st16(ctx + 2, static_cast<u16>(v)); }
    [[nodiscard]] u32 stats(u32 ctx) const { return ld32(ctx + 4); }
    void set_stats(u32 ctx, u32 v) { st32(ctx + 4, v); }
    [[nodiscard]] u32 suffix(u32 ctx) const { return ld32(ctx + 8); }
    void set_suffix(u32 ctx, u32 v) { st32(ctx + 8, v); }
    [[nodiscard]] static u32 one_state(u32 ctx) { return ctx + 2; }

    [[nodiscard]] unsigned symbol(u32 s) const { return ld8(s); }
    void set_symbol(u32 s, unsigned v) { st8(s, static_cast<u8>(v)); }
    [[nodiscard]] unsigned freq(u32 s) const { return ld8(s + 1); }
    void set_freq(u32 s, unsigned v) { st8(s + 1, static_cast<u8>(v)); }
    [[nodiscard]] u32 successor(u32 s) const { return ld32(s + 2); }
    void set_successor(u32 s, u32 v) { st32(s + 2, v); }
    void copy_state(u32 to, u32 from) { std::memmove(base_ + to, base_ + from, 6); }
    void swap_states(u32 a, u32 b) {
        u8 tmp[6];
        std::memcpy(tmp, base_ + a, 6);
        std::memcpy(base_ + a, base_ + b, 6);
        std::memcpy(base_ + b, tmp, 6);
    }

    [[nodiscard]] unsigned units_of(unsigned index) const { return index_to_units_[index]; }
    [[nodiscard]] unsigned index_of(unsigned units) const { return units_to_index_[units - 1]; }
    [[nodiscard]] static u32 bytes_of(unsigned units) { return static_cast<u32>(units) * unit_size; }

    // Sub-allocator.
    void insert_node(u32 node, unsigned index);
    u32 remove_node(unsigned index);
    void split_block(u32 block, unsigned old_index, unsigned new_index);
    void glue_free_blocks();
    u32 alloc_units_rare(unsigned index);
    u32 alloc_units(unsigned index);

    // Model.
    void restart_model();
    u32 create_successors();
    void update_model();
    void rescale();
    void next_context();
    void update1();
    void update1_0();
    void update2();
    see_context* make_esc_freq(unsigned num_masked, u32& esc_freq);
    u16& bin_summ_for_current();

    u8* base_ = nullptr;
    u32 size_ = 0;      // the declared size the model counts in
    size_t capacity_ = 0;  // the block's size
    u32 align_offset_ = 0;

    u32 min_context_ = 0;
    u32 max_context_ = 0;
    u32 found_state_ = 0;
    unsigned order_fall_ = 0;
    unsigned init_esc_ = 0;
    unsigned prev_success_ = 0;
    unsigned max_order_ = 0;
    unsigned hi_bits_flag_ = 0;
    i32 run_length_ = 0;
    i32 init_rl_ = 0;

    u32 glue_count_ = 0;
    u32 text_ = 0;
    u32 units_start_ = 0;
    u32 lo_unit_ = 0;
    u32 hi_unit_ = 0;

    std::array<u8, num_indexes + 2> index_to_units_{};
    std::array<u8, 128> units_to_index_{};
    std::array<u32, num_indexes> free_list_{};
    std::array<u8, 256> ns_to_bs_index_{};
    std::array<u8, 256> ns_to_index_{};
    std::array<u8, 16> exp_escape_{};
    see_context dummy_see_{};
    see_context see_[25][16]{};
    u16 bin_summ_[128][64]{};
};

}  // namespace crate
