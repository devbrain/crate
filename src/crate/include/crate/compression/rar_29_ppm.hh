#pragma once

#include <crate/compression/ppmd7.hh>
#include <vector>

namespace crate {

// The PPM blocks of RAR 2.9-4.x compressed data: the block header, the model and its
// carry-over, and the escape codes in the decoded symbols. The LZ decoder that owns the
// window applies what this layer decodes. Section numbers refer to the RAR 2.9 PPM
// specification (rar29-ppmd.md).
class CRATE_EXPORT rar29_ppm {
public:
    // A symbol is decoded only with this many unread input bytes at hand, unless the input
    // is final, so it never needs bytes that have not arrived. One symbol normalises the
    // range decoder at most once per context it visits (at most 65) and each normalisation
    // shifts in at most 5 bytes; valid data reads a few bytes per symbol (§10 item 9).
    static constexpr size_t lookahead = 512;

    // Largest bytes per block header: flags, memory, escape and the 4 coder bytes (§3).
    static constexpr size_t max_header_size = 7;

    // How a block header ended (§3, §9).
    enum class header_status : u8 {
        ok,
        ran_out,       // a field lies past the end of the packed data
        order_invalid, // reset with order code 0
        no_model,      // no reset, and no model to continue
        no_memory,     // the model memory could not be allocated
        need_input,    // fewer than max_header_size bytes and the input is not final
    };

    // What decoding produced.
    enum class item_kind : u8 {
        literal,       // one output byte
        match,         // copy `length` bytes from `distance` back (§6 codes 4 and 5)
        filter,        // a filter record: filter_flags() and filter_code()
        block_end,     // code 0: the next block header follows at the read position
        member_end,    // code 2: the member's packed data ends
        model_failed,  // the model could not decode a symbol; the recovery model is set up
        empty_filter,  // a filter record of length 0; the model stays
        ran_out,       // a symbol was due after the data ran out; no model remains
        too_long,      // a symbol read past input that is not final (no valid data does)
        need_input,    // fewer than `lookahead` bytes and the input is not final
    };

    struct item {
        item_kind kind = item_kind::need_input;
        u8 value = 0;
        u32 distance = 0;
        u32 length = 0;
    };

    // A non-solid member, or the start of a stream: escape byte 2, no model (§8).
    void start_stream();

    // A member starts: escape sequences belong to one member (§8). The model and the
    // escape byte stay.
    void start_member();

    // Reads a block header at the start of `in`, whose first byte is the flags byte.
    header_status read_header(ppmd7_byte_source& in, bool final);

    // Decodes symbols until one item is complete, input runs short or decoding fails.
    item next(ppmd7_byte_source& in, bool final);

    [[nodiscard]] bool has_model() const { return has_model_; }
    // Whether the range decoder has read past the end of the final input, so that what
    // follows the last item lies past the end too (§7).
    [[nodiscard]] bool ran_past_end() const { return past_end_; }
    [[nodiscard]] u8 escape_byte() const { return escape_; }
    [[nodiscard]] const ppmd7_model& model() const { return model_; }

    [[nodiscard]] u8 filter_flags() const { return filter_flags_; }
    [[nodiscard]] const std::vector<u8>& filter_code() const { return filter_code_; }

private:
    // Where an escape sequence stands.
    enum class step : u8 { symbol, code, match, run, filter_flags, filter_length, filter_code };

    void make_recovery_model();

    ppmd7_model model_;
    ppmd7_range_decoder coder_;
    bool has_model_ = false;
    bool bad_start_ = false;  // the coder started with FF FF FF FF (§10 item 1)
    bool past_end_ = false;   // the coder has read past the end of the packed data
    u8 escape_ = 2;

    step step_ = step::symbol;
    unsigned arg_count_ = 0;
    u32 args_ = 0;
    u8 filter_flags_ = 0;
    u32 filter_length_ = 0;
    std::vector<u8> filter_code_;
};

}  // namespace crate
