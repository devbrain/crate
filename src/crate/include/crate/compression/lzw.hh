#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <crate/compression/rle90.hh>
#include <array>

namespace crate {

// ARC, ZOO and StuffIt share a little-endian variable-width dictionary. The
// formats differ in reserved codes, maximum width, ARC's optional RLE90 layer
// and the code groups StuffIt inherits from compress(1).
class CRATE_EXPORT lzw_decompressor : public bounded_decompressor {
public:
    enum class format { crunched, squashed, zoo, stuffit };
    explicit lzw_decompressor(format mode);

    result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                            bool input_finished = false) override;
    // A StuffIt fork ends with its input, so StuffIt needs no expected size.
    [[nodiscard]] bool requires_output_size() const override { return mode_ != format::stuffit; }
    void reset() override;

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    void clear_dictionary();
    bool expand(u32 code);

    static constexpr u32 capacity = 1u << 14;
    const format mode_;
    const unsigned max_bits_;
    lsb_reader reader_;
    bool header_pending_ = false;
    bool finished_ = false;
    unsigned width_ = 9;
    u32 next_ = 0;
    u32 previous_ = capacity;
    byte first_ = 0;
    std::array<u16, capacity> prefix_{};
    std::array<byte, capacity> suffix_{};
    byte_vector stack_;
    rle90 rle_;
    unsigned repeats_ = 0;
    // StuffIt codes read in the current group of eight, and the rest of a group
    // still to skip after a clear.
    unsigned group_codes_ = 0;
    unsigned skip_bits_ = 0;
};

} // namespace crate
