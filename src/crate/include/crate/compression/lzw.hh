#pragma once

#include <crate/core/bit_reader.hh>
#include <crate/core/decompressor.hh>
#include <crate/formats/arc_internal.hh>
#include <array>

namespace crate {

// ARC and ZOO share a little-endian variable-width dictionary. The formats
// differ in reserved codes, maximum width and ARC's optional RLE90 layer.
class CRATE_EXPORT lzw_decompressor final : public bounded_decompressor {
public:
    enum class format { crunched, squashed, zoo };
    explicit lzw_decompressor(format mode);

    result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                            bool input_finished = false) override;
    void reset() override;

private:
    void clear_dictionary();
    bool expand(u32 code);

    static constexpr u32 capacity = 1u << 13;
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
    arc::rle90 rle_;
    unsigned repeats_ = 0;
};

} // namespace crate
