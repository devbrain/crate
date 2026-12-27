#pragma once

#include <crate/compression/rle90.hh>
#include <crate/core/decompressor.hh>

namespace crate {

// StuffIt method 1: RLE90. The stream has no end mark: a full output window ends a call
// before any further byte is read, since it may be the fork's declared size, and an escape
// cut from its count at the end of the input is an error.
class CRATE_EXPORT stuffit_rle_decompressor : public decompressor {
public:
    stuffit_rle_decompressor() = default;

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

    rle90 rle_;
    unsigned pending_ = 0;  // copies of rle_.value() still to write
};

}  // namespace crate
