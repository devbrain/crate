#pragma once

#include <crate/core/decompressor.hh>

namespace crate {

/// Zstandard (zstd) streaming decompressor
/// Decompresses zstd-compressed data (.zst files). Every frame is decoded and skippable
/// frames are skipped, so concatenated files and pzstd output decode completely. Zero
/// bytes after the last frame are padding; any other byte after it, like input that does
/// not begin with a frame's magic number, fails with InvalidSignature. The decoder
/// reports done only when the input is final, and input that ends inside a frame fails
/// with InputBufferUnderflow. An error found after frames that ended in the same call is
/// reported by the next call, so their output arrives first.
class CRATE_EXPORT zstd_decompressor : public decompressor {
public:
    zstd_decompressor();
    ~zstd_decompressor() override;

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    void reset() override;

private:
    struct impl;
    std::unique_ptr<impl> pimpl_;
};

} // namespace crate
