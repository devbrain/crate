#pragma once

#include <crate/core/decompressor.hh>

namespace crate {

/// Bzip2 streaming decompressor
/// Decompresses bzip2-compressed data (.bz2 files). Every stream is decoded, so
/// concatenated files and pbzip2 output decode completely. Zero bytes after the last
/// stream are padding; any other byte after it, like input that does not begin with the
/// bzip2 signature, fails with InvalidSignature. The decoder reports done only when the
/// input is final, and input that ends inside a stream fails with InputBufferUnderflow.
/// An error found after streams that ended in the same call is reported by the next call,
/// so their output arrives first.
class CRATE_EXPORT bzip2_decompressor : public decompressor {
public:
    bzip2_decompressor();
    ~bzip2_decompressor() override;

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
