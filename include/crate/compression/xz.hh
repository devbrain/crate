#pragma once

#include <crate/core/decompressor.hh>

namespace crate {

/// XZ streaming decompressor
/// Decompresses xz-compressed data (.xz files). Every stream is decoded, as xz does.
/// Stream padding, zero bytes in multiples of four, may follow each stream; padding of
/// another length is CorruptData, and any other byte after the last stream, like input
/// that does not begin with the xz signature, fails with InvalidSignature. The decoder
/// reports done only when the input is final, and input that ends inside a stream fails
/// with InputBufferUnderflow. An error found after streams that ended in the same call is
/// reported by the next call, so their output arrives first.
class CRATE_EXPORT xz_decompressor : public decompressor {
public:
    xz_decompressor();
    ~xz_decompressor() override;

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

/// LZMA-Alone streaming decompressor (.lzma files)
/// The format holds one stream: the decoder reports done at its end and leaves any
/// later bytes unread. Input that ends before it fails with InputBufferUnderflow.
class CRATE_EXPORT lzma_decompressor : public decompressor {
public:
    lzma_decompressor();
    ~lzma_decompressor() override;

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
