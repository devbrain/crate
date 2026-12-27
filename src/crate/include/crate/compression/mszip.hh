#pragma once

#include <crate/core/decompressor.hh>
#include <crate/compression/deflate_stream.hh>

namespace crate {

// MSZIP frames: "CK" followed by a raw DEFLATE stream that ends with a final block. A
// folder of a cabinet is a sequence of frames whose matches may reach into earlier frames.
class CRATE_EXPORT mszip_decompressor : public decompressor {
public:
    mszip_decompressor();
    ~mszip_decompressor() override;

    // Decode one frame. Input after its final block is left unread.
    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    // Forget earlier frames; the next input starts a new folder.
    void reset() override;

    // Accept the next frame of the same folder, keeping the earlier output as history.
    void next_frame();

private:
    // The decoding step; decompress_some notes its output.
    result_t<stream_result> decode_some(byte_span input, mutable_byte_span output, bool input_finished);

    detail::deflate_stream inflater_;
    unsigned signature_ = 0;
};

} // namespace crate
