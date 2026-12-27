#pragma once

#include <crate/core/decompressor.hh>

namespace crate {

/// PKWARE DCL Explode decompressor
/// Decompresses data compressed with the PKWARE Data Compression Library (DCL).
/// This format is sometimes called "implode/explode" and uses LZ77 with
/// predefined Huffman tables. It is used in ZIP files as compression method 10
/// and in various game archives (MPQ, etc).
///
/// Note: This is NOT the same as ZIP's "implode" compression method 6.
///
/// Streaming decompressor for PKWARE DCL Explode data.
class CRATE_EXPORT explode_decompressor : public decompressor {
public:
    explode_decompressor();
    ~explode_decompressor() override;

    result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) override;

    [[nodiscard]] bool supports_streaming() const override { return true; }

    void reset() override;

    // A caller that knows the output's size may set it: reaching it ends the stream, with
    // or without the end code, and an end code or the end of the input before it is a
    // short stream. reset() keeps it. Without a size, only the end code ends the stream;
    // none is ever required.
    void set_expected_output_size(size_t size) override;
    void clear_expected_output_size() override;

private:
    struct impl;
    std::unique_ptr<impl> pimpl_;
};

} // namespace crate
