#pragma once

#include <crate/core/decompressor.hh>

namespace crate {

/// Raw DEFLATE streaming decompressor (RFC 1951)
/// Decompresses raw deflate streams without any header/trailer. A stream that ends
/// early at final input fails with InputBufferUnderflow; code tables that zlib rejects
/// and codes the tables do not define fail with CorruptData.
class CRATE_EXPORT inflate_decompressor : public decompressor {
public:
    inflate_decompressor();
    ~inflate_decompressor() override;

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

/// Zlib streaming decompressor (RFC 1950)
/// Decompresses zlib-wrapped deflate streams (2-byte header, adler32 checksum), with
/// the same errors as inflate_decompressor.
class CRATE_EXPORT zlib_decompressor : public decompressor {
public:
    zlib_decompressor();
    ~zlib_decompressor() override;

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

/// Gzip streaming decompressor (RFC 1952)
/// Decompresses gzip-wrapped deflate streams (.gz files). Every member is decoded, as
/// gunzip does, so concatenated files and bgzip output decode completely. Each member's
/// CRC-32 and ISIZE trailer must match its output (InvalidChecksum otherwise). Input that
/// ends inside a member's header, DEFLATE data or trailer at final input is
/// InputBufferUnderflow; a member of a method other than DEFLATE is
/// UnsupportedCompression. Zero bytes after the last member are padding; any other byte
/// after it, like input that does not begin with the gzip signature, fails with
/// InvalidSignature. The decoder reports done only when the input is final. An error
/// found after members that ended in the same call is reported by the next call, so their
/// output arrives first.
class CRATE_EXPORT gzip_decompressor : public decompressor {
public:
    gzip_decompressor();
    ~gzip_decompressor() override;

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
