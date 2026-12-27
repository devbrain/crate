#pragma once

#include <crate/core/decompressor.hh>
#include <memory>

namespace crate {

/// RNC ProPack decompressor (streaming)
/// ProPack, by Rob Northen Computing, packed the data of many Amiga, Atari ST,
/// DOS and console games. The input is a whole RNC file: its 18-byte header
/// ("RNC", the method, sizes and CRCs) and the packed data. Methods 1 and 2
/// are decoded and method 0 is stored. The unpacked CRC from the header is
/// checked at the end (InvalidChecksum); files packed with a key fail with
/// PasswordRequired.
class CRATE_EXPORT rnc_decompressor : public decompressor {
public:
    rnc_decompressor();
    ~rnc_decompressor() override;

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

}  // namespace crate
