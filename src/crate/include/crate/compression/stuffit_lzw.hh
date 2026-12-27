#pragma once

#include <crate/compression/lzw.hh>

namespace crate {

// StuffIt method 2: compress(1) block-mode LZW with codes of up to 14 bits,
// without the .Z header.
class CRATE_EXPORT stuffit_lzw_decompressor final : public lzw_decompressor {
public:
    stuffit_lzw_decompressor() : lzw_decompressor(format::stuffit) {}
};

}  // namespace crate
