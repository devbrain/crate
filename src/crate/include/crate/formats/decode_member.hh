#pragma once

#include <crate/core/error.hh>
#include <crate/core/types.hh>

namespace crate::detail {

enum class member_size { exact, allow_short };

// Legacy member decoders get one complete input and a fixed output window.
// Some formats terminate by marker and validate the actual bytes separately.
template<class Decoder>
result_t<byte_vector> decode_member(Decoder&& decoder, byte_span input, size_t size,
                                    member_size policy = member_size::exact) {
    byte_vector output(size);
    auto result = decoder.decompress_some(input, output, true);
    if (!result) return make_unexpected(result.error());
    if (result->bytes_written != size) {
        if (policy == member_size::exact || result->bytes_written > size) {
            return make_unexpected(error{error_code::CorruptData, "Incomplete decompression"});
        }
        output.resize(result->bytes_written);
    }
    return output;
}

} // namespace crate::detail
