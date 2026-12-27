#include <crate/compression/mszip.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

namespace {
    constexpr byte SIGNATURE[] = {'C', 'K'};
}

mszip_decompressor::mszip_decompressor() : inflater_(detail::deflate_stream::format::mszip) {}

mszip_decompressor::~mszip_decompressor() = default;

void mszip_decompressor::reset() {
    inflater_.reset();
    signature_ = 0;
}

void mszip_decompressor::next_frame() {
    inflater_.restart();
    signature_ = 0;
}

result_t<stream_result> mszip_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished));
}

result_t<stream_result> mszip_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    size_t read = 0;
    for (; signature_ < std::size(SIGNATURE); ++signature_, ++read) {
        if (read == input.size()) {
            if (input_finished) {
                return crate::make_unexpected(detail::unexpected_end("MSZIP"));
            }
            return stream_result::need_input(read, 0);
        }
        if (input[read] != SIGNATURE[signature_]) {
            return crate::make_unexpected(error{error_code::InvalidSignature, "Missing MSZIP 'CK' signature"});
        }
    }

    auto result = inflater_.decode(input.subspan(read), output, input_finished);
    if (!result) {
        switch (inflater_.last_failure()) {
            case detail::deflate_stream::failure::truncated:
                return crate::make_unexpected(detail::unexpected_end("MSZIP"));
            case detail::deflate_stream::failure::reserved_block:
                return crate::make_unexpected(error{error_code::InvalidBlockType, "MSZIP reserved block type 3"});
            case detail::deflate_stream::failure::distance:
                return crate::make_unexpected(error{error_code::InvalidMatchDistance, "Invalid MSZIP match distance"});
            case detail::deflate_stream::failure::oversized:
                return crate::make_unexpected(error{error_code::CorruptData, "MSZIP frame exceeds 32 KiB"});
            default:
                return result;
        }
    }
    result->bytes_read += read;
    return result;
}

} // namespace crate
