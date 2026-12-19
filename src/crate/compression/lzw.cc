#include <crate/compression/lzw.hh>

namespace crate {

lzw_decompressor::lzw_decompressor(format mode)
    : mode_(mode), max_bits_(mode == format::crunched ? 12 : 13) {
    stack_.reserve(4096);
    reset();
}

void lzw_decompressor::clear_dictionary() {
    width_ = 9;
    next_ = mode_ == format::zoo ? 258 : 257;
    previous_ = capacity;
}

void lzw_decompressor::reset() {
    clear_expected_output_size();
    clear_dictionary();
    reader_.reset();
    stack_.clear();
    rle_ = {};
    repeats_ = 0;
    header_pending_ = mode_ == format::crunched;
    finished_ = false;
}

bool lzw_decompressor::expand(u32 code) {
    const auto original = code;
    if (previous_ == capacity && code >= 256) return false;
    if (code > next_) return false;
    if (code == next_) {
        // KwKwK encodes the previous string followed by its first byte.
        stack_.push_back(first_);
        code = previous_;
    }
    // Each prefix points to an older entry. Keep the reversed string on
    // the stack across output suspensions, even after growing the width.
    while (code >= 256) {
        stack_.push_back(suffix_[code]);
        code = prefix_[code];
    }
    first_ = static_cast<byte>(code);
    stack_.push_back(first_);
    if (previous_ != capacity && next_ < (1u << max_bits_)) {
        prefix_[next_] = static_cast<u16>(previous_);
        suffix_[next_++] = first_;
        if (width_ < max_bits_ && next_ == (1u << width_)) ++width_;
    }
    previous_ = original;
    return true;
}

result_t<stream_result> lzw_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    if (!expected_output_set()) {
        return make_unexpected(error{error_code::InvalidParameter, "Expected size required for LZW"});
    }
    const byte* ptr = input.data();
    const byte* end = ptr + input.size();
    const auto limit = output_limit(output.size());
    size_t written = 0;
    auto finish = [&](decode_status status) {
        auto result = account_output(static_cast<size_t>(ptr - input.data()), written, status);
        finished_ = result.finished();
        return result;
    };
    const auto exhausted = input_finished ? decode_status::done : decode_status::needs_more_input;
    if (finished_ || total_output_written() == expected_output_size()) return stream_result::done(0, 0);
    if (header_pending_) {
        if (ptr == end) return finish(exhausted);
        ++ptr;
        header_pending_ = false;
    }
    for (;;) {
        while (repeats_ || !stack_.empty()) {
            if (written == limit) return finish(decode_status::needs_more_output);
            if (repeats_) {
                output[written++] = rle_.value();
                --repeats_;
                continue;
            }
            const byte value = stack_.back();
            stack_.pop_back();
            if (mode_ == format::crunched) {
                repeats_ = rle_.accept(value);
            } else {
                output[written++] = value;
            }
        }
        if (total_output_written() + written == expected_output_size()) return finish(decode_status::done);

        u32 code = 0;
        if (!reader_.try_read_bits(ptr, end, width_, code)) return finish(exhausted);
        if (code == 256) {
            clear_dictionary();
        } else if (mode_ == format::zoo && code == 257) {
            return finish(decode_status::done);
        } else if (!expand(code)) {
            return make_unexpected(error{error_code::CorruptData, "Invalid LZW code"});
        }
    }
}

} // namespace crate
