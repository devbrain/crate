#include <crate/compression/lzw.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

lzw_decompressor::lzw_decompressor(format mode)
    : mode_(mode), max_bits_(mode == format::crunched ? 12 : mode == format::stuffit ? 14 : 13) {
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
    group_codes_ = 0;
    skip_bits_ = 0;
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
    return noted(decode_some(input, output, input_finished), expected_output_size());
}

result_t<stream_result> lzw_decompressor::decode_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    // Without an expected size, StuffIt decodes until the input ends.
    const bool bounded = mode_ != format::stuffit || expected_output_set();
    const auto window = bounded ? bounded_output(output) : result_t<mutable_byte_span>(output);
    if (!window) return make_unexpected(window.error());
    detail::decode_cursor io(input, *window);
    auto finish = [&](decode_status status) {
        const auto read = io.bytes_read();
        const auto written = io.bytes_written();
        auto result = bounded ? account_output(read, written, status) : stream_result{read, written, status};
        finished_ = result.finished();
        return result;
    };
    const auto exhausted = input_finished ? decode_status::done : decode_status::needs_more_input;
    if (finished_ || (bounded && total_output_written() == expected_output_size())) return stream_result::done(0, 0);
    if (header_pending_) {
        if (io.in == io.in_end) return finish(exhausted);
        ++io.in;
        header_pending_ = false;
    }
    for (;;) {
        while (repeats_ || !stack_.empty()) {
            if (io.out == io.out_end) return finish(decode_status::needs_more_output);
            if (repeats_) {
                *io.out++ = rle_.value();
                --repeats_;
                continue;
            }
            const byte value = stack_.back();
            stack_.pop_back();
            if (mode_ == format::crunched) {
                repeats_ = rle_.accept(value);
            } else {
                *io.out++ = value;
            }
        }
        if (bounded && total_output_written() + io.bytes_written() == expected_output_size()) return finish(decode_status::done);

        while (skip_bits_) {
            const unsigned n = std::min(skip_bits_, 24u);
            u32 ignored = 0;
            if (!reader_.try_read_bits(io.in, io.in_end, n, ignored)) return finish(exhausted);
            skip_bits_ -= n;
        }
        u32 code = 0;
        if (!reader_.try_read_bits(io.in, io.in_end, width_, code)) return finish(exhausted);
        group_codes_ = (group_codes_ + 1) % 8;
        if (code == 256) {
            // compress(1) writes codes in groups of eight and starts a new group
            // after a clear. Width changes need no skip: every code but the
            // first after a clear adds an entry, so a width change falls on a
            // group boundary.
            if (mode_ == format::stuffit && group_codes_) skip_bits_ = (8 - group_codes_) * width_;
            group_codes_ = 0;
            clear_dictionary();
        } else if (mode_ == format::zoo && code == 257) {
            return finish(decode_status::done);
        } else if (!expand(code)) {
            return make_unexpected(error{error_code::CorruptData, "Invalid LZW code"});
        }
    }
}

} // namespace crate
