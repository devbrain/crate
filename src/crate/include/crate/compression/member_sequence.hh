#pragma once

#include <crate/core/decompressor.hh>

#include <algorithm>
#include <array>
#include <string>

namespace crate::detail {

// Where a decoder stands in a file of concatenated members, as gzip, bzip2, zstd and xz
// files may hold. The file must begin with a member's signature. After a member ends,
// zero bytes are padding and any other byte must begin the next member's signature; the
// file ends only at final input. Padding ends the file, except where padding_unit is set
// (xz): there it comes in multiples of that many bytes and may precede another member.
class member_sequence {
public:
    struct format {
        const char* codec;       // "gzip"
        const char* member;      // "member", "stream" or "frame"
        size_t signature_size;   // at most 8
        bool (*signature)(byte_span prefix);  // whether prefix can begin a member
        size_t padding_unit = 0;
    };

    enum class step { member, end, more_input };

    explicit member_sequence(const format& codec) : format_(&codec) {}

    // Back to the first member.
    void reset() {
        state_ = state::signature;
        first_ = true;
        padding_ = 0;
        seen_ = 0;
    }

    void member_ended() {
        state_ = state::between;
        first_ = false;
        padding_ = 0;
    }

    [[nodiscard]] bool between() const { return state_ == state::between; }

    // Between members: consumes padding from input[read...]. `member` means the decoder
    // starts the next member at input[read], `end` that the file ended at final input,
    // and `more_input` that the input ran out first.
    result_t<step> advance(byte_span input, size_t& read, bool final) {
        while (read < input.size() && input[read] == 0) {
            ++read;
            ++padding_;
        }
        const bool aligned = !format_->padding_unit || padding_ % format_->padding_unit == 0;
        if (read == input.size()) {
            if (!final) return step::more_input;
            if (!aligned) return make_unexpected(misaligned_padding());
            return step::end;
        }
        if (padding_ && !format_->padding_unit) return make_unexpected(trailing_data());
        if (!aligned) return make_unexpected(misaligned_padding());
        state_ = state::signature;
        padding_ = 0;
        seen_ = 0;
        return step::member;
    }

    // Before the decoder reads `next` from a member: fails when those bytes cannot
    // continue its signature. The library would only see some of them in time.
    [[nodiscard]] void_result_t check(byte_span next) const {
        if (state_ != state::signature) return {};
        auto prefix = signature_;
        const size_t n = std::min(next.size(), format_->signature_size - seen_);
        std::copy_n(next.begin(), n, prefix.begin() + seen_);
        if (!format_->signature(byte_span(prefix).first(seen_ + n))) {
            return make_unexpected(first_ ? not_this_format() : trailing_data());
        }
        return {};
    }

    // The decoder read `used`, the next bytes of the current member.
    void consumed(byte_span used) {
        if (state_ != state::signature) return;
        const size_t n = std::min(used.size(), format_->signature_size - seen_);
        std::copy_n(used.begin(), n, signature_.begin() + seen_);
        seen_ += n;
        if (seen_ == format_->signature_size) state_ = state::member;
    }

private:
    enum class state : u8 { between, signature, member };

    [[nodiscard]] error not_this_format() const {
        return error{error_code::InvalidSignature, std::string("Missing ") + format_->codec + " signature"};
    }

    [[nodiscard]] error trailing_data() const {
        return error{error_code::InvalidSignature,
                     std::string("Data follows the last ") + format_->codec + " " + format_->member};
    }

    [[nodiscard]] error misaligned_padding() const {
        return error{error_code::CorruptData, std::string(format_->codec) + " " + format_->member +
                                                  " padding is not a multiple of " +
                                                  std::to_string(format_->padding_unit) + " bytes"};
    }

    const format* format_;
    state state_ = state::signature;
    bool first_ = true;
    size_t padding_ = 0;
    std::array<byte, 8> signature_{};
    size_t seen_ = 0;
};

} // namespace crate::detail
