#pragma once

#include <crate/core/decompressor.hh>
#include <algorithm>
#include <new>
#include <string>
#include <string_view>

namespace crate::detail {

// Runs a decode whose output grows with the decoded bytes. Memory running out there is an
// error of the result, never an exception.
template<class Decode>
auto catch_out_of_memory(Decode&& decode) -> decltype(decode()) {
    try {
        return decode();
    } catch (const std::bad_alloc&) {
        return make_unexpected(error{error_code::AllocationLimitExceeded, "Out of memory for the decoded member"});
    }
}

// How a whole member's stream ends relative to its declared size.
enum class member_end {
    exact,       // The declared size ends the member; a stream that stops short is corrupt.
    allow_short, // The declared size ends the member; the stream may stop short.
    must_finish, // The stream must end within the declared size; more output overflows.
};

// The smallest piece a whole member's output grows by.
inline constexpr size_t member_min_step = 64 * 1024;

// Makes room for `need` bytes in an output that holds a member of at most `room` bytes from
// `start` on. Capacity grows from 64 KiB and at least doubles, so a corrupt header's size
// claims no memory before an eighth of it has arrived; from then on it takes all of the
// room, so the last copy moves little and a member read alone peaks at its declared size.
// Past the room it grows only by what the output held before, which keeps appending one
// member after another linear.
inline void reserve_member_room(byte_vector& output, size_t start, size_t room, size_t need) {
    if (need <= output.capacity()) return;
    const size_t end_of_member = start + room;
    size_t target = std::max({need, 2 * output.capacity(), start + std::min(room, member_min_step)});
    if (output.size() - start >= room / 8) target = std::max(target, end_of_member);
    if (need <= end_of_member) target = std::min(target, end_of_member + start);
    output.reserve(target);
}

// Collects a member written piece by piece in memory that grows like reserve_member_room's:
// the declared size bounds it but claims none of it up front.
class member_output_stream final : public output_stream {
public:
    explicit member_output_stream(size_t declared) : declared_(declared) {}

    void_result_t write(byte_span data) override {
        reserve_member_room(data_, 0, declared_, data_.size() + data.size());
        data_.insert(data_.end(), data.begin(), data.end());
        return {};
    }

    [[nodiscard]] byte_vector take() { return std::move(data_); }

private:
    size_t declared_;
    byte_vector data_;
};

// Decodes a whole member from one complete input and appends it to `output`, which grows
// with the bytes produced (reserve_member_room) up to the declared size. A decoder that
// requires its output size is bounded by the declared size, so reaching it ends the
// member. Returns the bytes appended.
inline result_t<size_t> decode_member(decompressor& decoder, byte_span input, size_t declared, member_end end,
                                      byte_vector& output) {
    const bool bounded = decoder.requires_output_size();
    // An unbounded stream that must end gets one byte of room to show that it goes on.
    const size_t room = declared + (end == member_end::must_finish && !bounded ? 1 : 0);
    const size_t start = output.size();
    if (bounded) decoder.set_expected_output_size(declared);
    auto outcome = [&]() -> result_t<size_t> {
        for (size_t read = 0;;) {
            const size_t written = output.size() - start;
            if (written == declared && (end != member_end::must_finish || bounded)) break;
            if (written > declared) break;
            const size_t window = std::min(room - written, std::max(written, member_min_step));
            const size_t need = start + written + window;
            reserve_member_room(output, start, room, need);
            output.resize(need);
            auto result = decoder.decompress_some(input.subspan(read), mutable_byte_span(output).subspan(start + written),
                                                  true);
            if (!result) return make_unexpected(result.error());
            read += result->bytes_read;
            output.resize(start + written + result->bytes_written);
            if (result->finished()) break;
            // Like a single call into the whole member, a decoder that leaves its window
            // unfilled without asking for more room has used up the input.
            if (end != member_end::must_finish && result->bytes_written < window &&
                result->status != decode_status::needs_more_output) {
                break;
            }
            if (!result->progressed()) {
                return make_unexpected(error{error_code::CorruptData, "Decompression stalled"});
            }
        }
        const size_t written = output.size() - start;
        if (written > declared) {
            return make_unexpected(error{error_code::OutputBufferOverflow, "Member data continues past its declared size"});
        }
        if (end == member_end::exact && written < declared) {
            return make_unexpected(error{error_code::CorruptData, "Incomplete decompression"});
        }
        return written;
    };
    auto result = catch_out_of_memory(outcome);
    if (bounded) decoder.clear_expected_output_size();
    if (!result) output.resize(start);
    return result;
}

inline result_t<byte_vector> decode_member(decompressor& decoder, byte_span input, size_t declared, member_end end) {
    byte_vector output;
    auto result = decode_member(decoder, input, declared, end, output);
    if (!result) return make_unexpected(result.error());
    return output;
}

// A member whose `codec` data decodes to fewer bytes than the member declares.
inline error short_member(std::string_view codec) {
    return error{error_code::InputBufferUnderflow, std::string(codec) + " data ends before the member's declared size"};
}

// Decodes a whole member from one complete input into `out`, which receives exactly the
// declared size, for a stream that does not mark its end, so the declared size ends it:
// the decoder never has room past that size. A stream that ends short of it fails, as
// does one that would go on to decode more; bytes after it that decode to nothing, or to
// no valid block, pad the packed size. Returns the bytes written.
inline result_t<size_t> stream_member(decompressor& decoder, byte_span input, size_t declared, output_stream& out,
                                      std::string_view codec) {
    byte_vector buffer(std::min(declared, member_min_step));
    size_t read = 0;
    size_t written = 0;
    while (written < declared) {
        const size_t room = std::min(buffer.size(), declared - written);
        auto result = decoder.decompress_some(input.subspan(read), mutable_byte_span(buffer.data(), room), true);
        if (!result) return make_unexpected(result.error());
        read += result->bytes_read;
        if (result->bytes_written) {
            auto write = out.write(byte_span(buffer.data(), result->bytes_written));
            if (!write) return make_unexpected(write.error());
            written += result->bytes_written;
        }
        if (written == declared) break;
        if (result->finished()) return make_unexpected(short_member(codec));
        if (!result->progressed()) return make_unexpected(error{error_code::CorruptData, "Decompression stalled"});
    }
    // One byte of room shows whether the stream goes on past the member. Padding that
    // fails to decode follows a complete member.
    byte spare[1];
    auto more = decoder.decompress_some(input.subspan(read), mutable_byte_span(spare), true);
    if (more && more->bytes_written) {
        return make_unexpected(error{error_code::OutputBufferOverflow, "Member data continues past its declared size"});
    }
    return written;
}

}  // namespace crate::detail
