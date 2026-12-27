#pragma once

#include "crate/compression/member_sequence.hh"
#include <crate/core/decompressor.hh>

#include <optional>
#include <string>

namespace crate::detail {

// What one call into a codec library, or into a decoder for one member, did.
struct library_call {
    size_t read = 0;
    size_t written = 0;
    bool ended = false;        // the stream, or the member, ended
    bool output_full = false;  // the library stopped for want of output space
};

// The stream_result for a call's totals. A call at final input that neither consumes
// nor produces while the library still wants input means the input ended early.
inline result_t<stream_result> finish_external(const char* codec, bool final, const library_call& call) {
    if (call.ended) return stream_result::done(call.read, call.written);
    if (call.output_full) return stream_result::need_output(call.read, call.written);
    if (final && !call.read && !call.written) {
        return make_unexpected(
            error{error_code::InputBufferUnderflow, std::string("Unexpected end of ") + codec + " input"});
    }
    return stream_result::need_input(call.read, call.written);
}

// Feeds a call's input and output to a codec library, member after member when the
// format has members, and reports done once at the end of the file.
class codec_stream {
public:
    // members: nullptr for formats that hold one stream.
    codec_stream(const char* codec, const member_sequence::format* members) : codec_(codec) {
        if (members) members_.emplace(*members);
    }

    void reset() {
        if (members_) members_->reset();
        finished_ = false;
        deferred_.reset();
    }

    // call(in, out) makes one library call and returns result_t<library_call>;
    // restart() prepares the library for the next member and returns void_result_t.
    template<class Call, class Restart>
    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final, Call&& call,
                                   Restart&& restart) {
        if (deferred_) return make_unexpected(*deferred_);
        if (finished_) return stream_result::done(0, 0);
        library_call total;
        // Members that ended in this call have been verified. An error after them waits
        // for the next call, which reports it until reset(), so the caller receives them.
        auto fail = [&](error problem) -> result_t<stream_result> {
            if (!total.written) return make_unexpected(std::move(problem));
            deferred_ = std::move(problem);
            return stream_result::need_input(total.read, total.written);
        };
        for (;;) {
            if (members_ && members_->between()) {
                auto next = members_->advance(input, total.read, final);
                if (!next) return fail(next.error());
                if (*next == member_sequence::step::more_input) {
                    return stream_result::need_input(total.read, total.written);
                }
                if (*next == member_sequence::step::end) {
                    finished_ = true;
                    return stream_result::done(total.read, total.written);
                }
                if (auto ready = restart(); !ready) return fail(ready.error());
            }
            const auto in = input.subspan(total.read);
            if (members_) {
                if (auto valid = members_->check(in); !valid) return fail(valid.error());
            }
            auto step = call(in, output.subspan(total.written));
            if (!step) return fail(step.error());
            if (members_) members_->consumed(in.first(step->read));
            total.read += step->read;
            total.written += step->written;
            if (step->ended && members_) {
                members_->member_ended();
                continue;
            }
            total.ended = step->ended;
            total.output_full = step->output_full;
            finished_ = step->ended;
            return finish_external(codec_, final, total);
        }
    }

private:
    const char* codec_;
    std::optional<member_sequence> members_;
    bool finished_ = false;
    std::optional<error> deferred_;
};

} // namespace crate::detail
