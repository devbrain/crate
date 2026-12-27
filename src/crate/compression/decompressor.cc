#include <crate/core/decompressor.hh>
#include <utility>

namespace crate {

decompressor::~decompressor() = default;

namespace {
    // Holds a decoder's progress callback back for one call, and restores it afterwards.
    class muted_progress {
    public:
        explicit muted_progress(decompressor::progress_callback_t& slot)
            : slot_(slot), saved_(std::exchange(slot, nullptr)) {}
        ~muted_progress() { slot_ = std::move(saved_); }
        muted_progress(const muted_progress&) = delete;
        muted_progress& operator=(const muted_progress&) = delete;

    private:
        decompressor::progress_callback_t& slot_;
        decompressor::progress_callback_t saved_;
    };
}

void decompressor::set_progress_callback(progress_callback_t cb) {
    progress_cb_ = std::move(cb);
}

void decompressor::note_output(size_t bytes, size_t total) const {
    if (bytes && progress_cb_) progress_cb_(bytes, total);
}

void decompressor::report_progress(size_t bytes_written, size_t total_expected) const {
    if (progress_cb_) {
        progress_cb_(bytes_written, total_expected);
    }
}

result_t<size_t> decompressor::decompress(byte_span input, mutable_byte_span output) {
    size_t total_read = 0;
    size_t total_written = 0;
    expected_size_scope scope(*this, output.size());
    const auto overflow = [] {
        return crate::make_unexpected(error{error_code::OutputBufferOverflow, "Output buffer too small"});
    };

    // A full buffer is too small only once the decoder writes past it. Until then a call
    // with one spare byte of room lets it report its end, or an error it found after the
    // output that filled the buffer: data after the last member, or input that ends inside
    // a trailer. Codec libraries make no progress without room, even through a trailer.
    // A byte the spare room takes is not output, so that call reports no progress.
    byte spare[1];
    for (;;) {
        auto remaining_input = input.subspan(total_read);
        auto remaining_output = output.subspan(total_written);
        const bool full = remaining_output.empty();

        auto result = [&] {
            if (!full) return decompress_some(remaining_input, remaining_output, true);
            muted_progress muted(progress_cb_);
            return decompress_some(remaining_input, mutable_byte_span(spare), true);
        }();
        if (!result) {
            return crate::make_unexpected(result.error());
        }
        if (full && result->bytes_written) {
            return overflow();
        }

        total_read += result->bytes_read;
        total_written += result->bytes_written;

        if (result->finished()) {
            break;
        }

        // If no progress was made, we're stuck
        if (!result->progressed()) {
            if (remaining_output.empty()) {
                return overflow();
            }
            return crate::make_unexpected(error{error_code::CorruptData, "Decompression stalled"});
        }
    }

    return total_written;
}

} // namespace crate
