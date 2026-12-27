#pragma once

#include <crate/core/types.hh>
#include <crate/core/error.hh>
#include <crate/core/system.hh>
#include <functional>
#include <array>
#include <cstring>

namespace crate {

// Status of a streaming decompression operation (follows brotli pattern)
enum class decode_status : u8 {
    done,              // Decompression finished successfully
    needs_more_input,  // Need more input data to continue
    needs_more_output, // Output buffer full, need more space
};

// Result of a streaming decompression operation
struct stream_result {
    size_t bytes_read;      // Bytes consumed from input
    size_t bytes_written;   // Bytes written to output
    decode_status status;   // Current decoder status

    [[nodiscard]] bool progressed() const { return bytes_read || bytes_written; }

    // Convenience accessor for compatibility
    [[nodiscard]] bool finished() const { return status == decode_status::done; }

    // Helper constructors for common cases
    static stream_result done(size_t read, size_t written) {
        return {read, written, decode_status::done};
    }
    static stream_result need_input(size_t read, size_t written) {
        return {read, written, decode_status::needs_more_input};
    }
    static stream_result need_output(size_t read, size_t written) {
        return {read, written, decode_status::needs_more_output};
    }
};

namespace detail {
    // Compressed input that a stream driver has read ahead of its decoder; buffer[pos, size)
    // is unread. The driver reads into make_room() when the decoder wants more.
    struct input_window {
        byte_vector buffer;
        size_t pos = 0;
        size_t size = 0;

        explicit input_window(size_t capacity = 0) : buffer(capacity) {}

        [[nodiscard]] byte_span unread() const { return byte_span(buffer).subspan(pos, size - pos); }

        // Moves the unread bytes to the front and returns the room after them.
        [[nodiscard]] mutable_byte_span make_room() {
            if (pos) {
                size -= pos;
                if (size) std::memmove(buffer.data(), buffer.data() + pos, size);
                pos = 0;
            }
            return mutable_byte_span(buffer).subspan(size);
        }

        // A step that wants input before the source has ended gets more while there is room.
        [[nodiscard]] bool wants_refill(const stream_result& step, bool final) const {
            return step.status == decode_status::needs_more_input && !final && size - pos < buffer.size();
        }
    };
}

// Abstract decompressor interface with streaming as the core API
class CRATE_EXPORT decompressor {
public:
    virtual ~decompressor();

    // Progress callback: (bytes_written, total_expected). Each decompress_some call that
    // produces output calls it once: bytes_written is what that call produced, so callers
    // add the values up, and total_expected is the declared output size, or 0 when the
    // decoder knows none. Calls that produce nothing, or fail, do not call it, nor does
    // decompress() for the byte it lets a decoder write past a full buffer.
    using progress_callback_t = std::function<void(size_t bytes_written, size_t total_expected)>;

    // Set progress callback for byte-level progress reporting
    void set_progress_callback(progress_callback_t cb);

    // =========================================================================
    // Core streaming interface (must be implemented by derived classes)
    // =========================================================================

    // Decompress incrementally
    // @param input: Compressed input data (may be partial)
    // @param output: Buffer to write decompressed data
    // @param input_finished: True if this is the last input chunk
    // @return stream_result with bytes consumed/written and completion status
    [[nodiscard]] virtual result_t<stream_result> decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished = false
    ) = 0;

    // Reset decompressor state for reuse
    virtual void reset() = 0;

    // True streaming support (partial input/output across calls)
    [[nodiscard]] virtual bool supports_streaming() const { return false; }

    // Indicates streaming requires a known output size
    [[nodiscard]] virtual bool requires_output_size() const { return false; }

    // Set expected output size for bounded streaming
    virtual void set_expected_output_size(size_t /*size*/) {}

    // Clear expected output size for reuse
    virtual void clear_expected_output_size() {}

    // =========================================================================
    // Convenience one-shot interface (implemented in base class)
    // =========================================================================

    // Decompress all data from input to output in one call
    // This is a wrapper around decompress_some() for simple use cases
    // @param input: Complete compressed input data
    // @param output: Pre-sized buffer for decompressed output
    // @return Number of bytes written to output
    [[nodiscard]] result_t<size_t> decompress(byte_span input, mutable_byte_span output);

    // Decompress from a stream into an output stream.
    // Uses true streaming when supported, otherwise buffers the full input.
    template<InputStream Input>
    [[nodiscard]] result_t<size_t> decompress_stream(
        Input& input,
        output_stream& output,
        size_t expected_size = 0
    ) {
        if (requires_output_size() && !expected_size) {
            return crate::make_unexpected(error{
                error_code::InvalidParameter, "Expected size required for bounded decompression"
            });
        }
        if (!supports_streaming()) {
            byte_vector compressed;
            if (auto size = input.size(); size) {
                compressed.reserve(*size);
            }

            std::array<byte, 64 * 1024> buffer{};
            while (true) {
                auto read = input.read(mutable_byte_span{buffer.data(), buffer.size()});
                if (!read) {
                    return crate::make_unexpected(read.error());
                }
                if (*read == 0) {
                    break;
                }
                compressed.insert(compressed.end(), buffer.data(), buffer.data() + *read);
            }

            if (compressed.empty() && expected_size == 0) {
                return 0;
            }
            if (expected_size == 0) {
                return crate::make_unexpected(error{
                    error_code::InvalidParameter,
                    "Expected size required for buffered decompression"
                });
            }

            byte_vector decompressed(expected_size);
            auto result = decompress(compressed, decompressed);
            if (!result) {
                return crate::make_unexpected(result.error());
            }
            decompressed.resize(*result);

            auto write = output.write(decompressed);
            if (!write) {
                return crate::make_unexpected(write.error());
            }
            return *result;
        }

        expected_size_scope scope(*this, expected_size);
        detail::input_window window(64 * 1024);
        byte_vector output_buffer(64 * 1024);
        bool final = false;
        bool refill = true;
        size_t total_written = 0;

        for (;;) {
            if (refill && !final) {
                auto read = input.read(window.make_room());
                if (!read) return crate::make_unexpected(read.error());
                final = *read == 0;
                window.size += *read;
            }

            auto result = decompress_some(window.unread(), output_buffer, final);
            if (!result) return crate::make_unexpected(result.error());
            window.pos += result->bytes_read;
            if (result->bytes_written) {
                auto write = output.write(byte_span(output_buffer).first(result->bytes_written));
                if (!write) return crate::make_unexpected(write.error());
                total_written += result->bytes_written;
            }
            if (result->finished()) return total_written;

            refill = window.wants_refill(*result, final);
            if (!result->progressed() && !refill) {
                return crate::make_unexpected(error{error_code::CorruptData, "Decompression stalled"});
            }
        }
    }

private:
    // Buffered streams delegate to decompress(), which owns its own scope.
    class expected_size_scope {
    public:
        expected_size_scope(decompressor& decoder, size_t size)
            : decoder_(decoder.requires_output_size() ? &decoder : nullptr) {
            if (decoder_) decoder_->set_expected_output_size(size);
        }
        ~expected_size_scope() {
            if (decoder_) decoder_->clear_expected_output_size();
        }
        expected_size_scope(const expected_size_scope&) = delete;
        expected_size_scope& operator=(const expected_size_scope&) = delete;

    private:
        decompressor* decoder_;
    };

protected:
    // Reports what one decompress_some call produced, with the declared total or 0. A
    // call that produced nothing reports nothing.
    void note_output(size_t bytes, size_t total = 0) const;

    // Notes a successful call's output, then passes its result on.
    [[nodiscard]] result_t<stream_result> noted(result_t<stream_result> result, size_t total = 0) const {
        if (result) note_output(result->bytes_written, total);
        return result;
    }

    // Passes its arguments to the callback as they are.
    [[deprecated("use note_output, which reports each call's output once")]]
    void report_progress(size_t bytes_written, size_t total_expected = 0) const;

    progress_callback_t progress_cb_;
};

// Streaming decompressor that requires a known output size
class CRATE_EXPORT bounded_decompressor : public decompressor {
public:
    [[nodiscard]] bool supports_streaming() const override { return true; }
    [[nodiscard]] bool requires_output_size() const override { return true; }

    void set_expected_output_size(size_t size) override {
        expected_output_set_ = true;
        expected_output_size_ = size;
        total_output_ = 0;
    }

    void clear_expected_output_size() override {
        expected_output_set_ = false;
        expected_output_size_ = 0;
        total_output_ = 0;
    }

protected:
    [[nodiscard]] bool expected_output_set() const { return expected_output_set_; }
    [[nodiscard]] size_t expected_output_size() const { return expected_output_size_; }
    [[nodiscard]] size_t total_output_written() const { return total_output_; }

    [[nodiscard]] size_t output_limit(size_t capacity) const {
        if (total_output_ >= expected_output_size_) return 0;
        return std::min(capacity, expected_output_size_ - total_output_);
    }

    // The part of `output` a decode may fill before it reaches the expected size, which
    // must have been set.
    [[nodiscard]] result_t<mutable_byte_span> bounded_output(mutable_byte_span output) const {
        if (!expected_output_set_) {
            return crate::make_unexpected(error{
                error_code::InvalidParameter, "Expected size required for bounded decompression"
            });
        }
        return output.first(output_limit(output.size()));
    }

    [[nodiscard]] stream_result account_output(size_t read, size_t written, decode_status status) {
        advance_output(written);
        if (total_output_ >= expected_output_size_) status = decode_status::done;
        return {read, written, status};
    }

    void advance_output(size_t bytes) { total_output_ += bytes; }

private:
    bool expected_output_set_ = false;
    size_t expected_output_size_ = 0;
    size_t total_output_ = 0;
};

// Factory function type
using decompressor_factory [[deprecated("unused by Crate; will be removed")]] =
    std::unique_ptr<decompressor>(*)();

} // namespace crate
