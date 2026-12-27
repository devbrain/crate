#pragma once

#include <crate/core/decompressor.hh>
#include <crate/core/system.hh>
#include <istream>
#include <memory>
#include <optional>
#include <vector>

namespace crate {

// Custom streambuf that decompresses data on-demand from a source stream
class CRATE_EXPORT decompressing_streambuf : public std::streambuf {
public:
    // Construct with source stream and decompressor
    // @param source: Input stream containing compressed data
    // @param decompressor: Decompressor instance
    // @param input_buffer_size: Size of internal compressed data buffer; a smaller one
    //        grows, up to 64 KiB, when the decoder needs more unread input than it holds
    // @param output_buffer_size: Size of internal decompressed data buffer
    // @param expected_output_size: Required for bounded decompressors (0 = unknown)
    decompressing_streambuf(
        std::istream& source,
        std::unique_ptr<decompressor> decomp,
        size_t input_buffer_size = 8192,
        size_t output_buffer_size = 8192,
        size_t expected_output_size = 0
    );

    ~decompressing_streambuf() override;

    // Non-copyable
    decompressing_streambuf(const decompressing_streambuf&) = delete;
    decompressing_streambuf& operator=(const decompressing_streambuf&) = delete;

    // Movable. A moved-from buffer is at its end and has no error.
    decompressing_streambuf(decompressing_streambuf&&) noexcept;
    decompressing_streambuf& operator=(decompressing_streambuf&&) noexcept;

    // Check if an error occurred during decompression
    [[nodiscard]] bool has_error() const { return last_error_.has_value(); }
    // The error, or one with error_code::Success when there is none.
    [[nodiscard]] const error& last_error() const;

protected:
    // Called when input buffer is exhausted
    int_type underflow() override;

private:
    // Read more compressed data from source into input buffer
    void fill_input_buffer();

    // Decompress data into output buffer
    bool decompress_to_output();

    // Leaves a moved-from buffer empty, at its end.
    void clear_after_move() noexcept;

    std::istream* source_;
    std::unique_ptr<decompressor> decompressor_;

    detail::input_window input_;
    byte_vector output_buffer_;

    bool refill_ = true;
    bool source_exhausted_ = false;
    bool decompression_finished_ = false;
    std::optional<error> last_error_;
};

// istream that reads decompressed data from a compressed source stream
class CRATE_EXPORT idecompressing_stream : public std::istream {
public:
    // Construct with source stream and decompressor
    idecompressing_stream(
        std::istream& source,
        std::unique_ptr<decompressor> decomp,
        size_t input_buffer_size = 8192,
        size_t output_buffer_size = 8192,
        size_t expected_output_size = 0
    );

    ~idecompressing_stream() override;

    // Non-copyable
    idecompressing_stream(const idecompressing_stream&) = delete;
    idecompressing_stream& operator=(const idecompressing_stream&) = delete;

    // Movable. A moved-from stream has no buffer: it reads nothing (badbit) and has no
    // error.
    idecompressing_stream(idecompressing_stream&&) noexcept;
    idecompressing_stream& operator=(idecompressing_stream&&) noexcept;

    // Check if a decompression error occurred
    [[nodiscard]] bool has_decompression_error() const;
    // The error, or one with error_code::Success when there is none.
    [[nodiscard]] const error& decompression_error() const;

private:
    std::unique_ptr<decompressing_streambuf> buf_;
};

} // namespace crate
