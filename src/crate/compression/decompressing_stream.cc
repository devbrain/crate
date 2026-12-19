#include <crate/core/decompressing_stream.hh>
#include <cstring>

namespace crate {

// ============================================================================
// decompressing_streambuf
// ============================================================================

decompressing_streambuf::decompressing_streambuf(
    std::istream& source,
    std::unique_ptr<decompressor> decomp,
    size_t input_buffer_size,
    size_t output_buffer_size,
    size_t expected_output_size
)
    : source_(&source),
      decompressor_(std::move(decomp)),
      input_buffer_(input_buffer_size),
      output_buffer_(output_buffer_size) {
    if (expected_output_size > 0 && decompressor_ && decompressor_->requires_output_size()) {
        decompressor_->set_expected_output_size(expected_output_size);
    }
    // Initialize with empty buffer - underflow will fill it
    setg(nullptr, nullptr, nullptr);
}

decompressing_streambuf::~decompressing_streambuf() = default;

decompressing_streambuf::decompressing_streambuf(decompressing_streambuf&&) noexcept = default;
decompressing_streambuf& decompressing_streambuf::operator=(decompressing_streambuf&&) noexcept = default;

bool decompressing_streambuf::fill_input_buffer() {
    if (source_exhausted_) return false;
    if (input_pos_) {
        input_size_ -= input_pos_;
        if (input_size_) {
            std::memmove(input_buffer_.data(), input_buffer_.data() + input_pos_, input_size_);
        }
        input_pos_ = 0;
    }

    const size_t space = input_buffer_.size() - input_size_;
    if (!space) return false;
    source_->read(reinterpret_cast<char*>(input_buffer_.data() + input_size_),
                  static_cast<std::streamsize>(space));
    if (source_->bad() || (source_->fail() && !source_->eof())) {
        has_error_ = true;
        last_error_ = error{error_code::ReadError};
        return false;
    }
    input_size_ += static_cast<size_t>(source_->gcount());
    source_exhausted_ = source_->eof();
    return source_->gcount() > 0 || source_exhausted_;
}

bool decompressing_streambuf::decompress_to_output() {
    while (!decompression_finished_ && !has_error_) {
        if (input_pos_ == input_size_ && !source_exhausted_) {
            fill_input_buffer();
            if (has_error_) return false;
        }

        auto input = byte_span(input_buffer_).subspan(input_pos_, input_size_ - input_pos_);
        auto result = decompressor_->decompress_some(input, output_buffer_, source_exhausted_);
        if (!result) {
            has_error_ = true;
            last_error_ = result.error();
            return false;
        }
        input_pos_ += result->bytes_read;
        decompression_finished_ = result->finished();
        if (result->bytes_written) {
            char* base = reinterpret_cast<char*>(output_buffer_.data());
            setg(base, base, base + result->bytes_written);
            return true;
        }
        if (decompression_finished_) break;
        // Header-only steps can consume several chunks before producing a byte.
        if (result->status == decode_status::needs_more_input && fill_input_buffer()) continue;
        if (!result->progressed() && !has_error_) {
            has_error_ = true;
            last_error_ = error{error_code::CorruptData, "Decompression stalled"};
        }
    }
    return false;
}

decompressing_streambuf::int_type decompressing_streambuf::underflow() {
    // If we still have data in the buffer, return it
    if (gptr() < egptr()) {
        return traits_type::to_int_type(*gptr());
    }

    // Try to decompress more data
    if (decompress_to_output()) {
        return traits_type::to_int_type(*gptr());
    }

    // End of stream or error
    return traits_type::eof();
}

// ============================================================================
// idecompressing_stream
// ============================================================================

idecompressing_stream::idecompressing_stream(
    std::istream& source,
    std::unique_ptr<decompressor> decomp,
    size_t input_buffer_size,
    size_t output_buffer_size,
    size_t expected_output_size
)
    : std::istream(nullptr),
      buf_(std::make_unique<decompressing_streambuf>(
          source, std::move(decomp), input_buffer_size, output_buffer_size, expected_output_size)) {
    rdbuf(buf_.get());
}

idecompressing_stream::~idecompressing_stream() = default;

idecompressing_stream::idecompressing_stream(idecompressing_stream&& other) noexcept
    : std::istream(std::move(static_cast<std::istream&>(other))),
      buf_(std::move(other.buf_)) {
    set_rdbuf(buf_.get());
}

idecompressing_stream& idecompressing_stream::operator=(idecompressing_stream&& other) noexcept {
    if (this != &other) {
        std::istream::operator=(std::move(static_cast<std::istream&>(other)));
        buf_ = std::move(other.buf_);
        set_rdbuf(buf_.get());
    }
    return *this;
}

bool idecompressing_stream::has_decompression_error() const {
    return buf_->has_error();
}

const error& idecompressing_stream::decompression_error() const {
    return buf_->last_error();
}

} // namespace crate
