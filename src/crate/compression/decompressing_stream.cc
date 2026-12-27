#include <crate/core/decompressing_stream.hh>
#include <algorithm>

namespace crate {

namespace {
    // The input buffer grows no further than this on its own, the size decompress_stream
    // reads with; a larger buffer requested by the caller does not grow.
    constexpr size_t MAX_INPUT_BUFFER_GROWTH = 64 * 1024;

    const error no_error{error_code::Success};

    // A moved-from stream keeps no buffer, so reading it fails with badbit, without an
    // exception from the mask it may have taken over.
    void detach(std::istream& moved) noexcept {
        moved.exceptions(std::ios_base::goodbit);
        moved.rdbuf(nullptr);
    }
}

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
      input_(input_buffer_size),
      output_buffer_(output_buffer_size) {
    if (expected_output_size > 0 && decompressor_ && decompressor_->requires_output_size()) {
        decompressor_->set_expected_output_size(expected_output_size);
    }
    // Initialize with empty buffer - underflow will fill it
    setg(nullptr, nullptr, nullptr);
}

decompressing_streambuf::~decompressing_streambuf() = default;

// The get area points into output_buffer_, whose storage moves with it.
decompressing_streambuf::decompressing_streambuf(decompressing_streambuf&& other) noexcept
    : std::streambuf(other),
      source_(other.source_),
      decompressor_(std::move(other.decompressor_)),
      input_(std::move(other.input_)),
      output_buffer_(std::move(other.output_buffer_)),
      refill_(other.refill_),
      source_exhausted_(other.source_exhausted_),
      decompression_finished_(other.decompression_finished_),
      last_error_(std::move(other.last_error_)) {
    other.clear_after_move();
}

decompressing_streambuf& decompressing_streambuf::operator=(decompressing_streambuf&& other) noexcept {
    if (this != &other) {
        std::streambuf::operator=(other);
        source_ = other.source_;
        decompressor_ = std::move(other.decompressor_);
        input_ = std::move(other.input_);
        output_buffer_ = std::move(other.output_buffer_);
        refill_ = other.refill_;
        source_exhausted_ = other.source_exhausted_;
        decompression_finished_ = other.decompression_finished_;
        last_error_ = std::move(other.last_error_);
        other.clear_after_move();
    }
    return *this;
}

void decompressing_streambuf::clear_after_move() noexcept {
    setg(nullptr, nullptr, nullptr);
    decompressor_.reset();
    input_ = detail::input_window{};
    output_buffer_.clear();
    refill_ = false;
    source_exhausted_ = true;
    decompression_finished_ = true;
    last_error_.reset();
}

const error& decompressing_streambuf::last_error() const { return last_error_ ? *last_error_ : no_error; }

void decompressing_streambuf::fill_input_buffer() {
    const auto space = input_.make_room();
    if (space.empty()) return;
    source_->read(reinterpret_cast<char*>(space.data()), static_cast<std::streamsize>(space.size()));
    if (source_->bad() || (source_->fail() && !source_->eof())) {
        last_error_ = error{error_code::ReadError, "Reading the compressed input failed"};
        return;
    }
    input_.size += static_cast<size_t>(source_->gcount());
    source_exhausted_ = source_->eof();
}

bool decompressing_streambuf::decompress_to_output() {
    while (!decompression_finished_ && !last_error_) {
        if (refill_) {
            fill_input_buffer();
            if (last_error_) return false;
        }

        auto result = decompressor_->decompress_some(input_.unread(), output_buffer_, source_exhausted_);
        if (!result) {
            last_error_ = result.error();
            return false;
        }
        input_.pos += result->bytes_read;
        decompression_finished_ = result->finished();
        refill_ = input_.wants_refill(*result, source_exhausted_);
        if (result->bytes_written) {
            char* base = reinterpret_cast<char*>(output_buffer_.data());
            setg(base, base, base + result->bytes_written);
            return true;
        }
        if (!decompression_finished_ && !refill_ && !result->progressed()) {
            // A decoder that waits for a whole token consumes nothing from a full
            // buffer shorter than the token, so grow the buffer before calling it a stall.
            if (result->status == decode_status::needs_more_input && !source_exhausted_ &&
                input_.buffer.size() < MAX_INPUT_BUFFER_GROWTH) {
                input_.buffer.resize(std::min(MAX_INPUT_BUFFER_GROWTH, std::max<size_t>(1, 2 * input_.buffer.size())));
                refill_ = true;
            } else {
                last_error_ = error{error_code::CorruptData, "Decompression stalled"};
            }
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

// The moved-from stream would otherwise still read through the buffer it gave away.
idecompressing_stream::idecompressing_stream(idecompressing_stream&& other) noexcept
    : std::istream(std::move(static_cast<std::istream&>(other))),
      buf_(std::move(other.buf_)) {
    set_rdbuf(buf_.get());
    detach(other);
}

idecompressing_stream& idecompressing_stream::operator=(idecompressing_stream&& other) noexcept {
    if (this != &other) {
        std::istream::operator=(std::move(static_cast<std::istream&>(other)));
        buf_ = std::move(other.buf_);
        set_rdbuf(buf_.get());
        detach(other);
    }
    return *this;
}

bool idecompressing_stream::has_decompression_error() const {
    return buf_ && buf_->has_error();
}

const error& idecompressing_stream::decompression_error() const {
    return buf_ ? buf_->last_error() : no_error;
}

} // namespace crate
