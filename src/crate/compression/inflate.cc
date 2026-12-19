// Public header
#include <crate/compression/inflate.hh>

#include <algorithm>
#include <array>

// Configure miniz before including
#define MINIZ_NO_STDIO
#define MINIZ_NO_TIME
#define MINIZ_NO_ARCHIVE_APIS
#define MINIZ_NO_ARCHIVE_WRITING_APIS
#define MINIZ_NO_ZLIB_COMPATIBLE_NAMES
#define MINIZ_EXPORT
#include <miniz.h>

namespace crate {

namespace {

// Keep the dictionary across calls, even when the caller replaces its
// destination. Only the zlib wrapper needs the Adler-32 calculation.
class inflater {
public:
    explicit inflater(unsigned flags = 0) : flags_(flags) { tinfl_init(&stream_); }

    void reset() {
        tinfl_init(&stream_);
        window_.fill(0);
        offset_ = pending_ = 0;
        status_ = TINFL_STATUS_NEEDS_MORE_INPUT;
    }

    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final) {
        size_t read = 0, written = 0;
        const unsigned flags = final ? flags_ : flags_ | TINFL_FLAG_HAS_MORE_INPUT;
        for (;;) {
            if (status_ < 0)
                return make_unexpected(error{error_code::CorruptData, "DEFLATE decompression failed"});
            // Drain a contiguous run before allowing miniz to wrap the window.
            const auto n = std::min(pending_, output.size() - written);
            if (n) {
                std::copy_n(window_.data() + offset_, n, output.data() + written);
                written += n;
                pending_ -= n;
                offset_ = (offset_ + n) % window_.size();
            }
            if (!pending_ && status_ == TINFL_STATUS_DONE) return stream_result::done(read, written);
            if (written == output.size()) return stream_result::need_output(read, written);
            if (status_ == TINFL_STATUS_NEEDS_MORE_INPUT && read == input.size()) {
                if (final) return make_unexpected(error{error_code::CorruptData, "Incomplete DEFLATE stream"});
                return stream_result::need_input(read, written);
            }

            size_t available = input.size() - read;
            pending_ = window_.size() - offset_;
            status_ = tinfl_decompress(&stream_, input.data() + read, &available,
                                       window_.data(), window_.data() + offset_, &pending_, flags);
            read += available;
        }
    }

private:
    const unsigned flags_;
    tinfl_decompressor stream_{};
    std::array<byte, TINFL_LZ_DICT_SIZE> window_{};
    size_t offset_ = 0, pending_ = 0;
    tinfl_status status_ = TINFL_STATUS_NEEDS_MORE_INPUT;
};

} // namespace

struct inflate_decompressor::impl : inflater {};

inflate_decompressor::inflate_decompressor() : pimpl_(std::make_unique<impl>()) {}
inflate_decompressor::~inflate_decompressor() = default;
void inflate_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> inflate_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    auto result = pimpl_->decode(input, output, input_finished);
    if (result && result->bytes_written) report_progress(result->bytes_written);
    return result;
}

struct zlib_decompressor::impl : inflater {
    impl() : inflater(TINFL_FLAG_PARSE_ZLIB_HEADER) {}
};

zlib_decompressor::zlib_decompressor() : pimpl_(std::make_unique<impl>()) {}
zlib_decompressor::~zlib_decompressor() = default;
void zlib_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> zlib_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    auto result = pimpl_->decode(input, output, input_finished);
    if (result && result->bytes_written) report_progress(result->bytes_written);
    return result;
}

struct gzip_decompressor::impl : inflater {
    // Consume only header bytes. Optional fields can span any number of calls.
    struct header {
        size_t fixed = 0;
        u8 flags = 0;
        unsigned length_bytes = 0;
        unsigned extra = 0;
        unsigned crc_bytes = 0;

        bool complete() const { return fixed == 10 && flags == 0; }

        bool consume(byte c) {
            if (fixed < 10) {
                constexpr byte signature[] = {0x1f, 0x8b, 8};
                if (fixed < 3 && c != signature[fixed]) return false;
                if (fixed == 3) flags = c & 0x1e;
                ++fixed;
            } else if (flags & 4) { // FEXTRA
                if (length_bytes < 2) {
                    extra |= static_cast<unsigned>(c) << (8 * length_bytes++);
                } else {
                    --extra;
                }
                if (length_bytes == 2 && extra == 0) flags ^= 4;
            } else if (flags & 0x18) { // FNAME, then FCOMMENT
                if (!c) flags ^= (flags & 8) ? 8 : 16;
            } else if (++crc_bytes == 2) { // FHCRC
                flags = 0;
            }
            return true;
        }
    } prefix;

    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final) {
        size_t consumed = 0;
        while (!prefix.complete()) {
            if (consumed == input.size()) {
                if (final) return make_unexpected(error{error_code::CorruptData, "Truncated gzip header"});
                return stream_result::need_input(consumed, 0);
            }
            if (!prefix.consume(input[consumed++]))
                return make_unexpected(error{error_code::CorruptData, "Invalid gzip header"});
        }

        auto result = inflater::decode(input.subspan(consumed), output, final);
        if (result) result->bytes_read += consumed;
        return result;
    }

    void reset() {
        inflater::reset();
        prefix = {};
    }
};

gzip_decompressor::gzip_decompressor() : pimpl_(std::make_unique<impl>()) {}
gzip_decompressor::~gzip_decompressor() = default;
void gzip_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> gzip_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    auto result = pimpl_->decode(input, output, input_finished);
    if (result && result->bytes_written) report_progress(result->bytes_written);
    return result;
}

} // namespace crate
