#include <crate/compression/xz.hh>
#include <lzma.h>

namespace crate {
namespace {

enum class container { xz, alone };

class lzma_state {
public:
    explicit lzma_state(container format) : format_(format) { reset(); }
    ~lzma_state() { lzma_end(&stream_); }
    lzma_state(const lzma_state&) = delete;
    lzma_state& operator=(const lzma_state&) = delete;

    void reset() {
        lzma_end(&stream_);
        stream_ = LZMA_STREAM_INIT;
        const auto status = format_ == container::xz
            ? lzma_stream_decoder(&stream_, UINT64_MAX, LZMA_CONCATENATED)
            : lzma_alone_decoder(&stream_, UINT64_MAX);
        initialized_ = status == LZMA_OK;
        finished_ = false;
    }

    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final) {
        const char* name = format_ == container::xz ? "xz" : "lzma";
        if (!initialized_) {
            return make_unexpected(error{error_code::CorruptData, std::string(name) + " initialization failed"});
        }
        if (finished_) return stream_result::done(0, 0);

        stream_.next_in = input.data();
        stream_.avail_in = input.size();
        stream_.next_out = output.data();
        stream_.avail_out = output.size();
        const auto status = lzma_code(&stream_, final ? LZMA_FINISH : LZMA_RUN);
        const size_t read = input.size() - stream_.avail_in;
        const size_t written = output.size() - stream_.avail_out;
        if (status == LZMA_STREAM_END) {
            finished_ = true;
            return stream_result::done(read, written);
        }
        if (status == LZMA_OK) {
            return stream_.avail_out ? stream_result::need_input(read, written)
                                     : stream_result::need_output(read, written);
        }
        const char* message = "unknown error";
        switch (status) {
            case LZMA_MEM_ERROR: message = "memory allocation failed"; break;
            case LZMA_FORMAT_ERROR: message = "invalid format"; break;
            case LZMA_OPTIONS_ERROR: message = "unsupported options"; break;
            case LZMA_DATA_ERROR: message = "data corruption"; break;
            case LZMA_BUF_ERROR: message = "buffer error"; break;
            default: break;
        }
        return make_unexpected(error{error_code::CorruptData, std::string(name) + " decompression failed: " + message});
    }

private:
    const container format_;
    lzma_stream stream_ = LZMA_STREAM_INIT;
    bool initialized_ = false;
    bool finished_ = false;
};

} // namespace

struct xz_decompressor::impl : lzma_state {
    impl() : lzma_state(container::xz) {}
};

xz_decompressor::xz_decompressor() : pimpl_(std::make_unique<impl>()) {}
xz_decompressor::~xz_decompressor() = default;
void xz_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> xz_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    auto result = pimpl_->decode(input, output, input_finished);
    if (result && result->bytes_written) report_progress(result->bytes_written);
    return result;
}

struct lzma_decompressor::impl : lzma_state {
    impl() : lzma_state(container::alone) {}
};

lzma_decompressor::lzma_decompressor() : pimpl_(std::make_unique<impl>()) {}
lzma_decompressor::~lzma_decompressor() = default;
void lzma_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> lzma_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    auto result = pimpl_->decode(input, output, input_finished);
    if (result && result->bytes_written) report_progress(result->bytes_written);
    return result;
}

} // namespace crate
