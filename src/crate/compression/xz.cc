#include <crate/compression/xz.hh>
#include "crate/compression/codec_stream.hh"
#include <lzma.h>

#include <algorithm>

namespace crate {
namespace {

enum class container { xz, alone };

// Stream padding is a multiple of four zero bytes and may precede another stream.
constexpr detail::member_sequence::format xz_streams{
    "xz", "stream", 6, [](byte_span prefix) {
        constexpr byte magic[] = {0xfd, '7', 'z', 'X', 'Z', 0x00};
        return std::equal(prefix.begin(), prefix.end(), magic);
    }, 4};

// An .xz file may hold several streams; an .lzma file holds one.
class lzma_state {
public:
    explicit lzma_state(container format)
        : format_(format), name_(format == container::xz ? "xz" : "lzma"),
          streams_(name_, format == container::xz ? &xz_streams : nullptr) {
        reset();
    }
    ~lzma_state() { lzma_end(&stream_); }
    lzma_state(const lzma_state&) = delete;
    lzma_state& operator=(const lzma_state&) = delete;

    void reset() {
        lzma_end(&stream_);
        stream_ = LZMA_STREAM_INIT;
        start();
        streams_.reset();
    }

    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final) {
        if (!initialized_) {
            return make_unexpected(error{error_code::CorruptData, std::string(name_) + " initialization failed"});
        }
        return streams_.decode(
            input, output, final,
            [this, final](byte_span in, mutable_byte_span out) -> result_t<detail::library_call> {
                stream_.next_in = in.data();
                stream_.avail_in = in.size();
                stream_.next_out = out.data();
                stream_.avail_out = out.size();
                const auto status = lzma_code(&stream_, final ? LZMA_FINISH : LZMA_RUN);
                // LZMA_BUF_ERROR reports a second call in a row without progress, which
                // finish_external() judges like the first.
                if (status != LZMA_OK && status != LZMA_STREAM_END && status != LZMA_BUF_ERROR) {
                    return make_unexpected(failure(name_, status));
                }
                return detail::library_call{in.size() - stream_.avail_in, out.size() - stream_.avail_out,
                                            status == LZMA_STREAM_END, stream_.avail_out == 0};
            },
            [this]() -> void_result_t {
                // liblzma reuses the decoder's memory for the next stream.
                start();
                if (!initialized_) {
                    return make_unexpected(error{error_code::CorruptData, std::string(name_) + " initialization failed"});
                }
                return {};
            });
    }

private:
    void start() {
        const auto status = format_ == container::xz
            ? lzma_stream_decoder(&stream_, UINT64_MAX, 0)
            : lzma_alone_decoder(&stream_, UINT64_MAX);
        initialized_ = status == LZMA_OK;
    }

    static error failure(const char* name, lzma_ret status) {
        const char* message = "unknown error";
        switch (status) {
            case LZMA_MEM_ERROR: message = "memory allocation failed"; break;
            case LZMA_FORMAT_ERROR: message = "invalid format"; break;
            case LZMA_OPTIONS_ERROR: message = "unsupported options"; break;
            case LZMA_DATA_ERROR: message = "data corruption"; break;
            default: break;
        }
        return error{error_code::CorruptData, std::string(name) + " decompression failed: " + message};
    }

    const container format_;
    const char* name_;
    lzma_stream stream_ = LZMA_STREAM_INIT;
    bool initialized_ = false;
    detail::codec_stream streams_;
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
    return noted(pimpl_->decode(input, output, input_finished));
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
    return noted(pimpl_->decode(input, output, input_finished));
}

} // namespace crate
