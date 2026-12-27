#include <crate/compression/zstd.hh>
#include "crate/compression/codec_stream.hh"
#include <zstd.h>

namespace crate {

namespace {
// A data frame (0xFD2FB528) or a skippable frame (0x184D2A50 to 0x184D2A5F), little endian.
constexpr detail::member_sequence::format zstd_frames{
    "zstd", "frame", 4, [](byte_span prefix) {
        constexpr byte data[] = {0x28, 0xb5, 0x2f, 0xfd};
        constexpr byte skippable[] = {0x50, 0x2a, 0x4d, 0x18};
        if (prefix.empty()) return true;
        const bool skip = (prefix[0] & 0xf0) == 0x50;
        const byte* magic = skip ? skippable : data;
        for (size_t i = skip ? 1 : 0; i < prefix.size(); ++i) {
            if (prefix[i] != magic[i]) return false;
        }
        return true;
    }};
}

struct zstd_decompressor::impl {
    ZSTD_DCtx* ctx = nullptr;
    detail::codec_stream frames{"zstd", &zstd_frames};

    impl() {
        ctx = ZSTD_createDCtx();
    }

    ~impl() {
        if (ctx) {
            ZSTD_freeDCtx(ctx);
        }
    }

    void reset_ctx() {
        if (ctx) {
            ZSTD_DCtx_reset(ctx, ZSTD_reset_session_only);
        }
        frames.reset();
    }

    // After a frame ends, the context reads the next one, skippable frames included.
    result_t<detail::library_call> call(byte_span input, mutable_byte_span output) {
        ZSTD_inBuffer in_buf = {input.data(), input.size(), 0};
        ZSTD_outBuffer out_buf = {output.data(), output.size(), 0};
        size_t ret = ZSTD_decompressStream(ctx, &out_buf, &in_buf);
        if (ZSTD_isError(ret)) {
            return crate::make_unexpected(error{error_code::CorruptData,
                std::string("zstd decompression failed: ") + ZSTD_getErrorName(ret)});
        }
        // ret == 0 means the frame is decoded and flushed
        return detail::library_call{in_buf.pos, out_buf.pos, ret == 0, out_buf.pos == output.size()};
    }
};

zstd_decompressor::zstd_decompressor()
    : pimpl_(std::make_unique<impl>()) {
}

zstd_decompressor::~zstd_decompressor() = default;

result_t<stream_result> zstd_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    if (!pimpl_->ctx) {
        return crate::make_unexpected(error{error_code::CorruptData, "zstd context initialization failed"});
    }
    auto& p = *pimpl_;
    return noted(
        p.frames.decode(input, output, input_finished,
                        [&p](byte_span in, mutable_byte_span out) { return p.call(in, out); },
                        [] { return void_result_t{}; }));
}

void zstd_decompressor::reset() {
    pimpl_->reset_ctx();
}

} // namespace crate
