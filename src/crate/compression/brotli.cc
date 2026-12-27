#include <crate/compression/brotli.hh>
#include "crate/compression/codec_stream.hh"
#include <brotli/decode.h>

namespace crate {

struct brotli_decompressor::impl {
    BrotliDecoderState* state = nullptr;
    detail::codec_stream stream{"brotli", nullptr};

    impl() {
        state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
    }

    ~impl() {
        if (state) {
            BrotliDecoderDestroyInstance(state);
        }
    }

    void reset_state() {
        if (state) {
            BrotliDecoderDestroyInstance(state);
        }
        state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
        stream.reset();
    }

    result_t<detail::library_call> call(byte_span input, mutable_byte_span output) {
        const uint8_t* next_in = input.data();
        size_t available_in = input.size();
        uint8_t* next_out = output.data();
        size_t available_out = output.size();
        size_t total_out = 0;

        BrotliDecoderResult result = BrotliDecoderDecompressStream(
            state,
            &available_in, &next_in,
            &available_out, &next_out,
            &total_out
        );

        if (result == BROTLI_DECODER_RESULT_ERROR) {
            BrotliDecoderErrorCode err = BrotliDecoderGetErrorCode(state);
            return crate::make_unexpected(error{error_code::CorruptData,
                std::string("brotli decompression failed: ") + BrotliDecoderErrorString(err)});
        }
        // Brotli says explicitly whether it needs input or room.
        return detail::library_call{input.size() - available_in, output.size() - available_out,
                                    result == BROTLI_DECODER_RESULT_SUCCESS,
                                    result == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT};
    }
};

brotli_decompressor::brotli_decompressor()
    : pimpl_(std::make_unique<impl>()) {
}

brotli_decompressor::~brotli_decompressor() = default;

result_t<stream_result> brotli_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    if (!pimpl_->state) {
        return crate::make_unexpected(error{error_code::CorruptData, "brotli state initialization failed"});
    }
    // Output decoded before the end is returned first; the next call reports the end.
    auto& p = *pimpl_;
    return noted(
        p.stream.decode(input, output, input_finished,
                        [&p](byte_span in, mutable_byte_span out) { return p.call(in, out); },
                        [] { return void_result_t{}; }));
}

void brotli_decompressor::reset() {
    pimpl_->reset_state();
}

} // namespace crate
