#include <crate/compression/bzip2.hh>
#include "crate/compression/codec_stream.hh"
#include <bzlib.h>

#include <algorithm>
#include <climits>

namespace crate {

namespace {
constexpr detail::member_sequence::format bzip2_streams{
    "bzip2", "stream", 4, [](byte_span prefix) {
        constexpr byte magic[] = {'B', 'Z', 'h'};
        for (size_t i = 0; i < prefix.size(); ++i) {
            if (i < 3 ? prefix[i] != magic[i] : prefix[i] < '1' || prefix[i] > '9') return false;
        }
        return true;
    }};
}

struct bzip2_decompressor::impl {
    bz_stream stream{};
    bool initialized = false;
    detail::codec_stream streams{"bzip2", &bzip2_streams};

    impl() {
        init();
    }

    ~impl() {
        if (initialized) {
            BZ2_bzDecompressEnd(&stream);
        }
    }

    // Prepare for the next stream.
    void init() {
        if (initialized) {
            BZ2_bzDecompressEnd(&stream);
        }
        stream = {};
        // verbosity=0, small=0 (use more memory for speed)
        initialized = (BZ2_bzDecompressInit(&stream, 0, 0) == BZ_OK);
    }

    void_result_t restart() {
        init();
        if (!initialized) return crate::make_unexpected(error{error_code::CorruptData, "bzip2 initialization failed"});
        return {};
    }

    result_t<detail::library_call> call(byte_span input, mutable_byte_span output) {
        // libbz2 counts in unsigned int: offer at most that much per call.
        const auto in = input.first(std::min<size_t>(input.size(), UINT_MAX));
        const auto out = output.first(std::min<size_t>(output.size(), UINT_MAX));
        stream.next_in = reinterpret_cast<char*>(const_cast<u8*>(in.data()));
        stream.avail_in = static_cast<unsigned int>(in.size());
        stream.next_out = reinterpret_cast<char*>(out.data());
        stream.avail_out = static_cast<unsigned int>(out.size());

        int ret = BZ2_bzDecompress(&stream);

        if (ret != BZ_OK && ret != BZ_STREAM_END) {
            const char* err_msg = "unknown error";
            switch (ret) {
                case BZ_PARAM_ERROR: err_msg = "parameter error"; break;
                case BZ_DATA_ERROR: err_msg = "data integrity error"; break;
                case BZ_DATA_ERROR_MAGIC: err_msg = "invalid magic number"; break;
                case BZ_MEM_ERROR: err_msg = "memory allocation failed"; break;
            }
            return crate::make_unexpected(error{error_code::CorruptData,
                std::string("bzip2 decompression failed: ") + err_msg});
        }
        return detail::library_call{in.size() - stream.avail_in, out.size() - stream.avail_out,
                                    ret == BZ_STREAM_END, stream.avail_out == 0};
    }
};

bzip2_decompressor::bzip2_decompressor()
    : pimpl_(std::make_unique<impl>()) {
}

bzip2_decompressor::~bzip2_decompressor() = default;

result_t<stream_result> bzip2_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    if (!pimpl_->initialized) {
        return crate::make_unexpected(error{error_code::CorruptData, "bzip2 initialization failed"});
    }
    auto& p = *pimpl_;
    return noted(
        p.streams.decode(input, output, input_finished,
                         [&p](byte_span in, mutable_byte_span out) { return p.call(in, out); },
                         [&p] { return p.restart(); }));
}

void bzip2_decompressor::reset() {
    pimpl_->init();
    pimpl_->streams.reset();
}

} // namespace crate
