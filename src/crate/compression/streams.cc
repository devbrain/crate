#include <crate/compression/streams.hh>
#include <crate/compression/inflate.hh>

#ifdef CRATE_WITH_BZIP2
#include <crate/compression/bzip2.hh>
#endif

#ifdef CRATE_WITH_XZ
#include <crate/compression/xz.hh>
#endif

#ifdef CRATE_WITH_ZSTD
#include <crate/compression/zstd.hh>
#endif

#ifdef CRATE_WITH_BROTLI
#include <crate/compression/brotli.hh>
#endif

namespace crate {

namespace {
    template<class Decoder>
    std::unique_ptr<std::istream> wrap(std::istream& source) {
        return std::make_unique<idecompressing_stream>(source, std::make_unique<Decoder>());
    }
}

std::unique_ptr<std::istream> make_inflate_istream(std::istream& source) { return wrap<inflate_decompressor>(source); }
std::unique_ptr<std::istream> make_zlib_istream(std::istream& source) { return wrap<zlib_decompressor>(source); }
std::unique_ptr<std::istream> make_gzip_istream(std::istream& source) { return wrap<gzip_decompressor>(source); }

#ifdef CRATE_WITH_BZIP2
std::unique_ptr<std::istream> make_bzip2_istream(std::istream& source) { return wrap<bzip2_decompressor>(source); }
#endif

#ifdef CRATE_WITH_XZ
std::unique_ptr<std::istream> make_xz_istream(std::istream& source) { return wrap<xz_decompressor>(source); }
std::unique_ptr<std::istream> make_lzma_istream(std::istream& source) { return wrap<lzma_decompressor>(source); }
#endif

#ifdef CRATE_WITH_ZSTD
std::unique_ptr<std::istream> make_zstd_istream(std::istream& source) { return wrap<zstd_decompressor>(source); }
#endif

#ifdef CRATE_WITH_BROTLI
std::unique_ptr<std::istream> make_brotli_istream(std::istream& source) { return wrap<brotli_decompressor>(source); }
#endif

} // namespace crate
