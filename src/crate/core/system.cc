#include <crate/core/system.hh>
#include <bstream/stream_copier.hh>

namespace crate {

result_t<byte_vector> read_stream(std::istream& is) {
    byte_vector buf;

    // If the stream is seekable, pre-allocate
    auto start = is.tellg();
    if (start >= 0) {
        is.seekg(0, std::ios::end);
        auto end = is.tellg();
        if (end >= 0 && end > start) {
            buf.reserve(static_cast<size_t>(end - start));
        }
        is.seekg(start);
    }
    // Clear any failbit/eofbit set by tellg/seekg (e.g. on non-seekable streams)
    is.clear();

    bstream::stream_copier::copy_to_vector(is, buf);

    if (is.bad()) {
        return crate::make_unexpected(error{error_code::ReadError, "Failed to read from stream"});
    }

    return buf;
}

} // namespace crate
