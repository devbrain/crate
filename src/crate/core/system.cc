#include <crate/core/system.hh>
#include <bstream/stream_copier.hh>

namespace crate {

result_t<byte_vector> read_stream(std::istream& is) {
    byte_vector buf;

    if (is.bad() || (is.fail() && !is.eof())) {
        return make_unexpected(error{error_code::ReadError});
    }
    if (is.eof()) return buf;

    // Probe the buffer directly so a failed seek on a sequential source
    // leaves the stream state intact.
    auto* source = is.rdbuf();
    const auto start = source->pubseekoff(0, std::ios::cur, std::ios::in);
    if (start >= 0) {
        const auto end = source->pubseekoff(0, std::ios::end, std::ios::in);
        if (end >= 0) {
            if (source->pubseekpos(start, std::ios::in) != start) {
                return make_unexpected(error{error_code::ReadError, "Cannot restore stream position"});
            }
            if (end > start) buf.reserve(static_cast<size_t>(end - start));
        }
    }

    bstream::stream_copier::copy_to_vector(is, buf);

    if (is.bad()) {
        return crate::make_unexpected(error{error_code::ReadError, "Failed to read from stream"});
    }

    return buf;
}

} // namespace crate
