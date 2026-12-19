#pragma once

#include <crate/core/system.hh>
#include <utility>

namespace crate::detail {

// A sized source has a stricter contract than an istream copied until EOF.
template<InputStream Source>
result_t<byte_vector> read_sized(Source& source) {
    auto size = source.size();
    if (!size) return make_unexpected(size.error());
    byte_vector data(*size);
    mutable_byte_span remaining(data);
    while (!remaining.empty()) {
        auto read = source.read(remaining);
        if (!read) return make_unexpected(read.error());
        if (!*read || *read > remaining.size()) {
            return make_unexpected(error{error_code::ReadError, "Incomplete archive input"});
        }
        remaining = remaining.subspan(*read);
    }
    return data;
}

inline result_t<byte_vector> read_file(const std::filesystem::path& path) {
    auto file = file_input_stream::open(path);
    if (!file) return make_unexpected(file.error());
    return read_sized(*file);
}

} // namespace crate::detail

namespace crate {

// Only archives that own a single contiguous buffer use this path.
// Parse after transferring storage so any views refer to the final buffer.
struct CRATE_NO_EXPORT archive_loader {
    template<class Archive>
    static result_t<std::unique_ptr<Archive>> open(result_t<byte_vector> data) {
        if (!data) return make_unexpected(data.error());
        auto archive = std::unique_ptr<Archive>(new Archive());
        archive->pimpl_->data_ = std::move(*data);
        auto result = archive->parse();
        if (!result) return make_unexpected(result.error());
        return archive;
    }
};

} // namespace crate
