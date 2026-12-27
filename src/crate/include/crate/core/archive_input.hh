#pragma once

#include <crate/core/system.hh>
#include <crate/core/file_io.hh>
#include <cstdio>
#include <memory>
#include <new>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace crate::detail {

// Readers hold a whole member in memory, so a member may declare at most this many bytes.
inline constexpr u64 max_member_size = u64{1} << 30;

// Refuses a member by its own stored size, before anything is decoded or allocated.
inline void_result_t check_member_size(u64 declared) {
    if (declared <= max_member_size) return {};
    return make_unexpected(error{error_code::AllocationLimitExceeded,
        "Declared size " + std::to_string(declared) + " exceeds the in-memory limit of " +
        std::to_string(max_member_size) + " bytes"});
}

// Where a seek by `offset` from the start (SEEK_SET), from `pos` (SEEK_CUR) or from the end
// (SEEK_END) of an input of `size` bytes lands, or nothing outside the input.
inline std::optional<u64> seek_position(i64 offset, int whence, u64 pos, u64 size) {
    u64 base = 0;
    switch (whence) {
        case SEEK_SET: base = 0; break;
        case SEEK_CUR: base = pos; break;
        case SEEK_END: base = size; break;
        default: return std::nullopt;
    }
    if (base > size) return std::nullopt;
    if (offset < 0) {
        // -(offset + 1) cannot overflow, even for the most negative offset.
        const u64 back = static_cast<u64>(-(offset + 1)) + 1;
        if (back > base) return std::nullopt;
        return base - back;
    }
    if (static_cast<u64>(offset) > size - base) return std::nullopt;
    return base + static_cast<u64>(offset);
}

// A sized source has a stricter contract than an istream copied until EOF.
template<InputStream Source>
result_t<byte_vector> read_sized(Source& source) {
    auto size = source.size();
    if (!size) return make_unexpected(size.error());
    // A whole input has no limit of its own beyond memory, but a size no buffer can hold,
    // or one that memory cannot supply, is an error of the result and never an exception.
    byte_vector data;
    if (*size > data.max_size()) {
        return make_unexpected(error{error_code::AllocationLimitExceeded,
            "Archive input of " + std::to_string(*size) + " bytes is larger than a buffer can be"});
    }
    try {
        data.resize(*size);
    } catch (const std::bad_alloc&) {
        return make_unexpected(error{error_code::AllocationLimitExceeded,
            "Out of memory for an archive input of " + std::to_string(*size) + " bytes"});
    }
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

} // namespace crate::detail

namespace crate {

struct file_entry;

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

namespace detail {

// A reader's listing: its member table's, or the files_ it keeps beside its own members.
template<class Impl>
const std::vector<file_entry>& listing(const Impl& impl) {
    if constexpr (requires { impl.members_.files(); }) {
        return impl.members_.files();
    } else {
        return impl.files_;
    }
}

} // namespace detail

} // namespace crate

// The constructor, destructor, open(byte_span), open(path) and files() of a reader T whose
// impl owns a copy of the input in data_, which T::parse() reads through archive_loader.
#define CRATE_DEFINE_ARCHIVE_BASICS(T)                                                   \
    T::T() : pimpl_(std::make_unique<impl>()) {}                                         \
    T::~T() = default;                                                                   \
    result_t<std::unique_ptr<T>> T::open(byte_span data) {                               \
        return archive_loader::open<T>(byte_vector(data.begin(), data.end()));           \
    }                                                                                    \
    result_t<std::unique_ptr<T>> T::open(const std::filesystem::path& path) {            \
        return archive_loader::open<T>(detail::read_file(path));                         \
    }                                                                                    \
    const std::vector<file_entry>& T::files() const { return detail::listing(*pimpl_); }

// Those and open(std::istream&), which reads the whole stream into data_ as well.
#define CRATE_DEFINE_BUFFERED_ARCHIVE(T)                                                 \
    CRATE_DEFINE_ARCHIVE_BASICS(T)                                                       \
    result_t<std::unique_ptr<T>> T::open(std::istream& stream) {                         \
        return archive_loader::open<T>(read_stream(stream));                             \
    }
