#pragma once

#include <crate/core/growing_output.hh>
#include <crate/formats/archive.hh>
#include <concepts>
#include <cstdio>
#include <string>
#include <utility>
#include <vector>

namespace crate::detail {

// What extracting an entry whose index names no member of the archive gives.
inline error member_not_found() {
    return error{error_code::FileNotInArchive, "No member has this index"};
}

// The members a reader parsed and the listing that names them by index. A listed entry
// is the caller's copy, so only its index selects the member.
template<class Member>
class member_table {
public:
    [[nodiscard]] result_t<const Member*> lookup(const file_entry& entry) const {
        if (entry.folder_index >= members_.size()) return make_unexpected(member_not_found());
        return &members_[entry.folder_index];
    }

    // A member that is not listed, such as a directory record.
    void add(Member member) { members_.push_back(std::move(member)); }

    void add(Member member, file_entry entry) {
        entry.folder_index = static_cast<u32>(members_.size());
        members_.push_back(std::move(member));
        files_.push_back(std::move(entry));
    }

    [[nodiscard]] const std::vector<file_entry>& files() const { return files_; }

private:
    std::vector<Member> members_;
    std::vector<file_entry> files_;
};

// A member's stored bytes, which must lie inside the archive.
inline result_t<byte_span> member_payload(byte_span archive, u64 offset, u64 size) {
    if (!has_bytes(archive, offset, size)) {
        return make_unexpected(error{error_code::TruncatedArchive, "Member data extends past the end of the archive"});
    }
    return archive.subspan(offset, size);
}

// A stored member holds exactly its declared size.
inline void_result_t check_stored_size(byte_span stored, u64 declared, const char* format) {
    if (stored.size() != declared) {
        // snprintf, since GCC 13 at -O3 reports a false stringop-overflow in callers when
        // std::to_string builds this message.
        char message[96];
        std::snprintf(message, sizeof message, "%s stored member holds %llu bytes but declares %llu", format,
                      static_cast<unsigned long long>(stored.size()), static_cast<unsigned long long>(declared));
        return make_unexpected(error{error_code::CorruptData, message});
    }
    return {};
}

// A member's checksum, `what` naming the format and the check, against the one its archive
// stores. Both values are shown in hex, at the width of the check.
template<std::unsigned_integral Sum>
void_result_t check_checksum(Sum computed, Sum stored, const char* what) {
    if (computed == stored) return {};
    // snprintf, for the same reason as in check_stored_size.
    char message[128];
    constexpr int digits = 2 * sizeof(Sum);
    std::snprintf(message, sizeof message, "%s mismatch (stored 0x%0*llX, computed 0x%0*llX)", what, digits,
                  static_cast<unsigned long long>(stored), digits, static_cast<unsigned long long>(computed));
    return make_unexpected(error{error_code::InvalidChecksum, message});
}

// Reports a member whose extraction completed: one call that gives its size as both the
// bytes written and the total.
inline void report_member(const archive::byte_progress_callback_t& callback, const file_entry& entry, size_t size) {
    if (callback) callback(entry, size, size);
}

// A stored member's bytes, copied only when they are exactly its declared size, the size
// the member cap checked.
inline result_t<byte_vector> copy_stored(byte_span stored, u64 declared, const char* format) {
    if (auto size = check_stored_size(stored, declared, format); !size) return make_unexpected(size.error());
    return catch_out_of_memory([&]() -> result_t<byte_vector> { return byte_vector(stored.begin(), stored.end()); });
}

} // namespace crate::detail
