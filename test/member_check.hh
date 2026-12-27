#pragma once

#include <crate/formats/archive.hh>
#include <crate/core/system.hh>
#include <doctest/doctest.h>
#include <algorithm>
#include <limits>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace test {

// A member found by name and extracted. `label` names the archive and the member;
// when the lookup or extraction fails, `problem` says why, starting with the label.
struct extracted_member {
    std::string label;
    std::string problem;
    const crate::file_entry* entry = nullptr;
    crate::byte_vector data;

    [[nodiscard]] bool ok() const { return problem.empty(); }
};

inline std::string member_label(std::string_view archive, std::string_view member) {
    return std::string(archive) + " member " + std::string(member) + ": ";
}

// Finds the one entry named `member` and extracts it.
inline extracted_member extract_member(crate::archive& archive, std::string_view archive_label,
                                       std::string_view member) {
    extracted_member r;
    r.label = member_label(archive_label, member);
    const auto& files = archive.files();
    const auto named = [member](const crate::file_entry& f) { return f.name == member; };
    const auto count = std::count_if(files.begin(), files.end(), named);
    if (count != 1) {
        r.problem = r.label + (count ? "named " + std::to_string(count) + " times" : std::string("not found")) +
                    " among " + std::to_string(files.size()) + " entries";
        return r;
    }
    r.entry = &*std::find_if(files.begin(), files.end(), named);
    auto data = archive.extract(*r.entry);
    if (!data) {
        const std::string message(data.error().message());
        r.problem = r.label + "extraction failed with error code " +
                    std::to_string(static_cast<int>(data.error().code())) + (message.empty() ? "" : ": " + message);
        return r;
    }
    r.data = std::move(*data);
    return r;
}

// Empty when the member was extracted as exactly `expected`; otherwise what went wrong.
inline std::string member_mismatch(const extracted_member& r, crate::byte_span expected) {
    if (!r.ok()) return r.problem;
    if (r.data.size() != expected.size()) {
        return r.label + "extracted " + std::to_string(r.data.size()) + " bytes, expected " +
               std::to_string(expected.size());
    }
    const auto diff = std::mismatch(r.data.begin(), r.data.end(), expected.begin());
    if (diff.first != r.data.end()) {
        return r.label + "bytes differ from offset " + std::to_string(diff.first - r.data.begin());
    }
    return {};
}

// Empty when the member extracts to exactly `expected`; otherwise what went wrong.
inline std::string member_mismatch(crate::archive& archive, std::string_view archive_label, std::string_view member,
                                   crate::byte_span expected) {
    return member_mismatch(extract_member(archive, archive_label, member), expected);
}

inline std::string error_text(const crate::error& e) {
    const std::string message(e.message());
    return "error code " + std::to_string(static_cast<int>(e.code())) + (message.empty() ? "" : ": " + message);
}

// Empty when every listed member extracts to the same bytes from a copy of its entry whose
// folder_offset wraps past the end, lies past it, or names the start or another member's
// data; otherwise what went wrong. The entry is the caller's copy, so the reader must take
// the member's bytes from where it found them.
inline std::string tampered_offset_problem(crate::archive& archive, std::string_view archive_label,
                                           crate::u64 archive_size) {
    const auto& files = archive.files();
    if (files.empty()) return std::string(archive_label) + ": no entries";
    for (const auto& listed : files) {
        if (listed.is_directory) continue;
        const auto label = member_label(archive_label, listed.name);
        const auto expected = archive.extract(listed);
        if (!expected) return label + "the listed entry fails with " + error_text(expected.error());
        constexpr auto max = std::numeric_limits<crate::u64>::max();
        // The first offset wraps an unchecked offset + size to just past the start.
        std::vector<crate::u64> offsets{max - listed.compressed_size + 2, max, archive_size, archive_size + 1, 0, 1};
        for (const auto& other : files) offsets.push_back(other.folder_offset);
        for (const auto offset : offsets) {
            auto entry = listed;
            entry.folder_offset = offset;
            const auto at = "folder_offset " + std::to_string(offset) + " ";
            const auto data = archive.extract(entry);
            if (!data) return label + at + "fails with " + error_text(data.error());
            if (*data != *expected) return label + at + "extracts other bytes";
            crate::vector_output_stream sink;
            const auto streamed = archive.extract_to(entry, sink);
            if (!streamed) return label + at + "streaming fails with " + error_text(streamed.error());
            if (sink.data() != *expected) return label + at + "streams other bytes";
        }
    }
    return {};
}

} // namespace test

// Checks that a member exists once, extracts and equals the expected bytes. Takes the
// arguments of either member_mismatch overload; a failure names the archive and the
// member and reports the caller's line.
#define CHECK_MEMBER_MATCHES(...)                                                \
    do {                                                                         \
        const auto member_problem_ = ::test::member_mismatch(__VA_ARGS__);       \
        CHECK_MESSAGE(member_problem_.empty(), member_problem_);                 \
    } while (false)

// Checks that a reader extracts each member from its stored offset; takes the arguments of
// test::tampered_offset_problem.
#define CHECK_STORED_OFFSETS(...)                                                \
    do {                                                                         \
        const auto offset_problem_ = ::test::tampered_offset_problem(__VA_ARGS__); \
        CHECK_MESSAGE(offset_problem_.empty(), offset_problem_);                 \
    } while (false)
