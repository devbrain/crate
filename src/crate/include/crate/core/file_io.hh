#pragma once

#include <crate/core/system.hh>
#include <filesystem>
#include <memory>
#include <string_view>

namespace crate::detail {

// The library's own file access, shared with file_input_stream and file_output_stream but
// hidden: a program built against an older header exports its inline copies of those
// classes' members, which would otherwise stand in for the library's.

// The whole content of a regular file, refused as file_input_stream::open refuses a path.
CRATE_NO_EXPORT result_t<byte_vector> read_file(const std::filesystem::path& path);

// A new or truncated regular file, refused as file_output_stream::create refuses a path.
CRATE_NO_EXPORT result_t<std::unique_ptr<output_stream>> create_file(const std::filesystem::path& path);

// A member's file at name (a sanitized member name) below dir, for extract_all, where the
// archive chose the names: dir is followed if a link, but nothing below it is. A link
// standing for a directory on the way fails with WriteError naming it; a link at name itself,
// or a file there with other hard links, is replaced by the new regular file. Otherwise
// refused as create_file refuses a path.
CRATE_NO_EXPORT result_t<std::unique_ptr<output_stream>> create_file_below(const std::filesystem::path& dir,
                                                                          std::string_view name);

// The directory at name below dir (dir itself if name is empty), made as create_file_below
// makes the directories above a file; a link at name itself is replaced by a directory.
CRATE_NO_EXPORT void_result_t create_directory_below(const std::filesystem::path& dir, std::string_view name);

} // namespace crate::detail
