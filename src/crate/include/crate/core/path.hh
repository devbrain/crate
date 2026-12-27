#pragma once

#include <string>
#include <string_view>

namespace crate {

    namespace detail {
        /// Check if position i in path starts an overlong UTF-8 encoding of '/' (0x2F).
        /// These are used by malicious archives to bypass path sanitization:
        /// - C0 AF (2-byte overlong)
        /// - E0 80 AF (3-byte overlong)
        /// - F0 80 80 AF (4-byte overlong)
        /// - F8 80 80 80 AF (5-byte overlong, invalid UTF-8 but may be accepted)
        /// - FC 80 80 80 80 AF (6-byte overlong, invalid UTF-8 but may be accepted)
        inline size_t overlong_slash_length(std::string_view path, size_t i) {
            size_t remaining = path.size() - i;
            auto u = [&](size_t offset) -> unsigned char {
                return static_cast<unsigned char>(path[i + offset]);
            };

            // 2-byte overlong: C0 AF
            if (remaining >= 2 && u(0) == 0xC0 && u(1) == 0xAF) return 2;
            // 3-byte overlong: E0 80 AF
            if (remaining >= 3 && u(0) == 0xE0 && u(1) == 0x80 && u(2) == 0xAF) return 3;
            // 4-byte overlong: F0 80 80 AF
            if (remaining >= 4 && u(0) == 0xF0 && u(1) == 0x80 && u(2) == 0x80 && u(3) == 0xAF) return 4;
            // 5-byte overlong: F8 80 80 80 AF
            if (remaining >= 5 && u(0) == 0xF8 && u(1) == 0x80 && u(2) == 0x80 && u(3) == 0x80 && u(4) == 0xAF) return 5;
            // 6-byte overlong: FC 80 80 80 80 AF
            if (remaining >= 6 && u(0) == 0xFC && u(1) == 0x80 && u(2) == 0x80 && u(3) == 0x80 && u(4) == 0x80 && u(5) == 0xAF) return 6;

            return 0;
        }

        /// Check if a character is a path separator.
        /// Treats forward slash, backslash, and null byte as separators.
        inline bool is_simple_separator(char c) {
            return c == '/' || c == '\\' || c == '\0';
        }

        /// Check if a component starts with a drive prefix such as "C:".
        inline bool has_drive_prefix(std::string_view component) {
            if (component.size() < 2 || component[1] != ':') return false;
            const char letter = static_cast<char>(component[0] | 0x20);
            return letter >= 'a' && letter <= 'z';
        }
    }

    /// Sanitize a path from an archive to prevent directory traversal attacks.
    /// This function:
    /// - Removes leading slashes (absolute paths become relative)
    /// - Removes drive prefixes ("C:") from the first component, which would make the
    ///   path absolute or drive-relative on Windows
    /// - Removes ".." path components (prevents escaping extraction directory)
    /// - Converts backslashes to forward slashes (Windows to Unix path separators)
    /// - Removes null bytes and overlong UTF-8 slash encodings (bypass prevention)
    /// - Preserves names that contain ".." as part of the filename (e.g., "data..txt")
    ///
    /// @param path The raw path from the archive
    /// @return Sanitized path safe for extraction
    inline std::string sanitize_path(std::string_view path) {
        std::string result;
        result.reserve(path.size());

        const auto separator = [&](size_t pos) -> size_t {
            return detail::is_simple_separator(path[pos]) ? 1 : detail::overlong_slash_length(path, pos);
        };
        for (size_t i = 0; i < path.size();) {
            if (const size_t length = separator(i)) {
                i += length;
                continue;
            }
            const size_t start = i++;
            while (i < path.size() && !separator(i)) ++i;
            auto component = path.substr(start, i - start);
            if (result.empty()) {
                while (detail::has_drive_prefix(component)) component.remove_prefix(2);
            }
            if (component.empty() || component == "." || component == "..") continue;
            if (!result.empty()) result += '/';
            result.append(component);
        }
        return result;
    }
} // namespace crate
