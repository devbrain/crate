#pragma once

#include <crate/core/types.hh>
#include <filesystem>
#include <fstream>
#include <stdexcept>
#include <system_error>

namespace test {
    // Independent of the archive loaders under test. A missing or unreadable
    // fixture is a test error naming its path, while an empty file is a valid
    // sequence of bytes.
    inline crate::byte_vector read_file(const std::filesystem::path& path) {
        std::error_code ec;
        if (std::filesystem::exists(path, ec) && !std::filesystem::is_regular_file(path, ec)) {
            throw std::runtime_error("Test fixture is not a regular file: " + path.string());
        }
        std::ifstream input(path, std::ios::binary | std::ios::ate);
        const auto length = input.tellg();
        if (length < 0) throw std::runtime_error("Cannot open test fixture " + path.string());
        crate::byte_vector data(static_cast<size_t>(length));
        input.seekg(0);
        if (!data.empty()) input.read(reinterpret_cast<char*>(data.data()), length);
        if (!input) throw std::runtime_error("Cannot read test fixture " + path.string());
        return data;
    }
} // namespace test
