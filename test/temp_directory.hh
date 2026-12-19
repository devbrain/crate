#pragma once

#include <filesystem>
#include <random>
#include <stdexcept>
#include <string>

namespace test {
    struct temp_directory {
        std::filesystem::path path;

        temp_directory() {
            std::random_device random;
            for (int i = 0; i < 10; ++i) {
                path = std::filesystem::temp_directory_path() / ("crate-test-" + std::to_string(random()));
                if (std::filesystem::create_directory(path)) return;
            }
            throw std::runtime_error("Cannot create a temporary directory");
        }

        temp_directory(const temp_directory&) = delete;
        temp_directory& operator=(const temp_directory&) = delete;
        ~temp_directory() {
            std::error_code ignored;
            std::filesystem::remove_all(path, ignored);
        }
    };
}
