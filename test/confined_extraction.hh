#pragma once

#include "temp_directory.hh"
#include <crate/formats/archive.hh>
#include <doctest/doctest.h>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <map>
#include <set>
#include <string>
#include <vector>

namespace test {
    // Regular files below root by relative generic path, with their contents.
    inline std::map<std::string, std::string> file_tree(const std::filesystem::path& root) {
        std::map<std::string, std::string> tree;
        for (const auto& item : std::filesystem::recursive_directory_iterator(root)) {
            if (!item.is_regular_file()) continue;
            std::ifstream input(item.path(), std::ios::binary);
            tree[item.path().lexically_relative(root).generic_string()] =
                std::string(std::istreambuf_iterator<char>(input), {});
        }
        return tree;
    }

    // What extract_all wrote into scratch/dest, and every path it created in scratch
    // outside that directory.
    struct confined_extraction {
        crate::void_result_t result;
        std::map<std::string, std::string> inside;
        std::set<std::string> beside;
    };

    // The paths of a tree or set, one per line, for failure messages.
    template<class Paths>
    std::string path_list(const Paths& paths) {
        std::string text;
        for (const auto& item : paths) {
            if constexpr (requires { item.first; }) text += item.first;
            else text += item;
            text += '\n';
        }
        return text;
    }

    inline confined_extraction extract_confined(crate::archive& archive, const std::filesystem::path& scratch) {
        const auto dest = scratch / "dest";
        std::filesystem::create_directories(dest);
        confined_extraction r{archive.extract_all(dest), file_tree(dest), {}};
        for (const auto& item : std::filesystem::recursive_directory_iterator(scratch)) {
            const auto name = item.path().lexically_relative(scratch).generic_string();
            if (name != "dest" && !name.starts_with("dest/")) r.beside.insert(name);
        }
        return r;
    }

    // The names an archive lists, one per line, with control bytes escaped.
    inline std::string listed_names(const crate::archive& archive) {
        std::string text;
        for (const auto& entry : archive.files()) {
            for (const char c : entry.name) {
                const auto code = static_cast<unsigned char>(c);
                if (code >= 0x20 && code != 0x7f) {
                    text += c;
                } else {
                    char escaped[8];
                    std::snprintf(escaped, sizeof escaped, "\\x%02x", code);
                    text += escaped;
                }
            }
            text += '\n';
        }
        return text;
    }

    // Checks that the archive lists `expected`, in order, and that extract_all writes
    // every file member, whose contents are its expected name, inside a scratch
    // destination and nothing beside it. Raw names stop the test before extraction.
    inline void check_confined_names(crate::archive& archive, const std::vector<std::string>& expected) {
        std::string names;
        for (const auto& name : expected) names += name + '\n';
        REQUIRE(listed_names(archive) == names);
        std::map<std::string, std::string> tree;
        for (size_t i = 0; i < expected.size(); ++i) {
            if (!archive.files()[i].is_directory) tree[expected[i]] = expected[i];
        }
        temp_directory scratch;
        const auto r = extract_confined(archive, scratch.path);
        CHECK(r.result.has_value());
        CHECK_MESSAGE(r.beside.empty(), "Written outside the destination:\n" << path_list(r.beside));
        CHECK_MESSAGE(r.inside == tree, "Written inside the destination:\n" << path_list(r.inside));
    }
} // namespace test
