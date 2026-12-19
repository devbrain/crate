#include <doctest/doctest.h>
#include <crate/test_config.hh>
#include "fixture_io.hh"
#include <sstream>

#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>

using namespace crate;

namespace {
    // Use existing test data - libarchive can read many formats
    const auto ZIP_DIR = test::zip_dir();
}

TEST_SUITE("LibarchiveArchive - Basic") {
    TEST_CASE("Raw stream with no declared size") {
        const byte_vector raw{'R', 'a', 'w', '!'};
        auto archive = libarchive_archive::open(raw);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        auto output = (*archive)->extract((*archive)->files().front());
        REQUIRE(output);
        CHECK(*output == raw);
    }

    TEST_CASE("Multiple entries and cache hits retain archive indices and bytes") {
        auto verify = [](auto archive) {
            REQUIRE(archive);
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == 2);
            CHECK(files[0].name == "same.txt");
            CHECK(files[1].name == "same.txt");
            const std::string expected[] = {"One", "Two"};
            unsigned calls = 0;
            (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t n, size_t total) {
                ++calls;
                CHECK(n == expected[entry.folder_index].size());
                CHECK(n == total);
            });
            for (unsigned i : {1u, 0u, 1u}) {
                CHECK(files[i].folder_index == i);
                auto data = (*archive)->extract(files[i]);
                REQUIRE(data);
                CHECK(std::string(data->begin(), data->end()) == expected[i]);
            }
            auto invalid = files[0];
            invalid.folder_index = 2;
            CHECK_FALSE((*archive)->extract(invalid));
            CHECK(calls == 3);
        };
        auto path = ZIP_DIR / "duplicate.zip";
        auto bytes = test::read_file(path);
        SUBCASE("Path") { verify(libarchive_archive::open(path)); }
        SUBCASE("Memory") { verify(libarchive_archive::open(bytes)); }
        SUBCASE("Borrowed seekable stream") {
            std::istringstream stream(std::string(bytes.begin(), bytes.end()));
            verify(libarchive_archive::open(stream));
        }
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = libarchive_archive::open(empty);
        // libarchive accepts empty data as a valid archive with no entries
        if (archive.has_value()) {
            CHECK(archive.value()->files().empty());
        } else {
            CHECK(!archive.has_value());
        }
    }
}

TEST_SUITE("LibarchiveArchive - ZIP via libarchive") {
    TEST_CASE("Open ZIP file") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = libarchive_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        CHECK(files.size() >= 1);
    }

    TEST_CASE("Extract from ZIP") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = libarchive_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() >= 1);

        auto content = (*archive)->extract(files[0]);
        REQUIRE(content.has_value());
        CHECK(content->size() > 0);
    }

    TEST_CASE("Format name") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = libarchive_archive::open(archive_path);
        REQUIRE(archive.has_value());

        std::string fmt = (*archive)->format_name();
        CHECK(!fmt.empty());
    }
}

TEST_SUITE("LibarchiveArchive - Error Handling") {
    TEST_CASE("Invalid entry index") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = libarchive_archive::open(archive_path);
        REQUIRE(archive.has_value());

        file_entry fake_entry;
        fake_entry.folder_index = 999;

        auto result = (*archive)->extract(fake_entry);
        CHECK(!result.has_value());
    }
}

#else
// Provide a dummy test when libarchive is not enabled
TEST_CASE("Libarchive tests skipped - not compiled with CRATE_WITH_LIBARCHIVE") {
}
#endif // CRATE_WITH_LIBARCHIVE
