#include "temp_directory.hh"
#include "binary_fixture.hh"
#include <doctest/doctest.h>
#include <crate/formats/zip.hh>
#include <crate/test_config.hh>
#include <array>

using namespace crate;

namespace {
    const auto ZIP_DIR = test::zip_dir();
}

TEST_SUITE("ZipArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = zip_archive::open(invalid_data);
        CHECK(!archive.has_value());
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = zip_archive::open(empty);
        CHECK(!archive.has_value());
    }

    TEST_CASE("Too small for ZIP") {
        std::array<u8, 10> small = {0};
        auto archive = zip_archive::open(small);
        CHECK(!archive.has_value());
    }
}

TEST_SUITE("ZipArchive - Stored") {
    TEST_CASE("Open stored ZIP") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        CHECK(files[0].name == "hello.txt");
        CHECK(files[0].uncompressed_size == 14);
        CHECK(!files[0].is_directory);
        CHECK(!files[0].is_encrypted);
    }

    TEST_CASE("Extract stored file") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() >= 1);

        auto content = (*archive)->extract(files[0]);
        REQUIRE(content.has_value());
        CHECK(content->size() == 14);

        std::string text(content->begin(), content->end());
        CHECK(text == "Hello, World!\n");
    }
}

TEST_SUITE("ZipArchive - Deflated") {
    TEST_CASE("Open deflated ZIP") {
        auto archive_path = ZIP_DIR / "deflated.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        CHECK(files[0].name == "test.txt");
    }

    TEST_CASE("Extract deflated file") {
        auto archive_path = ZIP_DIR / "deflated.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() >= 1);

        auto content = (*archive)->extract(files[0]);
        REQUIRE(content.has_value());

        std::string text(content->begin(), content->end());
        CHECK(text == "This is a test file for ZIP archive testing.\n");
    }
}

TEST_SUITE("ZipArchive - Multiple Files") {
    TEST_CASE("Open ZIP with multiple files") {
        auto archive_path = ZIP_DIR / "multiple.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        CHECK(files.size() == 2);
    }

    TEST_CASE("Extract all files") {
        auto archive_path = ZIP_DIR / "multiple.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        for (const auto& entry : (*archive)->files()) {
            auto content = (*archive)->extract(entry);
            REQUIRE(content.has_value());
            CHECK(content->size() == entry.uncompressed_size);
        }
    }
}

TEST_SUITE("ZipArchive - Empty File") {
    TEST_CASE("Extract empty file") {
        auto archive_path = ZIP_DIR / "with_empty.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() >= 1);

        auto content = (*archive)->extract(files[0]);
        REQUIRE(content.has_value());
        CHECK(content->size() == 0);
    }
}

TEST_SUITE("ZipArchive - Error Handling") {
    TEST_CASE("Invalid entry index") {
        auto archive_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zip_archive::open(archive_path);
        REQUIRE(archive.has_value());

        // Create a fake entry with invalid index
        file_entry fake_entry;
        fake_entry.folder_index = 999;

        auto result = (*archive)->extract(fake_entry);
        CHECK(!result.has_value());
    }
}

TEST_SUITE("ZipArchive - record boundaries") {
    using test::put_le;

    TEST_CASE("End record and maximum comment") {
        byte_vector data(22);
        CHECK(zip_archive::open(data).error().code() == error_code::InvalidSignature);
        put_le(data, 0, 0x06054b50);
        CHECK(zip_archive::open(data).has_value());
        put_le(data, 20, 65535, 2);
        CHECK(zip_archive::open(data).error().code() == error_code::TruncatedArchive);
        data.resize(65535 + 22, 'c');
        CHECK(zip_archive::open(data).has_value());
    }

    TEST_CASE("ZIP64 directory and local record bounds") {
        // Stored 'a' with CRC32 0xe8b7be43, followed by a ZIP64 end record.
        constexpr size_t central = 32, end = central + 47, locator = end + 56, eocd = locator + 20;
        byte_vector data(eocd + 22);
        put_le(data, 0, 0x04034b50);
        data[26] = 1;
        data[30] = 'x';
        data[31] = 'a';
        put_le(data, central, 0x02014b50);
        put_le(data, central + 16, 0xe8b7be43);
        data[central + 20] = data[central + 24] = data[central + 28] = 1;
        data[central + 46] = 'x';
        put_le(data, end, 0x06064b50);
        data[end + 4] = 44;
        data[end + 24] = data[end + 32] = 1;
        data[end + 40] = 47;
        data[end + 48] = central;
        put_le(data, locator, 0x07064b50);
        data[locator + 8] = end;
        put_le(data, eocd, 0x06054b50);
        put_le(data, eocd + 10, 0xffff, 2);
        put_le(data, eocd + 16, 0xffffffff);

        SUBCASE("Missing locator") { data[locator] = 0; }
        SUBCASE("Short ZIP64 end") { ++data[locator + 8]; }
        SUBCASE("Cut fixed record") { data[end + 40] = 44; }
        SUBCASE("Cut variable record") { data[central + 28] = 2; }
        SUBCASE("64-bit offset outside file") { data[end + 53] = 1; }
        SUBCASE("Extract") {
            error_code expected{};
            SUBCASE("Valid") {}
            SUBCASE("Bad local signature") { data[0] = 0; expected = error_code::InvalidHeader; }
            SUBCASE("Cut payload") { ++data[26]; expected = error_code::TruncatedArchive; }
            SUBCASE("Wrong CRC") { data[31] = 'b'; expected = error_code::InvalidChecksum; }
            auto arc = zip_archive::open(data);
            REQUIRE(arc.has_value());
            REQUIRE((*arc)->files().size() == 1);
            const auto& entry = (*arc)->files().front();
            CHECK(entry.name == "x");
            const auto bytes = (*arc)->extract(entry);
            if (expected == error_code{}) {
                REQUIRE(bytes.has_value());
                CHECK(*bytes == byte_vector{'a'});
            } else {
                REQUIRE_FALSE(bytes.has_value());
                CHECK(bytes.error().code() == expected);
            }
            return;
        }
        auto arc = zip_archive::open(data);
        REQUIRE_FALSE(arc.has_value());
        CHECK(arc.error().code() == error_code::TruncatedArchive);
    }

    TEST_CASE("ZIP64 extra data cannot read into a second record") {
        for (unsigned mask = 1; mask <= 7; ++mask) {
            for (const bool cut : {false, true}) {
                byte_vector data(30 + 47 + 8);
                put_le(data, 0, 0x04034b50);
                put_le(data, 30, 0x02014b50);
                data[30 + 28] = 1;
                data[76] = 'x';
                data[77] = 9; // Unknown, zero-length field
                data[81] = 1;
                for (unsigned i = 0; i < 3; ++i) {
                    if (!(mask & (1u << i))) continue;
                    put_le(data, 30 + std::array<size_t, 3>{24, 20, 42}[i], 0xffffffff);
                    data.resize(data.size() + 8);
                }
                data[83] = static_cast<u8>(data.size() - 85);
                if (cut) data.pop_back();
                data[60] = static_cast<u8>(data.size() - 77);
                const auto second = data.size();
                const auto eocd = second + 47;
                data.resize(eocd + 22);
                put_le(data, second, 0x02014b50);
                data[second + 28] = 1;
                data[second + 46] = 'y';
                put_le(data, eocd, 0x06054b50);
                data[eocd + 10] = 2;
                put_le(data, eocd + 12, eocd - 30);
                data[eocd + 16] = 30;
                auto arc = zip_archive::open(data);
                REQUIRE(arc.has_value());
                const auto& entries = (*arc)->files();
                REQUIRE(entries.size() == 2);
                CHECK((*arc)->extract(entries[0]).has_value() == !cut);
                CHECK(entries[1].name == "y");
                REQUIRE((*arc)->extract(entries[1]).has_value());
                CHECK((*arc)->extract(entries[1])->empty());
            }
        }
    }
}

namespace {
    byte_vector directory_zip(bool parent_first) {
        byte_vector data, directory;
        std::array<std::string_view, 4> names{"folder/", "folder/example.txt", "empty/", "zero"};
        if (!parent_first) std::swap(names[0], names[1]);
        for (const auto name : names) {
            const bool payload = name == "folder/example.txt";
            const auto local = data.size();
            const auto entry = directory.size();
            data.resize(local + 30);
            directory.resize(entry + 46);
            test::put_le(data, local, 0x04034b50);
            test::put_le(directory, entry, 0x02014b50);
            test::put_le(directory, entry + 42, local);
            test::put_le(data, local + 26, name.size(), 2);
            test::put_le(directory, entry + 28, name.size(), 2);
            data.insert(data.end(), name.begin(), name.end());
            directory.insert(directory.end(), name.begin(), name.end());
            if (payload) {
                data.push_back('a');
                test::put_le(data, local + 14, 0xe8b7be43);
                test::put_le(directory, entry + 16, 0xe8b7be43);
                data[local + 18] = data[local + 22] = 1;
                directory[entry + 20] = directory[entry + 24] = 1;
            }
        }
        const auto start = data.size();
        data.insert(data.end(), directory.begin(), directory.end());
        const auto end = data.size();
        data.resize(end + 22);
        test::put_le(data, end, 0x06054b50);
        data[end + 8] = data[end + 10] = 4;
        test::put_le(data, end + 12, directory.size());
        test::put_le(data, end + 16, start);
        return data;
    }
}

TEST_CASE("ZIP extracts explicit directories and empty files in either order") {
    for (bool first : {true, false}) {
        const auto data = directory_zip(first);
        auto archive = zip_archive::open(data);
        REQUIRE(archive.has_value());
        auto& arc = **archive;
        const auto& entries = arc.files();
        REQUIRE(entries.size() == 4);
        const auto& dir = entries[first ? 0 : 1];
        CHECK(dir.directory());
        CHECK_FALSE(entries[3].directory());
        test::temp_directory tmp;
        REQUIRE(arc.extract(dir, tmp.path / "direct").has_value());
        CHECK(std::filesystem::is_directory(tmp.path / "direct"));
        for (int i = 0; i < 2; ++i) {
            REQUIRE(arc.extract_all(tmp.path).has_value());
            CHECK(std::filesystem::is_directory(tmp.path / "empty"));
            REQUIRE(std::filesystem::is_regular_file(tmp.path / "zero"));
            CHECK(std::filesystem::file_size(tmp.path / "zero") == 0);
            std::ifstream child(tmp.path / "folder/example.txt");
            CHECK(child.get() == 'a');
        }
        CHECK_FALSE(arc.extract(dir, tmp.path / "zero").has_value());
    }
}
