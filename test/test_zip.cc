#include "check_error.hh"
#include "address_space_limit.hh"
#include "fixture_io.hh"
#include "temp_directory.hh"
#include "binary_fixture.hh"
#include "listing_fields.hh"
#include <doctest/doctest.h>
#include <crate/formats/zip.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include <array>
#include <iterator>
#include <string_view>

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

TEST_CASE("Stored, deflated, multiple and empty ZIP entries have their exact names and contents") {
    struct member { std::string_view name, text; };
    constexpr member hello{"hello.txt", "Hello, World!\n"};
    constexpr member message{"test.txt", "This is a test file for ZIP archive testing.\n"};
    struct fixture { const char* name; std::vector<member> entries; };
    const fixture archives[] = {
        {"stored.zip", {hello}}, {"deflated.zip", {message}},
        {"multiple.zip", {hello, message}}, {"with_empty.zip", {{"empty.txt", ""}}},
    };
    for (const auto& [name, expected] : archives) {
        CAPTURE(name);
        auto archive = zip_archive::open(ZIP_DIR / name);
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == expected.size());
        for (size_t i = 0; i < files.size(); ++i) {
            CAPTURE(i);
            CHECK(files[i].name == expected[i].name);
            CHECK(files[i].uncompressed_size == expected[i].text.size());
            CHECK_FALSE(files[i].is_directory);
            CHECK_FALSE(files[i].is_encrypted);
            auto content = (*archive)->extract(files[i]);
            REQUIRE(content);
            CHECK(std::string(content->begin(), content->end()) == expected[i].text);
        }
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
        ::test::check_error(zip_archive::open(data), error_code::InvalidSignature);
        put_le(data, 0, 0x06054b50);
        CHECK(zip_archive::open(data).has_value());
        put_le(data, 20, 65535, 2);
        ::test::check_error(zip_archive::open(data), error_code::TruncatedArchive);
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
                ::test::check_error(bytes, expected);
            }
            return;
        }
        auto arc = zip_archive::open(data);
        ::test::check_error(arc, error_code::TruncatedArchive);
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

// empty-stored.zip and empty-deflated.zip come from Python zipfile (ZIP_STORED and
// ZIP_DEFLATED) with empty.txt followed by small.txt containing "ABC".
TEST_CASE("ZIP empty members validate compression, size and CRC") {
    const byte_vector abc{'A', 'B', 'C'};
    for (std::string name : {"empty-stored.zip", "empty-deflated.zip"}) {
        CAPTURE(name);
        const auto bytes = ::test::read_file(ZIP_DIR / name);
        auto archive = zip_archive::open(bytes);
        REQUIRE(archive);
        auto& arc = **archive;
        const auto& files = arc.files();
        REQUIRE(files.size() == 2);
        CHECK(files[0].name == "empty.txt");
        CHECK(files[1].name == "small.txt");
        CHECK(files[0].compressed_size == (name == "empty-stored.zip" ? 0u : 2u));
        for (auto i : {0u, 1u, 1u, 0u}) {
            CAPTURE(i);
            auto out = arc.extract(files[i]);
            REQUIRE(out);
            CHECK(*out == (i ? abc : byte_vector{}));

            vector_output_stream sink;
            CHECK(arc.extract_to(files[i], sink).value() == (i ? 3u : 0u));
            CHECK(sink.data() == (i ? abc : byte_vector{}));

            auto stream = arc.extract_stream(files[i]);
            REQUIRE(stream);
            const std::string text(std::istreambuf_iterator<char>(**stream), {});
            CHECK(text == (i ? "ABC" : ""));
        }
        ::test::temp_directory tmp;
        REQUIRE(arc.extract_all(tmp.path));
        CHECK(std::filesystem::file_size(tmp.path / "empty.txt") == 0);
        CHECK(std::filesystem::file_size(tmp.path / "small.txt") == 3);
    }
}

TEST_CASE("ZIP rejects invalid empty DEFLATE declarations") {
    const auto bytes = ::test::read_file(ZIP_DIR / "empty-deflated.zip");
    const auto view = std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    const size_t central = view.find("PK\001\002");
    const size_t sibling = view.find("PK\001\002", central + 1);
    REQUIRE(view.find("PK\003\004") == 0);
    REQUIRE(central < sibling);
    REQUIRE(sibling < bytes.size());
    // Central directory fields: CRC at 16, compressed size at 20, uncompressed size at 24.
    auto extract = [&](size_t field, size_t value, size_t index) {
        auto bad = bytes;
        ::test::put_le(bad, field, value);
        auto archive = zip_archive::open(bad);
        REQUIRE(archive);
        return (*archive)->extract((*archive)->files().at(index));
    };
    SUBCASE("wrong CRC") {
        const auto computed = eval_crc_32(zip_archive::open(bytes).value()->extract(
            zip_archive::open(bytes).value()->files().at(0)).value());
        ::test::check_error(extract(central + 16, 1, 0), error_code::InvalidChecksum,
                            ::test::checksum_mismatch("ZIP CRC-32", 1, computed, 8));
    }
    SUBCASE("incomplete stream") {
        ::test::check_error(extract(central + 20, 1, 0), error_code::InputBufferUnderflow);
    }
    SUBCASE("empty stream declared nonempty") {
        ::test::check_error(extract(central + 24, 1, 0), error_code::CorruptData);
    }
    SUBCASE("nonempty stream declared empty") {
        ::test::check_error(extract(sibling + 24, 0, 1), error_code::OutputBufferOverflow);
    }
}

namespace {
    // empty-deflated.zip with the second central record, small.txt, declaring `size` bytes.
    byte_vector zip_declaring(u64 size) {
        auto bytes = ::test::read_file(ZIP_DIR / "empty-deflated.zip");
        const auto view = std::string_view(reinterpret_cast<const char*>(bytes.data()), bytes.size());
        const size_t sibling = view.find("PK\001\002", view.find("PK\001\002") + 1);
        REQUIRE(sibling < bytes.size());
        ::test::put_le(bytes, sibling + 24, size);
        return bytes;
    }
}

TEST_CASE("ZIP refuses a member that declares more than 1 GiB") {
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = zip_archive::open(zip_declaring((u64{1} << 30) + 1));
    REQUIRE(archive);
    ::test::check_error((*archive)->extract((*archive)->files().at(1)), error_code::AllocationLimitExceeded);
}

TEST_CASE("ZIP decodes a member that declares 1 GiB into memory that follows the output") {
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = zip_archive::open(zip_declaring(u64{1} << 30));
    REQUIRE(archive);
    // The stream holds "ABC".
    ::test::check_error((*archive)->extract((*archive)->files().at(1)), error_code::CorruptData);
}

TEST_CASE("ZIP lists the DOS attributes of FAT, HPFS, NTFS and VFAT hosts") {
    // attributes.zip comes from make_attributes.py. Unix hosts keep their mode in the high
    // word; the stray low bit of unix.txt must not read as read-only.
    auto archive = zip_archive::open(test::zip_dir() / "attributes.zip");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 7);
    std::string listed;
    for (size_t i = 0; i < 6; ++i) {
        listed += files[i].name + ": " + ::test::attribute_string(files[i].attribs) + "\n";
    }
    CHECK(listed == "READONLY.TXT: readonly archive\nHIDDEN.SYS: hidden system\nDIR: \nntfs.txt: archive\n"
                    "pkware.txt: readonly\nunix.txt: \n");
    CHECK(files[2].is_directory);
}

TEST_CASE("ZIP flags names stored as UTF-8") {
    // Python's zipfile sets general purpose flag 0x0800 for the non-ASCII name only.
    auto archive = zip_archive::open(test::zip_dir() / "attributes.zip");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 7);
    for (size_t i = 0; i < 6; ++i) {
        CAPTURE(files[i].name);
        CHECK_FALSE(files[i].attribs.name_is_utf8);
    }
    CHECK(files[6].name == "\xc3\xbc" "n\xc3\xaf" "code.txt");
    CHECK(files[6].attribs.name_is_utf8);
    CHECK(::test::attribute_string(files[6].attribs) == "utf8");
}
