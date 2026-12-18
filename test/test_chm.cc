#include "binary_fixture.hh"
#include <doctest/doctest.h>
#include <crate/formats/chm.hh>
#include <crate/test_config.hh>
#include <array>
#include <fstream>
#include <iterator>

using namespace crate;

namespace {
    // Exercise archive open + extraction on potentially malformed input.
    // CVE tests assert "no crash" and verify extraction size consistency.
    void exercise_chm_archive(const std::filesystem::path& path) {
        auto archive = chm_archive::open(path);
        if (archive.has_value()) {
            for (const auto& f : (*archive)->files()) {
                auto result = (*archive)->extract(f);
                if (result.has_value()) {
                    CHECK(result->size() == f.uncompressed_size);
                }
            }
        }
    }
}

TEST_SUITE("ChmArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = chm_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
        CHECK(archive.error().code() == error_code::InvalidSignature);
    }

    TEST_CASE("Truncated header") {
        // Just the signature
        std::array<u8, 4> truncated = {'I', 'T', 'S', 'F'};
        auto archive = chm_archive::open(truncated);
        CHECK_FALSE(archive.has_value());
        CHECK(archive.error().code() == error_code::TruncatedArchive);
    }

    TEST_CASE("Parse valid ITSF signature") {
        // Minimal ITSF header structure (enough to pass signature check)
        std::vector<u8> chm_data(128, 0);

        // ITSF signature
        chm_data[0] = 'I';
        chm_data[1] = 'T';
        chm_data[2] = 'S';
        chm_data[3] = 'F';

        // Version (u32)
        chm_data[4] = 3;

        // Header length (u32)
        chm_data[8] = 60;

        auto archive = chm_archive::open(chm_data);
        // May fail at ITSP parsing, but should get past signature
        if (!archive.has_value()) {
            CHECK((archive.error().code() == error_code::TruncatedArchive ||
                   archive.error().code() == error_code::InvalidHeader));
        }
    }

    TEST_CASE("ITSF header parsing") {
        // Create a more complete mock CHM
        std::vector<u8> chm_data(256, 0);

        // ITSF header
        chm_data[0] = 'I'; chm_data[1] = 'T';
        chm_data[2] = 'S'; chm_data[3] = 'F';

        chm_data[4] = 3; // version

        // header_len at offset 8 (u32 LE = 96)
        chm_data[8] = 96; chm_data[9] = 0; chm_data[10] = 0; chm_data[11] = 0;

        // Section 1 offset - point to where ITSP would be
        // section0 offset (u64 LE = 0) — already zero-initialized
        // section0 length (u64 LE = 0) — already zero-initialized
        // section1 offset (u64 LE = 100)
        chm_data[72] = 100; chm_data[73] = 0; chm_data[74] = 0; chm_data[75] = 0;
        chm_data[76] = 0; chm_data[77] = 0; chm_data[78] = 0; chm_data[79] = 0;
        // section1 length (u64 LE = 100)
        chm_data[80] = 100; chm_data[81] = 0; chm_data[82] = 0; chm_data[83] = 0;
        chm_data[84] = 0; chm_data[85] = 0; chm_data[86] = 0; chm_data[87] = 0;

        // Put ITSP at offset 100
        if (chm_data.size() > 104) {
            chm_data[100] = 'I'; chm_data[101] = 'T';
            chm_data[102] = 'S'; chm_data[103] = 'P';
        }

        auto archive = chm_archive::open(chm_data);
        // Incomplete structure may parse partially
        if (archive.has_value()) {
            CHECK((*archive)->files().empty());
        }
    }
}

TEST_SUITE("ChmArchive - Security/CVE Tests") {
    TEST_CASE("CVE-2015-4468 - namelen bounds") {
        auto path = test::chm_dir() / "cve-2015-4468-namelen-bounds.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2015-4469 - namelen bounds") {
        auto path = test::chm_dir() / "cve-2015-4469-namelen-bounds.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2015-4472 - namelen bounds") {
        auto path = test::chm_dir() / "cve-2015-4472-namelen-bounds.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2017-6419 - LZX negative spaninfo") {
        auto path = test::chm_dir() / "cve-2017-6419-lzx-negative-spaninfo.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2018-14679 - off by one") {
        auto path = test::chm_dir() / "cve-2018-14679-off-by-one.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2018-14680 - blank filenames") {
        auto path = test::chm_dir() / "cve-2018-14680-blank-filenames.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2018-14682 - unicode u100") {
        auto path = test::chm_dir() / "cve-2018-14682-unicode-u100.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2018-18585 - blank filenames") {
        auto path = test::chm_dir() / "cve-2018-18585-blank-filenames.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }

    TEST_CASE("CVE-2019-1010305 - name overread") {
        auto path = test::chm_dir() / "cve-2019-1010305-name-overread.chm";
        REQUIRE(std::filesystem::exists(path));
        exercise_chm_archive(path);
    }
}

TEST_SUITE("ChmArchive - Encoded Integers") {
    TEST_CASE("Encints 32-bit offsets") {
        auto path = test::chm_dir() / "encints-32bit-offsets.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }

    TEST_CASE("Encints 32-bit lengths") {
        auto path = test::chm_dir() / "encints-32bit-lengths.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }

    TEST_CASE("Encints 32-bit both") {
        auto path = test::chm_dir() / "encints-32bit-both.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }

    TEST_CASE("Encints 64-bit offsets") {
        auto path = test::chm_dir() / "encints-64bit-offsets.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }

    TEST_CASE("Encints 64-bit lengths") {
        auto path = test::chm_dir() / "encints-64bit-lengths.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }

    TEST_CASE("Encints 64-bit both") {
        auto path = test::chm_dir() / "encints-64bit-both.chm";
        REQUIRE(std::filesystem::exists(path));

        auto archive = chm_archive::open(path);
        REQUIRE(archive.has_value());
    }
}

TEST_SUITE("ChmArchive - Additional Tests") {
    TEST_CASE("CVE-2015-4467 - reset interval zero (XOR file)") {
        auto path = test::chm_dir() / "cve-2015-4467-reset-interval-zero.chm.xor";
        REQUIRE(std::filesystem::exists(path));
        // XOR-encoded file — not a valid CHM, should fail to parse
        auto archive = chm_archive::open(path);
        CHECK_FALSE(archive.has_value());
    }
}

// Helper to read a file into a byte_vector
static byte_vector read_chm_file(const std::filesystem::path& path) {
    auto file = file_input_stream::open(path);
    if (!file.has_value()) return {};
    auto size = file->size();
    if (!size.has_value()) return {};
    byte_vector data(*size);
    auto read = file->read(data);
    if (!read.has_value()) return {};
    return data;
}

TEST_SUITE("ChmArchive - Functional Tests") {
    TEST_CASE("Open and list main.chm") {
        auto path = test::chm_dir() / "main.chm";
        REQUIRE(std::filesystem::exists(path));

        auto data = read_chm_file(path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // main.chm has 10 files
        CHECK(files.size() == 10);

        // Check for expected files
        bool has_system = false;
        bool has_hhc = false;
        for (const auto& f : files) {
            if (f.name == "#SYSTEM") {
                has_system = true;
                CHECK(f.uncompressed_size == 4216);
                CHECK(f.folder_index == 0);  // section 0 = uncompressed
            }
            if (f.name == "main.hhc") {
                has_hhc = true;
                CHECK(f.uncompressed_size == 684);
                CHECK(f.folder_index == 1);  // section 1 = compressed
            }
        }
        CHECK(has_system);
        CHECK(has_hhc);
    }

    TEST_CASE("Open and list second.chm") {
        auto path = test::chm_dir() / "second.chm";
        REQUIRE(std::filesystem::exists(path));

        auto data = read_chm_file(path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // second.chm has 10 files
        CHECK(files.size() == 10);

        // Check for expected files
        bool has_system = false;
        bool has_hhc = false;
        for (const auto& f : files) {
            if (f.name == "#SYSTEM") {
                has_system = true;
                CHECK(f.uncompressed_size == 4220);
                CHECK(f.folder_index == 0);  // section 0 = uncompressed
            }
            if (f.name == "second.hhc") {
                has_hhc = true;
                CHECK(f.uncompressed_size == 574);
                CHECK(f.folder_index == 1);  // section 1 = compressed
            }
        }
        CHECK(has_system);
        CHECK(has_hhc);
    }

    TEST_CASE("Open and list putty.chm") {
        auto path = test::chm_dir() / "putty.chm";
        REQUIRE(std::filesystem::exists(path));

        auto data = read_chm_file(path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // putty.chm has 457 files
        CHECK(files.size() == 457);

        // Check for expected files
        bool has_system = false;
        bool has_index = false;
        bool has_css = false;
        size_t html_count = 0;

        for (const auto& f : files) {
            if (f.name == "#SYSTEM") {
                has_system = true;
                CHECK(f.uncompressed_size == 4266);
                CHECK(f.folder_index == 0);  // section 0 = uncompressed
            }
            if (f.name == "index.html") {
                has_index = true;
                CHECK(f.folder_index == 1);  // section 1 = compressed
            }
            if (f.name == "chm.css") {
                has_css = true;
                CHECK(f.uncompressed_size == 254);
            }
            if (f.name.size() > 5 && f.name.substr(f.name.size() - 5) == ".html") {
                html_count++;
            }
        }
        CHECK(has_system);
        CHECK(has_index);
        CHECK(has_css);
        CHECK(html_count > 400);  // Many HTML help pages
    }

    TEST_CASE("Extract uncompressed section 0 file (#SYSTEM)") {
        auto path = test::chm_dir() / "main.chm";
        REQUIRE(std::filesystem::exists(path));

        auto data = read_chm_file(path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Find and extract #SYSTEM (section 0, uncompressed)
        for (const auto& f : files) {
            if (f.name == "#SYSTEM" && f.folder_index == 0) {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());
                CHECK(extract_result->size() == f.uncompressed_size);
                break;
            }
        }
    }

    TEST_CASE("Extract compressed section 1 file succeeds") {
        auto path = test::chm_dir() / "main.chm";
        REQUIRE(std::filesystem::exists(path));

        auto data = read_chm_file(path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Find and extract main.hhc (section 1, LZX compressed)
        for (const auto& f : files) {
            if (f.name == "main.hhc" && f.folder_index == 1) {
                auto extract_result = archive->extract(f);
                // LZX decompression is now implemented
                REQUIRE(extract_result.has_value());
                if (extract_result.has_value()) {
                    CHECK(extract_result->size() == 684);
                }
                break;
            }
        }
    }
}

// Helper to read reference file
static byte_vector read_reference_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary);
    if (!file) return {};
    return byte_vector((std::istreambuf_iterator<char>(file)), {});
}

TEST_SUITE("ChmArchive - Content Validation") {
    TEST_CASE("Validate #SYSTEM content from main.chm") {
        auto chm_path = test::chm_dir() / "main.chm";
        auto ref_path = test::chm_dir() / "reference" / "main" / "SYSTEM";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        // Find and extract #SYSTEM
        for (const auto& f : files) {
            if (f.name == "#SYSTEM" && f.folder_index == 0) {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());

                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find #SYSTEM file");
    }

    TEST_CASE("Validate #SYSTEM content from second.chm") {
        auto chm_path = test::chm_dir() / "second.chm";
        auto ref_path = test::chm_dir() / "reference" / "second" / "SYSTEM";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "#SYSTEM" && f.folder_index == 0) {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());

                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find #SYSTEM file");
    }

    TEST_CASE("Validate #SYSTEM content from putty.chm") {
        auto chm_path = test::chm_dir() / "putty.chm";
        auto ref_path = test::chm_dir() / "reference" / "putty" / "SYSTEM";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "#SYSTEM" && f.folder_index == 0) {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());

                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find #SYSTEM file");
    }

    // Tests for LZX-compressed section 1 content (will pass when LZX is implemented)
    TEST_CASE("Validate main.hhc content (LZX compressed)") {
        auto chm_path = test::chm_dir() / "main.chm";
        auto ref_path = test::chm_dir() / "reference" / "main" / "main.hhc";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "main.hhc") {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());

                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find main.hhc file");
    }

    TEST_CASE("Validate second.hhc content (LZX compressed)") {
        auto chm_path = test::chm_dir() / "second.chm";
        auto ref_path = test::chm_dir() / "reference" / "second" / "second.hhc";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "second.hhc") {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());

                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find second.hhc file");
    }

    TEST_CASE("Validate chm.css content (LZX compressed)") {
        auto chm_path = test::chm_dir() / "putty.chm";
        auto ref_path = test::chm_dir() / "reference" / "putty" / "chm.css";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "chm.css") {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());
                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find chm.css file");
    }

    TEST_CASE("Validate index.html content (LZX compressed)") {
        auto chm_path = test::chm_dir() / "putty.chm";
        auto ref_path = test::chm_dir() / "reference" / "putty" / "index.html";
        REQUIRE(std::filesystem::exists(chm_path));
        REQUIRE(std::filesystem::exists(ref_path));

        auto data = read_chm_file(chm_path);
        REQUIRE(!data.empty());

        auto result = chm_archive::open(data);
        REQUIRE(result.has_value());

        auto& archive = *result;
        const auto& files = archive->files();

        for (const auto& f : files) {
            if (f.name == "index.html") {
                auto extract_result = archive->extract(f);
                REQUIRE(extract_result.has_value());

                auto reference = read_reference_file(ref_path);
                REQUIRE(!reference.empty());
                CHECK(extract_result->size() == reference.size());
                CHECK(*extract_result == reference);
                return;
            }
        }
        FAIL("Did not find index.html file");
    }
}

TEST_CASE("ITSF section fields must be complete") {
    byte_vector data{'I','T','S','F'};
    for (size_t size = 56; size < 88; ++size) {
        data.resize(size);
        auto archive = chm_archive::open(data);
        REQUIRE_FALSE(archive.has_value());
        CHECK(archive.error().code() == error_code::TruncatedArchive);
    }
}

TEST_CASE("PMGL entries stop before the quick reference area") {
    constexpr size_t dir = 88, chunk = dir + 84, entries = chunk + 20;
    byte_vector data(chunk + 128 + 80);
    test::put_le(data, 0, 0x46535449);
    test::put_le(data, 72, dir);
    test::put_le(data, 80, 84 + 128);
    test::put_le(data, dir, 0x50535449);
    test::put_le(data, dir + 8, 84);
    test::put_le(data, dir + 16, 128);
    test::put_le(data, dir + 44, 1);
    test::put_le(data, chunk, 0x4c474d50);
    test::put_le(data, chunk + 16, 0xffffffff);
    size_t pos = entries;
    auto add = [&](std::string_view name, u8 section, u8 offset, u8 length) {
        data[pos++] = static_cast<u8>(name.size());
        for (char c : name) data[pos++] = static_cast<u8>(c);
        data[pos++] = section;
        data[pos++] = offset;
        data[pos++] = length;
    };
    add("/x", 1, 0, 3);
    add("ControlData", 0, 0, 23);
    add("ResetTable", 0, 24, 47);
    test::put_le(data, chunk + 128 + 24 + 4, 1);
    test::put_le(data, chunk + 128 + 24 + 8, 8);
    test::put_le(data, chunk + 128 + 24 + 12, 40);
    test::put_le(data, chunk + 4, chunk + 128 - pos);
    SUBCASE("Incomplete final encoded length") {
        data[pos - 1] = 0x80;
        CHECK(chm_archive::open(data).error().code() == error_code::TruncatedArchive);
    }
    SUBCASE("Short chunk") {
        data.resize(chunk + 127);
        CHECK(chm_archive::open(data).error().code() == error_code::TruncatedArchive);
    }
    SUBCASE("Short optional controls and partial reset entry") {
        auto archive = chm_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->files()[0].name == "x");
        CHECK((*archive)->extract((*archive)->files()[0]).error().code() == error_code::UnsupportedCompression);
    }
}
