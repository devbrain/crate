#include "check_error.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/formats/hyp.hh>
#include <crate/formats/hyp_internal.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>

using namespace crate;

namespace {
    const auto CORPUS_DIR = test::hyp_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

}

TEST_SUITE("HypArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = hyp_archive::open(invalid_data);
        if (archive.has_value()) {
            CHECK((*archive)->files().empty());
        } else {
            CHECK(archive.error().code() != error_code::Success);
        }
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = hyp_archive::open(empty);
        if (archive.has_value()) {
            CHECK((*archive)->files().empty());
        } else {
            CHECK(archive.error().code() != error_code::Success);
        }
    }
}

TEST_SUITE("HypArchive - Checksum") {
    TEST_CASE("HYP checksum empty") {
        byte_vector empty;
        u32 checksum = hyp::hyp_checksum(empty);
        CHECK(checksum == 0);
    }

    TEST_CASE("HYP checksum single byte") {
        std::array<u8, 1> data = {0x41};
        u32 checksum = hyp::hyp_checksum(data);
        CHECK(checksum == 0x82);
    }
}

TEST_SUITE("HypArchive - Corpus") {
    TEST_CASE("Stored - multiple small files") {
        auto archive_path = CORPUS_DIR / "stored.hyp";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = hyp_archive::open(archive_path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        for (const auto& entry : files) {
            auto actual = (*archive)->extract(entry);
            CHECK(actual.has_value());
        }
    }

    TEST_CASE("atest.hyp - single file") {
        auto archive_path = CORPUS_DIR / "atest.hyp";
        auto expected_path = CORPUS_DIR / "atest.txt";
        REQUIRE(std::filesystem::exists(archive_path));
        REQUIRE(std::filesystem::exists(expected_path));

        auto expected = ::test::read_file(expected_path);
        auto archive = hyp_archive::open(archive_path);
        REQUIRE(archive.has_value());

        REQUIRE(!(*archive)->files().empty());
        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(expected == *actual);
    }

    TEST_CASE("Compressed - license.hyp") {
        auto archive_path = CORPUS_DIR / "license.hyp";
        REQUIRE(std::filesystem::exists(archive_path));

        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);

        auto archive = hyp_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());

        CHECK(expected == *actual);
    }

    TEST_CASE("Invalid archive") {
        auto archive_path = CORPUS_DIR / "invalid.hyp";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = hyp_archive::open(archive_path);
        if (archive.has_value()) {
            // If open succeeds, extraction should fail on corrupt data
            for (const auto& entry : (*archive)->files()) {
                auto data = (*archive)->extract(entry);
                if (data.has_value()) {
                    CHECK(data->size() == entry.uncompressed_size);
                }
            }
        }
    }
}

TEST_CASE("HYP distinguishes bad signatures, short names and incomplete payloads") {
    auto data = ::test::read_file(CORPUS_DIR / "stored.hyp");
    REQUIRE(data.size() > 32);
    ::test::check_error(hyp_archive::open(byte_span(data).first(1)), error_code::InvalidSignature);
    data[21] = 4;
    auto short_name = hyp_archive::open(byte_span(data).first(23));
    REQUIRE_FALSE(short_name.has_value());
    CHECK(short_name.error().code() == error_code::TruncatedArchive);
    data[21] = 1;
    auto archive = hyp_archive::open(data).value();
    data.resize(archive->files().front().folder_offset);
    archive = hyp_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::TruncatedArchive);
}
