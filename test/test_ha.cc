#include <crate/compression/ha.hh>
#include "check_error.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/formats/ha.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>

using namespace crate;

namespace {
    const auto CORPUS_DIR = test::ha_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

}

TEST_SUITE("HaArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = ha_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = ha_archive::open(empty);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Valid signature") {
        std::vector<u8> ha_data = {'H', 'A', 0, 0};
        auto archive = ha_archive::open(ha_data);
        CHECK(archive.has_value());
        CHECK((*archive)->files().empty());
    }
}

TEST_SUITE("HaArchive - Corpus") {
    TEST_CASE("Method 0 - CPY (Stored)") {
        auto archive_path = CORPUS_DIR / "copy.ha";
        REQUIRE(std::filesystem::exists(archive_path));

        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);

        auto archive = ha_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(expected == *actual);
    }

    TEST_CASE("Method 1 - ASC (LZ77+Arithmetic)") {
        auto archive_path = CORPUS_DIR / "asc.ha";
        REQUIRE(std::filesystem::exists(archive_path));

        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);

        auto archive = ha_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(expected == *actual);
    }

    TEST_CASE("Method 2 - HSC (PPM+Arithmetic)") {
        auto archive_path = CORPUS_DIR / "hsc.ha";
        REQUIRE(std::filesystem::exists(archive_path));

        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);

        auto archive = ha_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(expected == *actual);
    }
}

TEST_CASE("HA rejects incomplete fields and checks the payload CRC") {
    auto data = ::test::read_file(CORPUS_DIR / "copy.ha");
    REQUIRE(data.size() > 32);
    for (size_t n : {3u, 9u, 21u, 24u}) {
        auto result = ha_archive::open(byte_span(data).first(n));
        REQUIRE_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::TruncatedArchive);
    }
    data[13] ^= 1;
    auto archive = ha_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::InvalidChecksum);
}

TEST_CASE("HA ASC retains its arithmetic phase when reads and output split") {
    const auto packed = ::test::read_file(CORPUS_DIR / "asc.ha");
    const auto expected = ::test::read_file(LICENSE_FILE);
    auto archive = ha_archive::open(packed);
    REQUIRE(archive);
    REQUIRE((*archive)->files().size() == 1);
    const auto& file = (*archive)->files().front();
    auto payload = byte_span(packed).subspan(file.folder_offset, file.compressed_size);
    ha_asc_decompressor decoder;
    for (size_t step : {1u, 7u, 128u}) {
        CAPTURE(step);
        decoder.reset();
        byte_vector actual(expected.size() + 1);
        size_t read = 0, written = 0, offered = 0;
        for (;;) {
            offered = std::min(payload.size(), offered + step);
            auto input = payload.subspan(read, offered - read);
            auto output = mutable_byte_span(actual).subspan(written, 1);
            auto r = decoder.decompress_some(input, output, offered == payload.size());
            REQUIRE(r);
            REQUIRE(r->bytes_read <= input.size());
            REQUIRE(r->bytes_written <= output.size());
            read += r->bytes_read;
            written += r->bytes_written;
            REQUIRE(written <= expected.size());
            if (r->finished()) break;
            REQUIRE((r->progressed() || offered < payload.size()));
        }
        actual.resize(written);
        REQUIRE(actual.size() == expected.size());
        CHECK(actual == expected);
    }
}
