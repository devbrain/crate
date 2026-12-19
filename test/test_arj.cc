#include "fixture_io.hh"
#include "test_streaming.hh"
#include <doctest/doctest.h>
#include <crate/formats/arj.hh>
#include <crate/core/crc.hh>
#include <crate/core/system.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/lzh.hh>
#include <crate/test_config.hh>
#include "md5_update.hh"
#include <array>
#include <cstring>
#include <filesystem>

using namespace crate;

TEST_SUITE("ArjArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = arj_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
        CHECK(archive.error().code() == error_code::InvalidSignature);
    }

    TEST_CASE("Truncated header") {
        std::array<u8, 4> truncated = {0x60, 0xEA, 0x00, 0x00};
        auto archive = arj_archive::open(truncated);
        CHECK_FALSE(archive.has_value());
        CHECK((archive.error().code() == error_code::InvalidHeader ||
               archive.error().code() == error_code::TruncatedArchive));
    }

    TEST_CASE("Minimal valid signature check") {
        std::vector<u8> arj_data(64, 0);
        arj_data[0] = 0x60;
        arj_data[1] = 0xEA;
        arj_data[2] = 32;
        arj_data[3] = 0;
        arj_data[4] = 30;
        arj_data[5] = 2;
        arj_data[6] = 1;
        arj_data[7] = 0;
        arj_data[8] = 0;
        arj_data[9] = 0;
        arj_data[10] = 2;

        auto archive = arj_archive::open(arj_data);
        // May succeed or fail depending on CRC, but shouldn't crash
    }
}

TEST_SUITE("ArjArchive - MD5") {
    TEST_CASE("MD5 known vectors") {
        auto md5 = [](const char* input, size_t len) {
            MD5_CTX ctx;
            MD5_Init(&ctx);
            md5_update(ctx, input, len);
            unsigned char digest[MD5_DIGEST_LENGTH];
            MD5_Final(digest, &ctx);
            char hex[33];
            for (int i = 0; i < 16; i++)
                snprintf(hex + i * 2, 3, "%02x", digest[i]);
            return std::string(hex);
        };

        CHECK(md5("", 0) == "d41d8cd98f00b204e9800998ecf8427e");
        CHECK(md5("a", 1) == "0cc175b9c0f1b6a831c399e269772661");
        CHECK(md5("abc", 3) == "900150983cd24fb0d6963f7d28e17f72");
        CHECK(md5("message digest", 14) == "f96b697d7cb7938d525a2f31aaf161d0");
        CHECK(md5("123456789", 9) == "25f9e794323b453885f5181f1b624d0b");
    }
}

TEST_SUITE("ArjArchive - CRC32") {
    TEST_CASE("CRC32 empty data") {
        byte_vector empty;
        u32 crc = eval_crc_32(empty);
        CHECK(crc == 0x00000000);
    }

    TEST_CASE("CRC32 known values") {
        std::array<u8, 9> data = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
        u32 crc = eval_crc_32(data);
        CHECK(crc == 0xCBF43926);
    }

    TEST_CASE("CRC32 incremental") {
        std::array<u8, 9> data = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};

        crc_32 crc;
        for (u8 b : data) {
            crc.update(b);
        }
        CHECK(crc.finalize() == 0xCBF43926);
    }
}

TEST_SUITE("ArjArchive - Method 4 Decompressor") {
    TEST_CASE("Empty input") {
        arj_method4_decompressor decomp;
        std::array<u8, 0> input{};
        std::array<u8, 100> output{};

        auto result = decomp.decompress(input, output);
        CHECK(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("Literal only") {
        arj_method4_decompressor decomp;
        std::array<u8, 2> input = {0x20, 0x80};
        std::array<u8, 10> output{};

        auto result = decomp.decompress(input, output);
        CHECK(result.has_value());
    }
}

TEST_SUITE("ArjArchive - LZH Decompressor") {
    TEST_CASE("LH6 format initialization") {
        lzh_decompressor decomp(lzh_format::LH6);
        std::array<u8, 0> input{};
        std::array<u8, 100> output{};
        auto result = decomp.decompress(input, output);
        CHECK(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("LH7 format initialization") {
        lzh_decompressor decomp(lzh_format::LH7);
        std::array<u8, 0> input{};
        std::array<u8, 100> output{};
        auto result = decomp.decompress(input, output);
        CHECK(result.has_value());
        CHECK(*result == 0);
    }

    TEST_CASE("Empty input") {
        lzh_decompressor decomp(lzh_format::LH6);
        std::array<u8, 0> input{};
        std::array<u8, 100> output{};

        auto result = decomp.decompress(input, output);
        CHECK(result.has_value());
        CHECK(*result == 0);
    }
}

TEST_SUITE("ArjArchive - Path Sanitization") {
    TEST_CASE("Paths with backslashes are normalized") {
        auto archive_path = ::test::arj_dir() / "stored.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        for (const auto& f : (*archive)->files()) {
            CHECK(f.name.find('\\') == std::string::npos);
        }
    }
}

TEST_SUITE("ArjArchive - Corpus") {
    const auto CORPUS_DIR = ::test::arj_dir();

    // Reference file for all ARJ corpus tests: testdata/LICENSE
    constexpr size_t LICENSE_SIZE = 11357;
    const char* LICENSE_MD5 = "86d3f3a95c324c9479bd8986968f4327";

    std::string compute_md5(const byte_vector& data) {
        MD5_CTX ctx;
        MD5_Init(&ctx);
        md5_update(ctx, data.data(), data.size());
        unsigned char digest[MD5_DIGEST_LENGTH];
        MD5_Final(digest, &ctx);
        char hex[33];
        for (int i = 0; i < 16; i++)
            snprintf(hex + i * 2, 3, "%02x", digest[i]);
        return hex;
    }

    TEST_CASE("Method 0 - Stored") {
        auto archive_path = CORPUS_DIR / "stored.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);

        const auto& entry = (*archive)->files()[0];
        CHECK(entry.name == "LICENSE");
        CHECK(entry.uncompressed_size == LICENSE_SIZE);

        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(actual->size() == LICENSE_SIZE);
        CHECK(compute_md5(*actual) == LICENSE_MD5);

        auto ref = ::test::read_file(::test::testdata_dir() / "LICENSE");
        REQUIRE(ref.size() == LICENSE_SIZE);
        CHECK(std::memcmp(actual->data(), ref.data(), ref.size()) == 0);
    }

    TEST_CASE("Method 1 - LZH") {
        auto archive_path = CORPUS_DIR / "method1.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(actual->size() == LICENSE_SIZE);
        CHECK(compute_md5(*actual) == LICENSE_MD5);
    }

    TEST_CASE("Streaming extract_to - LZH") {
        auto archive_path = CORPUS_DIR / "method1.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        auto expected = (*archive)->extract(entry);
        REQUIRE(expected.has_value());

        vector_output_stream output;
        auto result = (*archive)->extract_to(entry, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected->size());
        CHECK(std::memcmp(expected->data(), output.data().data(), expected->size()) == 0);
    }

    TEST_CASE("Method 2 - LZH") {
        auto archive_path = CORPUS_DIR / "method2.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(actual->size() == LICENSE_SIZE);
        CHECK(compute_md5(*actual) == LICENSE_MD5);
    }

    TEST_CASE("Method 3 - LZH") {
        auto archive_path = CORPUS_DIR / "method3.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(actual->size() == LICENSE_SIZE);
        CHECK(compute_md5(*actual) == LICENSE_MD5);
    }

    TEST_CASE("Method 4 - LZ77") {
        auto archive_path = CORPUS_DIR / "method4.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        auto actual = (*archive)->extract(entry);
        REQUIRE(actual.has_value());
        CHECK(actual->size() == LICENSE_SIZE);
        CHECK(compute_md5(*actual) == LICENSE_MD5);
    }

    TEST_CASE("Wrong CRC32 - should fail extraction") {
        auto archive_path = CORPUS_DIR / "wrongcrc32.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);

        const auto& entry = (*archive)->files()[0];
        auto result = (*archive)->extract(entry);

        CHECK_FALSE(result.has_value());
        if (!result.has_value()) {
            CHECK(result.error().code() == error_code::InvalidChecksum);
        }
    }
}

TEST_CASE("ARJ basic and extended headers keep their record bounds") {
    byte_vector data = ::test::read_file(::test::arj_dir() / "stored.arj");
    REQUIRE(data.size() > 120);
    const auto ext = 8 + read_u16_le(data.data() + 2);
    SUBCASE("Prefixed input keeps the signature error") {
        data.insert(data.begin(), 0);
        CHECK(arj_archive::open(data).error().code() == error_code::InvalidSignature);
        return;
    }
    SUBCASE("Incomplete comment") { data[static_cast<size_t>(ext) - 5] = 'x'; }
    SUBCASE("Short extension size") { data.resize(static_cast<size_t>(ext) + 1); }
    SUBCASE("Cut member leaves a valid listing prefix") {
        data.resize(static_cast<size_t>(ext) + 13);
        auto arc = arj_archive::open(data);
        REQUIRE(arc.has_value());
        CHECK((*arc)->files().empty());
        return;
    }
    SUBCASE("Two extensions") {
        data.insert(data.begin() + ext, {1,0,42,0,0,0,0, 2,0,1,2,0,0,0,0});
        SUBCASE("Cut CRC") { data.resize(static_cast<size_t>(ext) + 14); }
        SUBCASE("Both complete") {
            auto arc = arj_archive::open(data);
            REQUIRE(arc.has_value());
            REQUIRE((*arc)->files().size() == 1);
            CHECK((*arc)->extract((*arc)->files().front()).has_value());
            return;
        }
    }
    auto arc = arj_archive::open(data);
    REQUIRE_FALSE(arc.has_value());
    CHECK(arc.error().code() == error_code::TruncatedArchive);
}

TEST_CASE("ARJ methods 1-4 reproduce LICENSE in tiny chunks") {
    const byte_vector expected = ::test::read_file(::test::testdata_dir() / "LICENSE");
    REQUIRE(expected.size() == 11357);
    for (int method = 1; method <= 4; ++method) {
        CAPTURE(method);
        const byte_vector data = ::test::read_file(::test::arj_dir() / ("method" + std::to_string(method) + ".arj"));
        const auto arc = arj_archive::open(data);
        REQUIRE(arc.has_value());
        REQUIRE((*arc)->files().size() == 1);
        const auto& entry = (*arc)->files()[0];
        const auto payload = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
        lzh_decompressor lzh(lzh_format::LH6);
        arj_method4_decompressor lz;
        decompressor& decoder = method == 4 ? static_cast<decompressor&>(lz) : static_cast<decompressor&>(lzh);
        for (size_t chunk : {1u, 3u, 64u, 16384u}) {
            CAPTURE(chunk);
            decoder.reset();
            const auto bytes = crate::test::decompress_chunked(decoder, payload, chunk, 17);
            REQUIRE(bytes.size() == expected.size());
            CHECK(bytes == expected);
        }
        decoder.reset();
        byte_vector out(expected.size());
        const auto cut = decoder.decompress_some(payload.first(2), out, true);
        CHECK((!cut || cut->finished()));
    }
}

TEST_CASE("LZH block boundaries do not terminate a full output chunk") {
    // LH5 block with single-symbol code length, literal and offset trees.
    auto encode = [](std::initializer_list<std::pair<unsigned, char>> blocks) {
        byte_vector data;
        unsigned pos = 0;
        auto bits = [&](unsigned value, unsigned count) {
            while (count--) {
                if (pos % 8 == 0) data.push_back(0);
                data.back() |= static_cast<byte>(((value >> count) & 1) << (7 - pos % 8));
                ++pos;
            }
        };
        for (auto [n, c] : blocks) {
            bits(n, 16);
            bits(0, 19);
            bits(static_cast<unsigned>(c), 9);
            bits(0, 8);
        }
        return data;
    };
    lzh_decompressor decoder(lzh_format::LH5);
    for (unsigned count : {32766u, 32767u, 32768u}) {
        CAPTURE(count);
        auto data = encode({{32768,'A'}, {count,'B'}, {1,'C'}});
        byte_vector expected(32768, 'A');
        expected.insert(expected.end(), count, 'B');
        expected.push_back('C');
        memory_input_stream input(data);
        vector_output_stream output;
        decoder.reset();
        const auto result = decoder.decompress_stream(input, output, expected.size());
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        CHECK(output.data() == expected);
        decoder.reset();
        byte_vector whole(expected.size());
        REQUIRE(decoder.decompress(data, whole).has_value());
        CHECK(whole == expected);
    }
    decoder.reset();
    auto data = encode({{1,'A'}, {1,'B'}});
    CHECK(crate::test::decompress_chunked(decoder, data, data.size(), 1) == byte_vector{'A','B'});
}
