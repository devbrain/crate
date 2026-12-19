#include "check_error.hh"
#include "fixture_io.hh"
#include "binary_fixture.hh"
#include <crate/core/bit_reader.hh>
#include "test_streaming.hh"
#include <crate/compression/lha_new.hh>
#include <doctest/doctest.h>
#include <crate/formats/lha.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>

using namespace crate;

namespace {
    const auto ARCHIVES_DIR = ::test::lha_dir();

}

TEST_SUITE("LhaArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = lha_archive::open(invalid_data);
        // May succeed with empty files list
        if (archive.has_value()) {
            CHECK((*archive)->files().empty());
        }
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = lha_archive::open(empty);
        if (archive.has_value()) {
            CHECK((*archive)->files().empty());
        }
    }
}

TEST_CASE("LHA archive directories match supported, unsupported and reference counts") {
    struct directory {
        const char* name;
        int archives, extracted, compared, unsupported;
    };
    const directory cases[] = {
        {"explzh_723", 15, 15, 9, 0},
        {"generated", 3, 2, 1, 32},
        {"larc333", 5, 5, 1, 0},
        {"lengths", 9, 9, 0, 0},
        {"lh2_222", 6, 10, 1, 0},
        {"lha213", 4, 4, 1, 0},
        {"lha255e", 3, 3, 1, 0},
        {"lha_amiga_122", 10, 13, 3, 0},
        {"lha_amiga_212", 5, 5, 2, 0},
        {"lha_os2_208", 9, 9, 3, 0},
        {"lha_os9_211c", 9, 9, 3, 0},
        {"lha_osk_201", 12, 12, 6, 0},
        {"lha_unix114i", 24, 17, 9, 0},
        {"lha_x68k_213", 9, 9, 3, 0},
        {"lharc113", 4, 4, 1, 0},
        {"lharc_atari_313a", 11, 11, 6, 0},
        {"lhark04d", 4, 4, 2, 0},
        {"lhmelt_16536", 14, 14, 8, 0},
        {"maclha_224", 16, 16, 3, 0},
        {"morphos_lha_2717", 19, 19, 9, 0},
        {"pmarc124", 4, 1, 0, 4},
        {"pmarc2", 4, 1, 0, 3},
        {"regression", 10, 13, 0, 0},
        {"tascal_lha_051h", 3, 3, 1, 0},
        {"unlha32", 4, 0, 0, 4},
    };
    const auto reference = ::test::read_file(ARCHIVES_DIR / "compressed/lh0.bin");
    REQUIRE(reference.size() == 18092);
    for (const auto& c : cases) {
        CAPTURE(std::string(c.name));
        int archives = 0, extracted = 0, compared = 0, unsupported = 0;
        for (const auto& item : std::filesystem::recursive_directory_iterator(ARCHIVES_DIR / c.name)) {
            const auto ext = item.path().extension();
            if (ext != ".lzh" && ext != ".lha" && ext != ".lzs" && ext != ".pma") continue;
            CAPTURE(item.path());
            auto archive = lha_archive::open(item.path());
            REQUIRE(archive);
            ++archives;
            for (const auto& file : (*archive)->files()) {
                if (file.is_directory) continue;
                CAPTURE(file.name);
                auto bytes = (*archive)->extract(file);
                if (item.path().filename() == "truncated.lzh") {
                    REQUIRE_FALSE(bytes);
                    CHECK(bytes.error().code() == error_code::TruncatedArchive);
                } else if (!bytes && bytes.error().code() == error_code::UnsupportedCompression) {
                    ++unsupported;
                } else {
                    REQUIRE(bytes);
                    ++extracted;
                    CHECK(bytes->size() == file.uncompressed_size);
                    // The Lhasa fixtures use the same GPL-2 text across encoders.
                    if (file.uncompressed_size == reference.size()) {
                        CHECK(*bytes == reference);
                        ++compared;
                    }
                }
            }
        }
        CHECK(archives == c.archives);
        CHECK(extracted == c.extracted);
        CHECK(compared == c.compared);
        CHECK(unsupported == c.unsupported);
    }
}

TEST_CASE("LH5, LH6 and LH7 stream the raw Lhasa samples") {
    auto root = ARCHIVES_DIR / "compressed";
    const auto expected = ::test::read_file(root / "lh0.bin");
    REQUIRE(expected.size() == 18092);
    for (unsigned method : {5u, 6u, 7u}) {
        CAPTURE(method);
        const auto input = ::test::read_file(root / ("lh" + std::to_string(method) + ".bin"));
        lha_new_decompressor dec(method == 5 ? 14 : method + 10, method == 5 ? 4 : 5);
        for (size_t chunk : {1u, 3u, 64u}) {
            CAPTURE(chunk);
            dec.reset();
            const auto bytes = crate::test::decompress_chunked(dec, input, chunk, 7);
            REQUIRE(bytes.size() == expected.size());
            CHECK(bytes == expected);
        }
    }
}

TEST_CASE("LH5 extended length continues after the initial three bits") {
    // One symbol, one temporary code of length 7, single literal 'A', zero offset.
    const byte_vector input{0, 1, 0x0f, 0, 0x08, 0x20, 0};
    lha_new_decompressor decoder(14, 4);
    const auto bytes = crate::test::decompress_chunked(decoder, input, 1, 1);
    REQUIRE(bytes == byte_vector{'A'});
}

TEST_CASE("Legacy LH1, LZS and LHark decode the complete reference bytes") {
    const auto expected = ::test::read_file(ARCHIVES_DIR / "compressed/lh0.bin");
    REQUIRE(expected.size() == 18092);
    for (const char* path : {"lharc113/lh1.lzh", "generated/lzs/lzs.lzs", "lhark04d/lh7.lzh"}) {
        CAPTURE(std::string(path));
        auto archive = lha_archive::open(ARCHIVES_DIR / path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->extract((*archive)->files().front()).value() == expected);
    }
}

TEST_CASE("Legacy LHA peek at end preserves the unread prefix") {
    const byte data[]{0xA5};
    const byte* ptr = data;
    msb_reader reader;
    u32 value = 0;
    REQUIRE(reader.try_read_bits(ptr, data + 1, 3, value));
    CHECK_FALSE(reader.try_peek_bits(ptr, data + 1, 8, value));
    REQUIRE(reader.try_read_bits(ptr, data + 1, 5, value));
    CHECK(value == 5);
}

namespace {
    byte_vector stored_header(byte level) {
        const size_t base = level == 0 ? 25 : level == 1 ? 28 : level == 2 ? 30 : 38;
        byte_vector data(base, 0);
        std::memcpy(data.data() + 2, "-lh0-", 5);
        ::test::put_le(data, 7, level == 1 ? 9 : 1);
        ::test::put_le(data, 11, 1);
        data[20] = level;
        if (level < 2) {
            data[0] = static_cast<byte>(base - 2);
            data[21] = 1;
            data[22] = 'x';
            ::test::put_le(data, 23, 0x30c0, 2); // CRC-16-IBM of A
            if (level == 1) {
                data[25] = 'M';
                data[26] = 4;
                data.insert(data.end(), {0x7f, 1, 4, 0, 0x7f, 2, 0, 0});
            }
            for (size_t i = 2; i < base; ++i) data[1] += data[i];
        } else {
            const size_t width = level == 2 ? 2 : 4;
            ::test::put_le(data, 0, level == 2 ? base : 4, 2);
            ::test::put_le(data, 21, 0x30c0, 2);
            if (level == 3) ::test::put_le(data, 24, base);
            const size_t ext = level == 2 ? 24 : 28;
            ::test::put_le(data, ext, width + 2, width);
            data[ext + width] = 1;
            data[ext + width + 1] = 'x';
        }
        data.push_back('A');
        return data;
    }
}

TEST_CASE("Each LHA header level ends before its stored data and the next record") {
    for (byte level : std::array<byte, 4>{0, 1, 2, 3}) {
        CAPTURE(level);
        auto data = stored_header(level);
        auto next = stored_header(0);
        auto offset = data.size() - 1;
        data.insert(data.end(), next.begin(), next.end());
        auto archive = lha_archive::open(data);
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        CHECK(files[0].folder_offset == offset);
        CHECK(files[1].folder_offset == offset + next.size());
        CHECK(files[0].compressed_size == 1);
        CHECK(files[0].uncompressed_size == 1);
        CHECK(files[0].name == "x");
        CHECK((*archive)->extract(files[0]).value() == byte_vector{'A'});
    }
}

TEST_CASE("LHA header checksums, truncated records and payload CRCs are distinct") {
    auto data = stored_header(0);
    data.back() = 'B';
    auto archive = lha_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::InvalidChecksum);
    data[1] ^= 1;
    ::test::check_error(lha_archive::open(data), error_code::InvalidChecksum);
    for (byte level : std::array<byte, 4>{0, 1, 2, 3}) {
        data = stored_header(level);
        data.resize(23);
        ::test::check_error(lha_archive::open(data), error_code::TruncatedArchive);
    }
}

TEST_CASE("LHA directory extensions use the archive separator at both word widths") {
    for (bool wide : {false, true}) {
        const auto path = wide ? "lha_os2_208/h3_subdir.lzh" : "explzh_723/h2_subdir.lzh";
        auto archive = lha_archive::open(ARCHIVES_DIR / path).value();
        REQUIRE(archive->files().size() == 1);
        const auto& entry = archive->files().front();
        CHECK(entry.name == (wide ? "subdir/subdir2/HELLO.TXT" : "subdir/subdir2/hello.txt"));
        CHECK(entry.folder_offset == (wide ? 256u : 248u));
        CHECK(archive->extract(entry).value().size() == (wide ? 14u : 12u));
    }
}

TEST_CASE("LHA and ZOO preserve distinct zero-count and offset policies") {
    lha_new_decompressor lha(14, 4);
    lzh_decompressor zoo(lzh_format::LH5);
    const byte_vector zero{0, 0, 0, 0, 4, 0x10, 0};
    CHECK(crate::test::decompress_chunked(lha, zero, 1, 1).empty());
    CHECK(crate::test::decompress_chunked(zoo, zero, 1, 127) == byte_vector(65536, 'A'));

    const byte_vector wide{0, 1, 0, 0, 4, 0x10, 0xf0};
    lha.reset();
    zoo.reset();
    CHECK(crate::test::decompress_chunked(lha, wide, 1, 1) == byte_vector{'A'});
    byte_vector out(8);
    auto invalid = zoo.decompress_some(wide, out, true);
    REQUIRE_FALSE(invalid);
    CHECK(invalid.error().code() == error_code::InvalidHuffmanTable);

    const byte_vector extended{0, 1, 0, 0, 4, 0x11, 0xe0};
    const byte_vector copy{0, 1, 0, 0, 0x10, 0, 0};
    for (decompressor* decoder : std::array<decompressor*, 2>{&lha, &zoo}) {
        decoder->reset();
        CHECK(crate::test::decompress_chunked(*decoder, extended, 1, 1) == byte_vector{'A'});
        decoder->reset();
        CHECK(crate::test::decompress_chunked(*decoder, copy, 1, 1) == byte_vector(3, ' '));
    }
}
