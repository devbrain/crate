#include <doctest/doctest.h>
#include <crate/test_config.hh>
#include "fixture_io.hh"
#include "check_error.hh"
#include "address_space_limit.hh"
#include "binary_fixture.hh"
#include "temp_directory.hh"
#include "listing_fields.hh"
#include <algorithm>
#include <array>
#include <clocale>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <tuple>
#include <utility>
#include <vector>

#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>
#include <crate/formats/cab.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/crc.hh>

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
        SUBCASE("Stream opened after a prefix and moved before extraction") {
            // Each reader rewinds to where the archive started, not to the stream start.
            std::istringstream stream("PREFIX!" + std::string(bytes.begin(), bytes.end()));
            stream.seekg(7);
            auto archive = libarchive_archive::open(stream);
            REQUIRE(archive);
            stream.seekg(0, std::ios::end);
            verify(std::move(archive));
        }
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = libarchive_archive::open(empty);
        // libarchive accepts empty data as a valid archive with no entries
        REQUIRE(archive.has_value());
        CHECK(archive.value()->files().empty());
    }
}

namespace {
    // Serves a string and counts the reads that reach it.
    struct counting_buffer : std::stringbuf {
        using std::stringbuf::stringbuf;
        size_t reads = 0;

        std::streamsize xsgetn(char* s, std::streamsize n) override {
            ++reads;
            return std::stringbuf::xsgetn(s, n);
        }
    };
}

namespace {
    // A ustar archive whose one member, `name`, declares `size` bytes and holds `data`.
    byte_vector tar_declaring(u64 size, std::string_view data, std::string_view name = "a.txt") {
        byte_vector tar(512 + (data.size() + 511) / 512 * 512 + 1024, 0);
        auto put = [&](size_t at, std::string_view text) { std::memcpy(tar.data() + at, text.data(), text.size()); };
        auto octal = [&](size_t at, size_t width, u64 value) {
            char field[24];
            std::snprintf(field, sizeof(field), "%0*llo", static_cast<int>(width - 1), static_cast<unsigned long long>(value));
            put(at, std::string_view(field, width - 1));
        };
        put(0, name);
        octal(100, 8, 0644);
        octal(108, 8, 0);
        octal(116, 8, 0);
        octal(124, 12, size);
        octal(136, 12, 0);
        tar[156] = '0';
        put(257, "ustar");
        put(263, "00");
        std::fill(tar.begin() + 148, tar.begin() + 156, ' ');
        unsigned sum = 0;
        for (size_t i = 0; i < 512; ++i) sum += tar[i];
        octal(148, 7, sum);
        put(512, data);
        return tar;
    }
}

TEST_CASE("Libarchive fails the listing of a tar member that declares 1 GiB the input lacks") {
    auto whole = libarchive_archive::open(tar_declaring(3, "abc"));
    REQUIRE(whole);
    CHECK((*whole)->extract((*whole)->files().front()).value() == byte_vector{'a', 'b', 'c'});

    // The archive ends after its first data block, which the listing finds when it skips
    // the member's data.
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = libarchive_archive::open(tar_declaring(u64{1} << 30, "abc"));
    ::test::check_error(archive, error_code::TruncatedArchive);
    CHECK(archive.error().message().starts_with("Failed to skip member data: Truncated input file"));
}

TEST_CASE("Libarchive holds a member in memory no larger than its declared size") {
    // Read in 64 KiB pieces, which doubling would hold in 524288 bytes.
    const std::string text(300000, 'x');
    auto archive = libarchive_archive::open(tar_declaring(text.size(), text));
    REQUIRE(archive);
    auto member = (*archive)->extract((*archive)->files().front());
    REQUIRE(member);
    CHECK(std::string(member->begin(), member->end()) == text);
    CHECK(member->capacity() == text.size());
}

namespace {
    // An LHA archive whose one -lh0- member, a.txt, stores `data`, declares `size` bytes and
    // has the CRC-16 of `checked`.
    byte_vector lha_stored(byte_span data, u32 size, byte_span checked) {
        byte_vector header{'-', 'l', 'h', '0', '-'};
        auto le = [&](u64 value, size_t width) {
            for (size_t i = 0; i < width; ++i) header.push_back(static_cast<byte>(value >> (8 * i)));
        };
        le(data.size(), 4);
        le(size, 4);
        le(0x5A000000, 4); // Time
        header.push_back(0x20); // Attribute
        header.push_back(0);    // Header level
        header.push_back(5);
        header.insert(header.end(), {'a', '.', 't', 'x', 't'});
        le(eval_crc16_ibm(checked), 2);
        unsigned sum = 0;
        for (byte b : header) sum += b;
        byte_vector lha{static_cast<byte>(header.size()), static_cast<byte>(sum)};
        lha.insert(lha.end(), header.begin(), header.end());
        lha.insert(lha.end(), data.begin(), data.end());
        lha.push_back(0);
        return lha;
    }

    // An LHA archive whose one -lh0- member, a.txt, holds "abc" and declares `size` bytes.
    byte_vector lha_declaring(u32 size) {
        const byte_vector data{'a', 'b', 'c'};
        return lha_stored(data, size, data);
    }

    // A ZIP archive whose one stored member, a.txt, holds `data`, declares `size` bytes in
    // both headers and has the CRC-32 `crc`.
    byte_vector zip_stored(byte_span data, u32 size, u32 crc) {
        byte_vector zip(30);
        test::put_le(zip, 0, 0x04034b50);
        test::put_le(zip, 4, 10, 2);
        test::put_le(zip, 14, crc);
        test::put_le(zip, 18, data.size());
        test::put_le(zip, 22, size);
        test::put_le(zip, 26, 5, 2);
        zip.insert(zip.end(), {'a', '.', 't', 'x', 't'});
        zip.insert(zip.end(), data.begin(), data.end());
        const size_t central = zip.size();
        zip.resize(central + 46);
        test::put_le(zip, central, 0x02014b50);
        test::put_le(zip, central + 4, 10, 2);
        test::put_le(zip, central + 6, 10, 2);
        test::put_le(zip, central + 16, crc);
        test::put_le(zip, central + 20, data.size());
        test::put_le(zip, central + 24, size);
        test::put_le(zip, central + 28, 5, 2);
        zip.insert(zip.end(), {'a', '.', 't', 'x', 't'});
        const size_t end = zip.size();
        zip.resize(end + 22);
        test::put_le(zip, end, 0x06054b50);
        test::put_le(zip, end + 8, 1, 2);
        test::put_le(zip, end + 10, 1, 2);
        test::put_le(zip, end + 12, end - central);
        test::put_le(zip, end + 16, central);
        return zip;
    }

    template<class Archive>
    void check_member_fails(Archive& archive, const file_entry& entry, error_code code = error_code::CorruptData) {
        ::test::check_error(archive.extract(entry), code);
        vector_output_stream sink;
        ::test::check_error(archive.extract_to(entry, sink), code);
        CHECK(sink.data().empty());
        ::test::check_error(archive.extract_stream(entry), code);
    }

    void check_only_member_fails(result_t<std::unique_ptr<libarchive_archive>> archive, u64 declared,
                                 error_code code) {
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->files().front().uncompressed_size == declared);
        check_member_fails(**archive, (*archive)->files().front(), code);
    }

    void check_only_member(result_t<std::unique_ptr<libarchive_archive>> archive, byte_span data) {
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        CHECK((*archive)->extract(entry).value() == byte_vector(data.begin(), data.end()));
        vector_output_stream sink;
        CHECK((*archive)->extract_to(entry, sink).value() == data.size());
        CHECK(sink.data() == byte_vector(data.begin(), data.end()));
        auto stream = (*archive)->extract_stream(entry);
        REQUIRE(stream);
        const std::string text((std::istreambuf_iterator<char>(**stream)), {});
        CHECK(text == std::string(data.begin(), data.end()));
    }
}

TEST_CASE("Libarchive reports a member that fails or ends before its declared size") {
    // The member continues in part 2; libarchive fails at the end of part 1's data.
    auto volume = libarchive_archive::open(test::rar_dir() / "unrar_test_17.part1.rar");
    REQUIRE(volume);
    REQUIRE((*volume)->files().size() == 1);
    CHECK((*volume)->files().front().uncompressed_size == 143984);
    check_member_fails(**volume, (*volume)->files().front());

    // libarchive ends an -lh0- member after its stored bytes, whatever it declares.
    auto whole = libarchive_archive::open(lha_declaring(3));
    REQUIRE(whole);
    CHECK((*whole)->extract((*whole)->files().front()).value() == byte_vector{'a', 'b', 'c'});
    auto cut = libarchive_archive::open(lha_declaring(10));
    REQUIRE(cut);
    REQUIRE((*cut)->files().size() == 1);
    CHECK((*cut)->files().front().uncompressed_size == 10);
    check_member_fails(**cut, (*cut)->files().front());
}

namespace {
    byte_vector letters(size_t size) {
        byte_vector data(size);
        for (size_t i = 0; i < data.size(); ++i) data[i] = static_cast<byte>('a' + i % 23);
        return data;
    }
}

TEST_CASE("Libarchive reports a stored ZIP member whose CRC or size check fails at its end") {
    const auto data = letters(200000);
    const byte_span all(data);
    const u32 crc = eval_crc_32(all);
    check_only_member(libarchive_archive::open(zip_stored(all, 200000, crc)), all);
    // libarchive checks the CRC after the last byte.
    check_only_member_fails(libarchive_archive::open(zip_stored(all, 200000, crc ^ 1)), 200000,
                            error_code::CorruptData);
    // The data goes on past the declared size; libarchive reads it, and it does not fit.
    check_only_member_fails(libarchive_archive::open(zip_stored(all, 100000, crc)), 100000,
                            error_code::OutputBufferOverflow);
    check_only_member_fails(libarchive_archive::open(zip_stored(all, 100000, eval_crc_32(all.first(100000)))),
                            100000, error_code::OutputBufferOverflow);
}

TEST_CASE("Libarchive reports a stored LHA member whose CRC check fails at its end") {
    const auto data = letters(200000);
    const byte_span all(data);
    const auto part = all.first(4096);
    check_only_member(libarchive_archive::open(lha_stored(part, 4096, part)), part);
    check_only_member(libarchive_archive::open(lha_stored(all, 200000, all)), all);
    byte_vector other(part.begin(), part.end());
    other[1000] ^= 1;
    check_only_member_fails(libarchive_archive::open(lha_stored(part, 4096, other)), 4096, error_code::CorruptData);
    check_only_member_fails(libarchive_archive::open(lha_stored(all, 200000, all.first(199999))), 200000,
                            error_code::CorruptData);
    // Stored bytes go on past the declared size. The read after the declared size returns
    // the rest when the CRC covers it, and fails when the CRC covers only the declared part.
    check_only_member_fails(libarchive_archive::open(lha_stored(part, 1000, part)), 1000,
                            error_code::OutputBufferOverflow);
    check_only_member_fails(libarchive_archive::open(lha_stored(part, 1000, part.first(1000))), 1000,
                            error_code::CorruptData);
}

TEST_CASE("Libarchive extracts sparse tar members in full, with their holes as zeros") {
    // make_sparse.py: a.bin holds 1024 bytes at 0 and 512 at 524288 and ends in a hole;
    // b.bin holds 700 bytes at its end. A data byte at offset i is i % 251 + 1.
    constexpr size_t size = size_t{1} << 20;
    auto sparse = [](std::initializer_list<std::pair<size_t, size_t>> blocks) {
        byte_vector bytes(size, 0);
        for (const auto& [offset, length] : blocks) {
            for (size_t i = offset; i < offset + length; ++i) bytes[i] = static_cast<byte>(i % 251 + 1);
        }
        return bytes;
    };
    const std::string names[] = {"a.bin", "b.bin"};
    const byte_vector members[] = {sparse({{0, 1024}, {524288, 512}}), sparse({{size - 700, 700}})};
    for (const std::string archive_name : {"sparse_gnu.tar", "sparse_pax00.tar", "sparse_pax01.tar", "sparse_pax10.tar"}) {
        CAPTURE(archive_name);
        auto archive = libarchive_archive::open(test::testdata_dir() / "tar" / archive_name);
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 2);
        for (size_t i = 0; i < 2; ++i) {
            CAPTURE(i);
            CHECK(files[i].name == names[i]);
            CHECK(files[i].uncompressed_size == size);
            auto extracted = (*archive)->extract(files[i]);
            REQUIRE(extracted);
            CHECK(extracted->size() == size);
            CHECK(*extracted == members[i]);
            vector_output_stream sink;
            auto written = (*archive)->extract_to(files[i], sink);
            REQUIRE(written);
            CHECK(*written == size);
            CHECK(sink.data() == members[i]);
            auto stream = (*archive)->extract_stream(files[i]);
            REQUIRE(stream);
            const std::string text((std::istreambuf_iterator<char>(**stream)), {});
            CHECK(text.size() == size);
            CHECK(text == std::string(members[i].begin(), members[i].end()));
        }
    }
}

namespace {
    // A member as libarchive lists it, with the bytes every extraction must give.
    struct listed_member {
        std::string name;
        byte_vector bytes;
        bool directory = false;
    };

    listed_member file_member(std::string name, std::string_view text) {
        return {std::move(name), byte_vector(text.begin(), text.end())};
    }

    listed_member directory_member(std::string name) {
        return {std::move(name), {}, true};
    }

    template<class Result>
    std::string outcome(const Result& result) {
        return result ? std::string("ok") : std::string(result.error().message());
    }

    // Every member through extract, extract_to and extract_stream, then the whole archive
    // through extract_all, gives the listed bytes; a directory gives none.
    void check_extracts_as_listed(result_t<std::unique_ptr<libarchive_archive>> archive,
                                  const std::vector<listed_member>& expected) {
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == expected.size());
        for (size_t i = 0; i < files.size(); ++i) {
            const auto& entry = files[i];
            const auto& bytes = expected[i].bytes;
            CAPTURE(entry.name);
            CHECK(entry.name == expected[i].name);
            CHECK(entry.is_directory == expected[i].directory);
            auto extracted = (*archive)->extract(entry);
            CHECK_MESSAGE(extracted.has_value(), "extract: " << outcome(extracted));
            if (extracted) CHECK(*extracted == bytes);
            vector_output_stream sink;
            auto written = (*archive)->extract_to(entry, sink);
            CHECK_MESSAGE(written.has_value(), "extract_to: " << outcome(written));
            if (written) CHECK(*written == bytes.size());
            CHECK(sink.data() == (written ? bytes : byte_vector{}));
            auto stream = (*archive)->extract_stream(entry);
            CHECK_MESSAGE(stream.has_value(), "extract_stream: " << outcome(stream));
            if (stream) {
                const std::string text((std::istreambuf_iterator<char>(**stream)), {});
                CHECK(text == std::string(bytes.begin(), bytes.end()));
            }
        }
        test::temp_directory scratch;
        auto all = (*archive)->extract_all(scratch.path);
        CHECK_MESSAGE(all.has_value(), "extract_all: " << outcome(all));
        if (!all) return;
        for (const auto& member : expected) {
            CAPTURE(member.name);
            const auto written = scratch.path / member.name;
            if (member.directory) {
                CHECK(std::filesystem::is_directory(written));
            } else {
                CHECK(test::read_file(written) == member.bytes);
            }
        }
    }

    void check_extracts_as_listed(const std::filesystem::path& path, const std::vector<listed_member>& expected) {
        CAPTURE(path);
        check_extracts_as_listed(libarchive_archive::open(path), expected);
    }

    // The archive's only member, declaring `declared` bytes, fails with `code` through extract,
    // extract_to (writing nothing) and extract_stream, and extract_all fails with it too.
    void check_only_member_fails_everywhere(result_t<std::unique_ptr<libarchive_archive>> archive, u64 declared,
                                            error_code code) {
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        CHECK(entry.uncompressed_size == declared);
        auto fails = [code](const auto& result) { return !result && result.error().code() == code; };
        auto extracted = (*archive)->extract(entry);
        CHECK_MESSAGE(fails(extracted), "extract: " << outcome(extracted) << ", "
                                                    << (extracted ? extracted->size() : 0) << " bytes");
        vector_output_stream sink;
        auto written = (*archive)->extract_to(entry, sink);
        CHECK_MESSAGE(fails(written), "extract_to: " << outcome(written));
        CHECK(sink.data().empty());
        auto stream = (*archive)->extract_stream(entry);
        CHECK_MESSAGE(fails(stream), "extract_stream: " << outcome(stream));
        test::temp_directory scratch;
        auto all = (*archive)->extract_all(scratch.path);
        CHECK_MESSAGE(fails(all), "extract_all: " << outcome(all));
    }

    // A WARC file whose one resource record, a.bin, declares `length` bytes of content and
    // holds `data`. A complete record ends with an empty line; a cut one ends the file.
    byte_vector warc_resource(size_t length, byte_span data, bool complete) {
        const std::string head = "WARC/1.0\r\n"
                                 "WARC-Type: resource\r\n"
                                 "WARC-Target-URI: file:///a.bin\r\n"
                                 "WARC-Date: 2020-01-01T00:00:00Z\r\n"
                                 "WARC-Record-ID: <urn:uuid:12345678-1234-1234-1234-123456789012>\r\n"
                                 "Content-Type: application/octet-stream\r\n"
                                 "Content-Length: " + std::to_string(length) + "\r\n\r\n";
        byte_vector warc(head.begin(), head.end());
        warc.insert(warc.end(), data.begin(), data.end());
        if (complete) warc.insert(warc.end(), {'\r', '\n', '\r', '\n'});
        return warc;
    }

    // Opens `bytes` from memory and from a stream; both must fail with `code` and a message
    // that starts with `message`.
    void check_bytes_open_fails(byte_span bytes, error_code code, std::string_view message) {
        for (bool from_stream : {false, true}) {
            CAPTURE(from_stream);
            std::istringstream in(std::string(bytes.begin(), bytes.end()), std::ios::binary);
            auto archive = from_stream ? libarchive_archive::open(in) : libarchive_archive::open(bytes);
            ::test::check_error(archive, code);
            CHECK_MESSAGE(archive.error().message().starts_with(message), archive.error().message());
        }
    }
}

TEST_CASE("Libarchive extracts the empty member of a solid RAR5 archive") {
    // libarchive's RAR5 reader fails a read of this empty member, so it is not read.
    const std::string inner = [] {
        std::string text;
        for (int i = 0; i < 100; ++i) text += "inner\n";
        return text;
    }();
    check_extracts_as_listed(test::rar_dir() / "solid_empty_member.rar",
                             {file_member("d/sub/inner.txt", inner), file_member("f0", "")});
}

TEST_CASE("Libarchive extracts sparse tar members whose data ends where a read ends or that hold none") {
    // make_sparse.py: libarchive returns nothing at the end of a member's last data block and
    // pads the trailing hole on the next read. Each member's data ends on a 64 KiB boundary
    // or there is no data at all.
    constexpr size_t size = size_t{1} << 20;
    auto sparse = [](std::initializer_list<std::pair<size_t, size_t>> blocks) {
        std::string bytes(size, '\0');
        for (const auto& [offset, length] : blocks) {
            for (size_t i = offset; i < offset + length; ++i) bytes[i] = static_cast<char>(i % 251 + 1);
        }
        return bytes;
    };
    for (const char* format : {"gnu", "pax00", "pax01", "pax10"}) {
        check_extracts_as_listed(test::testdata_dir() / "tar" / (std::string("sparse_end_") + format + ".tar"),
                                 {file_member("end64k.bin", sparse({{65024, 512}})),
                                  file_member("end128k.bin", sparse({{0, 512}, {130560, 512}})),
                                  file_member("allhole.bin", sparse({}))});
    }
}

TEST_CASE("Libarchive extracts cpio and tar links and directories as libarchive gives them") {
    // libarchive moves a symbolic link's target out of a cpio member's data but lists the
    // target's length as its size; the link extracts empty. A hard link holds what its format
    // stores with it: newc and crc store a file's data with its last link only.
    for (const char* format : {"newc", "crc", "odc", "bin"}) {
        const bool last_link_only = std::string_view(format) == "newc" || std::string_view(format) == "crc";
        check_extracts_as_listed(test::testdata_dir() / "cpio" / (std::string("links_") + format + ".cpio"),
                                 {directory_member("dir"), file_member("dir/a.txt", "alpha\n"),
                                  file_member("link", ""), file_member("h1", last_link_only ? "" : "linked\n"),
                                  file_member("h2", "linked\n")});
    }
    check_extracts_as_listed(test::testdata_dir() / "tar" / "links.tar",
                             {directory_member("dir"), file_member("dir/a.txt", "alpha\n"), file_member("link", ""),
                              file_member("hard", "")});
}

TEST_CASE("Libarchive extracts ISO 9660 directories empty though they list their extent as their size") {
    auto archive = libarchive_archive::open(test::testdata_dir() / "iso" / "directories.iso");
    REQUIRE(archive);
    REQUIRE((*archive)->files().size() == 5);
    CHECK((*archive)->files()[1].uncompressed_size == 2048);
    CHECK((*archive)->files()[2].uncompressed_size == 4096);
    // The root directory is listed first, under no name.
    check_extracts_as_listed(test::testdata_dir() / "iso" / "directories.iso",
                             {directory_member(""), directory_member("DIR"), directory_member("BIG"),
                              file_member("DIR/A.TXT", "alpha\n"), file_member("BIG/B.TXT", "bravo\n")});
}

TEST_CASE("Libarchive checks the CRC of a RAR member whose mode names no regular file") {
    // make_rar4_members.py: a RAR 4 member from a Unix host takes its attributes as its mode,
    // here one with no file type or a character device's. libarchive checks the CRC of the
    // 12 bytes on the read after the last one.
    check_extracts_as_listed(test::rar_dir() / "rar4_untyped.rar", {file_member("testfile.txt", "Testing 123\n")});
    for (const std::string name : {"rar4_untyped_bad_crc.rar", "rar4_chardev_bad_crc.rar"}) {
        CAPTURE(name);
        check_only_member_fails_everywhere(libarchive_archive::open(test::rar_dir() / name), 12,
                                           error_code::CorruptData);
    }
}

TEST_CASE("Libarchive reports a RAR or WARC member whose data ends before its declared size") {
    // libarchive ends this member's data where its stored bytes end, and on the read after
    // the one that gives nothing pads it with zeros to its declared size.
    // make_rar4_members.py: 16 bytes stored, 70000 declared.
    check_only_member_fails_everywhere(libarchive_archive::open(test::rar_dir() / "rar4_short.rar"), 70000,
                                       error_code::CorruptData);
    // A record's content that stops where a 64 KiB read ends, 4 bytes short: the listing
    // skips the content and finds it cut.
    const auto data = letters(65536);
    check_only_member(libarchive_archive::open(warc_resource(data.size(), data, true)), data);
    check_bytes_open_fails(warc_resource(data.size() + 4, data, false), error_code::TruncatedArchive,
                           "Failed to skip member data: Truncated input file");
}

TEST_CASE("Libarchive reports data in a member that declares none") {
    // make_sparse.py: data.bin declares a real size of 0 and maps 512 bytes of data.
    for (const std::string format : {"gnu", "pax00", "pax01", "pax10"}) {
        CAPTURE(format);
        check_only_member_fails_everywhere(
            libarchive_archive::open(test::testdata_dir() / "tar" / ("sparse_empty_" + format + ".tar")), 0,
            error_code::OutputBufferOverflow);
    }

    // An empty member stays empty, also where libarchive fails its read: a deflated one
    // without zlib, and the solid RAR5 archive's.
    check_only_member(libarchive_archive::open(zip_stored({}, 0, 0)), {});
    auto deflated = libarchive_archive::open(test::zip_dir() / "empty-deflated.zip");
    REQUIRE(deflated);
    const auto& empty = (*deflated)->files().front();
    CHECK(empty.name == "empty.txt");
    CHECK((*deflated)->extract(empty).value().empty());
    vector_output_stream sink;
    CHECK((*deflated)->extract_to(empty, sink).value() == 0);
    auto stream = (*deflated)->extract_stream(empty);
    REQUIRE(stream);
    CHECK((*stream)->get() == std::char_traits<char>::eof());
}

TEST_CASE("Libarchive keeps streamed members within the cache limit and hands them to extract") {
    // duplicate.zip holds "One" and "Two"; a member read from the cache reads no input.
    const auto bytes = test::read_file(ZIP_DIR / "duplicate.zip");
    counting_buffer buffer(std::string(bytes.begin(), bytes.end()));
    std::istream input(&buffer);
    auto opened = libarchive_archive::open(input);
    REQUIRE(opened);
    auto& archive = **opened;
    const auto& files = archive.files();
    REQUIRE(files.size() == 2);
    const std::string expected[] = {"One", "Two"};
    size_t progress = 0;
    archive.set_byte_progress_callback([&](const file_entry& entry, size_t n, size_t total) {
        ++progress;
        CHECK(n == expected[entry.folder_index].size());
        CHECK(n == total);
    });
    // Returns whether the member's bytes came from the cache.
    auto streamed = [&](size_t i) {
        CAPTURE(i);
        buffer.reads = 0;
        auto stream = archive.extract_stream(files[i]);
        REQUIRE(stream);
        CHECK(std::string(std::istreambuf_iterator<char>(**stream), {}) == expected[i]);
        return buffer.reads == 0;
    };
    auto extracted = [&](size_t i) {
        CAPTURE(i);
        buffer.reads = 0;
        auto data = archive.extract(files[i]);
        REQUIRE(data);
        CHECK(std::string(data->begin(), data->end()) == expected[i]);
        return buffer.reads == 0;
    };

    archive.set_cache_limit(6);
    CHECK_FALSE(streamed(0));
    CHECK_FALSE(streamed(1));
    CHECK(streamed(0));
    CHECK(streamed(1));
    // extract() takes the cached buffer instead of copying it, so the next read decodes.
    CHECK(extracted(1));
    CHECK_FALSE(extracted(1));
    CHECK_FALSE(streamed(1));
    // Five bytes hold one member: the least recently used one leaves.
    archive.set_cache_limit(5);
    CHECK(streamed(1));
    CHECK_FALSE(streamed(0));
    CHECK(streamed(0));
    CHECK_FALSE(streamed(1));
    CHECK_FALSE(streamed(0));
    // A stream keeps its bytes after they leave the cache.
    auto held = archive.extract_stream(files[0]);
    REQUIRE(held);
    archive.set_cache_limit(0);
    CHECK_FALSE(streamed(0));
    CHECK_FALSE(streamed(0));
    CHECK(std::string(std::istreambuf_iterator<char>(**held), {}) == "One");
    CHECK(progress == 15);

    // extract_all writes members without keeping them.
    archive.set_cache_limit(6);
    test::temp_directory scratch;
    REQUIRE(archive.extract_all(scratch.path));
    CHECK_FALSE(streamed(0));
}

TEST_CASE("Libarchive extract copies a cached member that a stream still reads") {
    const auto bytes = test::read_file(ZIP_DIR / "duplicate.zip");
    counting_buffer buffer(std::string(bytes.begin(), bytes.end()));
    std::istream input(&buffer);
    auto archive = libarchive_archive::open(input);
    REQUIRE(archive);
    const auto& member = (*archive)->files().at(0);
    auto stream = (*archive)->extract_stream(member);
    REQUIRE(stream);
    buffer.reads = 0;
    auto data = (*archive)->extract(member);
    REQUIRE(data);
    CHECK(buffer.reads == 0); // Served from the cache
    CHECK(std::string(data->begin(), data->end()) == "One");
    // The caller owns its bytes; changing them must not reach the open stream.
    std::fill(data->begin(), data->end(), byte{'X'});
    CHECK(std::string(std::istreambuf_iterator<char>(**stream), {}) == "One");
}

TEST_CASE("Libarchive charges cached members for the memory they hold") {
    // Whether the second of two streams of the member came from the cache.
    auto cached_on_second_stream = [](libarchive_archive& archive, counting_buffer& buffer, size_t index) {
        bool cached = false;
        for (int i = 0; i < 2; ++i) {
            buffer.reads = 0;
            auto stream = archive.extract_stream(archive.files().at(index));
            REQUIRE(stream);
            cached = buffer.reads == 0;
        }
        return cached;
    };
    SUBCASE("Unknown size") {
        // A raw stream has no declared size and grows by 64 KiB reads, so its buffer
        // holds more than its 4 * 64 KiB + 1 bytes.
        constexpr size_t size = 4 * 65536 + 1;
        counting_buffer buffer(std::string(size, 'R'));
        std::istream input(&buffer);
        auto archive = libarchive_archive::open(input);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        (*archive)->set_cache_limit(2 * size);
        CHECK(cached_on_second_stream(**archive, buffer, 0));
        (*archive)->set_cache_limit(size + 16);
        CHECK_FALSE(cached_on_second_stream(**archive, buffer, 0));
    }
    SUBCASE("Empty member with a zero limit") {
        const auto bytes = test::read_file(ZIP_DIR / "empty-stored.zip");
        counting_buffer buffer(std::string(bytes.begin(), bytes.end()));
        std::istream input(&buffer);
        auto archive = libarchive_archive::open(input);
        REQUIRE(archive);
        REQUIRE((*archive)->files().at(0).name == "empty.txt");
        (*archive)->set_cache_limit(0);
        CHECK_FALSE(cached_on_second_stream(**archive, buffer, 0));
    }
}

TEST_SUITE("LibarchiveArchive - ZIP via libarchive") {
    TEST_CASE("The stored ZIP reports its format and yields the complete greeting") {
        auto archive = libarchive_archive::open(ZIP_DIR / "stored.zip");
        REQUIRE(archive);
        CHECK((*archive)->format_name() == "ZIP 1.0 (uncompressed)");
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 1);
        CHECK(files[0].name == "hello.txt");
        CHECK(files[0].uncompressed_size == 14);
        auto content = (*archive)->extract(files[0]);
        REQUIRE(content);
        CHECK(std::string(content->begin(), content->end()) == "Hello, World!\n");
        file_entry missing;
        missing.folder_index = 999;
        test::check_error((*archive)->extract(missing), error_code::FileNotInArchive, "No member has this index");
    }
}

TEST_SUITE("LibarchiveArchive - Error Handling") {
    TEST_CASE("A listed member that a changed source no longer holds") {
        // The archive reads its borrowed stream again for each member; after the open, the
        // stream holds an archive of one member instead of four.
        const auto text = [](const char* name) {
            const auto bytes = test::read_file(test::testdata_dir() / "tar" / name);
            return std::string(bytes.begin(), bytes.end());
        };
        std::istringstream source(text("links.tar"));
        auto archive = libarchive_archive::open(source);
        REQUIRE(archive.has_value());
        const auto files = (*archive)->files();
        REQUIRE(files.size() == 4);
        source.str(text("license.tar"));
        source.clear();
        test::check_error((*archive)->extract(files[3]), error_code::FileNotInArchive,
                          "The archive holds fewer members than its listing: it changed after the open");
    }
}

namespace {
    // Makes `dir` the current directory until destroyed.
    struct current_directory_scope {
        std::filesystem::path saved = std::filesystem::current_path();
        explicit current_directory_scope(const std::filesystem::path& dir) { std::filesystem::current_path(dir); }
        ~current_directory_scope() {
            std::error_code ignored;
            std::filesystem::current_path(saved, ignored);
        }
        current_directory_scope(const current_directory_scope&) = delete;
        current_directory_scope& operator=(const current_directory_scope&) = delete;
    };
}

TEST_CASE("Libarchive does not read an mtree manifest, which names local files") {
    // An mtree file describes files on the local disk, and libarchive's reader can open them
    // for their data. Such a manifest opens, if at all, only as one raw stream holding itself.
    test::temp_directory scratch;
    const std::string secret = "local secret\n";
    {
        std::ofstream file(scratch.path / "secret.txt", std::ios::binary);
        file << secret;
    }
    const std::string absolute = (scratch.path / "secret.txt").string();
    const std::string size = std::to_string(secret.size());
    const std::vector<std::string> manifests = {
        "#mtree\n./x type=file size=" + size + " contents=" + absolute + "\n",
        "#mtree\n./x type=file contents=" + absolute + "\n",
        "#mtree\n./x type=file size=" + size + " contents=secret.txt\n",
        "#mtree\n./secret.txt type=file size=" + size + "\n",
        "#mtree\n./secret.txt type=file\n",
        "#mtree\n/set type=file\n./a type=dir\n./secret.txt type=file size=" + size + "\n..\n",
    };
    for (const bool in_scratch : {false, true}) {
        std::optional<current_directory_scope> cwd;
        if (in_scratch) cwd.emplace(scratch.path);
        for (const auto& text : manifests) {
            CAPTURE(in_scratch);
            CAPTURE(text);
            const byte_vector manifest(text.begin(), text.end());
            auto archive = libarchive_archive::open(manifest);
            if (!archive) continue;
            CHECK((*archive)->format_name() != "mtree");
            REQUIRE((*archive)->files().size() == 1);
            const auto& entry = (*archive)->files().front();
            auto data = (*archive)->extract(entry);
            REQUIRE(data);
            CHECK(*data == manifest);
            auto stream = (*archive)->extract_stream(entry);
            REQUIRE(stream);
            const std::string streamed((std::istreambuf_iterator<char>(**stream)), {});
            CHECK(streamed.find(secret) == std::string::npos);
        }
    }
}

TEST_CASE("Libarchive reports a WARC record cut inside its content, wherever the cut falls") {
    // The listing skips the content. WARC's skip succeeds over a cut record but leaves the
    // message of the read that failed.
    // The content that ends a cut file at `end`, its Content-Length as long as end's.
    const auto ending_at = [](size_t end) { return end - warc_resource(end, {}, false).size(); };
    // Content that ends inside a member read, where a 64 KiB member read ends, and where a
    // 64 KiB input read ends.
    for (const size_t size : {size_t{100}, size_t{65536}, size_t{65540}, ending_at(65536), ending_at(131072)}) {
        const auto data = letters(size);
        CAPTURE(size);
        check_only_member(libarchive_archive::open(warc_resource(size, data, true)), data);
        for (size_t missing = 1; missing <= 10; ++missing) {
            CAPTURE(missing);
            check_bytes_open_fails(warc_resource(size + missing, data, false), error_code::TruncatedArchive,
                                   "Failed to skip member data: Truncated input file");
        }
    }
}

TEST_CASE("Libarchive member streams reject a seek outside the member, however far") {
    auto archive = libarchive_archive::open(test::testdata_dir() / "tar" / "license.tar");
    REQUIRE(archive);
    REQUIRE_FALSE((*archive)->files().empty());
    const auto& entry = (*archive)->files().front();
    auto stream = (*archive)->extract_stream(entry);
    REQUIRE(stream);
    auto* buf = (**stream).rdbuf();
    const auto size = static_cast<std::streamoff>(entry.uncompressed_size);
    REQUIRE(size > 4);
    const std::streampos failed(std::streamoff(-1));
    constexpr auto far = std::numeric_limits<std::streamoff>::max();
    constexpr auto far_back = std::numeric_limits<std::streamoff>::min();
    REQUIRE(buf->pubseekoff(2, std::ios::beg, std::ios::in) == std::streampos(2));
    const std::pair<std::streamoff, std::ios::seekdir> outside[] = {
        {size + 1, std::ios::beg}, {-1, std::ios::beg}, {far, std::ios::beg}, {far_back, std::ios::beg},
        {size - 1, std::ios::cur}, {-3, std::ios::cur}, {far, std::ios::cur}, {far_back, std::ios::cur},
        {1, std::ios::end}, {-size - 1, std::ios::end}, {far, std::ios::end}, {far_back, std::ios::end},
    };
    for (const auto& [off, dir] : outside) {
        CAPTURE(off);
        CAPTURE(static_cast<int>(dir));
        CHECK(buf->pubseekoff(off, dir, std::ios::in) == failed);
        CHECK(buf->pubseekoff(0, std::ios::cur, std::ios::in) == std::streampos(2));
    }
    CHECK(buf->pubseekoff(size - 2, std::ios::cur, std::ios::in) == std::streampos(size));
    CHECK(buf->pubseekoff(-size, std::ios::end, std::ios::in) == std::streampos(0));
}

namespace {
    // The C locale for the scope, which a program that never calls setlocale runs in.
    struct c_locale {
        std::string previous = std::setlocale(LC_ALL, nullptr);
        c_locale() { std::setlocale(LC_ALL, "C"); }
        ~c_locale() { std::setlocale(LC_ALL, previous.c_str()); }
        c_locale(const c_locale&) = delete;
        c_locale& operator=(const c_locale&) = delete;
    };
}

TEST_CASE("Libarchive lists every member of a ZIP or pax tar with a UTF-8 name in the middle, in the C locale") {
    // libarchive cannot convert the middle name to the C locale's character set; the
    // members after it were lost with it.
    const c_locale locale;
    const std::string names[] = {"a.txt", "\xC3\xBC.txt", "b.txt"};
    const std::string contents[] = {"a\n", "\xC3\xBC\n", "b\n"};
    for (const auto& path : {test::zip_dir() / "utf8-names.zip", test::testdata_dir() / "tar" / "utf8-names-pax.tar"}) {
        CAPTURE(path);
        for (bool from_stream : {false, true}) {
            CAPTURE(from_stream);
            std::ifstream file(path, std::ios::binary);
            auto archive = from_stream ? libarchive_archive::open(file) : libarchive_archive::open(path);
            REQUIRE(archive);
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == 3);
            for (size_t i = 0; i < 3; ++i) {
                CHECK(files[i].name == names[i]);
                auto data = (*archive)->extract(files[i]);
                REQUIRE(data);
                CHECK(std::string(data->begin(), data->end()) == contents[i]);
            }
        }
    }
}

TEST_CASE("Libarchive fails a WARC file cut inside its first record's header") {
    // libarchive fails the header, which listed no member and no error.
    const auto data = letters(10);
    const auto warc = warc_resource(data.size(), data, true);
    const size_t header = warc.size() - data.size() - 4;
    for (size_t size = 12; size < header; ++size) {
        CAPTURE(size);
        auto archive = libarchive_archive::open(byte_span(warc).first(size));
        ::test::check_error(archive, error_code::TruncatedArchive, "Failed to read a member header: Bad record header");
    }
}

namespace {
    // Opens `path` from memory and from a stream; both must fail with `code` and `message`.
    void check_open_fails(const std::filesystem::path& path, error_code code, std::string_view message) {
        CAPTURE(path);
        for (bool from_stream : {false, true}) {
            CAPTURE(from_stream);
            std::ifstream file(path, std::ios::binary);
            auto archive = from_stream ? libarchive_archive::open(file) : libarchive_archive::open(path);
            ::test::check_error(archive, code);
            CHECK(archive.error().message() == message);
        }
    }
}

TEST_CASE("Libarchive tells a header cut short or encrypted from a corrupt one") {
    // libarchive gives no message for a RAR 4 header cut short.
    check_open_fails(test::rar_dir() / "bad" / "v4_header_past_end.rar", error_code::TruncatedArchive,
                     "Failed to read a member header: it runs past the end of the input");
    // The first volume of a RAR5 set: its member continues in the next volume, which this
    // input does not hold, so the listing fails rather than end after the first member.
    check_open_fails(test::rar_dir() / "unrar_test_58.part1.rar", error_code::TruncatedArchive,
                     "Failed to read a member header: Too small block encountered (0 bytes)");

    // Encrypted headers, which libarchive cannot read.
    check_open_fails(test::rar_dir() / "unrar_test_04.rar", error_code::EncryptionError,
                     "Failed to read a member header: the archive is encrypted");
    for (const auto& path : {test::rar_dir() / "unrar_test_05.rar", test::rar_dir() / "unrar_test_19.rar",
                             test::rar_dir() / "bad" / "v5_crypt_data_wrap.rar"}) {
        check_open_fails(path, error_code::EncryptionError, "Failed to read a member header: Encryption is not supported");
    }

    // Headers whose own bytes are wrong stay header errors, as does a member name that no
    // locale can hold: a ZIP name flagged as UTF-8 that holds the overlong encoding of '/'.
    check_open_fails(test::lha_dir() / "lharc_atari_313a" / "h2_lh5.lzh", error_code::InvalidHeader,
                     "Failed to read a member header: LHa header CRC error");
    check_open_fails(test::rar_dir() / "bad" / "v4_short_block.rar", error_code::InvalidHeader,
                     "Failed to read a member header: Invalid header size");
    const byte_vector data{'x'};
    auto zip = zip_stored(data, 1, eval_crc_32(data));
    const size_t central = 30 + 5 + data.size();
    for (const size_t name : {size_t{30}, central + 46}) {
        zip[name + 1] = 0xC0;
        zip[name + 2] = 0xAF;
    }
    test::put_le(zip, 6, 0x800, 2);
    test::put_le(zip, central + 8, 0x800, 2);
    auto unnamed = libarchive_archive::open(zip);
    ::test::check_error(unnamed, error_code::InvalidHeader);
    CHECK(unnamed.error().message() ==
          "Failed to read a member name: Pathname cannot be converted from UTF-8 to current locale.");
}

TEST_CASE("Libarchive lists pax times outside the DOS range as the first and last DOS stamps") {
    // times.tar comes from make_times.py; the zone moves none of these across the range ends.
    for (const char* name : {"UTC0", "JST-9"}) {
        CAPTURE(std::string(name));
        test::scoped_time_zone zone(name);
        auto archive = libarchive_archive::open(test::testdata_dir() / "tar" / "times.tar");
        REQUIRE(archive.has_value());
        std::string listed;
        for (const auto& file : (*archive)->files()) listed += file.name + " " + test::dos_string(file.datetime) + "\n";
        const std::string first = std::string(name) == "UTC0" ? "1980-01-01 00:00:00" : "1980-01-01 08:59:58";
        CHECK(listed == "y1979.txt " + first + "\ny2107.txt 2107-12-31 23:59:58\n"
                        "y2200.txt 2107-12-31 23:59:58\nhuge.txt 2107-12-31 23:59:58\n");
    }
}

namespace {
    byte_vector cut(const std::filesystem::path& path, size_t size) {
        auto bytes = test::read_file(path);
        REQUIRE(size < bytes.size());
        bytes.resize(size);
        return bytes;
    }

    byte_vector flipped(const std::filesystem::path& path, size_t at, byte mask) {
        auto bytes = test::read_file(path);
        REQUIRE(at < bytes.size());
        bytes[at] ^= mask;
        return bytes;
    }

    const std::string header_past_end = "Failed to read a member header: it runs past the end of the input";
    const std::string data_past_end = "Failed to skip member data: Truncated input file";
}

TEST_CASE("Libarchive reports the codec or encryption a header needs that this build lacks") {
    // make_7z.py: each archive holds a.txt, "hello\n", stored; all but plain.7z code their
    // header with a method this build of libarchive lacks.
    const auto dir = test::testdata_dir() / "7z";
    auto plain = libarchive_archive::open(dir / "plain.7z");
    REQUIRE(plain);
    REQUIRE((*plain)->files().size() == 1);
    CHECK((*plain)->files().front().name == "a.txt");
    for (const auto& [name, codec] : {std::pair{"header-lzma.7z", "LZMA"}, std::pair{"header-bzip2.7z", "BZ2"},
                                      std::pair{"header-deflate.7z", "DEFLATE"}, std::pair{"header-zstd.7z", "ZSTD"}}) {
        check_open_fails(dir / name, error_code::UnsupportedCompression,
                         std::string("Failed to read a member header: ") + codec + " codec is unsupported");
    }
    check_open_fails(dir / "header-aes.7z", error_code::EncryptionError,
                     "Failed to read a member header: The archive header is encrypted, but currently not supported");
    check_open_fails(test::rar_dir() / "v29" / "filters.rar", error_code::UnsupportedCompression,
                     "Failed to read a member header: RAR solid archive support unavailable.");

    // A RAR 4 main header that marks the headers encrypted, its CRC made to match.
    auto rar = test::read_file(test::rar_dir() / "v29" / "filter_reset.rar");
    rar[10] |= 0x80;
    test::put_le(rar, 7, eval_crc_32(byte_span(rar).subspan(9, 11)) & 0xFFFF, 2);
    check_bytes_open_fails(rar, error_code::EncryptionError,
                           "Failed to read a member header: RAR encryption support unavailable.");
}

TEST_CASE("Libarchive reports a header that fails its check at the end of the input as a bad header") {
    // 7z's header, which its CRC covers, ends the archive; so does a RAR 4 end block.
    check_bytes_open_fails(flipped(test::testdata_dir() / "7z" / "plain.7z", 40, 0x01), error_code::InvalidHeader,
                           "Failed to read a member header: Damaged 7-Zip archive");
    check_bytes_open_fails(flipped(test::rar_dir() / "v29" / "filter_reset.rar", 2210, 0xFF),
                           error_code::InvalidHeader, "Failed to read a member header: Header CRC error");
}

TEST_CASE("Libarchive blames encryption only for what it stops at, not for an earlier member") {
    // make_encrypted_data.py: a.txt's data is encrypted; b.txt's header is at 100..123.
    const auto rar = test::rar_dir() / "v5_encrypted_data.rar";
    check_bytes_open_fails(cut(rar, 90), error_code::TruncatedArchive, data_past_end);
    check_bytes_open_fails(cut(rar, 110), error_code::TruncatedArchive, header_past_end);
    check_bytes_open_fails(flipped(rar, 100, 0xFF), error_code::InvalidHeader,
                           "Failed to read a member header: Header CRC error");
    // make_encrypted.py: a.txt encrypted with ZipCrypto or AES, then b.txt stored from `b`.
    for (const auto& [name, b] : {std::pair{"zipcrypto.zip", size_t{53}}, std::pair{"aes.zip", size_t{80}}}) {
        const auto zip = test::testdata_dir() / "zip" / name;
        CAPTURE(zip);
        check_bytes_open_fails(cut(zip, b - 10), error_code::TruncatedArchive, data_past_end);
        check_bytes_open_fails(cut(zip, b + 10), error_code::TruncatedArchive,
                               "Failed to read a member header: Truncated ZIP file header");
        // b.txt's compressed size, then the length of its extra field.
        check_bytes_open_fails(flipped(zip, b + 19, 0x01), error_code::TruncatedArchive, data_past_end);
        check_bytes_open_fails(flipped(zip, b + 28, 0x01), error_code::InvalidHeader,
                               "Failed to read a member header: Too-small extra data");
    }
}

TEST_CASE("Libarchive fails a listing cut inside a member's data or a later member's header") {
    struct cut_points {
        std::filesystem::path path;
        size_t in_data;
        size_t in_header;
        std::string header_message;
    };
    // make_ar.py: a.txt's data at 68..368, b.txt's header at 368..428. links.tar: the second
    // member's data at 1024..1536, the third's header at 1536..2048. h0_subdir.lzh: the
    // second header at 36..72, the third member's data at 117..129. filter_reset.rar (RAR
    // 4): the first member's data at 63..725, the second header at 725..773.
    // make_encrypted_data.py (RAR 5): b.txt's data at 123..129, c.txt's header at 129..152.
    for (const auto& [path, in_data, in_header, header_message] :
         {cut_points{test::testdata_dir() / "ar" / "three.ar", 200, 400, header_past_end},
          cut_points{test::testdata_dir() / "tar" / "links.tar", 1027, 1600,
                     "Failed to read a member header: Truncated tar archive detected while reading next heaader"},
          cut_points{test::lha_dir() / "lha_unix114i" / "h0_subdir.lzh", 120, 50,
                     "Failed to read a member header: Truncated LHa header"},
          cut_points{test::rar_dir() / "v29" / "filter_reset.rar", 400, 750, header_past_end},
          cut_points{test::rar_dir() / "v5_encrypted_data.rar", 126, 140, header_past_end}}) {
        CAPTURE(path);
        check_bytes_open_fails(cut(path, in_data), error_code::TruncatedArchive, data_past_end);
        check_bytes_open_fails(cut(path, in_header), error_code::TruncatedArchive, header_message);
    }
}

TEST_CASE("Libarchive reads an LHA member that declares 1 GiB into memory that follows the output") {
    // The listing skips the 3 stored bytes; the member's data ends there.
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = libarchive_archive::open(lha_declaring(u32{1} << 30));
    REQUIRE(archive);
    REQUIRE((*archive)->files().size() == 1);
    CHECK((*archive)->files().front().uncompressed_size == u64{1} << 30);
    ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::CorruptData);
}

TEST_CASE("Libarchive reports a tar header cut inside the padding of the pax attributes before it") {
    // utf8-names-pax.tar: a pax header at 1024, its 15 bytes of attributes at 1536, the
    // member's header at 2048. libarchive reads that header from the input's end; CR LF
    // after the end fails it as the cut does, while zeros end the archive there.
    const auto tar = test::testdata_dir() / "tar" / "utf8-names-pax.tar";
    for (const size_t size : {size_t{1551}, size_t{1800}, size_t{2047}}) {
        CAPTURE(size);
        check_bytes_open_fails(cut(tar, size), error_code::TruncatedArchive,
                               "Failed to read a member header: Damaged tar archive");
    }
}

namespace {
    // Opens `bytes` from memory and from a stream; both must list `members` members.
    void check_bytes_list(byte_span bytes, size_t members) {
        for (bool from_stream : {false, true}) {
            CAPTURE(from_stream);
            std::istringstream in(std::string(bytes.begin(), bytes.end()), std::ios::binary);
            auto archive = from_stream ? libarchive_archive::open(in) : libarchive_archive::open(bytes);
            REQUIRE_MESSAGE(archive, (archive ? std::string() : std::string(archive.error().message())));
            CHECK((*archive)->files().size() == members);
        }
    }
}

TEST_CASE("Libarchive lists a whole RAR5 archive whose end-of-archive block fails its check") {
    // Each archive ends in an 8-byte end-of-archive block: a CRC, then its size (3), type,
    // flags and end flags. libarchive reads 8 bytes ahead of a block's size, so its walk
    // ends before that block. link_order.rar holds 10 members, the second member's header
    // block at 38..57; solid_test.rar (solid) 3, at 110..165;
    // test_read_format_rar5_encrypted.rar (data encrypted) 4, at 77..162.
    struct rar5_archive {
        std::filesystem::path path;
        size_t members;
        size_t header;
        size_t header_end;
    };
    for (const auto& [path, members, header, header_end] :
         {rar5_archive{test::rar_dir() / "link_order.rar", 10, 38, 57},
          rar5_archive{test::rar_dir() / "solid_test.rar", 3, 110, 165},
          rar5_archive{test::rar_dir() / "crypt" / "test_read_format_rar5_encrypted.rar", 4, 77, 162}}) {
        CAPTURE(path);
        const size_t size = test::read_file(path).size();
        const size_t end_block = size - 8;
        for (size_t at = end_block; at < size; ++at) {
            CAPTURE(at);
            for (const byte mask : {byte{0x01}, byte{0xFF}}) {
                CAPTURE(int{mask});
                if (at == end_block + 4 && mask == 0xFF) {
                    // The size becomes 0xFC 0x05, 764 bytes: past the input's end, as if cut.
                    check_bytes_open_fails(flipped(path, at, mask), error_code::TruncatedArchive, header_past_end);
                } else {
                    check_bytes_list(flipped(path, at, mask), members);
                }
            }
        }
        // A cut right after a block's CRC ends where libarchive stops reading, which it
        // cannot tell from the end; every other cut inside a block stays a cut.
        for (const auto& [from, to] : {std::pair{end_block, size}, std::pair{header, header_end}}) {
            for (size_t at = from + 1; at < to; ++at) {
                if (at == from + 4) continue;
                CAPTURE(at);
                check_bytes_open_fails(cut(path, at), error_code::TruncatedArchive, "Failed to read a member header: ");
            }
        }
    }
}

TEST_CASE("Libarchive blames encryption for a member whose header it fails after listing others") {
    // crypt_fixtures.py: plain.txt, its header at 0..43 and its data at 43..57, then pad01.bin,
    // whose header holds an encryption record alone. libarchive lists plain.txt, then fails
    // pad01.bin's header with no message, and sets its encryption flag in that call.
    const auto rar = test::rar_dir() / "crypt" / "rar5_crypt.rar";
    auto first = libarchive_archive::open(cut(rar, 57));
    REQUIRE(first);
    REQUIRE((*first)->files().size() == 1);
    CHECK((*first)->files().front().name == "plain.txt");
    check_open_fails(rar, error_code::EncryptionError, "Failed to read a member header: the archive is encrypted");
}

namespace {
    // The result failed with `code` and `message`.
    template<class T>
    void check_fails(const result_t<T>& result, error_code code, std::string_view message) {
        ::test::check_error(result, code);
        CHECK(result.error().message() == message);
    }

    // A stream over bytes that hands them out `chunk` at a time and seeks anywhere in them,
    // or, as `no_end`, everywhere but relative to their end, or, as `ends_only`, only to
    // their start and end (enough to find their size), or, as `none`, nowhere.
    class chunked_buffer : public std::streambuf {
        public:
            enum class seeking { all, no_end, ends_only, none };

            chunked_buffer(byte_span bytes, size_t chunk, seeking seeks = seeking::all)
                : bytes_(bytes.begin(), bytes.end()), chunk_(chunk), seeks_(seeks) {
            }

        protected:
            int_type underflow() override {
                if (pos_ >= bytes_.size()) return traits_type::eof();
                auto* begin = bytes_.data() + pos_;
                const size_t n = std::min(chunk_, bytes_.size() - pos_);
                pos_ += n;
                setg(begin, begin, begin + n);
                return traits_type::to_int_type(*begin);
            }

            pos_type seekoff(off_type off, std::ios_base::seekdir dir, std::ios_base::openmode) override {
                const auto here = static_cast<off_type>(pos_) - (egptr() - gptr());
                if (seeks_ == seeking::none) return pos_type(off_type(-1));
                if (dir == std::ios_base::end && seeks_ == seeking::no_end) return pos_type(off_type(-1));
                const off_type base = dir == std::ios_base::beg ? 0
                                    : dir == std::ios_base::cur ? here
                                                                : static_cast<off_type>(bytes_.size());
                if (dir == std::ios_base::cur && off == 0) return pos_type(here);
                return move_to(base + off);
            }

            pos_type seekpos(pos_type pos, std::ios_base::openmode) override {
                if (seeks_ == seeking::none) return pos_type(off_type(-1));
                return move_to(off_type(pos));
            }

        private:
            pos_type move_to(off_type target) {
                const auto size = static_cast<off_type>(bytes_.size());
                if (target < 0 || target > size) return pos_type(off_type(-1));
                if (seeks_ == seeking::ends_only && target != 0 && target != size) return pos_type(off_type(-1));
                pos_ = static_cast<size_t>(target);
                setg(nullptr, nullptr, nullptr);
                return pos_type(target);
            }

            std::string bytes_;
            size_t chunk_;
            seeking seeks_;
            size_t pos_ = 0;
    };

    // The inputs a 7z archive is read from: memory, a seekable stream, the same after a
    // prefix, and seekable streams that hand out 1 byte or 4093 bytes at a time.
    template<class Check>
    void for_each_input(byte_span bytes, Check check) {
        SUBCASE("Memory") { check(libarchive_archive::open(bytes)); }
        SUBCASE("Stream") {
            std::istringstream stream(std::string(bytes.begin(), bytes.end()), std::ios::binary);
            check(libarchive_archive::open(stream));
        }
        SUBCASE("Stream after a prefix") {
            std::istringstream stream("PREFIX!" + std::string(bytes.begin(), bytes.end()), std::ios::binary);
            stream.seekg(7);
            check(libarchive_archive::open(stream));
        }
        for (const size_t chunk : {size_t{1}, size_t{4093}}) {
            SUBCASE(("Stream handing out " + std::to_string(chunk) + " bytes at a time").c_str()) {
                chunked_buffer buffer(bytes, chunk);
                std::istream stream(&buffer);
                check(libarchive_archive::open(stream));
            }
        }
    }

    // A member's size and CRC-32 as 7z extracts it.
    struct member_digest {
        size_t size;
        u32 crc;
    };

    // Every member extracts through extract and extract_stream with the size and CRC-32 7z
    // gives it; directories hold none. Every listed name is in `expected`, and the archive
    // lists `files` members that hold data and `directories` directories.
    void check_7z_members(result_t<std::unique_ptr<libarchive_archive>> archive,
                          const std::map<std::string, member_digest>& expected, size_t files, size_t directories) {
        REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
        size_t listed_files = 0;
        size_t listed_directories = 0;
        for (const auto& entry : (*archive)->files()) {
            CAPTURE(entry.name);
            if (entry.is_directory) {
                ++listed_directories;
                CHECK(entry.name == "dir");
                continue;
            }
            ++listed_files;
            const auto digest = expected.find(entry.name);
            REQUIRE(digest != expected.end());
            CHECK(entry.uncompressed_size == digest->second.size);
            auto extracted = (*archive)->extract(entry);
            CHECK_MESSAGE(extracted.has_value(), "extract: " << outcome(extracted));
            if (extracted) {
                CHECK(extracted->size() == digest->second.size);
                CHECK(eval_crc_32(*extracted) == digest->second.crc);
            }
            auto stream = (*archive)->extract_stream(entry);
            CHECK_MESSAGE(stream.has_value(), "extract_stream: " << outcome(stream));
            if (stream) {
                const std::string text((std::istreambuf_iterator<char>(**stream)), {});
                CHECK(text.size() == digest->second.size);
                CHECK(eval_crc_32(byte_span(reinterpret_cast<const byte*>(text.data()), text.size())) ==
                      digest->second.crc);
            }
        }
        CHECK(listed_files == files);
        CHECK(listed_directories == directories);
    }

    // make_methods.py: the members as 7z extracts them.
    const std::map<std::string, member_digest> SEVEN_ZIP_MEMBERS{
        {"a.txt", {6, 0x363A3020}},       {"words.txt", {3000, 0x76BCC2FC}}, {"noise.bin", {1500, 0x9AC9E626}},
        {"empty.txt", {0, 0x00000000}}, {"dir/in.txt", {300, 0xCB35180E}},
    };

    std::filesystem::path seven_zip_methods_dir() { return test::testdata_dir() / "7z" / "methods"; }
}

TEST_CASE("Libarchive extracts every 7z member of the methods it supports, solid or not") {
    // Copy and PPMd, with the BCJ, ARM and ARM64 filters libarchive applies itself; the ARM
    // archives hold words.txt and noise.bin only.
    for (const auto& [name, files, directories] :
         {std::tuple{"copy.7z", size_t{5}, size_t{1}}, std::tuple{"ppmd.7z", size_t{5}, size_t{1}},
          std::tuple{"ppmd-solid.7z", size_t{5}, size_t{1}}, std::tuple{"bcj-ppmd-solid.7z", size_t{5}, size_t{1}},
          std::tuple{"arm-ppmd.7z", size_t{2}, size_t{0}}, std::tuple{"arm64-copy.7z", size_t{2}, size_t{0}}}) {
        CAPTURE(std::string(name));
        const auto path = seven_zip_methods_dir() / name;
        const auto bytes = test::read_file(path);
        for_each_input(bytes, [&](auto archive) { check_7z_members(std::move(archive), SEVEN_ZIP_MEMBERS, files, directories); });
    }
}

TEST_CASE("Libarchive extracts a whole 7z archive to a directory") {
    auto archive = libarchive_archive::open(seven_zip_methods_dir() / "ppmd-solid.7z");
    REQUIRE(archive);
    test::temp_directory scratch;
    auto all = (*archive)->extract_all(scratch.path);
    REQUIRE_MESSAGE(all.has_value(), outcome(all));
    CHECK(std::filesystem::is_directory(scratch.path / "dir"));
    for (const auto& [name, digest] : SEVEN_ZIP_MEMBERS) {
        CAPTURE(name);
        const auto written = test::read_file(scratch.path / name);
        CHECK(written.size() == digest.size);
        CHECK(eval_crc_32(written) == digest.crc);
    }
}

TEST_CASE("Libarchive lists 7z members whose method this build lacks and fails their data as unsupported") {
    // The codecs Crate builds libarchive without; Delta, which libarchive applies only
    // through liblzma, over Copy and alone; and a chain of three coders without BCJ2.
    const std::pair<const char*, const char*> archives[] = {
        {"lzma.7z", "LZMA codec is unsupported"},
        {"lzma2.7z", "LZMA codec is unsupported"},
        {"bzip2.7z", "BZ2 codec is unsupported"},
        {"deflate.7z", "DEFLATE codec is unsupported"},
        {"delta-copy.7z", "Unsupported filter 3 for 0"},
        {"delta.7z", "Unexpected codec ID: 3"},
        {"bcj-delta-ppmd.7z", "The file content is encoded with many filters, but currently not supported"},
    };
    for (const auto& [name, message] : archives) {
        CAPTURE(std::string(name));
        const auto bytes = test::read_file(seven_zip_methods_dir() / name);
        for_each_input(bytes, [&, message = message](auto archive) {
            REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
            REQUIRE((*archive)->files().size() == 6);
            for (const auto& entry : (*archive)->files()) {
                if (entry.is_directory || entry.uncompressed_size == 0) continue;
                CAPTURE(entry.name);
                check_fails((*archive)->extract(entry), error_code::UnsupportedCompression,
                            std::string("Failed to read entry data: ") + message);
            }
        });
    }
}

namespace {
    // A 7z number: as many leading one bits in the first byte as bytes follow it, low byte
    // first; the first byte's other bits are the value's top bits.
    void put_7z_number(byte_vector& out, u64 value) {
        size_t extra = 0;
        while (extra < 8 && value >= (u64{1} << (7 * (extra + 1)))) ++extra;
        const u64 top = extra == 8 ? 0 : value >> (8 * extra);
        out.push_back(static_cast<byte>(((0xFF00u >> extra) & 0xFFu) | top));
        for (size_t i = 0; i < extra; ++i) out.push_back(static_cast<byte>(value >> (8 * i)));
    }

    struct named_bytes {
        std::string name;
        byte_vector data;
    };

    // A 7z archive of members stored with the Copy coder, as 7z writes one: the packed
    // streams after the signature header, then a plain header. Each member has a folder of
    // its own, or, `solid`, one folder holds them all. Members hold at least a byte.
    // `coder` is each folder's coder, its flags byte and ID: Copy unless given.
    byte_vector seven_zip_stored(const std::vector<named_bytes>& members, bool solid,
                                 const byte_vector& coder = {0x01, 0x00}) {
        constexpr byte end = 0x00, header = 0x01, main_streams = 0x04, files_info = 0x05, pack_info = 0x06;
        constexpr byte unpack_info = 0x07, substreams = 0x08, size = 0x09, folder = 0x0B, unpack_size = 0x0C;
        constexpr byte unpack_streams = 0x0D, name = 0x11;
        byte_vector packed;
        std::vector<u64> folder_sizes;
        for (const auto& member : members) {
            packed.insert(packed.end(), member.data.begin(), member.data.end());
            if (!solid || folder_sizes.empty()) folder_sizes.push_back(0);
            folder_sizes.back() += member.data.size();
        }
        byte_vector h{header, main_streams, pack_info};
        put_7z_number(h, 0); // the packed streams start right after the signature header
        put_7z_number(h, folder_sizes.size());
        h.push_back(size);
        for (const u64 bytes : folder_sizes) put_7z_number(h, bytes);
        h.insert(h.end(), {end, unpack_info, folder});
        put_7z_number(h, folder_sizes.size());
        h.push_back(0); // the folders follow here
        for (size_t i = 0; i < folder_sizes.size(); ++i) {
            h.push_back(1); // one coder
            h.insert(h.end(), coder.begin(), coder.end());
        }
        h.push_back(unpack_size);
        for (const u64 bytes : folder_sizes) put_7z_number(h, bytes);
        h.insert(h.end(), {end, substreams});
        if (solid) {
            h.push_back(unpack_streams);
            put_7z_number(h, members.size());
            h.push_back(size);
            for (size_t i = 0; i + 1 < members.size(); ++i) put_7z_number(h, members[i].data.size());
        }
        h.insert(h.end(), {end, end, files_info});
        put_7z_number(h, members.size());
        byte_vector names{0}; // the names follow here
        for (const auto& member : members) {
            for (const char c : member.name) names.insert(names.end(), {static_cast<byte>(c), byte{0}});
            names.insert(names.end(), {byte{0}, byte{0}});
        }
        h.push_back(name);
        put_7z_number(h, names.size());
        h.insert(h.end(), names.begin(), names.end());
        h.insert(h.end(), {end, end});

        byte_vector archive{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C, 0x00, 0x04};
        byte_vector tail(20);
        test::put_le(tail, 0, packed.size(), 8);
        test::put_le(tail, 8, h.size(), 8);
        test::put_le(tail, 16, eval_crc_32(h), 4);
        byte_vector crc(4);
        test::put_le(crc, 0, eval_crc_32(tail), 4);
        for (const auto* part : {&crc, &tail, &packed, &h}) archive.insert(archive.end(), part->begin(), part->end());
        return archive;
    }

    // Bytes no two members share: an LCG from `seed`.
    byte_vector numbered_bytes(size_t count, u32 seed) {
        byte_vector bytes(count);
        u32 state = seed;
        for (auto& b : bytes) {
            state = state * 1664525u + 1013904223u;
            b = static_cast<byte>(state >> 24);
        }
        return bytes;
    }
}

TEST_CASE("Libarchive opens and extracts 7z archives past its 64 KiB reads, up to several MiB") {
    // libarchive reads the input 64 KiB at a time; a 7z header past the first read, and a
    // member's packed stream once the header is read, can only be reached by seeking.
    const std::vector<std::vector<size_t>> layouts{{40000, 50000, 30000}, {1, 70000}, {1536 * 1024, 7, 1536 * 1024}};
    for (const auto& sizes : layouts) {
        std::vector<named_bytes> members;
        std::map<std::string, member_digest> expected;
        for (size_t i = 0; i < sizes.size(); ++i) {
            const std::string name = "m" + std::to_string(i) + ".bin";
            auto data = numbered_bytes(sizes[i], static_cast<u32>(i + 1));
            expected[name] = {data.size(), eval_crc_32(data)};
            members.push_back({name, std::move(data)});
        }
        for (const bool solid : {false, true}) {
            CAPTURE(sizes.back());
            CAPTURE(solid);
            const auto archive = seven_zip_stored(members, solid);
            REQUIRE(archive.size() > 65536);
            for_each_input(archive, [&](auto opened) { check_7z_members(std::move(opened), expected, sizes.size(), 0); });
        }
    }
}

TEST_CASE("Libarchive fails 7z members it cannot decrypt as encrypted, and of an unknown coder as unsupported") {
    // libarchive decrypts no 7z member: an AES-256 coder, as 7z -p writes one under a plain
    // header, fails before its data is read, whatever the data.
    const std::vector<named_bytes> members{{"a.bin", numbered_bytes(100, 1)}, {"b.bin", numbered_bytes(200, 2)}};
    const byte_vector aes{0x04, 0x06, 0xF1, 0x07, 0x01};
    const byte_vector unknown{0x03, 0x7F, 0x7F, 0x7F};
    for (const bool solid : {false, true}) {
        CAPTURE(solid);
        for (const auto& [coder, code, message] :
             {std::tuple{aes, error_code::EncryptionError, "The file content is encrypted, but currently not supported"},
              std::tuple{unknown, error_code::UnsupportedCompression, "Unknown codec ID: 7f7f7f"}}) {
            CAPTURE(message);
            for_each_input(seven_zip_stored(members, solid, coder), [&, code = code, message = message](auto archive) {
                REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
                REQUIRE((*archive)->files().size() == members.size());
                for (const auto& entry : (*archive)->files()) {
                    CAPTURE(entry.name);
                    check_fails((*archive)->extract(entry), code, std::string("Failed to read entry data: ") + message);
                    check_fails((*archive)->extract_stream(entry), code,
                                std::string("Failed to read entry data: ") + message);
                }
            });
        }
    }
}

TEST_CASE("Libarchive fails a 7z archive cut before its header as truncated, however far before") {
    // The header follows the packed streams, and libarchive seeks to it; a cut more than
    // libarchive's 64 KiB read before the header fails that seek, in a replay over the input
    // and padding too.
    const std::vector<named_bytes> members{{"m0.bin", numbered_bytes(1536 * 1024, 1)},
                                           {"m1.bin", numbered_bytes(7, 2)},
                                           {"m2.bin", numbered_bytes(1536 * 1024, 3)}};
    for (const bool solid : {false, true}) {
        const auto archive = seven_zip_stored(members, solid);
        const size_t size = archive.size();
        for (const size_t cut : {size_t{33}, size_t{1000}, size_t{100000}, size / 2, size - 70000, size - 65537,
                                 size - 1000, size - 1}) {
            CAPTURE(solid);
            CAPTURE(cut);
            for_each_input(byte_span(archive.data(), cut), [](auto opened) {
                check_fails(opened, error_code::TruncatedArchive,
                            "Failed to read a member header: it runs past the end of the input");
            });
        }
    }
}

TEST_CASE("Libarchive reads a stream that cannot seek to its end without seeking, and fails 7z data that needs it") {
    // Without its end, libarchive cannot seek: formats it reads in order still list and
    // extract, a 7z archive lists while its header is in the first read, and its data fails.
    SUBCASE("A tar archive reads as from memory") {
        const auto bytes = test::read_file(test::testdata_dir() / "tar" / "links.tar");
        auto from_memory = libarchive_archive::open(bytes);
        REQUIRE(from_memory);
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::no_end);
        std::istream stream(&buffer);
        auto archive = libarchive_archive::open(stream);
        REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
        REQUIRE((*archive)->files().size() == (*from_memory)->files().size());
        for (size_t i = 0; i < (*archive)->files().size(); ++i) {
            const auto& entry = (*archive)->files()[i];
            CAPTURE(entry.name);
            CHECK(entry.name == (*from_memory)->files()[i].name);
            auto data = (*archive)->extract(entry);
            auto expected = (*from_memory)->extract((*from_memory)->files()[i]);
            REQUIRE(data);
            REQUIRE(expected);
            CHECK(*data == *expected);
        }
    }
    SUBCASE("A small 7z archive lists, and its members fail as unreadable") {
        const auto bytes = test::read_file(seven_zip_methods_dir() / "copy.7z");
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::no_end);
        std::istream stream(&buffer);
        auto archive = libarchive_archive::open(stream);
        REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
        REQUIRE((*archive)->files().size() == 6);
        for (const auto& entry : (*archive)->files()) {
            if (entry.is_directory || entry.uncompressed_size == 0) continue;
            CAPTURE(entry.name);
            check_fails((*archive)->extract(entry), error_code::SeekError,
                        "Failed to read entry data: Current client reader does not support seeking a device");
        }
    }
    SUBCASE("A 7z archive whose header is past the first read fails to open") {
        const auto bytes = seven_zip_stored({{"big.bin", numbered_bytes(100000, 1)}}, false);
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::no_end);
        std::istream stream(&buffer);
        check_fails(libarchive_archive::open(stream), error_code::SeekError,
                    "Failed to read a member header: Current client reader does not support seeking a device");
    }
    SUBCASE("A stream that cannot seek at all fails to open") {
        for (const auto& path : {test::testdata_dir() / "tar" / "links.tar", seven_zip_methods_dir() / "copy.7z"}) {
            CAPTURE(path);
            const auto bytes = test::read_file(path);
            chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::none);
            std::istream stream(&buffer);
            check_fails(libarchive_archive::open(stream), error_code::SeekError, "Failed to seek stream");
        }
    }
}

TEST_CASE("Libarchive fails a read with SeekError where the stream refuses a seek") {
    // The stream finds its size, so libarchive gets the seek callback, but then refuses
    // the seeks a 7z archive needs: the read fails at that seek, without wrong bytes.
    SUBCASE("Member data") {
        const auto bytes = test::read_file(seven_zip_methods_dir() / "copy.7z");
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::ends_only);
        std::istream stream(&buffer);
        auto archive = libarchive_archive::open(stream);
        REQUIRE_MESSAGE(archive.has_value(), outcome(archive));
        REQUIRE((*archive)->files().size() == 6);
        for (const auto& entry : (*archive)->files()) {
            if (entry.is_directory || entry.uncompressed_size == 0) continue;
            CAPTURE(entry.name);
            check_fails((*archive)->extract(entry), error_code::SeekError,
                        "Failed to read entry data: Failed to seek in the input");
            check_fails((*archive)->extract_stream(entry), error_code::SeekError,
                        "Failed to read entry data: Failed to seek in the input");
        }
    }
    SUBCASE("A header past the first read") {
        const auto bytes = seven_zip_stored({{"big.bin", numbered_bytes(100000, 1)}}, false);
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::ends_only);
        std::istream stream(&buffer);
        check_fails(libarchive_archive::open(stream), error_code::SeekError,
                    "Failed to read a member header: Failed to seek in the input");
    }
}

TEST_CASE("Libarchive does not read CAB, which cab_archive reads, and fails it as another format's input") {
    // CAB checksums only the compressed data, so nothing tells a bad decode from a good
    // one; libarchive's LZX decoder copies a match that reaches before the folder's first
    // byte from window memory it never wrote, with success. make_lzx.py's cabinet holds
    // 256 such bytes, which libmspack refuses.
    const auto fixture = test::cab_dir() / "lzx" / "match-before-start.cab";
    const auto bytes = test::read_file(fixture);
    const std::string refused = "Failed to open archive: the input is a CAB cabinet, which libarchive_archive "
                                "does not read; open it with cab_archive";
    for (int round = 0; round < 3; ++round) {
        CAPTURE(round);
        for_each_input(bytes, [&](auto opened) { check_fails(opened, error_code::InvalidSignature, refused); });
        check_fails(libarchive_archive::open(fixture), error_code::InvalidSignature, refused);
        chunked_buffer buffer(bytes, 4093, chunked_buffer::seeking::no_end);
        std::istream stream(&buffer);
        check_fails(libarchive_archive::open(stream), error_code::InvalidSignature, refused);
    }
    // cab_archive opens it, and its extractions agree.
    auto cab = cab_archive::open(bytes);
    REQUIRE_MESSAGE(cab.has_value(), outcome(cab));
    REQUIRE((*cab)->files().size() == 1);
    const auto& member = (*cab)->files().front();
    CHECK(member.name == "before-start.bin");
    const auto first = (*cab)->extract(member);
    for (int round = 0; round < 3; ++round) {
        const auto again = (*cab)->extract(member);
        REQUIRE(again.has_value() == first.has_value());
        if (first) CHECK(*again == *first);
        else CHECK(again.error().code() == first.error().code());
    }

    // Every CAB fixture libarchive took for CAB, damaged ones included, fails alike, named a
    // cabinet where libarchive reads its first header and by its signature otherwise; those
    // that do not start with a CAB header (a cabinet after other bytes, a bad signature or
    // reserved field) were raw data to it and still are.
    const std::string signature = "Failed to open archive: the input has a CAB signature at offset 0, and "
                                  "libarchive_archive does not read CAB; cab_archive reads it";
    const auto refused_as_cab = [&](const auto& opened) {
        ::test::check_error(opened, error_code::InvalidSignature);
        CHECK((opened.error().message() == refused || opened.error().message() == signature));
    };
    size_t cabinets = 0;
    for (const auto& file : std::filesystem::recursive_directory_iterator(test::cab_dir())) {
        if (file.path().extension() != ".cab") continue;
        const auto cabinet = test::read_file(file.path());
        CAPTURE(file.path());
        constexpr std::array<byte, 8> header{'M', 'S', 'C', 'F', 0, 0, 0, 0};
        if (cabinet.size() >= header.size() && std::equal(header.begin(), header.end(), cabinet.begin())) {
            ++cabinets;
            refused_as_cab(libarchive_archive::open(cabinet));
            std::istringstream stream(std::string(cabinet.begin(), cabinet.end()), std::ios::binary);
            refused_as_cab(libarchive_archive::open(stream));
        } else {
            auto raw = libarchive_archive::open(cabinet);
            REQUIRE_MESSAGE(raw.has_value(), outcome(raw));
            CHECK((*raw)->format_name() == "raw");
        }
    }
    CHECK(cabinets >= 80);
    check_fails(libarchive_archive::open(test::read_file(test::cab_dir() / "simple.cab")),
                error_code::InvalidSignature, refused);
    check_fails(libarchive_archive::open(test::read_file(test::mspack_test_dir() / "partial_shortheader.cab")),
                error_code::InvalidSignature, signature);

    // Every input of for_each_input, and streams that cannot seek to their end or seek only
    // to their start and end.
    const auto for_every_input = [&](byte_span input, auto check) {
        for_each_input(input, check);
        for (const auto seeks : {chunked_buffer::seeking::no_end, chunked_buffer::seeking::ends_only}) {
            CAPTURE(static_cast<int>(seeks));
            chunked_buffer buffer(input, 4093, seeks);
            std::istream stream(&buffer);
            check(libarchive_archive::open(stream));
        }
    };
    // Raw data stays raw data however it is read: the probe for CAB reads the input again,
    // and the walk over it starts over, as a stream may not seek back to where it stood.
    byte_vector noise(200000);
    u32 state = 1;
    for (auto& b : noise) {
        state = state * 1103515245 + 12345;
        b = static_cast<byte>(state >> 16);
    }
    for_every_input(noise, [&](auto opened) {
        REQUIRE_MESSAGE(opened.has_value(), outcome(opened));
        CHECK((*opened)->format_name() == "raw");
        REQUIRE((*opened)->files().size() == 1);
        const auto data = (*opened)->extract((*opened)->files().front());
        REQUIRE_MESSAGE(data.has_value(), outcome(data));
        CHECK(*data == noise);
    });

    // A self-extracting cabinet: an executable holding a cabinet where libarchive's CAB
    // reader finds one, which cab_archive reads from there. How far it looks depends on how
    // far the formats before it read ahead: up to 391,639 bytes in, with Crate's reads.
    const auto executable = [&](size_t at, size_t tail) {
        byte_vector sfx(at, 'A');
        sfx[0] = 'M';
        sfx[1] = 'Z';
        sfx.insert(sfx.end(), bytes.begin(), bytes.end());
        sfx.insert(sfx.end(), tail, 'B');
        return sfx;
    };
    for (const size_t at : {size_t{64}, size_t{131072}, size_t{391639}}) {
        for (const size_t tail : {size_t{0}, size_t{300000}}) {
            CAPTURE(at);
            CAPTURE(tail);
            const auto sfx = executable(at, tail);
            const std::string held = "Failed to open archive: the input holds a CAB cabinet at offset " +
                                     std::to_string(at) + ", which libarchive_archive does not read; open it "
                                     "there with cab_archive";
            for_every_input(sfx, [&](auto opened) { check_fails(opened, error_code::InvalidSignature, held); });
            auto there = cab_archive::open(byte_span(sfx).subspan(at, bytes.size()));
            REQUIRE_MESSAGE(there.has_value(), outcome(there));
            CHECK((*there)->files().size() == 1);
        }
    }
    // Past that, the executable is raw data, as it was; the walk over a stream goes on
    // from where it stood before the probe read the stream again.
    for (const size_t tail : {size_t{0}, size_t{300000}}) {
        CAPTURE(tail);
        const auto sfx = executable(391640, tail);
        for_every_input(sfx, [&](auto opened) {
            REQUIRE_MESSAGE(opened.has_value(), outcome(opened));
            CHECK((*opened)->format_name() == "raw");
            REQUIRE((*opened)->files().size() == 1);
            const auto data = (*opened)->extract((*opened)->files().front());
            REQUIRE(data);
            CHECK(*data == sfx);
        });
    }
    // An executable that holds only the signature, as a program with a CAB parser may:
    // libarchive's CAB reader takes it and fails its header, so nothing names a cabinet.
    byte_vector stray{'M', 'Z', 'x', 'x', 'M', 'S', 'C', 'F', 0, 0, 0, 0, 'y', 'y'};
    stray.resize(5000, 'A');
    for_each_input(stray, [&](auto opened) {
        check_fails(opened, error_code::InvalidSignature,
                    "Failed to open archive: the input has a CAB signature at offset 4, and libarchive_archive "
                    "does not read CAB; cab_archive reads it");
    });

    // Input another format claims stays that format's: a tar archive whose first member is
    // named MSCF starts with the bytes of a CAB header.
    const std::string_view text = "cabinet name\n";
    auto tar = libarchive_archive::open(tar_declaring(text.size(), text, "MSCF"));
    REQUIRE_MESSAGE(tar.has_value(), outcome(tar));
    CHECK((*tar)->format_name() != "raw");
    REQUIRE((*tar)->files().size() == 1);
    CHECK((*tar)->files().front().name == "MSCF");
}

TEST_CASE("Seek positions stay inside the input, from its start, the current position or its end") {
    using detail::seek_position;
    CHECK(seek_position(0, SEEK_SET, 5, 10) == u64{0});
    CHECK(seek_position(10, SEEK_SET, 5, 10) == u64{10});
    CHECK(seek_position(3, SEEK_CUR, 5, 10) == u64{8});
    CHECK(seek_position(-5, SEEK_CUR, 5, 10) == u64{0});
    CHECK(seek_position(0, SEEK_END, 5, 10) == u64{10});
    CHECK(seek_position(-10, SEEK_END, 5, 10) == u64{0});
    CHECK(seek_position(-1, SEEK_END, 0, 0) == std::nullopt);
    CHECK(seek_position(11, SEEK_SET, 5, 10) == std::nullopt);
    CHECK(seek_position(-1, SEEK_SET, 5, 10) == std::nullopt);
    CHECK(seek_position(6, SEEK_CUR, 5, 10) == std::nullopt);
    CHECK(seek_position(-6, SEEK_CUR, 5, 10) == std::nullopt);
    CHECK(seek_position(1, SEEK_END, 5, 10) == std::nullopt);
    CHECK(seek_position(-11, SEEK_END, 5, 10) == std::nullopt);
    CHECK(seek_position(0, SEEK_CUR, 11, 10) == std::nullopt);
    CHECK(seek_position(0, 7, 5, 10) == std::nullopt);
    constexpr auto most = std::numeric_limits<i64>::max();
    constexpr auto least = std::numeric_limits<i64>::min();
    constexpr auto huge = std::numeric_limits<u64>::max();
    CHECK(seek_position(least, SEEK_END, 0, huge) == huge - (u64{1} << 63));
    CHECK(seek_position(least, SEEK_CUR, 5, 10) == std::nullopt);
    CHECK(seek_position(most, SEEK_CUR, 1, huge) == u64{1} + static_cast<u64>(most));
    CHECK(seek_position(most, SEEK_CUR, huge - 1, huge) == std::nullopt);
}

#else
// Provide a dummy test when libarchive is not enabled
TEST_CASE("Libarchive tests skipped - not compiled with CRATE_WITH_LIBARCHIVE") {
}
#endif // CRATE_WITH_LIBARCHIVE
