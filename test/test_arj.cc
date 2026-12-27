#include "fixture_io.hh"
#include "check_error.hh"
#include "address_space_limit.hh"
#include "member_check.hh"
#include "test_streaming.hh"
#include "listing_fields.hh"
#include "confined_extraction.hh"
#include <doctest/doctest.h>
#include <crate/formats/arj.hh>
#include <crate/core/crc.hh>
#include <crate/core/system.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/lzh.hh>
#include <crate/test_config.hh>
#include "md5_update.hh"
#include "binary_fixture.hh"
#include "one_byte_stream.hh"
#include <array>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <string>

using namespace crate;

namespace {
    // Recomputes the CRC-32 of the basic header at `pos` (its signature) after a test
    // changed its fields.
    void fix_header_crc(byte_vector& data, size_t pos) {
        const size_t size = read_u16_le(data.data() + pos + 2);
        ::test::put_le(data, pos + 4 + size, eval_crc_32(byte_span(data).subspan(pos + 4, size)));
    }
}

TEST_SUITE("ArjArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        ::test::check_error(arj_archive::open(invalid_data), error_code::InvalidSignature);
    }

    TEST_CASE("A main header of size zero is invalid, and one cut short is truncated") {
        const std::array<u8, 4> empty = {0x60, 0xEA, 0x00, 0x00};
        ::test::check_error(arj_archive::open(empty), error_code::InvalidHeader);
        const std::array<u8, 4> cut = {0x60, 0xEA, 0x20, 0x00};
        ::test::check_error(arj_archive::open(cut), error_code::TruncatedArchive);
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
}

TEST_SUITE("ArjArchive - LZH Decompressor") {
    TEST_CASE("LH6 and LH7 decoders write nothing for empty input") {
        for (const auto format : {lzh_format::LH6, lzh_format::LH7}) {
            CAPTURE(static_cast<int>(format));
            lzh_decompressor decomp(format);
            std::array<u8, 0> input{};
            std::array<u8, 100> output{};
            auto result = decomp.decompress(input, output);
            REQUIRE(result.has_value());
            CHECK(*result == 0);
        }
    }
}

TEST_SUITE("ArjArchive - Path Sanitization") {
    TEST_CASE("Paths with backslashes are normalized") {
        // stored.arj's member renamed from LICENSE to src\LIC and moved to an MS-DOS host,
        // whose arj writes paths with backslashes, with its header CRC-32 updated. arj and
        // 7z on Unix keep the backslash in the name; Crate makes it a separator.
        auto data = ::test::read_file(::test::arj_dir() / "stored.arj");
        // The main header: signature, size, the header, its CRC-32, an empty extension list.
        const size_t member = size_t{4} + read_u16_le(data.data() + 2) + 4 + 2;
        REQUIRE(read_u16_le(data.data() + member) == 0xEA60);
        const size_t header = member + 4;
        const size_t size = read_u16_le(data.data() + member + 2);
        const size_t name = header + data.at(header);
        REQUIRE(std::string(reinterpret_cast<const char*>(&data.at(name)), 8) == std::string("LICENSE\0", 8));
        std::memcpy(&data[name], "src\\LIC", 7);
        data.at(header + 3) = 0;  // host OS: MS-DOS
        ::test::put_le(data, header + size, eval_crc_32(byte_span(data).subspan(header, size)));

        auto archive = arj_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->files()[0].name == "src/LIC");
        auto extracted = (*archive)->extract((*archive)->files()[0]);
        REQUIRE(extracted.has_value());
        CHECK(*extracted == ::test::read_file(::test::testdata_dir() / "LICENSE"));
    }
}

TEST_SUITE("ArjArchive - Corpus") {
    const auto CORPUS_DIR = ::test::arj_dir();

    // Reference file for all ARJ corpus tests: testdata/LICENSE
    constexpr size_t LICENSE_SIZE = 11357;
    const std::string LICENSE_MD5 = "86d3f3a95c324c9479bd8986968f4327";

    TEST_CASE("ARJ members of each method match LICENSE and its digest") {
        const auto reference = ::test::read_file(::test::testdata_dir() / "LICENSE");
        REQUIRE(reference.size() == LICENSE_SIZE);
        struct row {
            const char* archive;
            const char* method;
        };
        for (const row& r : {row{"stored.arj", "method 0, stored"}, row{"method1.arj", "method 1, LZH"},
                             row{"method2.arj", "method 2, LZH"}, row{"method3.arj", "method 3, LZH"},
                             row{"method4.arj", "method 4, LZ77"}}) {
            const std::string label = std::string(r.archive) + " (" + r.method + ")";
            CAPTURE(label);
            auto archive = arj_archive::open(CORPUS_DIR / r.archive);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            CHECK((*archive)->files().size() == 1);
            const auto member = ::test::extract_member(**archive, label, "LICENSE");
            CHECK_MEMBER_MATCHES(member, reference);
            if (!member.ok()) continue;
            CHECK(member.entry->uncompressed_size == LICENSE_SIZE);
            CHECK(md5_hex(member.data) == LICENSE_MD5);  // independent of testdata/LICENSE
        }
    }

    TEST_CASE("Streaming extract_to - LZH") {
        auto archive_path = CORPUS_DIR / "method1.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());

        const auto& entry = (*archive)->files()[0];
        const auto expected = ::test::read_file(::test::testdata_dir() / "LICENSE");

        vector_output_stream output;
        auto result = (*archive)->extract_to(entry, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        CHECK(output.data() == expected);
    }

    TEST_CASE("Wrong CRC32 - should fail extraction") {
        auto archive_path = CORPUS_DIR / "wrongcrc32.arj";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = arj_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);

        const auto& entry = (*archive)->files()[0];
        auto result = (*archive)->extract(entry);

        ::test::check_error(result, error_code::InvalidChecksum,
                            "ARJ CRC-32 mismatch (stored 0x7B5D04BC, computed 0xE9475732)");
    }
}

TEST_CASE("ARJ basic and extended headers keep their record bounds") {
    byte_vector data = ::test::read_file(::test::arj_dir() / "stored.arj");
    REQUIRE(data.size() > 120);
    const auto ext = 8 + read_u16_le(data.data() + 2);
    // A return inside a SUBCASE hides every later sibling from doctest, so
    // each leaf checks its own outcome.
    auto check_truncated = [&] {
        auto arc = arj_archive::open(data);
        ::test::check_error(arc, error_code::TruncatedArchive);
    };
    SUBCASE("Prefixed input keeps the signature error") {
        data.insert(data.begin(), 0);
        ::test::check_error(arj_archive::open(data), error_code::InvalidSignature);
    }
    SUBCASE("Incomplete comment") {
        data[static_cast<size_t>(ext) - 5] = 'x';
        fix_header_crc(data, 0);
        check_truncated();
    }
    SUBCASE("Short extension size") {
        data.resize(static_cast<size_t>(ext) + 1);
        check_truncated();
    }
    SUBCASE("Cut member header fails the open") {
        data.resize(static_cast<size_t>(ext) + 13);
        check_truncated();
    }
    SUBCASE("Two extensions") {
        data.insert(data.begin() + ext, {1,0,42,0,0,0,0, 2,0,1,2,0,0,0,0});
        ::test::put_le(data, static_cast<size_t>(ext) + 3, eval_crc_32(std::array<u8, 1>{42}));
        ::test::put_le(data, static_cast<size_t>(ext) + 11, eval_crc_32(std::array<u8, 2>{1, 2}));
        SUBCASE("Cut CRC") {
            data.resize(static_cast<size_t>(ext) + 14);
            check_truncated();
        }
        SUBCASE("Both complete") {
            auto arc = arj_archive::open(data);
            REQUIRE(arc.has_value());
            REQUIRE((*arc)->files().size() == 1);
            CHECK((*arc)->extract((*arc)->files().front()).has_value());
        }
    }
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
            decoder.set_expected_output_size(expected.size());
            const auto bytes = crate::test::decompress_chunked(decoder, payload, chunk, 17);
            REQUIRE(bytes.size() == expected.size());
            CHECK(bytes == expected);
        }
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        byte_vector out(expected.size());
        const auto cut = decoder.decompress_some(payload.first(2), out, true);
        CHECK((!cut || cut->finished()));
    }
}

TEST_CASE("ARJ method 4 stops at the member size before the zero padding") {
    // A literal's 0 prefix and 'A', then the seven zero bits that pad the last byte.
    const byte_vector payload{0x20, 0x80};
    const byte_vector expected{'A'};
    arj_method4_decompressor decoder;
    crate::test::check_splits(decoder, payload, expected);

    // decompress_stream offers all input before its final call, which brings none.
    decoder.reset();
    decoder.set_expected_output_size(expected.size());
    byte_vector out(16);
    const auto first = decoder.decompress_some(payload, out, false);
    REQUIRE(first.has_value());
    size_t written = first->bytes_written;
    if (!first->finished()) {
        const auto last = decoder.decompress_some({}, mutable_byte_span(out).subspan(written), true);
        REQUIRE(last.has_value());
        CHECK(last->finished());
        written += last->bytes_written;
    }
    CHECK(byte_vector(out.begin(), out.begin() + static_cast<std::ptrdiff_t>(written)) == expected);

    decoder.reset();
    memory_input_stream input(payload);
    vector_output_stream streamed;
    const auto size = decoder.decompress_stream(input, streamed, expected.size());
    REQUIRE(size.has_value());
    CHECK(*size == expected.size());
    CHECK(streamed.data() == expected);
}

TEST_CASE("ARJ method 4 ends at zero padding only when output space is left over") {
    arj_method4_decompressor decoder;
    std::array<byte, 10> out{};
    SUBCASE("Zero padding") {
        const byte_vector payload{0x20, 0x80};
        const auto size = decoder.decompress(payload, out);
        REQUIRE(size.has_value());
        CHECK(*size == 1);
        CHECK(out[0] == 'A');
    }
    SUBCASE("A set bit after the literal prefix is a cut literal") {
        const byte_vector payload{0x20, 0x81};
        const auto size = decoder.decompress(payload, out);
        ::test::check_error(size, error_code::InputBufferUnderflow);
    }
    SUBCASE("A cut length prefix is not a token boundary") {
        // 'A' and 'B', then six 1 bits of a match's length prefix.
        const byte_vector payload{0x20, 0x90, 0xBF};
        const auto size = decoder.decompress(payload, out);
        ::test::check_error(size, error_code::InputBufferUnderflow);
    }
}

TEST_CASE("ARJ extracts zero-padded and empty method 4 members") {
    // pad4.arj wraps the payload above in method4.arj's headers.
    auto data = ::test::read_file(::test::arj_dir() / "pad4.arj");
    REQUIRE(data.size() == 128);
    SUBCASE("Padded member") {
        auto arc = arj_archive::open(data);
        REQUIRE(arc.has_value());
        REQUIRE((*arc)->files().size() == 1);
        const auto& entry = (*arc)->files().front();
        const auto member = (*arc)->extract(entry);
        REQUIRE(member.has_value());
        CHECK(*member == byte_vector{'A'});
        arj_method4_decompressor decoder;
        crate::test::check_splits(decoder, byte_span(data).subspan(entry.folder_offset, entry.compressed_size),
                                  {'A'});
    }
    SUBCASE("Empty member") {
        // Original size (0x4d) 0 and the CRC-32 of no bytes (0x51), then the member
        // header's CRC (0x74, over its 55 bytes from 0x3d). The payload is never decoded.
        ::test::put_le(data, 0x4d, 0);
        ::test::put_le(data, 0x51, 0);
        ::test::put_le(data, 0x74, eval_crc_32(byte_span(data).subspan(0x3d, 55)));
        auto arc = arj_archive::open(data);
        REQUIRE(arc.has_value());
        REQUIRE((*arc)->files().size() == 1);
        const auto member = (*arc)->extract((*arc)->files().front());
        REQUIRE(member.has_value());
        CHECK(member->empty());
    }
}

TEST_CASE("LZH block boundaries do not terminate a full output chunk") {
    // LH5 block with single-symbol code length, literal and offset trees.
    auto encode = [](std::initializer_list<std::pair<unsigned, char>> blocks) {
        crate::test::msb_bit_writer writer;
        for (auto [n, c] : blocks) {
            writer.put(n, 16);
            writer.put(0, 19);
            writer.put(static_cast<unsigned>(c), 9);
            writer.put(0, 8);
        }
        return writer.bytes;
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

TEST_CASE("ARJ holds a member in memory by its own declared size, at most 1 GiB") {
    const auto license = ::test::read_file(::test::testdata_dir() / "LICENSE");
    // method1.arj: the member header starts at 57 and its original size is at 77.
    auto data = ::test::read_file(::test::arj_dir() / "method1.arj");
    auto original = arj_archive::open(data);
    REQUIRE(original);
    // The entry is the caller's copy; its sizes do not decide.
    auto entry = (*original)->files().front();
    entry.uncompressed_size = (u64{1} << 30) + 1;
    CHECK((*original)->extract(entry).value() == license);

    ::test::put_le(data, 77, (u64{1} << 30) + 1);
    fix_header_crc(data, 57);
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = arj_archive::open(data);
    REQUIRE(archive);
    entry = (*archive)->files().front();
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
    entry.uncompressed_size = license.size();
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}

TEST_CASE("ARJ decodes a member that declares 1 GiB into memory that follows the output") {
    auto data = ::test::read_file(::test::arj_dir() / "method1.arj");
    ::test::put_le(data, 77, u64{1} << 30); // Original size
    fix_header_crc(data, 57);
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = arj_archive::open(data);
    REQUIRE(archive);
    // The data ends with LICENSE, short of the declared size, which memory could not hold.
    auto result = (*archive)->extract((*archive)->files().front());
    ::test::check_error(result, error_code::InputBufferUnderflow);
}

TEST_CASE("ARJ ends an LZH member at its declared size") {
    // lzh_overrun.arj's method 1 member declares 100 bytes; its stream decodes to 1 MiB of
    // spaces, and the CRC-32 is theirs (make_lzh_overrun.py).
    auto data = ::test::read_file(::test::arj_dir() / "lzh_overrun.arj");
    const byte_vector decoded(size_t{1} << 20, byte{' '});
    {
        auto archive = arj_archive::open(data);
        REQUIRE(archive);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.uncompressed_size == 100);
        ::test::check_error((*archive)->extract(entry), error_code::OutputBufferOverflow);
        vector_output_stream sink;
        ::test::check_error((*archive)->extract_to(entry, sink), error_code::OutputBufferOverflow);
        CHECK(sink.data().size() <= 100);
    }
    // One byte short of the stream still overflows; all of it is the member.
    constexpr size_t original_size_at = 81;
    REQUIRE(data.at(original_size_at) == 100);
    for (const size_t declared : {decoded.size() - 1, decoded.size()}) {
        CAPTURE(declared);
        ::test::put_le(data, original_size_at, declared);
        fix_header_crc(data, 61);
        auto archive = arj_archive::open(data);
        REQUIRE(archive);
        const auto& entry = (*archive)->files().front();
        vector_output_stream sink;
        auto streamed = (*archive)->extract_to(entry, sink);
        CHECK(sink.data().size() <= declared);
        if (declared < decoded.size()) {
            ::test::check_error(streamed, error_code::OutputBufferOverflow);
            ::test::check_error((*archive)->extract(entry), error_code::OutputBufferOverflow);
        } else {
            CHECK(streamed.value() == decoded.size());
            CHECK(sink.data() == decoded);
            CHECK((*archive)->extract(entry).value() == decoded);
        }
    }
}

TEST_CASE("ARJ holds an extracted member in memory no larger than its declared size") {
    // lzh_overrun.arj's stream cut to 1000 codes decodes to 256000 spaces in 64 KiB pieces,
    // which doubling would hold in 262144 bytes.
    auto data = ::test::read_file(::test::arj_dir() / "lzh_overrun.arj");
    constexpr size_t compressed_size_at = 77, original_size_at = 81, crc_at = 85;
    // The stream ends before the 4-byte end of the archive.
    const size_t stream = data.size() - 4 - read_u32_le(&data[compressed_size_at]);
    REQUIRE(data.at(stream) == 0x10); // 4096 codes
    data[stream] = 0x03;
    data[stream + 1] = 0xE8;
    const byte_vector decoded(256000, byte{' '});
    ::test::put_le(data, crc_at, eval_crc_32(decoded));
    ::test::put_le(data, original_size_at, decoded.size());
    fix_header_crc(data, 61);
    auto archive = arj_archive::open(data);
    REQUIRE(archive);
    auto member = (*archive)->extract((*archive)->files().front());
    REQUIRE(member);
    CHECK(*member == decoded);
    CHECK(member->capacity() == decoded.size());
}

TEST_CASE("ARJ takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"stored.arj", "method1.arj", "method4.arj"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::arj_dir() / sample);
        auto archive = arj_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("ARJ lists Unix and NeXT host times in the local time zone and DOS stamps as stored") {
    // arj v lists stored.arj (host Unix) at 24-05-16 12:50:32 under TZ=UTC and 21:50:32 under
    // TZ=Asia/Tokyo; hosts.arj's NeXT member the same way, and its MS-DOS and Win32
    // members at 24-05-16 23:08:26 in both zones; dirs.arj at 26-12-19 18:37:18 and
    // 26-12-20 03:37:18.
    const struct {
        const char* zone;
        const char* unix_stamp;
        const char* dirs_stamp;
    } zones[] = {
        {"UTC0", "2024-05-16 12:50:32", "2026-12-19 18:37:18"},
        {"JST-9", "2024-05-16 21:50:32", "2026-12-20 03:37:18"},
    };
    const std::string dos_stamp = "2024-05-16 23:08:26";
    for (const auto& z : zones) {
        CAPTURE(z.zone);
        ::test::scoped_time_zone zone(z.zone);
        for (const char* sample : {"stored.arj", "dirs.arj", "hosts.arj"}) {
            const std::string sample_name = sample;
            CAPTURE(sample_name);
            auto archive = arj_archive::open(::test::arj_dir() / sample);
            REQUIRE(archive);
            REQUIRE_FALSE((*archive)->files().empty());
            for (const auto& file : (*archive)->files()) {
                CAPTURE(file.name);
                std::string expected = z.unix_stamp;
                if (sample_name == "dirs.arj") expected = z.dirs_stamp;
                if (sample_name == "hosts.arj" && file.name != "next.txt") expected = dos_stamp;
                CHECK(::test::dos_string(file.datetime) == expected);
            }
        }
    }
}

TEST_CASE("ARJ lists directory members as directories, and extract_all creates them") {
    // dirs.arj is `arj a -r -a1` output; hosts.arj's DIR comes from an MS-DOS host.
    const struct {
        const char* sample;
        const char* directory;
        std::map<std::string, std::string> files;
    } cases[] = {
        {"dirs.arj", "src/sub", {{"src/sub/a.txt", "hello\n"}, {"src/b.txt", "top\n"}}},
        {"hosts.arj", "DIR",
         {{"DOS.TXT", "dos\r\n"}, {"DIR/F.TXT", "f\r\n"}, {"WIN.TXT", "win\r\n"}, {"next.txt", "next\n"}}},
    };
    for (const auto& c : cases) {
        const std::string sample_name = c.sample;
        CAPTURE(sample_name);
        auto archive = arj_archive::open(::test::arj_dir() / c.sample);
        REQUIRE(archive);
        std::string directories;
        for (const auto& file : (*archive)->files()) {
            if (file.is_directory) directories += file.name + "\n";
        }
        CHECK(directories == std::string(c.directory) + "\n");
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**archive, scratch.path);
        CHECK_MESSAGE(r.result.has_value(), (r.result ? "" : std::string(r.result.error().message())));
        CHECK(r.beside.empty());
        CHECK_MESSAGE(r.inside == c.files, "Written inside the destination:\n" << ::test::path_list(r.inside));
        CHECK(std::filesystem::is_directory(scratch.path / "dest" / c.directory));
    }
}

TEST_CASE("ARJ members that fail before producing bytes leave no file") {
    // garbled.arj from make_listing.py: SECRET.TXT is garbled, which the reader refuses
    // before it streams any bytes.
    auto archive = arj_archive::open(::test::arj_dir() / "garbled.arj");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    REQUIRE(files[1].name == "SECRET.TXT");
    ::test::temp_directory scratch;
    const auto dest = scratch.path / "member" / "SECRET.TXT";
    CHECK_FALSE((*archive)->extract(files[1], dest).has_value());
    CHECK_FALSE(std::filesystem::exists(dest));
    // A file already at the destination keeps its bytes.
    std::filesystem::create_directories(dest.parent_path());
    { std::ofstream(dest, std::ios::binary) << "kept"; }
    CHECK_FALSE((*archive)->extract(files[1], dest).has_value());
    CHECK(::test::file_tree(dest.parent_path()) == std::map<std::string, std::string>{{"SECRET.TXT", "kept"}});
    // extract_all writes PLAIN.TXT and stops at SECRET.TXT.
    const auto r = ::test::extract_confined(**archive, scratch.path / "all");
    CHECK_FALSE(r.result.has_value());
    CHECK(r.inside == std::map<std::string, std::string>{{"PLAIN.TXT", "plain\r\n"}});
}

TEST_CASE("ARJ lists the DOS attributes of DOS and Windows hosts only") {
    // Unix and NeXT hosts store a Unix mode, whose low bits would read as system and archive.
    auto hosts = arj_archive::open(::test::arj_dir() / "hosts.arj");
    REQUIRE(hosts);
    CHECK(::test::listed_attributes(**hosts) ==
          "DOS.TXT: readonly archive\nDIR/: \nDIR/F.TXT: archive\nWIN.TXT: hidden system\nnext.txt: \n");
    auto unix_host = arj_archive::open(::test::arj_dir() / "dirs.arj");
    REQUIRE(unix_host);
    CHECK(::test::listed_attributes(**unix_host) == "src/sub/a.txt: \nsrc/b.txt: \nsrc/sub/: \n");
}

TEST_CASE("ARJ flags garbled members as encrypted") {
    // garbled.arj from make_listing.py; arj tests SECRET.TXT OK with the password "pw".
    auto archive = arj_archive::open(::test::arj_dir() / "garbled.arj");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    CHECK(files[0].name == "PLAIN.TXT");
    CHECK_FALSE(files[0].is_encrypted);
    CHECK(files[1].name == "SECRET.TXT");
    CHECK(files[1].is_encrypted);
    const auto plain = (*archive)->extract(files[0]);
    REQUIRE(plain);
    CHECK(std::string(plain->begin(), plain->end()) == "plain\r\n");
    CHECK_FALSE((*archive)->extract(files[1]).has_value());
    auto hosts = arj_archive::open(::test::arj_dir() / "hosts.arj");
    REQUIRE(hosts);
    for (const auto& file : (*hosts)->files()) CHECK_FALSE(file.is_encrypted);
}

namespace {
    // How an archive opens, from a span and from a stream that hands over a byte per read:
    // "error <code>: <message>" or the listing, one "name size type" line per member.
    std::string arj_opened(const byte_vector& data) {
        auto describe = [](const result_t<std::unique_ptr<arj_archive>>& archive) {
            if (!archive) {
                return "error " + std::to_string(static_cast<int>(archive.error().code())) + ": " +
                       std::string(archive.error().message());
            }
            std::string listing;
            for (const auto& f : (*archive)->files()) {
                listing += f.name + " " + std::to_string(f.uncompressed_size) + (f.is_directory ? " dir\n" : " file\n");
            }
            return listing;
        };
        const auto whole = describe(arj_archive::open(data));
        ::test::one_byte_streambuf buffer(data);
        std::istream input(&buffer);
        const auto streamed = describe(arj_archive::open(input));
        CHECK(streamed == whole);
        return whole;
    }

    // `data` with an extended header holding `payload` before the first data of the basic
    // header at `pos`, whose extended header list is empty; its CRC-32 is right or not.
    byte_vector with_extended_header(const byte_vector& data, size_t pos, byte_span payload, bool right_crc) {
        const size_t list = pos + 4 + read_u16_le(data.data() + pos + 2) + 4;
        REQUIRE(read_u16_le(data.data() + list) == 0);
        byte_vector record(2 + payload.size() + 4);
        ::test::put_le(record, 0, payload.size(), 2);
        std::copy(payload.begin(), payload.end(), record.begin() + 2);
        ::test::put_le(record, 2 + payload.size(), eval_crc_32(payload) ^ (right_crc ? 0u : 1u));
        byte_vector out(data);
        out.insert(out.begin() + static_cast<std::ptrdiff_t>(list), record.begin(), record.end());
        return out;
    }
}

TEST_CASE("ARJ checks the CRC-32 of the main, member and extended headers before it lists any member") {
    // arj t reports "Bad header" for the main header and for extended headers and "Header
    // CRC error!" for a member header, and lists no member from the damaged header on.
    const auto dirs = ::test::read_file(::test::arj_dir() / "dirs.arj");
    const auto hosts = ::test::read_file(::test::arj_dir() / "hosts.arj");
    REQUIRE(arj_opened(dirs) == "src/sub/a.txt 6 file\nsrc/b.txt 4 file\nsrc/sub 0 dir\n");
    const auto hosts_listing = arj_opened(hosts);
    REQUIRE(hosts_listing == "DOS.TXT 5 file\nDIR 0 dir\nDIR/F.TXT 3 file\nWIN.TXT 5 file\nnext.txt 5 file\n");

    struct damage {
        const char* label;
        const byte_vector& archive;
        size_t at;
        u8 mask;
        const char* message;
    };
    // dirs.arj's third member header starts at 199 and hosts.arj's second at 125; 6 bytes
    // in, each holds a directory's file type. hosts.arj's main header ends with its CRC at
    // 49, and its last member header starts at 326.
    for (const auto& d : {
             damage{"dirs.arj file type", dirs, 209, 0x01, "ARJ member header at offset 199 fails its CRC-32"},
             damage{"hosts.arj file type", hosts, 135, 0x01, "ARJ member header at offset 125 fails its CRC-32"},
             damage{"hosts.arj member CRC", hosts, 114, 0x80, "ARJ member header at offset 55 fails its CRC-32"},
             damage{"hosts.arj last member", hosts, 336, 0x10, "ARJ member header at offset 326 fails its CRC-32"},
             damage{"hosts.arj main header name", hosts, 40, 0x01, "ARJ main header fails its CRC-32"},
             damage{"hosts.arj main header CRC", hosts, 49, 0xFF, "ARJ main header fails its CRC-32"},
         }) {
        const std::string label = d.label;
        CAPTURE(label);
        auto damaged = d.archive;
        damaged.at(d.at) ^= d.mask;
        CHECK(arj_opened(damaged) == std::string("error 7: ") + d.message);
    }
    // The same change with the header's CRC-32 recomputed opens: the CRC refuses it.
    auto retyped = dirs;
    retyped[209] ^= 0x01;
    fix_header_crc(retyped, 199);
    auto opened = arj_archive::open(retyped);
    REQUIRE(opened);
    REQUIRE((*opened)->files().size() == 3);
    CHECK_FALSE((*opened)->files()[2].is_directory);

    // An extended header after the main header (at 0) or a member header (at 55).
    const byte_vector payload{'A', 'B', 'C', 'D'};
    for (const size_t pos : {size_t{0}, size_t{55}}) {
        CAPTURE(pos);
        CHECK(arj_opened(with_extended_header(hosts, pos, payload, true)) == hosts_listing);
        CHECK(arj_opened(with_extended_header(hosts, pos, payload, false)) ==
              "error 7: ARJ extended header at offset " + std::to_string(pos + 4 + read_u16_le(hosts.data() + pos + 2) + 4) +
              " fails its CRC-32");
    }
}

TEST_CASE("ARJ members whose data ends before their declared size fail, whatever the CRC-32 says") {
    // Each method's member of LICENSE with a larger original size and the header CRC-32
    // recomputed; the member's CRC-32 stays that of LICENSE. arj t reports "CRC error!" for
    // each. The member header starts at 57 in method1-3.arj, and the original size is 20
    // bytes in.
    const auto license = ::test::read_file(::test::testdata_dir() / "LICENSE");
    for (int method = 1; method <= 4; ++method) {
        const auto name = "method" + std::to_string(method) + ".arj";
        CAPTURE(name);
        const auto original = ::test::read_file(::test::arj_dir() / name);
        const std::string message = method == 4 ? "ARJ method 4 data ends before the member's declared size"
                                                : "LZH data ends before the member's declared size";
        for (const u64 declared : {u64{11357}, u64{11358}, u64{12000}, u64{1} << 20}) {
            CAPTURE(declared);
            auto data = original;
            REQUIRE(read_u32_le(&data[77]) == license.size());
            ::test::put_le(data, 77, declared);
            fix_header_crc(data, 57);
            for (const bool streamed : {false, true}) {
                CAPTURE(streamed);
                ::test::one_byte_streambuf buffer(data);
                std::istream input(&buffer);
                auto archive = streamed ? arj_archive::open(input) : arj_archive::open(data);
                REQUIRE(archive);
                const auto& entry = (*archive)->files().front();
                auto whole = (*archive)->extract(entry);
                vector_output_stream sink;
                auto to_sink = (*archive)->extract_to(entry, sink);
                if (declared == license.size()) {
                    CHECK(whole.value() == license);
                    CHECK(to_sink.value() == license.size());
                    continue;
                }
                ::test::check_error(whole, error_code::InputBufferUnderflow);
                CHECK(std::string(whole.error().message()) == message);
                ::test::check_error(to_sink, error_code::InputBufferUnderflow);
                CHECK(std::string(to_sink.error().message()) == message);
                CHECK(sink.data() == license);
            }
        }
    }

    // lzh_overrun.arj's stream decodes to 1 MiB; a declared size past it is short.
    auto overrun = ::test::read_file(::test::arj_dir() / "lzh_overrun.arj");
    for (const u64 declared : {(u64{1} << 20) + 1, (u64{8} << 20) + 100}) {
        CAPTURE(declared);
        ::test::put_le(overrun, 81, declared);
        fix_header_crc(overrun, 61);
        auto archive = arj_archive::open(overrun);
        REQUIRE(archive);
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::InputBufferUnderflow);
    }
}

TEST_CASE("ARJ ignores the bytes after its end-of-archive marker, as arj does") {
    // arj t passes each of these tails after the marker, whatever its length or bytes.
    const auto original = ::test::read_file(::test::arj_dir() / "hosts.arj");
    REQUIRE(byte_vector(original.end() - 4, original.end()) == byte_vector{0x60, 0xEA, 0x00, 0x00});
    const auto listing = arj_opened(original);
    std::vector<byte_vector> tails{{0x55}, {0x55, 0x55}, {0x55, 0x55, 0x55}, {0x00}, {0x00, 0x00},
                                   byte_vector(100, 0xFF), {0x60}, {0x60, 0xEA}, {0x60, 0xEA, 0x10, 0x00},
                                   {'h', 'e', 'l', 'l', 'o', '\n'}, original};
    for (const auto& tail : tails) {
        CAPTURE(tail.size());
        auto data = original;
        data.insert(data.end(), tail.begin(), tail.end());
        CHECK(arj_opened(data) == listing);
        auto archive = arj_archive::open(data);
        REQUIRE(archive);
        auto reference = arj_archive::open(original);
        REQUIRE(reference);
        for (size_t i = 0; i < (*archive)->files().size(); ++i) {
            CHECK((*archive)->extract((*archive)->files()[i]).value() ==
                  (*reference)->extract((*reference)->files()[i]).value());
        }
    }
}

TEST_CASE("ARJ LZH members end at their declared size before padding in their packed size") {
    // Bytes after the stream inside the packed size, with the packed size and the header
    // CRC-32 updated. arj t passes one or two bytes of any value; from three on it reports
    // "CRC error!", though the member's bytes and CRC-32 are right, and Crate extracts them.
    const auto license = ::test::read_file(::test::testdata_dir() / "LICENSE");
    const std::vector<byte_vector> paddings{{0x55}, {0x55, 0x55}, {0xFF, 0xFF}, {0xAA, 0xAA}, {0x01, 0x02},
                                            {0x00, 0x00}, {0x55, 0x55, 0x55}, byte_vector(7, 0xFF)};
    for (int method = 1; method <= 4; ++method) {
        const auto name = "method" + std::to_string(method) + ".arj";
        CAPTURE(name);
        const auto original = ::test::read_file(::test::arj_dir() / name);
        const size_t packed = read_u32_le(&original[73]);
        const size_t end = 122 + packed; // The member's data starts at 122.
        REQUIRE(end + 4 == original.size());
        for (const auto& padding : paddings) {
            CAPTURE(padding.size());
            CAPTURE(static_cast<unsigned>(padding.back()));
            byte_vector data(original.begin(), original.begin() + static_cast<std::ptrdiff_t>(end));
            data.insert(data.end(), padding.begin(), padding.end());
            data.insert(data.end(), original.begin() + static_cast<std::ptrdiff_t>(end), original.end());
            ::test::put_le(data, 73, packed + padding.size());
            fix_header_crc(data, 57);
            for (const bool streamed : {false, true}) {
                CAPTURE(streamed);
                ::test::one_byte_streambuf buffer(data);
                std::istream input(&buffer);
                auto archive = streamed ? arj_archive::open(input) : arj_archive::open(data);
                REQUIRE(archive);
                const auto& entry = (*archive)->files().front();
                CHECK(entry.compressed_size == packed + padding.size());
                const auto whole = (*archive)->extract(entry);
                CHECK_MESSAGE(whole.has_value(), (whole ? "" : std::string(whole.error().message())));
                if (whole) CHECK(*whole == license);
                vector_output_stream sink;
                CHECK((*archive)->extract_to(entry, sink).has_value());
                CHECK(sink.data() == license);
            }
        }
    }
}

TEST_CASE("ARJ fails to open an archive that ends before its end-of-archive marker") {
    // arj refuses every cut archive ("Can't read file or unexpected end of file"). A cut
    // header, member data that runs past the input or a missing end-of-archive marker
    // fails the open with TruncatedArchive, never a listing that ends short. Bytes after
    // the marker are ignored.
    for (const char* sample : {"hosts.arj", "dirs.arj", "garbled.arj", "method1.arj", "stored.arj"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::arj_dir() / sample);
        REQUIRE(data.size() >= 4);
        REQUIRE(read_u32_le(data.data() + data.size() - 4) == 0x0000EA60u);
        REQUIRE(arj_archive::open(data).has_value());
        size_t truncated = 0;
        std::vector<size_t> other;
        for (size_t cut = 2; cut < data.size(); ++cut) {
            auto opened = arj_archive::open(byte_span(data).first(cut));
            if (!opened && opened.error().code() == error_code::TruncatedArchive) {
                ++truncated;
            } else {
                other.push_back(cut);
            }
        }
        CHECK(other.empty());
        CHECK(truncated == data.size() - 2);
    }

    // The single-bit flips arj refuses where Crate listed some members or none: header
    // and extended-header size fields made to reach past the input, and the end marker.
    struct flip {
        const char* sample;
        size_t at;
    };
    for (const auto& f : {flip{"hosts.arj", 128}, flip{"dirs.arj", 54}, flip{"dirs.arj", 121}, flip{"garbled.arj", 60},
                          flip{"garbled.arj", 123}, flip{"lzh_overrun.arj", 64}, flip{"lzh_overrun.arj", 123},
                          flip{"pad4.arj", 60}, flip{"pad4.arj", 121}}) {
        const std::string sample_name = f.sample;
        CAPTURE(sample_name);
        CAPTURE(f.at);
        auto data = ::test::read_file(::test::arj_dir() / f.sample);
        REQUIRE(f.at < data.size());
        data[f.at] ^= 0x01;
        auto opened = arj_archive::open(data);
        ::test::check_error(opened, error_code::TruncatedArchive);
        ::test::one_byte_streambuf buffer(data);
        std::istream input(&buffer);
        auto streamed = arj_archive::open(input);
        ::test::check_error(streamed, error_code::TruncatedArchive);
    }
}
