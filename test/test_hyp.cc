#include "check_error.hh"
#include "address_space_limit.hh"
#include "confined_extraction.hh"
#include "fixture_io.hh"
#include "member_check.hh"
#include "listing_fields.hh"
#include <doctest/doctest.h>
#include <crate/formats/hyp.hh>
#include <crate/formats/hyp_internal.hh>
#include <crate/compression/hyp.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>
#include <iterator>
#include <string>

using namespace crate;

namespace {
    const auto CORPUS_DIR = test::hyp_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

}

TEST_SUITE("HypArchive - Basic") {
    TEST_CASE("Zeros and empty input are not HYP archives") {
        std::array<u8, 16> invalid_data = {0};
        for (const byte_span data : {byte_span(invalid_data), byte_span()}) {
            CAPTURE(data.size());
            auto archive = hyp_archive::open(data);
            ::test::check_error(archive, error_code::InvalidSignature, "Not a HYP archive");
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
        // Three small members, B compressed, the others stored: names, sizes and CRC-32s.
        struct member { const char* name; u64 size; u32 crc; };
        const member members[] = {{"A", 3, 3811569494}, {"B", 14, 2366784545}, {"C", 4, 3199236414}};
        auto archive = hyp_archive::open(CORPUS_DIR / "stored.hyp");
        REQUIRE(archive.has_value());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == std::size(members));
        for (size_t i = 0; i < files.size(); ++i) {
            CAPTURE(i);
            CHECK(files[i].name == members[i].name);
            CHECK(files[i].uncompressed_size == members[i].size);
            auto actual = (*archive)->extract(files[i]);
            REQUIRE(actual.has_value());
            CHECK(actual->size() == members[i].size);
            CHECK(eval_crc_32(*actual) == members[i].crc);
        }
    }

    TEST_CASE("atest.hyp, abtest.hyp and abctest.hyp - single compressed files") {
        // One member each, ATEST.TXT: a run of one byte, then repeats of two and of three.
        struct sample { const char* archive; const char* reference; u64 size; u32 crc; };
        const sample samples[] = {
            {"atest.hyp", "atest.txt", 8, 2562294802},
            {"abtest.hyp", "abtest.txt", 12, 1455316910},
            {"abctest.hyp", "abctest.txt", 13, 236699169},
        };
        for (const auto& s : samples) {
            CAPTURE(std::string(s.archive));
            const auto expected = ::test::read_file(CORPUS_DIR / s.reference);
            REQUIRE(expected.size() == s.size);
            REQUIRE(eval_crc_32(expected) == s.crc);
            auto archive = hyp_archive::open(CORPUS_DIR / s.archive);
            REQUIRE(archive.has_value());
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == 1);
            CHECK(files[0].name == "ATEST.TXT");
            CHECK(files[0].uncompressed_size == s.size);
            auto actual = (*archive)->extract(files[0]);
            CHECK(actual.has_value());
            if (actual) CHECK(*actual == expected);
        }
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

    TEST_CASE("invalid.hyp lists its member and fails its checksum") {
        auto archive_path = CORPUS_DIR / "invalid.hyp";
        REQUIRE(std::filesystem::exists(archive_path));

        // The header is intact; the member's data fails its checksum.
        auto archive = hyp_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        CHECK(entry.name == "A");
        CHECK(entry.uncompressed_size == 3);
        auto data = (*archive)->extract(entry);
        ::test::check_error(data, error_code::InvalidChecksum,
                            "HYP checksum mismatch (stored 0x00000350, computed 0x00000358)");
    }
}

namespace {
    // A compressed HYP member, C.BIN, written by version 2.5.
    byte_vector hyp_member(byte_span payload, u32 size) {
        byte_vector data{0x1A, 'H', 'P', 0x25};
        auto put = [&](u64 value, size_t width) {
            for (size_t i = 0; i < width; ++i) data.push_back(static_cast<u8>(value >> (8 * i)));
        };
        put(payload.size(), 4);
        put(size, 4);
        put(0, 4);
        put(hyp::hyp_checksum(payload), 4);
        data.insert(data.end(), {0x20, 5, 'C', '.', 'B', 'I', 'N'});
        data.insert(data.end(), payload.begin(), payload.end());
        return data;
    }

    // One block of one entry (13-bit count 256). Its symbol 6, code 111 in the
    // initial tree, repeats the last position, 512, so entry 510 points at 512,
    // whose first half is entry 510 again.
    const byte_vector HYP_CYCLE{0x00, 0xE1};

    // One block of 16 entries (count 271) whose symbols are all 16, a local
    // offset of 0: each entry is twice the one before it, starting from the
    // zero entry 508. Entries expand to 2, 4, ..., 65536 zero bytes, 131070 in
    // all. The codes follow the adaptive tree.
    const byte_vector HYP_DOUBLING{0x0F, 0x81, 0x86, 0x05, 0x3E, 0x00};

    // Decodes all of `input` as one final input, offering `piece` bytes of
    // output per call.
    byte_vector hyp_decode_in_pieces(byte_span input, size_t size, u8 version, size_t piece) {
        hp_decompressor decoder(size, version);
        byte_vector out(size);
        size_t read = 0;
        size_t written = 0;
        for (;;) {
            const auto space = mutable_byte_span(out).subspan(written, std::min(piece, out.size() - written));
            const auto result = decoder.decompress_some(input.subspan(read), space, true);
            REQUIRE(result.has_value());
            read += result->bytes_read;
            written += result->bytes_written;
            if (result->finished()) break;
            REQUIRE(result->status == decode_status::needs_more_output);
            REQUIRE(result->bytes_written > 0);
        }
        CHECK(read == input.size());
        out.resize(written);
        return out;
    }
}

TEST_CASE("HYP reports a cyclic string table as corrupt data") {
    auto check_cycle = [](const auto& result) {
        ::test::check_error(result, error_code::CorruptData, "HYP: cyclic string table");
    };
    const auto input = byte_span(HYP_CYCLE);
    byte_vector out(16);
    check_cycle(hp_decompressor(out.size(), 0x25).decompress_some(input, out, true));
    // The decoder buffers input until the final call.
    for (size_t split = 0; split <= input.size(); ++split) {
        CAPTURE(split);
        hp_decompressor decoder(out.size(), 0x25);
        const auto first = decoder.decompress_some(input.first(split), out, false);
        REQUIRE(first.has_value());
        CHECK(first->bytes_read == split);
        CHECK(first->bytes_written == 0);
        check_cycle(decoder.decompress_some(input.subspan(split), out, true));
    }
    auto archive = hyp_archive::open(hyp_member(input, 16));
    REQUIRE(archive.has_value());
    REQUIRE((*archive)->files().size() == 1);
    check_cycle((*archive)->extract((*archive)->files().front()));
}

TEST_CASE("HYP expands an entry of 64 KiB") {
    const byte_vector expected(131070, 0);
    const auto input = byte_span(HYP_DOUBLING);
    const auto decoded = hyp_decode_in_pieces(input, expected.size(), 0x25, expected.size());
    CHECK(decoded.size() == expected.size());
    CHECK(decoded == expected);
    auto archive = hyp_archive::open(hyp_member(input, 131070));
    REQUIRE(archive.has_value());
    REQUIRE((*archive)->files().size() == 1);
    const auto member = (*archive)->extract((*archive)->files().front());
    REQUIRE(member.has_value());
    CHECK(*member == expected);
}

TEST_CASE("HYP resumes the last entry of a block after the output fills") {
    // atest.hyp's last entry holds "A\n"; the doubling block's last entry ends
    // 65536 bytes after it starts.
    const auto data = ::test::read_file(CORPUS_DIR / "atest.hyp");
    const auto expected = ::test::read_file(CORPUS_DIR / "atest.txt");
    REQUIRE(data.size() == 38);
    REQUIRE(expected.size() == 8);
    const auto payload = byte_span(data).subspan(31);
    for (size_t piece : {1u, 2u, 3u, 7u}) {
        CAPTURE(piece);
        const auto decoded = hyp_decode_in_pieces(payload, expected.size(), data[3], piece);
        CHECK(decoded.size() == expected.size());
        CHECK(decoded == expected);
    }
    const auto doubled = hyp_decode_in_pieces(HYP_DOUBLING, 131070, 0x25, 4096);
    CHECK(doubled.size() == 131070);
    CHECK(doubled == byte_vector(131070, 0));
}

TEST_CASE("HYP distinguishes bad signatures, short names and incomplete payloads") {
    auto data = ::test::read_file(CORPUS_DIR / "stored.hyp");
    REQUIRE(data.size() > 32);
    ::test::check_error(hyp_archive::open(byte_span(data).first(1)), error_code::InvalidSignature);
    data[21] = 4;
    auto short_name = hyp_archive::open(byte_span(data).first(23));
    ::test::check_error(short_name, error_code::TruncatedArchive);
    data[21] = 1;
    auto archive = hyp_archive::open(data).value();
    data.resize(archive->files().front().folder_offset);
    archive = hyp_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::TruncatedArchive);
}

TEST_CASE("HYP member names stay inside the extraction directory") {
    using namespace std::string_view_literals;
    // Stored ("ST") members with length-prefixed names, which may hold NUL bytes. Each
    // member holds its expected listed name.
    const std::pair<std::string, std::string> members[] = {
        {"../hyp_up.txt", "hyp_up.txt"},
        {"/hyp_abs.txt", "hyp_abs.txt"},
        {"C:\\hyp_c.txt", "hyp_c.txt"},
        {"hyp\\back.txt", "hyp/back.txt"},
        {std::string("zero\0..\0hyp_zero.txt"sv), "zero/hyp_zero.txt"},
    };
    byte_vector data;
    auto append = [&](u64 value, size_t width) {
        for (size_t i = 0; i < width; ++i) data.push_back(static_cast<u8>(value >> (8 * i)));
    };
    std::vector<std::string> expected;
    for (const auto& [raw, listed] : members) {
        const auto body = byte_span(reinterpret_cast<const byte*>(listed.data()), listed.size());
        data.push_back(0x1A);
        data.insert(data.end(), {'S', 'T'});
        data.push_back(0x26); // Version
        append(body.size(), 4);
        append(body.size(), 4);
        append(0, 4); // Date and time
        append(hyp::hyp_checksum(body), 4);
        data.push_back(0x20); // Attribute
        data.push_back(static_cast<u8>(raw.size()));
        data.insert(data.end(), raw.begin(), raw.end());
        data.insert(data.end(), body.begin(), body.end());
        expected.push_back(listed);
    }
    auto archive = hyp_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("HYP refuses a member that declares more than 1 GiB") {
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = hyp_archive::open(hyp_member(HYP_DOUBLING, (u32{1} << 30) + 1));
    REQUIRE(archive);
    ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::AllocationLimitExceeded);
}

TEST_CASE("HYP decodes a member that declares 1 GiB into memory that follows the output") {
    ::test::address_space_limit limit(::test::member_headroom);
    auto archive = hyp_archive::open(hyp_member(HYP_DOUBLING, u32{1} << 30));
    REQUIRE(archive);
    // The data expands to 131070 bytes and then ends.
    ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::CorruptData);
}

TEST_CASE("HYP takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"stored.hyp", "license.hyp", "abctest.hyp"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::hyp_dir() / sample);
        auto archive = hyp_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("HYP reads the DOS stamp with the time in the low word") {
    // license.hyp holds the LICENSE stamp that the ACE, ARC and ZOO fixtures list.
    const struct {
        const char* sample;
        const char* stamps;
    } cases[] = {
        {"license.hyp", "2024-05-16 23:08:26"},
        {"stored.hyp", "2024-05-17 17:19:48, 2024-05-17 17:20:44, 2024-05-17 17:21:42"},
        {"atest.hyp", "2025-12-06 07:43:18"},
        {"abtest.hyp", "2025-12-06 08:20:38"},
        {"abctest.hyp", "2025-12-06 08:21:46"},
    };
    // DOS stamps are local time already, so the zone must not change them.
    for (const char* name : {"UTC0", "JST-9"}) {
        CAPTURE(name);
        ::test::scoped_time_zone zone(name);
        for (const auto& c : cases) {
            const std::string sample_name = c.sample;
            CAPTURE(sample_name);
            auto archive = hyp_archive::open(::test::hyp_dir() / c.sample);
            REQUIRE(archive);
            std::string stamps;
            for (const auto& file : (*archive)->files()) {
                stamps += (stamps.empty() ? "" : ", ") + ::test::dos_string(file.datetime);
            }
            CHECK(stamps == std::string(c.stamps));
        }
    }
}

TEST_CASE("HYP lists the DOS attribute byte of each member") {
    auto license = hyp_archive::open(CORPUS_DIR / "license.hyp");
    REQUIRE(license);
    CHECK(::test::listed_attributes(**license) == "LICENSE: archive\n");
    // stored.hyp with other attribute bytes; the header carries no checksum of its own.
    auto data = ::test::read_file(CORPUS_DIR / "stored.hyp");
    const std::array<u8, 3> attributes = {0x21, 0x06, 0x10};
    size_t pos = 0;
    for (const auto attribute : attributes) {
        REQUIRE(pos + 22 <= data.size());
        REQUIRE(data[pos] == 0x1a);
        data[pos + 20] = attribute;
        u32 size = 0;
        std::memcpy(&size, data.data() + pos + 4, 4);
        pos += 22 + data[pos + 21] + size;
    }
    auto archive = hyp_archive::open(data);
    REQUIRE(archive);
    CHECK(::test::listed_attributes(**archive) == "A: readonly archive\nB: hidden system\nC: \n");
}

namespace {
    // hyp_member's layout with the stored method's "ST" mark.
    byte_vector hyp_stored(byte_span payload, u32 size) {
        auto data = hyp_member(payload, size);
        data[1] = 'S';
        data[2] = 'T';
        return data;
    }
}

TEST_CASE("HYP stored members must hold exactly their declared size") {
    // The checksum covers the stored bytes, so only the sizes tell them apart.
    const byte_vector stored(300, 'S');
    for (u32 declared : {0u, 100u, 299u, 301u, 1000u}) {
        CAPTURE(declared);
        auto archive = hyp_archive::open(hyp_stored(stored, declared));
        REQUIRE(archive);
        const auto result = (*archive)->extract((*archive)->files().front());
        ::test::check_error(result, error_code::CorruptData);
        CHECK(std::string(result.error().message()) ==
              "HYP stored member holds 300 bytes but declares " + std::to_string(declared));
    }
    auto archive = hyp_archive::open(hyp_stored(stored, 300));
    REQUIRE(archive);
    CHECK((*archive)->extract((*archive)->files().front()).value() == stored);
}

TEST_CASE("HYP reports running out of memory for a stored copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    const byte_vector stored(size_t{16} << 20, 0);
    auto archive = hyp_archive::open(hyp_stored(stored, static_cast<u32>(stored.size())));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(stored.size());
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}
