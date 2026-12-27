#include <crate/compression/ha.hh>
#include "binary_fixture.hh"
#include "check_error.hh"
#include "binary_fixture.hh"
#include "address_space_limit.hh"
#include "confined_extraction.hh"
#include "fixture_io.hh"
#include "member_check.hh"
#include "test_streaming.hh"
#include "listing_fields.hh"
#include <doctest/doctest.h>
#include <crate/core/crc.hh>
#include <crate/formats/ha.hh>
#include <crate/core/crc.hh>
#include <crate/test_config.hh>
#include <algorithm>
#include <array>
#include <cstring>
#include <string>
#include <tuple>
#include <utility>

using namespace crate;

namespace {
    const auto CORPUS_DIR = ::test::ha_dir();
    const auto LICENSE_FILE = ::test::testdata_dir() / "LICENSE";

    // One member named "f": type, sizes, CRC-32 and time, an empty path, no machine data.
    byte_vector ha_member(u8 method, byte_span payload, u32 original, u32 crc) {
        byte_vector data(25 + payload.size());
        std::copy(payload.begin(), payload.end(), data.begin() + 25);
        data[0] = 'H';
        data[1] = 'A';
        data[2] = 1;
        data[4] = static_cast<u8>(0x20 | method);
        ::test::put_le(data, 5, payload.size());
        ::test::put_le(data, 9, original);
        ::test::put_le(data, 13, crc);
        data[22] = 'f';
        return data;
    }

    // Offers `first` input bytes, then `step` more per call, and `output` bytes of space per call.
    // The window grows because HA reads nothing from fewer bytes than its next code word needs.
    // A decoder that wants room past `limit` fails with OutputBufferOverflow, one that
    // reads or writes more than offered, or stalls at final input, with CorruptData.
    result_t<byte_vector> decode_in_steps(decompressor& decoder, byte_span payload, size_t first, size_t step,
                                          size_t output, size_t limit) {
        decoder.reset();
        byte_vector actual;
        size_t read = 0;
        size_t offered = std::min(payload.size(), first);
        for (;;) {
            const size_t written = actual.size();
            actual.resize(written + std::min(output, limit - written));
            auto input = payload.subspan(read, offered - read);
            auto r = decoder.decompress_some(input, mutable_byte_span(actual).subspan(written),
                                             offered == payload.size());
            if (!r) return crate::make_unexpected(r.error());
            if (r->bytes_read > input.size() || r->bytes_written > actual.size() - written) {
                return crate::make_unexpected(error{error_code::CorruptData, "read or wrote more than offered"});
            }
            read += r->bytes_read;
            actual.resize(written + r->bytes_written);
            if (r->finished()) return actual;
            if (r->status == decode_status::needs_more_output && actual.size() == limit) {
                return crate::make_unexpected(error{error_code::OutputBufferOverflow, "past the test limit"});
            }
            if (!r->progressed() && offered == payload.size()) {
                return crate::make_unexpected(error{error_code::CorruptData, "stalled at final input"});
            }
            offered = std::min(payload.size(), offered + step);
        }
    }

    // The compressed bytes of a corpus archive's only member.
    byte_vector ha_payload(const char* name) {
        const auto packed = ::test::read_file(CORPUS_DIR / name);
        auto archive = ha_archive::open(packed);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        const auto& file = (*archive)->files().front();
        const auto first = packed.begin() + static_cast<std::ptrdiff_t>(file.folder_offset);
        return byte_vector(first, first + static_cast<std::ptrdiff_t>(file.compressed_size));
    }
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
    TEST_CASE("HA members of each method match LICENSE") {
        const auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);
        struct row {
            const char* archive;
            const char* method;
        };
        for (const row& r : {row{"copy.ha", "method 0, CPY"}, row{"asc.ha", "method 1, ASC"},
                             row{"hsc.ha", "method 2, HSC"}}) {
            const std::string label = std::string(r.archive) + " (" + r.method + ")";
            CAPTURE(label);
            auto archive = ha_archive::open(CORPUS_DIR / r.archive);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            CHECK((*archive)->files().size() == 1);
            CHECK_MEMBER_MATCHES(**archive, label, "license", expected);
        }
    }
}

TEST_CASE("HA rejects incomplete fields and checks the payload CRC") {
    auto data = ::test::read_file(CORPUS_DIR / "copy.ha");
    REQUIRE(data.size() > 32);
    for (size_t n : {3u, 9u, 21u, 24u}) {
        auto result = ha_archive::open(byte_span(data).first(n));
        ::test::check_error(result, error_code::TruncatedArchive);
    }
    const auto content = ha_archive::open(data).value()->extract(ha_archive::open(data).value()->files().front()).value();
    data[13] ^= 1;
    auto archive = ha_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::InvalidChecksum,
                        ::test::checksum_mismatch("HA CRC-32", read_u32_le(&data[13]), eval_crc_32(content), 8));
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

TEST_CASE("HA member paths and names stay inside the extraction directory") {
    // Stored (CPY) members whose path and name fields join with '/'. Each member holds
    // its expected listed name.
    struct member {
        std::string path, name, listed;
    };
    const member members[] = {
        {"..", "ha_up.txt", "ha_up.txt"},
        {"/ha_abs", "ha_abs.txt", "ha_abs/ha_abs.txt"},
        {"C:\\ha", "c.txt", "ha/c.txt"},
        {"", "ha\\back.txt", "ha/back.txt"},
        {"../..", "..\\x.txt", "x.txt"},
    };
    byte_vector data{'H', 'A', static_cast<u8>(std::size(members)), 0};
    auto append = [&](u64 value, size_t width) {
        for (size_t i = 0; i < width; ++i) data.push_back(static_cast<u8>(value >> (8 * i)));
    };
    std::vector<std::string> expected;
    for (const auto& m : members) {
        const auto body = byte_span(reinterpret_cast<const byte*>(m.listed.data()), m.listed.size());
        data.push_back(0x20); // Version 2, stored
        append(body.size(), 4);
        append(body.size(), 4);
        append(eval_crc_32(body), 4);
        append(0, 4); // Date and time
        data.insert(data.end(), m.path.begin(), m.path.end());
        data.push_back(0);
        data.insert(data.end(), m.name.begin(), m.name.end());
        data.push_back(0);
        data.push_back(0); // No machine-specific data
        data.insert(data.end(), body.begin(), body.end());
        expected.push_back(m.listed);
    }
    auto archive = ha_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("HA ASC and HSC decode their corpus members alike however input and output split") {
    const auto expected = ::test::read_file(LICENSE_FILE);
    ha_asc_decompressor asc;
    ha_hsc_decompressor hsc;
    for (auto [corpus, decoder] : {std::pair<std::string, decompressor*>{"asc.ha", &asc}, {"hsc.ha", &hsc}}) {
        CAPTURE(corpus);
        const auto payload = ha_payload(corpus.c_str());
        std::vector<std::string> failures;
        size_t runs = 0;
        auto run = [&](size_t first, size_t step, size_t output) {
            const auto actual = decode_in_steps(*decoder, payload, first, step, output, expected.size());
            ++runs;
            if (!actual) {
                failures.push_back(std::to_string(first) + "/" + std::to_string(step) + "/" +
                                   std::to_string(output) + ": " + std::string(actual.error().message()));
            } else if (*actual != expected) {
                failures.push_back(std::to_string(first) + "/" + std::to_string(step) + "/" +
                                   std::to_string(output) + ": wrote " + std::to_string(actual->size()));
            }
        };
        // Two parts, split within 8 bytes of either end or at a multiple of 61.
        for (size_t first = 1; first < payload.size(); ++first) {
            if (first < 8 || first + 8 >= payload.size() || first % 61 == 0) run(first, payload.size(), expected.size());
        }
        for (size_t step : {1u, 2u, 3u, 7u, 128u}) {
            run(step, step, 1);
            run(step, step, 4096);
        }
        CHECK_MESSAGE(failures.empty(), crate::test::summarize_failures(failures, runs));
    }
}

TEST_CASE("HA ASC and HSC stop at the padding a valid stream reads past its end") {
    // A valid stream reads at most two bytes past its last one. Beyond them the
    // decoders used to turn zero padding into output until the declared size.
    struct row {
        std::string name;
        byte_vector payload;
    };
    ha_asc_decompressor asc;
    ha_hsc_decompressor hsc;
    for (auto [method, decoder] : {std::pair<u8, decompressor*>{1, &asc}, {2, &hsc}}) {
        CAPTURE(method);
        const char* corpus = method == 1 ? "asc.ha" : "hsc.ha";
        auto half = ha_payload(corpus);
        half.resize(half.size() / 2);
        const row rows[] = {
            {"no data", {}},
            {"one zero byte", byte_vector(1, 0)},
            {"eight zero bytes", byte_vector(8, 0)},
            {std::string("first half of ") + corpus, half},
        };
        for (const auto& r : rows) {
            CAPTURE(r.name);
            // Whole input, through the archive.
            auto archive = ha_archive::open(ha_member(method, r.payload, 4u << 20, 0));
            REQUIRE(archive);
            REQUIRE((*archive)->files().size() == 1);
            auto result = (*archive)->extract((*archive)->files().front());
            ::test::check_error(result, error_code::InputBufferUnderflow);
            CHECK(std::string(result.error().message()) == "HA: compressed data ends early");
            // Split: the bound holds across calls and output windows.
            for (auto [first, step, output] : {std::array<size_t, 3>{1, 1, 4096}, {2, 7, 1}, {3, 5, 333}}) {
                CAPTURE(first);
                CAPTURE(step);
                CAPTURE(output);
                ::test::check_error(decode_in_steps(*decoder, r.payload, first, step, output, size_t{4} << 20),
                                    error_code::InputBufferUnderflow);
            }
        }
    }
}

TEST_CASE("HA end-only streams read up to two bytes past their end") {
    // HA's ASC encoder writes an empty file as 0xFD: the decoder reads 14 bits
    // past it, the most a valid stream needs. 0xFF selects HSC's end symbol and
    // reads 16 bits past it.
    ha_asc_decompressor asc;
    ha_hsc_decompressor hsc;
    for (auto [method, decoder, payload] : {std::tuple<u8, decompressor*, u8>{1, &asc, 0xFD}, {2, &hsc, 0xFF}}) {
        CAPTURE(method);
        const byte_vector one(1, payload);
        auto result = decode_in_steps(*decoder, one, 1, 1, 1, 0);
        REQUIRE(result);
        CHECK(result->empty());
    }
}

TEST_CASE("HA ASC and HSC members that declare no bytes extract empty without decoding") {
    // As in HA, which decodes only members with a nonzero original size.
    for (u8 method : {u8{1}, u8{2}}) {
        CAPTURE(method);
        for (const auto& payload : {byte_vector{}, byte_vector(8, 0)}) {
            CAPTURE(payload.size());
            auto archive = ha_archive::open(ha_member(method, payload, 0, 0));
            REQUIRE(archive);
            REQUIRE((*archive)->files().size() == 1);
            auto result = (*archive)->extract((*archive)->files().front());
            REQUIRE(result);
            CHECK(result->empty());
        }
    }
}

TEST_CASE("HA ASC lowers an escape weight to one as HA does, at whole and split input") {
    // escape.ha comes from HA 0.999 (see make_escape.py). In "mix" every byte value
    // is seen and in "lens" every length code; HA then keeps the escape weight at one
    // where it used to stay at zero here. In "halve" a length code reaches three steps
    // again after its table halves while the weight is one step and codes are still
    // unseen; HA lowers the weight to one there too, and the next new length escapes
    // with it. The CRC-32s are HA's.
    const auto packed = ::test::read_file(CORPUS_DIR / "escape.ha");
    auto archive = ha_archive::open(packed);
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 3);
    const std::pair<const char*, u32> members[] = {
        {"mix", 0xBA04869D}, {"lens", 0x1309D3EF}, {"halve", 0x7EAB7DDD}};
    ha_asc_decompressor asc;
    for (size_t i = 0; i < files.size(); ++i) {
        const auto& file = files[i];
        CAPTURE(file.name);
        CHECK(file.name == members[i].first);
        auto whole = (*archive)->extract(file);
        CHECK(whole);
        if (whole) {
            CHECK(whole->size() == file.uncompressed_size);
            CHECK(eval_crc_32(*whole) == members[i].second);
        }
        const auto payload = byte_span(packed).subspan(file.folder_offset, file.compressed_size);
        for (auto [first, step, output] : {std::array<size_t, 3>{1, 1, 1}, {2, 7, 333}, {payload.size() - 1, 1, 4096}}) {
            CAPTURE(first);
            CAPTURE(step);
            CAPTURE(output);
            auto split = decode_in_steps(asc, payload, first, step, output, file.uncompressed_size);
            CHECK(split);
            if (split) CHECK(eval_crc_32(*split) == members[i].second);
        }
    }
}

TEST_CASE("HA ASC fails as corrupt on an escape after every symbol was seen") {
    // One byte changed near the end of each escape.ha member selects the escape that
    // keeps a weight of one with nothing left to escape to.
    const auto packed = ::test::read_file(CORPUS_DIR / "escape.ha");
    auto archive = ha_archive::open(packed);
    REQUIRE(archive);
    REQUIRE((*archive)->files().size() == 3);
    const std::pair<size_t, u8> changes[] = {{2586, 0x22}, {2082, 0x90}};
    ha_asc_decompressor asc;
    for (size_t i = 0; i < 2; ++i) {
        const auto& file = (*archive)->files()[i];
        CAPTURE(file.name);
        auto data = packed;
        data.at(file.folder_offset + changes[i].first) = changes[i].second;
        auto changed = ha_archive::open(data);
        REQUIRE(changed);
        auto whole = (*changed)->extract((*changed)->files()[i]);
        ::test::check_error(whole, error_code::CorruptData);
        CHECK(std::string(whole.error().message()) == "HA: escape after every symbol was seen");
        const auto payload = byte_span(data).subspan(file.folder_offset, file.compressed_size);
        ::test::check_error(decode_in_steps(asc, payload, 1, 1, 1, file.uncompressed_size), error_code::CorruptData);
    }
}

TEST_CASE("HA refuses a member that declares more than 1 GiB") {
    for (const char* sample : {"copy.ha", "asc.ha", "hsc.ha"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        auto data = ::test::read_file(CORPUS_DIR / sample);
        ::test::put_le(data, 9, (u64{1} << 30) + 1); // Original size
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = ha_archive::open(data);
        REQUIRE(archive);
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::AllocationLimitExceeded);
    }
}

TEST_CASE("HA decodes a member that declares 1 GiB into memory that follows the output") {
    for (const char* sample : {"asc.ha", "hsc.ha"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        auto data = ::test::read_file(CORPUS_DIR / sample);
        ::test::put_le(data, 9, u64{1} << 30); // Original size
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = ha_archive::open(data);
        REQUIRE(archive);
        // The stream ends with LICENSE, far short of the declared size.
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::CorruptData);
    }
}

TEST_CASE("HA takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"copy.ha", "asc.ha", "hsc.ha"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::ha_dir() / sample);
        auto archive = ha_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("HA lists its Unix timestamps as DOS stamps in the local time zone") {
    // ha l lists asc.ha, copy.ha and hsc.ha at 2025-09-05 15:30 under TZ=UTC and at
    // 2025-09-06 00:30 under TZ=Asia/Tokyo: the field holds 1757086222.
    const struct {
        const char* zone;
        const char* license;
        const char* escape;
    } zones[] = {
        {"UTC0", "2025-09-05 15:30:22", "2000-01-01 00:00:00"},
        {"JST-9", "2025-09-06 00:30:22", "2000-01-01 09:00:00"},
    };
    for (const auto& z : zones) {
        CAPTURE(z.zone);
        ::test::scoped_time_zone zone(z.zone);
        for (const char* sample : {"asc.ha", "copy.ha", "hsc.ha", "escape.ha"}) {
            const std::string sample_name = sample;
            CAPTURE(sample_name);
            auto archive = ha_archive::open(CORPUS_DIR / sample);
            REQUIRE(archive);
            REQUIRE_FALSE((*archive)->files().empty());
            const std::string expected = sample_name == "escape.ha" ? z.escape : z.license;
            for (const auto& file : (*archive)->files()) {
                CHECK(::test::dos_string(file.datetime) == expected);
            }
        }
    }
}

TEST_CASE("HA stored members must hold exactly their declared size") {
    // The CRC-32 is that of the stored bytes, so only the sizes tell them apart.
    const byte_vector stored(300, 'S');
    const u32 crc = eval_crc_32(stored);
    for (u32 declared : {0u, 100u, 299u, 301u, 1000u}) {
        CAPTURE(declared);
        auto archive = ha_archive::open(ha_member(0, stored, declared, crc));
        REQUIRE(archive);
        const auto result = (*archive)->extract((*archive)->files().front());
        ::test::check_error(result, error_code::CorruptData);
        CHECK(std::string(result.error().message()) ==
              "HA stored member holds 300 bytes but declares " + std::to_string(declared));
    }
    auto archive = ha_archive::open(ha_member(0, stored, 300, crc));
    REQUIRE(archive);
    CHECK((*archive)->extract((*archive)->files().front()).value() == stored);
}

TEST_CASE("HA reports running out of memory for a stored copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    const byte_vector stored(size_t{16} << 20, 0);
    auto archive = ha_archive::open(ha_member(0, stored, static_cast<u32>(stored.size()), eval_crc_32(stored)));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(stored.size());
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}
