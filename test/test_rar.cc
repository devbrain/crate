#include <doctest/doctest.h>
#include <crate/formats/rar.hh>
#include <crate/compression/rar_unpack.hh>
#include <crate/crypto/secure_hash.hh>
#include <crate/crypto/blake2.hh>
#include <crate/crypto/aes_decoder.hh>
#include <crate/crypto/rar_keys.hh>
#include <crate/core/crc.hh>
#include <crate/core/utf16.hh>
#include <crate/test_config.hh>
#include "address_space_limit.hh"
#include "allocation_counter.hh"
#include "check_error.hh"
#include "fixture_io.hh"
#include "listing_fields.hh"
#include "md5_update.hh"
#include "rar5_fixtures.hh"
#include "ppmd7_test_encoder.hh"
#include "temp_directory.hh"
#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <functional>
#include <future>
#include <latch>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <thread>
#include <tuple>
#include <utility>
#include <vector>

using namespace crate;

TEST_SUITE("RarArchive - Basic") {
    TEST_CASE("Invalid signature") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = rar_archive::open(invalid_data);
        ::test::check_error(archive, error_code::InvalidSignature);
    }

    TEST_CASE("RAR signatures from 1.4 to 5 before a zero-size header fail on the header") {
        // Each signature is recognised; the zeros after it make a first header of size 0.
        const std::pair<std::string, byte_vector> inputs[] = {
            {"RAR4", {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
            {"RAR5", {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
            {"RAR 1.4", {0x52, 0x45, 0x7E, 0x5E, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}},
        };
        for (const auto& [format, input] : inputs) {
            CAPTURE(format);
            ::test::check_error(rar_archive::open(input), error_code::InvalidHeader);
        }
    }

    TEST_CASE("Truncated data") {
        // Just the RAR4 signature: the archive header that must follow is missing.
        std::array<u8, 7> truncated = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x00};
        const auto opened = rar_archive::open(truncated);
        ::test::check_error(opened, error_code::TruncatedArchive);
        CHECK(opened.error().message().find("RAR") != std::string_view::npos);
    }

    TEST_CASE("A RAR4 signature ending at the last scan byte is found") {
        auto original = test::read_file(test::rar_dir() / "rar4_names.rar");
        byte_vector sfx((1u << 20) - sizeof(rar::V4_SIGNATURE), 0x41);
        sfx.insert(sfx.end(), original.begin(), original.end());
        auto archive = rar_archive::open(sfx);
        REQUIRE(archive);
        CHECK((*archive)->version() == rar::V4);
        CHECK_FALSE((*archive)->files().empty());
    }
}

// RAR4 PPM compression test
TEST_SUITE("RarArchive - RAR4 PPM") {
    TEST_CASE("PPM extraction - ppm_test.rar") {
        auto path = test::rar_dir() / "ppm_test.rar";
        REQUIRE(std::filesystem::exists(path));

        auto archive = rar_archive::open(path);
        REQUIRE(archive.has_value());
        CHECK((*archive)->version() == rar::V4);

        REQUIRE((*archive)->files().size() == 1);

        const auto& file = (*archive)->files()[0];

        auto result = (*archive)->extract(file);
        REQUIRE(result.has_value());
        CHECK(file.name == "testfile.txt");
        CHECK(file.uncompressed_size == 12);
        CHECK(result->size() == 12);
        CHECK(eval_crc_32(*result) == 1858179070u);
    }
}

namespace {
    using test::ppm_text;

    u32 crc_of(const std::string& text) {
        return eval_crc_32(byte_span(reinterpret_cast<const u8*>(text.data()), text.size()));
    }

    // What extracting each member of an archive gives: its bytes, or its error.
    struct member_result {
        std::optional<byte_vector> data;
        error_code code = error_code::Success;
    };
    std::vector<member_result> extract_all(const byte_vector& volume) {
        std::vector<member_result> results;
        auto archive = rar_archive::open(volume);
        REQUIRE(archive.has_value());
        for (const auto& file : (*archive)->files()) {
            auto data = (*archive)->extract(file);
            if (data) {
                results.push_back({std::move(*data), error_code::Success});
            } else {
                results.push_back({std::nullopt, data.error().code()});
            }
        }
        return results;
    }

    byte_vector bytes_of(const std::string& text) { return byte_vector(text.begin(), text.end()); }
}

TEST_SUITE("RarArchive - RAR 2.9 PPM memory") {
    TEST_CASE("PPM blocks that switch between two model sizes reuse one block of memory") {
        // 16,000 PPM blocks of one byte each, their reset headers alternating between 31
        // and 32 MiB (memory bytes 30 and 31). Each reset starts a fresh model counted in
        // its declared size; the memory of the larger serves both, and nothing clears it.
        // A model that took a new cleared block at each change of size spent 35 s here.
        constexpr unsigned blocks = 16000;
        test::rar29_ppm_stream w;
        std::string text;
        for (unsigned i = 0; i < blocks; ++i) {
            const std::string letter(1, static_cast<char>('a' + i % 26));
            text += letter;
            w.block(true, 7, 30 + (i & 1)).text(letter);
            if (i + 1 < blocks) {
                w.code(0).end_block();
            } else {
                w.code(2);
            }
        }
        const auto volume = test::rar4_archive({{"a.txt", w.finish(), text.size(), crc_of(text), false}}, false);
        auto archive = rar_archive::open(volume);
        REQUIRE(archive.has_value());

        constexpr size_t model = size_t{32} << 20;
        size_t largest = 0;
        size_t total = 0;
        const auto started = std::chrono::steady_clock::now();
        auto data = [&] {
            ::test::allocation_watch watch;
            auto extracted = (*archive)->extract((*archive)->files()[0]);
            largest = watch.largest();
            total = watch.total();
            return extracted;
        }();
        const auto seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - started).count();
        REQUIRE(data.has_value());
        CHECK(*data == bytes_of(text));
        // The count sees the model's block where the test binary's operator new (or the
        // sanitizer's hook) serves the library, as on Linux.
#if defined(__linux__)
        CHECK(largest >= model);
#endif
        if (largest >= model) {
            // One block of 31 MiB, then one of 32 MiB that serves every later reset, the
            // window and the output.
            CHECK(total < 3 * model);
        }
        // A loose bound: it takes milliseconds.
        CHECK(seconds < 10.0);
    }
}

// PPM members made by the tests' encoder (ppmd7_test_encoder.hh), with endings RAR does not
// write. Each expectation is what unrar 7.00 does with the same archive, except where the
// PPM specification departs from it (rar29-ppmd.md sections 7 and 9).
TEST_SUITE("RarArchive - RAR 2.9 PPM member ends") {
    const std::string a_text = ppm_text(3000, 1);
    const std::string b_text = ppm_text(2000, 2);

    byte_vector single(byte_vector packed) {
        return test::rar4_archive({{"a.txt", std::move(packed), a_text.size(), crc_of(a_text), false}}, false);
    }
    byte_vector solid_pair(byte_vector first, byte_vector second) {
        return test::rar4_archive({{"a.txt", std::move(first), a_text.size(), crc_of(a_text), false},
                                   {"b.txt", std::move(second), b_text.size(), crc_of(b_text), true}},
                                  true);
    }

    TEST_CASE("The writer's PPM members extract, with every escape code and across blocks and solid members") {
        // unrar 7.00: All OK for each.
        test::rar29_ppm_stream w;
        std::string out = a_text.substr(0, 500);
        w.block(true, 3, 1, 'e').text(out).match(300, 100);
        out += out.substr(out.size() - 300, 100);
        w.run(50);
        out += std::string(50, out.back());
        w.code(0).end_block().block(false).text(std::string("eee"));
        out += "eee";
        w.code(0).end_block().block(true, 31, 2).text(a_text.substr(500, 400)).code(2);
        out += a_text.substr(500, 400);
        auto results = extract_all(test::rar4_archive({{"a.txt", w.finish(), out.size(), crc_of(out), false}}, false));
        REQUIRE(results.size() == 1);
        CHECK(results[0].data == bytes_of(out));

        w.block(true, 5, 0, 0xAB).text(a_text).code(2);
        auto first = w.finish();
        w.block(false).text(b_text).code(2);
        results = extract_all(solid_pair(std::move(first), w.finish()));
        REQUIRE(results.size() == 2);
        CHECK(results[0].data == bytes_of(a_text));
        CHECK(results[1].data == bytes_of(b_text));
    }

    TEST_CASE("PPM data that runs out after the member's last byte ends the member without error") {
        // §7: without code 2, the next symbol after the last byte is due past the end of the
        // data. unrar 7.00: All OK.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text);
        auto results = extract_all(single(w.finish()));
        REQUIRE(results.size() == 1);
        CHECK(results[0].data == bytes_of(a_text));
    }

    TEST_CASE("A PPM member cut by a few bytes extracts while its last symbols still decode") {
        // Cutting the last k bytes of a member that ends with code 2: up to k = 3 the data
        // runs out in a normalisation after the last byte (§7); from k = 4 a symbol of the
        // text is due past the end. unrar 7.00 gives the same verdicts: OK up to 3, checksum
        // errors from 4.
        for (size_t cut = 1; cut <= 8; ++cut) {
            CAPTURE(cut);
            test::rar29_ppm_stream w;
            w.block(true, 7, 0).text(a_text).code(2);
            auto packed = w.finish();
            packed.resize(packed.size() - cut);
            auto results = extract_all(single(std::move(packed)));
            REQUIRE(results.size() == 1);
            if (cut <= 3) {
                CHECK(results[0].data == bytes_of(a_text));
            } else {
                CHECK_FALSE(results[0].data.has_value());
                CHECK(results[0].code == error_code::InputBufferUnderflow);
            }
        }
    }

    TEST_CASE("PPM data that runs out leaves no model for the next solid member, unless it resets") {
        // §9: no model remains after a run-out. unrar 7.00: a.txt OK, b.txt checksum error;
        // with a reset in b.txt, both OK.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text);
        auto first = w.finish();
        w.block(false).text(b_text).code(2);
        auto results = extract_all(solid_pair(first, w.finish()));
        REQUIRE(results.size() == 2);
        CHECK(results[0].data == bytes_of(a_text));
        CHECK_FALSE(results[1].data.has_value());
        CHECK(results[1].code == error_code::CorruptData);

        test::rar29_ppm_stream reset;
        reset.block(true, 7, 0).text(a_text);
        first = reset.finish();
        reset.block(true, 3, 0).text(b_text).code(2);
        results = extract_all(solid_pair(first, reset.finish()));
        REQUIRE(results.size() == 2);
        CHECK(results[0].data == bytes_of(a_text));
        CHECK(results[1].data == bytes_of(b_text));
    }

    TEST_CASE("PPM data that runs out before the member's last byte is an input underflow") {
        // unrar 7.00: checksum errors for both members.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text).code(2);
        auto first = w.finish();
        first.resize(first.size() - 40);
        w.block(false).text(b_text).code(2);
        auto results = extract_all(solid_pair(first, w.finish()));
        REQUIRE(results.size() == 2);
        CHECK_FALSE(results[0].data.has_value());
        CHECK(results[0].code == error_code::InputBufferUnderflow);
        CHECK_FALSE(results[1].data.has_value());
    }

    TEST_CASE("A PPM filter record of length 0 after the last byte ends the member and keeps the model") {
        // §9: F = 7 gives L = 256 * B1 + B2, here 0. unrar 7.00: All OK, b.txt continuing
        // the model left after the record's last symbol.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text).code(3).symbols({7, 0, 0});
        auto first = w.finish();
        w.block(false).text(b_text).code(2);
        auto results = extract_all(solid_pair(first, w.finish()));
        REQUIRE(results.size() == 2);
        CHECK(results[0].data == bytes_of(a_text));
        CHECK(results[1].data == bytes_of(b_text));
    }

    TEST_CASE("A PPM filter record of length 0 before the last byte fails the member") {
        // unrar 7.00: checksum errors for both members.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text.substr(0, 2000)).code(3).symbols({7, 0, 0}).text(a_text.substr(2000)).code(2);
        auto first = w.finish();
        w.block(false).text(b_text).code(2);
        auto results = extract_all(solid_pair(first, w.finish()));
        REQUIRE(results.size() == 2);
        CHECK_FALSE(results[0].data.has_value());
        CHECK(results[0].code == error_code::CorruptData);
        CHECK_FALSE(results[1].data.has_value());
    }

    TEST_CASE("A PPM model failure after the last byte ends the member, and the next continues the recovery model") {
        // §9: the end marker is a model failure; the decoder starts an order-2 model in
        // 1 MiB, which b.txt continues without a reset. unrar 7.00: All OK.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text).end_marker();
        auto first = w.finish();
        w.recover().block(false).text(b_text).code(2);
        auto results = extract_all(solid_pair(first, w.finish()));
        REQUIRE(results.size() == 2);
        CHECK(results[0].data == bytes_of(a_text));
        CHECK(results[1].data == bytes_of(b_text));
    }

    TEST_CASE("A failing PPM block header after the last byte ends the member and still sets the escape byte") {
        // Code 0, then a reset header with order code 0 and escape byte AB (§3): it fails
        // after a.txt's last byte. b.txt starts a model coded with escape byte AB, which it
        // does not set itself. unrar 7.00: All OK.
        test::rar29_ppm_stream w;
        w.block(true, 7, 0).text(a_text).code(0);
        auto first = w.finish();
        first.insert(first.end(), {0x80 | 0x40 | 0x20, 0, 0xAB, 0, 0, 0, 0});
        // b.txt holds bytes 02 and AB, which code differently with either escape byte.
        std::string b = b_text;
        for (size_t i = 100; i < b.size(); i += 300) b[i] = static_cast<char>(i % 600 == 100 ? 0xAB : 0x02);
        for (const unsigned escape : {0xABu, 2u}) {
            CAPTURE(escape);
            test::rar29_ppm_stream second;
            auto packed = second.assume_escape(escape).block(true, 4, 0).text(b).code(2).finish();
            auto results = extract_all(test::rar4_archive(
                {{"a.txt", first, a_text.size(), crc_of(a_text), false}, {"b.txt", std::move(packed), b.size(), crc_of(b), true}},
                true));
            REQUIRE(results.size() == 2);
            CHECK(results[0].data == bytes_of(a_text));
            // Coded with escape byte 2, as if the failing header had not set AB, b.txt
            // decodes to other bytes and fails its CRC (unrar 7.00: checksum error).
            if (escape == 0xAB) {
                CHECK(results[1].data == bytes_of(b));
            } else {
                CHECK_FALSE(results[1].data.has_value());
            }
        }
    }
}

// Old RAR format (< v1.50) tests
TEST_SUITE("RarArchive - Old RAR Format") {
    // testdata/rar/v14/make_v14.py writes the layout unrar lists as "RAR 1.4"; the
    // expected names, times and attributes are unrar lt's.
    TEST_CASE("RAR 1.4 archives list and extract stored members as unrar does") {
        const auto path = test::rar_dir() / "v14" / "stored.rar";
        auto archive = rar_archive::open(path);
        REQUIRE(archive.has_value());
        CHECK((*archive)->version() == rar::OLD);
        CHECK_FALSE((*archive)->is_solid());
        CHECK_FALSE((*archive)->is_multivolume());
        const auto& files = (*archive)->files();
        REQUIRE(files.size() == 3);

        struct row {
            const char* name;
            std::string content;
            int day, hour, minute, second;
            bool directory, readonly;
        };
        const row rows[] = {
            {"HELLO.TXT", "Hello, old RAR 1.4 archive!\r\n", 15, 12, 34, 56, false, false},
            {"DOCS", "", 14, 8, 0, 0, true, false},
            {"DOCS/README.TXT", "Stored before RAR 1.50.\r\n", 14, 8, 0, 2, false, true},
        };
        for (size_t i = 0; i < files.size(); ++i) {
            const auto& file = files[i];
            const auto& want = rows[i];
            CAPTURE(file.name);
            CHECK(file.name == want.name);
            CHECK(file.is_directory == want.directory);
            CHECK_FALSE(file.is_encrypted);
            CHECK(file.uncompressed_size == want.content.size());
            CHECK(file.compressed_size == want.content.size());
            CHECK(file.datetime.year() == 1993);
            CHECK(file.datetime.month() == 6);
            CHECK(file.datetime.day() == want.day);
            CHECK(file.datetime.hour() == want.hour);
            CHECK(file.datetime.minute() == want.minute);
            CHECK(file.datetime.second() == want.second);
            CHECK(file.attribs.archive == !want.directory);
            CHECK(file.attribs.readonly == want.readonly);
            auto data = (*archive)->extract(file);
            REQUIRE(data.has_value());
            CHECK(std::string(data->begin(), data->end()) == want.content);
        }

        auto bytes = test::read_file(path);
        // The main header's solid flag.
        bytes[6] |= 0x08;
        auto solid = rar_archive::open(byte_span(bytes));
        REQUIRE(solid.has_value());
        CHECK((*solid)->is_solid());
        auto hello = (*solid)->extract((*solid)->files().front());
        REQUIRE(hello.has_value());
        CHECK(hello->size() == 29);
        // HELLO.TXT marked as continued from or in another volume. Crate does not load the
        // later volumes of a RAR 1.4 set.
        for (const u8 split : {u8{0x01}, u8{0x02}}) {
            CAPTURE(int(split));
            auto volume = test::read_file(path);
            // The first file header follows the main header, whose size includes the mark.
            volume[read_u16_le(volume.data() + 4) + 17u] = split;
            size_t asked = 0;
            auto set = rar_archive::open(byte_span(volume), [&](unsigned, const std::string&) {
                ++asked;
                return volume;
            });
            REQUIRE(set.has_value());
            CHECK(asked == 0);
            CHECK((*set)->is_multivolume());
            CHECK((*set)->volume_count() == 1);
            REQUIRE((*set)->files().size() == 3);
            auto part = (*set)->extract((*set)->files().front());
            ::test::check_error(part, error_code::TruncatedArchive);
            auto readme = (*set)->extract((*set)->files().back());
            REQUIRE(readme.has_value());
        }
        // A changed byte of HELLO.TXT fails its 16-bit checksum.
        bytes[static_cast<size_t>(files.front().folder_offset)] ^= 1;
        auto changed = rar_archive::open(byte_span(bytes));
        REQUIRE(changed.has_value());
        auto bad = (*changed)->extract((*changed)->files().front());
        ::test::check_error(bad, error_code::InvalidChecksum);
    }

    TEST_CASE("RAR 1.4 packed members decode as RAR 1.5, other versions and encryption fail with the reason") {
        auto packed = rar_archive::open(test::rar_dir() / "v14" / "packed.rar");
        REQUIRE(packed.has_value());
        const auto& files = (*packed)->files();
        REQUIRE(files.size() == 3);
        // unrar unpacks PACKED.BIN with the RAR 1.5 algorithm, to 02 02 02 02 (unrar p),
        // and rejects OLD.BIN's version.
        CHECK(files[0].name == "PACKED.BIN");
        auto data = (*packed)->extract(files[0]);
        REQUIRE(data.has_value());
        CHECK(*data == byte_vector{2, 2, 2, 2});
        CHECK(files[1].name == "OLD.BIN");
        data = (*packed)->extract(files[1]);
        ::test::check_error(data, error_code::UnsupportedVersion);
        CHECK(files[2].name == "AFTER.TXT");
        data = (*packed)->extract(files[2]);
        REQUIRE(data.has_value());
        CHECK(std::string(data->begin(), data->end()) == "After the packed members.\r\n");

        // RAR 1.4 encryption, which Crate does not decrypt, with or without a password.
        for (const char* password : {"", "secret"}) {
            CAPTURE(password);
            auto encrypted = rar_archive::open(test::rar_dir() / "v14" / "encrypted.rar");
            REQUIRE(encrypted.has_value());
            (*encrypted)->set_password(password);
            const auto& members = (*encrypted)->files();
            REQUIRE(members.size() == 3);
            // Whatever the version byte says.
            for (size_t i : {0u, 1u}) {
                CAPTURE(members[i].name);
                CHECK(members[i].name == (i == 0 ? "SECRET.TXT" : "OLDSECRET.TXT"));
                CHECK(members[i].is_encrypted);
                auto secret = (*encrypted)->extract(members[i]);
                ::test::check_error(secret, error_code::EncryptionError);
                CHECK(secret.error().message().find("RAR 1.3") != std::string_view::npos);
            }
            CHECK_FALSE(members[2].is_encrypted);
            auto plain = (*encrypted)->extract(members[2]);
            REQUIRE(plain.has_value());
            CHECK(std::string(plain->begin(), plain->end()) == "Plain text.\r\n");
        }
    }
}


namespace {
    // A RAR5 header: its CRC-32, then its size field and the rest, given in body.
    void append_v5_header(byte_vector& data, const byte_vector& body) {
        const u32 crc = eval_crc_32(body);
        for (unsigned i = 0; i < 4; ++i) data.push_back(static_cast<u8>(crc >> (8 * i)));
        data.insert(data.end(), body.begin(), body.end());
    }
}

TEST_SUITE("RarArchive - Service Headers") {
    TEST_CASE("Encrypted, damaged and short RAR5 comments are ignored") {
        for (const auto mode : {"encrypted", "malformed", "short", "valid"}) {
            const std::string kind = mode;
            CAPTURE(kind);
            byte_vector data(std::begin(rar::V5_SIGNATURE), std::end(rar::V5_SIGNATURE));
            append_v5_header(data, {3, 1, 0, 0});
            byte_vector extra;
            if (kind == "encrypted") {
                extra = {36, 1, 0, 0, 15};
                extra.resize(37, 0); // salt and IV
            }
            if (kind == "malformed") extra = {2, 1, 0};
            byte_vector body{0, 3, 3, static_cast<byte>(extra.size()), 3, 0,
                             static_cast<byte>(kind == "short" ? 4 : 3), 0, 0, 0, 3, 'C', 'M', 'T'};
            body.insert(body.end(), extra.begin(), extra.end());
            body.front() = static_cast<byte>(body.size() - 1);
            append_v5_header(data, body);
            data.insert(data.end(), {'a', 'b', 'c'});
            append_v5_header(data, {3, 5, 0, 0});
            auto archive = rar_archive::open(data);
            REQUIRE(archive);
            CHECK((*archive)->comment() == (kind == "valid" ? "abc" : ""));
        }
    }

    TEST_CASE("Version and owner records fit within their own RAR5 headers") {
        for (byte type : {rar::V5_FILE, rar::V5_SERVICE}) {
            for (byte kind : {byte{4}, byte{6}}) {
                CAPTURE(unsigned(type));
                CAPTURE(unsigned(kind));
                byte_vector data(std::begin(rar::V5_SIGNATURE), std::end(rar::V5_SIGNATURE));
                append_v5_header(data, {3, 1, 0, 0});
                append_v5_header(data, {16, type, 3, 3, 1, 0, 1, 0, 0, 0, 3, 'C', 'M', 'T', 2, kind, 1});
                data.push_back('x');
                auto opened = rar_archive::open(data);
                if (type == rar::V5_FILE) {
                    ::test::check_error(opened, error_code::InvalidHeader);
                } else {
                    REQUIRE(opened);
                    CHECK_FALSE((*opened)->has_comment());
                }
            }
        }
    }

    TEST_CASE("A RAR5 comment with a bad data CRC is ignored") {
        byte_vector data(std::begin(rar::V5_SIGNATURE), std::end(rar::V5_SIGNATURE));
        append_v5_header(data, {3, 1, 0, 0});
        append_v5_header(data, {16, 3, 2, 1, 4, 1, 0, 0, 0, 0, 0, 0, 0, 3, 'C', 'M', 'T'});
        data.push_back('x');
        auto opened = rar_archive::open(data);
        REQUIRE(opened);
        CHECK_FALSE((*opened)->has_comment());
    }

    TEST_CASE("A RAR 1.4 filename fits inside the file header") {
        // A 21-byte header declares a four-byte name. Only the payload follows.
        const byte_vector volume{'R','E','~','^',7,0,0, 4,0,0,0, 4,0,0,0, 0x1a,0x0c, 21,0,
                                 0,0,0,0, 32,0,2,4,0, 'b','o','d','y'};
        ::test::check_error(rar_archive::open(volume), error_code::InvalidHeader);
    }

    TEST_CASE("Required RAR5 header fields must fit within their own header") {
        for (const auto& body : std::vector<byte_vector>{{2, 1, 0}, {3, 4, 0, 0}, {3, 1, 0, 2}, {7, 1, 1, 3, 0, 2, 1, 1}}) {
            byte_vector data(std::begin(rar::V5_SIGNATURE), std::end(rar::V5_SIGNATURE));
            append_v5_header(data, body);
            append_v5_header(data, {3, 5, 0, 0});
            ::test::check_error(rar_archive::open(data), error_code::InvalidHeader);
        }
    }

    TEST_CASE("Comment accessor") {
        // A RAR5 archive of a main header and an end header, each 3 bytes after its size:
        // type (1 main, 5 end), header flags, then archive or end flags.
        byte_vector archive_data = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};
        append_v5_header(archive_data, {0x03, 0x01, 0x00, 0x00});
        append_v5_header(archive_data, {0x03, 0x05, 0x00, 0x00});

        auto archive = rar_archive::open(archive_data);
        REQUIRE(archive.has_value());
        CHECK((*archive)->files().empty());
        CHECK((*archive)->has_comment() == false);
        CHECK((*archive)->comment().empty());
    }
}

TEST_SUITE("RarArchive - Malformed Headers") {
    // testdata/rar/bad/make_bad.py describes each input. A header or data area that runs
    // past the input fails open as truncated, and a RAR4 header size below 7 as a broken
    // header. Incomplete member fields fail the open. Damaged service records may be skipped.
    TEST_CASE("RAR rejects malformed member headers and skips damaged service blocks") {
        struct expected {
            const char* name;
            std::vector<std::string> members;
            // A member other than ok.txt and ok2.txt extracts empty or fails with this.
            std::optional<error_code> other = error_code::TruncatedArchive;
            bool encrypted = false;
            std::string comment = {};
        };
        const std::vector<std::pair<const char*, error_code>> failing = {
            {"v4_name_past_header.rar", error_code::InvalidHeader},
            {"v4_salt_short.rar", error_code::InvalidHeader},
            {"v5_name_past_header.rar", error_code::InvalidHeader},
            {"v5_fields_past_header.rar", error_code::InvalidHeader},
            {"v5_extra_past_header.rar", error_code::InvalidHeader},
            {"v5_crypt_record_short.rar", error_code::InvalidHeader},
            {"v5_redir_past_record.rar", error_code::InvalidHeader},
            {"huge_redir.rar", error_code::InvalidHeader},
            {"wrap_v5_main.rar", error_code::TruncatedArchive},
            {"wrap_cmt_end.rar", error_code::TruncatedArchive},
            {"wrap_v4_file.rar", error_code::TruncatedArchive},
            {"v4_salt_eof.rar", error_code::TruncatedArchive},
            {"v4_newsub_wrap.rar", error_code::TruncatedArchive},
            {"v4_header_past_end.rar", error_code::TruncatedArchive},
            {"v4_block_past_end.rar", error_code::TruncatedArchive},
            {"v4_short_block.rar", error_code::InvalidHeader},
            {"v5_file_data_wrap.rar", error_code::TruncatedArchive},
            {"v5_service_data_wrap.rar", error_code::TruncatedArchive},
            {"v5_unknown_data_wrap.rar", error_code::TruncatedArchive},
            {"v5_split_data_past_end.rar", error_code::TruncatedArchive},
        };
        for (const auto& [name, code] : failing) {
            const std::string fixture = name;
            CAPTURE(fixture);
            ::test::check_error(rar_archive::open(test::rar_dir() / "bad" / name), code);
        }
        const std::vector<expected> cases = {
            {"loop_v5_extra.rar", {"a"}},
            {"huge_cmt.rar", {}},
            {"v4_long_short.rar", {"ok.txt", "ok2.txt"}},
            {"v5_crypt_data_wrap.rar", {"ok.txt"}},
            {"v5_cmt_twice.rar", {"ok.txt"}, error_code::TruncatedArchive, false, "first"},
            {"v5_cmt_past_header.rar", {"ok.txt"}},
            {"v5_extra_gap.rar", {"ok.txt", "b", "ok2.txt"}, std::nullopt, true},
            {"v5_extra_zero_record.rar", {"ok.txt", "b", "ok2.txt"}, std::nullopt},
            {"v5_extra_type_past_record.rar", {"ok.txt", "b", "ok2.txt"}, std::nullopt},
        };
        for (const auto& c : cases) {
            const std::string fixture = c.name;
            CAPTURE(fixture);
            auto archive = rar_archive::open(test::rar_dir() / "bad" / c.name);
            REQUIRE(archive.has_value());
            CHECK((*archive)->comment() == c.comment);
            std::vector<std::string> names;
            for (const auto& file : (*archive)->files()) names.push_back(file.name);
            CHECK(names == c.members);
            for (const auto& file : (*archive)->files()) {
                CAPTURE(file.name);
                auto data = (*archive)->extract(file);
                if (file.name == "ok.txt" || file.name == "ok2.txt") {
                    REQUIRE(data.has_value());
                    CHECK(std::string(data->begin(), data->end()) == "hello\n");
                    continue;
                }
                CHECK(file.is_encrypted == c.encrypted);
                if (c.encrypted) {
                    CHECK_FALSE(data.has_value());
                } else if (c.other) {
                    // The data area of the member runs past the input.
                    ::test::check_error(data, *c.other);
                } else {
                    // The ignored record leaves an ordinary empty file.
                    REQUIRE(data.has_value());
                    CHECK(data->empty());
                }
            }
        }
        auto encrypted = rar_archive::open(test::rar_dir() / "bad" / "v5_crypt_data_wrap.rar");
        REQUIRE(encrypted.has_value());
        CHECK((*encrypted)->is_header_encrypted());
    }

    TEST_CASE("A RAR volume whose header runs past its end fails the set as truncated") {
        struct set {
            std::filesystem::path first;
            const char* bad_volume;
        };
        for (const auto& [first, bad_volume] :
             {set{test::rar_dir() / "unrar_test_17.part1.rar", "wrap_v5_main.rar"},
              set{test::rar_dir() / "libarchive" / "test_read_format_rar_multivolume.part0001.rar",
                  "wrap_v4_file.rar"}}) {
            CAPTURE(first);
            const auto data = test::read_file(first);
            auto alone = rar_archive::open(byte_span(data));
            REQUIRE(alone.has_value());
            REQUIRE((*alone)->files().size() == 1);
            unsigned requested = 0;
            auto archive = rar_archive::open(data, [&](unsigned volume, const std::string&) {
                ++requested;
                return volume == 1 ? test::read_file(test::rar_dir() / "bad" / bad_volume) : byte_vector{};
            });
            CHECK(requested == 1);
            ::test::check_error(archive, error_code::TruncatedArchive);
        }
    }

    TEST_CASE("RAR split parts join the oldest member of their name still waiting for one") {
        // bad/make_bad.py: parts of 6 and 9 bytes wait; 3 ends the first, 2 and 4 end
        // the second, and 5, with no member waiting, starts its own.
        auto archive = rar_archive::open(test::rar_dir() / "bad" / "v5_split_queue.rar");
        REQUIRE(archive.has_value());
        std::vector<std::pair<std::string, u64>> listed;
        for (const auto& file : (*archive)->files()) listed.emplace_back(file.name, file.compressed_size);
        CHECK(listed == std::vector<std::pair<std::string, u64>>{{"a", 9}, {"a", 15}, {"a", 5}});
    }

    TEST_CASE("RAR volumes load in time linear in the members and volumes" * doctest::timeout(10)) {
        // The first volume holds many members and one split across every later volume.
        // Its members each continue a part from an earlier volume, so all of them take
        // part in the first volume's check.
        constexpr unsigned members = 100000;
        constexpr unsigned volumes = 100000;
        auto volume = [](std::initializer_list<std::pair<u8, std::string>> files, unsigned repeat) {
            byte_vector data{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00};
            append_v5_header(data, {3, 1, 0, 1});
            for (unsigned i = 0; i < repeat; ++i) {
                for (const auto& [flags, name] : files) {
                    const auto label = repeat > 1 ? name + std::to_string(i) : name;
                    byte_vector body{static_cast<u8>(8 + label.size()), 2, flags, 0, 0, 0, 0, 0};
                    body.push_back(static_cast<u8>(label.size()));
                    body.insert(body.end(), label.begin(), label.end());
                    append_v5_header(data, body);
                }
            }
            return data;
        };
        auto first = volume({{0x08, "m"}}, members);
        const auto split = volume({{0x10, "s"}}, 1);
        // Its file header after the signature and the archive header.
        first.insert(first.end(), split.begin() + 16, split.end());
        const auto middle = volume({{0x18, "s"}}, 1);
        const auto last = volume({{0x08, "s"}}, 1);
        auto archive = rar_archive::open(first, [&](unsigned number, const std::string&) {
            return number + 1 < volumes ? middle : number + 1 == volumes ? last : byte_vector{};
        });
        REQUIRE(archive.has_value());
        CHECK((*archive)->volume_count() == volumes);
        CHECK((*archive)->files().size() == members + 1);
    }

    TEST_CASE("RAR split members join their parts in time linear in the header count" * doctest::timeout(10)) {
        // Every header continues a part and is continued, each under its own name.
        constexpr unsigned count = 40000;
        byte_vector data{'R', 'a', 'r', '!', 0x1a, 0x07, 0x01, 0x00};
        auto header = [&](std::initializer_list<u8> fields, const std::string& name) {
            byte_vector body{static_cast<u8>(fields.size() + 1 + name.size())};
            body.insert(body.end(), fields);
            body.push_back(static_cast<u8>(name.size()));
            body.insert(body.end(), name.begin(), name.end());
            append_v5_header(data, body);
        };
        append_v5_header(data, {3, 1, 0, 0});  // archive header
        for (unsigned i = 0; i < count; ++i) {
            // file header, split before and after; flags, sizes, attributes, method, host
            header({2, 0x18, 0, 0, 0, 0, 0}, std::to_string(i));
        }
        auto archive = rar_archive::open(data);
        REQUIRE(archive.has_value());
        CHECK((*archive)->files().size() == count);
    }
}

// Encrypted archives: testdata/rar/crypt (see its README) and the unrar tests that use a
// password. Sizes and CRC-32 values are those of unrar's output.
namespace {
    std::filesystem::path crypt_dir() {
        return test::rar_dir() / "crypt";
    }

    std::unique_ptr<rar_archive> open_rar(const std::filesystem::path& path, const std::string& password = {}) {
        auto archive = rar_archive::open(path);
        REQUIRE(archive.has_value());
        if (!password.empty()) (*archive)->set_password(password);
        return std::move(*archive);
    }

    result_t<byte_vector> extract_member(rar_archive& archive, std::string_view name) {
        const auto& files = archive.files();
        const auto entry = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
        REQUIRE(entry != files.end());
        return archive.extract(*entry);
    }

    std::string hex(const u8* data, size_t size) {
        static constexpr char digits[] = "0123456789abcdef";
        std::string out;
        for (size_t i = 0; i < size; ++i) {
            out += digits[data[i] >> 4];
            out += digits[data[i] & 15];
        }
        return out;
    }

    struct crypt_row {
        std::filesystem::path archive;
        std::string password;
        std::string member;
        size_t size;
        u32 crc;
    };

    void check_rows(const std::vector<crypt_row>& rows) {
        for (const auto& row : rows) {
            CAPTURE(row.archive);
            CAPTURE(row.member);
            auto archive = open_rar(row.archive, row.password);
            auto data = extract_member(*archive, row.member);
            CHECK_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
            if (!data) continue;
            CHECK(data->size() == row.size);
            CHECK(eval_crc_32(*data) == row.crc);
        }
    }

    const std::string LONG_PASSWORD = "correct horse battery staple, 39 chars!";
    const std::string NATIONAL_PASSWORD = "\xc5\xbc\xc3\xb3\xc5\x82\xc4\x87";  // "zolc" with Polish marks, UTF-8
}

TEST_SUITE("RarArchive - Encryption") {
    TEST_CASE("RAR 3.x keys derive as unrar derives them") {
        // Values from crypt_fixtures.py, whose archives unrar extracts. The long password hits the
        // SHA-1 quirk; a plain SHA-1 gives key d09a286d224f019bd684da93cfbc667f for it.
        struct kdf_case {
            std::string password;
            bool salted;
            std::string key;
            std::string iv;
        };
        const std::vector<kdf_case> cases = {
            {"password", true, "413960312dec09cdfb250251fe1be37c", "e32ca60bca0ab1c28908804ee237a3a8"},
            {"password", false, "9bde0a0b8000e732fe25f1ba7e77012c", "353b447f82c586792fc594e64c4e67f9"},
            {LONG_PASSWORD, true, "7fffc11044da342e94a29be310932883", "447af907f4a537674fb8ee8bd225c36d"},
            {NATIONAL_PASSWORD, true, "a0384eb098c21827f9f4a8b0361d0b40", "d1cb730afefbb577b3bf33d4b7523e34"},
        };
        const u8 salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        for (const auto& c : cases) {
            CAPTURE(c.password);
            CAPTURE(c.salted);
            const auto keys = crypto::derive_rar3_keys(c.password, c.salted ? salt : nullptr);
            CHECK(hex(keys.key.data(), keys.key.size()) == c.key);
            CHECK(hex(keys.iv.data(), keys.iv.size()) == c.iv);
        }
    }

    TEST_CASE("RAR 3.x members decrypt with unrar's keys") {
        check_rows({
            {crypt_dir() / "test_read_format_rar4_encrypted.rar", "password", "b.txt", 18, 0xa9fa1485},
            {crypt_dir() / "test_read_format_rar_encryption_data.rar", "12345678", "foo.txt", 16, 0xa6ad865c},
            {crypt_dir() / "test_read_format_rar_encryption_data.rar", "12345678", "bar.txt", 16, 0xcd90e2be},
            {crypt_dir() / "rar3_crypt.rar", "password", "pad00.bin", 32, 0x1c2e737f},
            {crypt_dir() / "rar3_crypt.rar", "password", "nosalt.txt", 25, 0xfb608ac4},
            {crypt_dir() / "rar3_crypt.rar", "password", "tail.txt", 17, 0xa1a9f02d},
            {crypt_dir() / "rar3_long.rar", LONG_PASSWORD, "long.txt", 14, 0x8b93a1f5},
            {test::rar_dir() / "unrar_test_22.rar", NATIONAL_PASSWORD, "IMG_0758.jpeg", 143984, 0xa5e4c86c},
        });
    }

    TEST_CASE("Decrypted RAR data keeps its final bytes") {
        // Cipher block padding is not PKCS #7: the member size alone bounds the data.
        for (const u8 last : {u8{0}, u8{1}}) {
            CAPTURE(int(last));
            auto archive = open_rar(crypt_dir() / "rar3_crypt.rar", "password");
            auto data = extract_member(*archive, last ? "pad01.bin" : "pad00.bin");
            REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
            byte_vector expected(32);
            for (size_t i = 0; i < 31; ++i) expected[i] = static_cast<u8>(i);
            expected[31] = last;
            CHECK(*data == expected);
        }
    }

    TEST_CASE("RAR5 encrypted members check their CRC in MAC form") {
        check_rows({
            {test::rar_dir() / "unrar_test_04.rar", "qwerty", "IMG_0762.jpeg", 84937, 0x49f7dec6},
            {test::rar_dir() / "unrar_test_04.rar", "qwerty", "IMG_0796.jpeg", 72846, 0x61d95912},
            {crypt_dir() / "test_read_format_rar5_encrypted.rar", "password", "b.txt", 18, 0xa9fa1485},
            {crypt_dir() / "rar7_crypt.rar", "password", "text.txt", 2299, 0xb1d646c0},
            {crypt_dir() / "rar7_crypt.rar", "password", "empty.txt", 0, 0},
            {crypt_dir() / "rar5_crypt.rar", "password", "pad01.bin", 32, 0x6b2943e9},
            {crypt_dir() / "rar5_crypt.rar", "password", "nocheck.txt", 18, 0xcdeaf1ce},
            {crypt_dir() / "rar5_crypt.rar", "password", "nomac.txt", 10, 0x83dc8fb6},
            {crypt_dir() / "rar5_crypt.rar", "password", "badsum.txt", 20, 0x35d994d1},
        });
        // A split member checks the MAC of its first packed part.
        auto split = rar_archive::open_multivolume(crypt_dir() / "rar7_split.part1.rar");
        REQUIRE(split.has_value());
        (*split)->set_password("password");
        auto data = extract_member(**split, "split.bin");
        REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
        CHECK(data->size() == 2500);
        CHECK(eval_crc_32(*data) == 0x6d35188d);
    }

    TEST_CASE("RAR5 verify_password compares unrar's password check value") {
        const std::vector<std::pair<std::filesystem::path, std::string>> cases = {
            {test::rar_dir() / "unrar_test_04.rar", "qwerty"},
            {crypt_dir() / "test_read_format_rar5_encrypted.rar", "password"},
            {crypt_dir() / "rar7_crypt.rar", "password"},
            {crypt_dir() / "rar5_crypt.rar", "password"},
        };
        for (const auto& [path, password] : cases) {
            CAPTURE(path);
            auto archive = open_rar(path);
            CHECK((*archive).verify_password(password));
            CHECK_FALSE((*archive).verify_password(password + "x"));
            CHECK_FALSE((*archive).verify_password(""));
        }
    }

    TEST_CASE("RAR archives with encrypted headers fail to open with EncryptionError") {
        // Crate does not decrypt headers, so no password can help. The crafted archives
        // hold plain headers after the flag, which must not be read as members either.
        const std::vector<std::filesystem::path> encrypted = {
            test::rar_dir() / "unrar_test_05.rar",
            test::rar_dir() / "unrar_test_19.rar",
            crypt_dir() / "test_read_format_rar5_encrypted_filenames.rar",
            crypt_dir() / "test_read_format_rar5_solid_encrypted_filenames.rar",
            crypt_dir() / "rar5_headers_flagged.rar",
            crypt_dir() / "test_read_format_rar4_encrypted_filenames.rar",
            crypt_dir() / "test_read_format_rar4_solid_encrypted_filenames.rar",
            crypt_dir() / "test_read_format_rar_encryption_header.rar",
            crypt_dir() / "rar3_headers_flagged.rar",
        };
        for (const auto& path : encrypted) {
            CAPTURE(path);
            const auto data = test::read_file(path);
            for (int way = 0; way < 3; ++way) {
                CAPTURE(way);
                auto archive = way == 0 ? rar_archive::open(path)
                             : way == 1 ? rar_archive::open(byte_span(data))
                                        : rar_archive::open_multivolume(path);
                ::test::check_error(archive, error_code::EncryptionError);
                CHECK_FALSE(archive.error().message().empty());
            }
        }
    }

    TEST_CASE("RAR members before a header encryption flag list, and extract_all says why it stops") {
        // rar5_headers_late.rar: plain.txt, the encryption header (with the check value of
        // "password"), then hidden.txt, which Crate cannot see.
        auto archive = open_rar(crypt_dir() / "rar5_headers_late.rar");
        CHECK(archive->is_header_encrypted());
        REQUIRE(archive->files().size() == 1);
        CHECK(archive->files().front().name == "plain.txt");
        CHECK_FALSE(archive->all_extractable());
        CHECK(archive->verify_password("password"));
        CHECK_FALSE(archive->verify_password("wrong"));
        test::temp_directory scratch;
        auto extract_all_code = [&]() -> std::optional<error_code> {
            auto status = archive->extract_all(scratch.path);
            if (status) return std::nullopt;
            return status.error().code();
        };
        CHECK(extract_all_code() == error_code::EncryptionError);
        archive->set_password("wrong");
        CHECK(extract_all_code() == error_code::InvalidPassword);
        archive->set_password("password");
        CHECK(extract_all_code() == error_code::EncryptionError);
        CHECK(std::filesystem::is_empty(scratch.path));
    }

    TEST_CASE("Every member of the encrypted RAR archives extracts as unrar's or fails with its code") {
        // Without a password an encrypted member needs one. With a wrong one, RAR5's check
        // value names it; otherwise the random data fails to decode or to match its CRC.
        constexpr auto needs_password = error_code::PasswordRequired;
        constexpr auto wrong_password = error_code::InvalidPassword;
        constexpr auto bad_data = error_code::InvalidChecksum;
        constexpr auto unsupported = error_code::EncryptionError;
        struct member_row {
            std::string name;
            size_t size;
            u32 crc;
            std::optional<error_code> without_password;  // none: extracts
            std::optional<error_code> with_password;
            std::optional<error_code> with_wrong_password;
            bool check_with_password = true;
        };
        struct archive_rows {
            std::filesystem::path path;
            std::string password;
            std::vector<member_row> members;
        };
        const std::vector<archive_rows> archives = {
            // RAR 3.x
            {crypt_dir() / "test_read_format_rar4_encrypted.rar", "password", {
                {"a.txt", 18, 0xee5a6e55, {}, {}, {}},
                {"b.txt", 18, 0xa9fa1485, needs_password, {}, bad_data},
                {"c.txt", 18, 0x949a3d35, {}, {}, {}},
                {"d.txt", 18, 0x26bae125, needs_password, bad_data, bad_data},  // "password2"
            }},
            // The later members decode only once RAR 2.9 solid decoding keeps its tables
            // across members; the case below checks them.
            {crypt_dir() / "test_read_format_rar4_solid_encrypted.rar", "password", {
                {"a.txt", 18, 0xee5a6e55, needs_password, {}, bad_data},
                {"b.txt", 18, 0xa9fa1485, needs_password, {}, bad_data, false},
                {"c.txt", 18, 0x949a3d35, needs_password, {}, bad_data, false},
                {"d.txt", 18, 0x26bae125, needs_password, {}, bad_data, false},
            }},
            {crypt_dir() / "test_read_format_rar_encryption_data.rar", "12345678", {
                {"foo.txt", 16, 0xa6ad865c, needs_password, {}, bad_data},
                {"bar.txt", 16, 0xcd90e2be, needs_password, {}, bad_data},
            }},
            {crypt_dir() / "rar3_crypt.rar", "password", {
                {"plain.txt", 14, 0x06a8af7a, {}, {}, {}},
                {"pad01.bin", 32, 0x6b2943e9, needs_password, {}, bad_data},
                {"pad00.bin", 32, 0x1c2e737f, needs_password, {}, bad_data},
                {"nosalt.txt", 25, 0xfb608ac4, needs_password, {}, bad_data},
                {"tail.txt", 17, 0xa1a9f02d, needs_password, {}, bad_data},
            }},
            {crypt_dir() / "rar3_long.rar", LONG_PASSWORD, {
                {"long.txt", 14, 0x8b93a1f5, needs_password, {}, bad_data},
            }},
            {crypt_dir() / "rar3_old_crypt.rar", "password", {
                {"old.txt", 19, 0, unsupported, unsupported, unsupported},
            }},
            {test::rar_dir() / "unrar_test_22.rar", NATIONAL_PASSWORD, {
                {"IMG_0758.jpeg", 143984, 0xa5e4c86c, needs_password, {}, bad_data},
            }},
            // RAR5
            {test::rar_dir() / "unrar_test_04.rar", "qwerty", {
                {"IMG_0762.jpeg", 84937, 0x49f7dec6, needs_password, {}, wrong_password},
                {"IMG_0796.jpeg", 72846, 0x61d95912, needs_password, {}, wrong_password},
            }},
            {crypt_dir() / "test_read_format_rar5_encrypted.rar", "password", {
                {"a.txt", 18, 0xee5a6e55, {}, {}, {}},
                {"b.txt", 18, 0xa9fa1485, needs_password, {}, wrong_password},
                {"c.txt", 18, 0x949a3d35, {}, {}, {}},
                {"d.txt", 18, 0x26bae125, needs_password, wrong_password, wrong_password},  // "password2"
            }},
            {crypt_dir() / "test_read_format_rar5_solid_encrypted.rar", "password", {
                {"a.txt", 18, 0xee5a6e55, needs_password, {}, wrong_password},
                {"b.txt", 18, 0xa9fa1485, needs_password, {}, wrong_password},
                {"c.txt", 18, 0x949a3d35, needs_password, {}, wrong_password},
                {"d.txt", 18, 0x26bae125, needs_password, {}, wrong_password},
            }},
            {crypt_dir() / "rar7_crypt.rar", "password", {
                {"text.txt", 2299, 0xb1d646c0, needs_password, {}, wrong_password},
                {"empty.txt", 0, 0, needs_password, {}, wrong_password},
            }},
            {crypt_dir() / "rar5_crypt.rar", "password", {
                {"plain.txt", 14, 0x06a8af7a, {}, {}, {}},
                {"pad01.bin", 32, 0x6b2943e9, needs_password, {}, wrong_password},
                {"nocheck.txt", 18, 0xcdeaf1ce, needs_password, {}, bad_data},
                {"nomac.txt", 10, 0x83dc8fb6, needs_password, {}, wrong_password},
                {"badsum.txt", 20, 0x35d994d1, needs_password, {}, bad_data},
            }},
            {crypt_dir() / "rar5_bad_crypt.rar", "password", {
                // Still encrypted, so without a password it needs one first (rar-crypto.md 4).
                {"v1.txt", 10, 0, needs_password, unsupported, unsupported},
                {"kdf25.txt", 13, 0, unsupported, unsupported, unsupported},
            }},
        };
        for (const auto& a : archives) {
            CAPTURE(a.path);
            std::vector<std::string> names;
            for (const auto& m : a.members) names.push_back(m.name);
            for (const auto* password : {"", "wrong", a.password.c_str()}) {
                CAPTURE(std::string(password));
                auto archive = open_rar(a.path, password);
                std::vector<std::string> listed;
                for (const auto& file : archive->files()) listed.push_back(file.name);
                CHECK(listed == names);
                for (const auto& m : a.members) {
                    CAPTURE(m.name);
                    if (password == a.password.c_str() && !m.check_with_password) continue;
                    const auto& expected = *password == 0 ? m.without_password
                                         : std::string(password) == "wrong" ? m.with_wrong_password
                                         : m.with_password;
                    auto data = extract_member(*archive, m.name);
                    if (expected) {
                        ::test::check_error(data, *expected);
                        CHECK_FALSE(data.error().message().empty());
                        if (*expected == bad_data) {
                            CHECK(data.error().message().find("wrong password") != std::string_view::npos);
                        }
                    } else {
                        REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                        CHECK(data->size() == m.size);
                        CHECK(eval_crc_32(*data) == m.crc);
                    }
                }
            }
        }
    }

    TEST_CASE("RAR 3.x solid encrypted members after the first decrypt and decode") {
        check_rows({
            {crypt_dir() / "test_read_format_rar4_solid_encrypted.rar", "password", "b.txt", 18, 0xa9fa1485},
            {crypt_dir() / "test_read_format_rar4_solid_encrypted.rar", "password", "c.txt", 18, 0x949a3d35},
            {crypt_dir() / "test_read_format_rar4_solid_encrypted.rar", "password", "d.txt", 18, 0x26bae125},
        });
    }

    TEST_CASE("Solid encrypted RAR members extract in any order") {
        for (const char* file : {"test_read_format_rar4_solid_encrypted.rar", "test_read_format_rar5_solid_encrypted.rar"}) {
            CAPTURE(std::string(file));
            // Out of order, the encrypted members before the target decrypt and decode again.
            auto archive = open_rar(crypt_dir() / file, "password");
            const std::vector<std::pair<std::string, u32>> order = {
                {"d.txt", 0x26bae125}, {"b.txt", 0xa9fa1485}, {"c.txt", 0x949a3d35}, {"a.txt", 0xee5a6e55}};
            for (const auto& [name, crc] : order) {
                CAPTURE(name);
                auto data = extract_member(*archive, name);
                REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                CHECK(eval_crc_32(*data) == crc);
            }
            // A predecessor needs the password too.
            auto locked = open_rar(crypt_dir() / file);
            auto data = extract_member(*locked, "d.txt");
            ::test::check_error(data, error_code::PasswordRequired);
        }
    }

    TEST_CASE("RAR passwords count up to their 127th character") {
        // unrar and RAR 7 use the first 127 characters of a password: the whole password
        // and its first 127 characters open these, its first 126 do not.
        std::string very_long;
        for (int i = 0; i < 200; ++i) very_long += static_cast<char>('a' + i % 26);
        struct row {
            std::string file;
            size_t size;
            u32 crc;
            error_code cut_short;
        };
        const row rows[] = {
            {"rar3_200.rar", 15, 0xb9bed2fd, error_code::InvalidChecksum},
            {"rar7_200.rar", 19, 0xcfaff5f2, error_code::InvalidPassword},
        };
        for (const auto& r : rows) {
            CAPTURE(r.file);
            for (const size_t length : {size_t{200}, size_t{127}}) {
                CAPTURE(length);
                auto archive = open_rar(crypt_dir() / r.file, very_long.substr(0, length));
                auto data = extract_member(*archive, "long.txt");
                CHECK_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                if (!data) continue;
                CHECK(data->size() == r.size);
                CHECK(eval_crc_32(*data) == r.crc);
            }
            auto archive = open_rar(crypt_dir() / r.file, very_long.substr(0, 126));
            auto data = extract_member(*archive, "long.txt");
            ::test::check_error(data, r.cut_short);
        }
        // Characters, not bytes, count: a two-byte character is one.
        std::string national;
        for (int i = 0; i < 130; ++i) national += "\xc5\xbc";
        CHECK(crypto::rar5_password_bytes(national) == national.substr(0, 254));
        CHECK(crypto::rar3_password_units(national).size() == 254);
        CHECK(crypto::rar5_password_bytes("password") == "password");
    }

    TEST_CASE("RAR 3.x passwords count UTF-16 units, as WinRAR does") {
        // 126 characters, then U+1F600, a surrogate pair in UTF-16 units 127 and 128: the
        // cut after unit 127 keeps the high surrogate only.
        const std::string emoji = "\xf0\x9f\x98\x80";
        const std::string pair_password = std::string(126, 'p') + emoji + "tail";
        const auto cut = crypto::rar3_password_units(pair_password);
        CHECK(cut.size() == 254);
        if (cut.size() >= 254) CHECK(hex(cut.data() + 250, 4) == "70003dd8");
        // One character fewer before it keeps the whole pair.
        const auto whole = crypto::rar3_password_units(std::string(125, 'p') + emoji + "tail");
        CHECK(whole.size() == 254);
        if (whole.size() >= 254) CHECK(hex(whole.data() + 250, 4) == "3dd800de");
        // 100 of them are 200 units: 63 pairs and a high surrogate.
        std::string many;
        for (int i = 0; i < 100; ++i) many += emoji;
        CHECK(crypto::rar3_password_units(many).size() == 254);

        // crypt_fixtures.py derives the key from the same 127 units (Python's UTF-16).
        auto archive = open_rar(crypt_dir() / "rar3_pair_cut.rar", pair_password);
        auto data = extract_member(*archive, "pair.txt");
        CHECK_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
        if (data) CHECK(eval_crc_32(*data) == 0xeb1fa0b7);
    }

    TEST_CASE("Members encrypted with another password extract with it") {
        check_rows({
            {crypt_dir() / "test_read_format_rar4_encrypted.rar", "password2", "d.txt", 18, 0x26bae125},
            {crypt_dir() / "test_read_format_rar5_encrypted.rar", "password2", "d.txt", 18, 0x26bae125},
        });
    }

    TEST_CASE("extract_all writes encrypted RAR members with the password and needs one without") {
        auto archive = open_rar(crypt_dir() / "rar3_crypt.rar");
        test::temp_directory scratch;
        auto status = archive->extract_all(scratch.path);
        ::test::check_error(status, error_code::PasswordRequired);
        archive->set_password("password");
        status = archive->extract_all(scratch.path);
        REQUIRE_MESSAGE(status.has_value(), std::string(status ? "" : status.error().message()));
        CHECK(eval_crc_32(test::read_file(scratch.path / "nosalt.txt")) == 0xfb608ac4);
        CHECK(eval_crc_32(test::read_file(scratch.path / "pad01.bin")) == 0x6b2943e9);
    }

    TEST_CASE("RAR hash and cipher primitives match their reference outputs") {
        using namespace crate::crypto;
        auto from_hex = [](const std::string& text) {
            byte_vector out;
            for (size_t i = 0; i + 1 < text.size(); i += 2) out.push_back(static_cast<u8>(std::stoi(text.substr(i, 2), nullptr, 16)));
            return out;
        };
        // FIPS 180 messages: empty, one block, a 63-byte one whose padding needs a second
        // block, and a million bytes fed in pieces of uneven sizes. Digests from Python hashlib.
        const std::string long_text = "abcdbcdecdefdefgefghfghighijhijkijkljklmjklmnklmnolmnopmnopnopq";
        const std::string million(1000000, 'a');
        struct digest_case {
            std::string message;
            std::string sha1;
            std::string sha256;
        };
        const std::vector<digest_case> digests = {
            {"", "da39a3ee5e6b4b0d3255bfef95601890afd80709",
             "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"},
            {"abc", "a9993e364706816aba3e25717850c26c9cd0d89d",
             "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"},
            {long_text, "b13b8f78cc6f1dc5a0b525864e20ea91e6de4c39",
             "282151602870a0064ce975dd3961716971ece56aff7ed98d0e239bcdc3910f48"},
            {million, "34aa973cd4c4daa4f61eeb2bdbad27316534016f",
             "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"},
        };
        for (const auto& c : digests) {
            CAPTURE(c.message.size());
            const auto* data = reinterpret_cast<const u8*>(c.message.data());
            sha1_hasher sha1;
            sha256_hasher sha256;
            for (size_t pos = 0, piece = 1; pos < c.message.size(); pos += piece, piece = piece * 3 % 127 + 1) {
                piece = std::min(piece, c.message.size() - pos);
                sha1.update(data + pos, piece);
                sha256.update(data + pos, piece);
            }
            const auto d1 = sha1.finish();
            const auto d256 = sha256.finish();
            CHECK(hex(d1.data(), d1.size()) == c.sha1);
            CHECK(hex(d256.data(), d256.size()) == c.sha256);
        }

        // RFC 4231 cases 1, 2 and 6 (a key longer than a block).
        struct hmac_case {
            byte_vector key;
            std::string message;
            std::string mac;
        };
        const std::vector<hmac_case> macs = {
            {byte_vector(20, 0x0b), "Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"},
            {byte_vector{'J', 'e', 'f', 'e'}, "what do ya want for nothing?",
             "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"},
            {byte_vector(131, 0xaa), "Test Using Larger Than Block-Size Key - Hash Key First",
             "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"},
        };
        for (const auto& c : macs) {
            CAPTURE(c.message);
            const auto mac = sha256_hmac(c.key.data(), c.key.size())
                                 .mac(reinterpret_cast<const u8*>(c.message.data()), c.message.size());
            CHECK(hex(mac.data(), mac.size()) == c.mac);
        }

        // PBKDF2-HMAC-SHA256: RFC 7914 (two output blocks) and 4096 iterations.
        struct kdf_case {
            std::string password;
            std::string salt;
            unsigned iterations;
            std::string key;
        };
        const std::vector<kdf_case> kdfs = {
            {"passwd", "salt", 1, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc"
                                  "49ca9cccf179b645991664b39d77ef317c71b845b1e30bd509112041d3a19783"},
            {"Password", "NaCl", 80000, "4ddcd8f60b98be21830cee5ef22701f9641a4418d04c0414aeff08876b34ab56"
                                        "a1d425a1225833549adb841b51c9b3176a272bdebba1d078478f62b397f33c8d"},
            {"password", "salt", 4096, "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
        };
        for (const auto& c : kdfs) {
            CAPTURE(c.password);
            byte_vector key(c.key.size() / 2);
            pbkdf2_hmac_sha256(reinterpret_cast<const u8*>(c.password.data()), c.password.size(),
                               reinterpret_cast<const u8*>(c.salt.data()), c.salt.size(), c.iterations, key.data(),
                               key.size());
            CHECK(hex(key.data(), key.size()) == c.key);
        }

        // NIST SP 800-38A F.2.2 and F.2.6: four-block CBC decryption with AES-128 and AES-256.
        const auto plain = from_hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                                    "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
        std::array<u8, 16> iv{};
        for (size_t i = 0; i < iv.size(); ++i) iv[i] = static_cast<u8>(i);
        struct cbc_case {
            std::string key;
            std::string cipher;
        };
        const std::vector<cbc_case> cbcs = {
            {"2b7e151628aed2a6abf7158809cf4f3c",
             "7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
             "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7"},
            {"603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4",
             "f58c4c04d6e5f1ba779eabfb5f7bfbd69cfc4e967edb808d679f777bc6702c7d"
             "39f23369a9d9bacfa530e26304231461b2eb05e2c39be9fcda6c19078c6a9d1b"},
        };
        for (const auto& c : cbcs) {
            const auto key = from_hex(c.key);
            CAPTURE(key.size());
            auto data = from_hex(c.cipher);
            aes_decoder aes;
            aes.init_decrypt(key.data(), static_cast<unsigned>(key.size() * 8), iv.data());
            aes.decrypt_cbc(data.data(), data.size());
            CHECK(data == plain);
        }
    }

    TEST_CASE("RAR5 password values derive as unrar derives them") {
        // PBKDF2-HMAC-SHA256 of "password" with salt 00..0f at 2^15 iterations, then 16 and 32
        // more (Python hashlib.pbkdf2_hmac), the CRC MAC of 0xa9fa1485 under that hash key,
        // and the check value folded to 8 bytes.
        std::array<u8, 16> salt{};
        for (size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<u8>(i);
        const auto keys = crypto::derive_rar5_keys("password", salt.data(), 15);
        REQUIRE(keys.has_value());
        CHECK(hex(keys->key.data(), 32) == "345bf51b5fe7f1716cfac8af9de4f57d7ceba914be4ebc8a6afbfe88678a10e8");
        CHECK(hex(keys->checksum_key.data(), 32) == "c9399711eeb4f7ca765fe95e8dfdb3cd89deb389b62cd0bc0bdb338c21da853a");
        CHECK(hex(keys->check_source.data(), 32) == "e5444699da10644b10e5cdc8fe9e66867df1c6bb12fc62af8c1461741922d529");
        CHECK(crypto::rar5_tweaked_crc(*keys, 0xa9fa1485) == 0xe9ec2a76);
        const auto check = crypto::rar5_check_value(*keys);
        CHECK(hex(check.data(), check.size()) == "04442c9e2f50b54b");
        CHECK(crypto::rar5_password_matches("password", salt.data(), 15, check.data()));
        CHECK_FALSE(crypto::rar5_password_matches("passwore", salt.data(), 15, check.data()));
        // Above the limit of 2^24 iterations there are no keys.
        CHECK_FALSE(crypto::derive_rar5_keys("password", salt.data(), 25).has_value());
    }

    TEST_CASE("RAR decryptors decrypt whole blocks with the derived keys") {
        // Ciphertexts from crypt_fixtures.py's AES and key derivations.
        const std::string plain = "RAR decryptor test vector, 32 B.";
        auto decrypt = [&](const u8* key, unsigned bits, const u8* iv, const std::string& cipher_hex) {
            byte_vector data;
            for (size_t i = 0; i < cipher_hex.size(); i += 2) data.push_back(static_cast<u8>(std::stoi(cipher_hex.substr(i, 2), nullptr, 16)));
            crypto::aes_decoder aes;
            aes.init_decrypt(key, bits, iv);
            aes.decrypt_cbc(data.data(), data.size());
            return std::string(data.begin(), data.end());
        };
        const u8 salt3[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        const auto keys3 = crypto::derive_rar3_keys("password", salt3);
        CHECK(decrypt(keys3.key.data(), 128, keys3.iv.data(),
                      "8330717ee9a54a671bdc2d2174d87ab112ebfc7e9694d1e98a8b0ea84bd7deb8") == plain);
        std::array<u8, 16> salt5{};
        std::array<u8, 16> iv5{};
        for (size_t i = 0; i < 16; ++i) {
            salt5[i] = static_cast<u8>(i);
            iv5[i] = static_cast<u8>(16 + i);
        }
        const auto keys5 = crypto::derive_rar5_keys("password", salt5.data(), 15);
        REQUIRE(keys5.has_value());
        CHECK(decrypt(keys5->key.data(), 256, iv5.data(),
                      "6fb93b01e20d4983f3109de76cdc3cec10d39ebabad0d080c54ac6e5716d28a0") == plain);
    }

    TEST_CASE("RAR 1.x and 2.0 encryption is reported as unsupported") {
        auto archive = open_rar(crypt_dir() / "rar3_old_crypt.rar", "password");
        auto data = extract_member(*archive, "old.txt");
        ::test::check_error(data, error_code::EncryptionError);
    }
}

// Key derivation against the RAR encryption specification (rar-crypto.md): its known-answer
// tables, the password conventions, the key store, and archives that unrar 7.00 tests.
namespace {
    std::filesystem::path kdf_dir() {
        return test::rar_dir() / "kdf";
    }

    byte_vector unhex(std::string_view text) {
        byte_vector out;
        for (size_t i = 0; i + 1 < text.size(); i += 2) {
            out.push_back(static_cast<u8>(std::stoi(std::string(text.substr(i, 2)), nullptr, 16)));
        }
        return out;
    }

    // The RAR 3.x key from plain SHA-1, without the rewriting of section 2.3, to show which
    // passwords the variant changes.
    std::string plain_sha1_rar3_key(std::string_view password, const u8* salt) {
        auto buffer = crypto::rar3_password_units(password);
        if (salt) buffer.insert(buffer.end(), salt, salt + 8);
        crypto::sha1_hasher sha1;
        for (u32 round = 0; round < crypto::RAR3_HASH_ROUNDS; ++round) {
            sha1.update(buffer.data(), buffer.size());
            const u8 number[3] = {static_cast<u8>(round), static_cast<u8>(round >> 8), static_cast<u8>(round >> 16)};
            sha1.update(number, 3);
        }
        const auto digest = sha1.finish();
        std::array<u8, 16> key{};
        for (size_t i = 0; i < 16; ++i) key[i] = digest[(i / 4) * 4 + 3 - i % 4];
        return hex(key.data(), key.size());
    }

    const std::string LATIN1_PASSWORD = "M\xc3\xb6tley Cr\xc3\xbc" "e \xc3\xb1 \xc3\x9f \xc3\xa9";
    const std::string CJK_PASSWORD = "\xe5\xaf\x86\xe7\xa0\x81\xe3\x83\x91\xe3\x82\xb9\xe3\x83\xaf\xe3\x83\xbc"
                                     "\xe3\x83\x89\xeb\xb9\x84\xeb\xb0\x80\xeb\xb2\x88\xed\x98\xb8";
    const std::string ASTRAL_PASSWORD = "a\xf0\x9f\x98\x80" "b\xf0\x9d\x84\x9e" "c";  // a U+1F600 b U+1D11E c

    // 300 characters, "abcd" U+00E9 "fghij" repeated: 127 of them are 140 UTF-8 bytes.
    std::string long_kdf_password(size_t chars = 300) {
        static const char* const pieces[] = {"a", "b", "c", "d", "\xc3\xa9", "f", "g", "h", "i", "j"};
        std::string out;
        for (size_t i = 0; i < chars; ++i) out += pieces[i % 10];
        return out;
    }

    // The password without its last character (not byte).
    std::string without_last_char(std::string text) {
        while (!text.empty() && (static_cast<u8>(text.back()) & 0xC0) == 0x80) text.pop_back();
        if (!text.empty()) text.pop_back();
        return text;
    }

    // Walks the encrypted headers after the plain ones and checks that each decrypts, under
    // keys derived from the password, to a header whose CRC holds. Returns how many did.
    size_t check_rar3_encrypted_headers(const byte_vector& data, const std::string& password) {
        // Signature, then the plain main header with flag 0x0080.
        size_t at = 7;
        REQUIRE(data.size() > at + 7);
        REQUIRE(data[at + 2] == 0x73);
        REQUIRE((data[at + 3] & 0x80) != 0);
        at += size_t{data[at + 5]} | size_t{data[at + 6]} << 8;
        size_t checked = 0;
        while (at + 8 + 16 <= data.size()) {
            const u8* salt = data.data() + at;
            const auto keys = crypto::derive_rar3_keys(password, salt);
            at += 8;
            byte_vector first(data.begin() + static_cast<std::ptrdiff_t>(at), data.begin() + static_cast<std::ptrdiff_t>(at + 16));
            crypto::aes_decoder aes;
            aes.init_decrypt(keys.key.data(), 128, keys.iv.data());
            aes.decrypt_cbc(first.data(), first.size());
            const size_t size = size_t{first[5]} | size_t{first[6]} << 8;
            const size_t padded = (size + 15) / 16 * 16;
            REQUIRE(size >= 7);
            REQUIRE(at + padded <= data.size());
            byte_vector header(data.begin() + static_cast<std::ptrdiff_t>(at),
                               data.begin() + static_cast<std::ptrdiff_t>(at + padded));
            aes.init_decrypt(keys.key.data(), 128, keys.iv.data());
            aes.decrypt_cbc(header.data(), header.size());
            const u32 crc = eval_crc_32(byte_span(header.data() + 2, size - 2)) & 0xFFFF;
            CHECK(crc == (u32{header[0]} | u32{header[1]} << 8));
            ++checked;
            const u8 type = header[2];
            const u16 flags = static_cast<u16>(header[3] | header[4] << 8);
            at += padded;
            if (type == 0x7B) break;
            if (flags & 0x8000) {
                u64 packed = u64{header[7]} | u64{header[8]} << 8 | u64{header[9]} << 16 | u64{header[10]} << 24;
                if (type == 0x74 && (flags & 0x0100)) {
                    packed |= (u64{header[32]} | u64{header[33]} << 8 | u64{header[34]} << 16 | u64{header[35]} << 24) << 32;
                }
                at += static_cast<size_t>(packed);
            }
        }
        return checked;
    }

    u64 read_test_vint(const u8* data, size_t size, size_t& at) {
        u64 value = 0;
        for (unsigned shift = 0; at < size && shift < 70; shift += 7) {
            const u8 byte = data[at++];
            value |= u64{byte & 0x7Fu} << shift;
            if ((byte & 0x80) == 0) break;
        }
        return value;
    }

    size_t check_rar5_encrypted_headers(const byte_vector& data, const std::string& password) {
        size_t at = 8;
        // The plain archive encryption header (type 4).
        size_t pos = at + 4;
        const u64 size = read_test_vint(data.data(), data.size(), pos);
        const size_t end = pos + static_cast<size_t>(size);
        REQUIRE(read_test_vint(data.data(), data.size(), pos) == 4);
        read_test_vint(data.data(), data.size(), pos);                    // header flags
        CHECK(read_test_vint(data.data(), data.size(), pos) == 0);        // encryption version
        const u64 flags = read_test_vint(data.data(), data.size(), pos);
        const unsigned kdf_count = data[pos++];
        const u8* salt = data.data() + pos;
        pos += 16;
        const auto keys = crypto::derive_rar5_keys(password, salt, kdf_count);
        REQUIRE(keys.has_value());
        if (flags & 1) {
            CHECK(crypto::rar5_check_value_usable(data.data() + pos, data.data() + pos + 8));
            CHECK(crypto::rar5_check_value_matches(*keys, data.data() + pos));
        }
        at = end;
        size_t checked = 0;
        while (at + 32 <= data.size()) {
            const u8* iv = data.data() + at;
            at += 16;
            byte_vector first(data.begin() + static_cast<std::ptrdiff_t>(at), data.begin() + static_cast<std::ptrdiff_t>(at + 16));
            crypto::aes_decoder aes;
            aes.init_decrypt(keys->key.data(), 256, iv);
            aes.decrypt_cbc(first.data(), first.size());
            size_t field = 4;
            const u64 header_size = read_test_vint(first.data(), first.size(), field);
            const size_t whole = field + static_cast<size_t>(header_size);
            const size_t padded = (whole + 15) / 16 * 16;
            REQUIRE(at + padded <= data.size());
            byte_vector header(data.begin() + static_cast<std::ptrdiff_t>(at),
                               data.begin() + static_cast<std::ptrdiff_t>(at + padded));
            aes.init_decrypt(keys->key.data(), 256, iv);
            aes.decrypt_cbc(header.data(), header.size());
            const u32 stored = u32{header[0]} | u32{header[1]} << 8 | u32{header[2]} << 16 | u32{header[3]} << 24;
            CHECK(eval_crc_32(byte_span(header.data() + 4, whole - 4)) == stored);
            ++checked;
            const u64 type = read_test_vint(header.data(), whole, field);
            const u64 header_flags = read_test_vint(header.data(), whole, field);
            if (header_flags & 1) read_test_vint(header.data(), whole, field);
            const u64 data_size = (header_flags & 2) ? read_test_vint(header.data(), whole, field) : 0;
            at += padded + static_cast<size_t>(data_size);
            if (type == 5) break;
        }
        return checked;
    }
}

TEST_SUITE("RarArchive - Key derivation") {
    TEST_CASE("RAR 3.x keys and IVs match the specification's known answers, plain SHA-1 where it says so") {
        // rar-crypto.md section 6. "plain" is the key plain SHA-1 gives; empty: the same key.
        struct row {
            std::string password;
            bool salted;
            size_t buffer;
            std::string key;
            std::string iv;
            std::string plain;
        };
        const std::string a28(28, 'a');
        const std::string a29(29, 'a');
        const std::string alphabet = "abcdefghijklmnopqrstuvwxyzabcdefghijklm";
        const std::vector<row> rows = {
            {"password", true, 24, "413960312dec09cdfb250251fe1be37c", "e32ca60bca0ab1c28908804ee237a3a8", ""},
            {"password", false, 16, "9bde0a0b8000e732fe25f1ba7e77012c", "353b447f82c586792fc594e64c4e67f9", ""},
            {a28, true, 64, "f8009887429ff1ceceee83ca9d6c1c00", "1af237b407626c97556878de3c0617fe", ""},
            {a28, false, 56, "41aabc193059fd8a88fc58e97e2b913e", "7bbd04f7c9d04c3ce9e39ec535991f45", ""},
            {a29, true, 66, "2ebba12916b1f3bd54f4c64c7116f789", "98ef610a3629b7ea454f6e1d280cc5bb",
             "b5064af42742453f9cb3ca196806d3d4"},
            {a29, false, 58, "3ba8fe4c52657e07a9cb7356bcab9a1a", "e1dee3cde4a010a12e199048a46b628e", ""},
            {alphabet, true, 86, "5fab72207b9e40be7d4ceb93beadc1d4", "e05bb3785290e8b4cb2304ad1b8c8c11",
             "75f85b77e087badcdb4ba6f68032b0bf"},
            {alphabet, false, 78, "e2866ccd06405540e9c08ce72e56069d", "96194fd1f11e7db6060ec9c365dd384a",
             "57c2d217a91c29b6473cc84f88eef81e"},
            // Not in the table: the empty password, from Python's hashlib (plain SHA-1 applies).
            {"", true, 8, "06c08bd5a23cb9ee0033ad83822b9a9a", "dcca3af47a7fafa619536c049dd65641", ""},
            {"", false, 0, "1ca3e7bf37bd395fb33d3391344b4466", "7daa41ef28e12af520dc5b9e0e3317e5", ""},
        };
        const u8 salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        for (const auto& r : rows) {
            CAPTURE(r.password);
            CAPTURE(r.salted);
            CHECK(crypto::rar3_password_units(r.password).size() + (r.salted ? 8 : 0) == r.buffer);
            const auto keys = crypto::derive_rar3_keys(r.password, r.salted ? salt : nullptr);
            CHECK(hex(keys.key.data(), keys.key.size()) == r.key);
            CHECK(hex(keys.iv.data(), keys.iv.size()) == r.iv);
            CHECK(plain_sha1_rar3_key(r.password, r.salted ? salt : nullptr) == (r.plain.empty() ? r.key : r.plain));
        }
    }

    TEST_CASE("RAR5 keys, check values, checksums and tweaked CRCs match the specification's known answers") {
        struct row {
            std::string password;
            unsigned kdf_count;
            std::string key;
            std::string checksum_key;
            std::string check;
            std::string check_sum;
            u32 tweaked;  // of the CRC 0x12345678; 0: not given
        };
        const std::vector<row> rows = {
            {"password", 15, "345bf51b5fe7f1716cfac8af9de4f57d7ceba914be4ebc8a6afbfe88678a10e8",
             "c9399711eeb4f7ca765fe95e8dfdb3cd89deb389b62cd0bc0bdb338c21da853a", "04442c9e2f50b54b", "68c7ecc1",
             0xc7fdaa1c},
            {"password", 0, "e1b08f92be8174d9f442d95d89aa4ccdc311231a4d70d0b854d1548de8fabdfd",
             "2235a82d737d569fa9fdaa1be7f40f0d67a5c96f50bc304b6ff32f29e893b528", "e687d44db814b12a", "2b8a3077",
             0xd56e45ab},
            {"\xd0\xbf\xd0\xb0\xd1\x80\xd0\xbe\xd0\xbb\xd1\x8c", 15,
             "8314470d078b63aba937e511b3f2e7cb11a8b30ab8b37913d35fed0200d6394a",
             "a5ee6a60d60252573fff8f879eb2eddbdd3d5603b3cd758e3c1bce1b92cd0d7e", "342d5237e58f3a5b", "8b8b75dd",
             0x87ff8e55},
            // Not in the table: the empty password, from Python's hashlib.pbkdf2_hmac.
            {"", 15, "9da39d92a648cb0bc8ffcea3f9a0c499fc8f2438829b0b704fa2210fe9848495",
             "f534eddfc6c572a9c0bd4254b6b33134b3111fce636b7cef0719fa0ecfcb9020", "06c421403eee7d2a", "cd840fe2", 0},
        };
        std::array<u8, 16> salt{};
        for (size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<u8>(i);
        for (const auto& r : rows) {
            CAPTURE(r.password);
            CAPTURE(r.kdf_count);
            const auto keys = crypto::derive_rar5_keys(r.password, salt.data(), r.kdf_count);
            REQUIRE(keys.has_value());
            CHECK(hex(keys->key.data(), keys->key.size()) == r.key);
            CHECK(hex(keys->checksum_key.data(), keys->checksum_key.size()) == r.checksum_key);
            const auto check = crypto::rar5_check_value(*keys);
            CHECK(hex(check.data(), check.size()) == r.check);
            const auto sum = unhex(r.check_sum);
            CHECK(crypto::rar5_check_value_usable(check.data(), sum.data()));
            auto damaged = sum;
            damaged[3] ^= 0x01;
            CHECK_FALSE(crypto::rar5_check_value_usable(check.data(), damaged.data()));
            const auto stored = unhex(r.check);
            CHECK(crypto::rar5_check_value_matches(*keys, stored.data()));
            if (r.tweaked) CHECK(crypto::rar5_tweaked_crc(*keys, 0x12345678) == r.tweaked);
            CHECK(crypto::rar5_password_matches(r.password, salt.data(), r.kdf_count, stored.data()));
            CHECK_FALSE(crypto::rar5_password_matches(r.password + "x", salt.data(), r.kdf_count, stored.data()));
        }
        // The key is the 32-byte PBKDF2-HMAC-SHA256 output; the two later values continue its chain.
        std::array<u8, 32> plain{};
        crypto::pbkdf2_hmac_sha256(reinterpret_cast<const u8*>("password"), 8, salt.data(), salt.size(),
                                   (1u << 15) + 32, plain.data(), plain.size());
        const auto keys = crypto::derive_rar5_keys("password", salt.data(), 15);
        REQUIRE(keys.has_value());
        CHECK(plain == keys->check_source);
        // Past the limit of 24 nothing is derived.
        CHECK(crypto::RAR5_KDF_COUNT_LIMIT == 24);
        CHECK_FALSE(crypto::derive_rar5_keys("password", salt.data(), 25).has_value());
        CHECK_FALSE(crypto::rar5_password_matches("password", salt.data(), 25, salt.data()));
    }

    TEST_CASE("The RAR 3.x SHA-1 variant rewrites only whole blocks after the one the buffer completes") {
        // The schedule words 64 to 79 of a block, from the definition in section 2.3.
        auto tail_words = [](const u8* block) {
            std::array<u32, 80> w{};
            for (size_t t = 0; t < 16; ++t) {
                w[t] = u32{block[4 * t]} << 24 | u32{block[4 * t + 1]} << 16 | u32{block[4 * t + 2]} << 8 | block[4 * t + 3];
            }
            for (size_t t = 16; t < 80; ++t) {
                const u32 x = w[t - 3] ^ w[t - 8] ^ w[t - 14] ^ w[t - 16];
                w[t] = x << 1 | x >> 31;
            }
            byte_vector out;
            for (size_t t = 64; t < 80; ++t) {
                for (unsigned b = 0; b < 4; ++b) out.push_back(static_cast<u8>(w[t] >> (8 * b)));
            }
            return out;
        };
        for (const size_t before : {size_t{0}, size_t{1}, size_t{10}, size_t{63}, size_t{64}, size_t{100}}) {
            for (const size_t length : {size_t{0}, size_t{5}, size_t{64}, size_t{65}, size_t{66}, size_t{128},
                                        size_t{130}, size_t{200}, size_t{300}}) {
                CAPTURE(before);
                CAPTURE(length);
                byte_vector prefix(before);
                for (size_t i = 0; i < before; ++i) prefix[i] = static_cast<u8>(0xA0 + i);
                byte_vector buffer(length);
                for (size_t i = 0; i < length; ++i) buffer[i] = static_cast<u8>(i * 7 + 3);
                const byte_vector original = buffer;

                crypto::sha1_hasher varied;
                varied.update(prefix.data(), prefix.size());
                crypto::rar3_hash_and_rewrite(varied, buffer.data(), buffer.size());
                crypto::sha1_hasher plain;
                plain.update(prefix.data(), prefix.size());
                plain.update(original.data(), original.size());
                // What was hashed is the buffer as it was; only the buffer changes.
                CHECK(varied.finish() == plain.finish());

                byte_vector expected = original;
                const size_t first = std::min(length, 64 - before % 64);
                for (size_t at = first; length - at >= 64 && at < length; at += 64) {
                    const auto words = tail_words(original.data() + at);
                    std::copy(words.begin(), words.end(), expected.begin() + static_cast<std::ptrdiff_t>(at));
                }
                CHECK(buffer == expected);
                // A buffer changes only when a whole block follows the bytes that complete the
                // one already begun.
                CHECK((buffer != original) == (length >= first + 64));
            }
        }
    }

    TEST_CASE("RAR password bytes: UTF-16 units with surrogate pairs for RAR 3.x, UTF-8 code points for RAR5") {
        CHECK(hex(crypto::rar3_password_units("ab").data(), 4) == "61006200");
        const auto latin = crypto::rar3_password_units("\xc3\xa9");  // U+00E9
        CHECK(hex(latin.data(), latin.size()) == "e900");
        const auto cjk = crypto::rar3_password_units("\xe5\xaf\x86");  // U+5BC6
        CHECK(hex(cjk.data(), cjk.size()) == "c65b");
        const auto astral = crypto::rar3_password_units(ASTRAL_PASSWORD);
        CHECK(hex(astral.data(), astral.size()) == "61003dd800de620034d81edd6300");
        // A byte that is not UTF-8 is the character of its value; so are the bytes of an
        // overlong form or an encoded surrogate.
        const auto stray = crypto::rar3_password_units("a\xff\xc0\xaf\xed\xa0\x80");
        CHECK(hex(stray.data(), stray.size()) == "6100ff00c000af00ed00a0008000");
        CHECK(crypto::rar3_password_units("").empty());
        // The cut: 127 units, of the long password the first 127 characters.
        const auto long_units = crypto::rar3_password_units(long_kdf_password());
        CHECK(long_units == crypto::rar3_password_units(long_kdf_password(127)));
        CHECK(long_units.size() == 254);

        CHECK(crypto::rar5_password_bytes(ASTRAL_PASSWORD) == ASTRAL_PASSWORD);
        CHECK(crypto::rar5_password_bytes(long_kdf_password()) == long_kdf_password(127));
        CHECK(crypto::rar5_password_bytes(long_kdf_password()).size() == 127 + 13);
        // 126 characters and U+1F600 keep the whole emoji (vectors/crypto/pair5.rar).
        const std::string pair = std::string(126, 'p') + "\xf0\x9f\x98\x80" + "tail";
        CHECK(crypto::rar5_password_bytes(pair) == pair.substr(0, 130));
        CHECK(crypto::rar5_password_bytes(std::string(127, 'x') + "\xff") == std::string(127, 'x'));
        CHECK(crypto::rar5_password_bytes("").empty());
    }

    TEST_CASE("The RAR key store derives once per salt and forgets the least recently used past its capacity") {
        crypto::rar_key_store store;
        store.use_password("password");
        auto salt_of = [](unsigned n) {
            std::array<u8, 16> salt{};
            for (size_t i = 0; i < salt.size(); ++i) salt[i] = static_cast<u8>(n >> (8 * (i % 4)));
            salt[15] = 0x5A;
            return salt;
        };
        const auto a = salt_of(1);
        const auto b = salt_of(2);
        // The same salt is derived once, with the values of a fresh derivation.
        const auto first = store.rar5(a.data(), 0);
        const auto again = store.rar5(a.data(), 0);
        REQUIRE(first.has_value());
        REQUIRE(again.has_value());
        CHECK(store.derivations() == 1);
        const auto fresh = crypto::derive_rar5_keys("password", a.data(), 0);
        CHECK(first->key == fresh->key);
        CHECK(again->checksum_key == fresh->checksum_key);
        // Another salt, or another KDF count for the same salt, is another derivation.
        CHECK(store.rar5(b.data(), 0)->key == crypto::derive_rar5_keys("password", b.data(), 0)->key);
        CHECK(store.derivations() == 2);
        CHECK(store.rar5(a.data(), 1)->key == crypto::derive_rar5_keys("password", a.data(), 1)->key);
        CHECK(store.derivations() == 3);
        // RAR 3.x salts and the unsalted case are kept apart from each other and from RAR5.
        const u8 salt3[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        CHECK(hex(store.rar3(salt3).key.data(), 16) == "413960312dec09cdfb250251fe1be37c");
        CHECK(hex(store.rar3(salt3).iv.data(), 16) == "e32ca60bca0ab1c28908804ee237a3a8");
        CHECK(store.derivations() == 4);
        CHECK(hex(store.rar3(nullptr).key.data(), 16) == "9bde0a0b8000e732fe25f1ba7e77012c");
        CHECK(store.derivations() == 5);
        // Nothing is derived past the KDF limit.
        CHECK_FALSE(store.rar5(a.data(), 25).has_value());
        CHECK(store.derivations() == 5);

        // Full: a new salt replaces the one used least recently.
        store.use_password("password");
        constexpr size_t capacity = crypto::rar_key_store::CAPACITY;
        for (unsigned n = 0; n < capacity; ++n) CHECK(store.rar5(salt_of(100 + n).data(), 0).has_value());
        CHECK(store.derivations() == 5 + capacity);
        CHECK(store.rar5(salt_of(100).data(), 0).has_value());  // used again: now the newest
        CHECK(store.derivations() == 5 + capacity);
        CHECK(store.rar5(salt_of(999).data(), 0).has_value());  // replaces salt 101
        CHECK(store.derivations() == 6 + capacity);
        CHECK(store.rar5(salt_of(100).data(), 0).has_value());
        CHECK(store.rar5(salt_of(999).data(), 0).has_value());
        CHECK(store.derivations() == 6 + capacity);
        CHECK(store.rar5(salt_of(101).data(), 0).has_value());
        CHECK(store.derivations() == 7 + capacity);

        // A new password forgets every key.
        store.use_password("other");
        const auto other = store.rar5(a.data(), 0);
        CHECK(store.derivations() == 8 + capacity);
        CHECK(other->key == crypto::derive_rar5_keys("other", a.data(), 0)->key);
        CHECK(other->key != first->key);

        // Threads asking for one salt all get its keys.
        store.use_password("password");
        std::vector<std::array<u8, 32>> seen(8);
        std::vector<std::thread> threads;
        for (size_t t = 0; t < seen.size(); ++t) {
            threads.emplace_back([&, t] { seen[t] = store.rar5(b.data(), 2)->key; });
        }
        for (auto& thread : threads) thread.join();
        const auto expected = crypto::derive_rar5_keys("password", b.data(), 2)->key;
        for (const auto& key : seen) CHECK(key == expected);
        CHECK(store.rar5(b.data(), 2)->key == expected);
    }

    TEST_CASE("The RAR 3.x hashed buffer is allocated once, so no copy of the password is left unwiped") {
        // The password units and the salt share one allocation: growing the vector for the
        // salt would free a block holding the password without wiping it.
        const u8 salt[8] = {1, 2, 3, 4, 5, 6, 7, 8};
        for (const size_t units : {size_t{123}, size_t{124}, size_t{127}, size_t{130}}) {
            CAPTURE(units);
            const std::string password(units, 'k');
            size_t largest = 0;
            size_t total = 0;
            {
                test::allocation_watch watch;
                const auto keys = crypto::derive_rar3_keys(password, salt);
                largest = watch.largest();
                total = watch.total();
            }
            CHECK(largest == 2 * crypto::RAR3_PASSWORD_UNITS + crypto::RAR3_SALT_BYTES);
            CHECK(total == largest);
            auto buffer = crypto::rar3_password_units(password);
            const auto capacity = buffer.capacity();
            buffer.insert(buffer.end(), salt, salt + 8);
            CHECK(buffer.capacity() == capacity);
        }
    }

    TEST_CASE("Threads asking the RAR key store for one salt at once share one derivation") {
        std::array<u8, 16> salt{};
        salt.fill(0x77);
        const u8 salt3[8] = {9, 8, 7, 6, 5, 4, 3, 2};
        for (const bool rar5 : {true, false}) {
            CAPTURE(rar5);
            crypto::rar_key_store store;
            store.use_password("password");
            constexpr size_t THREADS = 8;
            std::vector<std::array<u8, 16>> seen(THREADS);
            std::latch start(THREADS);
            std::vector<std::thread> threads;
            for (size_t t = 0; t < THREADS; ++t) {
                threads.emplace_back([&, t] {
                    start.arrive_and_wait();
                    if (rar5) {
                        const auto keys = store.rar5(salt.data(), 15);
                        std::copy(keys->key.begin(), keys->key.begin() + 16, seen[t].begin());
                    } else {
                        seen[t] = store.rar3(salt3).key;
                    }
                });
            }
            for (auto& thread : threads) thread.join();
            CHECK(store.derivations() == 1);
            for (const auto& key : seen) CHECK(key == seen.front());
            if (rar5) {
                CHECK(hex(seen.front().data(), 16) ==
                      hex(crypto::derive_rar5_keys("password", salt.data(), 15)->key.data(), 16));
            } else {
                CHECK(seen.front() == crypto::derive_rar3_keys("password", salt3).key);
            }
        }
    }

    TEST_CASE("A RAR key request that runs out of memory leaves nothing for later requests to wait on" *
              doctest::skip(!test::allocation_failure_throws)) {
        // The store copies its 64 MiB password for each derivation. Under the limit below that
        // copy cannot be made, so the first request throws std::bad_alloc; a later request for
        // the same salt must then derive the keys rather than wait for that request.
        constexpr size_t SIZE = size_t{64} << 20;
        std::array<u8, 16> salt{};
        salt.fill(0x31);
        // Left allocated if the later request never returns, since its thread still uses it.
        auto* store = new crypto::rar_key_store;
        store->use_password(std::string(SIZE, 'p'));
        bool threw = false;
        {
            test::address_space_limit limit(size_t{8} << 20);
            if (!limit.active()) {
                delete store;
                return;
            }
            test::free_blocks_taken taken(SIZE + 1);
            try {
                (void)store->rar5(salt.data(), 4);
            } catch (const std::bad_alloc&) {
                threw = true;
            }
        }
        REQUIRE(threw);
        CHECK(store->derivations() == 0);
        std::promise<bool> done;
        auto result = done.get_future();
        std::thread([store, salt, done = std::move(done)]() mutable {
            const bool derived = store->rar5(salt.data(), 4).has_value();
            done.set_value(derived);
        }).detach();
        const bool returned = result.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
        REQUIRE(returned);
        CHECK(result.get());
        CHECK(store->derivations() == 1);
        delete store;
    }

    TEST_CASE("RAR 3.x archives with ASCII, Latin-1, CJK, astral-plane and long passwords decrypt as unrar's") {
        // make_kdf.py writes them; unrar 7.00 `unrar t` passes each but r3_astral.rar, whose
        // password units hold surrogate pairs (unrar for Linux hashes one unit per character).
        struct row {
            std::string file;
            std::string password;
        };
        const std::vector<row> rows = {
            {"r3_ascii.rar", "Tr0ub4dor&3 x"},
            {"r3_latin1.rar", LATIN1_PASSWORD},
            {"r3_cjk.rar", CJK_PASSWORD},
            {"r3_astral.rar", ASTRAL_PASSWORD},
            {"r3_long.rar", long_kdf_password()},
            {"r3_long.rar", long_kdf_password(127)},
        };
        for (const auto& r : rows) {
            CAPTURE(r.file);
            CAPTURE(r.password.size());
            auto archive = open_rar(kdf_dir() / r.file, r.password);
            for (const auto& [name, crc] : {std::pair{"salted.txt", 0x9c8a6c07u}, std::pair{"unsalted.txt", 0x3478b2b4u}}) {
                CAPTURE(std::string(name));
                auto data = extract_member(*archive, name);
                REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                CHECK(data->size() == 44);
                CHECK(eval_crc_32(*data) == crc);
            }
            // Without a password, and with one character fewer (127 kept, then 126).
            auto locked = open_rar(kdf_dir() / r.file);
            ::test::check_error(extract_member(*locked, "salted.txt"), error_code::PasswordRequired);
            const auto shorter = r.password.size() > 200 ? long_kdf_password(126) : without_last_char(r.password);
            auto wrong = open_rar(kdf_dir() / r.file, shorter);
            auto data = extract_member(*wrong, "salted.txt");
            ::test::check_error(data, error_code::InvalidChecksum);
            CHECK(data.error().message().find("wrong password") != std::string_view::npos);
        }
        // The Unix convention, one unit per character (its low 16 bits), which unrar for Linux
        // accepts: Crate holds surrogate pairs, so the member fails its CRC, but the derivation
        // from those units gives the key that decrypts it.
        auto archive = open_rar(kdf_dir() / "r3_astral_low16.rar", ASTRAL_PASSWORD);
        auto data = extract_member(*archive, "salted.txt");
        ::test::check_error(data, error_code::InvalidChecksum);
        const auto bytes = test::read_file(kdf_dir() / "r3_astral_low16.rar");
        // The member's salt and data follow its name; the end block is the last 7 bytes.
        const size_t data_at = bytes.size() - 7 - 48;
        std::string low16;
        for (const char32_t c : {U'a', U'\U0001F600', U'b', U'\U0001D11E', U'c'}) {
            const auto unit = static_cast<u16>(c & 0xFFFF);
            detail::append_utf8(low16, unit >= 0xD800 && unit <= 0xDFFF ? U'?' : unit);
        }
        auto units = crypto::rar3_password_units(low16);
        REQUIRE(units.size() == 10);
        CHECK(hex(units.data(), units.size()) == "610000f662001ed16300");
        const auto keys = crypto::derive_rar3_keys(low16, bytes.data() + data_at - 8);
        byte_vector packed(bytes.begin() + static_cast<std::ptrdiff_t>(data_at), bytes.end() - 7);
        crypto::aes_decoder aes;
        aes.init_decrypt(keys.key.data(), 128, keys.iv.data());
        aes.decrypt_cbc(packed.data(), packed.size());
        CHECK(eval_crc_32(byte_span(packed.data(), 44)) == 0x9c8a6c07);
    }

    TEST_CASE("RAR5 archives written by rar 7.00 decrypt with ASCII, Latin-1, CJK, astral-plane and long passwords") {
        struct row {
            std::string file;
            std::string password;
        };
        const std::vector<row> rows = {
            {"v5_ascii.rar", "Tr0ub4dor&3 x"},
            {"v5_latin1.rar", LATIN1_PASSWORD},
            {"v5_cjk.rar", CJK_PASSWORD},
            {"v5_astral.rar", ASTRAL_PASSWORD},
            {"v5_long.rar", long_kdf_password()},
            {"v5_long.rar", long_kdf_password(127)},
            {"v5_solid.rar", LATIN1_PASSWORD},
        };
        for (const auto& r : rows) {
            CAPTURE(r.file);
            CAPTURE(r.password.size());
            auto unlocked = open_rar(kdf_dir() / r.file, r.password);
            for (const auto& [name, size, crc] : {std::tuple{"q.txt", size_t{27}, 0x3fd40550u},
                                                   std::tuple{"t.txt", size_t{3481}, 0xd67d5581u}}) {
                CAPTURE(std::string(name));
                auto data = extract_member(*unlocked, name);
                REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                CHECK(data->size() == size);
                CHECK(eval_crc_32(*data) == crc);
            }
            auto archive = open_rar(kdf_dir() / r.file);
            CHECK(archive->verify_password(r.password));
            ::test::check_error(extract_member(*archive, "t.txt"), error_code::PasswordRequired);
            // One character fewer fails the check value.
            const auto shorter = r.password.size() > 200 ? long_kdf_password(126) : without_last_char(r.password);
            CHECK_FALSE(archive->verify_password(shorter));
            archive->set_password(shorter);
            ::test::check_error(extract_member(*archive, "q.txt"), error_code::InvalidPassword);
            archive->set_password(r.password);
            auto data = extract_member(*archive, "q.txt");
            REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
            CHECK(eval_crc_32(*data) == 0x3fd40550);
        }
    }

    TEST_CASE("RAR5 KDF counts above 24 and encryption versions above 0 fail with EncryptionError naming them") {
        // rar5_bad_crypt.rar: v1.txt has encryption version 1, kdf25.txt KDF count 25. Neither
        // derives a key; listing still shows them as encrypted, so without a password v1.txt
        // needs one first (rar-crypto.md section 4).
        const auto bytes = test::read_file(crypt_dir() / "rar5_bad_crypt.rar");
        for (const char* password : {"", "password"}) {
            for (const bool in_memory : {false, true}) {
                CAPTURE(std::string(password));
                CAPTURE(in_memory);
                std::unique_ptr<rar_archive> archive;
                if (in_memory) {
                    auto opened = rar_archive::open(byte_span(bytes));
                    REQUIRE(opened.has_value());
                    archive = std::move(*opened);
                    if (*password) archive->set_password(password);
                } else {
                    archive = open_rar(crypt_dir() / "rar5_bad_crypt.rar", password);
                }
                for (const auto& [name, named] : {std::pair{"v1.txt", "version 1"}, std::pair{"kdf25.txt", "count 25"}}) {
                    CAPTURE(std::string(name));
                    auto data = extract_member(*archive, name);
                    REQUIRE_FALSE(data.has_value());
                    if (*password == 0 && std::string_view(name) == "v1.txt") {
                        CHECK(data.error().code() == error_code::PasswordRequired);
                        continue;
                    }
                    CHECK(data.error().code() == error_code::EncryptionError);
                    CHECK(data.error().message().find(named) != std::string_view::npos);
                }
                for (const auto& file : archive->files()) CHECK(file.is_encrypted);
                CHECK(archive->verify_password("password"));  // no usable check value to compare
            }
        }
    }

    TEST_CASE("Encrypted RAR headers decrypt under the derived keys to headers whose CRCs hold") {
        // Crate does not decrypt headers when it opens an archive, but the derivations must
        // still produce the keys that do: RAR 3.x from libarchive's archives made by RAR, RAR5
        // from rar 7.00 (-hp).
        CHECK(check_rar3_encrypted_headers(test::read_file(crypt_dir() / "test_read_format_rar4_encrypted_filenames.rar"),
                                           "password") >= 5);
        CHECK(check_rar3_encrypted_headers(test::read_file(crypt_dir() / "test_read_format_rar_encryption_header.rar"),
                                           "12345678") >= 3);
        CHECK(check_rar5_encrypted_headers(test::read_file(kdf_dir() / "v5_hp.rar"), "Tr0ub4dor&3 x") >= 4);
        CHECK(check_rar5_encrypted_headers(test::read_file(kdf_dir() / "v5_hp_cjk.rar"), CJK_PASSWORD) >= 4);
        CHECK(check_rar5_encrypted_headers(test::read_file(crypt_dir() / "test_read_format_rar5_encrypted_filenames.rar"),
                                           "password") >= 5);
        // Opening them fails with EncryptionError, as for every header-encrypted archive.
        for (const auto* file : {"v5_hp.rar", "v5_hp_cjk.rar"}) {
            CAPTURE(std::string(file));
            ::test::check_error(rar_archive::open(kdf_dir() / file), error_code::EncryptionError);
        }
    }
}

// RAR volume sets and empty members from testdata/rar/crypt (see its README). Sizes and
// CRC-32 values are those of unrar's output.
TEST_SUITE("RarArchive - Volume sets and empty members") {
    std::unique_ptr<rar_archive> open_set(const std::filesystem::path& first, const std::string& password = {}) {
        auto archive = rar_archive::open_multivolume(first);
        REQUIRE_MESSAGE(archive.has_value(), std::string(archive ? "" : archive.error().message()));
        if (!password.empty()) (*archive)->set_password(password);
        return std::move(*archive);
    }

    void check_member(rar_archive& archive, std::string_view name, size_t size, u32 crc) {
        CAPTURE(name);
        auto data = extract_member(archive, name);
        CHECK_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
        if (!data) return;
        CHECK(data->size() == size);
        CHECK(eval_crc_32(*data) == crc);
    }

    // stem.part1.rar to stem.partN.rar, numbers padded to width digits.
    std::vector<std::string> part_names(const std::string& stem, size_t count, size_t width) {
        std::vector<std::string> names;
        for (size_t i = 1; i <= count; ++i) {
            auto number = std::to_string(i);
            names.push_back(stem + ".part" + std::string(width - std::min(width, number.size()), '0') + number + ".rar");
        }
        return names;
    }

    // A volume set read into memory, with one bit of byte offset of volume changed if
    // volume is set.
    std::unique_ptr<rar_archive> open_changed(const std::vector<std::string>& names, std::optional<size_t> volume,
                                              size_t offset, const std::string& password) {
        std::vector<byte_vector> volumes;
        for (const auto& name : names) volumes.push_back(test::read_file(crypt_dir() / name));
        if (volume) volumes[*volume][offset] ^= 0x01;
        auto archive = rar_archive::open(volumes[0], [volumes](unsigned n, const std::string&) {
            return n < volumes.size() ? volumes[n] : byte_vector{};
        });
        REQUIRE(archive.has_value());
        if (!password.empty()) (*archive)->set_password(password);
        return std::move(*archive);
    }

    TEST_CASE("RAR volume sets load under part1, part01 and part001 names") {
        // RAR 7 named this 11-volume set part01 to part11.
        auto padded = open_set(crypt_dir() / "rar7_split_solid.part01.rar", "password");
        CHECK(padded->volume_count() == 11);
        CHECK(padded->all_extractable());
        check_member(*padded, "a.txt", 1745, 0x2dc39d0c);

        // Copies of RAR 7's four-volume part1 set under other widths, and under numbers
        // that gain a digit (part8 to part11).
        const std::vector<std::array<std::string, 4>> namings = {
            {"set.part1.rar", "set.part2.rar", "set.part3.rar", "set.part4.rar"},
            {"set.part01.rar", "set.part02.rar", "set.part03.rar", "set.part04.rar"},
            {"set.part001.rar", "set.part002.rar", "set.part003.rar", "set.part004.rar"},
            {"set.part8.rar", "set.part9.rar", "set.part10.rar", "set.part11.rar"},
        };
        for (const auto& names : namings) {
            CAPTURE(names[0]);
            test::temp_directory scratch;
            for (size_t i = 0; i < names.size(); ++i) {
                std::filesystem::copy_file(crypt_dir() / ("rar7_split.part" + std::to_string(i + 1) + ".rar"),
                                           scratch.path / names[i]);
            }
            auto archive = open_set(scratch.path / names[0], "password");
            CHECK(archive->volume_count() == 4);
            check_member(*archive, "split.bin", 2500, 0x6d35188d);
        }
    }

    TEST_CASE("A RAR member whose later volumes are missing fails as truncated") {
        // Only the first volume is opened; the member's data continues in the next one.
        for (const std::string first : {"rar7_split.part1.rar", "rar7_plain_split.part1.rar", "rar3_split_crypt.rar"}) {
            CAPTURE(first);
            auto archive = open_rar(crypt_dir() / first, "password");
            REQUIRE(archive->files().size() == 1);
            auto data = archive->extract(archive->files().front());
            ::test::check_error(data, error_code::TruncatedArchive);
        }
    }

    TEST_CASE("Empty encrypted RAR members extract, and so do the solid members after them") {
        // RAR 7 stores an empty encrypted file with no packed bytes at all.
        struct expected {
            std::string name;
            size_t size;
            u32 crc;
        };
        const std::vector<expected> members = {
            {"a.txt", 1745, 0x2dc39d0c}, {"empty.bin", 0, 0}, {"b.txt", 1149, 0x9f86dfb2}};
        auto check_all = [&](const std::function<std::unique_ptr<rar_archive>()>& open, const std::vector<expected>& all) {
            auto archive = open();
            for (const auto& m : all) check_member(*archive, m.name, m.size, m.crc);
            // A fresh archive decodes the solid members before the last one again.
            auto fresh = open();
            check_member(*fresh, all.back().name, all.back().size, all.back().crc);
            test::temp_directory scratch;
            auto status = open()->extract_all(scratch.path);
            CHECK_MESSAGE(status.has_value(), std::string(status ? "" : status.error().message()));
            for (const auto& m : all) {
                CAPTURE(m.name);
                CHECK(std::filesystem::exists(scratch.path / m.name));
            }
        };
        for (const std::string file : {"rar7_empty_m0.rar", "rar7_empty_solid.rar"}) {
            CAPTURE(file);
            check_all([&] { return open_rar(crypt_dir() / file, "password"); }, members);
        }
        auto split = members;
        split.push_back({"text.txt", 16489, 0xfd5bb3fd});
        check_all([&] { return open_set(crypt_dir() / "rar7_split_solid.part01.rar", "password"); }, split);
    }

    TEST_CASE("Split RAR members check the CRC that their last part holds") {
        struct volume_set {
            std::vector<std::string> volumes;
            std::string password;
            std::string member;
            size_t size;
            u32 crc;
            // Where one bit of the second volume is changed (0: its middle), and whether
            // the data then decodes, so that only the CRC can tell.
            size_t bad_offset;
            bool decodes;
        };
        const auto parts = part_names;
        const std::vector<volume_set> sets = {
            {parts("rar7_split", 4, 1), "password", "split.bin", 2500, 0x6d35188d, 0, true},
            {parts("rar7_split_nocheck", 4, 1), "password", "split.bin", 2500, 0x6d35188d, 0, true},
            {parts("rar7_split_m3", 3, 1), "password", "mid.txt", 3263, 0x04f63be7, 0, false},
            {parts("rar7_plain_split", 3, 1), "", "rand.bin", 2500, 0x059702e1, 0, true},
            {parts("rar7_plain_split_m3", 3, 1), "", "mid.txt", 3263, 0x04f63be7, 0, true},
            // A changed bit at 726 garbles a block of text.txt that still decodes (unrar t: a
            // checksum error); most other bits there give a match distance outside the data.
            {parts("rar7_split_solid", 11, 2), "password", "text.txt", 16489, 0xfd5bb3fd, 726, true},
            {{"rar3_split.rar", "rar3_split.r00", "rar3_split.r01"}, "", "split.bin", 1999, 0x33e86791, 0, true},
            {{"rar3_split_crypt.rar", "rar3_split_crypt.r00", "rar3_split_crypt.r01"}, "password", "split.bin", 1999,
             0x33e86791, 0, true},
        };
        auto open_volumes = [](const volume_set& set, bool bad, const std::string& password) {
            const size_t offset = set.bad_offset ? set.bad_offset
                                                 : std::filesystem::file_size(crypt_dir() / set.volumes[1]) / 2;
            return open_changed(set.volumes, bad ? std::optional<size_t>(1) : std::nullopt, offset, password);
        };
        for (const auto& set : sets) {
            CAPTURE(set.volumes[0]);
            auto archive = open_volumes(set, false, set.password);
            CHECK(archive->volume_count() == set.volumes.size());
            check_member(*archive, set.member, set.size, set.crc);

            auto damaged = extract_member(*open_volumes(set, true, set.password), set.member);
            if (set.decodes) {
                ::test::check_error(damaged, error_code::InvalidChecksum);
            } else {
                CHECK_FALSE(damaged.has_value());
            }
        }
        // Neither has a password check value, so only the CRC can reject a wrong password.
        for (const auto& set : {sets[1], sets[7]}) {
            CAPTURE(set.volumes[0]);
            auto data = extract_member(*open_volumes(set, false, "wrong"), set.member);
            ::test::check_error(data, error_code::InvalidChecksum);
            CHECK(data.error().message().find("wrong password") != std::string_view::npos);
        }
    }

    TEST_CASE("RAR5 replays a failed solid member through the next independent file") {
        // Both changes damage rand.bin. Only the first interrupts decoding.
        for (auto [offset, code] : {std::pair{309u, error_code::InvalidMatchDistance},
                                   std::pair{1981u, error_code::InvalidChecksum}}) {
            CAPTURE(offset);
            for (bool in_order : {true, false}) {
                auto archive = open_changed({"rar7_solid_first.rar"}, 0, offset, "");
                if (in_order) ::test::check_error(extract_member(*archive, "rand.bin"), code);
                if (in_order) check_member(*archive, "a.txt", 1745, 0x2dc39d0c);
                check_member(*archive, "b.txt", 1149, 0x9f86dfb2);
                if (!in_order) check_member(*archive, "a.txt", 1745, 0x2dc39d0c);
            }
        }
    }

    TEST_CASE("RAR 2.9 replays past LZ and PPM failures and checks dependent output") {
        for (bool ppm : {false, true}) {
            auto damaged = test::read_file(test::rar_dir() / "v29" / (ppm ? "ppm_end.rar" : "solid_lz.rar"));
            damaged[ppm ? 66 : 582] ^= 1;
            for (bool in_order : {true, false}) {
                auto archive = rar_archive::open(damaged);
                REQUIRE(archive);
                if (in_order) {
                    ::test::check_error(extract_member(**archive, ppm ? "end_escape.txt" : "a.txt"),
                                        ppm ? error_code::CorruptData : error_code::InvalidMatchDistance);
                    ::test::check_error(extract_member(**archive, ppm ? "after_escape.txt" : "b.txt"),
                                        error_code::InvalidChecksum);
                    if (!ppm) ::test::check_error(extract_member(**archive, "c.txt"), error_code::InvalidChecksum);
                }
                if (ppm) {
                    check_member(**archive, "end_match.txt", 1840, 0x8da851df);
                    check_member(**archive, "after_symbol.txt", 964, 0x27659259);
                } else {
                    check_member(**archive, "d.txt", 1564, 0x7b525128);
                }
            }
        }
    }

    TEST_CASE("A damaged solid RAR member fails alone, and the solid members after it extract") {
        // One bit changed inside rand.bin, the first member: unrar reports its checksum and
        // extracts a.txt and b.txt, which decode from the same solid stream after it.
        struct damaged_set {
            std::vector<std::string> volumes;
            std::string password;
            size_t volume;
            size_t offset;
        };
        const std::vector<damaged_set> sets = {
            {{"rar7_solid_first.rar"}, "", 0, 1000},
            {part_names("rar7_split_first", 4, 1), "", 1, 512},
            {part_names("rar7_split_first_crypt", 5, 1), "password", 1, 522},
        };
        struct expected {
            std::string name;
            size_t size;
            u32 crc;
        };
        const std::vector<expected> members = {
            {"rand.bin", 2500, 0x059702e1}, {"a.txt", 1745, 0x2dc39d0c}, {"b.txt", 1149, 0x9f86dfb2}};
        auto check = [&](rar_archive& archive, const expected& m) {
            if (m.name != "rand.bin") return check_member(archive, m.name, m.size, m.crc);
            auto data = extract_member(archive, m.name);
            ::test::check_error(data, error_code::InvalidChecksum);
        };
        for (const auto& set : sets) {
            CAPTURE(set.volumes[0]);
            // Each member alone, so that the ones after rand.bin decode it again first.
            for (const auto& m : members) check(*open_changed(set.volumes, set.volume, set.offset, set.password), m);
            // All in order on one archive.
            auto archive = open_changed(set.volumes, set.volume, set.offset, set.password);
            for (const auto& m : members) check(*archive, m);
            // extract_all stops at the damaged member.
            test::temp_directory scratch;
            auto status = archive->extract_all(scratch.path);
            ::test::check_error(status, error_code::InvalidChecksum);
        }
        // With no check value, a wrong password fails every member on its own CRC.
        const auto nocheck = part_names("rar7_split_first_crypt_nocheck", 5, 1);
        auto intact = open_changed(nocheck, std::nullopt, 0, "password");
        for (const auto& m : members) check_member(*intact, m.name, m.size, m.crc);
        auto wrong = open_changed(nocheck, std::nullopt, 0, "wrong");
        for (const auto& m : members) {
            CAPTURE(m.name);
            CHECK_FALSE(extract_member(*wrong, m.name).has_value());
            auto fresh = open_changed(nocheck, std::nullopt, 0, "wrong");
            CHECK_FALSE(extract_member(*fresh, m.name).has_value());
        }
    }

    TEST_CASE("RAR5 members that store neither a CRC nor a hash extract unverified, split or not") {
        // As unrar extracts them. The file's CRC is in its last part, so this split member
        // has none, like rar5_nocrc.rar's. RAR writes a CRC on every part or on none; the
        // split set is crafted.
        auto unsplit = open_rar(crypt_dir() / "rar5_nocrc.rar");
        auto single = unsplit->extract(unsplit->files().front());
        REQUIRE(single.has_value());
        CHECK(std::string(single->begin(), single->end()) == "stored without a CRC-32\n");
        auto split = open_changed(part_names("rar7_plain_split_nocrc", 3, 1), std::nullopt, 0, "");
        auto joined = extract_member(*split, "rand.bin");
        REQUIRE(joined.has_value());
        CHECK(joined->size() == 2500);
        CHECK(eval_crc_32(*joined) == 0x059702e1);
    }

    TEST_CASE("RAR volume names follow unrar's rules for case, SFX volumes and old-style numbers") {
        // Copies of RAR 7's rar7_split.part1-4.rar and of rar3_split_crypt.rar/.r00/.r01.
        struct naming {
            std::vector<std::string> names;
            bool rar3;
        };
        const std::vector<naming> namings = {
            {{"x.a8of4.rar", "x.a9of4.rar", "x.a10of4.rar", "x.a11of4.rar"}, false},
            {{"9.rar", "10.rar", "11.rar", "12.rar"}, false},
            {{"s.b1.c09.rar", "s.b1.c10.rar", "s.b1.c11.rar", "s.b1.c12.rar"}, false},
            {{"s9", "s10.rar", "s11.rar", "s12.rar"}, false},
            {{"s.part1.rar", "s.part1.r00", "s.part1.r01"}, true},
            {{"FOO.PART1.RAR", "FOO.PART2.RAR", "FOO.PART3.RAR", "FOO.PART4.RAR"}, false},
            {{"Foo.Part1.rar", "Foo.Part2.rar", "Foo.Part3.rar", "Foo.Part4.rar"}, false},
            {{"s.part1.exe", "s.part2.rar", "s.part3.rar", "s.part4.rar"}, false},
            {{"s.part1", "s.part2", "s.part3", "s.part4"}, false},
            {{"O.RAR", "O.R00", "O.R01"}, true},
            {{"s.exe", "s.r00", "s.r01"}, true},
            {{"s.SFX", "s.r00", "s.r01"}, true},
        };
        const std::vector<std::string> rar3_sources = {"rar3_split_crypt.rar", "rar3_split_crypt.r00", "rar3_split_crypt.r01"};
        for (const auto& n : namings) {
            CAPTURE(n.names[0]);
            test::temp_directory scratch;
            for (size_t i = 0; i < n.names.size(); ++i) {
                const auto source = n.rar3 ? rar3_sources[i] : "rar7_split.part" + std::to_string(i + 1) + ".rar";
                std::filesystem::copy_file(crypt_dir() / source, scratch.path / n.names[i]);
            }
            auto archive = open_set(scratch.path / n.names[0], "password");
            CHECK(archive->volume_count() == n.names.size());
            if (n.rar3) {
                check_member(*archive, "split.bin", 1999, 0x33e86791);
            } else {
                check_member(*archive, "split.bin", 2500, 0x6d35188d);
            }
        }

        // Old-style numbers run from .r00 to .r99, then .s00, keeping the letter's case.
        for (const std::string first : {"v.rar", "V.RAR"}) {
            CAPTURE(first);
            const bool upper = first == "V.RAR";
            test::temp_directory scratch;
            const std::vector<std::pair<unsigned, std::string>> volumes = {
                {1, "v.r00"}, {100, "v.r99"}, {101, "v.s00"}, {102, "v.s01"}, {201, "v.t00"}};
            for (const auto& [number, name] : volumes) {
                auto file_name = name;
                if (upper) {
                    for (auto& c : file_name) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
                }
                std::ofstream(scratch.path / file_name, std::ios::binary) << name;
            }
            const auto provider = rar::make_file_volume_provider(scratch.path / first);
            for (const auto& [number, name] : volumes) {
                CAPTURE(number);
                const auto data = provider(number, "");
                CHECK(std::string(data.begin(), data.end()) == name);
            }
        }

        // A first volume with a number counts on from it, digits included, as unrar steps
        // the last character with carry: .001 then .002; .998, .999, then .a00.
        const std::vector<std::pair<std::string, std::vector<std::string>>> numbered = {
            {"n.001", {"n.002", "n.003"}}, {"n.998", {"n.999", "n.a00", "n.a01"}}, {"n.r05", {"n.r06", "n.r07"}}};
        for (const auto& [first, later] : numbered) {
            CAPTURE(first);
            test::temp_directory scratch;
            for (const auto& name : later) std::ofstream(scratch.path / name, std::ios::binary) << name;
            const auto provider = rar::make_file_volume_provider(scratch.path / first);
            for (unsigned i = 0; i < later.size(); ++i) {
                const auto data = provider(i + 1, "");
                CHECK(std::string(data.begin(), data.end()) == later[i]);
            }
        }
    }

    TEST_CASE("A RAR member that starts in a volume not opened fails as truncated, in extract_all too") {
        // Sets opened from their second volume: the member's first part is missing.
        struct later_volumes {
            std::vector<std::string> names;
            std::string password;
        };
        const std::vector<later_volumes> sets = {
            {{"rar7_split.part2.rar", "rar7_split.part3.rar", "rar7_split.part4.rar"}, "password"},
            {{"rar7_plain_split.part2.rar", "rar7_plain_split.part3.rar"}, ""},
            {{"rar3_split_crypt.r00", "rar3_split_crypt.r01"}, "password"},
        };
        for (const auto& set : sets) {
            CAPTURE(set.names[0]);
            auto archive = open_changed(set.names, std::nullopt, 0, set.password);
            REQUIRE(archive->files().size() == 1);
            auto data = archive->extract(archive->files().front());
            ::test::check_error(data, error_code::TruncatedArchive);
            CHECK(data.error().message().find("previous volume") != std::string_view::npos);
            test::temp_directory scratch;
            auto status = archive->extract_all(scratch.path);
            ::test::check_error(status, error_code::TruncatedArchive);
            CHECK(std::filesystem::is_empty(scratch.path));
        }
    }

    TEST_CASE("A RAR volume set opened from a later volume continues from that volume's name") {
        // unrar counts on from the name it is given: r00, then r01; part2, then part3.
        struct later_first {
            std::vector<std::string> sources;
            std::vector<std::string> names;
        };
        const std::vector<later_first> sets = {
            {{"rar3_split_crypt.r00", "rar3_split_crypt.r01"}, {"o.r00", "o.r01"}},
            {{"rar3_split_crypt.r00", "rar3_split_crypt.r01"}, {"o.r99", "o.s00"}},
            {{"rar7_split.part2.rar", "rar7_split.part3.rar", "rar7_split.part4.rar"},
             {"s.part2.rar", "s.part3.rar", "s.part4.rar"}},
        };
        for (const auto& set : sets) {
            CAPTURE(set.names[0]);
            test::temp_directory scratch;
            for (size_t i = 0; i < set.names.size(); ++i) {
                std::filesystem::copy_file(crypt_dir() / set.sources[i], scratch.path / set.names[i]);
            }
            auto archive = open_set(scratch.path / set.names[0], "password");
            CHECK(archive->volume_count() == set.names.size());
            REQUIRE(archive->files().size() == 1);
            auto data = archive->extract(archive->files().front());
            ::test::check_error(data, error_code::TruncatedArchive);
        }
    }

    TEST_CASE("RAR volume names step characters, and never name a file outside the first volume's directory") {
        auto content = [](const rar::volume_provider& provider, unsigned n) {
            const auto data = provider(n, "");
            return std::string(data.begin(), data.end());
        };
        // A non-ASCII extension steps as one character: x.é01, x.é02, x.é03 (unrar opens them).
        {
            test::temp_directory scratch;
            const std::vector<std::pair<std::string, std::filesystem::path>> names = {
                {"rar3_split_crypt.rar", u8"x.\u00e901"},
                {"rar3_split_crypt.r00", u8"x.\u00e902"},
                {"rar3_split_crypt.r01", u8"x.\u00e903"}};
            for (const auto& [source, name] : names) std::filesystem::copy_file(crypt_dir() / source, scratch.path / name);
            auto archive = open_set(scratch.path / names[0].second, "password");
            CHECK(archive->volume_count() == 3);
            check_member(*archive, "split.bin", 1999, 0x33e86791);
        }
        // Stepping x.r00-9 gives x.r00.0, then, as unrar re-reads the extension, x.r00.r00:
        // never x.r00/0, a file in directory x.r00.
        {
            test::temp_directory scratch;
            std::filesystem::create_directory(scratch.path / "x.r00");
            std::vector<std::string> files = {"x.r00-9", "x.r00.r00", "x.r00.r01"};
            for (char d = '0'; d <= '9'; ++d) {
                files.push_back(std::string("x.r00.") + d);
                files.push_back(std::string("x.r00/") + d);
            }
            for (const auto& name : files) std::ofstream(scratch.path / name, std::ios::binary) << name;
            const auto provider = rar::make_file_volume_provider(scratch.path / "x.r00-9");
            CHECK(content(provider, 1) == "x.r00.0");
            CHECK(content(provider, 2) == "x.r00.r00");
            CHECK(content(provider, 3) == "x.r00.r01");
            for (unsigned n = 1; n <= 30; ++n) {
                CAPTURE(n);
                CHECK(content(provider, n).find('/') == std::string::npos);
            }
        }
        // x.r00 followed by byte 0xFF is not UTF-8, so it has no next name: before, the byte
        // stepped to 0 and the name to x.r00, another file. Skipped where the file system
        // refuses such names.
        {
            test::temp_directory scratch;
            const std::string first = "x.r00\xff";
            const std::vector<std::pair<std::string, std::string>> names = {
                {"rar3_split_crypt.rar", first}, {"rar3_split_crypt.r00", "x.r00"}, {"rar3_split_crypt.r01", "x.r00\x01"}};
            bool created = true;
            for (const auto& [source, name] : names) {
                std::error_code ec;
                std::filesystem::copy_file(crypt_dir() / source, scratch.path / name, ec);
                created = created && !ec;
            }
            if (created) {
                const auto provider = rar::make_file_volume_provider(scratch.path / first);
                CHECK(provider(1, "").empty());
                auto archive = open_set(scratch.path / first, "password");
                CHECK(archive->volume_count() == 1);
                auto data = extract_member(*archive, "split.bin");
                ::test::check_error(data, error_code::TruncatedArchive);
            } else {
                MESSAGE("the file system refuses a name that is not UTF-8");
            }
        }
    }

    TEST_CASE("Solid RAR members after one that starts in a volume not opened fail as truncated") {
        // rand.bin starts the solid stream and ends in part4; a.txt and b.txt follow it in
        // that stream, so they cannot be decoded without part1 to part3.
        struct later_volumes {
            std::vector<std::string> names;
            std::string password;
        };
        const std::vector<later_volumes> sets = {
            {{"rar7_split_first.part4.rar"}, ""},
            {{"rar7_split_first_crypt.part4.rar", "rar7_split_first_crypt.part5.rar"}, "password"},
            {{"rar7_split_first_crypt_nocheck.part4.rar", "rar7_split_first_crypt_nocheck.part5.rar"}, "password"},
        };
        for (const auto& set : sets) {
            CAPTURE(set.names[0]);
            auto check = [](rar_archive& archive, const std::string& name) {
                CAPTURE(name);
                auto data = extract_member(archive, name);
                ::test::check_error(data, error_code::TruncatedArchive);
                CHECK(data.error().message().find("previous volume") != std::string_view::npos);
            };
            auto archive = open_changed(set.names, std::nullopt, 0, set.password);
            REQUIRE(archive->files().size() == 3);
            for (const char* name : {"rand.bin", "a.txt", "b.txt"}) check(*archive, name);
            for (const char* name : {"b.txt", "a.txt"}) check(*open_changed(set.names, std::nullopt, 0, set.password), name);
            test::temp_directory scratch;
            auto status = archive->extract_all(scratch.path);
            ::test::check_error(status, error_code::TruncatedArchive);
        }
    }
}

// Block header CRCs: a damaged header must never yield a member that extracts.
namespace {
    // A block header in a volume: the bytes its CRC covers and its size field.
    struct header_span {
        size_t start;
        size_t end;
        size_t size_from;
        size_t size_to;
        bool end_block = false;
    };

    size_t le(const byte_vector& data, size_t pos, size_t bytes) {
        size_t value = 0;
        for (size_t i = 0; i < bytes; ++i) value |= size_t{data.at(pos + i)} << (8 * i);
        return value;
    }

    size_t vint(const byte_vector& data, size_t& pos) {
        size_t value = 0;
        for (unsigned shift = 0;; shift += 7) {
            const u8 b = data.at(pos++);
            value |= size_t{b & 0x7Fu} << shift;
            if ((b & 0x80) == 0) return value;
        }
    }

    bool rar14(const byte_vector& data) {
        return data.size() >= 4 && data[0] == 'R' && data[1] == 'E' && data[2] == 0x7E && data[3] == 0x5E;
    }

    // The block headers of an intact RAR 1.4, RAR 1.5-4.x or RAR5 volume that starts with its
    // signature, walked by their sizes up to the end of archive block. A RAR 1.4 file header
    // has its size at offset 10 and its packed size first.
    std::vector<header_span> header_spans(const byte_vector& data) {
        std::vector<header_span> spans;
        if (rar14(data)) {
            size_t pos = le(data, 4, 2);
            while (pos + 21 <= data.size()) {
                const size_t size = le(data, pos + 10, 2);
                spans.push_back({pos, pos + size, pos + 10, pos + 12});
                pos += size + le(data, pos, 4);
            }
        } else if (data.at(6) == 1) {
            size_t pos = 8;
            while (pos + 4 < data.size()) {
                size_t at = pos + 4;
                const size_t size = vint(data, at);
                const size_t size_end = at;
                const size_t end = at + size;
                const size_t type = vint(data, at);
                const size_t flags = vint(data, at);
                if (flags & 1) vint(data, at);
                const size_t data_size = (flags & 2) ? vint(data, at) : 0;
                spans.push_back({pos, end, pos + 4, size_end, type == 5});
                if (type == 5) break;
                pos = end + data_size;
            }
        } else {
            size_t pos = 7;
            while (pos + 7 <= data.size()) {
                const auto type = data[pos + 2];
                const auto flags = le(data, pos + 3, 2);
                const auto size = le(data, pos + 5, 2);
                const auto data_size = (flags & 0x8000) ? le(data, pos + 7, 4) : 0;
                spans.push_back({pos, pos + size, pos + 5, pos + 7, type == 0x7B});
                if (type == 0x7B) break;
                pos += size + data_size;
            }
        }
        return spans;
    }

    result_t<std::unique_ptr<rar_archive>> open_volumes(const std::vector<byte_vector>& volumes,
                                                        const std::string& password) {
        auto archive = rar_archive::open(volumes[0], [&volumes](unsigned n, const std::string&) {
            return n < volumes.size() ? volumes[n] : byte_vector{};
        });
        if (archive && !password.empty()) (*archive)->set_password(password);
        return archive;
    }
}

TEST_SUITE("RarArchive - Header CRCs") {
    TEST_CASE("A changed bit in any RAR header fails open, or leaves every member as it was") {
        struct fixture {
            std::vector<std::filesystem::path> volumes;
            std::string password;
        };
        const auto dir = test::rar_dir();
        const std::vector<fixture> fixtures = {
            {{dir / "libarchive" / "test_read_format_rar_unicode.rar"}, ""},
            {{dir / "v29" / "rar4_solid.rar"}, ""},
            {{crypt_dir() / "test_read_format_rar4_encrypted.rar"}, "password"},
            {{crypt_dir() / "rar3_split.rar", crypt_dir() / "rar3_split.r00", crypt_dir() / "rar3_split.r01"}, ""},
            {{dir / "solid_test.rar"}, ""},
            {{dir / "blake2" / "blake2_m3.rar"}, ""},
            {{crypt_dir() / "rar7_crypt.rar"}, "password"},
            {{crypt_dir() / "rar7_plain_split.part1.rar", crypt_dir() / "rar7_plain_split.part2.rar",
              crypt_dir() / "rar7_plain_split.part3.rar"}, ""},
        };
        for (const auto& f : fixtures) {
            CAPTURE(f.volumes[0]);
            std::vector<byte_vector> volumes;
            for (const auto& path : f.volumes) volumes.push_back(test::read_file(path));
            auto intact = open_volumes(volumes, f.password);
            REQUIRE(intact.has_value());
            std::vector<std::string> names;
            std::vector<result_t<byte_vector>> contents;
            for (const auto& file : (*intact)->files()) {
                names.push_back(file.name);
                contents.push_back((*intact)->extract(file));
            }
            REQUIRE_FALSE(names.empty());
            size_t flips = 0;
            size_t opened = 0;
            for (size_t v = 0; v < volumes.size(); ++v) {
                const auto spans = header_spans(volumes[v]);
                REQUIRE(spans.size() >= 3);
                for (const auto& span : spans) {
                    for (size_t pos = span.start; pos < span.end; ++pos) {
                        for (unsigned bit = 0; bit < 8; ++bit, ++flips) {
                            auto changed = volumes;
                            changed[v][pos] ^= static_cast<u8>(1u << bit);
                            auto archive = open_volumes(changed, f.password);
                            if (!archive.has_value()) {
                                // The size field may also make a header too small or run past
                                // the end of the volume.
                                const auto code = archive.error().code();
                                if (code != error_code::InvalidChecksum) {
                                    CAPTURE(v);
                                    CAPTURE(pos);
                                    CAPTURE(bit);
                                    CHECK((pos >= span.size_from && pos < span.size_to));
                                    CHECK((code == error_code::InvalidHeader || code == error_code::TruncatedArchive));
                                }
                                continue;
                            }
                            CAPTURE(v);
                            CAPTURE(pos);
                            CAPTURE(bit);
                            ++opened;
                            const auto& files = (*archive)->files();
                            REQUIRE(files.size() == names.size());
                            for (size_t i = 0; i < files.size(); ++i) {
                                CHECK(files[i].name == names[i]);
                                auto data = (*archive)->extract(files[i]);
                                if (!data.has_value() || !contents[i].has_value()) continue;
                                CHECK(*data == *contents[i]);
                            }
                        }
                    }
                }
            }
            CHECK(opened < flips);
        }
    }
}

TEST_SUITE("RarArchive - Header CRCs") {
    TEST_CASE("RAR 1.5-4.x blocks whose CRCs unrar does not check open, signature blocks in signed archives only") {
        auto put = [](byte_vector& out, u64 value, size_t bytes) {
            for (size_t i = 0; i < bytes; ++i) out.push_back(static_cast<u8>(value >> (8 * i)));
        };
        // Type, flags and size, then the body, after the CRC, which bad changes.
        auto block = [&](u8 type, u16 flags, const byte_vector& body, bool bad = false) {
            byte_vector head;
            put(head, type, 1);
            put(head, flags, 2);
            put(head, 7 + body.size(), 2);
            head.insert(head.end(), body.begin(), body.end());
            byte_vector out;
            put(out, (eval_crc_32(head) & 0xFFFF) ^ (bad ? 0x5555u : 0u), 2);
            out.insert(out.end(), head.begin(), head.end());
            return out;
        };
        const std::string content = "hello\n";
        byte_vector file_body;
        // Packed and unpacked size, host OS, CRC, DOS time, version 2.9, stored, name size,
        // attributes, name.
        put(file_body, content.size(), 4);
        put(file_body, content.size(), 4);
        put(file_body, 2, 1);
        put(file_body, eval_crc_32(byte_span(reinterpret_cast<const u8*>(content.data()), content.size())), 4);
        put(file_body, 0x5A210000, 4);
        put(file_body, 29, 1);
        put(file_body, 0x30, 1);
        put(file_body, 5, 2);
        put(file_body, 0x20, 4);
        file_body.insert(file_body.end(), {'a', '.', 't', 'x', 't'});
        auto archive = [&](const byte_vector& main_body, const byte_vector& extra, const byte_vector& end,
                           const byte_vector& tail = {}, const byte_vector& file = {}, u16 main_flags = 0) {
            byte_vector out{'R', 'a', 'r', '!', 0x1A, 0x07, 0x00};
            for (const auto& part :
                 {block(0x73, main_flags, main_body), file.empty() ? block(0x74, 0x8000, file_body) : file}) {
                out.insert(out.end(), part.begin(), part.end());
            }
            out.insert(out.end(), content.begin(), content.end());
            for (const auto* part : {&extra, &end, &tail}) out.insert(out.end(), part->begin(), part->end());
            return out;
        };
        const byte_vector unsigned_main(6);
        const byte_vector signed_main{0, 0, 0x40, 0, 0, 0}; // a verification block position
        const auto end = block(0x7B, 0x4000, {});
        auto subblock = [&](u16 subtype) {
            byte_vector body;
            put(body, 0, 4);       // data size
            put(body, subtype, 2);
            put(body, 0, 5);       // level, two name sizes
            return block(0x77, 0x8000, body, true);
        };
        byte_vector comment_body(25);
        comment_body[20] = 3;
        comment_body.insert(comment_body.end(), {'C', 'M', 'T'});
        // A RAR 1.5-2.x file comment: a comment block inside the file header (flag 0x0008),
        // after the fields the header's CRC covers, or with the CRC over the whole header.
        auto commented_file = [&](bool whole_crc, bool changed_name) {
            const std::string text = "A file comment";
            byte_vector comment_text;
            put(comment_text, text.size(), 2); // unpacked size, version 1.5, stored, CRC
            put(comment_text, 15, 1);
            put(comment_text, 0x30, 1);
            put(comment_text, eval_crc_32(byte_span(reinterpret_cast<const u8*>(text.data()), text.size())) & 0xFFFF,
                2);
            comment_text.insert(comment_text.end(), text.begin(), text.end());
            const auto comment = block(0x75, 0, comment_text);
            byte_vector head;
            put(head, 0x74, 1);
            put(head, 0x8008, 2);
            put(head, 7 + file_body.size() + comment.size(), 2);
            head.insert(head.end(), file_body.begin(), file_body.end());
            const size_t fields = head.size();
            head.insert(head.end(), comment.begin(), comment.end());
            byte_vector out;
            put(out, eval_crc_32(byte_span(head).first(whole_crc ? head.size() : fields)) & 0xFFFF, 2);
            out.insert(out.end(), head.begin(), head.end());
            if (changed_name) out[32] ^= 1;
            return out;
        };
        for (const auto& times : std::vector<byte_vector>{{}, {0, 8}, {0, 0xb0}, {8, 0}}) {
            auto body = file_body;
            body.insert(body.end(), times.begin(), times.end());
            const auto broken = archive(unsigned_main, {}, end, {}, block(0x74, 0x9000, body));
            ::test::check_error(rar_archive::open(broken), error_code::InvalidHeader);
        }

        // Archive time is outside the CRC of the fields preceding an embedded file comment.
        auto timed = [&](bool include_time) {
            auto body = file_body;
            put(body, 0x8008, 2);
            put(body, 0x5A210000, 4);
            auto file = block(0x74, 0x9008, body);
            if (!include_time) {
                const auto crc = eval_crc_32(byte_span(file).subspan(2, file.size() - 6));
                file[0] = static_cast<u8>(crc);
                file[1] = static_cast<u8>(crc >> 8);
            }
            return archive(unsigned_main, {}, end, {}, file);
        };
        REQUIRE(rar_archive::open(timed(false)));
        ::test::check_error(rar_archive::open(timed(true)), error_code::InvalidChecksum);
        ::test::check_error(rar_archive::open(archive(byte_vector(2), {}, end)), error_code::InvalidHeader);

        struct crafted {
            const char* what;
            byte_vector data;
            // A comment has its own checksum, separate from the surrounding file fields.
            bool opens;
        };
        const std::vector<crafted> cases = {
            {"intact", archive(unsigned_main, {}, end), true},
            {"signature block, signed", archive(signed_main, block(0x79, 0, byte_vector(8), true), end), true},
            {"old verification block, signed", archive(signed_main, block(0x76, 0, byte_vector(8), true), end), true},
            // RAR 2.x marks an archive with an authenticity block by flag 0x0020 alone.
            {"old verification block, flagged",
             archive(unsigned_main, block(0x76, 0, byte_vector(8), true), {}, {}, {}, 0x0020), true},
            {"signature block, unsigned", archive(unsigned_main, block(0x79, 0, byte_vector(8), true), end), false},
            {"old verification block, unsigned", archive(unsigned_main, block(0x76, 0, byte_vector(8), true), end),
             false},
            {"Unix owner subblock", archive(unsigned_main, subblock(0x0101), end), true},
            {"extended attribute subblock", archive(unsigned_main, subblock(0x0100), end), false},
            {"end block of a rebuilt volume", archive(unsigned_main, {}, block(0x7B, 0x4004, byte_vector(7), true)),
             true},
            {"end block with room not cleared",
             archive(unsigned_main, {}, block(0x7B, 0x4004, byte_vector{1, 0, 0, 0, 0, 0, 0}, true)), false},
            {"end block of a rebuilt volume, other bytes after it",
             archive(unsigned_main, {}, block(0x7B, 0x4004, byte_vector(7), true), {'T', 'A', 'I', 'L', 1, 2, 3, 4}),
             true},
            {"end block with room not cleared, zero bytes after it",
             archive(unsigned_main, {}, block(0x7B, 0x4004, byte_vector{1, 0, 0, 0, 0, 0, 0}, true), byte_vector(7)),
             false},
            {"file comment, CRC of the fields before it", archive(unsigned_main, {}, end, {}, commented_file(false, false)),
             true},
            {"file comment, CRC of the whole header", archive(unsigned_main, {}, end, {}, commented_file(true, false)),
             false},
            {"file comment, name changed", archive(unsigned_main, {}, end, {}, commented_file(false, true)), false},
            {"end block", archive(unsigned_main, {}, block(0x7B, 0x4000, {}, true)), false},
            {"comment service block", archive(unsigned_main, block(0x7A, 0x8000, comment_body, true), end), false},
        };
        for (const auto& c : cases) {
            const std::string what = c.what;
            CAPTURE(what);
            auto opened = rar_archive::open(c.data);
            CHECK(opened.has_value() == c.opens);
            if (opened.has_value() != c.opens) continue;
            if (!c.opens) {
                CHECK(opened.error().code() == error_code::InvalidChecksum);
                continue;
            }
            REQUIRE((*opened)->files().size() == 1);
            auto data = (*opened)->extract((*opened)->files().front());
            REQUIRE(data.has_value());
            CHECK(std::string(data->begin(), data->end()) == content);
        }
    }

    TEST_CASE("A RAR 2.x archive header with a comment checks the CRC of its first 13 bytes") {
        // The comment inside it has a CRC of its own.
        auto data = test::read_file(test::rar_dir() / "unarc" / "acid-70a.rar");
        REQUIRE(read_u16_le(data.data() + 7 + 5) > 13);
        REQUIRE(rar_archive::open(data).has_value());
        data[7 + 12] ^= 1;
        auto changed = rar_archive::open(data);
        ::test::check_error(changed, error_code::InvalidChecksum);
    }
}

TEST_SUITE("RarArchive - BLAKE2sp") {
    std::string digest_hex(const std::array<u8, 32>& digest) {
        return hex(digest.data(), digest.size());
    }

    TEST_CASE("BLAKE2s and BLAKE2sp digests match the BLAKE2 reference vectors") {
        // RFC 7693 Appendix B.
        crypto::blake2s_hasher abc;
        abc.update(reinterpret_cast<const u8*>("abc"), 3);
        std::array<u8, 32> digest{};
        abc.finalize(digest.data());
        CHECK(digest_hex(digest) == "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982");

        // From the BLAKE2 known-answer tests (blake2-kat.json): the input is the bytes 0, 1,
        // 2 and on, the key the bytes 0 to 31.
        struct vector {
            bool parallel;
            bool keyed;
            size_t length;
            const char* digest;
        };
        const std::vector<vector> vectors = {
            {false, false, 0, "69217a3079908094e11121d042354a7c1f55b6482ca1a51e1b250dfd1ed0eef9"},
            {false, false, 64, "56f34e8b96557e90c1f24b52d0c89d51086acf1b00f634cf1dde9233b8eaaa3e"},
            {false, false, 255, "f03f5789d3336b80d002d59fdf918bdb775b00956ed5528e86aa994acb38fe2d"},
            {false, true, 0, "48a8997da407876b3d79c0d92325ad3b89cbb754d86ab71aee047ad345fd2c49"},
            {false, true, 255, "3fb735061abc519dfe979e54c1ee5bfad0a9d858b3315bad34bde999efd724dd"},
            {true, false, 0, "dd0e891776933f43c7d032b08a917e25741f8aa9a12c12e1cac8801500f2ca4f"},
            {true, false, 1, "a6b9eecc25227ad788c99d3f236debc8da408849e9a5178978727a81457f7239"},
            {true, false, 63, "1024c940be7341449b5010522b509f65bbdc1287b455c2bb7f72b2c92fd0d189"},
            {true, false, 64, "52603b6cbfad4966cb044cb267568385cf35f21e6c45cf30aed19832cb51e9f5"},
            {true, false, 65, "fff24d3cc729d395daf978b0157306cb495797e6c8dca1731d2f6f81b849baae"},
            {true, false, 255, "25059f10605e67adfe681350666e15ae976a5a571c13cf5bc8053f430e120a52"},
            {true, true, 0, "715cb13895aeb678f6124160bff21465b30f4f6874193fc851b4621043f09cc6"},
            {true, true, 255, "0c8a36597d7461c63a94732821c941856c668376606c86a52de0ee4104c615db"},
            // Past the 512 bytes of one block per leaf, from Python's hashlib.blake2s with the
            // tree parameters of BLAKE2sp.
            {true, false, 512, "322ce06cc141a0b3d89bcdcfcb385975dbca56e5719a78c34000fcec2e15b55d"},
            {true, false, 513, "1336628c7f1541c7815fc0ff1fb5dfb07a85cf5a17a2872a3ce4b322d4a03d0b"},
            {true, false, 1000, "7e2830f74fc7c4d224a201b46f95e37ebbfb56dddc492f8227e4d905201734b8"},
            {true, false, 4113, "c1e8f17f0487556380d28676b051095c924cdc7421131de099e4e27d22dc8272"},
        };
        std::array<u8, 32> key{};
        for (size_t i = 0; i < key.size(); ++i) key[i] = static_cast<u8>(i);
        for (const auto& v : vectors) {
            CAPTURE(v.parallel);
            CAPTURE(v.keyed);
            CAPTURE(v.length);
            byte_vector input(v.length);
            for (size_t i = 0; i < input.size(); ++i) input[i] = static_cast<u8>(i);
            // Whole, then in uneven pieces.
            for (size_t step : {v.length + 1, size_t{7}, size_t{64}, size_t{100}}) {
                CAPTURE(step);
                if (v.parallel) {
                    crypto::blake2sp_hasher hasher(v.keyed ? key.data() : nullptr, v.keyed ? key.size() : 0);
                    for (size_t i = 0; i < input.size(); i += step) {
                        hasher.update(input.data() + i, std::min(step, input.size() - i));
                    }
                    hasher.finalize(digest.data());
                } else {
                    crypto::blake2s_hasher::parameters p;
                    p.key_length = v.keyed ? 32 : 0;
                    crypto::blake2s_hasher hasher;
                    hasher.init(p, v.keyed ? key.data() : nullptr);
                    for (size_t i = 0; i < input.size(); i += step) {
                        hasher.update(input.data() + i, std::min(step, input.size() - i));
                    }
                    hasher.finalize(digest.data());
                }
                CHECK(digest_hex(digest) == v.digest);
            }
        }
        CHECK(digest_hex(crypto::blake2sp_hasher::hash(nullptr, 0)) == vectors[5].digest);
    }

    std::vector<byte_vector> read_volumes(const std::vector<std::string>& names) {
        std::vector<byte_vector> volumes;
        for (const auto& name : names) volumes.push_back(test::read_file(test::rar_dir() / "blake2" / name));
        return volumes;
    }

    struct blake2_set {
        std::vector<std::string> volumes;
        std::string password;
        // Every step-th byte of the data areas is changed.
        size_t step;
    };

    std::vector<blake2_set> blake2_sets() {
        return {
            {{"blake2_m0.rar"}, "", 1},
            {{"blake2_m3.rar"}, "", 1},
            {{"blake2_solid.rar"}, "", 1},
            {{"blake2_split.part1.rar", "blake2_split.part2.rar", "blake2_split.part3.rar"}, "", 1},
            {{"blake2_crypt.rar"}, "password", 61},
            {{"blake2_crypt_split.part1.rar", "blake2_crypt_split.part2.rar", "blake2_crypt_split.part3.rar",
              "blake2_crypt_split.part4.rar"},
             "password", 53},
        };
    }

    TEST_CASE("RAR5 members stored with BLAKE2sp hashes extract, verified, in MAC form when encrypted") {
        const std::map<std::string, std::pair<size_t, u32>> expected = {
            {"text.txt", {2869, 0x18233955}}, {"rand.bin", {1500, 0x1c1dff7f}}, {"empty.bin", {0, 0}}};
        for (const auto& set : blake2_sets()) {
            CAPTURE(set.volumes[0]);
            auto archive = open_volumes(read_volumes(set.volumes), set.password);
            REQUIRE(archive.has_value());
            CHECK((*archive)->volume_count() == set.volumes.size());
            CHECK((*archive)->all_extractable());
            size_t members = 0;
            for (const auto& file : (*archive)->files()) {
                CAPTURE(file.name);
                auto data = (*archive)->extract(file);
                REQUIRE_MESSAGE(data.has_value(), std::string(data ? "" : data.error().message()));
                const auto& [size, crc] = expected.at(file.name);
                CHECK(data->size() == size);
                CHECK(eval_crc_32(*data) == crc);
                ++members;
            }
            CHECK(members == (set.volumes.size() > 1 && set.password.empty() ? 2 : 3));
        }
        auto libarchive = open_rar(test::rar_dir() / "blake2" / "test_read_format_rar5_blake2.rar");
        auto data = extract_member(*libarchive, "cebula.txt");
        REQUIRE(data.has_value());
        CHECK(data->size() == 814);
        CHECK(eval_crc_32(*data) == 0x7e5ec49e);
    }

    TEST_CASE("A changed byte in a RAR5 member stored with a BLAKE2sp hash never extracts") {
        for (const auto& set : blake2_sets()) {
            CAPTURE(set.volumes[0]);
            const auto volumes = read_volumes(set.volumes);
            auto intact = open_volumes(volumes, set.password);
            REQUIRE(intact.has_value());
            std::vector<byte_vector> contents;
            for (const auto& file : (*intact)->files()) {
                auto data = (*intact)->extract(file);
                REQUIRE(data.has_value());
                contents.push_back(std::move(*data));
            }
            size_t checksum_errors = 0;
            size_t changes = 0;
            for (size_t v = 0; v < volumes.size(); ++v) {
                const auto spans = header_spans(volumes[v]);
                // The data areas lie between the headers.
                for (size_t h = 0; h + 1 < spans.size(); ++h) {
                    for (size_t pos = spans[h].end; pos < spans[h + 1].start; pos += set.step, ++changes) {
                        CAPTURE(v);
                        CAPTURE(pos);
                        auto changed = volumes;
                        changed[v][pos] ^= 0x10;
                        auto archive = open_volumes(changed, set.password);
                        REQUIRE(archive.has_value());
                        bool failed = false;
                        for (size_t i = 0; i < contents.size(); ++i) {
                            auto data = (*archive)->extract((*archive)->files()[i]);
                            if (data.has_value()) {
                                CHECK(*data == contents[i]);
                                continue;
                            }
                            failed = true;
                            if (data.error().code() == error_code::InvalidChecksum) ++checksum_errors;
                            // Stored data decodes whatever it holds, so only the hash rejects it.
                            if (set.volumes[0] == "blake2_m0.rar") CHECK(data.error().code() == error_code::InvalidChecksum);
                        }
                        // The last byte of a compressed stream may end in bits it does not use,
                        // and an encrypted member's last block in bytes past its end.
                        if (set.password.empty() && pos + 1 != spans[h + 1].start) CHECK(failed);
                    }
                }
            }
            CHECK(changes > 20);
            CHECK(checksum_errors > 0);
        }
    }
}

namespace {
    void put_vint(byte_vector& out, u64 value) {
        do {
            const auto low = static_cast<u8>(value & 0x7F);
            value >>= 7;
            out.push_back(static_cast<u8>(low | (value ? 0x80 : 0)));
        } while (value);
    }

    // An intact RAR5 or RAR 1.5-4.x volume whose member-th file header declares `size`
    // unpacked bytes, and data_crc as its data's CRC-32 if given, with the header's CRC set
    // again. A RAR5 header must already hold a data CRC to change.
    byte_vector declaring(const byte_vector& volume, size_t member, u64 size, std::optional<u32> data_crc = {}) {
        const bool v5 = volume.at(6) == 1;
        size_t files = 0;
        for (const auto& span : header_spans(volume)) {
            size_t at = span.size_to;
            const bool file = v5 ? vint(volume, at) == 2 : volume[span.start + 2] == 0x74;
            if (!file || files++ != member) continue;
            if (!v5) {
                auto out = volume;
                for (size_t i = 0; i < 4; ++i) out[span.start + 11 + i] = static_cast<u8>(size >> (8 * i));
                if (data_crc) {
                    for (size_t i = 0; i < 4; ++i) out[span.start + 16 + i] = static_cast<u8>(*data_crc >> (8 * i));
                }
                const u32 crc = eval_crc_32(byte_span(out).subspan(span.start + 2, span.end - span.start - 2));
                out[span.start] = static_cast<u8>(crc);
                out[span.start + 1] = static_cast<u8>(crc >> 8);
                return out;
            }
            // Header flags, then the extra and data sizes they announce, the file flags and
            // the unpacked size.
            const size_t flags = vint(volume, at);
            if (flags & 1) vint(volume, at);
            if (flags & 2) vint(volume, at);
            const size_t file_flags = vint(volume, at);
            const size_t size_from = at;
            vint(volume, at);
            byte_vector body(volume.begin() + static_cast<std::ptrdiff_t>(span.size_to),
                             volume.begin() + static_cast<std::ptrdiff_t>(size_from));
            put_vint(body, size);
            const size_t rest = body.size();
            body.insert(body.end(), volume.begin() + static_cast<std::ptrdiff_t>(at),
                        volume.begin() + static_cast<std::ptrdiff_t>(span.end));
            if (data_crc) {
                // Attributes, the modification time if flagged, then the CRC.
                REQUIRE((file_flags & 4) != 0);
                size_t crc_at = at;
                vint(volume, crc_at);
                if (file_flags & 2) crc_at += 4;
                crc_at = crc_at - at + rest;
                for (size_t i = 0; i < 4; ++i) body[crc_at + i] = static_cast<u8>(*data_crc >> (8 * i));
            }
            byte_vector sized;
            put_vint(sized, body.size());
            sized.insert(sized.end(), body.begin(), body.end());
            byte_vector out(volume.begin(), volume.begin() + static_cast<std::ptrdiff_t>(span.start));
            append_v5_header(out, sized);
            out.insert(out.end(), volume.begin() + static_cast<std::ptrdiff_t>(span.end), volume.end());
            return out;
        }
        FAIL("no such file header");
        return {};
    }
}

TEST_SUITE("RarArchive - Member output") {
    TEST_CASE("A stored RAR member needs only its output allocation") {
        constexpr size_t size = 256 * 1024;
        byte_vector archive(std::begin(rar::V5_SIGNATURE), std::end(rar::V5_SIGNATURE));
        append_v5_header(archive, {3, 1, 0, 0});
        byte_vector header{0, 2, 2};
        put_vint(header, size);
        header.push_back(0);
        put_vint(header, size);
        header.insert(header.end(), {0, 0, 0, 1, 'f'});
        header[0] = static_cast<u8>(header.size() - 1);
        append_v5_header(archive, header);
        archive.resize(archive.size() + size, 0x7f);
        auto opened = rar_archive::open(archive);
        REQUIRE(opened);
        REQUIRE((*opened)->files().size() == 1);
        ::test::allocation_watch watch;
        auto bytes = (*opened)->extract((*opened)->files()[0]);
        const size_t allocated = watch.total();
        REQUIRE(bytes);
        CHECK(bytes->size() == size);
        CHECK(std::ranges::all_of(*bytes, [](byte b) { return b == 0x7f; }));
        CHECK(allocated < 2 * size);
    }

    TEST_CASE("RAR members that declare up to 1 GiB claim memory only as they decode, solid predecessors too") {
        constexpr u64 almost = (u64{1} << 30) - 1;
        struct lying {
            const char* what;
            byte_vector volume;
            size_t extracted;
            bool extracts = false;
        };
        const auto dir = test::rar_dir();
        const std::vector<lying> cases = {
            {"RAR 2.9 PPM member", declaring(test::read_file(dir / "ppm_test.rar"), 0, almost), 0},
            {"RAR 2.9 solid predecessor", declaring(test::read_file(dir / "v29" / "rar4_solid.rar"), 0, almost), 3,
             true},
            {"RAR5 member", declaring(test::read_file(dir / "blake2" / "blake2_m3.rar"), 0, almost), 0},
            {"RAR5 solid member", declaring(test::read_file(dir / "blake2" / "blake2_solid.rar"), 0, almost), 0},
            // A RAR5 solid member after a failed one decodes from the state the failure
            // left, here all of the first member's data (rar5.md section 10).
            {"RAR5 solid predecessor", declaring(test::read_file(dir / "blake2" / "blake2_solid.rar"), 0, almost), 2,
             true},
        };
        for (const auto& c : cases) {
            const std::string what = c.what;
            CAPTURE(what);
            auto archive = rar_archive::open(c.volume);
            REQUIRE(archive.has_value());
            REQUIRE((*archive)->files().size() > c.extracted);
            CHECK((*archive)->files().front().uncompressed_size == almost);
            test::address_space_limit limit(test::member_headroom);
            // The stream ends long before the declared size.
            auto result = (*archive)->extract((*archive)->files()[c.extracted]);
            if (c.extracts) {
                REQUIRE_MESSAGE(result.has_value(), (result ? std::string() : std::string(result.error().message())));
                CHECK(result->size() == (*archive)->files()[c.extracted].uncompressed_size);
            } else {
                ::test::check_error(result, error_code::CorruptData);
            }
        }
        // Past the shared cap, nothing is decoded, for a member or a solid member before it.
        constexpr u64 over_cap = (u64{1} << 30) + 1;
        const std::vector<lying> over = {
            {"RAR 2.9 PPM member", declaring(test::read_file(dir / "ppm_test.rar"), 0, over_cap), 0},
            {"RAR 2.9 solid predecessor", declaring(test::read_file(dir / "v29" / "rar4_solid.rar"), 0, over_cap), 3},
            {"RAR5 solid member", declaring(test::read_file(dir / "blake2" / "blake2_solid.rar"), 0, over_cap), 0},
        };
        // With no tables left after the refusal the dependent member fails on its own data.
        auto skipped = rar_archive::open(over.back().volume);
        REQUIRE(skipped);
        REQUIRE((*skipped)->files().size() > 2);
        ::test::check_error((*skipped)->extract((*skipped)->files()[2]), error_code::CorruptData);
        for (const auto& c : over) {
            const std::string what = c.what;
            CAPTURE(what);
            auto archive = rar_archive::open(c.volume);
            REQUIRE(archive.has_value());
            ::test::check_error((*archive)->extract((*archive)->files()[c.extracted]),
                                error_code::AllocationLimitExceeded);
        }
    }

    TEST_CASE("RAR 2.9 and RAR5 members output their declared bytes and decode on to the end of their data") {
        // Each member declares one byte less than it holds and the CRC of the rest. RAR 2.9
        // data is read through its end code and RAR5 data through its last block, and the
        // bytes decoded past the declared size are not output, as unrar does.
        struct shorter {
            const char* what;
            std::filesystem::path path;
            size_t member;
            bool extracts;
        };
        const auto dir = test::rar_dir();
        const std::vector<shorter> cases = {
            {"RAR 2.9 PPM", dir / "ppm_test.rar", 0, true},
            {"RAR 2.9 LZ, solid", dir / "v29" / "rar4_solid.rar", 0, true},
            {"RAR5, solid", dir / "solid_empty_member.rar", 0, true},
        };
        for (const auto& c : cases) {
            const std::string what = c.what;
            CAPTURE(what);
            const auto volume = test::read_file(c.path);
            auto intact = rar_archive::open(volume);
            REQUIRE(intact.has_value());
            auto data = (*intact)->extract((*intact)->files()[c.member]);
            REQUIRE(data.has_value());
            REQUIRE(data->size() > 1);
            const auto prefix = byte_span(*data).first(data->size() - 1);
            auto archive = rar_archive::open(declaring(volume, c.member, prefix.size(), eval_crc_32(prefix)));
            REQUIRE(archive.has_value());
            auto result = (*archive)->extract((*archive)->files()[c.member]);
            if (c.extracts) {
                REQUIRE_MESSAGE(result.has_value(), (result ? std::string() : std::string(result.error().message())));
                CHECK(byte_vector(prefix.begin(), prefix.end()) == *result);
            } else {
                ::test::check_error(result, error_code::OutputBufferOverflow);
            }
        }
    }

    TEST_CASE("RAR 2.9 PPM data may decode up to 65,536 bytes past the member's size") {
        // esc2.txt codes 72,698 bytes. Declaring 65,536 fewer, with the CRC of those, it
        // extracts them; declaring one fewer still, the data runs past the bound.
        const auto volume = test::read_file(test::rar_dir() / "v29" / "ppm_escapes.rar");
        auto intact = rar_archive::open(volume);
        REQUIRE(intact.has_value());
        REQUIRE((*intact)->files()[0].name == "esc2.txt");
        auto data = (*intact)->extract((*intact)->files()[0]);
        REQUIRE(data.has_value());
        REQUIRE(data->size() == 72698);
        for (const size_t past : {size_t{65536}, size_t{65537}}) {
            CAPTURE(past);
            const auto prefix = byte_span(*data).first(data->size() - past);
            auto archive = rar_archive::open(declaring(volume, 0, prefix.size(), eval_crc_32(prefix)));
            REQUIRE(archive.has_value());
            auto result = (*archive)->extract((*archive)->files()[0]);
            if (past == 65536) {
                REQUIRE(result.has_value());
                CHECK(byte_vector(prefix.begin(), prefix.end()) == *result);
            } else {
                ::test::check_error(result, error_code::CorruptData);
            }
        }
    }
}

TEST_SUITE("RarArchive - Names") {
    TEST_CASE("RAR 1.5-4.x Unicode names decode every selector of each flags byte, as unrar lists them") {
        auto archive = rar_archive::open(test::read_file(test::rar_dir() / "libarchive" /
                                                         "test_read_format_rar_unicode.rar"));
        REQUIRE(archive.has_value());
        std::vector<std::string> names;
        for (const auto& entry : (*archive)->files()) names.push_back(entry.name);
        // unrar lb
        const std::vector<std::string> expected = {
            "\xE8\xA1\xA8\xE3\x81\xA0\xE3\x82\x88/\xE6\x96\xB0\xE3\x81\x97\xE3\x81\x84\xE3\x83\x95\xE3\x82\xA9"
            "\xE3\x83\xAB\xE3\x83\x80/\xE6\x96\xB0\xE8\xA6\x8F\xE3\x83\x86\xE3\x82\xAD\xE3\x82\xB9\xE3\x83\x88 "
            "\xE3\x83\x89\xE3\x82\xAD\xE3\x83\xA5\xE3\x83\xA1\xE3\x83\xB3\xE3\x83\x88.txt",
            "\xE8\xA1\xA8\xE3\x81\xA0\xE3\x82\x88/\xE6\xBC\xA2\xE5\xAD\x97\xE9\x95\xB7\xE3\x81\x84\xE3\x83\x95"
            "\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB\xE5\x90\x8Dlong-filename-in-\xE6\xBC\xA2\xE5\xAD\x97.txt",
            "\xE8\xA1\xA8\xE3\x81\xA0\xE3\x82\x88/\xE6\x96\xB0\xE3\x81\x97\xE3\x81\x84\xE3\x83\x95\xE3\x82\xA9"
            "\xE3\x83\xAB\xE3\x83\x80",
            "\xE8\xA1\xA8\xE3\x81\xA0\xE3\x82\x88",
            "\xE8\xA1\xA8\xE3\x81\xA0\xE3\x82\x88/\xE3\x83\x95\xE3\x82\xA1\xE3\x82\xA4\xE3\x83\xAB",
            "abcdefghijklmnopqrs\xE3\x83\x86\xE3\x82\xB9\xE3\x83\x88.txt",
        };
        CHECK(names == expected);
    }

    TEST_CASE("RAR 1.5-4.x Unicode names are UTF-16, characters past U+FFFF included") {
        auto archive = rar_archive::open(test::read_file(test::rar_dir() / "rar4_names.rar"));
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 4);
        // A surrogate pair is one character in four UTF-8 bytes; a lone surrogate, which
        // UTF-8 cannot hold, is U+FFFD.
        const std::vector<std::string> expected = {
            "a\xF0\x9F\x98\x80.txt",
            "Gr\xC3\xB6\xC3\x9F" "e-\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E.txt",
            "\xC3\x80\xC3\x81\xC3\x82.txt",
            "x\xEF\xBF\xBDy.txt",
        };
        for (size_t i = 0; i < expected.size(); ++i) {
            const auto& entry = (*archive)->files()[i];
            CHECK(entry.name == expected[i]);
            auto data = (*archive)->extract(entry);
            REQUIRE(data.has_value());
            if (i < 3) CHECK(std::string(data->begin(), data->end()) == expected[i]);
        }
    }
}

TEST_SUITE("RarArchive - Times") {
    TEST_CASE("RAR5 members list their modification time in the local time zone, as unrar lt does") {
        // times/README and libarchive/README give unrar lt's times; the DOS stamp keeps
        // even seconds. c.txt is from 1975, before DOS stamps begin. times_none.rar stores
        // no modification time: one member has a time record with only the change time.
        const struct {
            const char* zone;
            std::map<std::string, std::string> stamps;
        } zones[] = {
            {"UTC0",
             {{"a.txt", "2024-03-04 05:06:06"}, {"b.txt", "1999-12-31 23:59:58"}, {"c.txt", "1980-01-01 00:00:00"},
              {"text.txt", "2024-03-04 05:06:06"}, {"unicode", "2023-09-20 18:43:24"},
              {"symbolic", "2023-09-20 20:54:16"}}},
            {"JST-9",
             {{"a.txt", "2024-03-04 14:06:06"}, {"b.txt", "2000-01-01 08:59:58"}, {"c.txt", "1980-01-01 00:00:00"},
              {"text.txt", "2024-03-04 14:06:06"}, {"unicode", "2023-09-21 03:43:24"},
              {"symbolic", "2023-09-21 05:54:16"}}},
        };
        const auto dir = test::rar_dir();
        for (const auto& z : zones) {
            CAPTURE(z.zone);
            ::test::scoped_time_zone zone(z.zone);
            auto times = rar_archive::open(test::read_file(dir / "times" / "times.rar"));
            REQUIRE(times.has_value());
            REQUIRE((*times)->files().size() == 3);
            for (const auto& file : (*times)->files()) {
                CAPTURE(file.name);
                CHECK(::test::dos_string(file.datetime) == z.stamps.at(file.name));
            }
            // A header mtime field in a member with a BLAKE2sp hash.
            auto blake = rar_archive::open(test::read_file(dir / "blake2" / "blake2_m3.rar"));
            REQUIRE(blake.has_value());
            CHECK(::test::dos_string((*blake)->files().front().datetime) == z.stamps.at("text.txt"));
            // Windows FILETIME records; the third member is the one written in symbols.
            auto unicode = rar_archive::open(test::read_file(dir / "libarchive" / "test_read_format_rar5_unicode.rar"));
            REQUIRE(unicode.has_value());
            REQUIRE((*unicode)->files().size() == 3);
            CHECK(::test::dos_string((*unicode)->files()[0].datetime) == z.stamps.at("unicode"));
            CHECK(::test::dos_string((*unicode)->files()[1].datetime) == z.stamps.at("unicode"));
            CHECK(::test::dos_string((*unicode)->files()[2].datetime) == z.stamps.at("symbolic"));
            auto none = rar_archive::open(test::read_file(dir / "times" / "times_none.rar"));
            REQUIRE(none.has_value());
            REQUIRE((*none)->files().size() == 2);
            for (const auto& file : (*none)->files()) {
                CAPTURE(file.name);
                CHECK(file.datetime.date == 0);
                CHECK(file.datetime.time == 0);
            }
        }
    }
}

TEST_SUITE("RarArchive - Incomplete volume sets") {
    TEST_CASE("all_extractable is false while a member continues past the loaded volumes or before them") {
        const auto dir = test::rar_dir();
        const std::vector<std::vector<std::filesystem::path>> sets = {
            {dir / "crypt" / "rar7_plain_split.part1.rar", dir / "crypt" / "rar7_plain_split.part2.rar",
             dir / "crypt" / "rar7_plain_split.part3.rar"},
            {dir / "crypt" / "rar3_split.rar", dir / "crypt" / "rar3_split.r00", dir / "crypt" / "rar3_split.r01"},
            {dir / "libarchive" / "test_read_format_rar_multivolume.part0001.rar",
             dir / "libarchive" / "test_read_format_rar_multivolume.part0002.rar",
             dir / "libarchive" / "test_read_format_rar_multivolume.part0003.rar",
             dir / "libarchive" / "test_read_format_rar_multivolume.part0004.rar"},
        };
        for (const auto& set : sets) {
            const std::string first = set.front().filename().string();
            CAPTURE(first);
            std::vector<byte_vector> volumes;
            for (const auto& path : set) volumes.push_back(test::read_file(path));
            auto complete = open_volumes(volumes, "");
            REQUIRE(complete.has_value());
            CHECK((*complete)->volume_count() == volumes.size());
            CHECK((*complete)->all_extractable());
            for (const auto& file : (*complete)->files()) CHECK((*complete)->extract(file).has_value());
            // The first volumes only, the later ones unreachable.
            for (size_t loaded = 1; loaded < volumes.size(); ++loaded) {
                CAPTURE(loaded);
                const std::vector<byte_vector> some(volumes.begin(), volumes.begin() + static_cast<std::ptrdiff_t>(loaded));
                auto partial = open_volumes(some, "");
                REQUIRE(partial.has_value());
                CHECK((*partial)->volume_count() == loaded);
                CHECK_FALSE((*partial)->all_extractable());
                CHECK_FALSE((*partial)->extract((*partial)->files().back()).has_value());
            }
            // From the second volume on: the first member's start is missing.
            const std::vector<byte_vector> later(volumes.begin() + 1, volumes.end());
            auto orphan = open_volumes(later, "");
            REQUIRE(orphan.has_value());
            CHECK_FALSE((*orphan)->all_extractable());
            CHECK_FALSE((*orphan)->extract((*orphan)->files().front()).has_value());
        }
    }
}

namespace {
    // What an archive lists and extracts, member by member: the name, then the bytes or
    // the error code.
    std::vector<std::pair<std::string, std::string>> outcome(rar_archive& archive) {
        std::vector<std::pair<std::string, std::string>> members;
        for (const auto& file : archive.files()) {
            auto data = archive.extract(file);
            members.emplace_back(file.name, data ? std::string(data->begin(), data->end())
                                                 : "error " + std::to_string(static_cast<int>(data.error().code())));
        }
        return members;
    }

    byte_vector text(std::string_view line) {
        return byte_vector(line.begin(), line.end());
    }

    byte_vector joined(const byte_vector& archive, const byte_vector& tail) {
        auto out = archive;
        out.insert(out.end(), tail.begin(), tail.end());
        return out;
    }
}

TEST_SUITE("RarArchive - Data after the archive") {
    TEST_CASE("Data after a RAR archive leaves its members as they are, with or without an end block") {
        // A code signing certificate as Windows appends it (WIN_CERTIFICATE: its length,
        // revision 0x0200 and type 0x0002, then DER data), zero bytes, the 0x1A bytes that
        // pad files to whole 128-byte records, and text, whose third bytes here are the types
        // of an old subblock ('w') and a file header ('t').
        byte_vector der{0x30, 0x82};
        u32 state = 23;
        for (size_t i = 0; i < 3000; ++i) {
            state = state * 1103515245u + 12345u;
            der.push_back(static_cast<u8>(state >> 16));
        }
        byte_vector certificate;
        for (const u32 value : {static_cast<u32>(8 + der.size()), u32{0x00020200}}) {
            for (size_t i = 0; i < 4; ++i) certificate.push_back(static_cast<u8>(value >> (8 * i)));
        }
        certificate.insert(certificate.end(), der.begin(), der.end());

        const auto dir = test::rar_dir();
        // RAR 1.5-2.x archives without an end block, RAR 2.9 with one, RAR5 with a recovery
        // record, and RAR5 self-extracting executables.
        for (const auto& path : {dir / "libarchive" / "test_read_format_rar_noeof.rar", dir / "unarc" / "acid-70a.rar",
                                 dir / "v29" / "rar4_solid.rar", dir / "blake2" / "blake2_m3.rar", dir / "rr5.rar",
                                 dir / "unrar_test_54.exe", dir / "unrar_test_55.sfx"}) {
            const std::string name = path.filename().string();
            CAPTURE(name);
            const auto data = test::read_file(path);
            auto intact = rar_archive::open(data);
            REQUIRE(intact.has_value());
            const auto expected = outcome(**intact);
            REQUIRE_FALSE(expected.empty());
            const std::vector<std::pair<std::string, byte_vector>> tails = {
                {"certificate", certificate},
                {"512 zero bytes", byte_vector(512)},
                {"3 zero bytes", byte_vector(3)},
                {"0x1A to a whole record", byte_vector(128 - data.size() % 128, 0x1A)},
                {"three 0x1A", byte_vector(3, 0x1A)},
                {"a line of text", text("Downloaded from The Example BBS\r\n")},
                {"another line of text", text("Get more files at www.example.com\r\n")},
            };
            for (const auto& [what, tail] : tails) {
                CAPTURE(what);
                auto archive = rar_archive::open(joined(data, tail));
                REQUIRE(archive.has_value());
                CHECK(outcome(**archive) == expected);
            }
        }
    }

    TEST_CASE("A RAR 1.5-4.x block that fails its CRC ends the archive only where nothing marks it as a block") {
        const auto noeof = test::read_file(test::rar_dir() / "libarchive" / "test_read_format_rar_noeof.rar");
        // A block of 16 bytes with a wrong CRC and the given type.
        auto garbage = [](u8 type) {
            byte_vector out{0x11, 0x11, type, 0, 0, 16, 0};
            out.resize(16, 0x55);
            return out;
        };
        const byte_vector end_block = [] {
            byte_vector head{0x7B, 0x00, 0x40, 7, 0};
            const u32 crc = eval_crc_32(head);
            byte_vector out{static_cast<u8>(crc), static_cast<u8>(crc >> 8)};
            out.insert(out.end(), head.begin(), head.end());
            return out;
        }();
        const byte_vector filler(10, 0x55);
        // A block of the given type and flags whose size, 64, runs past the end.
        auto cut = [](u8 type, u16 flags) {
            byte_vector out{0x11, 0x11, type, static_cast<u8>(flags), static_cast<u8>(flags >> 8), 64, 0};
            out.resize(16, 0x55);
            return out;
        };
        struct crafted {
            const char* what;
            byte_vector data;
            std::optional<error_code> fails;
        };
        auto after = [&](std::initializer_list<byte_vector> parts) {
            auto out = noeof;
            for (const auto& part : parts) out.insert(out.end(), part.begin(), part.end());
            return out;
        };
        byte_vector first{noeof.begin(), noeof.begin() + 7};
        for (const auto& part : {garbage(0x41), filler}) first.insert(first.end(), part.begin(), part.end());
        const auto crc = error_code::InvalidChecksum;
        const auto cut_short = error_code::TruncatedArchive;
        const std::vector<crafted> cases = {
            {"no block type, more bytes after it", after({garbage(0x41), filler}), std::nullopt},
            {"a file header's type", after({garbage(0x74), filler}), crc},
            {"an end block's type", after({garbage(0x7B), filler}), crc},
            {"no block type, ending at the end of the volume", after({garbage(0x41)}), crc},
            {"no block type, an intact block after it", after({garbage(0x41), end_block}), crc},
            {"no block type, first after the signature", first, crc},
            // Blocks of these types always hold a data size, flagged by 0x8000.
            {"a file header's type, past the end, without a data size", after({cut(0x74, 0)}), std::nullopt},
            {"a service block's type, past the end, without a data size", after({cut(0x7A, 0x0001)}), std::nullopt},
            {"an old subblock's type, past the end, without a data size", after({cut(0x77, 0)}), std::nullopt},
            {"a recovery record's type, past the end, without a data size", after({cut(0x78, 0)}), std::nullopt},
            {"a file header's type, past the end, with a data size", after({cut(0x74, 0x8000)}), cut_short},
            {"a service block's type, past the end, with a data size", after({cut(0x7A, 0x8000)}), cut_short},
            {"an end block's type, past the end", after({cut(0x7B, 0)}), cut_short},
            {"an archive header's type, past the end", after({cut(0x73, 0)}), cut_short},
        };
        for (const auto& c : cases) {
            const std::string what = c.what;
            CAPTURE(what);
            auto archive = rar_archive::open(c.data);
            CHECK(archive.has_value() == !c.fails);
            if (!archive) {
                CHECK(archive.error().code() == c.fails.value_or(error_code::Success));
                continue;
            }
            REQUIRE((*archive)->files().size() == 1);
            CHECK((*archive)->extract((*archive)->files().front()).has_value());
        }
    }
}

TEST_SUITE("RarArchive - Data after the archive") {
    TEST_CASE("One or two bytes after a RAR archive without an end block are a block cut short") {
        // Without a type byte they could as well be the CRC of a block cut short, which
        // acid-70a's last block, starting with 0x1A, shows.
        const auto dir = test::rar_dir();
        for (const auto& path : {dir / "libarchive" / "test_read_format_rar_noeof.rar", dir / "unarc" / "acid-70a.rar"}) {
            const std::string name = path.filename().string();
            CAPTURE(name);
            const auto data = test::read_file(path);
            for (const byte_vector& tail : {byte_vector(1), byte_vector(2), byte_vector(1, 0x1A), byte_vector(2, 0x1A)}) {
                CAPTURE(tail.size());
                ::test::check_error(rar_archive::open(joined(data, tail)), error_code::TruncatedArchive);
            }
        }
        const auto acid = test::read_file(dir / "unarc" / "acid-70a.rar");
        ::test::check_error(rar_archive::open(byte_span(acid.data(), 1203054)), error_code::TruncatedArchive);
    }

    TEST_CASE("Padding after a RAR 1.4 archive is data after it where no header could start") {
        // A RAR 1.4 header has no CRC nor type: only zero or 0x1A bytes up to its size field,
        // which no header holds, are padding. Fewer could start a header cut short, as the
        // empty directory's in stored.rar does with ten zero bytes.
        const auto stored = test::read_file(test::rar_dir() / "v14" / "stored.rar");
        auto intact = rar_archive::open(stored);
        REQUIRE(intact.has_value());
        const auto expected = outcome(**intact);
        for (const byte_vector& tail : {byte_vector(12), byte_vector(512), byte_vector(12, 0x1A),
                                        byte_vector(128 - stored.size() % 128, 0x1A)}) {
            CAPTURE(tail.size());
            auto archive = rar_archive::open(joined(stored, tail));
            REQUIRE(archive.has_value());
            CHECK(outcome(**archive) == expected);
        }
        for (const byte_vector& tail : {byte_vector(1), byte_vector(11), byte_vector(11, 0x1A)}) {
            CAPTURE(tail.size());
            ::test::check_error(rar_archive::open(joined(stored, tail)), error_code::TruncatedArchive);
        }
        // The directory's header cut after its ten zero bytes.
        ::test::check_error(rar_archive::open(byte_span(stored.data(), 106)), error_code::TruncatedArchive);
    }

    TEST_CASE("A RAR 1.5-4.x tail too short for the data size it flags is read no further than the volume") {
        // Tails of 7 to 10 bytes whose header size, 11, runs past them, with every flag
        // combination: with 0x8000 the 4-byte data size at offset 7 would end past the
        // volume. With no block type such a tail is data after the archive; with a file
        // header's type it is a cut file header if it flags its data size, data otherwise.
        const auto noeof = test::read_file(test::rar_dir() / "libarchive" / "test_read_format_rar_noeof.rar");
        size_t checked = 0;
        size_t wrong = 0;
        std::string first_wrong;
        for (const u8 type : {u8{0x10}, u8{0x74}}) {
            for (size_t length = 7; length <= 10; ++length) {
                for (unsigned flags = 0; flags <= 0xFFFF; ++flags) {
                    byte_vector tail{0x00, 0x00, type, static_cast<u8>(flags), static_cast<u8>(flags >> 8), 11, 0};
                    tail.resize(length, 0xFF);
                    // The archive copies its input into a buffer of exactly this size, so a
                    // read past it is one past the heap block.
                    auto archive = rar_archive::open(joined(noeof, tail));
                    const bool cut_file = type == 0x74 && (flags & 0x8000);
                    const bool as_expected =
                        cut_file ? !archive && archive.error().code() == error_code::TruncatedArchive
                                 : archive && (*archive)->files().size() == 1 && (*archive)->files()[0].name == "test.txt";
                    ++checked;
                    if (!as_expected && wrong++ == 0) {
                        first_wrong = "type " + std::to_string(type) + ", length " + std::to_string(length) +
                                      ", flags " + std::to_string(flags);
                    }
                }
            }
        }
        CAPTURE(first_wrong);
        CHECK(checked == 2 * 4 * 0x10000);
        CHECK(wrong == 0);
    }
}

TEST_SUITE("RarArchive - Cut and impossible headers") {
    TEST_CASE("RAR headers that give no room for themselves are broken headers") {
        // A RAR 1.5-4.x header of fewer than 7 bytes, the archive header's or a file header's.
        auto names = test::read_file(test::rar_dir() / "rar4_names.rar");
        for (const size_t start : {size_t{7}, size_t{20}}) {
            CAPTURE(start);
            auto changed = names;
            changed[start + 5] = 6;
            changed[start + 6] = 0;
            ::test::check_error(rar_archive::open(changed), error_code::InvalidHeader);
        }
        // A RAR5 header of size 0, after the archive header.
        auto m3 = test::read_file(test::rar_dir() / "blake2" / "blake2_m3.rar");
        REQUIRE(m3.at(28) < 0x80); // A one-byte size
        m3[28] = 0;
        ::test::check_error(rar_archive::open(m3), error_code::InvalidHeader);
    }

    TEST_CASE("A RAR archive cut anywhere but between blocks fails as truncated, never lists fewer members") {
        const auto dir = test::rar_dir();
        for (const auto& path : {dir / "rar4_names.rar", dir / "libarchive" / "test_read_format_rar_noeof.rar",
                                 dir / "v29" / "rar4_solid.rar", dir / "blake2" / "blake2_m3.rar",
                                 dir / "times" / "times.rar", dir / "rr5.rar", dir / "v14" / "stored.rar",
                                 dir / "v14" / "packed.rar", dir / "v14" / "encrypted.rar"}) {
            const std::string name = path.filename().string();
            CAPTURE(name);
            const auto data = test::read_file(path);
            auto intact = rar_archive::open(data);
            REQUIRE(intact.has_value());
            const auto expected = outcome(**intact);
            std::vector<u64> offsets;
            for (const auto& file : (*intact)->files()) offsets.push_back(file.folder_offset);
            std::vector<size_t> starts;
            for (const auto& span : header_spans(data)) starts.push_back(span.start);
            REQUIRE(starts.size() >= expected.size());
            const size_t signature = rar14(data) ? 4 : data.at(6) == 1 ? 8 : 7;
            for (size_t cut = signature + 1; cut < data.size(); ++cut) {
                CAPTURE(cut);
                const byte_vector prefix(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(cut));
                auto archive = rar_archive::open(prefix);
                const bool between = std::find(starts.begin(), starts.end(), cut) != starts.end();
                if (!archive) {
                    CHECK(archive.error().code() == error_code::TruncatedArchive);
                    continue;
                }
                // Between blocks the archive cannot tell; it lists exactly the members before
                // the cut, whole.
                CHECK(between);
                const auto held = std::count_if(offsets.begin(), offsets.end(), [&](u64 at) { return at <= cut; });
                CHECK(outcome(**archive) == decltype(expected)(expected.begin(), expected.begin() + held));
            }
        }
    }

    TEST_CASE("RAR prefixes fail as truncated, or end between blocks with exactly the members before") {
        // Every cut inside every header: from the end of one member's data to the end
        // of the next member's header and its first data byte, then the end of the archive.
        for (const char* name : {"unrar_test_57.part1.rar", "unrar_test_58.part1.rar", "link_order.rar",
                                 "solid_test.rar", "unrar_test_06.rar", "unarc/acid-70a.rar",
                                 "libarchive/test_read_format_rar_compress_best.rar", "v14/stored.rar",
                                 "v14/packed.rar"}) {
            const std::string fixture = name;
            CAPTURE(fixture);
            const auto data = test::read_file(test::rar_dir() / name);
            auto complete = rar_archive::open(byte_span(data));
            REQUIRE(complete.has_value());
            const auto& all = (*complete)->files();
            REQUIRE_FALSE(all.empty());
            const auto spans = header_spans(data);
            std::vector<size_t> starts;
            for (const auto& span : spans) starts.push_back(span.start);
            // Bytes after an end block are not walked; a cut there leaves the archive whole.
            const size_t archive_end = !spans.empty() && spans.back().end_block ? spans.back().end : data.size();
            std::vector<std::pair<size_t, size_t>> ranges;
            size_t header_start = 0;
            for (const auto& file : all) {
                ranges.emplace_back(header_start, static_cast<size_t>(file.folder_offset) + 1);
                header_start = static_cast<size_t>(file.folder_offset) + static_cast<size_t>(file.compressed_size);
            }
            ranges.emplace_back(header_start, data.size());
            size_t cuts = 0;
            size_t between = 0;
            for (const auto& [from, to] : ranges) {
                for (size_t size = from; size < std::min(to, data.size()); ++size, ++cuts) {
                    CAPTURE(size);
                    auto prefix = rar_archive::open(byte_span(data.data(), size));
                    if (!prefix.has_value()) {
                        CHECK(prefix.error().code() == error_code::TruncatedArchive);
                        continue;
                    }
                    // Only a cut between blocks looks like a whole archive.
                    CHECK((std::find(starts.begin(), starts.end(), size) != starts.end() || size >= archive_end));
                    ++between;
                    const auto& files = (*prefix)->files();
                    const auto held = static_cast<size_t>(std::count_if(
                        all.begin(), all.end(), [&](const file_entry& f) { return f.folder_offset <= size; }));
                    REQUIRE(files.size() == held);
                    for (size_t i = 0; i < files.size(); ++i) {
                        CHECK(files[i].name == all[i].name);
                        CHECK(files[i].uncompressed_size == all[i].uncompressed_size);
                        CHECK(files[i].folder_offset == all[i].folder_offset);
                    }
                }
            }
            CHECK(cuts > all.size());
            CHECK(between > 0);
        }
    }
}

TEST_SUITE("RarArchive - RAR5 decoding (rar5.md)") {
    const auto V5_DIR = test::rar_dir() / "v5";

    TEST_CASE("Crafted RAR5 members extract with the results rar5.md gives") {
        std::map<std::string, std::unique_ptr<rar_archive>> archives;
        for (const auto& r : ::test::rar5_fixtures::rows) {
            const std::string label = std::string(r.archive) + " " + r.member;
            CAPTURE(label);
            auto& archive = archives[r.archive];
            if (!archive) {
                auto opened = rar_archive::open(V5_DIR / r.archive);
                REQUIRE(opened);
                archive = std::move(*opened);
            }
            const auto& files = archive->files();
            const auto entry = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == r.member; });
            REQUIRE(entry != files.end());
            auto data = archive->extract(*entry);
            if (r.code == error_code::Success) {
                CHECK(data.has_value());
                if (!data) continue;
                CHECK(data->size() == r.size);
                CHECK(md5_hex(data->data(), data->size()) == r.md5);
            } else {
                CHECK_FALSE(data.has_value());
                if (data) continue;
                CHECK(data.error().code() == r.code);
                // Every error says what failed, naming the codec or the format.
                const std::string message(data.error().message());
                CAPTURE(message);
                CHECK(message.find("RAR") != std::string::npos);
            }
        }
    }

    TEST_CASE("A RAR5 member that declares a 1 GiB dictionary and 2^30 - 1 bytes allocates only what it decodes") {
        // huge.bin holds 300 bytes of data and declares a 1 GiB dictionary and 2^30 - 1
        // bytes; nosize.bin, also with a 1 GiB dictionary, decodes 2,093,598 bytes of unknown
        // size. The history grows with the decoded bytes (rar5.md section 2).
        auto archive = rar_archive::open(V5_DIR / "limits5.rar");
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        for (const auto& [name, most] : {std::pair<std::string, size_t>{"huge.bin", size_t{4} << 20},
                                         {"nosize.bin", size_t{16} << 20}}) {
            CAPTURE(name);
            const auto entry = std::find_if(files.begin(), files.end(), [&](const auto& f) { return f.name == name; });
            REQUIRE(entry != files.end());
            size_t largest = 0;
            size_t total = 0;
            {
                ::test::allocation_watch watch;
                auto data = (*archive)->extract(*entry);
                largest = watch.largest();
                total = watch.total();
                CHECK(data.has_value() == (name == "nosize.bin"));
            }
            CAPTURE(largest);
            CAPTURE(total);
#if defined(__linux__)
            // The count sees the history's allocations, as on Linux.
            CHECK(total > 0);
#endif
            CHECK(largest < most);
            CHECK(total < 4 * most);
        }
    }
}

TEST_CASE("RAR5 delta restores interleaved channels and wraps each sum independently") {
    byte_vector restored(5);
    rar5::delta_decode(byte_vector{1, 255, 253, 246, 255}, restored, 2);
    CHECK(restored == byte_vector{255, 10, 0, 11, 3});
    rar5::delta_decode(byte_vector{1, 2, 3, 4, 5}, restored, 1);
    CHECK(restored == byte_vector{255, 253, 250, 246, 241});
}

TEST_CASE("RAR5 x86 converts calls and optional jumps but leaves incomplete operands alone") {
    for (bool jumps : {false, true}) {
        byte_vector block{0xe8, 10, 0, 0, 0, 0xe9, 18, 0, 0, 0, 0xe8, 4, 0, 0};
        rar5::x86_decode(block, 8, jumps);
        CHECK(block == byte_vector{0xe8, 1, 0, 0, 0, 0xe9, static_cast<u8>(jumps ? 4 : 18), 0, 0, 0, 0xe8, 4, 0, 0});
    }
    byte_vector wrapped{0xe8, 0xff, 0xff, 0xff, 0xff};
    rar5::x86_decode(wrapped, 0, false);
    CHECK(wrapped == byte_vector{0xe8, 0xff, 0xff, 0xff, 0});
}

TEST_CASE("RAR5 ARM uses aligned branch offsets in words modulo 24 bits") {
    byte_vector block{3, 0, 0, 0xeb, 1, 0, 0, 0xea, 2, 0, 0, 0xeb, 1, 0, 0};
    rar5::arm_decode(block, 8);
    CHECK(block == byte_vector{1, 0, 0, 0xeb, 1, 0, 0, 0xea, 0xfe, 0xff, 0xff, 0xeb, 1, 0, 0});
}
