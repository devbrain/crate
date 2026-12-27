#include "fixture_io.hh"
#include "check_error.hh"
#include "address_space_limit.hh"
#include "member_check.hh"
#include "binary_fixture.hh"
#include "one_byte_stream.hh"
#include "confined_extraction.hh"
#include <doctest/doctest.h>
#include <crate/formats/zoo.hh>
#include <crate/core/crc.hh>
#include <crate/core/system.hh>
#include <crate/test_config.hh>
#include <array>
#include <cstring>
#include <map>
#include <string>

using namespace crate;

namespace {
    const auto CORPUS_DIR = test::zoo_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

    // Appends the entry zoo ends a directory with, returning its offset: the tag, type 2
    // and a next pointer of 0 in 56 bytes, none of them a member.
    size_t append_closing_entry(byte_vector& data) {
        const size_t pos = data.size();
        data.resize(pos + 56);
        ::test::put_le(data, pos, 0xfdc4a7dc);
        data[pos + 4] = 2;
        return pos;
    }
}

TEST_SUITE("ZooArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = zoo_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = zoo_archive::open(empty);
        CHECK_FALSE(archive.has_value());
    }
}

TEST_SUITE("ZooArchive - CRC16") {
    TEST_CASE("CRC16 empty data") {
        byte_vector empty;
        u16 crc = eval_crc16_ibm(empty);
        CHECK(crc == 0x0000);
    }

    TEST_CASE("CRC16 known values") {
        std::array<u8, 9> data = {'1', '2', '3', '4', '5', '6', '7', '8', '9'};
        u16 crc = eval_crc16_ibm(data);
        CHECK(crc == 0xBB3D);
    }
}

TEST_SUITE("ZooArchive - Corpus") {
    TEST_CASE("ZOO members of each method match LICENSE") {
        const auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);
        struct row {
            const char* archive;
            const char* method;
        };
        for (const row& r : {row{"store.zoo", "method 0, stored"}, row{"default.zoo", "method 1, LZW"},
                             row{"high_per.zoo", "method 2, LH5"}}) {
            const std::string label = std::string(r.archive) + " (" + r.method + ")";
            CAPTURE(label);
            auto archive = zoo_archive::open(CORPUS_DIR / r.archive);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            CHECK((*archive)->files().size() == 1);
            const auto member = ::test::extract_member(**archive, label, "license");
            CHECK_MEMBER_MATCHES(member, expected);
            if (member.ok()) CHECK(member.entry->uncompressed_size == 11357);
        }
    }

    TEST_CASE("Streaming extract_to - Stored") {
        auto archive_path = CORPUS_DIR / "store.zoo";
        REQUIRE(std::filesystem::exists(archive_path));

        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);

        auto archive = zoo_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        vector_output_stream output(entry.uncompressed_size);
        auto result = (*archive)->extract_to(entry, output);
        REQUIRE(result.has_value());
        CHECK(*result == expected.size());
        CHECK(expected == output.data());
    }

    TEST_CASE("Wrong CRC16 - should fail extraction") {
        auto archive_path = CORPUS_DIR / "wrongcrc16.zoo";
        REQUIRE(std::filesystem::exists(archive_path));

        auto archive = zoo_archive::open(archive_path);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() >= 1);

        const auto& entry = (*archive)->files()[0];
        auto result = (*archive)->extract(entry);

        ::test::check_error(result, error_code::InvalidChecksum, "ZOO CRC-16 mismatch (stored 0xB065, computed 0xE763)");
    }
}

TEST_CASE("ZOO linked records use bounded 13-byte names") {
    byte_vector data(46 + 3 * 59);
    std::memcpy(data.data(), "ZOO 2.10 Archive.", 17);
    ::test::check_error(zoo_archive::open(data), error_code::InvalidSignature);
    test::put_le(data, 20, 0xfdc4a7dc);
    test::put_le(data, 24, 46);
    append_closing_entry(data);
    for (size_t i = 0; i < 3; ++i) {
        const auto pos = 46 + i * 59;
        test::put_le(data, pos, 0xfdc4a7dc);
        test::put_le(data, pos + 6, pos + 59); // The third links to the closing entry
        std::memcpy(data.data() + pos + 38, "ABCDEFGHIJKLM", 13);
    }
    data[46 + 59 + 30] = 1;
    data[46 + 118 + 39] = 0;
    auto archive = zoo_archive::open(data);
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    CHECK(files[0].name == "ABCDEFGHIJKLM");
    CHECK(files[1].name == "A");
}

TEST_CASE("ZOO directory chains list live entries with their data, times and indices") {
    // Five records, the second and fourth deleted; the last links to the closing entry
    // after the data. Live records 1 and 5 share their data. Each stored member is three
    // bytes.
    constexpr size_t dir = 46, rec = 59, data_at = dir + 5 * rec;
    byte_vector data(data_at + 9);
    std::memcpy(data.data(), "ZOO 2.10 Archive.", 17);
    test::put_le(data, 20, 0xfdc4a7dc);
    test::put_le(data, 24, dir);
    const size_t closing = append_closing_entry(data);
    const std::array<std::string, 3> contents = {"abc", "def", "ghi"};
    std::memcpy(data.data() + data_at, "abcdefghi", 9);
    const std::array<size_t, 5> data_index = {0, 1, 1, 2, 0};
    for (size_t i = 0; i < 5; ++i) {
        const auto pos = dir + i * rec;
        const auto& bytes = contents[data_index[i]];
        test::put_le(data, pos, 0xfdc4a7dc);
        test::put_le(data, pos + 6, i < 4 ? pos + rec : closing);
        test::put_le(data, pos + 10, data_at + 3 * data_index[i]);
        test::put_le(data, pos + 14, 0x5000 + i, 2); // Date
        test::put_le(data, pos + 16, 0x6000 + i, 2); // Time
        test::put_le(data, pos + 18, eval_crc16_ibm(byte_span(reinterpret_cast<const byte*>(bytes.data()), 3)), 2);
        test::put_le(data, pos + 20, 3);
        test::put_le(data, pos + 24, 3);
        data[pos + 30] = (i == 1 || i == 3) ? 1 : 0;
        const std::string name = i == 4 ? "TWELVE_CHARS" : "NAME" + std::to_string(i);
        std::memcpy(data.data() + pos + 38, name.data(), name.size());
    }
    auto archive = zoo_archive::open(data);
    REQUIRE(archive.has_value());
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 3);
    const std::array<size_t, 3> record = {0, 2, 4};
    const std::array<const char*, 3> names = {"NAME0", "NAME2", "TWELVE_CHARS"};
    size_t calls = 0;
    (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t written, size_t total) {
        CHECK(entry.name == names[calls]);
        CHECK(written == 3);
        CHECK(total == 3);
        ++calls;
    });
    for (size_t k = 0; k < 3; ++k) {
        CAPTURE(k);
        const auto& f = files[k];
        CHECK(f.name == names[k]);
        CHECK(f.folder_index == k);
        CHECK(f.folder_offset == data_at + 3 * data_index[record[k]]);
        CHECK(f.datetime.date == 0x5000 + record[k]);
        CHECK(f.datetime.time == 0x6000 + record[k]);
        auto bytes = (*archive)->extract(f);
        REQUIRE(bytes);
        CHECK(std::string(bytes->begin(), bytes->end()) == contents[data_index[record[k]]]);
    }
    CHECK(calls == 3);

    // Data positions near 4 GiB must not wrap past the bounds check, which the open makes.
    auto far = data;
    test::put_le(far, dir + 10, 0xFFFFFF00u);
    test::put_le(far, dir + 24, 0x110); // The 32-bit sum, 0x10, lies inside the archive.
    auto wrapped = zoo_archive::open(far);
    ::test::check_error(wrapped, error_code::TruncatedArchive);
}

TEST_CASE("ZOO member names stay inside the extraction directory") {
    // Stored records of 59 bytes, linked from offset 46, each followed by its data: the
    // expected listed name. The 13-byte name field ends at a NUL.
    const std::pair<std::string, std::string> members[] = {
        {"../zoo_up.txt", "zoo_up.txt"},
        {"/zoo_abs.txt", "zoo_abs.txt"},
        {"C:\\zoo_c.txt", "zoo_c.txt"},
        {"zoo\\back.txt", "zoo/back.txt"},
        {"..\\..\\x.txt", "x.txt"},
        {std::string("zero.txt\0../x", 13), "zero.txt"},
    };
    constexpr size_t dir = 46, rec = 59;
    byte_vector data(dir);
    std::memcpy(data.data(), "ZOO 2.10 Archive.", 17);
    test::put_le(data, 20, 0xfdc4a7dc);
    test::put_le(data, 24, dir);
    std::vector<std::string> expected;
    for (size_t i = 0; i < std::size(members); ++i) {
        const auto& [raw, listed] = members[i];
        const auto pos = data.size();
        data.resize(pos + rec + listed.size());
        test::put_le(data, pos, 0xfdc4a7dc);
        test::put_le(data, pos + 6, data.size()); // The next record, or the closing entry
        test::put_le(data, pos + 10, pos + rec);
        test::put_le(data, pos + 18,
                     eval_crc16_ibm(byte_span(reinterpret_cast<const byte*>(listed.data()), listed.size())), 2);
        test::put_le(data, pos + 20, listed.size());
        test::put_le(data, pos + 24, listed.size());
        std::memcpy(data.data() + pos + 38, raw.data(), raw.size());
        std::memcpy(data.data() + pos + rec, listed.data(), listed.size());
        expected.push_back(listed);
    }
    append_closing_entry(data);
    auto archive = zoo_archive::open(data);
    REQUIRE(archive.has_value());
    test::check_confined_names(**archive, expected);
}

TEST_CASE("ZOO refuses to hold a member that declares more than 1 GiB") {
    const auto license = ::test::read_file(LICENSE_FILE);
    for (const char* sample : {"store.zoo", "default.zoo", "high_per.zoo"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        auto data = ::test::read_file(CORPUS_DIR / sample);
        const size_t dir = read_u32_le(&data[24]);
        ::test::put_le(data, dir + 20, (u64{1} << 30) + 1); // Original size
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = zoo_archive::open(data);
        REQUIRE(archive);
        auto entry = (*archive)->files().front();
        ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
        // The listed size is the caller's copy; the member's own size decides.
        entry.uncompressed_size = 0;
        ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
        // Streaming holds no more than a buffer, whatever the member declares; the data
        // ends short of it.
        vector_output_stream sink;
        const bool stored = sample_name == "store.zoo";
        ::test::check_error((*archive)->extract_to(entry, sink),
                            stored ? error_code::CorruptData : error_code::InputBufferUnderflow);
        CHECK(sink.data() == (stored ? byte_vector{} : license));
    }
}

TEST_CASE("ZOO decodes a member that declares 1 GiB into memory that follows the output") {
    for (const char* sample : {"default.zoo", "high_per.zoo"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        auto data = ::test::read_file(CORPUS_DIR / sample);
        const size_t dir = read_u32_le(&data[24]);
        ::test::put_le(data, dir + 20, u64{1} << 30); // Original size
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = zoo_archive::open(data);
        REQUIRE(archive);
        // The data ends with LICENSE, short of the declared size, which memory could not hold.
        auto result = (*archive)->extract((*archive)->files().front());
        ::test::check_error(result, error_code::InputBufferUnderflow);
    }
}

TEST_CASE("ZOO ends an -lh5- member at its declared size") {
    // lzh_overrun.zoo declares 100 bytes; its stream decodes to 1 MiB of spaces, and the
    // CRC-16 is theirs (make_lzh_overrun.py).
    auto data = ::test::read_file(CORPUS_DIR / "lzh_overrun.zoo");
    const byte_vector decoded(size_t{1} << 20, byte{' '});
    {
        auto archive = zoo_archive::open(data);
        REQUIRE(archive);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.uncompressed_size == 100);
        ::test::check_error((*archive)->extract(entry), error_code::OutputBufferOverflow);
        vector_output_stream sink;
        ::test::check_error((*archive)->extract_to(entry, sink), error_code::OutputBufferOverflow);
        CHECK(sink.data().size() <= 100);
    }
    // One byte short of the stream still overflows; all of it is the member.
    const size_t dir = read_u32_le(&data[24]);
    for (const size_t declared : {decoded.size() - 1, decoded.size()}) {
        CAPTURE(declared);
        ::test::put_le(data, dir + 20, declared); // Original size
        auto archive = zoo_archive::open(data);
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

TEST_CASE("ZOO holds an extracted member in memory no larger than its declared size") {
    // lzh_overrun.zoo's stream cut to 1000 codes decodes to 256000 spaces in 64 KiB pieces,
    // which doubling would hold in 262144 bytes.
    auto data = ::test::read_file(CORPUS_DIR / "lzh_overrun.zoo");
    const size_t dir = read_u32_le(&data[24]);
    const size_t stream = read_u32_le(&data[dir + 10]);
    REQUIRE(data.at(stream) == 0x10); // 4096 codes
    data[stream] = 0x03;
    data[stream + 1] = 0xE8;
    const byte_vector decoded(256000, byte{' '});
    ::test::put_le(data, dir + 18, eval_crc16_ibm(decoded), 2);
    ::test::put_le(data, dir + 20, decoded.size());
    auto archive = zoo_archive::open(data);
    REQUIRE(archive);
    auto member = (*archive)->extract((*archive)->files().front());
    REQUIRE(member);
    CHECK(*member == decoded);
    CHECK(member->capacity() == decoded.size());
}

TEST_CASE("ZOO takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"store.zoo", "default.zoo", "high_per.zoo"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::zoo_dir() / sample);
        auto archive = zoo_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("ZOO lists the directory and long names of an entry's variable part") {
    // lsar lists sub.zoo as sb/license, and high_per.zoo and store.zoo as ../license,
    // which Crate keeps inside the destination.
    const struct {
        const char* sample;
        const char* names;
    } cases[] = {
        {"sub.zoo", "sb/license\n"},
        {"high_per.zoo", "license\n"},
        {"store.zoo", "license\n"},
        {"default.zoo", "license\n"},
    };
    for (const auto& c : cases) {
        const std::string sample_name = c.sample;
        CAPTURE(sample_name);
        auto archive = zoo_archive::open(CORPUS_DIR / c.sample);
        REQUIRE(archive);
        CHECK(::test::listed_names(**archive) == std::string(c.names));
    }
    auto archive = zoo_archive::open(CORPUS_DIR / "sub.zoo");
    REQUIRE(archive);
    const auto bytes = (*archive)->extract((*archive)->files().front());
    REQUIRE(bytes);
    CHECK(bytes->size() == 11357);
}

TEST_CASE("ZOO long names and directory names stay inside the extraction directory") {
    // lsar lists names.zoo as short.txt, sub/dir/a long file name.txt, ../../up.txt,
    // /tmp/abs.txt, ../../evil.txt and C:\dos/DRIVE.TXT.
    auto archive = zoo_archive::open(CORPUS_DIR / "names.zoo");
    REQUIRE(archive);
    ::test::check_confined_names(**archive, {"short.txt", "sub/dir/a long file name.txt", "up.txt",
                                             "tmp/abs.txt", "evil.txt", "dos/DRIVE.TXT"});
}

TEST_CASE("ZOO members whose data ends before their declared size fail, whatever the CRC-16 says") {
    // Each method's member of LICENSE with a larger original size (the entry's field 20
    // bytes in); its CRC-16 stays that of LICENSE. lsar -t fails each ("Wrong size!" for
    // stored and LZW members, "Attempted to read more data than was available" for -lh5-).
    const auto license = ::test::read_file(LICENSE_FILE);
    struct sample {
        const char* name;
        error_code code;
        const char* message;
    };
    for (const auto& s : {
             sample{"store.zoo", error_code::CorruptData, "ZOO stored member holds 11357 bytes but declares %"},
             sample{"default.zoo", error_code::InputBufferUnderflow, "LZW data ends before the member's declared size"},
             sample{"high_per.zoo", error_code::InputBufferUnderflow, "LZH data ends before the member's declared size"},
         }) {
        const std::string name = s.name;
        CAPTURE(name);
        const auto original = ::test::read_file(CORPUS_DIR / s.name);
        const size_t dir = read_u32_le(&original[24]);
        for (const u64 declared : {u64{11357}, u64{11358}, u64{12000}, u64{1} << 20}) {
            CAPTURE(declared);
            auto data = original;
            REQUIRE(read_u32_le(&data[dir + 20]) == license.size());
            ::test::put_le(data, dir + 20, declared);
            std::string message = s.message;
            if (const auto at = message.find('%'); at != std::string::npos) message.replace(at, 1, std::to_string(declared));
            for (const bool streamed : {false, true}) {
                CAPTURE(streamed);
                ::test::one_byte_streambuf buffer(data);
                std::istream input(&buffer);
                auto archive = streamed ? zoo_archive::open(input) : zoo_archive::open(data);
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
                ::test::check_error(whole, s.code);
                CHECK(std::string(whole.error().message()) == message);
                ::test::check_error(to_sink, s.code);
                CHECK(std::string(to_sink.error().message()) == message);
            }
        }
    }
}

TEST_CASE("ZOO stored members whose payload is longer than their declared size extract the declared bytes") {
    // store.zoo's member with its compressed size (the entry's field 24 bytes in) raised:
    // lsar -t passes each and unar writes LICENSE, the declared size and CRC-16 deciding.
    // A smaller compressed size is a short member ("Wrong size!" in lsar).
    const auto license = ::test::read_file(LICENSE_FILE);
    const auto original = ::test::read_file(CORPUS_DIR / "store.zoo");
    const size_t dir = read_u32_le(&original[24]);
    REQUIRE(read_u32_le(&original[dir + 24]) == license.size());
    auto outcome = [&](const byte_vector& data) {
        std::vector<std::string> out;
        for (const bool streamed : {false, true}) {
            ::test::one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto archive = streamed ? zoo_archive::open(input) : zoo_archive::open(data);
            REQUIRE(archive);
            const auto& entry = (*archive)->files().front();
            auto bytes = (*archive)->extract(entry);
            vector_output_stream sink;
            auto written = (*archive)->extract_to(entry, sink);
            out.push_back(bytes ? (*bytes == license ? "license" : "other bytes") : std::string(bytes.error().message()));
            out.push_back(written ? (sink.data() == license && *written == license.size() ? "license" : "other bytes")
                                  : std::string(written.error().message()));
        }
        return out;
    };
    for (const size_t extra : {size_t{1}, size_t{5}, size_t{40}, size_t{56}}) {
        CAPTURE(extra);
        auto data = original;
        ::test::put_le(data, dir + 24, license.size() + extra);
        CHECK(outcome(data) == std::vector<std::string>(4, "license"));
        // The CRC-16 still judges the declared bytes.
        data[dir + 18] ^= 0x01;
        CHECK(outcome(data) == std::vector<std::string>(4, ::test::checksum_mismatch(
            "ZOO CRC-16", read_u16_le(&data[dir + 18]), eval_crc16_ibm(license), 4)));
    }
    for (const size_t fewer : {size_t{1}, size_t{100}}) {
        CAPTURE(fewer);
        auto data = original;
        ::test::put_le(data, dir + 24, license.size() - fewer);
        CHECK(outcome(data) == std::vector<std::string>(4, "ZOO stored member holds " +
                                                               std::to_string(license.size() - fewer) +
                                                               " bytes but declares 11357"));
    }
}

TEST_CASE("ZOO fails to open an archive cut before the end of its directory") {
    // A ZOO directory ends at an entry whose next pointer is 0. A cut archive, or a next
    // pointer past the input or to an entry the input does not hold whole, fails the open
    // with TruncatedArchive rather than listing the members before the cut; lsar -t lists
    // and passes those members.
    for (const char* sample : {"names.zoo", "store.zoo", "default.zoo", "high_per.zoo", "sub.zoo", "lzh_overrun.zoo"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(CORPUS_DIR / sample);
        REQUIRE(zoo_archive::open(data).has_value());
        std::vector<size_t> other;
        // Nothing at all is not a ZOO archive.
        ::test::check_error(zoo_archive::open(byte_span(data).first(0)), error_code::InvalidSignature, "Not a ZOO archive");
        for (size_t cut = 1; cut < data.size(); ++cut) {
            auto opened = zoo_archive::open(byte_span(data).first(cut));
            if (opened || opened.error().code() != error_code::TruncatedArchive) other.push_back(cut);
        }
        CHECK(other.empty());
    }
    const auto names = ::test::read_file(CORPUS_DIR / "names.zoo");
    const size_t second = 107; // The second entry, whose next pointer is 6 bytes in
    REQUIRE(read_u32_le(&names[second]) == 0xFDC4A7DCu);
    for (const size_t next : {names.size() + 10, names.size() - 20, names.size()}) {
        CAPTURE(next);
        auto data = names;
        ::test::put_le(data, second + 6, next);
        for (const bool streamed : {false, true}) {
            CAPTURE(streamed);
            ::test::one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto opened = streamed ? zoo_archive::open(input) : zoo_archive::open(data);
            ::test::check_error(opened, error_code::TruncatedArchive);
        }
    }
}

TEST_CASE("ZOO ends its directory at the entry whose next pointer is 0, which is no member") {
    // zoo ends every directory with a tagged entry whose next pointer is 0. With bytes
    // after the archive, as XMODEM's ^Z padding to 128 bytes leaves, that entry holds a
    // whole record, and it is still not a member.
    const auto license = ::test::read_file(LICENSE_FILE);
    const auto original = ::test::read_file(CORPUS_DIR / "default.zoo");
    for (const size_t padding : {size_t{3}, size_t{128 - original.size() % 128}, size_t{128 - original.size() % 128 + 128}}) {
        CAPTURE(padding);
        auto data = original;
        data.resize(data.size() + padding, byte{0x1A});
        for (const bool streamed : {false, true}) {
            CAPTURE(streamed);
            ::test::one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto opened = streamed ? zoo_archive::open(input) : zoo_archive::open(data);
            REQUIRE(opened.has_value());
            REQUIRE((*opened)->files().size() == 1);
            CHECK((*opened)->files().front().name == "license");
            test::temp_directory scratch;
            const auto r = test::extract_confined(**opened, scratch.path);
            CHECK(r.result.has_value());
            CHECK(r.inside == std::map<std::string, std::string>{{"license", std::string(license.begin(), license.end())}});
        }
    }

    // An archive whose only entry has a next pointer of 0 lists nothing, as lsar does,
    // with or without the bytes of the closing entry that followed it.
    auto lone = ::test::read_file(CORPUS_DIR / "store.zoo");
    const size_t dir = read_u32_le(&lone[24]);
    const size_t closing = read_u32_le(&lone[dir + 6]);
    REQUIRE(closing + 56 == lone.size());
    ::test::put_le(lone, dir + 6, 0);
    for (const size_t end : {lone.size(), closing}) {
        CAPTURE(end);
        auto opened = zoo_archive::open(byte_span(lone).first(end));
        REQUIRE(opened.has_value());
        CHECK((*opened)->files().empty());
    }
}

TEST_CASE("ZOO fails a directory pointer that reaches no entry tag, or an entry already read") {
    // lsar reports "Archive parsing failed! (Data is corrupted.)" for each of these, the
    // closing entry's flipped tag included, where Crate ended the listing without an error.
    const auto names = ::test::read_file(CORPUS_DIR / "names.zoo");
    const size_t first = read_u32_le(&names[24]);
    const size_t second = read_u32_le(&names[first + 6]);
    REQUIRE(second == 107);
    size_t closing = second;
    while (read_u32_le(&names[closing + 6]) != 0) closing = read_u32_le(&names[closing + 6]);
    REQUIRE(closing + 56 == names.size());

    struct damage {
        const char* what;
        size_t at;      // Where to write
        u32 value;      // The 32-bit value written there, or 0 to flip the byte's low bit
        std::string message;
    };
    const auto at_offset = [](size_t pos, const char* rest) {
        return "ZOO directory entry at offset " + std::to_string(pos) + rest;
    };
    for (const auto& d : {damage{"second entry's tag", second, 0, at_offset(second, " has no tag")},
                          damage{"closing entry's tag", closing + 3, 0, at_offset(closing, " has no tag")},
                          damage{"first pointer inside an entry", 24, static_cast<u32>(first + 10),
                                 at_offset(first + 10, " has no tag")},
                          damage{"next pointer into member data", second + 6, 150, at_offset(150, " has no tag")},
                          damage{"next pointer back to the first entry", second + 6, static_cast<u32>(first),
                                 at_offset(first, " is reached a second time")},
                          damage{"next pointer to itself", second + 6, static_cast<u32>(second),
                                 at_offset(second, " is reached a second time")}}) {
        CAPTURE(std::string(d.what));
        auto data = names;
        if (d.value == 0) {
            data[d.at] ^= 0x01;
        } else {
            ::test::put_le(data, d.at, d.value);
        }
        for (const bool streamed : {false, true}) {
            CAPTURE(streamed);
            ::test::one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto opened = streamed ? zoo_archive::open(input) : zoo_archive::open(data);
            ::test::check_error(opened, error_code::InvalidHeader);
            CHECK(std::string(opened.error().message()) == d.message);
        }
    }

    // A deleted entry is still part of the chain: its member is not listed, the rest are.
    auto deleted = names;
    deleted[second + 30] = 1;
    auto opened = zoo_archive::open(deleted);
    REQUIRE(opened.has_value());
    CHECK((*opened)->files().size() == 5);
}
