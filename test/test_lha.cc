#include "check_error.hh"
#include "address_space_limit.hh"
#include "fixture_io.hh"
#include "one_byte_stream.hh"
#include "member_check.hh"
#include "binary_fixture.hh"
#include <crate/core/bit_reader.hh>
#include "test_streaming.hh"
#include "listing_fields.hh"
#include "confined_extraction.hh"
#include "temp_directory.hh"
#include "finish_within.hh"
#include <crate/core/crc.hh>
#include <crate/core/path.hh>
#include <crate/compression/lha_new.hh>
#include <crate/compression/lzss.hh>
#include <doctest/doctest.h>
#include <crate/formats/lha.hh>
#include <crate/test_config.hh>
#include <array>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <memory>
#include <chrono>
#include <fstream>
#include <istream>
#include <map>
#include <set>
#include <initializer_list>
#include <string>
#include <streambuf>
#include <string_view>
#include <utility>
#include <vector>

using namespace crate;

namespace {
    const auto ARCHIVES_DIR = ::test::lha_dir();

}

TEST_SUITE("LhaArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        ::test::check_error(lha_archive::open(invalid_data), error_code::InvalidSignature,
                            "Not an LHA archive: no header found");
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        ::test::check_error(lha_archive::open(empty), error_code::InvalidSignature, "Not an LHA archive: no header found");
    }
}

namespace {
    // What opening an LHA input gives, as text, so that every row of a table runs.
    std::string lha_outcome(byte_span data) {
        auto archive = lha_archive::open(data);
        if (!archive) {
            return "error " + std::to_string(static_cast<int>(archive.error().code())) + " " +
                   std::string(archive.error().message());
        }
        std::string listing;
        for (const auto& f : (*archive)->files()) {
            auto bytes = (*archive)->extract(f);
            listing += f.name + " " + std::to_string(f.uncompressed_size) + " ";
            listing += bytes ? std::to_string(eval_crc_32(*bytes))
                             : "error " + std::to_string(static_cast<int>(bytes.error().code()));
            listing += ";";
        }
        return listing;
    }
}

TEST_CASE("LHA lists the archive behind each self-extracting stub of lhasa's test suite") {
    // The member, its size and its CRC-32 as lhasa's listings in output/ give them and
    // lhasa extracts them; names keep the case stored. Amiga LhA keeps an archive of its
    // own inside the stub, and Atari LHarc's stub follows its archive. Crate does not
    // decode PMarc's -pm2-.
    const std::string gpl = " 18092 1313272993;";
    const std::string gpl_gz = " 6829 3832087939;";
    const std::pair<const char*, std::string> stubs[] = {
        {"explzh_723/declha_sfx_ansi.exe", "gpl-2" + gpl},
        {"explzh_723/declha_sfx_unicode.exe", "gpl-2" + gpl},
        {"larc333/sfx.com", "GPL-2.GZ" + gpl_gz},
        {"lh2_222/sfx.exe", "gpl-2.gz" + gpl_gz},
        {"lha213/sfx.exe", "GPL-2" + gpl},
        {"lha255e/sfx.exe", "GPL-2" + gpl},
        {"lha_amiga_122/sfx.run", "gpl-2" + gpl},
        {"lharc113/sfx.com", "GPL-2" + gpl},
        {"lharc_atari_313a/sfx.tos", "GPL2" + gpl},
        {"lha_x68k_213/sfx.x", "GPL-2" + gpl},
        {"lhmelt_16536/sfx_winsfx_213.exe", "gpl-2" + gpl},
        {"lhmelt_16536/sfx_winsfx32_213.exe", "gpl-2" + gpl},
        {"lhmelt_16536/sfx_winsfx32m_250.exe", "gpl-2" + gpl},
        {"lhmelt_16536/sfx_winsfxm_250.exe", "gpl-2" + gpl},
        {"pmarc2/sfx.com", "GPL-2. 18176 error " + std::to_string(static_cast<int>(error_code::UnsupportedCompression)) + ";"},
    };
    for (const auto& [stub, listing] : stubs) {
        CAPTURE(std::string(stub));
        CHECK(lha_outcome(::test::read_file(ARCHIVES_DIR / stub)) == listing);
    }
}

TEST_CASE("LHA finds an archive behind other bytes as lhasa does") {
    // Each input with what lhasa 0.4.0 lists for it, but where noted.
    const auto archive = ::test::read_file(ARCHIVES_DIR / "lha213/lh5.lzh");
    const std::string gpl = "GPL-2 18092 1313272993;";
    const std::string none = "error " + std::to_string(static_cast<int>(error_code::InvalidSignature)) +
                             " Not an LHA archive: no header found";
    const auto after = [](byte_vector prefix, const byte_vector& data) {
        prefix.insert(prefix.end(), data.begin(), data.end());
        return prefix;
    };
    const auto behind = [&](byte_vector prefix) { return after(std::move(prefix), archive); };
    byte_vector noise(4096);
    u32 state = 1;
    for (auto& b : noise) {
        state = state * 1103515245 + 12345;
        b = static_cast<u8>(state >> 24);
    }
    // A header that names another method with its checksum made to match.
    const auto with_method = [&](std::string_view method) {
        auto data = archive;
        std::memcpy(data.data() + 2, method.data(), 5);
        u8 sum = 0;
        for (size_t i = 2; i < size_t{data[0]} + 2; ++i) sum = static_cast<u8>(sum + data[i]);
        data[1] = sum;
        return data;
    };
    const std::string text = "This README mentions -lh5- and -pm2- as methods.\n";
    const std::vector<std::pair<std::string, byte_vector>> rows_found = {
        {"1 zero", behind(byte_vector(1))},
        {"1000 zeros", behind(byte_vector(1000))},
        {"65,535 zeros", behind(byte_vector(65535))},
        {"4096 bytes of noise", behind(noise)},
        // lhasa 0.4.0 stops at the first place that looks like a header; the listings of
        // its test suite show later lhasa going on, as Crate does.
        {"text that names methods", behind(byte_vector(text.begin(), text.end()))},
        {"a header with a checksum that fails", behind(after(byte_vector(10), [&] {
             auto data = archive;
             data[1] = static_cast<u8>(data[1] ^ 0xFF);
             return data;
         }()))},
        // PMarc's stub header, whatever its fields hold.
        {"a -pms- header", behind(with_method("-pms-"))},
    };
    for (const auto& [name, data] : rows_found) {
        CAPTURE(name);
        CHECK(lha_outcome(data) == gpl);
    }
    // The methods lhasa looks for: -lh?-, -lz?- and -pm?-.
    // Its member is found and listed; its bytes are not data of the method named.
    for (const char* method : {"-lhx-", "-lz5-", "-pm0-"}) {
        CAPTURE(std::string(method));
        CHECK(lha_outcome(after(byte_vector(100), with_method(method))).substr(0, 12) == "GPL-2 18092 ");
    }
    for (const char* method : {"-ab5-", "xlh5-", "-lh5x"}) {
        CAPTURE(std::string(method));
        CHECK(lha_outcome(after(byte_vector(100), with_method(method))) == none);
    }
    // Input with no header is not an LHA archive, where lhasa lists no files.
    CHECK(lha_outcome(byte_vector(text.begin(), text.end())) == none);
    CHECK(lha_outcome(byte_vector(1)) == none);
    // A first header 128 KiB in or further is not looked for.
    CHECK(lha_outcome(behind(byte_vector((size_t{128} << 10) + 1))) == none);
}

TEST_CASE("LHA fails a first header whose method is damaged rather than list the archive without it") {
    // A method byte of the first header changed: its other fields still lead to the second
    // header, which the search behind a stub would otherwise take for the archive's start.
    const std::pair<const char*, size_t> damaged[] = {
        {"generated/pm1/pm1.pma", 2}, {"lh2_222/eas.lzh", 3}, {"regression/multiple.lzh", 6}};
    for (const auto& [sample, at] : damaged) {
        CAPTURE(std::string(sample));
        CAPTURE(at);
        auto data = ::test::read_file(ARCHIVES_DIR / sample);
        data[at] = static_cast<u8>(data[at] ^ 0xFF);
        CHECK(lha_outcome(data) == "error " + std::to_string(static_cast<int>(error_code::InvalidChecksum)) +
                                       " LHA header checksum mismatch");
    }
    // Any fixture whose archive starts at its first byte, with any byte of the method's
    // frame changed, fails or lists every member.
    size_t archives = 0;
    for (const auto& item : std::filesystem::recursive_directory_iterator(ARCHIVES_DIR)) {
        if (!item.is_regular_file() || item.path().parent_path().filename() == "output") continue;
        const auto data = ::test::read_file(item.path());
        if (data.size() < 22 || data[2] != '-' || data[6] != '-') continue;
        auto intact = lha_archive::open(data);
        if (!intact || (*intact)->files().empty()) continue;
        ++archives;
        for (const size_t at : {size_t{2}, size_t{3}, size_t{4}, size_t{6}}) {
            for (const u8 mask : {u8{0x01}, u8{0xFF}}) {
                auto changed = data;
                changed[at] = static_cast<u8>(changed[at] ^ mask);
                auto archive = lha_archive::open(changed);
                CAPTURE(item.path().string());
                CAPTURE(at);
                CAPTURE(int{mask});
                CHECK((!archive || (*archive)->files().size() == (*intact)->files().size()));
            }
        }
    }
    CHECK(archives > 100);
}

TEST_CASE("LHA fails a damaged first header that leads to a header, the end or an end marker") {
    const std::string checksum = "error " + std::to_string(static_cast<int>(error_code::InvalidChecksum)) +
                                 " LHA header checksum mismatch";
    const auto damaged = [](byte_vector data, size_t at) {
        data[at] = static_cast<u8>(data[at] ^ 0xFF);
        return data;
    };
    // An archive followed by another, as in libarchive's test_fuzz.lzh: the run from the
    // second header stops at the first archive's end marker, and the appended archive's
    // header is the one whose run reaches the end of the input.
    const auto multiple = ::test::read_file(ARCHIVES_DIR / "regression/multiple.lzh");
    const auto single = ::test::read_file(ARCHIVES_DIR / "lha213/lh5.lzh");
    auto joined = multiple;
    joined.insert(joined.end(), single.begin(), single.end());
    REQUIRE(lha_archive::open(joined));
    // One member, ended by an end marker or by the input.
    auto unended = single;
    REQUIRE(unended.back() == 0);
    unended.pop_back();
    for (const size_t at : {size_t{2}, size_t{3}, size_t{4}, size_t{6}}) {
        CAPTURE(at);
        CHECK(lha_outcome(damaged(joined, at)) == checksum);
        CHECK(lha_outcome(damaged(single, at)) == checksum);
        CHECK(lha_outcome(damaged(unended, at)) == checksum);
    }
}

TEST_CASE("LHA reads a level 2 header whose length is a multiple of 256") {
    // Such a header starts with a zero byte, which is no end marker before the level and
    // method of a level 2 header. Listings and bytes as lhasa 0.4.0 gives them.
    const std::string a = "The first member.\n", b = "The second member, after a header of its own.\n",
                      c = "The third.\n";
    const auto member = [](const char* name, const std::string& text) {
        return std::string(name) + " " + std::to_string(text.size()) + " " +
               std::to_string(eval_crc_32(byte_span(reinterpret_cast<const u8*>(text.data()), text.size()))) + ";";
    };
    CHECK(lha_outcome(::test::read_file(ARCHIVES_DIR / "crafted/first256.lzh")) == member("a.txt", a) + member("b.txt", b));
    CHECK(lha_outcome(::test::read_file(ARCHIVES_DIR / "crafted/second256.lzh")) ==
          member("a.txt", a) + member("b.txt", b) + member("c.txt", c));
}

TEST_CASE("LHA fails a first header after a zero byte by its own level or size") {
    // first256.lzh's first header is 256 bytes long, so it starts with a zero byte; with its
    // level changed it is no level 2 header, but a damaged one rather than an empty archive.
    const auto data = ::test::read_file(ARCHIVES_DIR / "crafted/first256.lzh");
    const auto code = [](error_code c) { return "error " + std::to_string(static_cast<int>(c)) + " "; };
    for (unsigned bit = 0; bit < 8; ++bit) {
        auto changed = data;
        changed[20] = static_cast<u8>(changed[20] ^ (1u << bit));
        CAPTURE(int{changed[20]});
        const auto outcome = lha_outcome(changed);
        if (changed[20] == 3) {
            CHECK(outcome == code(error_code::InvalidHeader) + "LHA level 3 header does not start with the word size 4");
        } else if (changed[20] < 2) {
            CHECK(outcome == code(error_code::InvalidChecksum) + "LHA header checksum mismatch");
        } else {
            CHECK(outcome == code(error_code::InvalidHeader) + "LHA header at offset 0 has level " +
                                 std::to_string(changed[20]) + "; only levels 0 to 3 exist");
        }
    }
}

TEST_CASE("LHA fails an archive behind a stub that runs past the end of the input as truncated") {
    const std::string cut = "error " + std::to_string(static_cast<int>(error_code::TruncatedArchive)) +
                            " LHA archive behind a self-extracting stub runs past the end of the input";
    // Each stub of lhasa's test suite, its member's data cut in the middle and before its
    // last byte.
    for (const char* stub : {"explzh_723/declha_sfx_ansi.exe", "explzh_723/declha_sfx_unicode.exe",
                             "larc333/sfx.com", "lh2_222/sfx.exe", "lha213/sfx.exe", "lha255e/sfx.exe",
                             "lha_amiga_122/sfx.run", "lharc113/sfx.com", "lharc_atari_313a/sfx.tos",
                             "lha_x68k_213/sfx.x", "lhmelt_16536/sfx_winsfx_213.exe",
                             "lhmelt_16536/sfx_winsfx32_213.exe", "lhmelt_16536/sfx_winsfx32m_250.exe",
                             "lhmelt_16536/sfx_winsfxm_250.exe", "pmarc2/sfx.com"}) {
        CAPTURE(std::string(stub));
        const auto data = ::test::read_file(ARCHIVES_DIR / stub);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        const auto& member = (*archive)->files().front();
        for (const size_t end : {member.folder_offset + member.compressed_size / 2,
                                 member.folder_offset + member.compressed_size - 1}) {
            CAPTURE(end);
            CHECK(lha_outcome(byte_span(data).first(end)) == cut);
        }
    }
    // An archive of several members behind other bytes, cut inside its third header.
    const auto multiple = ::test::read_file(ARCHIVES_DIR / "regression/multiple.lzh");
    byte_vector behind(1000, u8{'x'});
    behind.insert(behind.end(), multiple.begin(), multiple.end());
    auto listed = lha_archive::open(behind);
    REQUIRE(listed);
    REQUIRE((*listed)->files().size() >= 3);
    const size_t third = (*listed)->files()[1].folder_offset + (*listed)->files()[1].compressed_size;
    CHECK(lha_outcome(byte_span(behind).first(third + 10)) ==
          "error " + std::to_string(static_cast<int>(error_code::TruncatedArchive)) + " LHA header at offset " +
              std::to_string(third) + " runs past the end of the input");
    // A lone header whose data runs past the end of other bytes is a cut archive too.
    auto lone = ::test::read_file(ARCHIVES_DIR / "lha213/lh5.lzh");
    lone.resize(size_t{lone[0]} + 2);
    byte_vector short_data(1000, u8{'x'});
    short_data.insert(short_data.begin() + 100, lone.begin(), lone.end());
    CHECK(lha_outcome(short_data) == cut);
    // Amiga LhA's stub holds an archive of its own; the archive behind it cut inside its
    // header is still a cut archive, not the stub's.
    const auto amiga = ::test::read_file(ARCHIVES_DIR / "lha_amiga_122/sfx.run");
    const size_t header = 6112;
    REQUIRE(std::memcmp(&amiga[header + 2], "-lh", 3) == 0);
    REQUIRE(header + amiga[header] + 2 == (*lha_archive::open(amiga))->files().front().folder_offset);
    for (const size_t end : {header + 7, header + 15, header + 21, header + 22, header + 28}) {
        CAPTURE(end);
        CHECK(lha_outcome(byte_span(amiga).first(end)) ==
              "error " + std::to_string(static_cast<int>(error_code::TruncatedArchive)) + " LHA header at offset " +
                  std::to_string(header) + " runs past the end of the input");
    }
    // A header that does not read, whose own bytes are whole, is no cut archive however far
    // its packed size reaches: here a level 2 header declaring fewer bytes than its fields.
    auto level2 = ::test::read_file(ARCHIVES_DIR / "lha_unix114i/h2_lh5.lzh");
    REQUIRE(level2[20] == 2);
    level2.resize(read_u16_le(level2.data()));
    ::test::put_le(level2, 0, u16{25});
    byte_vector unread(1000, u8{'x'});
    unread.insert(unread.begin() + 100, level2.begin(), level2.end());
    REQUIRE(100 + level2.size() + read_u32_le(&level2[7]) > unread.size());
    CHECK(lha_outcome(unread) == "error " + std::to_string(static_cast<int>(error_code::InvalidSignature)) +
                                     " Not an LHA archive: no header found");
}

TEST_CASE("LHA passes over PMarc's stub at the start whatever its size byte holds") {
    auto data = ::test::read_file(ARCHIVES_DIR / "pmarc2/sfx.com");
    data[0] = 0;
    CHECK(lha_outcome(data) ==
          "GPL-2. 18176 error " + std::to_string(static_cast<int>(error_code::UnsupportedCompression)) + ";");
}

TEST_CASE("LHA looks behind a stub in time linear in the input") {
    // One byte, then empty members up to 4 MB, then a byte that is no header: every
    // member's header starts a run of headers that fails at that byte, as the first shows.
    byte_vector member{0, 0, '-', 'l', 'h', '0', '-'};
    member.resize(member.size() + 12);  // sizes and stamp, all zero
    for (const u8 b : {u8{0x20}, u8{0}, u8{1}, u8{'a'}, u8{0}, u8{0}}) member.push_back(b);  // attribute, level, name, CRC
    member[0] = static_cast<u8>(member.size() - 2);
    for (size_t i = 2; i < member.size(); ++i) member[1] = static_cast<u8>(member[1] + member[i]);
    auto data = std::make_shared<byte_vector>(1, u8{'x'});
    const size_t count = (size_t{4} << 20) / member.size();
    for (size_t i = 0; i < count; ++i) data->insert(data->end(), member.begin(), member.end());
    data->push_back('x');
    const auto listed = ::test::finish_within(std::chrono::seconds(20), [data]() -> size_t {
        auto archive = lha_archive::open(*data);
        return archive ? (*archive)->files().size() : 0;
    });
    REQUIRE(listed.has_value());
    CHECK(*listed == count);
}

TEST_CASE("LHA does not take a lone header in other bytes for an archive") {
    // A header with a matching checksum whose packed size leads into bytes that are no
    // header: what follows it is neither another header nor an end marker.
    auto lone = ::test::read_file(ARCHIVES_DIR / "lha213/lh5.lzh");
    const size_t packed = read_u32_le(&lone[7]);
    lone.resize(size_t{lone[0]} + 2);
    byte_vector data(packed + 2000, u8{'x'});
    data.insert(data.begin() + 100, lone.begin(), lone.end());
    const std::string none = "error " + std::to_string(static_cast<int>(error_code::InvalidSignature)) +
                             " Not an LHA archive: no header found";
    CHECK(lha_outcome(data) == none);
    // Noise with method strings where headers would hold them, none of whose headers reads.
    byte_vector noise(size_t{64} << 10);
    u32 state = 7;
    for (auto& b : noise) {
        state = state * 1103515245 + 12345;
        b = static_cast<u8>(state >> 24);
    }
    for (size_t at = 5; at + 7 <= noise.size(); at += 61) std::memcpy(&noise[at + 2], "-lh5-", 5);
    CHECK(lha_outcome(noise) == none);
    // The same header and its data, ended by a zero byte, is an archive of one member.
    auto archive = ::test::read_file(ARCHIVES_DIR / "lha213/lh5.lzh");
    REQUIRE(archive.back() == 0);
    byte_vector ended(1000, u8{'x'});
    ended.insert(ended.begin() + 100, archive.begin(), archive.end());
    CHECK(lha_outcome(ended) == "GPL-2 18092 1313272993;");
}

TEST_CASE("LHA fails a first header with a level above 3 or cut before its level") {
    for (const char* sample : {"lha213/lh5.lzh", "lha_unix114i/h2_lh5.lzh", "lha_os2_208/h3_lh5.lzh"}) {
        CAPTURE(std::string(sample));
        auto data = ::test::read_file(ARCHIVES_DIR / sample);
        data[20] = 6;
        ::test::check_error(lha_archive::open(data), error_code::InvalidHeader,
                            "LHA header at offset 0 has level 6; only levels 0 to 3 exist");
        ::test::check_error(lha_archive::open(byte_span(data).first(10)), error_code::TruncatedArchive,
                            "LHA header at offset 0 runs past the end of the input");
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
                    ::test::check_error(bytes, error_code::TruncatedArchive);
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
    const u16 stored = eval_crc16_ibm(byte_span(data).last(1));
    data.back() = 'B';
    auto archive = lha_archive::open(data).value();
    ::test::check_error(archive->extract(archive->files().front()), error_code::InvalidChecksum,
                        ::test::checksum_mismatch("LHA CRC-16", stored, eval_crc16_ibm(byte_span(data).last(1)), 4));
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

TEST_CASE("LHA offsets beyond the ring wrap before copying repeated bytes") {
    // Two one-symbol blocks. A literal A, then a three-byte match one byte
    // further back than the window size, which repeats the last literal.
    auto check = [](unsigned bits, unsigned offset_bits, const byte_vector& input) {
        lha_new_decompressor decoder(bits, offset_bits);
        byte_vector out(4);
        const auto r = decoder.decompress_some(input, out, true);
        REQUIRE(r);
        CHECK(r->bytes_written == 4);
        CHECK(out == byte_vector(4, 'A'));
    };
    check(14, 4, {0, 1, 0, 0, 4, 0x10, 0, 0, 0x10, 0, 1, 0, 0xf, 0, 0, 0, 0});
    check(16, 5, {0, 1, 0, 0, 4, 0x10, 0, 0, 4, 0, 0, 0x40, 1, 0x10, 0, 0, 0, 0});
    check(17, 5, {0, 1, 0, 0, 4, 0x10, 0, 0, 4, 0, 0, 0x40, 1, 0x20, 0, 0, 0, 0});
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
    ::test::check_error(invalid, error_code::InvalidHuffmanTable);

    const byte_vector extended{0, 1, 0, 0, 4, 0x11, 0xe0};
    const byte_vector copy{0, 1, 0, 0, 0x10, 0, 0};
    for (decompressor* decoder : std::array<decompressor*, 2>{&lha, &zoo}) {
        decoder->reset();
        CHECK(crate::test::decompress_chunked(*decoder, extended, 1, 1) == byte_vector{'A'});
        decoder->reset();
        CHECK(crate::test::decompress_chunked(*decoder, copy, 1, 1) == byte_vector(3, ' '));
    }
}

namespace {
    // A level-2 member using `method` that holds one byte and declares `size` bytes.
    byte_vector lha_declaring(const char* method, u64 size) {
        auto data = stored_header(2);
        std::memcpy(data.data() + 2, method, 5);
        ::test::put_le(data, 11, size);
        return data;
    }

    constexpr const char* LHA_METHODS[] = {"-lh0-", "-lh1-", "-lh4-", "-lh5-", "-lh6-", "-lh7-", "-lzs-", "-lz5-"};
}

TEST_CASE("LHA refuses a member that declares more than 1 GiB") {
    for (const char* method : LHA_METHODS) {
        const std::string method_name = method;
        CAPTURE(method_name);
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = lha_archive::open(lha_declaring(method, (u64{1} << 30) + 1));
        REQUIRE(archive);
        ::test::check_error((*archive)->extract((*archive)->files().front()), error_code::AllocationLimitExceeded);
    }
}

TEST_CASE("LHA decodes a member that declares 1 GiB into memory that follows the output") {
    for (const char* method : LHA_METHODS) {
        const std::string method_name = method;
        CAPTURE(method_name);
        ::test::address_space_limit limit(::test::member_headroom);
        auto archive = lha_archive::open(lha_declaring(method, u64{1} << 30));
        REQUIRE(archive);
        // One byte of data decodes to a few bytes at most, then ends early or fails its
        // CRC; a stored member's one byte is not the size it declares.
        auto result = (*archive)->extract((*archive)->files().front());
        REQUIRE_FALSE(result);
        if (std::strcmp(method, "-lh0-") == 0) {
            CHECK(result.error().code() == error_code::CorruptData);
        } else {
            CHECK(result.error().code() != error_code::AllocationLimitExceeded);
        }
    }
}

TEST_CASE("LHA takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"regression/multiple.lzh", "lha213/lh5.lzh", "lh2_222/easubdir.lzh"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::lha_dir() / sample);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

namespace {
    struct lha_stamp_case {
        const char* sample;
        const char* utc;   // Lhasa's listing; DOS stamps under any zone, Unix times under UTC
        const char* tokyo; // The same members nine hours later where the header holds Unix time
    };

    // The stamps of the archive's members, comma separated, as listed under the zone.
    std::string lha_stamps(const char* sample, const char* zone_name) {
        ::test::scoped_time_zone zone(zone_name);
        auto archive = lha_archive::open(ARCHIVES_DIR / sample);
        if (!archive) return "open error";
        std::string stamps;
        for (const auto& file : (*archive)->files()) {
            stamps += (stamps.empty() ? "" : ", ") + ::test::dos_string(file.datetime);
        }
        return stamps;
    }

    void check_lha_stamps(std::initializer_list<lha_stamp_case> cases) {
        for (const auto& c : cases) {
            const std::string sample_name = c.sample;
            CAPTURE(sample_name);
            CHECK(lha_stamps(c.sample, "UTC0") == std::string(c.utc));
            CHECK(lha_stamps(c.sample, "JST-9") == std::string(c.tokyo));
        }
    }
}

TEST_CASE("LHA level 0 headers list DOS stamps, or the Unix time of a Unix extended area") {
    // Lhasa reads the Unix time from the extended area that LHa for Unix ('U') and
    // OS-9/68k LHa ('K') write after the CRC; OS-9/68k's DOS stamp is six hours off.
    check_lha_stamps({
        {"larc333/lz5.lzs", "2010-05-06 23:17:54", "2010-05-06 23:17:54"},
        {"lha_unix114i/h0_lh0.lzh", "2010-01-01 00:00:00", "2010-01-01 09:00:00"},
        {"lha_osk_201/h0_lh0.lzh", "2010-01-01 06:00:00", "2010-01-01 15:00:00"},
    });
}

TEST_CASE("LHA level 1 headers list their DOS stamps") {
    check_lha_stamps({
        {"lha_os2_208/subdir.lzh", "2011-12-03 16:38:50", "2011-12-03 16:38:50"},
        {"lha213/subdir.lzh", "2010-01-01 00:00:00", "2010-01-01 00:00:00"},
    });
}

TEST_CASE("LHA level 2 headers list their Unix times in the local time zone") {
    check_lha_stamps({
        {"lha_unix114i/h2_lh5.lzh", "2010-01-01 00:00:00", "2010-01-01 09:00:00"},
        {"explzh_723/h2_lh0.lzh", "2010-01-01 05:00:00", "2010-01-01 14:00:00"},
    });
}

TEST_CASE("LHA level 3 headers list their Unix times in the local time zone") {
    check_lha_stamps({
        {"lha_os2_208/h3_subdir.lzh", "2011-12-03 21:38:50", "2011-12-04 06:38:50"},
        {"lha_os2_208/h3_lh5.lzh", "2011-12-03 21:29:06", "2011-12-04 06:29:06"},
    });
}

TEST_CASE("LHA level 1 headers take directory and file names from their extensions") {
    // Lhasa lists the same paths, apart from its lower-case display of MS-DOS names and
    // the leading '/' it keeps where Crate keeps names relative.
    const struct {
        const char* sample;
        const char* names;
    } cases[] = {
        {"lha_os2_208/subdir.lzh", "subdir/subdir2/HELLO.TXT\n"},
        {"lha213/subdir.lzh", "SUBDIR/SUBDIR2/HELLO.TXT\n"},
        {"lha_x68k_213/h1_subdir.lzh", "subdir/subdir2/HELLO.TXT\n"},
        {"lha_osk_201/h1_subdir.lzh", "subdir/subdir2/hello.txt\n"},
        {"lha_os9_211c/h1_subdir.lzh", "SUBDIR/SUBDIR2/hello.txt\n"},
        // Amiga LHA 1.22 ends the path without a separator, and stores an empty
        // directory as a nameless -lh0- member, which lhasa lists as a directory.
        {"lha_amiga_122/level1.lzh", "subdir/subdir2/hello.txt\n"},
        {"lha_amiga_122/lh0_dirs_bug.lzh",
         "MainDir/00_File.txt\nMainDir/01_Dir/File01.txt\nMainDir/03_Dir/File01.txt\nMainDir/04_File.txt\n"},
        {"maclha_224/l1_full_subdir.lzh", "Untitled/subdir/subdir2/hello.txt\n"},
        {"regression/abspath.lzh", "tmp/absolute_path.txt\n"},
    };
    for (const auto& c : cases) {
        const std::string sample_name = c.sample;
        CAPTURE(sample_name);
        auto archive = lha_archive::open(ARCHIVES_DIR / c.sample);
        REQUIRE(archive);
        CHECK(::test::listed_names(**archive) == std::string(c.names));
    }
}

TEST_CASE("LHA level 1 headers list the Unix time of their extension") {
    // OS-9/68k LHa's DOS stamp is six hours off the Unix time that lhasa lists.
    check_lha_stamps({
        {"lha_osk_201/h1_lh0.lzh", "2010-01-01 06:00:00", "2010-01-01 15:00:00"},
        {"lengths/lh1-0.lzh", "2011-07-03 18:05:34", "2011-07-04 03:05:34"},
    });
}

namespace {
    // A stored level 1 member named `name`, then its extensions (type and data), then
    // `content`. The extensions count towards the packed size.
    byte_vector level1_member(std::string_view name, const std::vector<std::pair<u8, std::string>>& extensions,
                              std::string_view content) {
        const size_t base = 27 + name.size();
        byte_vector data(base, 0);
        size_t packed = content.size();
        for (const auto& [type, value] : extensions) packed += 3 + value.size();
        std::memcpy(data.data() + 2, "-lh0-", 5);
        ::test::put_le(data, 7, packed);
        ::test::put_le(data, 11, content.size());
        data[19] = 0x20;
        data[20] = 1;
        data[21] = static_cast<byte>(name.size());
        std::memcpy(data.data() + 22, name.data(), name.size());
        const byte_span body(reinterpret_cast<const byte*>(content.data()), content.size());
        ::test::put_le(data, 22 + name.size(), eval_crc16_ibm(body), 2);
        data[24 + name.size()] = 'U';
        for (size_t i = 0; i < extensions.size(); ++i) {
            const auto& value = extensions[i].second;
            ::test::put_le(data, data.size() - 2, 3 + value.size(), 2);
            data.push_back(extensions[i].first);
            data.insert(data.end(), value.begin(), value.end());
            data.insert(data.end(), {0, 0});
        }
        data[0] = static_cast<byte>(base - 2);
        for (size_t i = 2; i < base; ++i) data[1] += data[i];
        data.insert(data.end(), content.begin(), content.end());
        return data;
    }
}

TEST_CASE("LHA level 1 extension names stay inside the extraction directory") {
    const std::string separator = "\xff";
    const struct {
        const char* name;
        std::vector<std::pair<u8, std::string>> extensions;
        const char* listed;
    } cases[] = {
        {"up.txt", {{2, ".." + separator + ".." + separator}}, "up.txt"},
        {"abs.txt", {{2, separator + "tmp" + separator}}, "tmp/abs.txt"},
        {"x", {{1, "../../name.txt"}}, "name.txt"},
        {"x", {{1, "/etc/file.txt"}}, "etc/file.txt"},
        {"x", {{2, "C:" + separator + "drive" + separator}, {1, "c.txt"}}, "drive/c.txt"},
        {"b.txt", {{2, "a" + separator + ".." + separator + ".." + separator}}, "a/b.txt"},
    };
    byte_vector data;
    std::vector<std::string> expected;
    for (const auto& c : cases) {
        const auto member = level1_member(c.name, c.extensions, c.listed);
        data.insert(data.end(), member.begin(), member.end());
        expected.emplace_back(c.listed);
    }
    data.push_back(0);
    auto archive = lha_archive::open(data);
    REQUIRE(archive);
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("LHA level 1 names split at their last backslash before extensions replace a part") {
    // Lhasa lists these names: a file name extension keeps the stored directory, and a
    // directory extension replaces all of it, so the split must see backslashes too.
    const struct {
        const char* name;
        std::vector<std::pair<u8, std::string>> extensions;
        const char* listed;
    } cases[] = {
        {"dir\\old.txt", {{1, "new.txt"}}, "dir/new.txt"},
        {"dir\\sub\\x.txt", {{2, "other\xff"}}, "other/x.txt"},
        {"a\\b\\c.txt", {}, "a/b/c.txt"},
    };
    byte_vector data;
    std::vector<std::string> expected;
    for (const auto& c : cases) {
        const auto member = level1_member(c.name, c.extensions, c.listed);
        data.insert(data.end(), member.begin(), member.end());
        expected.emplace_back(c.listed);
    }
    data.push_back(0);
    auto archive = lha_archive::open(data);
    REQUIRE(archive);
    ::test::check_confined_names(**archive, expected);
}

#ifndef _WIN32
TEST_CASE("LHA lists the names and modification times of lhasa's reference listings") {
    // Lhasa wrote output/*-vv.txt under UK time: DOS stamps appear as stored, Unix times
    // in UK local time. The rule string needs POSIX time zones, which Windows lacks.
    ::test::scoped_time_zone zone("GMT0BST,M3.5.0/1,M10.5.0");
    // Where Crate cannot list what lhasa does: a Unix time in 1970, before any DOS stamp;
    // a DOS stamp with month 0, which Crate keeps as stored and mktime moves to December;
    // and Amiga comments that follow a NUL in the name field, where Crate's name
    // continues as a path.
    const std::set<std::string> differing = {
        "lha_os9_211c/h2_lh1.lzh", "pmarc124/mtcd.pma",
        "morphos_lha_2717/h0_metadata.lzh", "morphos_lha_2717/h1_metadata.lzh",
    };
    const auto lower = [](std::string text) {
        for (auto& c : text) {
            const auto code = static_cast<unsigned char>(c);
            if (code < 0x20 || code == 0x7f) c = '?'; // As lhasa prints control bytes
            else c = static_cast<char>(std::tolower(code));
        }
        return text;
    };
    std::map<int, int> stamps_by_level;
    int names = 0;
    for (const auto& item : std::filesystem::recursive_directory_iterator(ARCHIVES_DIR / "output")) {
        const auto listing = item.path().filename().string();
        if (!listing.ends_with("-vv.txt")) continue;
        const auto relative = item.path().parent_path().lexically_relative(ARCHIVES_DIR / "output") /
                              listing.substr(0, listing.size() - 7);
        const auto ext = relative.extension();
        if (ext != ".lzh" && ext != ".lha" && ext != ".lzs" && ext != ".pma") continue;
        const auto sample_name = relative.generic_string();
        if (differing.contains(sample_name)) continue;
        CAPTURE(sample_name);
        std::ifstream input(item.path());
        std::vector<std::string> lines;
        for (std::string line; std::getline(input, line);) lines.push_back(line);
        auto archive = lha_archive::open(ARCHIVES_DIR / relative);
        REQUIRE(archive);
        const auto& files = (*archive)->files();
        size_t index = 0;
        for (size_t i = 2; i + 1 < lines.size() && !lines[i].starts_with("-----"); i += 2) {
            // A name line, then a line ending in the method, CRC, stamp and [level].
            const auto& data = lines[i + 1];
            const auto level_at = data.rfind(" [");
            REQUIRE(level_at != std::string::npos);
            if (data.find("-lhd-") != std::string::npos) continue; // Crate lists no directories
            REQUIRE(index < files.size());
            const auto& file = files[index++];
            const auto name = lines[i].substr(0, lines[i].find(" -> "));
            CHECK(lower(file.name) == lower(sanitize_path(name)));
            ++names;
            const auto stamp = level_at >= 19 ? data.substr(level_at - 19, 19) : std::string();
            const int level = data[level_at + 2] - '0';
            if (stamp.starts_with("*")) {
                CHECK(file.datetime.date == 0);
                CHECK(file.datetime.time == 0);
            } else if (stamp.size() == 19 && stamp[4] == '-' && stamp[13] == ':') {
                // DOS stamps hold even seconds.
                const int second = std::stoi(stamp.substr(17));
                char even[3];
                std::snprintf(even, sizeof even, "%02d", second - second % 2);
                CHECK(::test::dos_string(file.datetime) == stamp.substr(0, 17) + even);
                ++stamps_by_level[level];
            }
        }
        CHECK(index == files.size());
    }
    std::string counts;
    for (const auto& [level, count] : stamps_by_level) {
        counts += "level " + std::to_string(level) + ": " + std::to_string(count) + "\n";
    }
    CHECK(names == 191);
    CHECK(counts == "level 0: 69\nlevel 1: 64\nlevel 2: 46\nlevel 3: 4\n");
}
#endif

TEST_CASE("LHA lists DOS attributes, but not an Amiga host's protection bits") {
    // Amiga LHA stores protection bits where the others store DOS attributes; a level 0
    // header names no host, so Amiga's show through there as they do in lsar.
    const std::pair<const char*, const char*> cases[] = {
        {"lh2_222/readonly.lzh", "readonly.txt: readonly archive\n"},
        {"morphos_lha_2717/h0_lh0.lzh", "gpl-2.gz: \n"},
        {"lha_amiga_122/lh0.lzh", "gpl-2.gz: hidden\n"},
        {"lha_amiga_122/level1.lzh", "subdir/subdir2/hello.txt: \n"},
        {"lha_amiga_122/level2.lzh", "subdir/subdir2/hello.txt: \n"},
        {"lha_unix114i/h1_lh5.lzh", "gpl-2: archive\n"},
        {"lha_unix114i/h2_lh5.lzh", "gpl-2: archive\n"},
        {"lha_os2_208/h3_lh5.lzh", "GPL-2: archive\n"},
    };
    for (const auto& [sample, expected] : cases) {
        CAPTURE(std::string(sample));
        auto archive = lha_archive::open(ARCHIVES_DIR / sample);
        REQUIRE(archive);
        CHECK(::test::listed_attributes(**archive) == std::string(expected));
    }
}

namespace {
    // A stored level 2 or 3 member: the reserved byte, the host, then a file name
    // extension followed by the given ones.
    byte_vector wide_member(byte level, u8 os, u8 reserved, std::string_view name,
                            const std::vector<std::pair<u8, std::string>>& extensions, std::string_view content) {
        const size_t width = level == 2 ? 2 : 4;
        byte_vector data(24 + (level == 3 ? 4 : 0) + width, 0);
        std::memcpy(data.data() + 2, "-lh0-", 5);
        ::test::put_le(data, 7, content.size());
        ::test::put_le(data, 11, content.size());
        ::test::put_le(data, 15, 1262304000);
        data[19] = reserved;
        data[20] = level;
        const byte_span body(reinterpret_cast<const byte*>(content.data()), content.size());
        ::test::put_le(data, 21, eval_crc16_ibm(body), 2);
        data[23] = os;
        std::vector<std::pair<u8, std::string>> all{{1, std::string(name)}};
        all.insert(all.end(), extensions.begin(), extensions.end());
        for (const auto& [type, value] : all) {
            ::test::put_le(data, data.size() - width, 1 + value.size() + width, width);
            data.push_back(type);
            data.insert(data.end(), value.begin(), value.end());
            data.insert(data.end(), width, 0);
        }
        if (level == 2) {
            ::test::put_le(data, 0, data.size(), 2);
        } else {
            ::test::put_le(data, 0, 4, 2);
            ::test::put_le(data, 24, data.size());
        }
        data.insert(data.end(), content.begin(), content.end());
        return data;
    }
}

TEST_CASE("LHA reads DOS attributes from the MS-DOS attribute extension") {
    // Windows LHA writers keep the attributes in extension 0x40, which LHa for Unix reads
    // over the header byte; levels 2 and 3 store a reserved 0x20 in that byte.
    const std::string read_only("\x01\x00", 2), hidden_system("\x06\x00", 2), none("\x00\x00", 2);
    byte_vector data;
    for (const auto& member : {
             wide_member(2, 'W', 0x20, "RO.TXT", {{0x40, read_only}}, "a"),
             wide_member(2, 'W', 0x20, "HS.TXT", {{0x40, hidden_system}}, "b"),
             wide_member(2, 'W', 0x20, "PLAIN.TXT", {{0x40, none}}, "c"),
             wide_member(2, 'W', 0x20, "NOEXT.TXT", {}, "d"),
             wide_member(3, 'W', 0x20, "L3.TXT", {{0x40, hidden_system}}, "e"),
             wide_member(2, 'A', 0x20, "AMIGA.TXT", {{0x40, read_only}}, "f"),
             level1_member("L1.TXT", {{0x40, read_only}}, "g"),
         }) {
        data.insert(data.end(), member.begin(), member.end());
    }
    data.push_back(0);
    auto archive = lha_archive::open(data);
    REQUIRE(archive);
    CHECK(::test::listed_attributes(**archive) ==
          "RO.TXT: readonly\nHS.TXT: hidden system\nPLAIN.TXT: \nNOEXT.TXT: archive\nL3.TXT: hidden system\n"
          "AMIGA.TXT: \nL1.TXT: readonly\n");
    for (const auto& file : (*archive)->files()) {
        const auto bytes = (*archive)->extract(file);
        CHECK_MESSAGE(bytes.has_value(), file.name);
    }

    // The Windows writers' level 2 directories carry 0x40 = 0x10: they stay directories,
    // left out of the listing and created by extract_all.
    for (const char* sample : {"explzh_723/h2_subdir.lzh", "lhmelt_16536/h2_subdir.lzh"}) {
        CAPTURE(std::string(sample));
        auto subdir = lha_archive::open(ARCHIVES_DIR / sample);
        REQUIRE(subdir);
        CHECK(::test::listed_attributes(**subdir) == "subdir/subdir2/hello.txt: archive\n");
        ::test::temp_directory scratch;
        const auto r = ::test::extract_confined(**subdir, scratch.path);
        CHECK(r.result.has_value());
        CHECK(std::filesystem::is_directory(scratch.path / "dest" / "subdir" / "subdir2"));
        CHECK(r.inside.size() == 1);
    }
}

TEST_CASE("LZH tree counts: zero selects one symbol, and each tree bounds its count") {
    auto encode = [](std::initializer_list<std::pair<unsigned, unsigned>> fields) {
        byte_vector data;
        unsigned pos = 0;
        for (auto [value, count] : fields) {
            while (count--) {
                if (pos % 8 == 0) data.push_back(0);
                data.back() |= static_cast<byte>(((value >> count) & 1) << (7 - pos % 8));
                ++pos;
            }
        }
        data.push_back(0);
        return data;
    };
    auto outcome = [](decompressor& decoder, const byte_vector& data) -> std::string {
        byte_vector out(16);
        auto result = decoder.decompress_some(data, out, true);
        if (!result) return "error " + std::to_string(int(result.error().code())) + ": " + std::string(result.error().message());
        return "wrote " + std::to_string(result->bytes_written);
    };
    const auto invalid = std::to_string(int(error_code::InvalidHuffmanTable));
    // One block of one code: single code-length, literal 'A' and offset symbols.
    const auto single = encode({{1, 16}, {0, 5}, {0, 5}, {0, 9}, {'A', 9}, {0, 4}, {0, 4}});
    // 511 literal codes: ARJ and ZOO fail, LHA reads 510 and builds from them.
    const auto literals = encode({{1, 16}, {0, 5}, {0, 5}, {511, 9}});
    // 15 offset codes: more than LH5 in ARJ and ZOO allows.
    const auto offsets = encode({{1, 16}, {0, 5}, {0, 5}, {0, 9}, {'A', 9}, {15, 4}});
    lzh_decompressor arj(lzh_format::LH5);
    lha_new_decompressor lha(14, 4);
    for (decompressor* decoder : {static_cast<decompressor*>(&arj), static_cast<decompressor*>(&lha)}) {
        decoder->reset();
        CHECK(outcome(*decoder, single) == "wrote 1");
    }
    arj.reset();
    CHECK(outcome(arj, literals) == "error " + invalid + ": LZH literal tree has too many codes");
    lha.reset();
    CHECK(outcome(lha, literals) == "error " + invalid + ": LZH literal tree is invalid");
    arj.reset();
    CHECK(outcome(arj, offsets) == "error " + invalid + ": LZH offset tree has too many codes");

    // Every error names its cause: a code length past 16 bits, and the single symbols
    // that ARJ and ZOO leave undefined.
    const auto long_length = encode({{1, 16}, {1, 5}, {7, 3}, {0x3FF, 10}});
    lha.reset();
    CHECK(outcome(lha, long_length) == "error " + invalid + ": LZH code length exceeds 16 bits");
    const auto literal = encode({{1, 16}, {0, 5}, {0, 5}, {0, 9}, {510, 9}});
    arj.reset();
    CHECK(outcome(arj, literal) == "error " + invalid + ": LZH literal code length is out of range");
    const auto offset = encode({{1, 16}, {0, 5}, {0, 5}, {0, 9}, {'A', 9}, {0, 4}, {14, 4}});
    arj.reset();
    CHECK(outcome(arj, offset) == "error " + invalid + ": LZH offset code length is out of range");
}

TEST_CASE("LArc LZ5 presets its ring and streams at any split") {
    // Five matches into the preset ring, then three literals: a run of zeros running
    // into ones, the ascending and descending values, the zeros and the spaces.
    const byte_vector tokens{0xE0, 0x00, 0x0F, 0x00, 0xD0, 0x00, 0xE0, 0x00, 0xF0, 0x80, 0xF0, 'x', 'y', 'z'};
    byte_vector expected(13, 0);
    expected.insert(expected.end(), {1, 1, 1, 1, 1, 0, 1, 2, 255, 254, 253, 0, 0, 0, ' ', ' ', ' ', 'x', 'y', 'z'});
    larc_lz5_decompressor tokens_decoder;
    crate::test::check_splits(tokens_decoder, tokens, expected);

    // A member of LArc 3.33's own archive, as a raw stream.
    auto archive = lha_archive::open(ARCHIVES_DIR / "larc333/lz5.lzs");
    REQUIRE(archive.has_value());
    REQUIRE((*archive)->files().size() == 1);
    const auto& entry = (*archive)->files().front();
    const auto member = (*archive)->extract(entry);
    REQUIRE(member.has_value());
    REQUIRE(member->size() == 18092);
    const auto data = ::test::read_file(ARCHIVES_DIR / "larc333/lz5.lzs");
    const auto payload = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
    larc_lz5_decompressor decoder;
    crate::test::check_splits(decoder, payload, *member);
    // Reset restores the preset ring.
    decoder.reset();
    CHECK(crate::test::decompress_chunked(decoder, tokens, 1, 1) == expected);
}

TEST_CASE("LHark reads one-code trees and skips lengths after the third temporary one") {
    auto bits = [](std::initializer_list<std::pair<unsigned, unsigned>> fields) {
        byte_vector data;
        unsigned pos = 0;
        for (auto [value, count] : fields) {
            while (count--) {
                if (pos % 8 == 0) data.push_back(0);
                data.back() |= static_cast<byte>(((value >> count) & 1) << (7 - pos % 8));
                ++pos;
            }
        }
        return data;
    };
    // A level 1 header with OS ' ' marks LHark's -lh7-.
    auto archive = [](const byte_vector& payload, const byte_vector& original) {
        byte_vector data(28, 0);
        std::memcpy(data.data() + 2, "-lh7-", 5);
        ::test::put_le(data, 7, static_cast<u32>(payload.size()));
        ::test::put_le(data, 11, static_cast<u32>(original.size()));
        data[20] = 1;
        data[21] = 1;
        data[22] = 'x';
        ::test::put_le(data, 23, eval_crc16_ibm(original), 2);
        data[25] = ' ';
        data[0] = 26;
        for (size_t i = 2; i < data.size(); ++i) data[1] += data[i];
        data.insert(data.end(), payload.begin(), payload.end());
        return data;
    };
    auto extract = [](const byte_vector& data) -> result_t<byte_vector> {
        auto opened = lha_archive::open(data);
        REQUIRE(opened.has_value());
        REQUIRE((*opened)->files().size() == 1);
        return (*opened)->extract((*opened)->files().front());
    };

    // Every tree holds one code: three literals A from no bits.
    const byte_vector single_original{'A', 'A', 'A'};
    const auto single = bits({{3, 16}, {0, 5}, {0, 5}, {0, 9}, {'A', 9}, {0, 6}, {0, 6}});
    CHECK(extract(archive(single, single_original)).value() == single_original);

    // Temporary lengths 2, 2, 2, a 2-bit skip of one, then 2: codes 0, 1, 2 and 4. The
    // literal lengths skip 20 + 45 codes, then give A to D length 2 each.
    const byte_vector skip_original{'A', 'B', 'C', 'D'};
    const auto skip = bits({{4, 16},
                            {5, 5}, {2, 3}, {2, 3}, {2, 3}, {1, 2}, {2, 3},
                            {69, 9}, {2, 2}, {45, 9}, {3, 2}, {3, 2}, {3, 2}, {3, 2},
                            {0, 6}, {0, 6},
                            {0, 2}, {1, 2}, {2, 2}, {3, 2}});
    CHECK(extract(archive(skip, skip_original)).value() == skip_original);
    // Tables cut short end the stream early.
    auto cut = skip;
    cut.resize(4);
    const auto cut_result = extract(archive(cut, skip_original));
    ::test::check_error(cut_result, error_code::InputBufferUnderflow);
    CHECK(std::string(cut_result.error().message()) == "Unexpected end of LHark data");
    // Three temporary codes of length 1 make no tree: corrupt, though bits remain.
    const auto oversubscribed = bits({{4, 16}, {3, 5}, {1, 3}, {1, 3}, {1, 3}, {0, 2}, {0, 16}});
    ::test::check_error(extract(archive(oversubscribed, skip_original)), error_code::CorruptData);
}

namespace {
    // A level-2 stored member holding `payload` and declaring `size` bytes, with the
    // payload's CRC-16.
    byte_vector lha_stored(const char* method, byte_span payload, u64 size) {
        auto data = stored_header(2);
        std::memcpy(data.data() + 2, method, 5);
        data.pop_back();
        ::test::put_le(data, 7, payload.size());
        ::test::put_le(data, 11, size);
        ::test::put_le(data, 21, eval_crc16_ibm(payload), 2);
        data.insert(data.end(), payload.begin(), payload.end());
        return data;
    }
}

TEST_CASE("LHA stored members must hold exactly their declared size") {
    // The CRC-16 is that of the stored bytes, so only the sizes tell them apart.
    const byte_vector stored(300, 'S');
    for (const char* method : {"-lh0-", "-lz4-", "-pm0-"}) {
        const std::string method_name = method;
        CAPTURE(method_name);
        for (u32 declared : {0u, 100u, 299u, 301u, 1000u}) {
            CAPTURE(declared);
            auto archive = lha_archive::open(lha_stored(method, stored, declared));
            REQUIRE(archive);
            const auto result = (*archive)->extract((*archive)->files().front());
            ::test::check_error(result, error_code::CorruptData);
            CHECK(std::string(result.error().message()) ==
                  "LHA stored member holds 300 bytes but declares " + std::to_string(declared));
        }
        auto archive = lha_archive::open(lha_stored(method, stored, 300));
        REQUIRE(archive);
        CHECK((*archive)->extract((*archive)->files().front()).value() == stored);
    }
}

TEST_CASE("LHA reports running out of memory for a stored copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    const byte_vector stored(size_t{16} << 20, 0);
    auto archive = lha_archive::open(lha_stored("-lh0-", stored, stored.size()));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(stored.size());
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}

TEST_CASE("LHA -lh1- starts its window with spaces, as lhasa does") {
    // Random bytes read as -lh1- streams that copy from before the first byte (the
    // shortest prefixes of Python random.Random(2) and (16) that decode to 10 and 30
    // bytes): lhasa extracts spaces there, and lhasa t passes these members. StuffIt's
    // method 5 reads the same streams over LArc's preset instead.
    struct sample {
        byte_vector packed;
        byte_vector text;
    };
    std::vector<sample> samples{
        {{0xf4, 0xdc, 0xf2, 0xd9}, byte_vector{0x5d}},
        {{0x5c, 0x78, 0x7b, 0x48, 0x6a, 0x3a, 0x72, 0x01, 0x68, 0xda, 0xa8, 0xb6, 0x42, 0x3c, 0xa2, 0x38, 0x02, 0x4b,
          0x4d, 0xd0},
         {0xd0, 0xec, 0xef, 0xbc, 0xde, 0xae, 0xe6, 0x75, 0xdc, 0x29, 0xc5, 0xe0, 0xf8, 0xed, 0xb8, 0xe4, 0x78}},
    };
    samples[0].text.resize(10, ' ');
    samples[1].text.resize(30, ' ');
    for (const auto& [packed, text] : samples) {
        CAPTURE(text.size());
        auto data = lha_stored("-lh1-", packed, text.size());
        ::test::put_le(data, 21, eval_crc16_ibm(text), 2);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        CHECK((*archive)->extract((*archive)->files().front()).value() == text);
    }
}

using ::test::one_byte_streambuf;

TEST_CASE("LHA -lh1- data that ends early is an underflow naming LH1, whole and a byte at a time") {
    const auto lzh = ::test::read_file(::test::lha_dir() / "lha_os2_208" / "lh1.lzh");
    auto archive = lha_archive::open(lzh);
    REQUIRE(archive);
    const auto file = (*archive)->files().front();
    const auto text = (*archive)->extract(file);
    REQUIRE(text);
    const auto packed = byte_span(lzh).subspan(file.folder_offset, file.compressed_size);
    for (size_t cut : {size_t{0}, size_t{1}, packed.size() / 2, packed.size() - 16}) {
        CAPTURE(cut);
        auto data = lha_stored("-lh1-", packed.first(cut), text->size());
        ::test::put_le(data, 21, eval_crc16_ibm(*text), 2);
        auto whole = lha_archive::open(data);
        REQUIRE(whole);
        auto result = (*whole)->extract((*whole)->files().front());
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()) == "Unexpected end of LH1 data");

        one_byte_streambuf buffer(data);
        std::istream input(&buffer);
        auto streamed = lha_archive::open(input);
        REQUIRE(streamed);
        result = (*streamed)->extract((*streamed)->files().front());
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()) == "Unexpected end of LH1 data");
    }
}

TEST_CASE("LArc LZS and LZ5 and LHark data that ends early is an underflow naming the codec, whole and a byte at a time") {
    // Each sample's level 0 or 1 member with its stream cut to `cut` bytes: the packed
    // size and header checksum follow, the declared size and CRC-16 stay.
    const std::pair<const char*, const char*> samples[] = {
        {"generated/lzs/lzs.lzs", "Unexpected end of LArc LZS data"},
        {"larc333/lz5.lzs", "Unexpected end of LArc LZ5 data"},
        {"lhark04d/lh7.lzh", "Unexpected end of LHark data"},
    };
    for (const auto& [sample, message] : samples) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(ARCHIVES_DIR / sample);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        const auto file = (*archive)->files().front();
        REQUIRE((*archive)->extract(file).has_value());
        REQUIRE(data[20] < 2);
        const size_t end = file.folder_offset + file.compressed_size;
        for (size_t cut : {size_t{0}, size_t{1}, file.compressed_size / 2, file.compressed_size - 16}) {
            CAPTURE(cut);
            const size_t dropped = file.compressed_size - cut;
            byte_vector cut_data(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(end - dropped));
            cut_data.insert(cut_data.end(), data.begin() + static_cast<std::ptrdiff_t>(end), data.end());
            ::test::put_le(cut_data, 7, read_u32_le(data.data() + 7) - dropped);
            cut_data[1] = 0;
            for (size_t i = 2; i < size_t{data[0]} + 2; ++i) cut_data[1] = static_cast<byte>(cut_data[1] + cut_data[i]);

            auto whole = lha_archive::open(cut_data);
            REQUIRE(whole);
            auto result = (*whole)->extract((*whole)->files().front());
            ::test::check_error(result, error_code::InputBufferUnderflow);
            CHECK(std::string(result.error().message()) == message);

            one_byte_streambuf buffer(cut_data);
            std::istream input(&buffer);
            auto streamed = lha_archive::open(input);
            REQUIRE(streamed);
            result = (*streamed)->extract((*streamed)->files().front());
            ::test::check_error(result, error_code::InputBufferUnderflow);
            CHECK(std::string(result.error().message()) == message);
        }
    }
}

namespace {
    // `data` with `tail` appended to its first member's packed data, which a level 0 or 1
    // header describes: the packed size and the header checksum follow.
    byte_vector with_packed_tail(const byte_vector& data, byte_span tail) {
        REQUIRE(data[20] < 2);
        const size_t end = 2 + size_t{data[0]} + read_u32_le(data.data() + 7);
        byte_vector padded(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(end));
        padded.insert(padded.end(), tail.begin(), tail.end());
        padded.insert(padded.end(), data.begin() + static_cast<std::ptrdiff_t>(end), data.end());
        ::test::put_le(padded, 7, static_cast<u32>(read_u32_le(data.data() + 7) + tail.size()));
        padded[1] = 0;
        for (size_t i = 2; i < size_t{data[0]} + 2; ++i) padded[1] = static_cast<byte>(padded[1] + padded[i]);
        return padded;
    }
}

TEST_CASE("LHA -lh5- to -lh7- members end at their declared size before trailing bytes, whole and a byte at a time") {
    // lhasa extracts these: the declared size ends the member, whatever bytes follow its
    // stream inside the packed size.
    for (const char* sample : {"lha_unix114i/h0_lh5.lzh", "lha_unix114i/h0_lh6.lzh", "lha_unix114i/h0_lh7.lzh",
                               "lha_unix114i/h1_lh7.lzh"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(ARCHIVES_DIR / sample);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        const auto file = (*archive)->files().front();
        const auto expected = (*archive)->extract(file);
        REQUIRE(expected);
        auto outcome = [&](const result_t<std::unique_ptr<lha_archive>>& opened) -> std::string {
            REQUIRE(opened);
            const auto result = (*opened)->extract((*opened)->files().front());
            if (!result) {
                return "error " + std::to_string(int(result.error().code())) + ": " + std::string(result.error().message());
            }
            return *result == *expected ? "extracted" : "different bytes";
        };
        for (size_t count : {size_t{1}, size_t{2}, size_t{7}, size_t{100}}) {
            for (unsigned fill : {0x00u, 0xFFu, 0x55u}) {
                CAPTURE(count);
                CAPTURE(fill);
                const auto padded = with_packed_tail(data, byte_vector(count, static_cast<byte>(fill)));
                CHECK(outcome(lha_archive::open(padded)) == "extracted");
                one_byte_streambuf buffer(padded);
                std::istream input(&buffer);
                CHECK(outcome(lha_archive::open(input)) == "extracted");
            }
        }

        // The decoder alone, given input in pieces and room up to the declared size, then
        // the rest of the input with no room: it asks for room before it reads past the last
        // block.
        const auto padded = with_packed_tail(data, byte_vector(100, 0xFF));
        const auto packed = byte_span(padded).subspan(file.folder_offset, file.compressed_size + 100);
        const unsigned method = static_cast<unsigned>(data[5] - '0');
        lha_new_decompressor decoder(method == 5 ? 14 : method + 10, method == 5 ? 4 : 5);
        for (size_t piece : {size_t{1}, size_t{3}, size_t{64}, packed.size()}) {
            CAPTURE(piece);
            decoder.reset();
            byte_vector output(expected->size());
            size_t read = 0;
            size_t written = 0;
            std::string problem;
            while (written < output.size() && problem.empty()) {
                const size_t n = std::min(piece, packed.size() - read);
                auto step = decoder.decompress_some(packed.subspan(read, n), mutable_byte_span(output).subspan(written),
                                                    read + n == packed.size());
                if (!step) {
                    problem = "error at input " + std::to_string(read) + ": " + std::string(step.error().message());
                } else if (!step->progressed()) {
                    problem = "no progress at input " + std::to_string(read);
                } else {
                    read += step->bytes_read;
                    written += step->bytes_written;
                }
            }
            if (problem.empty()) {
                auto rest = decoder.decompress_some(packed.subspan(read), mutable_byte_span{}, true);
                if (!rest) problem = "error after the output: " + std::string(rest.error().message());
                else if (rest->bytes_written || rest->finished()) problem = "no request for room after the output";
            }
            CHECK(problem == "");
            CHECK(output == *expected);
        }

        // Data that really ends early still names the codec.
        auto cut = with_packed_tail(data, {});
        cut.erase(cut.begin() + static_cast<std::ptrdiff_t>(file.folder_offset + 2),
                  cut.begin() + static_cast<std::ptrdiff_t>(file.folder_offset + file.compressed_size));
        ::test::put_le(cut, 7, static_cast<u32>(read_u32_le(data.data() + 7) - (file.compressed_size - 2)));
        cut[1] = 0;
        for (size_t i = 2; i < size_t{cut[0]} + 2; ++i) cut[1] = static_cast<byte>(cut[1] + cut[i]);
        auto short_archive = lha_archive::open(cut);
        REQUIRE(short_archive);
        const auto short_result = (*short_archive)->extract((*short_archive)->files().front());
        ::test::check_error(short_result, error_code::InputBufferUnderflow);
        CHECK(std::string(short_result.error().message()) == "Unexpected end of LZH data");
    }
}

TEST_CASE("LHA -lh5- to -lh7- members whose stream ends before their declared size fail, whatever the CRC-16 says") {
    // Each sample's level 0 or 1 member declares more bytes than its stream holds; the
    // header checksum follows and the CRC-16 stays that of the stream's output. lhasa t
    // reports a CRC error for each.
    for (const char* sample : {"lha_unix114i/h0_lh5.lzh", "lha_unix114i/h0_lh6.lzh", "lha_unix114i/h0_lh7.lzh",
                               "lha_unix114i/h1_lh7.lzh", "explzh_723/h0_lh5.lzh"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(ARCHIVES_DIR / sample);
        REQUIRE(data[20] < 2);
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        const auto expected = (*archive)->extract((*archive)->files().front());
        REQUIRE(expected);
        for (const size_t extra : {size_t{1}, size_t{100}, size_t{65536}}) {
            CAPTURE(extra);
            auto longer = data;
            ::test::put_le(longer, 11, expected->size() + extra);
            longer[1] = 0;
            for (size_t i = 2; i < size_t{data[0]} + 2; ++i) longer[1] = static_cast<byte>(longer[1] + longer[i]);
            for (const bool streamed : {false, true}) {
                CAPTURE(streamed);
                one_byte_streambuf buffer(longer);
                std::istream input(&buffer);
                auto opened = streamed ? lha_archive::open(input) : lha_archive::open(longer);
                REQUIRE(opened);
                const auto result = (*opened)->extract((*opened)->files().front());
                ::test::check_error(result, error_code::InputBufferUnderflow);
                CHECK(std::string(result.error().message()) == "LZH data ends before the member's declared size");
            }
        }
    }
}

TEST_CASE("LHA checks a header's CRC-16 before listing its member") {
    // Level 2 and 3 headers, and level 1 headers with that extension, carry a CRC-16 of the
    // whole header with its own two bytes zeroed, in their common extension (type 0). lhasa
    // lists nothing from a header that fails it. Each flip below changes a byte the CRC
    // covers: the time of a level 2 or 3 header, an extension of a level 1 one.
    struct flip {
        const char* sample;
        size_t at;
    };
    for (const auto& f : {flip{"lha_unix114i/h2_lh5.lzh", 15}, flip{"tascal_lha_051h/lh5.lzh", 15},
                          flip{"morphos_lha_2717/h2_lh6.lzh", 8}, flip{"lha_os2_208/h3_lh5.lzh", 15},
                          flip{"lha_os2_208/h3_subdir.lzh", 15}, flip{"lhmelt_16536/h1_lh5.lzh", 34},
                          flip{"lh2_222/eas.lzh", 44}}) {
        const std::string sample_name = f.sample;
        CAPTURE(sample_name);
        CAPTURE(f.at);
        const auto original = ::test::read_file(ARCHIVES_DIR / f.sample);
        REQUIRE(lha_archive::open(original).has_value());
        auto data = original;
        data[f.at] ^= 0x01;
        for (const bool streamed : {false, true}) {
            CAPTURE(streamed);
            one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto opened = streamed ? lha_archive::open(input) : lha_archive::open(data);
            ::test::check_error(opened, error_code::InvalidChecksum);
            CHECK(std::string(opened.error().message()) == "LHA header CRC-16 mismatch");
        }
    }

    // With the CRC-16 written for the new time, the header opens and lists it.
    auto data = ::test::read_file(ARCHIVES_DIR / "lha_unix114i/h2_lh5.lzh");
    const size_t length = read_u16_le(data.data());
    REQUIRE(data[26] == 0); // The common extension's type; its CRC follows
    data[15] ^= 0x01;
    data[27] = 0;
    data[28] = 0;
    ::test::put_le(data, 27, eval_crc16_ibm(byte_span(data).first(length)), 2);
    auto opened = lha_archive::open(data);
    REQUIRE(opened.has_value());
    REQUIRE((*opened)->files().size() == 1);
    CHECK((*opened)->extract((*opened)->files().front()).has_value());

    // An extension size that reaches past the header would hide the extensions after it,
    // the CRC-16 among them; lhasa lists nothing there either.
    for (const auto& f : {flip{"maclha_224/l2_lh5.lzh", 32}, flip{"tascal_lha_051h/lh5.lzh", 50},
                          flip{"lha_os2_208/h3_subdir.lzh", 28}}) {
        const std::string sample_name = f.sample;
        CAPTURE(sample_name);
        auto damaged = ::test::read_file(ARCHIVES_DIR / f.sample);
        damaged[f.at] ^= 0x01;
        auto result = lha_archive::open(damaged);
        ::test::check_error(result, error_code::InvalidHeader);
        CHECK(std::string(result.error().message()) == "LHA header extensions run past their header");
    }

    // A header without the extension has nothing to check: OS-9/68k LHA writes none.
    auto plain = ::test::read_file(ARCHIVES_DIR / "lha_osk_201/h2_lh5.lzh");
    plain[15] ^= 0x01;
    CHECK(lha_archive::open(plain).has_value());
}

TEST_CASE("LHA fails a level 3 header that does not start with the word size 4") {
    // A level 3 header starts with its word size, which is always 4. A level byte that
    // reads 3 over another first word is a damaged header, not the end of the archive:
    // h3_subdir.lzh's third header with its word size changed, h3_lh5.lzh's only one, and a
    // level 2 header whose level byte reads 3 (its first word is its length, 51). lhasa
    // lists none of these headers' members, and nothing after them.
    struct damage {
        const char* sample;
        size_t at;
        u8 value;
    };
    for (const auto& d : {damage{"lha_os2_208/h3_subdir.lzh", 162, 5}, damage{"lha_os2_208/h3_lh5.lzh", 0, 0x84},
                          damage{"lha_os2_208/h3_lh5.lzh", 1, 1}, damage{"lha_unix114i/h2_lh5.lzh", 20, 3}}) {
        const std::string sample_name = d.sample;
        CAPTURE(sample_name);
        CAPTURE(d.at);
        auto data = ::test::read_file(ARCHIVES_DIR / d.sample);
        REQUIRE(lha_archive::open(data).has_value());
        data[d.at] = d.value;
        for (const bool streamed : {false, true}) {
            CAPTURE(streamed);
            one_byte_streambuf buffer(data);
            std::istream input(&buffer);
            auto opened = streamed ? lha_archive::open(input) : lha_archive::open(data);
            ::test::check_error(opened, error_code::InvalidHeader);
            CHECK(std::string(opened.error().message()) == "LHA level 3 header does not start with the word size 4");
        }
    }
}
