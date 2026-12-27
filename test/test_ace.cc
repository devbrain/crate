#include "address_space_limit.hh"
#include "allocation_counter.hh"
#include "fixture_io.hh"
#include "check_error.hh"
#include "member_check.hh"
#include "listing_fields.hh"
#include "binary_fixture.hh"
#include "confined_extraction.hh"
#include <crate/core/crc.hh>
#include "test_streaming.hh"
#include <crate/compression/ace_lz.hh>
#include <doctest/doctest.h>
#include <crate/formats/ace.hh>
#include <crate/test_config.hh>
#include <array>
#include <initializer_list>
#include <string>
#include <optional>
#include <cstring>

using namespace crate;

namespace {
    const auto CORPUS_DIR = ::test::ace_dir();
    const auto LICENSE_FILE = ::test::testdata_dir() / "LICENSE";

}

TEST_SUITE("AceArchive - Basic") {
    TEST_CASE("Invalid data") {
        std::array<u8, 16> invalid_data = {0};
        auto archive = ace_archive::open(invalid_data);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Empty data") {
        byte_span empty;
        auto archive = ace_archive::open(empty);
        CHECK_FALSE(archive.has_value());
    }

    TEST_CASE("Valid signature only") {
        std::vector<u8> ace_data = {
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            '*', '*', 'A', 'C', 'E', '*', '*'
        };
        auto archive = ace_archive::open(ace_data);
        ::test::check_error(archive, error_code::TruncatedArchive);
    }
}

TEST_SUITE("AceArchive - Corpus") {
    TEST_CASE("ACE samples hold LICENSE as their only member") {
        const auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);
        for (const char* name : {"license1.ace", "license2.ace"}) {
            CAPTURE(std::string(name));
            auto archive = ace_archive::open(CORPUS_DIR / name);
            CHECK(archive.has_value());
            if (!archive) continue;  // a failed row leaves the others to run
            CHECK((*archive)->files().size() == 1);
            CHECK_MEMBER_MATCHES(**archive, name, "LICENSE", expected);
        }
    }
}

TEST_CASE("ACE LICENSE at every split") {
    const auto expected = ::test::read_file(LICENSE_FILE);
    REQUIRE(expected.size() == 11357);
    for (auto name : {"license1.ace", "license2.ace"}) {
        CAPTURE(std::string(name));
        auto data = ::test::read_file(CORPUS_DIR / name);
        auto archive = ace_archive::open(data);
        REQUIRE(archive.has_value());
        REQUIRE((*archive)->files().size() == 1);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.compressed_size == 3952);
        CHECK(entry.folder_offset == 95);
        CHECK(entry.uncompressed_size == expected.size());
        CHECK(entry.name == "LICENSE");
        REQUIRE(entry.folder_offset + entry.compressed_size <= data.size());
        auto payload = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
        ace_lz_decompressor decoder;
        decoder.set_dictionary_size(1u << 20);
        crate::test::check_splits(decoder, payload, expected);
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        byte_vector output(expected.size());
        auto truncated = decoder.decompress_some(payload.first(7), output, true);
        ::test::check_error(truncated, error_code::InputBufferUnderflow);
    }
}

TEST_CASE("ACE zero run, tree headers and delta fields resume at word boundaries") {
    // Construct a tree whose only literal is 'A'. Meta-codes are 0, 10 and
    // 110000 for zero, one and a run of zeros. The first run operand starts
    // at bit 62. The length-tree header starts at bit 82.
    crate::test::msb_bit_writer writer;
    auto run = [&](unsigned n) { writer.put(48, 6); writer.put(n - 4, 4); };
    SUBCASE("Delta operand split between words") {
        // Only the mode-switch symbol (283) has nonzero width in this block.
        writer.put(283, 9); writer.put(2, 8);
        writer.put(1, 3); writer.put(2, 3); writer.put(6, 3);
        writer.put(0, 7);
        for (int i = 0; i < 14; ++i) run(19);
        run(10);
        writer.put(2, 2);
        writer.put(0, 17); writer.put(1, 3); writer.put(0, 1); writer.put(0, 4);
        writer.put(1, 15); writer.put(0, 1); writer.put(1, 8);
        REQUIRE(writer.position() == 234);
        writer.put(3, 8); writer.put(4, 17);
    }
    SUBCASE("Split run and length header") {}
    const auto start = writer.position();
    writer.put(65, 9); writer.put(2, 8);
    writer.put(1, 3); writer.put(2, 3); writer.put(6, 3);
    writer.put(0, 30);
    run(19);
    writer.put(0, 4);
    run(12);
    writer.put(2, 2);
    REQUIRE(writer.position() == start + 82);
    writer.put(0, 17); writer.put(1, 3); writer.put(0, 1); writer.put(0, 4); // Single length code
    writer.put(1, 15); // One literal
    writer.put(0, 11);
    ace_lz_decompressor decoder;
    crate::test::check_splits(decoder, writer.words(4), {'A'});
}

namespace {
    // The stream of the zero-run case without its delta block: a main tree whose
    // only literal, 'A', has the 1-bit code 0, one symbol to read, then `code`.
    byte_vector ace_single_literal(u32 code, unsigned width) {
        crate::test::msb_bit_writer writer;
        auto run = [&](unsigned n) { writer.put(48, 6); writer.put(n - 4, 4); };
        writer.put(65, 9); writer.put(2, 8);
        writer.put(1, 3); writer.put(2, 3); writer.put(6, 3);
        writer.put(0, 30);
        run(19);
        writer.put(0, 4);
        run(12);
        writer.put(2, 2);
        writer.put(0, 17); writer.put(1, 3); writer.put(0, 1); writer.put(0, 4);
        writer.put(1, 15);
        REQUIRE(writer.position() == 122);
        writer.put(code, width);
        return writer.words(4);
    }
}

TEST_CASE("ACE decodes a code that ends in the last bits of the input") {
    // The literal's 1-bit code is bit 122, so five zero bits pad the last word:
    // fewer than the 11 bits a lookup in the main tree peeks.
    const auto bytes = ace_single_literal(0, 1);
    REQUIRE(bytes.size() == 16);
    ace_lz_decompressor decoder;
    crate::test::check_splits(decoder, bytes, {'A'});
}

TEST_CASE("ACE reports a code missing from an incomplete tree as corrupt data") {
    // The main tree assigns only the codes that start with 0. A leading 1 cannot
    // become valid with more bits, whether the lookup has all 11 bits or only the
    // 6 left before the end of the input.
    for (auto [code, width] : {std::pair{1u << 10, 11u}, std::pair{1u, 1u}}) {
        CAPTURE(width);
        const auto bytes = ace_single_literal(code, width);
        const auto input = byte_span(bytes);
        byte_vector out(1);
        auto check_corrupt = [](const result_t<stream_result>& result) {
            ::test::check_error(result, error_code::CorruptData, "ACE LZ77 invalid code");
        };
        ace_lz_decompressor decoder;
        decoder.set_expected_output_size(1);
        check_corrupt(decoder.decompress_some(input, out, true));
        // A first call without the final flag, then the rest as the final call.
        for (size_t split = 0; split <= bytes.size(); ++split) {
            CAPTURE(split);
            decoder.reset();
            decoder.set_expected_output_size(1);
            auto result = decoder.decompress_some(input.first(split), out, false);
            if (split == bytes.size() && width == 11) {
                // With the whole key present, more input cannot help.
                check_corrupt(result);
                continue;
            }
            if (result) {
                REQUIRE_FALSE(result->finished());
                CHECK(result->bytes_written == 0);
                result = decoder.decompress_some(input.subspan(result->bytes_read), out, true);
            }
            check_corrupt(result);
        }
    }
}

TEST_CASE("ACE header lengths delimit optional strings and CRC-checked file blocks") {
    const auto data = ::test::read_file(CORPUS_DIR / "license1.ace");
    REQUIRE(data.size() >= 95);
    auto main = byte_vector(data.begin(), data.begin() + 53);
    main[5] |= 2; // A length-prefixed comment follows the authenticity string.
    auto missing = ace_archive::open(main);
    ::test::check_error(missing, error_code::TruncatedArchive);
    main.insert(main.end(), {2, 0, 'o', 'k'});
    ::test::put_le(main, 2, main.size() - 4, 2);
    main.insert(main.end(), data.begin() + 53, data.end());
    auto archive = ace_archive::open(main).value();
    REQUIRE(archive->files().size() == 1);
    CHECK(archive->files().front().folder_offset == 99);

    // ACE stores the low 16 bits of the unfinalized CRC-32.
    const auto file_header = byte_span(data).subspan(57, 38);
    CHECK((~eval_crc_32(file_header) & 0xffff) == 0x36db);
    auto invalid = data;
    invalid[53] ^= 1;
    ::test::check_error(ace_archive::open(invalid), error_code::InvalidChecksum);
    invalid = data;
    ::test::put_le(invalid, 86, 8, 2); // Name crosses the end of its block.
    ::test::put_le(invalid, 53, ~eval_crc_32(byte_span(invalid).subspan(57, 38)), 2);
    ::test::check_error(ace_archive::open(invalid), error_code::TruncatedArchive);
}

TEST_CASE("ACE members decode into their declared size and keep their checks") {
    // license1.ace: file header CRC at 53, header bytes 57-94, fields from 60, data from 95.
    const auto data = ::test::read_file(CORPUS_DIR / "license1.ace");
    const auto license = ::test::read_file(LICENSE_FILE);
    REQUIRE(data.size() > 95);
    const u32 packed = static_cast<u32>(data[60] | (data[61] << 8) | (data[62] << 16) | (data[63] << 24));
    // Fields relative to the first one: 0 packed, 4 original, 16 CRC, 20 method, 22 parameters.
    auto variant = [&](std::initializer_list<std::pair<size_t, std::pair<u32, unsigned>>> fields,
                       const byte_vector* payload = nullptr, size_t keep = SIZE_MAX) {
        byte_vector v(data.begin(), data.begin() + 95);
        for (const auto& [offset, value] : fields) ::test::put_le(v, 60 + offset, value.first, value.second);
        const auto body = byte_span(data).subspan(95, packed);
        if (payload) {
            ::test::put_le(v, 60, payload->size(), 4);
            v.insert(v.end(), payload->begin(), payload->end());
        } else {
            v.insert(v.end(), body.begin(), body.begin() + static_cast<std::ptrdiff_t>(std::min<size_t>(keep, packed)));
            if (keep < packed) ::test::put_le(v, 60, keep, 4);
        }
        v.insert(v.end(), data.begin() + 95 + packed, data.end());
        ::test::put_le(v, 53, ~eval_crc_32(byte_span(v).subspan(57, 38)), 2);
        return v;
    };
    const byte_vector hello{'h', 'e', 'l', 'l', 'o'};
    const byte_vector empty;
    const u32 license_crc = ~eval_crc_32(license);
    struct row {
        const char* name;
        byte_vector archive;
        std::optional<error_code> code;
        byte_vector expected;
    };
    const std::vector<row> rows = {
        {"unchanged", data, std::nullopt, license},
        {"stored", variant({{4, {5, 4}}, {16, {~eval_crc_32(hello), 4}}, {20, {0, 1}}}, &hello), std::nullopt, hello},
        {"stored empty", variant({{4, {0, 4}}, {16, {0xFFFFFFFF, 4}}, {20, {0, 1}}}, &empty), std::nullopt, empty},
        // An empty LZ77 member decodes nothing; its CRC decides.
        {"declared empty", variant({{4, {0, 4}}}), error_code::InvalidChecksum, {}},
        {"declared empty with the empty CRC", variant({{4, {0, 4}}, {16, {0xFFFFFFFF, 4}}}), std::nullopt, empty},
        {"declared one byte short", variant({{4, {11356, 4}}}), error_code::InvalidChecksum, {}},
        {"declared longer than the data", variant({{4, {11457, 4}}}), error_code::InputBufferUnderflow, {}},
        {"declared 1 GiB", variant({{4, {0x40000000, 4}}}), error_code::InputBufferUnderflow, {}},
        {"declared over 1 GiB", variant({{4, {0x40000001, 4}}}), error_code::AllocationLimitExceeded, {}},
        {"declared 3.75 GiB", variant({{4, {0xF0000000, 4}}}), error_code::AllocationLimitExceeded, {}},
        {"wrong CRC", variant({{16, {license_crc ^ 1, 4}}}), error_code::InvalidChecksum, {}},
        {"truncated", variant({}, nullptr, packed / 2), error_code::InputBufferUnderflow, {}},
        {"unknown method", variant({{20, {3, 1}}}), error_code::UnsupportedCompression, {}},
        // Only the low four parameter bits give the dictionary size; 0x3a still means 1 MiB.
        {"other parameter bits", variant({{22, {0x3a, 2}}}), std::nullopt, license},
    };
    // The watch sees the library's requests only where the test binary's counting
    // operator new (or the sanitizer's hook) serves the library too: ELF interposition
    // gives it every request, a Windows DLL keeps its own runtime's. Extracting LICENSE
    // asks the library for at least its 11357 bytes of output.
    const bool counts_library = [&] {
        auto archive = ace_archive::open(data);
        REQUIRE(archive);
        ::test::allocation_watch watch;
        const auto extracted = (*archive)->extract((*archive)->files().front());
        REQUIRE(extracted);
        return watch.largest() >= license.size();
    }();
#if defined(__linux__)
    REQUIRE(counts_library);
#endif
    if (!counts_library) {
        MESSAGE("The allocation counter cannot see the library's allocations on this platform; "
                "the memory bounds below go unchecked");
    }
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        auto archive = ace_archive::open(r.archive);
        REQUIRE(archive);
        REQUIRE((*archive)->files().size() == 1);
        size_t calls = 0;
        (*archive)->set_byte_progress_callback([&](const file_entry& entry, size_t written, size_t total) {
            ++calls;
            CHECK(entry.name == "LICENSE");
            CHECK(written == r.expected.size());
            CHECK(total == r.expected.size());
        });
        size_t largest = 0;
        size_t requested = 0;
        auto result = [&] {
            ::test::allocation_watch watch;
            auto extracted = (*archive)->extract((*archive)->files().front());
            largest = watch.largest();
            requested = watch.total();
            return extracted;
        }();
        // Memory follows the decoded bytes, not the declared size: no request reaches
        // 8 MiB, twice the largest dictionary. The output's own block shows again that
        // the count reaches into the library.
        if (counts_library) {
            CHECK(largest < (size_t{8} << 20));
            CHECK(requested < (size_t{32} << 20));
            if (!r.code) CHECK(largest >= r.expected.size());
        }
        if (r.code) {
            ::test::check_error(result, *r.code);
            CHECK(calls == 0);
            if (name == "wrong CRC") {
                CHECK(std::string(result.error().message()) ==
                      ::test::checksum_mismatch("ACE CRC-32", license_crc ^ 1, license_crc, 8));
            }
        } else {
            REQUIRE(result);
            CHECK(*result == r.expected);
            CHECK(calls == 1);
        }
    }
}

TEST_CASE("ACE member names stay inside the extraction directory") {
    using namespace std::string_view_literals;
    // license1.ace's main header (bytes 0-52) followed by stored, non-solid file blocks
    // whose length-prefixed names may hold NUL bytes. Each member holds its expected
    // listed name.
    const std::pair<std::string, std::string> members[] = {
        {"../ace_up.txt", "ace_up.txt"},
        {"/ace_abs.txt", "ace_abs.txt"},
        {"C:\\ace_c.txt", "ace_c.txt"},
        {"ace\\back.txt", "ace/back.txt"},
        {std::string("zero\0..\0ace_zero.txt"sv), "zero/ace_zero.txt"},
    };
    const auto license = ::test::read_file(CORPUS_DIR / "license1.ace");
    REQUIRE(license.size() > 53);
    byte_vector data(license.begin(), license.begin() + 53);
    std::vector<std::string> expected;
    for (const auto& [raw, listed] : members) {
        const auto body = byte_span(reinterpret_cast<const byte*>(listed.data()), listed.size());
        byte_vector header(31 + raw.size(), 0);
        header[0] = 1; // File block
        ::test::put_le(header, 1, 1, 2); // ADDSIZE only
        ::test::put_le(header, 3, body.size());
        ::test::put_le(header, 7, body.size());
        ::test::put_le(header, 15, 0x20); // Attributes
        ::test::put_le(header, 19, ~eval_crc_32(body));
        ::test::put_le(header, 29, raw.size(), 2);
        std::memcpy(header.data() + 31, raw.data(), raw.size());
        byte_vector block(4);
        ::test::put_le(block, 0, ~eval_crc_32(header) & 0xffff, 2);
        ::test::put_le(block, 2, header.size(), 2);
        data.insert(data.end(), block.begin(), block.end());
        data.insert(data.end(), header.begin(), header.end());
        data.insert(data.end(), body.begin(), body.end());
        expected.push_back(listed);
    }
    auto archive = ace_archive::open(data);
    REQUIRE(archive.has_value());
    ::test::check_confined_names(**archive, expected);
}

TEST_CASE("ACE takes each member's bytes from its stored offset, not from the entry") {
    for (const char* sample : {"license1.ace", "license2.ace"}) {
        const std::string sample_name = sample;
        CAPTURE(sample_name);
        const auto data = ::test::read_file(::test::ace_dir() / sample);
        auto archive = ace_archive::open(data);
        REQUIRE(archive);
        CHECK_STORED_OFFSETS(**archive, sample_name, data.size());
    }
}

TEST_CASE("ACE lists members with the directory attribute as directories, and extract_all creates them") {
    // dirs.ace holds the directory D and D\f.txt with its DOS separator.
    auto archive = ace_archive::open(::test::ace_dir() / "dirs.ace");
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    CHECK(files[0].name == "D");
    CHECK(files[0].is_directory);
    CHECK(files[1].name == "D/f.txt");
    CHECK_FALSE(files[1].is_directory);
    ::test::temp_directory scratch;
    const auto r = ::test::extract_confined(**archive, scratch.path);
    CHECK_MESSAGE(r.result.has_value(), (r.result ? "" : std::string(r.result.error().message())));
    CHECK(r.beside.empty());
    CHECK_MESSAGE(r.inside == (std::map<std::string, std::string>{{"D/f.txt", "hello\n"}}),
                  "Written inside the destination:\n" << ::test::path_list(r.inside));
    CHECK(std::filesystem::is_directory(scratch.path / "dest" / "D"));
}

namespace {
    struct stored_ace_member {
        std::string name;
        u32 attributes = 0x20;
        u16 flags = 0;
        u8 type = 1;          // File block: 1, or 3 for the 64-bit layout
        u64 declared = 0;     // Original size when not 0, else the stored size
        byte_vector stored{}; // The member's bytes when not empty, else its name
    };

    // One block with its CRC and size prefix.
    byte_vector ace_block(const byte_vector& header) {
        byte_vector block(4);
        ::test::put_le(block, 0, ~eval_crc_32(header) & 0xffff, 2);
        ::test::put_le(block, 2, header.size(), 2);
        block.insert(block.end(), header.begin(), header.end());
        return block;
    }

    // license1.ace's main header (bytes 0-52) followed by one stored, non-solid file block
    // per member, each holding its own name. Flag 0x0004 widens both sizes to 64 bits.
    byte_vector stored_ace(std::initializer_list<stored_ace_member> members) {
        const auto license = ::test::read_file(::test::ace_dir() / "license1.ace");
        REQUIRE(license.size() > 53);
        byte_vector data(license.begin(), license.begin() + 53);
        for (const auto& member : members) {
            const auto& name = member.name;
            const auto body = member.stored.empty()
                                  ? byte_span(reinterpret_cast<const byte*>(name.data()), name.size())
                                  : byte_span(member.stored);
            const unsigned width = (member.flags & 4) ? 8 : 4;
            byte_vector header(3 + 2 * width + 20 + name.size(), 0);
            header[0] = member.type;
            ::test::put_le(header, 1, 1u | member.flags, 2); // ADDSIZE and the member's flags
            ::test::put_le(header, 3, body.size(), width);
            ::test::put_le(header, 3 + width, member.declared ? member.declared : body.size(), width);
            const size_t fields = 3 + 2 * width; // time, date, attributes, CRC, method, ...
            ::test::put_le(header, fields + 4, member.attributes);
            ::test::put_le(header, fields + 8, ~eval_crc_32(body));
            ::test::put_le(header, fields + 18, name.size(), 2);
            std::memcpy(header.data() + fields + 20, name.data(), name.size());
            const auto block = ace_block(header);
            data.insert(data.end(), block.begin(), block.end());
            data.insert(data.end(), body.begin(), body.end());
        }
        return data;
    }
}

TEST_CASE("ACE lists the DOS attributes of its members") {
    auto dirs = ace_archive::open(::test::ace_dir() / "dirs.ace");
    REQUIRE(dirs);
    CHECK(::test::listed_attributes(**dirs) == "D/: \nD/f.txt: archive\n");
    // 0x80 is Windows' "normal" and 0x2000 its "not content indexed".
    auto archive = ace_archive::open(stored_ace({{"r.txt", 0x21}, {"h.txt", 0x06}, {"n.txt", 0x80}, {"w.txt", 0x2027}}));
    REQUIRE(archive);
    CHECK(::test::listed_attributes(**archive) ==
          "r.txt: readonly archive\nh.txt: hidden system\nn.txt: \nw.txt: readonly hidden system archive\n");
}

TEST_CASE("ACE flags password-protected members as encrypted and does not extract them") {
    // File header flags as unace and acefile define them: bit 14 password, bits 12 and 13
    // continued from and in another volume. Bit 2 marks 64-bit sizes, which this reader
    // does not parse.
    auto archive = ace_archive::open(stored_ace({{"plain.txt"}, {"secret.txt", 0x20, 0x4000},
                                                 {"before.txt", 0x20, 0x1000}, {"after.txt", 0x20, 0x2000}}));
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 4);
    CHECK_FALSE(files[0].is_encrypted);
    CHECK(files[1].is_encrypted);
    CHECK_FALSE(files[2].is_encrypted);
    CHECK_FALSE(files[3].is_encrypted);
    const auto plain = (*archive)->extract(files[0]);
    REQUIRE(plain);
    CHECK(std::string(plain->begin(), plain->end()) == "plain.txt");
    for (size_t i = 1; i < files.size(); ++i) {
        CAPTURE(files[i].name);
        CHECK_FALSE((*archive)->extract(files[i]).has_value());
    }
}

TEST_CASE("ACE lists and extracts members with 64-bit sizes in either file block type") {
    // acefile reads two 64-bit sizes when flag 0x0004 is set, in block type 3 as ACE
    // writes them; type 1 with the flag is read the same way.
    auto archive = ace_archive::open(stored_ace({{"a.txt"}, {"big.txt", 0x20, 0x0004, 1},
                                                 {"wide.txt", 0x20, 0x0004, 3}, {"c.txt"}}));
    REQUIRE(archive);
    CHECK(::test::listed_names(**archive) == "a.txt\nbig.txt\nwide.txt\nc.txt\n");
    for (const auto& file : (*archive)->files()) {
        CAPTURE(file.name);
        CHECK(file.uncompressed_size == file.name.size());
        CHECK(file.compressed_size == file.name.size());
        CHECK(::test::attribute_string(file.attribs) == "archive");
        const auto bytes = (*archive)->extract(file);
        REQUIRE(bytes);
        CHECK(std::string(bytes->begin(), bytes->end()) == file.name);
    }
}

TEST_CASE("ACE members with 64-bit sizes above the member cap fail with AllocationLimitExceeded") {
    constexpr u64 huge = u64{5} << 30;
    auto archive = ace_archive::open(stored_ace({{"huge.txt", 0x20, 0x0004, 3, huge}, {"after.txt"}}));
    REQUIRE(archive);
    const auto& files = (*archive)->files();
    REQUIRE(files.size() == 2);
    CHECK(files[0].uncompressed_size == huge);
    CHECK(files[0].compressed_size == 8);
    ::test::check_error((*archive)->extract(files[0]), error_code::AllocationLimitExceeded);
    const auto after = (*archive)->extract(files[1]);
    REQUIRE(after);
    CHECK(std::string(after->begin(), after->end()) == "after.txt");
}

TEST_CASE("ACE blocks it cannot read fail open instead of ending the listing") {
    const auto good = stored_ace({{"a.txt"}, {"b.txt"}});
    const size_t second = 53 + 4 + 31 + 5 + 5; // a.txt's block and data
    REQUIRE(good.size() == second + 4 + 31 + 5 + 5);
    auto with = [&](auto change) {
        auto data = good;
        change(data);
        return ace_archive::open(data);
    };
    auto refresh = [&](byte_vector& data) {
        const size_t size = data[second + 2] | (size_t{data[second + 3]} << 8);
        ::test::put_le(data, second, ~eval_crc_32(byte_span(data).subspan(second + 4, size)) & 0xffff, 2);
    };
    // b.txt's name runs past its block; its header CRC is made to match.
    ::test::check_error(with([&](byte_vector& d) { ::test::put_le(d, second + 4 + 29, 6, 2); refresh(d); }),
                        error_code::TruncatedArchive);
    // b.txt's block is too short for the fixed fields of a file header.
    ::test::check_error(with([&](byte_vector& d) {
                            ::test::put_le(d, second + 2, 20, 2);
                            refresh(d);
                        }),
                        error_code::TruncatedArchive);
    // A file header with 64-bit sizes is 8 bytes longer; a 32-bit layout no longer fits.
    ::test::check_error(with([&](byte_vector& d) {
                            d[second + 4 + 1] |= 4;
                            refresh(d);
                        }),
                        error_code::TruncatedArchive);
    // b.txt's header CRC does not match.
    ::test::check_error(with([&](byte_vector& d) { d[second] ^= 1; }), error_code::InvalidChecksum);
    // b.txt's block runs past the end of the input.
    ::test::check_error(ace_archive::open(byte_span(good).first(second + 20)), error_code::TruncatedArchive);
    // Two bytes are too short for a block header and end the listing (see the test below).
    auto stray = ace_archive::open(byte_span(good).first(second + 2));
    REQUIRE(stray);
    CHECK(::test::listed_names(**stray) == "a.txt\n");
    // A block of an unknown type is skipped with its ADDSIZE data, 32 or 64 bits wide, and
    // recovery records (types 2, 4 and 5) likewise.
    for (const u8 type : std::array<u8, 4>{2, 4, 5, 9}) {
        for (const bool wide : {false, true}) {
            CAPTURE(int(type));
            CAPTURE(wide);
            byte_vector header{type, static_cast<u8>(wide ? 5 : 1), 0};
            header.resize(header.size() + (wide ? 8 : 4) + 3);
            ::test::put_le(header, 3, 3, wide ? 8 : 4);
            auto data = byte_vector(good.begin(), good.begin() + static_cast<std::ptrdiff_t>(second));
            const auto block = ace_block(header);
            data.insert(data.end(), block.begin(), block.end());
            data.insert(data.end(), {'x', 'y', 'z'});
            data.insert(data.end(), good.begin() + static_cast<std::ptrdiff_t>(second), good.end());
            auto archive = ace_archive::open(data);
            REQUIRE(archive);
            CHECK(::test::listed_names(**archive) == "a.txt\nb.txt\n");
        }
    }
}

TEST_CASE("ACE ends the listing at trailing bytes too short for a block and at 0x1A or zero padding") {
    // Archives passed through XMODEM or written to disk carry such tails; every member is
    // still listed.
    const auto good = stored_ace({{"a.txt"}, {"c.txt"}});
    const std::vector<std::pair<std::string, byte_vector>> tails = {
        {"1 stray byte", {0}},
        {"2 stray bytes", {0x1a, 0x1a}},
        {"3 stray bytes", {'x', 'y', 'z'}},
        {"6 stray bytes", {1, 2, 3, 4, 5, 6}},
        {"128 bytes of 0x1A", byte_vector(128, 0x1a)},
        {"zero padding", byte_vector(512, 0)},
    };
    for (const auto& [label, tail] : tails) {
        CAPTURE(label);
        auto data = good;
        data.insert(data.end(), tail.begin(), tail.end());
        auto archive = ace_archive::open(data);
        CHECK_MESSAGE(archive.has_value(), (archive ? "" : std::string(archive.error().message())));
        if (archive) CHECK(::test::listed_names(**archive) == "a.txt\nc.txt\n");
    }
    // A tail that holds a block header is read as a block, and must pass its CRC.
    const auto c_block = stored_ace({{"c.txt"}});
    auto copied = good;
    copied.insert(copied.end(), c_block.begin() + 53, c_block.end());
    copied[good.size()] ^= 1;
    ::test::check_error(ace_archive::open(copied), error_code::InvalidChecksum);
    // Seven bytes hold a block's CRC, size, type and flags, so any other tail that long is
    // read as a block; a run counts as padding only when every byte is the pad byte.
    const auto run = [](byte pad, size_t at) {
        byte_vector tail(16, pad);
        tail[at] = 1;
        return tail;
    };
    const std::vector<std::pair<std::string, byte_vector>> rejected = {
        {"7 stray bytes", {1, 2, 3, 4, 5, 6, 7}},
        {"16 bytes of x", byte_vector(16, 'x')},
        {"0x1A run with another byte inside", run(0x1a, 8)},
        {"0x1A run ending in another byte", run(0x1a, 15)},
        {"zero run with another byte inside", run(0, 8)},
        {"zero run ending in another byte", run(0, 15)},
    };
    for (const auto& [label, tail] : rejected) {
        CAPTURE(label);
        auto data = good;
        data.insert(data.end(), tail.begin(), tail.end());
        const auto archive = ace_archive::open(data);
        ::test::check_error(archive, error_code::TruncatedArchive);
    }
}

TEST_CASE("ACE fails open when a skipped block's data runs past the end") {
    // A recovery record or unknown block holds no member for extract() to report, so a size
    // past the end would hide every member after it.
    auto other = [](u8 type, u64 size, bool wide) {
        byte_vector header{type, static_cast<u8>(wide ? 5 : 1), 0};
        header.resize(header.size() + (wide ? 8 : 4));
        ::test::put_le(header, 3, size, wide ? 8 : 4);
        return ace_block(header);
    };
    const auto a = stored_ace({{"a.txt"}});
    const auto c = stored_ace({{"c.txt"}});
    const byte_vector c_tail(c.begin() + 53, c.end());
    auto with = [&](const byte_vector& block) {
        auto data = a;
        data.insert(data.end(), block.begin(), block.end());
        data.insert(data.end(), c_tail.begin(), c_tail.end());
        return data;
    };
    // The 64-bit sizes have a non-zero high half: their low half alone would skip nothing.
    const std::pair<const char*, byte_vector> past[] = {
        {"recovery record, 0xFFFFFFFF", other(2, 0xFFFFFFFF, false)},
        {"unknown block, one byte past", other(9, c_tail.size() + 1, false)},
        {"unknown block, 2^40", other(9, u64{1} << 40, true)},
        {"64-bit recovery record, 2^63", other(4, u64{1} << 63, true)},
    };
    for (const auto& [label, block] : past) {
        CAPTURE(std::string(label));
        const auto archive = ace_archive::open(with(block));
        ::test::check_error(archive, error_code::TruncatedArchive);
    }
    // A block whose data ends exactly at the end of the input is read.
    auto exact = ace_archive::open(with(other(9, c_tail.size(), true)));
    REQUIRE(exact);
    CHECK(::test::listed_names(**exact) == "a.txt\n");
}

TEST_CASE("ACE reads on past a block whose header CRC starts with a padding byte") {
    // Each name gives the middle block this header CRC; its first byte, 0x00 or 0x1A, starts
    // the rest of the archive as padding would.
    struct crc_case {
        const char* name;
        unsigned crc;
    };
    const crc_case cases[] = {{"n00455.txt", 0x6400}, {"n12826.txt", 0x0000}, {"n00098.txt", 0x9c1a}};
    const auto offset = stored_ace({{"a.txt"}}).size();
    for (const auto& [name, crc] : cases) {
        CAPTURE(std::string(name));
        const auto data = stored_ace({{"a.txt"}, {name}, {"c.txt"}});
        REQUIRE((unsigned{data[offset]} | unsigned{data[offset + 1]} << 8u) == crc);
        const auto archive = ace_archive::open(data);
        CHECK_MESSAGE(archive.has_value(), (archive ? "" : std::string(archive.error().message())));
        if (archive) CHECK(::test::listed_names(**archive) == "a.txt\n" + std::string(name) + "\nc.txt\n");
    }
}

TEST_CASE("ACE stored members must hold exactly their declared size") {
    // The CRC-32 is that of the stored bytes, the name, so only the sizes tell them apart.
    for (u64 declared : {1u, 10u, 12u, 1000u}) {
        CAPTURE(declared);
        auto archive = ace_archive::open(stored_ace({{"stored.name", 0x20, 0, 1, declared}}));
        REQUIRE(archive);
        const auto result = (*archive)->extract((*archive)->files().front());
        ::test::check_error(result, error_code::CorruptData);
        CHECK(std::string(result.error().message()) ==
              "ACE stored member holds 11 bytes but declares " + std::to_string(declared));
    }
    auto archive = ace_archive::open(stored_ace({{"stored.name", 0x20, 0, 1, 11}}));
    REQUIRE(archive);
    const auto bytes = (*archive)->extract((*archive)->files().front());
    REQUIRE(bytes);
    CHECK(std::string(bytes->begin(), bytes->end()) == "stored.name");
}

TEST_CASE("ACE reports running out of memory for a stored copy as an error" *
          doctest::skip(!::test::allocation_failure_throws)) {
    const byte_vector stored(size_t{16} << 20, 0);
    auto archive = ace_archive::open(stored_ace({{"zeros", 0x20, 0, 1, 0, stored}}));
    REQUIRE(archive);
    const auto entry = (*archive)->files().front();
    REQUIRE(entry.uncompressed_size == stored.size());
    ::test::address_space_limit limit(size_t{8} << 20);
    if (!limit.active()) return;
    ::test::free_blocks_taken taken(stored.size());
    ::test::check_error((*archive)->extract(entry), error_code::AllocationLimitExceeded);
}
