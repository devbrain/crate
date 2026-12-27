// The error each format reader gives for each condition the library names one code for:
// a member index out of range, encryption Crate cannot decrypt, input of another format,
// headers or payload past the end of the input and an unsupported format version. Every
// error carries a message.
#include "binary_fixture.hh"
#include "fixture_io.hh"
#include <doctest/doctest.h>
#include <crate/core/crc.hh>
#include <crate/formats/ace.hh>
#include <crate/formats/arc.hh>
#include <crate/formats/arj.hh>
#include <crate/formats/cab.hh>
#include <crate/formats/chm.hh>
#include <crate/formats/floppy.hh>
#include <crate/formats/ha.hh>
#include <crate/formats/hyp.hh>
#include <crate/formats/lha.hh>
#include <crate/formats/stuffit.hh>
#include <crate/formats/zip.hh>
#include <crate/formats/zoo.hh>
#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>
#endif
#include <crate/test_config.hh>
#include <cstring>
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <functional>
#include <string_view>
#include <tuple>
#include <string>
#include <vector>

using namespace crate;

namespace {

// A code and its message; Success with no message when the step succeeds.
struct outcome {
    error_code code = error_code::Success;
    std::string message;

    bool operator==(const outcome&) const = default;
};

std::ostream& operator<<(std::ostream& out, const outcome& o) {
    return out << static_cast<int>(o.code) << " \"" << o.message << '"';
}

template<class T>
outcome outcome_of(const result_t<T>& result) {
    if (result) return {};
    return {result.error().code(), std::string(result.error().message())};
}

enum class step { open, extract, extract_to, extract_stream };

const char* step_name(step s) {
    switch (s) {
        case step::open: return "open";
        case step::extract: return "extract";
        case step::extract_to: return "extract_to";
        default: return "extract_stream";
    }
}

// Opens the input and, unless only the open is asked for, extracts its members through
// one interface, `pick` choosing the entries (all of them by default): the first failure,
// or Success.
template<class Archive>
outcome run(const byte_vector& input, step how,
            const std::function<std::vector<file_entry>(const std::vector<file_entry>&)>& pick = {}) {
    auto archive = Archive::open(input);
    if (!archive || how == step::open) return outcome_of(archive);
    const auto& files = (*archive)->files();
    for (const auto& entry : pick ? pick(files) : files) {
        outcome result;
        if (how == step::extract) {
            result = outcome_of((*archive)->extract(entry));
        } else if (how == step::extract_to) {
            vector_output_stream sink;
            result = outcome_of((*archive)->extract_to(entry, sink));
        } else {
            result = outcome_of((*archive)->extract_stream(entry));
        }
        if (result.code != error_code::Success) return result;
    }
    return {};
}

// The listed entry named `name`, or the first listed entry with another name.
std::function<std::vector<file_entry>(const std::vector<file_entry>&)> named(std::string name, bool renamed = false) {
    return [name = std::move(name), renamed](const std::vector<file_entry>& files) {
        REQUIRE_FALSE(files.empty());
        auto entry = files.front();
        if (renamed) {
            entry.name = name;
            return std::vector<file_entry>{entry};
        }
        const auto it = std::find_if(files.begin(), files.end(), [&](const file_entry& f) { return f.name == name; });
        REQUIRE(it != files.end());
        return std::vector<file_entry>{*it};
    };
}

// The first listed entry with another index.
std::function<std::vector<file_entry>(const std::vector<file_entry>&)> with_index(u32 index) {
    return [index](const std::vector<file_entry>& files) {
        REQUIRE_FALSE(files.empty());
        auto entry = files.front();
        entry.folder_index = index;
        return std::vector<file_entry>{entry};
    };
}

using reader = std::function<outcome(const byte_vector&, step,
                                     const std::function<std::vector<file_entry>(const std::vector<file_entry>&)>&)>;

template<class Archive>
reader reader_of() {
    return [](const byte_vector& input, step how,
              const std::function<std::vector<file_entry>(const std::vector<file_entry>&)>& pick) {
        return run<Archive>(input, how, pick);
    };
}

struct format {
    const char* name;
    reader read;
    byte_vector sample; // A valid archive whose members all extract
};

const std::vector<format>& formats() {
    static const std::vector<format> all = [] {
        std::vector<format> list = {
            {"ACE", reader_of<ace_archive>(), test::read_file(test::ace_dir() / "license1.ace")},
            {"ARC", reader_of<arc_archive>(), test::read_file(test::arc_dir() / "crunch.arc")},
            {"ARJ", reader_of<arj_archive>(), test::read_file(test::arj_dir() / "method1.arj")},
            {"CAB", reader_of<cab_archive>(), test::read_file(test::cab_dir() / "simple.cab")},
            {"CHM", reader_of<chm_archive>(), test::read_file(test::chm_dir() / "main.chm")},
            {"floppy", reader_of<floppy_image>(), test::read_file(test::floppy_dir() / "crafted" / "crosslink.img")},
            {"HA", reader_of<ha_archive>(), test::read_file(test::ha_dir() / "asc.ha")},
            {"HYP", reader_of<hyp_archive>(), test::read_file(test::hyp_dir() / "license.hyp")},
            {"LHA", reader_of<lha_archive>(), test::read_file(test::lha_dir() / "lha_os2_208" / "lh5.lzh")},
            {"StuffIt", reader_of<stuffit_archive>(),
             test::read_file(test::stuffit_dir() / "testfile.stuffit45_dlx.mac9.sit")},
            {"ZIP", reader_of<zip_archive>(), test::read_file(test::zip_dir() / "test.zip")},
            {"ZOO", reader_of<zoo_archive>(), test::read_file(test::zoo_dir() / "default.zoo")},
        };
#ifdef CRATE_WITH_LIBARCHIVE
        list.push_back({"libarchive", reader_of<libarchive_archive>(), test::read_file(test::zip_dir() / "test.zip")});
#endif
        return list;
    }();
    return all;
}

const format& format_named(const std::string& name) {
    for (const auto& f : formats()) {
        if (name == f.name) return f;
    }
    FAIL("no format " << name);
    return formats().front();
}

byte_vector text(size_t size) {
    const std::string line = "This is plain text, the input of no archive format.\n";
    byte_vector data;
    while (data.size() < size) data.push_back(static_cast<byte>(line[data.size() % line.size()]));
    return data;
}

byte_vector first(const byte_vector& data, size_t size) {
    return byte_vector(data.begin(), data.begin() + static_cast<std::ptrdiff_t>(size));
}

// license1.ace with its member's file header flags changed: header CRC at 53, header
// 57-94 with the flags at 58.
byte_vector ace_with_flags(u16 flags) {
    auto data = test::read_file(test::ace_dir() / "license1.ace");
    test::put_le(data, 58, read_u16_le(&data[58]) | flags, 2);
    test::put_le(data, 53, ~eval_crc_32(byte_span(data).subspan(57, 38)), 2);
    return data;
}

// method1.arj with its member's flags changed: the member header follows the main header
// and its empty extended header list; its flags are the fifth byte of its fields.
byte_vector arj_with_flags(u8 flags) {
    auto data = test::read_file(test::arj_dir() / "method1.arj");
    const size_t member = size_t{8} + read_u16_le(&data[2]) + 2;
    const size_t size = read_u16_le(&data[member + 2]);
    data[member + 8] |= flags;
    test::put_le(data, member + 4 + size, eval_crc_32(byte_span(data).subspan(member + 4, size)));
    return data;
}

// test.zip with its central directory entry's flags changed.
byte_vector zip_with_flags(u16 flags) {
    auto data = test::read_file(test::zip_dir() / "test.zip");
    const std::string_view view(reinterpret_cast<const char*>(data.data()), data.size());
    const size_t central = view.find("PK\001\002");
    REQUIRE(central != std::string_view::npos);
    test::put_le(data, central + 8, read_u16_le(&data[central + 8]) | flags, 2);
    return data;
}

// A classic StuffIt archive of one stored member, "x", whose data fork method byte is
// `method` (0x80 marks it encrypted).
byte_vector stuffit_classic(u8 method) {
    byte_vector data{'S', 'I', 'T', '!', 0, 1};
    data.resize(22);
    std::memcpy(&data[10], "rLau", 4);
    data[14] = 1;
    byte_vector header(112);
    header[1] = method;
    header[2] = 1;
    header[3] = 'x';
    const u8 sizes[] = {0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1};
    std::memcpy(&header[84], sizes, sizeof sizes);
    const u16 crc = eval_crc16_ibm(byte_span(reinterpret_cast<const u8*>("x"), 1));
    header[102] = static_cast<u8>(crc >> 8);
    header[103] = static_cast<u8>(crc);
    const u16 header_crc = eval_crc16_ibm(byte_span(header).first(110));
    header[110] = static_cast<u8>(header_crc >> 8);
    header[111] = static_cast<u8>(header_crc);
    data.insert(data.end(), header.begin(), header.end());
    data.push_back('x');
    const auto size = static_cast<u32>(data.size());
    for (int i = 0; i < 4; ++i) data[6 + static_cast<size_t>(i)] = static_cast<u8>(size >> (24 - 8 * i));
    return data;
}

// A FAT boot sector whose volume holds 100000 one-sector clusters, which only FAT32
// can address.
byte_vector fat32_boot_sector() {
    byte_vector data(512);
    data[0] = 0xEB;
    data[1] = 0x3C;
    data[2] = 0x90;
    test::put_le(data, 11, 512, 2);
    data[13] = 1;
    test::put_le(data, 14, 1, 2);
    data[16] = 2;
    test::put_le(data, 17, 224, 2);
    data[21] = 0xF8;
    test::put_le(data, 22, 9, 2);
    test::put_le(data, 32, 100000);
    return data;
}

struct row {
    std::string format;
    std::string condition;
    std::function<outcome()> run;
    outcome expected;
};

std::vector<row> rows() {
    std::vector<row> all;
    const auto add = [&](const std::string& name, const std::string& condition, std::function<outcome()> run,
                         error_code code, std::string message) {
        all.push_back({name, condition, std::move(run), {code, std::move(message)}});
    };
    // Every reader, every way to extract: an index past the listing.
    for (const auto& f : formats()) {
        for (const step how : {step::extract, step::extract_to, step::extract_stream}) {
            const std::string condition = std::string("index out of range, ") + step_name(how);
            if (std::string(f.name) == "CAB") {
                // A CAB entry's index names its folder; no listed member names folder 1.
                add(f.name, condition, [&f, how] { return f.read(f.sample, how, with_index(1)); },
                    error_code::FileNotInArchive, "No member has this index");
                add(f.name, condition + ", continued", [&f, how] { return f.read(f.sample, how, with_index(0xFFFD)); },
                    error_code::FileNotInArchive, "CAB member continues in another cabinet, which this reader does not join");
                continue;
            }
            if (std::string(f.name) == "CHM") {
                // A CHM entry is found by its name, as libmspack finds it.
                add(f.name, condition, [&f, how] { return f.read(f.sample, how, named("not/in/the/archive", true)); },
                    error_code::FileNotInArchive, "No CHM member has this name");
                continue;
            }
            add(f.name, condition, [&f, how] { return f.read(f.sample, how, with_index(0x7FFFFFFF)); },
                error_code::FileNotInArchive, "No member has this index");
        }
    }

    // A listed CAB member whose entry names folder 1 of a cabinet of one folder: its
    // entry is damaged.
    add("CAB", "member naming a folder the cabinet lacks", [] {
        return run<cab_archive>(test::read_file(test::cab_dir() / "mspack" / "bad_folderindex.cab"), step::extract);
    }, error_code::InvalidHeader, "CAB member names a folder the cabinet does not have");

    // Encryption no reader here can decrypt.
    add("ACE", "encrypted member", [] { return run<ace_archive>(ace_with_flags(0x4000), step::extract); },
        error_code::EncryptionError, "ACE encrypted files not supported");
    add("ARJ", "encrypted member", [] { return run<arj_archive>(arj_with_flags(0x01), step::extract); },
        error_code::EncryptionError, "Encrypted ARJ files are not supported");
    add("StuffIt", "encrypted member", [] { return run<stuffit_archive>(stuffit_classic(0x80), step::extract); },
        error_code::EncryptionError, "Encrypted StuffIt forks are not supported");
    add("ZIP", "encrypted member", [] { return run<zip_archive>(zip_with_flags(0x0001), step::extract); },
        error_code::EncryptionError, "Encrypted ZIP not supported");

    // Input of another format: text, a single byte and nothing.
    const std::vector<std::pair<std::string, std::string>> not_this_format = {
        {"ACE", "ACE signature not found"},
        {"ARC", "Not an ARC archive: no header found"},
        {"ARJ", "Not a valid ARJ file"},
        {"CAB", "Not a valid CAB file"},
        {"CHM", "Not a valid CHM file"},
        {"floppy", "Not a FAT image: the boot sector does not start with a jump instruction"},
        {"HA", "Not a HA archive"},
        {"HYP", "Not a HYP archive"},
        {"LHA", "Not an LHA archive: no header found"},
        {"StuffIt", "Not a StuffIt archive"},
        {"ZIP", "ZIP EOCD signature not found"},
        {"ZOO", "Not a ZOO archive"},
    };
    for (const auto& [name, message] : not_this_format) {
        const auto& f = format_named(name);
        for (const size_t size : {size_t{1024}, size_t{1}, size_t{0}}) {
            add(name, "another format, " + std::to_string(size) + " bytes",
                [&f, size] { return f.read(text(size), step::open, {}); }, error_code::InvalidSignature, message);
        }
    }

    // Headers cut after the signature.
    const std::vector<std::tuple<std::string, size_t, std::string>> cut_headers = {
        {"ACE", 20, "ACE main header is cut short"},
        {"ARC", 10, "ARC member header is cut short"},
        {"ARJ", 2, "ARJ main header is cut short"},
        {"ARJ", 10, "ARJ main header is cut short"},
        {"CAB", 20, "CAB header extends beyond the input"},
        {"CHM", 10, "CHM headers extend beyond the input"},
        {"CHM", 200, "CHM directory header extends beyond the input"},
        {"floppy", 300, "FAT boot sector ends before its 512 bytes"},
        {"HA", 10, "HA member header is cut short"},
        {"HYP", 10, "HYP member header is cut short"},
        {"LHA", 10, "LHA header at offset 0 runs past the end of the input"},
        {"LHA", 25, "LHA header at offset 0 runs past the end of the input"},
        {"StuffIt", 10, "StuffIt archive header ends early"},
        {"ZIP", 10, "ZIP archive ends before its end of central directory record"},
        {"ZOO", 30, "ZOO archive header is cut short"},
    };
    for (const auto& [name, size, message] : cut_headers) {
        const auto& f = format_named(name);
        add(name, "header cut at " + std::to_string(size), [&f, size = size] { return f.read(first(f.sample, size), step::open, {}); },
            error_code::TruncatedArchive, message);
    }

    // An ARJ main header whose size field says 32 bytes, cut after it.
    add("ARJ", "main header cut after its size", [] { return run<arj_archive>({0x60, 0xEA, 0x20, 0}, step::open); },
        error_code::TruncatedArchive, "ARJ main header is cut short");

    // Member data cut: open, then extract every member.
    const std::vector<std::tuple<std::string, size_t, std::string>> cut_payloads = {
        {"ACE", 95 + 10, "Member data extends past the end of the archive"},
        {"ARC", 29 + 10, "Member data extends past the end of the archive"},
        {"ARJ", 122 + 10, "ARJ member data at offset 122 runs past the end of the input"},
        {"CAB", 120, "CAB data block extends beyond the input"},
        {"HA", 33 + 10, "Member data extends past the end of the archive"},
        {"HYP", 29 + 10, "Member data extends past the end of the archive"},
        {"LHA", 32 + 10, "Member data extends past the end of the archive"},
        {"StuffIt", 564 + 5, "StuffIt member header past the end of the input"},
        {"ZOO", 113 + 10, "ZOO member data at offset 113 runs past the end of the input"},
    };
    for (const auto& [name, size, message] : cut_payloads) {
        const auto& f = format_named(name);
        add(name, "data cut at " + std::to_string(size), [&f, size = size] { return f.read(first(f.sample, size), step::extract, {}); },
            error_code::TruncatedArchive, message);
    }
    // main.chm's section 0 starts at 4300, and #SYSTEM 134 bytes into it.
    add("CHM", "data cut at 4444", [] {
        return run<chm_archive>(first(test::read_file(test::chm_dir() / "main.chm"), 4444), step::extract, named("#SYSTEM"));
    }, error_code::TruncatedArchive, "CHM member extends beyond its section");
    add("floppy", "data cut", [] {
        // Only the boot sector, the FATs and the root directory remain.
        const auto image = test::read_file(test::floppy_dir() / "Borland - Turbo Pascal v5.0 - Disk 1 of 3 - Install & Compiler.img");
        const size_t sector = read_u16_le(&image[11]);
        const size_t data_area = (read_u16_le(&image[14]) + image[16] * size_t{read_u16_le(&image[22])}) * sector +
                                 read_u16_le(&image[17]) * size_t{32};
        return run<floppy_image>(first(image, data_area), step::extract);
    }, error_code::TruncatedArchive, "FAT cluster lies past the end of the image");

    add("floppy", "FAT32 volume", [] { return run<floppy_image>(fat32_boot_sector(), step::open); },
        error_code::UnsupportedVersion, "FAT32 is not supported");

    return all;
}

// Error constructions with a code and no message in a source file, by line: error{X} or
// error(X) with one argument. Comments are skipped.
std::vector<size_t> bare_errors(const std::filesystem::path& path) {
    const auto bytes = test::read_file(path);
    std::string text(bytes.begin(), bytes.end());
    for (size_t at = text.find("//"); at != std::string::npos; at = text.find("//", at)) {
        const size_t end = text.find('\n', at);
        for (size_t i = at; i < std::min(end, text.size()); ++i) text[i] = ' ';
    }
    const auto identifier = [](char c) { return std::isalnum(static_cast<unsigned char>(c)) || c == '_'; };
    std::vector<size_t> lines;
    for (size_t at = text.find("error"); at != std::string::npos; at = text.find("error", at + 1)) {
        const bool qualified = at >= 7 && text.compare(at - 7, 7, "crate::") == 0;
        if (at > 0 && !qualified && (identifier(text[at - 1]) || std::string_view(".:>").find(text[at - 1]) != std::string_view::npos)) {
            continue;
        }
        size_t open = at + 5;
        while (open < text.size() && text[open] == ' ') ++open;
        if (open >= text.size() || (text[open] != '{' && text[open] != '(')) continue;
        int depth = 0;
        size_t commas = 0, close = open;
        for (; close < text.size(); ++close) {
            const char c = text[close];
            if (c == '{' || c == '(' || c == '[') ++depth;
            if (c == '}' || c == ')' || c == ']') --depth;
            if (depth == 0) break;
            if (depth == 1 && c == ',') ++commas;
        }
        const auto body = text.substr(open + 1, close - open - 1);
        const bool blank = body.find_first_not_of(" \n\t") == std::string::npos;
        if (!commas && !blank) lines.push_back(static_cast<size_t>(std::count(text.begin(), text.begin() + static_cast<std::ptrdiff_t>(at), '\n')) + 1);
    }
    return lines;
}

// The sources in a directory but those whose names hold one of `skipped`.
std::vector<std::filesystem::path> sources(const std::filesystem::path& dir, std::initializer_list<const char*> skipped) {
    std::vector<std::filesystem::path> found;
    for (const auto& entry : std::filesystem::directory_iterator(dir)) {
        const auto name = entry.path().filename().string();
        const auto ext = entry.path().extension();
        const bool skip = std::any_of(skipped.begin(), skipped.end(),
                                      [&](const char* part) { return name.find(part) != std::string::npos; });
        if ((ext == ".cc" || ext == ".hh") && !skip) found.push_back(entry.path());
    }
    std::sort(found.begin(), found.end());
    return found;
}

} // namespace

TEST_CASE("No format reader or codec builds an error without a message") {
    const auto root = test::testdata_dir().parent_path();
    size_t scanned = 0;
    for (const auto* dir : {"src/crate/formats", "src/crate/fs", "src/crate/include/crate/formats",
                            "src/crate/include/crate/fs", "include/crate/formats", "src/crate/compression",
                            "src/crate/include/crate/compression", "include/crate/compression", "src/crate/core",
                            "src/crate/include/crate/core", "include/crate/core"}) {
        for (const auto& path : sources(root / dir, {})) {
            CAPTURE(path.string());
            CHECK(bare_errors(path) == std::vector<size_t>{});
            ++scanned;
        }
    }
    CHECK(scanned > 100);
    // The scan finds what it looks for: the one construction in this string.
    const std::string sample = "return make_unexpected(crate::error{error_code::CorruptData});";
    CHECK_FALSE(sample.empty());
    const auto probe = root / "test" / "test_reader_errors.cc";
    CHECK(bare_errors(probe).size() == 1);
}

TEST_CASE("Each format reader gives the one code of each condition, with a message") {
    for (const auto& r : rows()) {
        CAPTURE(r.format);
        CAPTURE(r.condition);
        const auto got = r.run();
        CHECK(got == r.expected);
        CHECK_FALSE(got.message.empty());
    }
}
