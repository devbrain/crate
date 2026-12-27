#include "check_error.hh"
#include <doctest/doctest.h>
#include <crate/crate.hh>
#include "confined_extraction.hh"
#include "fixture_io.hh"
#include "held_syscalls.hh"
#include "temp_directory.hh"
#include <crate/test_config.hh>
#include "listing_fields.hh"
#include <crate/core/dos_attributes.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/path.hh>
#include <crate/formats/archive.hh>
#include <crate/formats/ace.hh>
#include <crate/formats/arc.hh>
#include <crate/formats/arj.hh>
#include <crate/formats/cab.hh>
#include <crate/formats/chm.hh>
#include <crate/formats/floppy.hh>
#include <crate/formats/ha.hh>
#include <crate/formats/hyp.hh>
#include <crate/formats/lha.hh>
#include <crate/formats/rar.hh>
#include <crate/formats/stuffit.hh>
#include <crate/formats/zip.hh>
#include <crate/formats/zoo.hh>
#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>
#endif
#include <atomic>
#include <fstream>
#include <functional>
#include <iterator>
#include <limits>
#include <map>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>
#if defined(__linux__)
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#endif

TEST_CASE("crate version info") {
    CHECK(crate::VERSION_MAJOR >= 1);
    CHECK(crate::VERSION_STRING != nullptr);
    CHECK(std::string(crate::VERSION_STRING).size() > 0);
}

TEST_CASE("sanitize_path keeps archive names relative and free of parent and drive components") {
    using namespace std::string_view_literals;
    const std::pair<std::string_view, std::string_view> cases[] = {
        {"a/b.txt", "a/b.txt"},
        {"data..txt", "data..txt"},
        {"../../etc/passwd", "etc/passwd"},
        {"a/../../b", "a/b"},
        {"./a/./b", "a/b"},
        {"/abs/x", "abs/x"},
        {"a\\b\\c", "a/b/c"},
        {"\\\\server\\share\\x", "server/share/x"},
        {"a\0../b"sv, "a/b"},
        {"\xC0\xAF..\xC0\xAFx", "x"},
        // A drive prefix makes a name absolute or drive-relative on Windows.
        {"C:\\Windows\\x", "Windows/x"},
        {"c:/x", "x"},
        {"C:x", "x"},
        {"/C:/x", "x"},
        {"..\\C:..\\x", "x"},
        {"C:D:x", "x"},
        {"dir/C:/x", "dir/C:/x"},
        {"1:x", "1:x"},
        {"::DataSpace/Storage", "::DataSpace/Storage"},
        {"..", ""},
        {"/", ""},
        {"C:", ""},
        {"", ""},
    };
    for (const auto& [input, expected] : cases) {
        CAPTURE(input);
        const auto once = crate::sanitize_path(input);
        CHECK(once == expected);
        CHECK(crate::sanitize_path(once) == once);
    }
}

namespace {
    // Lists names as given and extracts each member as its own index.
    class named_archive : public crate::archive {
        public:
            using archive::extract;

            explicit named_archive(const std::vector<std::pair<std::string, bool>>& names) {
                for (const auto& [name, directory] : names) {
                    crate::file_entry entry;
                    entry.name = name;
                    entry.is_directory = directory;
                    entry.folder_index = static_cast<crate::u32>(entries_.size());
                    entries_.push_back(std::move(entry));
                }
            }

            const std::vector<crate::file_entry>& files() const override { return entries_; }

            crate::result_t<crate::byte_vector> extract(const crate::file_entry& entry) override {
                const auto text = std::to_string(entry.folder_index);
                return crate::byte_vector(text.begin(), text.end());
            }

        private:
            std::vector<crate::file_entry> entries_;
    };
}

TEST_CASE("extract_all keeps every member inside the destination") {
    using namespace std::string_view_literals;
    test::temp_directory scratch;
    const auto absolute = (scratch.path / "outside" / "abs.txt").string();
    named_archive archive({
        {"../up.txt", false},
        {absolute, false},
        {"C:\\drive\\c.txt", false},
        {"back\\slash.txt", false},
        {std::string("zero\0..\0zero.txt"sv), false},
        {"a/../../b.txt", false},
        {"../dir/", true},
        {"..", true},
    });
    const auto r = test::extract_confined(archive, scratch.path);
    CHECK(r.result.has_value());
    CHECK_MESSAGE(r.beside.empty(), "Written outside the destination:\n" << test::path_list(r.beside));
    const std::map<std::string, std::string> expected = {
        {"up.txt", "0"},
        {std::filesystem::path(absolute).relative_path().generic_string(), "1"},
        {"drive/c.txt", "2"},
        {"back/slash.txt", "3"},
        {"zero/zero.txt", "4"},
        {"a/b.txt", "5"},
    };
    CHECK_MESSAGE(r.inside == expected, "Written inside the destination:\n" << test::path_list(r.inside));
    CHECK(std::filesystem::is_directory(scratch.path / "dest" / "dir"));

    // A file needs a name; one made only of unsafe components is rejected.
    for (const auto* name : {"..", "/", "C:", "./"}) {
        CAPTURE(name);
        test::temp_directory empty_scratch;
        named_archive unnamed({{"first.txt", false}, {name, false}, {"last.txt", false}});
        const auto e = test::extract_confined(unnamed, empty_scratch.path);
        ::test::check_error(e.result, crate::error_code::InvalidHeader);
        CHECK(e.beside.empty());
        CHECK(e.inside == std::map<std::string, std::string>{{"first.txt", "0"}});
    }
}

namespace {
    void write_text(const std::filesystem::path& path, const std::string& text) {
        std::ofstream(path, std::ios::binary) << text;
    }

    std::string read_text(const std::filesystem::path& path) {
        std::ifstream input(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(input), {});
    }

    bool is_link(const std::filesystem::path& path) {
        std::error_code ec;
        return std::filesystem::is_symlink(std::filesystem::symlink_status(path, ec));
    }

    // Makes a symbolic link, or says why the check that needs one is skipped.
    bool make_link(const std::filesystem::path& target, const std::filesystem::path& link, bool directory) {
        std::error_code ec;
        if (directory) {
            std::filesystem::create_directory_symlink(target, link, ec);
        } else {
            std::filesystem::create_symlink(target, link, ec);
        }
        if (!ec) return true;
        MESSAGE("symbolic links cannot be made here (" << ec.message() << "); the check is skipped");
        return false;
    }

    std::string error_text(const crate::void_result_t& result) {
        return result ? std::string() : std::string(result.error().message());
    }

    // A destination and a directory beside it that links in the destination point to.
    struct link_scratch {
        test::temp_directory scratch;
        std::filesystem::path dest = scratch.path / "dest";
        std::filesystem::path outside = scratch.path / "outside";

        link_scratch() {
            std::filesystem::create_directories(dest);
            std::filesystem::create_directories(outside);
            write_text(outside / "victim.txt", "victim");
        }

        [[nodiscard]] bool outside_unchanged() const {
            return test::file_tree(outside) == std::map<std::string, std::string>{{"victim.txt", "victim"}};
        }
    };
}

TEST_CASE("extract_all replaces a symbolic link at a member's name with a regular file") {
    link_scratch s;
    if (!make_link(s.outside / "victim.txt", s.dest / "existing.txt", false)) return;
    REQUIRE(make_link(s.outside / "missing.txt", s.dest / "dangling.txt", false));
    REQUIRE(make_link(s.outside, s.dest / "to_dir.txt", true));
    named_archive archive({{"existing.txt", false}, {"dangling.txt", false}, {"to_dir.txt", false}});
    const auto result = archive.extract_all(s.dest);
    CAPTURE(error_text(result));
    CHECK(result.has_value());
    const std::map<std::string, std::string> expected = {{"dangling.txt", "1"}, {"existing.txt", "0"}, {"to_dir.txt", "2"}};
    CHECK(test::file_tree(s.dest) == expected);
    for (const auto& [name, text] : expected) {
        CAPTURE(name);
        CHECK_FALSE(is_link(s.dest / name));
    }
    // What the links pointed to is as it was, and no target was made.
    CHECK(s.outside_unchanged());
}

TEST_CASE("extract_all replaces a hard link at a member's name with a new file") {
    link_scratch s;
    const auto victim = s.outside / "victim.txt";
    std::error_code ec;
    std::filesystem::create_hard_link(victim, s.dest / "t.txt", ec);
    if (ec) {
        MESSAGE("hard links cannot be made here (" << ec.message() << "); skipped");
        return;
    }
    REQUIRE(std::filesystem::hard_link_count(victim) == 2);
    named_archive archive({{"t.txt", false}});
    const auto result = archive.extract_all(s.dest);
    CAPTURE(error_text(result));
    CHECK(result.has_value());
    CHECK(s.outside_unchanged());
    CHECK(std::filesystem::hard_link_count(victim) == 1);
    CHECK(test::file_tree(s.dest) == std::map<std::string, std::string>{{"t.txt", "0"}});
    CHECK(std::filesystem::hard_link_count(s.dest / "t.txt") == 1);
}

TEST_CASE("extract_all refuses a symbolic link to a directory below the destination") {
    for (const auto& [member, link] : {std::pair{"sub/a.txt", "sub"}, std::pair{"real/deep/b.txt", "real/deep"}}) {
        CAPTURE(member);
        link_scratch s;
        std::filesystem::create_directories(s.dest / "real");
        if (!make_link(s.outside, s.dest / link, true)) return;
        named_archive archive({{"first.txt", false}, {member, false}, {"last.txt", false}});
        const auto result = archive.extract_all(s.dest);
        ::test::check_error(result, crate::error_code::WriteError);
        const std::string message(result.error().message());
        CAPTURE(message);
        CHECK(message.find((s.dest / link).string()) != std::string::npos);
        CHECK(message.find("symbolic link") != std::string::npos);
        CHECK(s.outside_unchanged());
        CHECK(test::file_tree(s.dest) == std::map<std::string, std::string>{{"first.txt", "0"}});
        CHECK(is_link(s.dest / link));
    }
}

TEST_CASE("extract_all makes a directory member a real directory in place of a symbolic link") {
    link_scratch s;
    if (!make_link(s.outside, s.dest / "sub", true)) return;
    named_archive archive({{"sub/", true}, {"sub/a.txt", false}});
    const auto result = archive.extract_all(s.dest);
    CAPTURE(error_text(result));
    CHECK(result.has_value());
    CHECK_FALSE(is_link(s.dest / "sub"));
    CHECK(std::filesystem::is_directory(s.dest / "sub"));
    CHECK(test::file_tree(s.dest) == std::map<std::string, std::string>{{"sub/a.txt", "1"}});
    CHECK(s.outside_unchanged());
}

TEST_CASE("extract_all follows a destination that is itself a symbolic link") {
    test::temp_directory scratch;
    const auto real = scratch.path / "real";
    std::filesystem::create_directories(real);
    if (!make_link(real, scratch.path / "dest", true)) return;
    named_archive archive({{"x/", true}, {"x/y.txt", false}, {"z.txt", false}});
    const auto result = archive.extract_all(scratch.path / "dest");
    CAPTURE(error_text(result));
    CHECK(result.has_value());
    CHECK(test::file_tree(real) == std::map<std::string, std::string>{{"x/y.txt", "1"}, {"z.txt", "2"}});
    // A destination still to be made is made through the caller's link.
    const auto made = archive.extract_all(scratch.path / "dest" / "new");
    CAPTURE(error_text(made));
    CHECK(made.has_value());
    CHECK(read_text(real / "new" / "z.txt") == "2");
}

TEST_CASE("extract_all writes ordinary nested directories and existing files as before") {
    test::temp_directory scratch;
    const auto dest = scratch.path / "dest";
    std::filesystem::create_directories(dest / "a");
    write_text(dest / "a" / "old.txt", "a much longer stale content");
    named_archive archive({{"a/", true}, {"a/b/", true}, {"a/b/c.txt", false}, {"a/old.txt", false},
                           {"top.txt", false}, {"a/b/", true}});
    const auto result = archive.extract_all(dest);
    CAPTURE(error_text(result));
    CHECK(result.has_value());
    CHECK(test::file_tree(dest) == std::map<std::string, std::string>{{"a/b/c.txt", "2"}, {"a/old.txt", "3"}, {"top.txt", "4"}});
    CHECK(std::filesystem::is_directory(dest / "a" / "b"));

    // A regular file where a directory is needed is refused and left as it was.
    write_text(dest / "f", "file");
    named_archive under_file({{"f/x.txt", false}});
    const auto refused = under_file.extract_all(dest);
    ::test::check_error(refused, crate::error_code::WriteError);
    CHECK(read_text(dest / "f") == "file");
}

TEST_CASE("extract(entry, dest) follows symbolic links in the path the caller names") {
    test::temp_directory scratch;
    const auto real = scratch.path / "real";
    std::filesystem::create_directories(real);
    write_text(scratch.path / "victim.txt", "victim");
    if (!make_link(real, scratch.path / "link", true)) return;
    REQUIRE(make_link(scratch.path / "victim.txt", scratch.path / "file_link", false));
    named_archive archive({{"m.txt", false}});
    const auto& entry = archive.files().front();
    const auto through_dir = archive.extract(entry, scratch.path / "link" / "sub" / "x.txt");
    CAPTURE(error_text(through_dir));
    CHECK(through_dir.has_value());
    CHECK(read_text(real / "sub" / "x.txt") == "0");
    const auto through_file = archive.extract(entry, scratch.path / "file_link");
    CAPTURE(error_text(through_file));
    CHECK(through_file.has_value());
    CHECK(read_text(scratch.path / "victim.txt") == "0");
    CHECK(is_link(scratch.path / "file_link"));
}

TEST_CASE("Every reader's extract_all refuses a linked parent and replaces a linked file") {
    struct reader_case {
        std::string label;
        std::function<std::unique_ptr<crate::archive>()> open;
        std::string parent;
    };
    const std::vector<reader_case> cases = {
        {"ZIP", [] { return std::unique_ptr<crate::archive>(crate::zip_archive::open(test::zip_dir() / "test.zip").value()); }, "tmp"},
        {"RAR", [] { return std::unique_ptr<crate::archive>(crate::rar_archive::open(test::rar_dir() / "solid_test.rar").value()); }, "solid_test"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.label);
        auto archive = c.open();
        REQUIRE(archive);
        const auto& entry = archive->files().front();
        REQUIRE(entry.name.starts_with(c.parent + "/"));
        const auto bytes = archive->extract(entry).value();
        {
            link_scratch s;
            if (!make_link(s.outside, s.dest / c.parent, true)) return;
            const auto result = archive->extract_all(s.dest);
            CAPTURE(error_text(result));
            ::test::check_error(result, crate::error_code::WriteError);
            CHECK(s.outside_unchanged());
        }
        {
            link_scratch s;
            std::filesystem::create_directories(s.dest / c.parent);
            REQUIRE(make_link(s.outside / "victim.txt", s.dest / entry.name, false));
            const auto result = archive->extract_all(s.dest);
            CAPTURE(error_text(result));
            CHECK(result.has_value());
            CHECK_FALSE(is_link(s.dest / entry.name));
            CHECK(test::read_file(s.dest / entry.name) == bytes);
            CHECK(s.outside_unchanged());
        }
    }
}

#if defined(CRATE_TEST_HAS_HELD_SYSCALLS)
namespace {
    // Runs in a child process: extracts nested/a.txt into dest while the first system call
    // that names nested (or, with final_name, a.txt) is held, and in that moment either
    // nested is renamed away and replaced by a link to outside, or a link to outside's
    // victim is put at nested/a.txt. Returns 0 if extract_all refused to write through the
    // link, 1 if not, 77 if calls cannot be held here.
    // Where the swap is made: the parent directory at the first held call that names it, the
    // parent directory once the file is being opened in it, or a link at the file's name.
    enum class swap_at { parent_first_named, parent_at_file_open, file_name };

    int extract_while_swapping(const std::filesystem::path& dest, const std::filesystem::path& outside, swap_at when,
                               std::string& report) {
        named_archive archive({{"nested/a.txt", false}});
        const auto nested = dest / "nested";
        std::atomic<int> swaps{0};
        std::vector<int> numbers = {__NR_openat, __NR_mkdirat};
#if defined(__NR_mkdir)
        numbers.push_back(__NR_mkdir);
#endif
        test::held_syscalls hold(numbers, [&](const seccomp_data& call) {
            const auto argument = call.nr == __NR_openat || call.nr == __NR_mkdirat ? call.args[1] : call.args[0];
            const std::string name(reinterpret_cast<const char*>(argument));
            if (swaps != 0) return;
            std::error_code ec;
            const bool names_file = name == "a.txt" || name.ends_with("/a.txt");
            const bool names_parent = name == "nested" || name.ends_with("/nested") || name.find("/nested/") != std::string::npos;
            if ((when == swap_at::parent_first_named && names_parent) || (when == swap_at::parent_at_file_open && names_file)) {
                std::filesystem::rename(nested, dest / "nested.real", ec);
                std::filesystem::create_directory_symlink(outside, nested, ec);
                if (!ec) ++swaps;
            }
            if (when == swap_at::file_name && names_file) {
                std::filesystem::create_symlink(outside / "victim.txt", nested / "a.txt", ec);
                if (!ec) ++swaps;
            }
        });
        if (!hold.installed()) {
            report = hold.why_not();
            return 77;
        }
        // The filter sees openat; where open() makes another call the check cannot run.
        const int probe = ::open(dest.c_str(), O_PATH | O_CLOEXEC);
        if (probe >= 0) ::close(probe);
        if (hold.held() == 0) {
            report = "open() does not call openat here";
            return 77;
        }
        const auto result = archive.extract_all(dest);
        if (!hold.continued()) {
            report = "SECCOMP_USER_NOTIF_FLAG_CONTINUE is not supported";
            return 77;
        }
        report = result ? std::string("extract_all succeeded") : std::string(result.error().message());
        if (swaps != 1) {
            report += "; swaps: " + std::to_string(swaps.load());
            return 1;
        }
        if (when == swap_at::parent_at_file_open) {
            // The directory was entered before the swap, so the file lands in it, under its
            // new name, and not through the link that took its place.
            const auto landed = dest / "nested.real" / "a.txt";
            return result && std::filesystem::is_regular_file(landed) && read_text(landed) == "0" ? 0 : 1;
        }
        const bool refused = !result && result.error().code() == crate::error_code::WriteError &&
                             report.find("symbolic link") != std::string::npos;
        return refused ? 0 : 1;
    }
}

TEST_CASE("extract_all never writes through a link swapped in below the destination while it extracts") {
    for (const auto when : {swap_at::parent_first_named, swap_at::parent_at_file_open, swap_at::file_name}) {
        CAPTURE(static_cast<int>(when));
        link_scratch s;
        std::filesystem::create_directories(s.dest / "nested");
        const auto run = test::run_in_child([&](std::string& text) {
            return extract_while_swapping(s.dest, s.outside, when, text);
        });
        CAPTURE(run.text);
        if (!run.finished) FAIL_CHECK("the extraction with a swapped name did not finish");
        if (run.finished && WIFEXITED(run.status) && WEXITSTATUS(run.status) == 77) {
            MESSAGE("the swap check cannot run here (" << run.text << "); it is skipped");
            return;
        }
        CHECK(WIFEXITED(run.status));
        CHECK(WEXITSTATUS(run.status) == 0);
        CHECK(s.outside_unchanged());
    }
}
#endif

TEST_CASE("Unix times convert to DOS stamps in the local time zone") {
    using crate::detail::unix_to_dos_datetime;
    const struct {
        const char* zone;
        crate::i64 unix_time;
        const char* expected;
    } cases[] = {
        {"UTC0", 1262304000, "2010-01-01 00:00:00"},
        {"JST-9", 1262304000, "2010-01-01 09:00:00"},
        {"EST5EDT", 1262304000, "2009-12-31 19:00:00"},
        // Summer time applies in May; odd seconds round down to the two-second step.
        {"UTC0", 1715863833, "2024-05-16 12:50:32"},
        {"JST-9", 1715863833, "2024-05-16 21:50:32"},
        {"EST5EDT", 1715863833, "2024-05-16 08:50:32"},
        {"UTC0", 951825600, "2000-02-29 12:00:00"},
        {"UTC0", 315532800, "1980-01-01 00:00:00"},
        // No time, or none before the epoch, lists as the first DOS day.
        {"UTC0", 0, "1980-01-01 00:00:00"},
        {"JST-9", -1, "1980-01-01 00:00:00"},
    };
    for (const auto& c : cases) {
        CAPTURE(c.zone);
        CAPTURE(c.unix_time);
        test::scoped_time_zone zone(c.zone);
        CHECK(test::dos_string(unix_to_dos_datetime(c.unix_time)) == c.expected);
    }
}

TEST_CASE("Mac times convert to DOS stamps as the wall-clock time they hold") {
    using crate::detail::mac_to_dos_datetime;
    using crate::detail::MAC_EPOCH_OFFSET;
    // The zone must not matter: Mac clocks already count local time.
    for (const char* name : {"UTC0", "JST-9", "EST5EDT"}) {
        CAPTURE(name);
        test::scoped_time_zone zone(name);
        // testdata/stuffit/sample_addres.sit; lsar lists 1990-09-28 16:56:28 in any zone.
        CHECK(test::dos_string(mac_to_dos_datetime(2737385788u)) == "1990-09-28 16:56:28");
        CHECK(test::dos_string(mac_to_dos_datetime(951825600u + MAC_EPOCH_OFFSET)) == "2000-02-29 12:00:00");
        CHECK(test::dos_string(mac_to_dos_datetime(315532800u + MAC_EPOCH_OFFSET)) == "1980-01-01 00:00:00");
        CHECK(test::dos_string(mac_to_dos_datetime(0xFFFFFFFFu)) == "2040-02-06 06:28:14");
        CHECK(test::dos_string(mac_to_dos_datetime(315532799u + MAC_EPOCH_OFFSET)) == "1980-01-01 00:00:00");
        CHECK(test::dos_string(mac_to_dos_datetime(0)) == "1980-01-01 00:00:00");
    }
}

TEST_CASE("Unix to DOS conversion keeps each thread's result its own") {
    using crate::detail::unix_to_dos_datetime;
    test::scoped_time_zone zone("UTC0");
    // Every field differs between the threads' times, so a result buffer shared by the
    // threads would show up as a mixed stamp.
    constexpr int THREADS = 4;
    constexpr crate::i64 STEP = 86400 * 400 + 3600 * 5 + 60 * 7 + 6;
    crate::dos_date_time expected[THREADS];
    for (int k = 0; k < THREADS; ++k) expected[k] = unix_to_dos_datetime(1262304000 + k * STEP);
    std::atomic<int> mixed{0};
    std::vector<std::thread> threads;
    for (int k = 0; k < THREADS; ++k) {
        threads.emplace_back([k, &expected, &mixed] {
            for (int i = 0; i < 50000; ++i) {
                const auto stamp = unix_to_dos_datetime(1262304000 + k * STEP);
                if (stamp.date != expected[k].date || stamp.time != expected[k].time) ++mixed;
            }
        });
    }
    for (auto& thread : threads) thread.join();
    CHECK(mixed.load() == 0);
}

TEST_CASE("DOS attribute words map their read-only, hidden, system and archive bits") {
    using crate::detail::dos_attributes;
    CHECK(::test::attribute_string(dos_attributes(0x01)) == "readonly");
    CHECK(::test::attribute_string(dos_attributes(0x02)) == "hidden");
    CHECK(::test::attribute_string(dos_attributes(0x04)) == "system");
    CHECK(::test::attribute_string(dos_attributes(0x20)) == "archive");
    CHECK(::test::attribute_string(dos_attributes(0x27)) == "readonly hidden system archive");
    // Volume label, directory and every bit above the DOS ones map to no attribute.
    CHECK(::test::attribute_string(dos_attributes(0xFFFFFFD8)).empty());
}

TEST_CASE("Times before 1980 and after 2107 list as the first and last DOS stamps") {
    using crate::detail::to_dos_datetime;
    using crate::detail::unix_to_dos_datetime;
    using crate::detail::mac_to_dos_datetime;
    using crate::detail::MAC_EPOCH_OFFSET;
    CHECK(test::dos_string(to_dos_datetime(1979, 12, 31, 23, 59, 59)) == "1980-01-01 00:00:00");
    CHECK(test::dos_string(to_dos_datetime(1975, 7, 4, 12, 0, 0)) == "1980-01-01 00:00:00");
    CHECK(test::dos_string(to_dos_datetime(1980, 1, 1, 0, 0, 1)) == "1980-01-01 00:00:00");
    CHECK(test::dos_string(to_dos_datetime(2107, 12, 31, 23, 59, 59)) == "2107-12-31 23:59:58");
    CHECK(test::dos_string(to_dos_datetime(2108, 1, 1, 0, 0, 0)) == "2107-12-31 23:59:58");
    {
        test::scoped_time_zone zone("UTC0");
        CHECK(test::dos_string(unix_to_dos_datetime(315532799)) == "1980-01-01 00:00:00"); // 1979-12-31 23:59:59
        CHECK(test::dos_string(unix_to_dos_datetime(173707200)) == "1980-01-01 00:00:00"); // 1975-07-04 12:00
        CHECK(test::dos_string(unix_to_dos_datetime(4354819199)) == "2107-12-31 23:59:58");
        CHECK(test::dos_string(unix_to_dos_datetime(4354819200)) == "2107-12-31 23:59:58"); // 2108-01-01
    }
    {
        // Local midnight on 1980-01-01 is 1979-12-31 15:00 UTC, still a DOS time there.
        test::scoped_time_zone zone("JST-9");
        CHECK(test::dos_string(unix_to_dos_datetime(315500399)) == "1980-01-01 00:00:00");
        CHECK(test::dos_string(unix_to_dos_datetime(315500402)) == "1980-01-01 00:00:02");
        CHECK(test::dos_string(unix_to_dos_datetime(315532799)) == "1980-01-01 08:59:58");
    }
    // Mac times agree with Unix times on the same range.
    CHECK(test::dos_string(mac_to_dos_datetime(MAC_EPOCH_OFFSET + 315532799u)) == "1980-01-01 00:00:00");
    CHECK(test::dos_string(mac_to_dos_datetime(MAC_EPOCH_OFFSET + 173707200u)) == "1980-01-01 00:00:00");
}

TEST_CASE("Unix to DOS conversion follows a TZ change made without tzset") {
    using crate::detail::unix_to_dos_datetime;
    test::scoped_time_zone zone("UTC0");
    CHECK(test::dos_string(unix_to_dos_datetime(1262304000)) == "2010-01-01 00:00:00");
    test::set_time_zone_variable("JST-9");
    CHECK(test::dos_string(unix_to_dos_datetime(1262304000)) == "2010-01-01 09:00:00");
    test::set_time_zone_variable("EST5EDT");
    CHECK(test::dos_string(unix_to_dos_datetime(1262304000)) == "2009-12-31 19:00:00");
}

TEST_CASE("Unix times beyond what localtime converts list as the first or last DOS stamp") {
    using crate::detail::unix_to_dos_datetime;
    using limits = std::numeric_limits<crate::i64>;
    for (const char* name : {"UTC0", "JST-9", "EST5EDT"}) {
        CAPTURE(std::string(name));
        test::scoped_time_zone zone(name);
        // glibc's localtime fails from about 6.8e16 s, where the year overflows an int;
        // just below that, tm_year + 1900 would overflow.
        CHECK(test::dos_string(unix_to_dos_datetime(67767976233532799)) == "2107-12-31 23:59:58");
        CHECK(test::dos_string(unix_to_dos_datetime(100000000000000000)) == "2107-12-31 23:59:58");
        CHECK(test::dos_string(unix_to_dos_datetime(limits::max())) == "2107-12-31 23:59:58");
        CHECK(test::dos_string(unix_to_dos_datetime(-100000000000000000)) == "1980-01-01 00:00:00");
        CHECK(test::dos_string(unix_to_dos_datetime(limits::min())) == "1980-01-01 00:00:00");
    }
}

// Generic code may rely on ArchiveLike, so every reader must keep modeling it.
static_assert(crate::ArchiveLike<crate::ace_archive>);
static_assert(crate::ArchiveLike<crate::arc_archive>);
static_assert(crate::ArchiveLike<crate::arj_archive>);
static_assert(crate::ArchiveLike<crate::cab_archive>);
static_assert(crate::ArchiveLike<crate::chm_archive>);
static_assert(crate::ArchiveLike<crate::floppy_image>);
static_assert(crate::ArchiveLike<crate::ha_archive>);
static_assert(crate::ArchiveLike<crate::hyp_archive>);
static_assert(crate::ArchiveLike<crate::lha_archive>);
static_assert(crate::ArchiveLike<crate::rar_archive>);
static_assert(crate::ArchiveLike<crate::stuffit_archive>);
static_assert(crate::ArchiveLike<crate::zip_archive>);
static_assert(crate::ArchiveLike<crate::zoo_archive>);
#ifdef CRATE_WITH_LIBARCHIVE
static_assert(crate::ArchiveLike<crate::libarchive_archive>);
#endif
// The base class has no open(), so the concept is not satisfied by inheritance alone.
static_assert(!crate::ArchiveLike<crate::archive>);

// Deprecated helpers stay available, with their behavior, until they are removed.
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(push)
#pragma warning(disable : 4996)
#else
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#endif
TEST_CASE("Deprecated byte, arithmetic and factory helpers keep working") {
    static_assert(std::is_same_v<crate::decompressor_factory,
                                 std::unique_ptr<crate::decompressor> (*)()>);
    constexpr crate::u8 bytes[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    static_assert(crate::read_u64_le(bytes) == 0x0807060504030201ull);
    static_assert(crate::read_u64_be(bytes) == 0x0102030405060708ull);
    static_assert(crate::safe_add<crate::u32>(1, 2) == 3u);
    static_assert(!crate::safe_add<crate::u32>(0xFFFFFFFFu, 1));
    static_assert(crate::safe_mul<crate::u32>(0x10000u, 0xFFFFu) == 0xFFFF0000u);
    static_assert(!crate::safe_mul<crate::u32>(0x10000u, 0x10000u));
    const crate::u8 text[] = {'a', 'b', 0, 'c'};
    CHECK(crate::safe_string(text, 0, 4) == "ab");
    CHECK(crate::safe_string(text, 3, 4) == "c");
    CHECK(crate::safe_string(text, 4, 4).empty());
}
#if defined(_MSC_VER) && !defined(__clang__)
#pragma warning(pop)
#else
#pragma GCC diagnostic pop
#endif

#if defined(__linux__)
#include <crate/core/system.hh>
#include <cstring>
#include <string>
#include <dlfcn.h>
#include <elf.h>
#include <link.h>

namespace {
    struct loaded_objects {
        std::vector<std::string> names;
    };

    int collect_object(dl_phdr_info* info, size_t, void* data) {
        static_cast<loaded_objects*>(data)->names.emplace_back(info->dlpi_name ? info->dlpi_name : "");
        return 0;
    }

    struct elf_symbol {
        std::string name;
        unsigned char binding;
        unsigned char visibility;
        bool defined;
    };

    std::vector<char> read_whole_file(const std::string& path) {
        std::ifstream in(path, std::ios::binary);
        return {std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>()};
    }

    // The global symbols, defined and undefined, of the ELF file in `file`'s symbol tables of
    // type `table_type`: SHT_DYNSYM for what a shared library exports and imports (what nm -D
    // lists), SHT_SYMTAB for an object file.
    std::vector<elf_symbol> elf_symbols(std::string_view file, unsigned table_type) {
        const auto fits = [&](size_t offset, size_t size) {
            return offset <= file.size() && size <= file.size() - offset;
        };
        std::vector<elf_symbol> symbols;
        ElfW(Ehdr) header{};
        if (!fits(0, sizeof header)) return symbols;
        std::memcpy(&header, file.data(), sizeof header);
        if (std::memcmp(header.e_ident, ELFMAG, SELFMAG) != 0 || header.e_shentsize != sizeof(ElfW(Shdr))) {
            return symbols;
        }
        const auto section = [&](size_t index) {
            ElfW(Shdr) s{};
            const size_t offset = header.e_shoff + index * sizeof s;
            if (index < header.e_shnum && fits(offset, sizeof s)) std::memcpy(&s, file.data() + offset, sizeof s);
            return s;
        };
        for (size_t i = 0; i < header.e_shnum; ++i) {
            const auto table = section(i);
            if (table.sh_type != table_type || table.sh_entsize != sizeof(ElfW(Sym)) || !fits(table.sh_offset, table.sh_size)) {
                continue;
            }
            const auto strings = section(table.sh_link);
            if (!fits(strings.sh_offset, strings.sh_size)) continue;
            for (size_t offset = 0; offset + sizeof(ElfW(Sym)) <= table.sh_size; offset += sizeof(ElfW(Sym))) {
                ElfW(Sym) symbol{};
                std::memcpy(&symbol, file.data() + table.sh_offset + offset, sizeof symbol);
                const auto binding = static_cast<unsigned char>(ELF64_ST_BIND(symbol.st_info));
                if (binding == STB_LOCAL || symbol.st_name == 0 || symbol.st_name >= strings.sh_size) continue;
                const char* name = file.data() + strings.sh_offset + symbol.st_name;
                symbols.push_back({std::string(name, strnlen(name, strings.sh_size - symbol.st_name)), binding,
                                   static_cast<unsigned char>(ELF64_ST_VISIBILITY(symbol.st_other)),
                                   symbol.st_shndx != SHN_UNDEF});
            }
        }
        return symbols;
    }

    // The members of a Unix ar archive (a static library), its symbol and name tables left out.
    std::vector<std::string_view> archive_members(std::string_view file) {
        std::vector<std::string_view> members;
        constexpr std::string_view magic = "!<arch>\n";
        if (!file.starts_with(magic)) return members;
        size_t offset = magic.size();
        while (file.size() - offset >= 60) {
            const std::string_view header = file.substr(offset, 60);
            if (header.substr(58, 2) != "`\n") break;
            size_t size = 0;
            for (const char c : header.substr(48, 10)) {
                if (c < '0' || c > '9') break;
                size = size * 10 + static_cast<size_t>(c - '0');
            }
            offset += 60;
            if (size > file.size() - offset) break;
            const std::string_view name = header.substr(0, 16);
            if (!name.starts_with("/ ") && !name.starts_with("// ") && !name.starts_with("/SYM64/")) {
                members.push_back(file.substr(offset, size));
            }
            offset += size + (size & 1);
            if (offset > file.size()) break;
        }
        return members;
    }

    std::vector<std::string> split_paths(std::string_view list) {
        std::vector<std::string> paths;
        while (!list.empty()) {
            const size_t bar = list.find('|');
            paths.emplace_back(list.substr(0, bar));
            list = bar == std::string_view::npos ? std::string_view() : list.substr(bar + 1);
        }
        return paths;
    }
}

TEST_CASE("A shared Crate exports only its own symbols and loads no codec library") {
    Dl_info library{};
    Dl_info program{};
    REQUIRE(dladdr(reinterpret_cast<void*>(&crate::read_stream), &library) != 0);
    REQUIRE(dladdr(reinterpret_cast<void*>(&collect_object), &program) != 0);
    REQUIRE(library.dli_fname != nullptr);
    if (program.dli_fname && std::string_view(library.dli_fname) == program.dli_fname) {
        MESSAGE("Crate is linked statically into the tests");
        return;
    }

    // The bundled codecs are inside the library: no codec library is loaded with it, and
    // none of their functions is visible to the process.
    loaded_objects objects;
    dl_iterate_phdr(collect_object, &objects);
    for (const auto& name : objects.names) {
        INFO("loaded: " << name);
        for (const char* codec : {"libarchive.so", "libzstd.so", "liblzma.so", "libbrotlidec.so", "libbrotlicommon.so", "libbz2.so"}) {
            CHECK(name.find(codec) == std::string::npos);
        }
    }
    for (const char* function : {"archive_read_new", "archive_version_details", "ZSTD_decompressStream", "ZSTD_versionNumber",
                                 "lzma_code", "lzma_version_string", "BrotliDecoderDecompressStream", "BrotliDecoderVersion",
                                 "BZ2_bzDecompress", "BZ2_bzlibVersion"}) {
        INFO("function: " << std::string(function));
        CHECK(dlsym(RTLD_DEFAULT, function) == nullptr);
    }

    // Every symbol the library exports is C++: the codecs' C functions stay inside. The
    // strong ones are in namespace crate; the weak ones are inline and template code
    // Crate's own sources instantiate. Nor does the library look for a codec symbol
    // elsewhere in the process, such as zstd's tracing hooks.
    const auto library_file = read_whole_file(library.dli_fname);
    const auto symbols = elf_symbols(std::string_view(library_file.data(), library_file.size()), SHT_DYNSYM);
    INFO("library: " << std::string(library.dli_fname));
    size_t defined = 0;
    std::vector<std::string> foreign;
    std::vector<std::string> wanted;
    for (const auto& symbol : symbols) {
        if (!symbol.defined) {
            for (const char* prefix : {"archive_", "ZSTD_", "ZDICT_", "lzma_", "Brotli", "BZ2_"}) {
                if (symbol.name.starts_with(prefix)) wanted.push_back(symbol.name);
            }
            continue;
        }
        ++defined;
        // AddressSanitizer adds an indicator, __odr_asan.<symbol>, for each global it
        // instruments; it belongs to that global.
        std::string_view name = symbol.name;
        if (name.starts_with("__odr_asan.")) name.remove_prefix(std::string_view("__odr_asan.").size());
        const bool cxx = name.starts_with("_Z");
        if (!cxx || (symbol.binding == STB_GLOBAL && name.find("5crate") == std::string_view::npos)) {
            foreign.push_back(symbol.name);
        }
    }
    CHECK(defined > 100);
    std::string listed;
    for (size_t i = 0; i < foreign.size() && i < 12; ++i) listed += " " + foreign[i];
    INFO("not Crate's (" << foreign.size() << "):" << listed);
    CHECK(foreign.empty());
    std::string looked_for;
    for (const auto& name : wanted) looked_for += " " + name;
    INFO("codec symbols it needs from elsewhere:" << looked_for);
    CHECK(wanted.empty());
}

// Hidden visibility is what keeps the codecs' symbols to Crate where no linker option does
// (Apple's linker before CMake 3.24, a static Crate linked into another shared library), so
// every object of the static codec libraries must define its global symbols hidden.
TEST_CASE("The static codec libraries Crate links define no symbol of default visibility") {
    const auto archives = split_paths(CRATE_TEST_CODEC_ARCHIVES);
    if (archives.empty()) {
        MESSAGE("this build links no codec library");
        return;
    }
    for (const auto& path : archives) {
        INFO("archive: " << path);
        const auto file = read_whole_file(path);
        size_t objects = 0;
        size_t defined = 0;
        std::vector<std::string> visible;
        for (const auto member : archive_members(std::string_view(file.data(), file.size()))) {
            if (!member.starts_with(ELFMAG)) continue;
            ++objects;
            for (const auto& symbol : elf_symbols(member, SHT_SYMTAB)) {
                if (!symbol.defined) continue;
                ++defined;
                if (symbol.visibility == STV_DEFAULT) visible.push_back(symbol.name);
            }
        }
        CHECK(objects > 0);
        CHECK(defined > 0);
        std::string listed;
        for (size_t i = 0; i < visible.size() && i < 12; ++i) listed += " " + visible[i];
        INFO("of default visibility (" << visible.size() << "):" << listed);
        CHECK(visible.empty());
    }
}
#endif
