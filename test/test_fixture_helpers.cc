#include "md5_update.hh"
#include "member_check.hh"
#include "fixture_io.hh"
#include "temp_directory.hh"
#include <doctest/doctest.h>
#include <crate/formats/ace.hh>
#include <crate/formats/arc.hh>
#include <crate/test_config.hh>
#include <fstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

using namespace crate;

namespace {

// Lists the given entries and extracts each as its name's bytes, or fails for one name.
class fake_archive final : public archive {
public:
    using archive::extract;
    explicit fake_archive(std::vector<std::string> names, std::string failing = {}) : failing_(std::move(failing)) {
        for (auto& name : names) {
            file_entry entry;
            entry.name = std::move(name);
            entry.uncompressed_size = entry.name.size();
            entries_.push_back(std::move(entry));
        }
    }
    [[nodiscard]] const std::vector<file_entry>& files() const override { return entries_; }
    [[nodiscard]] result_t<byte_vector> extract(const file_entry& entry) override {
        if (entry.name == failing_) return crate::make_unexpected(error{error_code::InvalidChecksum, "CRC mismatch"});
        return byte_vector(entry.name.begin(), entry.name.end());
    }

private:
    std::vector<file_entry> entries_;
    std::string failing_;
};

byte_vector bytes(std::string_view text) { return byte_vector(text.begin(), text.end()); }

// The diagnostic prefix for an extraction that fails with InvalidChecksum.
std::string checksum_failure(std::string_view label) {
    return std::string(label) + "extraction failed with error code " +
           std::to_string(static_cast<int>(error_code::InvalidChecksum));
}

} // namespace

TEST_SUITE("MemberCheck") {
    TEST_CASE("Required-member problems name the archive and the member") {
        fake_archive archive({"one", "two", "two", "bad"}, "bad");
        CHECK(::test::member_mismatch(archive, "fake.arc", "one", bytes("one")).empty());
        CHECK(::test::member_mismatch(archive, "fake.arc", "three", bytes("three")) ==
              "fake.arc member three: not found among 4 entries");
        CHECK(::test::member_mismatch(archive, "fake.arc", "two", bytes("two")) ==
              "fake.arc member two: named 2 times among 4 entries");
        CHECK(::test::member_mismatch(archive, "fake.arc", "bad", bytes("bad")) ==
              checksum_failure("fake.arc member bad: ") + ": CRC mismatch");
        CHECK(::test::member_mismatch(archive, "fake.arc", "one", bytes("ones")) ==
              "fake.arc member one: extracted 3 bytes, expected 4");
        CHECK(::test::member_mismatch(archive, "fake.arc", "one", bytes("onE")) ==
              "fake.arc member one: bytes differ from offset 2");

        const auto found = ::test::extract_member(archive, "fake.arc", "one");
        REQUIRE(found.ok());
        CHECK(found.label == "fake.arc member one: ");
        CHECK(found.entry == &archive.files()[0]);
        CHECK(found.data == bytes("one"));
        // The same comparison on bytes already extracted.
        CHECK(::test::member_mismatch(found, bytes("one")).empty());
        CHECK(::test::member_mismatch(found, bytes("on")) == "fake.arc member one: extracted 3 bytes, expected 2");
        CHECK_MEMBER_MATCHES(found, bytes("one"));
        CHECK_MEMBER_MATCHES(archive, "fake.arc", "one", bytes("one"));

        const auto failed = ::test::extract_member(archive, "fake.arc", "bad");
        CHECK_FALSE(failed.ok());
        CHECK(failed.entry == &archive.files()[3]);
        CHECK(::test::member_mismatch(failed, bytes("bad")) == failed.problem);
    }

    TEST_CASE("Required-member checks fail on real fixtures for each kind of problem") {
        auto license = ::test::read_file(::test::testdata_dir() / "LICENSE");
        REQUIRE(license.size() == 11357);
        auto ace = ace_archive::open(::test::testdata_dir() / "ace" / "license1.ace");
        REQUIRE(ace.has_value());
        CHECK(::test::member_mismatch(**ace, "license1.ace", "LICENSE", license).empty());
        CHECK(::test::member_mismatch(**ace, "license1.ace", "license", license) ==
              "license1.ace member license: not found among 1 entries");
        auto wrong = license;
        wrong[5000] = static_cast<u8>(wrong[5000] ^ 1u);
        CHECK(::test::member_mismatch(**ace, "license1.ace", "LICENSE", wrong) ==
              "license1.ace member LICENSE: bytes differ from offset 5000");
        wrong.pop_back();
        CHECK(::test::member_mismatch(**ace, "license1.ace", "LICENSE", wrong) ==
              "license1.ace member LICENSE: extracted 11357 bytes, expected 11356");

        auto arc = arc_archive::open(::test::arc_dir() / "wrongcrc16.arc");
        REQUIRE(arc.has_value());
        const auto problem = ::test::member_mismatch(**arc, "wrongcrc16.arc", "LICENSE", license);
        CHECK(problem.rfind(checksum_failure("wrongcrc16.arc member LICENSE: "), 0) == 0);
    }
}

TEST_SUITE("FixtureIo") {
    TEST_CASE("read_file names missing and unreadable fixtures and loads empty ones") {
        ::test::temp_directory dir;
        const auto missing = dir.path / "missing.bin";
        CHECK_THROWS_WITH_AS((void)::test::read_file(missing), ("Cannot open test fixture " + missing.string()).c_str(),
                             std::runtime_error);
        CHECK_THROWS_WITH_AS((void)::test::read_file(dir.path),
                             ("Test fixture is not a regular file: " + dir.path.string()).c_str(), std::runtime_error);

        const auto empty = dir.path / "empty.bin";
        std::ofstream(empty, std::ios::binary).close();
        CHECK(::test::read_file(empty).empty());

        const auto locked = dir.path / "locked.bin";
        std::ofstream(locked, std::ios::binary) << "data";
        std::filesystem::permissions(locked, std::filesystem::perms::none);
        if (std::ifstream(locked, std::ios::binary).is_open()) {
            MESSAGE("permissions are not enforced for this user; the unreadable-file check is skipped");
        } else {
            CHECK_THROWS_WITH_AS((void)::test::read_file(locked), ("Cannot open test fixture " + locked.string()).c_str(),
                                 std::runtime_error);
        }
        std::filesystem::permissions(locked, std::filesystem::perms::owner_all);
    }
}


TEST_CASE("Fixture MD5 handles empty, split and unaligned input") {
    CHECK(md5_hex("", 0) == "d41d8cd98f00b204e9800998ecf8427e");
    CHECK(md5_hex("a", 1) == "0cc175b9c0f1b6a831c399e269772661");
    CHECK(md5_hex("abc", 3) == "900150983cd24fb0d6963f7d28e17f72");
    CHECK(md5_hex("message digest", 14) == "f96b697d7cb7938d525a2f31aaf161d0");
    CHECK(md5_hex("123456789", 9) == "25f9e794323b453885f5181f1b624d0b");

    byte_vector bytes(129, 'a');
    const auto unaligned = byte_span(bytes).subspan(1);
    MD5_CTX ctx;
    MD5_Init(&ctx);
    md5_update(ctx, unaligned.data(), 7);
    md5_update(ctx, unaligned.data() + 7, unaligned.size() - 7);
    CHECK(md5_finish_hex(ctx) == md5_hex(unaligned));
    CHECK(md5_hex(unaligned) == "e510683b3f5ffe4093d021808bc6ff70");
}
