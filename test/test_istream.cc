#include "temp_directory.hh"
#include "binary_fixture.hh"
#include "fixture_io.hh"
#include "held_syscalls.hh"
#include "check_error.hh"
#ifdef CRATE_WITH_BROTLI
#include <crate/compression/brotli.hh>
#endif
#ifdef CRATE_WITH_BZIP2
#include <crate/compression/bzip2.hh>
#endif
#ifdef CRATE_WITH_XZ
#include <crate/compression/xz.hh>
#endif
#ifdef CRATE_WITH_ZSTD
#include <crate/compression/zstd.hh>
#endif
#include <doctest/doctest.h>
#include <crate/test_config.hh>
#include <crate/core/system.hh>
#include <crate/compression/streams.hh>
#include <crate/core/decompressing_stream.hh>
#include <crate/compression/inflate.hh>
#include <crate/compression/diet.hh>
#include <crate/compression/ha.hh>
#include <crate/compression/rnc.hh>
#include <crate/compression/kwaj.hh>
#include <crate/compression/szdd.hh>
#include <crate/compression/mszip.hh>
#include <crate/compression/ace_lz.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/explode.hh>
#include <crate/compression/lzh.hh>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <crate/core/crc.hh>
#include <crate/formats/zip.hh>
#include <crate/formats/arj.hh>
#include <crate/formats/arc.hh>
#include <crate/formats/cab.hh>
#include <crate/formats/lha.hh>
#include <crate/formats/ha.hh>
#include <crate/formats/hyp.hh>
#include <crate/formats/zoo.hh>
#include <crate/formats/rar.hh>
#include <crate/formats/ace.hh>
#include <crate/formats/chm.hh>
#include <crate/formats/floppy.hh>
#include <crate/formats/stuffit.hh>
#ifdef CRATE_WITH_LIBARCHIVE
#include <crate/formats/libarchive_archive.hh>
#endif
#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <functional>
#include <future>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <fstream>
#include <limits>
#include <type_traits>
#include <utility>
#include <optional>
#include <random>
#include <thread>
#if __has_include(<sys/mman.h>)
#include <sys/mman.h>
#endif
#if !defined(_WIN32) && __has_include(<sys/stat.h>) && __has_include(<fcntl.h>) && __has_include(<unistd.h>)
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#define CRATE_TEST_HAS_MKFIFO 1
#if defined(__linux__)
#include <cstddef>
#include <mutex>
#include <sched.h>
#include <sys/mount.h>
#if __has_include(<linux/seccomp.h>) && __has_include(<linux/filter.h>)
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#endif
#endif
#endif

using namespace crate;

namespace {
    const auto TESTDATA_DIR = test::testdata_dir();
    const auto ZIP_DIR = test::zip_dir();
    const auto ARJ_DIR = test::arj_dir();
    const auto ARC_DIR = test::arc_dir();
    const auto CAB_DIR = test::cab_dir();
    const auto LHA_DIR = test::lha_dir();
    const auto HA_DIR = test::ha_dir();
    const auto HYP_DIR = test::hyp_dir();
    const auto ZOO_DIR = test::zoo_dir();
    const auto RAR_DIR = test::rar_dir();
    const auto ACE_DIR = test::ace_dir();
    const auto CHM_DIR = test::chm_dir();
    const auto FLOPPY_DIR = test::floppy_dir();
    const auto STUFFIT_DIR = test::stuffit_dir();
    const auto GZ_DIR = test::testdata_dir() / "gz";
    const auto BZ2_DIR = test::bzip2_dir();
    const auto XZ_DIR = test::xz_dir();
    const auto ZSTD_DIR = test::zstd_dir();
    const auto BROTLI_DIR = test::brotli_dir();
    const auto LICENSE_FILE = test::testdata_dir() / "LICENSE";

    // Helper: read all bytes from an istream into a string
    std::string read_all(std::istream& is) {
        return std::string((std::istreambuf_iterator<char>(is)),
                          std::istreambuf_iterator<char>());
    }

    // Helper: verify extract_stream matches extract for every file in an archive.
    // Requires at least one file to actually be verified (no vacuous passes).
    void verify_extract_stream(crate::archive& ar, const char* label) {
        size_t checked = 0;
        for (const auto& entry : ar.files()) {
            if (entry.is_directory) continue;

            auto content = ar.extract(entry);
            REQUIRE_MESSAGE(content.has_value(), label << ": extract failed for " << entry.name);

            auto stream = ar.extract_stream(entry);
            REQUIRE_MESSAGE(stream.has_value(),
                label << ": extract_stream failed for " << entry.name);

            std::string from_extract(content->begin(), content->end());
            std::string from_stream = read_all(**stream);
            CHECK_MESSAGE(from_extract == from_stream,
                label << ": mismatch for " << entry.name
                      << " (extract=" << from_extract.size()
                      << " stream=" << from_stream.size() << ")");
            ++checked;
        }
        REQUIRE_MESSAGE(checked > 0, label << ": no files were verified — test is vacuous");
    }

    template<typename ArchiveT>
    void verify_open_modes(const std::filesystem::path& path, const char* label) {
        INFO(label);
        auto from_path = ArchiveT::open(path);
        REQUIRE(from_path.has_value());
        auto bytes = ::test::read_file(path);
        auto from_span = ArchiveT::open(byte_span(bytes));
        REQUIRE(from_span.has_value());
        std::fill(bytes.begin(), bytes.end(), 0);

        std::ifstream file(path, std::ios::binary);
        auto from_stream = ArchiveT::open(file);
        REQUIRE(from_stream.has_value());
#ifdef CRATE_WITH_LIBARCHIVE
        // libarchive callbacks seek on the caller's live stream.
        if constexpr (!std::is_same_v<ArchiveT, libarchive_archive>)
#endif
        {
            file.close();
        }

        const auto& expected = (*from_path)->files();
        REQUIRE_FALSE(expected.empty());
        for (auto* candidate : {from_span->get(), from_stream->get()}) {
            REQUIRE(candidate->files().size() == expected.size());
            for (size_t i = 0; i < expected.size(); ++i) {
                const auto& file_entry = candidate->files()[i];
                CAPTURE(file_entry.name);
                CHECK(file_entry.name == expected[i].name);
                CHECK(file_entry.is_directory == expected[i].is_directory);
                CHECK(file_entry.is_encrypted == expected[i].is_encrypted);
                CHECK(file_entry.compressed_size == expected[i].compressed_size);
                CHECK(file_entry.uncompressed_size == expected[i].uncompressed_size);
                if (file_entry.is_directory) continue;
                auto content = (*from_path)->extract(expected[i]);
                REQUIRE(content.has_value());
                auto actual = candidate->extract(file_entry);
                REQUIRE(actual.has_value());
                CHECK(*actual == *content);
            }
        }
        auto missing = ArchiveT::open(path / "missing");
        ::test::check_error(missing, error_code::FileNotFound);
    }

    // A streambuf that is non-seekable (returns -1 for tellg).
    // Wraps a string and only supports sequential reading.
    class non_seekable_streambuf : public std::streambuf {
    public:
        explicit non_seekable_streambuf(const std::string& data)
            : data_(data), pos_(0) {}

    protected:
        int_type underflow() override {
            if (pos_ >= data_.size()) return traits_type::eof();
            return traits_type::to_int_type(data_[pos_]);
        }

        int_type uflow() override {
            if (pos_ >= data_.size()) return traits_type::eof();
            return traits_type::to_int_type(data_[pos_++]);
        }

        std::streamsize showmanyc() override {
            return static_cast<std::streamsize>(data_.size() - pos_);
        }

        // Explicitly disable seeking
        pos_type seekoff(off_type, std::ios_base::seekdir,
                         std::ios_base::openmode) override {
            return pos_type(off_type(-1));
        }
        pos_type seekpos(pos_type, std::ios_base::openmode) override {
            return pos_type(off_type(-1));
        }

    private:
        std::string data_;
        size_t pos_;
    };

    // A streambuf that simulates a read error after N bytes.
    // After producing N bytes, throws std::ios_base::failure which causes
    // the owning istream to set badbit.
    class error_after_n_streambuf : public std::streambuf {
    public:
        explicit error_after_n_streambuf(size_t n)
            : limit_(n), produced_(0) {}

    protected:
        int_type underflow() override {
            if (produced_ >= limit_) {
                throw std::ios_base::failure("simulated read error");
            }
            ch_ = 'X';
            setg(&ch_, &ch_, &ch_ + 1);
            return traits_type::to_int_type(ch_);
        }

        int_type uflow() override {
            if (produced_ >= limit_) {
                throw std::ios_base::failure("simulated read error");
            }
            ch_ = 'X';
            ++produced_;
            setg(&ch_, &ch_ + 1, &ch_ + 1);
            return traits_type::to_int_type(ch_);
        }

    private:
        size_t limit_;
        size_t produced_;
        char ch_;
    };
}

// ============================================================================
// read_stream
// ============================================================================

TEST_SUITE("read_stream") {
    TEST_CASE("Read from string stream") {
        std::istringstream ss("Hello, World!");
        auto result = read_stream(ss);
        REQUIRE(result.has_value());
        std::string text(result->begin(), result->end());
        CHECK(text == "Hello, World!");
    }

    TEST_CASE("Read empty stream") {
        std::istringstream ss("");
        auto result = read_stream(ss);
        REQUIRE(result.has_value());
        CHECK(result->empty());
    }

    TEST_CASE("Read from file stream") {
        auto path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(path));

        std::ifstream file(path, std::ios::binary);
        REQUIRE(file.good());

        auto result = read_stream(file);
        REQUIRE(result.has_value());
        CHECK(result->size() == std::filesystem::file_size(path));
    }

    TEST_CASE("Read from error stream returns ReadError") {
        // Produce 100 bytes then simulate I/O error via exception
        error_after_n_streambuf buf(100);
        std::istream is(&buf);

        auto result = read_stream(is);
        // The stream should have set badbit when the streambuf threw
        CHECK(is.bad());
        ::test::check_error(result, error_code::ReadError);
    }

    TEST_CASE("Read from non-seekable stream") {
        std::string data = "The quick brown fox jumps over the lazy dog";
        non_seekable_streambuf buf(data);
        std::istream is(&buf);

        // tellg should return -1 for non-seekable streams
        CHECK(is.tellg() == std::istream::pos_type(-1));

        auto result = read_stream(is);
        REQUIRE(result.has_value());
        std::string text(result->begin(), result->end());
        CHECK(text == data);
    }

    TEST_CASE("Read from non-seekable stream with large data") {
        // Create data larger than the 64KB internal buffer to exercise
        // multiple read iterations on the non-seekable path
        std::string data(100'000, 'A');
        for (size_t i = 0; i < data.size(); ++i)
            data[i] = static_cast<char>('A' + (i % 26));

        non_seekable_streambuf buf(data);
        std::istream is(&buf);

        auto result = read_stream(is);
        REQUIRE(result.has_value());
        CHECK(result->size() == data.size());
        std::string text(result->begin(), result->end());
        CHECK(text == data);
    }

    TEST_CASE("Read from stream at non-zero position") {
        auto path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(path));

        std::ifstream file(path, std::ios::binary);
        REQUIRE(file.good());

        auto full_size = std::filesystem::file_size(path);
        REQUIRE(full_size > 10);

        // Seek 10 bytes in, then read_stream should read only the remainder
        file.seekg(10);
        auto result = read_stream(file);
        REQUIRE(result.has_value());
        CHECK(result->size() == full_size - 10);
    }
}

// ============================================================================
// byte_vector_istream
// ============================================================================

TEST_SUITE("byte_vector_istream") {
    TEST_CASE("Read from byte_vector_istream") {
        byte_vector data = {'H', 'e', 'l', 'l', 'o'};
        byte_vector_istream stream(std::move(data));

        std::string text = read_all(stream);
        CHECK(text == "Hello");
    }

    TEST_CASE("Empty byte_vector_istream") {
        byte_vector_istream stream(byte_vector{});
        CHECK(stream.peek() == std::char_traits<char>::eof());
    }

    TEST_CASE("Seek in byte_vector_istream") {
        byte_vector data = {'A', 'B', 'C', 'D', 'E'};
        byte_vector_istream stream(std::move(data));

        char c;

        // Seek absolute
        stream.seekg(3);
        stream.get(c);
        CHECK(c == 'D');

        // Seek from current (+1 skips 'E', so from pos 4 + (-3) = 1)
        stream.seekg(-3, std::ios::cur);
        stream.get(c);
        CHECK(c == 'B');

        // Seek from end
        stream.seekg(-2, std::ios::end);
        stream.get(c);
        CHECK(c == 'D');

        // Seek to beginning
        stream.seekg(0);
        stream.get(c);
        CHECK(c == 'A');
    }
}

// ============================================================================
// open(istream) vs open(path) equivalence
// ============================================================================

TEST_SUITE("Archive open(istream) equivalence") {
    TEST_CASE("Owned input survives source closure across compression methods") {
        verify_open_modes<ace_archive>(ACE_DIR / "license1.ace", "ACE1");
        verify_open_modes<ace_archive>(ACE_DIR / "license2.ace", "ACE2");
        for (const auto* file : {"crunch.arc", "crunch2.arc", "squashed.arc"}) {
            verify_open_modes<arc_archive>(ARC_DIR / file, file);
        }
        verify_open_modes<arj_archive>(ARJ_DIR / "method1.arj", "ARJ1");
        verify_open_modes<cab_archive>(CAB_DIR / "mspack/mszip_lzx_qtm.cab", "CAB mixed");
        verify_open_modes<cab_archive>(CAB_DIR / "mspack/reserve_HFD.cab", "CAB reserve");
        verify_open_modes<zoo_archive>(ZOO_DIR / "default.zoo", "ZOO LZW");
        verify_open_modes<stuffit_archive>(STUFFIT_DIR / "testfile.stuffit45_dlx.mac9.sit", "StuffIt classic");
        verify_open_modes<stuffit_archive>(STUFFIT_DIR / "test_complex.sit", "StuffIt 5 folders");
    }

    TEST_CASE("A non-seekable ZIP is owned and empty archive errors agree") {
        auto bytes = ::test::read_file(ZIP_DIR / "stored.zip");
        auto from_stream = [&] {
            non_seekable_streambuf buf(std::string(bytes.begin(), bytes.end()));
            std::istream stream(&buf);
            return zip_archive::open(stream);
        }();
        REQUIRE(from_stream.has_value());
        REQUIRE_FALSE((*from_stream)->files().empty());
        CHECK((*from_stream)->extract((*from_stream)->files().front()).has_value());
        std::istringstream empty;
        auto stream_error = zip_archive::open(empty);
        auto span_error = zip_archive::open(byte_span{});
        REQUIRE_FALSE(span_error.has_value());
        ::test::check_error(stream_error, span_error.error().code());
    }

    TEST_CASE("Path, memory and stream listings and extracted bytes agree") {
        verify_open_modes<zip_archive>(ZIP_DIR / "stored.zip", "ZIP-stored");
        verify_open_modes<zip_archive>(ZIP_DIR / "deflated.zip", "ZIP-deflated");
        verify_open_modes<zip_archive>(ZIP_DIR / "multiple.zip", "ZIP-multiple");
        verify_open_modes<zip_archive>(ZIP_DIR / "with_empty.zip", "ZIP-empty");
        verify_open_modes<arj_archive>(ARJ_DIR / "stored.arj", "ARJ-stored");
        verify_open_modes<arc_archive>(ARC_DIR / "store.arc", "ARC-store");
        verify_open_modes<cab_archive>(CAB_DIR / "simple.cab", "CAB-simple");
        verify_open_modes<lha_archive>(LHA_DIR / "lha255e" / "lh5.lzh", "LHA-lh5");
        verify_open_modes<zoo_archive>(ZOO_DIR / "store.zoo", "ZOO-store");
        verify_open_modes<rar_archive>(RAR_DIR / "unrar_test_01.rar", "RAR-test01");
        verify_open_modes<ha_archive>(HA_DIR / "copy.ha", "HA-copy");
        verify_open_modes<hyp_archive>(HYP_DIR / "stored.hyp", "HYP-stored");
        verify_open_modes<chm_archive>(CHM_DIR / "main.chm", "CHM-main");
        verify_open_modes<stuffit_archive>(STUFFIT_DIR / "test_m0.sit", "StuffIt-m0");
        verify_open_modes<floppy_image>(FLOPPY_DIR / "Borland - Turbo Pascal v5.0 - Disk 1 of 3 - Install & Compiler.img", "Floppy-disk1");
#ifdef CRATE_WITH_LIBARCHIVE
        verify_open_modes<libarchive_archive>(ZIP_DIR / "stored.zip", "libarchive-zip");
#endif
    }
}

// ============================================================================
// open(istream) with stream at non-zero position
// ============================================================================

TEST_SUITE("Archive open(istream) non-zero offset") {
    TEST_CASE("open(istream) at non-zero position reads from current pos") {
        // Create a file that has a 16-byte garbage prefix before a valid zip
        auto zip_path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(zip_path));

        auto zip_data = ::test::read_file(zip_path);
        REQUIRE(!zip_data.empty());

        // Prepend 16 garbage bytes
        byte_vector combined(16, byte{0xAB});
        combined.insert(combined.end(), zip_data.begin(), zip_data.end());

        // Write to a temp file
        ::test::temp_directory tmp;
        const auto tmp_path = tmp.path / "test_offset.bin";
        {
            std::ofstream out(tmp_path, std::ios::binary);
            out.write(reinterpret_cast<const char*>(combined.data()),
                      static_cast<std::streamsize>(combined.size()));
        }

        // Close all readers before removing the file, as required on Windows.
        {
            // Open and seek past the prefix
            std::ifstream file(tmp_path, std::ios::binary);
            file.seekg(16);

            auto archive = zip_archive::open(file);
            REQUIRE(archive.has_value());
            auto& files = (*archive)->files();
            REQUIRE(files.size() == 1);
            CHECK(files[0].name == "hello.txt");

            auto content = (*archive)->extract(files[0]);
            REQUIRE(content.has_value());
            std::string text(content->begin(), content->end());
            CHECK(text == "Hello, World!\n");
        }

    }
}

// ============================================================================
// open(path) of what is not a regular file
// ============================================================================

namespace {
    struct open_outcome {
        std::string reader;
        bool opened = false;
        error_code code = error_code::Success;
        std::string message;
    };

    template<typename Result>
    open_outcome outcome_of(std::string reader, const Result& result) {
        open_outcome outcome;
        outcome.reader = std::move(reader);
        outcome.opened = result.has_value();
        if (!outcome.opened) {
            outcome.code = result.error().code();
            outcome.message = std::string(result.error().message());
        }
        return outcome;
    }

    // Every path-based open in the library, results only, so that it may run on another thread.
    std::vector<open_outcome> open_with_every_reader(const std::filesystem::path& path) {
        std::vector<open_outcome> all;
        all.push_back(outcome_of("file_input_stream", file_input_stream::open(path)));
        all.push_back(outcome_of("ACE", ace_archive::open(path)));
        all.push_back(outcome_of("ARC", arc_archive::open(path)));
        all.push_back(outcome_of("ARJ", arj_archive::open(path)));
        all.push_back(outcome_of("CAB", cab_archive::open(path)));
        all.push_back(outcome_of("CHM", chm_archive::open(path)));
        all.push_back(outcome_of("HA", ha_archive::open(path)));
        all.push_back(outcome_of("HYP", hyp_archive::open(path)));
        all.push_back(outcome_of("LHA", lha_archive::open(path)));
        all.push_back(outcome_of("RAR", rar_archive::open(path)));
        all.push_back(outcome_of("RAR volume set", rar_archive::open_multivolume(path)));
        all.push_back(outcome_of("ZIP", zip_archive::open(path)));
        all.push_back(outcome_of("ZOO", zoo_archive::open(path)));
        all.push_back(outcome_of("floppy", floppy_image::open(path)));
#ifdef CRATE_WITH_LIBARCHIVE
        all.push_back(outcome_of("libarchive", libarchive_archive::open(path)));
#endif
        return all;
    }

    // Each open failed as a path that names no readable file, with a message that names the
    // path and what it is.
    void check_refused(const std::vector<open_outcome>& all, const std::filesystem::path& path, const std::string& what) {
        for (const auto& outcome : all) {
            CAPTURE(outcome.reader);
            CAPTURE(outcome.message);
            CHECK_FALSE(outcome.opened);
            CHECK(outcome.code == error_code::FileNotFound);
            CHECK(outcome.message.find(what) != std::string::npos);
            CHECK(outcome.message.find(path.filename().string()) != std::string::npos);
        }
    }

#ifdef CRATE_TEST_HAS_MKFIFO
    // Runs work on another thread. If it still waits after ten seconds, an open blocked on
    // the FIFO: that fails the test, and the FIFO's other end is then opened until the work
    // returns, so that the suite goes on. A writer that opens and closes releases a blocked
    // reader; a reader releases a blocked writer and stays open, drained, so that what is
    // then written neither blocks nor raises SIGPIPE.
    template<class Work>
    auto without_blocking(const std::filesystem::path& fifo, Work work) {
        auto pending = std::async(std::launch::async, std::move(work));
        if (pending.wait_for(std::chrono::seconds(10)) != std::future_status::ready) {
            FAIL_CHECK("an open blocked on the FIFO " << fifo.string());
            const int reader = ::open(fifo.c_str(), O_RDONLY | O_NONBLOCK);
            std::array<char, 4096> sink{};
            while (pending.wait_for(std::chrono::milliseconds(10)) != std::future_status::ready) {
                const int writer = ::open(fifo.c_str(), O_WRONLY | O_NONBLOCK);
                if (writer >= 0) ::close(writer);
                while (reader >= 0 && ::read(reader, sink.data(), sink.size()) > 0) {
                }
            }
            if (reader >= 0) ::close(reader);
        }
        return pending.get();
    }

    // Makes a FIFO at path, or says why the check that needs it is skipped.
    bool make_fifo(const std::filesystem::path& path) {
        if (::mkfifo(path.c_str(), 0600) == 0) return true;
        MESSAGE("mkfifo is unavailable here (" << std::strerror(errno) << "); the FIFO check is skipped");
        return false;
    }
#endif
}

TEST_SUITE("Archive open(path) of what is not a regular file") {
    TEST_CASE("open(path) of a directory fails instead of reading it") {
        ::test::temp_directory scratch;
        check_refused(open_with_every_reader(scratch.path), scratch.path, "directory");
    }

#ifdef CRATE_TEST_HAS_MKFIFO
    TEST_CASE("open(path) of a FIFO fails at once instead of waiting for a writer") {
        ::test::temp_directory scratch;
        const auto fifo = scratch.path / "pipe.zip";
        if (!make_fifo(fifo)) return;
        check_refused(without_blocking(fifo, [&] { return open_with_every_reader(fifo); }), fifo, "FIFO");
    }
#endif

    TEST_CASE("open(path) of a device fails instead of reading it") {
        const std::filesystem::path device = "/dev/null";
        std::error_code ec;
        if (!std::filesystem::is_character_file(device, ec)) {
            MESSAGE("no character device at /dev/null; the check is skipped");
            return;
        }
        check_refused(open_with_every_reader(device), device, "device");
    }

    TEST_CASE("open(path) follows a link to an archive and names a link to nothing") {
        ::test::temp_directory scratch;
        const auto link = scratch.path / "link.zip";
        std::error_code ec;
        std::filesystem::create_symlink(ZIP_DIR / "stored.zip", link, ec);
        if (ec) {
            MESSAGE("symbolic links cannot be made here (" << ec.message() << "); the check is skipped");
            return;
        }
        auto archive = zip_archive::open(link);
        REQUIRE_MESSAGE(archive.has_value(), std::string(archive ? "" : archive.error().message()));
        REQUIRE((*archive)->files().size() == 1);
        CHECK((*archive)->files()[0].name == "hello.txt");

        const auto dangling = scratch.path / "dangling.zip";
        std::filesystem::create_symlink(scratch.path / "missing.zip", dangling);
        check_refused(open_with_every_reader(dangling), dangling, "symbolic link");
    }

    TEST_CASE("A RAR volume set ends at a next volume name that is a directory or a FIFO") {
        // rar3_split's one member continues through x.r00 into x.r01; the set loads the
        // regular volumes before the odd one and the member is then cut short.
        const std::vector<std::string> sources = {"rar3_split.rar", "rar3_split.r00", "rar3_split.r01"};
        const std::vector<std::string> names = {"x.rar", "x.r00", "x.r01"};
        auto check_set = [](const result_t<std::unique_ptr<rar_archive>>& archive, size_t volumes) {
            REQUIRE_MESSAGE(archive.has_value(), std::string(archive ? "" : archive.error().message()));
            CHECK((*archive)->volume_count() == volumes);
            const auto& files = (*archive)->files();
            REQUIRE(files.size() == 1);
            auto data = (*archive)->extract(files.front());
            ::test::check_error(data, error_code::TruncatedArchive);
        };
        for (const bool fifo : {true, false}) {
            for (size_t regular = 1; regular < names.size(); ++regular) {
                CAPTURE(fifo);
                CAPTURE(regular);
                ::test::temp_directory scratch;
                for (size_t i = 0; i < regular; ++i) {
                    std::filesystem::copy_file(RAR_DIR / "crypt" / sources[i], scratch.path / names[i]);
                }
                const auto odd = scratch.path / names[regular];
                const auto first = scratch.path / names[0];
                if (!fifo) {
                    std::filesystem::create_directory(odd);
                    check_set(rar_archive::open_multivolume(first), regular);
                    continue;
                }
#ifdef CRATE_TEST_HAS_MKFIFO
                if (!make_fifo(odd)) continue;
                check_set(without_blocking(odd, [&] { return rar_archive::open_multivolume(first); }), regular);
#endif
            }
        }
    }
}

namespace {
    // The first member that is a file at the top level, so that it can be named in a directory.
    const file_entry& top_level_file(const archive& ar) {
        for (const auto& entry : ar.files()) {
            if (!entry.is_directory && entry.name.find('/') == std::string::npos) return entry;
        }
        FAIL("no top-level file member");
        throw std::logic_error("unreachable");
    }

    void check_write_refused(const void_result_t& result, const std::filesystem::path& path, const std::string& what) {
        ::test::check_error(result, error_code::WriteError);
        const std::string message(result.error().message());
        CAPTURE(message);
        CHECK(message.find(what) != std::string::npos);
        CHECK(message.find(path.filename().string()) != std::string::npos);
    }

    std::unique_ptr<archive> open_any(const std::filesystem::path& path) {
        std::unique_ptr<archive> result;
        if (path.extension() == ".zip") result = zip_archive::open(path).value();
        if (path.extension() == ".rar") result = rar_archive::open(path).value();
        if (path.extension() == ".chm") result = chm_archive::open(path).value();
        REQUIRE(result);
        return result;
    }

    const std::vector<std::filesystem::path>& extraction_archives() {
        static const std::vector<std::filesystem::path> paths = {
            ZIP_DIR / "stored.zip", RAR_DIR / "unrar_test_01.rar", CHM_DIR / "main.chm"};
        return paths;
    }
}

TEST_SUITE("Extraction onto what is not a regular file") {
#ifdef CRATE_TEST_HAS_MKFIFO
    TEST_CASE("extract and extract_all onto a FIFO fail at once with WriteError") {
        for (const auto& path : extraction_archives()) {
            CAPTURE(path.filename().string());
            auto ar = open_any(path);
            const auto& entry = top_level_file(*ar);

            ::test::temp_directory scratch;
            const auto fifo = scratch.path / "member.out";
            if (!make_fifo(fifo)) return;
            check_write_refused(without_blocking(fifo, [&] { return ar->extract(entry, fifo); }), fifo, "FIFO");

            // extract_all into a directory that already holds a FIFO named like a member.
            const auto dir = scratch.path / "all";
            std::filesystem::create_directory(dir);
            const auto named = dir / entry.name;
            if (!make_fifo(named)) return;
            check_write_refused(without_blocking(named, [&] { return ar->extract_all(dir); }), named, "FIFO");
        }
    }
#endif

    TEST_CASE("Extraction refuses a directory or device destination and writes through a link to a file") {
        for (const auto& path : extraction_archives()) {
            CAPTURE(path.filename().string());
            auto ar = open_any(path);
            const auto& entry = top_level_file(*ar);
            const auto expected = ar->extract(entry).value();

            ::test::temp_directory scratch;
            const auto dir = scratch.path / "dir";
            std::filesystem::create_directory(dir);
            check_write_refused(ar->extract(entry, dir), dir, "directory");

            const std::filesystem::path device = "/dev/null";
            std::error_code ec;
            if (std::filesystem::is_character_file(device, ec)) {
                check_write_refused(ar->extract(entry, device), device, "device");
            }

            // A regular file is truncated and rewritten, also through a link to it.
            const auto file = scratch.path / "file.out";
            std::ofstream(file, std::ios::binary) << std::string(expected.size() + 100, 'x');
            REQUIRE(ar->extract(entry, file).has_value());
            CHECK(::test::read_file(file) == expected);
            const auto link = scratch.path / "link.out";
            std::filesystem::create_symlink(file, link, ec);
            if (!ec) {
                std::ofstream(file, std::ios::binary) << "stale";
                REQUIRE(ar->extract(entry, link).has_value());
                CHECK(::test::read_file(file) == expected);
            }
        }
    }

#if defined(CRATE_TEST_HAS_MKFIFO) && defined(F_SETLEASE)
    // The lease holder's break flag; set from its SIGIO handler.
    volatile sig_atomic_t lease_broken = 0;

    // Another process holds a lease of the given type on path until release() is called.
    // Without retake it ignores the break signal, so the lease lasts until it ends (or the
    // kernel's break time); with retake it lets go a millisecond after each break and takes
    // the lease again at once, as a hostile holder may.
    class lease_holder {
    public:
        lease_holder(const std::filesystem::path& path, int type, bool retake = false) {
            int ready[2];
            if (::pipe(ready) != 0) return;
            if (::pipe(hold_) != 0) {
                ::close(ready[0]);
                ::close(ready[1]);
                hold_[0] = hold_[1] = -1;
                return;
            }
            const std::string name = path.string();
            child_ = ::fork();
            if (child_ == 0) {
                // Only async-signal-safe calls from here on.
                struct sigaction on_break{};
                if (retake) {
                    on_break.sa_handler = [](int) { lease_broken = 1; };
                } else {
                    on_break.sa_handler = SIG_IGN;
                }
                ::sigaction(SIGIO, &on_break, nullptr);
                ::close(hold_[1]);
                ::close(ready[0]);
                const int fd = ::open(name.c_str(), type == F_WRLCK ? O_RDWR : O_RDONLY);
                bool held = fd >= 0 && ::fcntl(fd, F_SETLEASE, type) == 0;
                const char taken = held ? 'y' : 'n';
                (void)!::write(ready[1], &taken, 1);
                if (!retake) {
                    char ignored;
                    (void)!::read(hold_[0], &ignored, 1);
                    ::_exit(0);
                }
                // Until the parent closes its end of the pipe.
                pollfd stop{hold_[0], POLLIN, 0};
                const timespec millisecond{0, 1000000};
                const timespec moment{0, 200000};
                while (::poll(&stop, 1, 0) == 0) {
                    if (held && lease_broken) {
                        ::nanosleep(&millisecond, nullptr);
                        ::fcntl(fd, F_SETLEASE, F_UNLCK);
                        held = false;
                        lease_broken = 0;
                    }
                    if (!held) held = ::fcntl(fd, F_SETLEASE, type) == 0;
                    ::nanosleep(&moment, nullptr);
                }
                ::_exit(0);
            }
            ::close(ready[1]);
            ::close(hold_[0]);
            char taken = 'n';
            if (child_ > 0 && ::read(ready[0], &taken, 1) == 1) held_ = taken == 'y';
            ::close(ready[0]);
        }

        ~lease_holder() { release(); }

        void release() {
            if (hold_[1] >= 0) ::close(hold_[1]);
            hold_[1] = -1;
            if (child_ > 0) ::waitpid(child_, nullptr, 0);
            child_ = -1;
        }

        [[nodiscard]] bool held() const { return held_; }

        lease_holder(const lease_holder&) = delete;
        lease_holder& operator=(const lease_holder&) = delete;

    private:
        int hold_[2] = {-1, -1};
        pid_t child_ = -1;
        bool held_ = false;
    };

    TEST_CASE("Opens and extractions wait for another process's lease on a regular file to break") {
        ::test::temp_directory scratch;
        const auto input = scratch.path / "in.zip";
        const auto output = scratch.path / "out.txt";
        std::filesystem::copy_file(ZIP_DIR / "stored.zip", input);
        std::ofstream(output, std::ios::binary) << "old";
        auto source = zip_archive::open(ZIP_DIR / "stored.zip").value();
        const auto& entry = source->files().front();

        // A write lease conflicts with any open, a read lease with an open for writing.
        struct lease_case {
            std::string label;
            std::filesystem::path path;
            int type;
            std::function<bool()> open;
        };
        const std::vector<lease_case> cases = {
            {"file_input_stream", input, F_WRLCK, [&] { return file_input_stream::open(input).has_value(); }},
            {"zip_archive", input, F_WRLCK, [&] { return zip_archive::open(input).has_value(); }},
            {"extract", output, F_RDLCK, [&] { return source->extract(entry, output).has_value(); }},
        };
        // A break time under a second (the default is 45) would end the wait before it is seen.
        long break_time = 0;
        std::ifstream("/proc/sys/fs/lease-break-time") >> break_time;
        for (const auto& c : cases) {
            CAPTURE(c.label);
            lease_holder lease(c.path, c.type);
            if (!lease.held()) {
                MESSAGE("no lease could be taken here; the check is skipped");
                return;
            }
            auto pending = std::async(std::launch::async, c.open);
            // The open waits for the lease break, which the holder ignores, until it lets go.
            const bool waited = pending.wait_for(std::chrono::milliseconds(300)) != std::future_status::ready;
            lease.release();
            CHECK(pending.get());
            if (break_time >= 1) CHECK(waited);
        }
        CHECK(::test::read_file(output) == source->extract(entry).value());
    }
    TEST_CASE("Opens and extractions never block while a lease holder and a FIFO take turns under the name") {
        // One user can hold a lease on a file of theirs and keep renaming it and a FIFO over
        // the name being opened; an open that waits for the lease must never land on the FIFO.
        auto source = zip_archive::open(ZIP_DIR / "stored.zip").value();
        const auto& entry = source->files().front();
        for (const bool output : {false, true}) {
            CAPTURE(output);
            ::test::temp_directory scratch;
            const auto& dir = scratch.path;
            const auto fifo = dir / "fifo";
            if (!make_fifo(fifo)) return;
            const auto leased = dir / "leased.zip";
            std::filesystem::copy_file(ZIP_DIR / "stored.zip", leased);
            const auto target = dir / "target.zip";
            REQUIRE(::link(leased.c_str(), target.c_str()) == 0);
            // A write lease stops any open, a read lease an open for writing.
            lease_holder lease(leased, output ? F_RDLCK : F_WRLCK, true);
            if (!lease.held()) {
                MESSAGE("no lease could be taken here; the check is skipped");
                return;
            }
            std::atomic<bool> stop{false};
            std::thread swapper([&] {
                const auto staged = dir / "staged";
                while (!stop) {
                    if (::link(fifo.c_str(), staged.c_str()) == 0) ::rename(staged.c_str(), target.c_str());
                    if (::link(leased.c_str(), staged.c_str()) == 0) ::rename(staged.c_str(), target.c_str());
                }
            });
            const long rounds = without_blocking(fifo, [&] {
                long count = 0;
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                while (std::chrono::steady_clock::now() < deadline) {
                    ++count;
                    if (output) {
                        (void)source->extract(entry, target);
                    } else {
                        (void)file_input_stream::open(target);
                    }
                }
                return count;
            });
            stop = true;
            swapper.join();
            MESSAGE(rounds << " rounds");
            CHECK(rounds > 0);
        }
    }

    // The kernel's lease break time in seconds, or 0 if it cannot be read.
    long lease_break_seconds() {
        long seconds = 0;
        std::ifstream("/proc/sys/fs/lease-break-time") >> seconds;
        return seconds;
    }

    TEST_CASE("Opens and extractions succeed at once under a holder that takes its lease back after each break") {
        ::test::temp_directory scratch;
        const auto input = scratch.path / "in.zip";
        const auto output = scratch.path / "out.txt";
        std::filesystem::copy_file(ZIP_DIR / "stored.zip", input);
        std::ofstream(output, std::ios::binary) << "old";
        auto source = zip_archive::open(ZIP_DIR / "stored.zip").value();
        const auto& entry = source->files().front();
        struct lease_case {
            std::string label;
            std::filesystem::path path;
            int type;
            std::function<bool()> open;
        };
        const std::vector<lease_case> cases = {
            {"file_input_stream", input, F_WRLCK, [&] { return file_input_stream::open(input).has_value(); }},
            {"zip_archive", input, F_WRLCK, [&] { return zip_archive::open(input).has_value(); }},
            {"extract", output, F_RDLCK, [&] { return source->extract(entry, output).has_value(); }},
        };
        // With a short break time the kernel ends the lease soon whatever the holder does.
        const bool meaningful = lease_break_seconds() >= 10;
        for (const auto& c : cases) {
            CAPTURE(c.label);
            lease_holder lease(c.path, c.type, true);
            if (!lease.held()) {
                MESSAGE("no lease could be taken here; the check is skipped");
                return;
            }
            // The holder lets go a millisecond after the break and then takes the lease
            // back; the open must get its turn in that gap, long before the break time.
            auto pending = std::async(std::launch::async, c.open);
            const bool prompt = pending.wait_for(std::chrono::seconds(5)) == std::future_status::ready;
            if (meaningful) CHECK_MESSAGE(prompt, "the open still waited after 5 seconds");
            lease.release();
            CHECK(pending.get());
        }
        CHECK(::test::read_file(output) == source->extract(entry).value());
    }

#if defined(__linux__)
    // The files one run without procfs works on: a regular input and output, a FIFO, and
    // names that start as links to the regular files.
    struct procfs_free_files {
        std::filesystem::path archive;
        std::filesystem::path written;
        std::filesystem::path fifo;
        std::filesystem::path input;
        std::filesystem::path output;
    };

    // Runs in a child process: makes /proc an empty tmpfs, or (with fake_fds) one that holds
    // a FIFO at each self/fd/N, so that no open can reopen a file through /proc/self/fd,
    // then checks that opens and extractions still work, wait for a lease and never block
    // on a FIFO. Returns the exit status: 0 if all passed, 1 if not, 77 if this process
    // cannot hide /proc (no unprivileged user namespaces); report says what happened.
    int check_without_procfs(const procfs_free_files& f, bool fake_fds, long break_time, std::string& report) {
        const auto uid = ::getuid();
        const auto gid = ::getgid();
        if (::unshare(CLONE_NEWUSER | CLONE_NEWNS) != 0) {
            report = std::string("unshare: ") + std::strerror(errno);
            return 77;
        }
        // The same ids inside, so that files can be made in the tmpfs.
        std::ofstream("/proc/self/uid_map") << uid << ' ' << uid << " 1";
        std::ofstream("/proc/self/setgroups") << "deny";
        std::ofstream("/proc/self/gid_map") << gid << ' ' << gid << " 1";
        ::mount(nullptr, "/", nullptr, MS_REC | MS_PRIVATE, nullptr);
        if (::mount("none", "/proc", "tmpfs", 0, nullptr) != 0) {
            report = std::string("mount: ") + std::strerror(errno);
            return 77;
        }
        bool failed = false;
        const auto expect = [&](bool ok, const char* what) {
            if (ok) return;
            failed = true;
            report += std::string(what) + "\n";
        };
        if (fake_fds) {
            bool made = ::mkdir("/proc/self", 0700) == 0 && ::mkdir("/proc/self/fd", 0700) == 0;
            for (int n = 0; made && n < 1024; ++n) {
                made = ::mkfifo(("/proc/self/fd/" + std::to_string(n)).c_str(), 0600) == 0;
            }
            expect(made, "the FIFOs under /proc/self/fd could not be made");
        }

        auto opened_source = zip_archive::open(f.archive);
        expect(opened_source.has_value(), "zip_archive::open of a regular file failed");
        if (!opened_source) return 1;
        auto& source = *opened_source;
        const auto& entry = source->files().front();
        const auto expected = source->extract(entry).value();
        expect(file_input_stream::open(f.archive).has_value(), "file_input_stream::open of a regular file failed");
        const auto created = f.written.parent_path() / "created.out";
        expect(source->extract(entry, created).has_value() && ::test::read_file(created) == expected,
               "extracting to a new file failed");
        expect(source->extract(entry, f.written).has_value() && ::test::read_file(f.written) == expected,
               "extracting over an existing file failed");
        const auto fifo_in = file_input_stream::open(f.fifo);
        expect(!fifo_in && fifo_in.error().code() == error_code::FileNotFound, "a FIFO input was not refused");
        const auto fifo_out = source->extract(entry, f.fifo);
        expect(!fifo_out && fifo_out.error().code() == error_code::WriteError, "a FIFO destination was not refused");

        // A holder that ignores the break is waited for until it lets go.
        const auto waits_for_lease = [&](const std::filesystem::path& path, int type, const std::function<bool()>& open) {
            lease_holder lease(path, type);
            if (!lease.held()) {
                report += "no lease could be taken here; the lease check is skipped\n";
                return;
            }
            std::thread let_go([&] {
                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                lease.release();
            });
            const auto start = std::chrono::steady_clock::now();
            const bool opened = open();
            const auto waited = std::chrono::steady_clock::now() - start;
            let_go.join();
            expect(opened, "an open under a lease failed");
            if (break_time >= 1) expect(waited >= std::chrono::milliseconds(250), "an open did not wait for a lease");
        };
        waits_for_lease(f.archive, F_WRLCK, [&] { return file_input_stream::open(f.archive).has_value(); });
        waits_for_lease(f.written, F_RDLCK, [&] { return source->extract(entry, f.written).has_value(); });

        // A FIFO and the regular files swap places under the input and output names; the
        // parent stops this process if an open blocks.
        std::atomic<bool> stop{false};
        std::thread swapper([&] {
            const auto swap_in = [&](const std::filesystem::path& from, const std::filesystem::path& to) {
                const auto staged = to.parent_path() / (to.filename().string() + ".new");
                if (::link(from.c_str(), staged.c_str()) == 0) ::rename(staged.c_str(), to.c_str());
            };
            while (!stop) {
                swap_in(f.fifo, f.input);
                swap_in(f.fifo, f.output);
                swap_in(f.archive, f.input);
                swap_in(f.written, f.output);
            }
        });
        long opened = 0;
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
        while (std::chrono::steady_clock::now() < deadline) {
            opened += file_input_stream::open(f.input).has_value();
            opened += source->extract(entry, f.output).has_value();
        }
        stop = true;
        swapper.join();
        expect(opened > 0, "no open succeeded while the names were swapped");
        return failed ? 1 : 0;
    }

    TEST_CASE("Without procfs at /proc, opens and extractions still wait for leases and never block on a FIFO") {
        const long break_time = lease_break_seconds();
        for (const bool fake_fds : {false, true}) {
            CAPTURE(fake_fds);
            ::test::temp_directory scratch;
            const procfs_free_files f{scratch.path / "archive.zip", scratch.path / "written.out", scratch.path / "fifo",
                                      scratch.path / "input.zip", scratch.path / "output.out"};
            std::filesystem::copy_file(ZIP_DIR / "stored.zip", f.archive);
            std::ofstream(f.written, std::ios::binary) << std::string(5000, 'x');
            if (!make_fifo(f.fifo)) return;
            REQUIRE(::link(f.archive.c_str(), f.input.c_str()) == 0);
            REQUIRE(::link(f.written.c_str(), f.output.c_str()) == 0);

            const auto run = ::test::run_in_child([&](std::string& text) { return check_without_procfs(f, fake_fds, break_time, text); });
            CAPTURE(run.text);
            if (!run.finished) FAIL_CHECK("an open blocked in the process without procfs");
            if (run.finished && WIFEXITED(run.status) && WEXITSTATUS(run.status) == 77) {
                MESSAGE("/proc cannot be hidden here (" << run.text << "); the check is skipped");
                return;
            }
            if (WIFEXITED(run.status) && WEXITSTATUS(run.status) == 0 && !run.text.empty()) MESSAGE(run.text);
            CHECK(WIFEXITED(run.status));
            CHECK(WEXITSTATUS(run.status) == 0);
        }
    }

    TEST_CASE("A thread with a descriptor table of its own opens and extracts the files it names") {
        // After unshare(CLONE_FILES) a thread's descriptor N is not the process's: another
        // thread may hold a FIFO or another file at the same number.
        ::test::temp_directory scratch;
        const auto input = scratch.path / "in.zip";
        const auto output = scratch.path / "out.txt";
        const auto other = scratch.path / "other.txt";
        const auto fifo = scratch.path / "fifo";
        std::filesystem::copy_file(ZIP_DIR / "stored.zip", input);
        const std::string other_bytes(3000, 'o');
        std::ofstream(other, std::ios::binary) << other_bytes;
        if (!make_fifo(fifo)) return;
        auto source = zip_archive::open(ZIP_DIR / "stored.zip").value();
        const auto& entry = source->files().front();
        const auto expected = source->extract(entry).value();

        for (const bool fifos : {true, false}) {
            CAPTURE(fifos);
            std::ofstream(output, std::ios::binary) << std::string(5000, 'x');
            // 1 once the worker has its own table, 2 once the other descriptors are held, -1
            // if unshare failed.
            std::atomic<int> stage{0};
            std::vector<int> held;
            std::thread holder([&] {
                while (stage == 0) std::this_thread::yield();
                if (stage < 0) return;
                // The lowest free numbers, which the worker's next opens take in its table too.
                for (int i = 0; i < 8; ++i) held.push_back(::open((fifos ? fifo : other).c_str(), O_RDONLY | O_NONBLOCK));
                stage = 2;
            });
            struct results {
                bool unshared = false;
                open_outcome stream;
                open_outcome zip;
                bool extracted = false;
                std::string extract_message;
            };
            const auto r = without_blocking(fifo, [&] {
                results got;
                got.unshared = ::unshare(CLONE_FILES) == 0;
                stage = got.unshared ? 1 : -1;
                if (!got.unshared) return got;
                while (stage != 2) std::this_thread::yield();
                got.stream = outcome_of("file_input_stream", file_input_stream::open(input));
                got.zip = outcome_of("ZIP", zip_archive::open(input));
                const auto written = source->extract(entry, output);
                got.extracted = written.has_value();
                if (!written) got.extract_message = std::string(written.error().message());
                return got;
            });
            holder.join();
            for (const int fd : held) {
                if (fd >= 0) ::close(fd);
            }
            if (!r.unshared) {
                MESSAGE("unshare(CLONE_FILES) is unavailable here; the check is skipped");
                return;
            }
            CAPTURE(r.stream.message);
            CAPTURE(r.zip.message);
            CAPTURE(r.extract_message);
            CHECK(r.stream.opened);
            CHECK(r.zip.opened);
            CHECK(r.extracted);
            CHECK(::test::read_file(output) == expected);
            // The other thread's file at the same number is left as it was.
            CHECK(::test::read_file(other).size() == other_bytes.size());
        }
    }

#if defined(SECCOMP_USER_NOTIF_FLAG_CONTINUE) && defined(__NR_seccomp)
    // Runs in a child process. A supervisor thread holds each openat of this thread; when the
    // thread opens /proc on its way to reopening a pinned file, the supervisor puts victim at
    // the pinned descriptor's number, as another thread of a buggy program might, so that the
    // reopen reaches victim. Then input is opened and extracted onto output. Returns 0 if the
    // opens succeeded through the fallback, 1 if not, 77 if seccomp cannot do this here.
    int open_with_swapped_pins(const std::filesystem::path& input, const std::filesystem::path& output,
                               const std::filesystem::path& victim, std::string& report) {
        auto source = zip_archive::open(input);
        if (!source) {
            report = "the archive did not open before the swap";
            return 1;
        }
        const auto& entry = (*source)->files().front();
        struct stat in_info{};
        struct stat out_info{};
        const int victim_fd = ::open(victim.c_str(), O_RDONLY | O_CLOEXEC);
        if (victim_fd < 0 || ::stat(input.c_str(), &in_info) != 0 || ::stat(output.c_str(), &out_info) != 0) {
            report = "the test files could not be opened";
            return 1;
        }
        const auto pinned = [&](int fd) {
            const int flags = ::fcntl(fd, F_GETFL);
            struct stat info{};
            if (flags < 0 || (flags & O_PATH) == 0 || ::fstat(fd, &info) != 0) return false;
            return (info.st_dev == in_info.st_dev && info.st_ino == in_info.st_ino) ||
                   (info.st_dev == out_info.st_dev && info.st_ino == out_info.st_ino);
        };
        std::atomic<int> listener{-1};
        std::atomic<bool> stop{false};
        std::atomic<int> swaps{0};
        std::atomic<bool> unsupported{false};
        std::mutex seen_lock;
        std::vector<std::pair<std::string, int>> seen;
        // Made before the filter, so that its own calls are not held.
        std::thread supervisor([&] {
            while (listener == -1) std::this_thread::yield();
            if (listener < 0) return;
            while (!stop) {
                pollfd held{listener, POLLIN, 0};
                if (::poll(&held, 1, 20) <= 0) continue;
                seccomp_notif request{};
                if (::ioctl(listener, SECCOMP_IOCTL_NOTIF_RECV, &request) != 0) {
                    if (errno == EINTR) continue;
                    return;
                }
                // The thread waits in openat, so its path argument stays valid until the reply.
                const std::string name(reinterpret_cast<const char*>(request.data.args[1]));
                if (name == "/proc") {
                    for (int fd = 0; fd < 1024; ++fd) {
                        if (pinned(fd) && ::dup2(victim_fd, fd) == fd) ++swaps;
                    }
                }
                {
                    const std::lock_guard<std::mutex> lock(seen_lock);
                    seen.emplace_back(name, static_cast<int>(request.data.args[2]));
                }
                seccomp_notif_resp response{};
                response.id = request.id;
                response.flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                if (::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response) != 0) {
                    unsupported = true;
                    response.flags = 0;
                    response.error = -ENOSYS;
                    (void)::ioctl(listener, SECCOMP_IOCTL_NOTIF_SEND, &response);
                }
            }
        });
        struct joiner {
            std::atomic<bool>& stop;
            std::thread& thread;
            ~joiner() {
                stop = true;
                thread.join();
            }
        } join_supervisor{stop, supervisor};
        sock_filter code[] = {
            {BPF_LD | BPF_W | BPF_ABS, 0, 0, offsetof(seccomp_data, nr)},
            {BPF_JMP | BPF_JEQ | BPF_K, 0, 1, __NR_openat},
            {BPF_RET | BPF_K, 0, 0, SECCOMP_RET_USER_NOTIF},
            {BPF_RET | BPF_K, 0, 0, SECCOMP_RET_ALLOW},
        };
        sock_fprog program{static_cast<unsigned short>(std::size(code)), code};
        long installed = -1;
        if (::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0) {
            installed = ::syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER, &program);
        }
        if (installed < 0) {
            report = std::string("seccomp: ") + std::strerror(errno);
            listener = -2;
            return 77;
        }
        listener = static_cast<int>(installed);
        // The filter holds openat only; where open() makes another call (SYS_open with musl on
        // x86_64) the library's opens pass unseen, and the check is skipped.
        const auto held_before = [&] {
            const std::lock_guard<std::mutex> lock(seen_lock);
            return seen.size();
        }();
        const int probe = ::open(input.c_str(), O_PATH | O_CLOEXEC);
        if (probe >= 0) ::close(probe);
        const bool visible = [&] {
            const std::lock_guard<std::mutex> lock(seen_lock);
            return seen.size() > held_before;
        }();
        if (!visible) {
            report = "open() does not call openat here";
            return 77;
        }

        bool failed = false;
        const auto expect = [&](bool ok, const std::string& what) {
            if (ok) return;
            failed = true;
            report += what + "\n";
        };
        const auto stream = file_input_stream::open(input);
        expect(stream && stream->size() == std::filesystem::file_size(input),
               "file_input_stream::open: " + (stream ? std::string("wrong size") : std::string(stream.error().message())));
        const auto reopened = zip_archive::open(input);
        expect(reopened.has_value(), "zip_archive::open: " + (reopened ? std::string() : std::string(reopened.error().message())));
        const auto written = (*source)->extract(entry, output);
        expect(written.has_value(), "extract: " + (written ? std::string() : std::string(written.error().message())));
        if (unsupported) {
            report = "SECCOMP_USER_NOTIF_FLAG_CONTINUE is not supported";
            return 77;
        }
        // Each of the three opens had its pin swapped, and each went on to open the name.
        expect(swaps == 3, "pins swapped: " + std::to_string(swaps.load()));
        int fallbacks = 0;
        {
            const std::lock_guard<std::mutex> lock(seen_lock);
            for (const auto& [name, flags] : seen) {
                if ((name == input.string() || name == output.string()) && (flags & O_NONBLOCK) != 0) ++fallbacks;
            }
        }
        expect(fallbacks >= 3, "opens by name after the swaps: " + std::to_string(fallbacks));
        return failed ? 1 : 0;
    }

    TEST_CASE("An output reopen that reaches another file leaves that file as it was") {
        ::test::temp_directory scratch;
        const auto input = scratch.path / "in.zip";
        const auto output = scratch.path / "out.txt";
        const auto victim = scratch.path / "victim.txt";
        std::filesystem::copy_file(ZIP_DIR / "stored.zip", input);
        std::ofstream(output, std::ios::binary) << std::string(5000, 'x');
        const std::string victim_bytes(3000, 'v');
        std::ofstream(victim, std::ios::binary) << victim_bytes;
        const auto expected = zip_archive::open(input).value()->extract(zip_archive::open(input).value()->files().front()).value();

        const auto run = ::test::run_in_child([&](std::string& text) { return open_with_swapped_pins(input, output, victim, text); });
        CAPTURE(run.text);
        if (!run.finished) FAIL_CHECK("the process with swapped descriptors did not finish");
        if (run.finished && WIFEXITED(run.status) && WEXITSTATUS(run.status) == 77) {
            MESSAGE("the swapped-descriptor check cannot run here (" << run.text << "); it is skipped");
            return;
        }
        CHECK(WIFEXITED(run.status));
        CHECK(WEXITSTATUS(run.status) == 0);
        // The reopen that reached the victim neither emptied nor changed it; the destination
        // was truncated and written once it had been checked.
        CHECK(::test::read_file(victim).size() == victim_bytes.size());
        CHECK(::test::read_file(output) == expected);
    }
#endif
#endif
#endif


#ifdef CRATE_TEST_HAS_MKFIFO
    TEST_CASE("Opens and extractions never block while a FIFO and a file swap places under their names") {
        ::test::temp_directory scratch;
        const auto& dir = scratch.path;
        const auto fifo = dir / "fifo";
        if (!make_fifo(fifo)) return;
        const auto archive_file = dir / "archive.zip";
        const auto output_file = dir / "output.bin";
        std::filesystem::copy_file(ZIP_DIR / "stored.zip", archive_file);
        std::ofstream(output_file, std::ios::binary) << "old";
        const auto input = dir / "input.zip";
        const auto output = dir / "out.txt";
        REQUIRE(::link(archive_file.c_str(), input.c_str()) == 0);
        REQUIRE(::link(output_file.c_str(), output.c_str()) == 0);

        // Each name is replaced in one rename, by the FIFO and by its regular file in turn.
        std::atomic<bool> stop{false};
        std::thread swapper([&] {
            const auto swap_in = [&](const std::filesystem::path& from, const std::filesystem::path& to) {
                const auto staged = dir / (to.filename().string() + ".new");
                if (::link(from.c_str(), staged.c_str()) == 0) ::rename(staged.c_str(), to.c_str());
            };
            while (!stop) {
                swap_in(fifo, input);
                swap_in(fifo, output);
                swap_in(archive_file, input);
                swap_in(output_file, output);
            }
        });

        struct tally {
            long attempts = 0;
            long opened = 0;
            long refused = 0;
        };
        const auto counts = without_blocking(fifo, [&] {
            tally t;
            auto source = zip_archive::open(ZIP_DIR / "stored.zip").value();
            const auto& entry = source->files().front();
            const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            while (std::chrono::steady_clock::now() < deadline) {
                ++t.attempts;
                const bool stream = file_input_stream::open(input).has_value();
                const bool zip = zip_archive::open(input).has_value();
                const bool written = source->extract(entry, output).has_value();
                t.opened += stream + zip + written;
                t.refused += !stream + !zip + !written;
            }
            return t;
        });
        stop = true;
        swapper.join();
        MESSAGE(counts.attempts << " rounds, " << counts.opened << " opened, " << counts.refused << " refused");
        CHECK(counts.attempts > 0);
        CHECK(counts.refused > 0);
    }
#endif
}

// ============================================================================
// extract_stream — verify across all archive formats
// ============================================================================

TEST_SUITE("extract_stream") {
    TEST_CASE("ZIP stored: extract_stream content") {
        auto path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(path));

        auto archive = zip_archive::open(path);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(!files.empty());

        auto stream = (*archive)->extract_stream(files[0]);
        REQUIRE(stream.has_value());
        CHECK(read_all(**stream) == "Hello, World!\n");
    }

    TEST_CASE("Archive extract_stream matches member bytes") {
        auto check = []<class Archive>(const std::filesystem::path& path, const char* label) {
            CAPTURE(path);
            std::ifstream file(path, std::ios::binary);
            REQUIRE(file.good());
            auto archive = Archive::open(file);
            REQUIRE(archive);
            verify_extract_stream(**archive, label);
        };
        check.operator()<zip_archive>(ZIP_DIR / "stored.zip", "ZIP-stored");
        check.operator()<zip_archive>(ZIP_DIR / "deflated.zip", "ZIP-deflated");
        check.operator()<zip_archive>(ZIP_DIR / "multiple.zip", "ZIP-multiple");
        check.operator()<arj_archive>(ARJ_DIR / "stored.arj", "ARJ-stored");
        check.operator()<arc_archive>(ARC_DIR / "store.arc", "ARC-store");
        check.operator()<cab_archive>(CAB_DIR / "simple.cab", "CAB-simple");
        check.operator()<lha_archive>(LHA_DIR / "lha255e" / "lh5.lzh", "LHA-lh5");
        check.operator()<zoo_archive>(ZOO_DIR / "store.zoo", "ZOO-store");
        check.operator()<rar_archive>(RAR_DIR / "unrar_test_01.rar", "RAR-test01");
        check.operator()<ace_archive>(ACE_DIR / "license1.ace", "ACE-license1");
        check.operator()<ha_archive>(HA_DIR / "copy.ha", "HA-copy");
        check.operator()<hyp_archive>(HYP_DIR / "stored.hyp", "HYP-stored");
        check.operator()<chm_archive>(CHM_DIR / "main.chm", "CHM-main");
        check.operator()<floppy_image>(FLOPPY_DIR / "Borland - Turbo Pascal v5.0 - Disk 1 of 3 - Install & Compiler.img", "Floppy-disk1");
        check.operator()<stuffit_archive>(STUFFIT_DIR / "test_m0.sit", "StuffIt-m0");
#ifdef CRATE_WITH_LIBARCHIVE
        check.operator()<libarchive_archive>(ZIP_DIR / "stored.zip", "libarchive-zip");
#endif
    }
}

// ============================================================================
// make_*_istream factories — end-to-end decompression tests
// ============================================================================

TEST_SUITE("Decompressor istream factories") {
    TEST_CASE("gzip_decompressor single-shot with large buffer") {
        auto gz_path = GZ_DIR / "LICENSE.gz";
        REQUIRE(std::filesystem::exists(gz_path));

        auto gz_data = ::test::read_file(gz_path);
        REQUIRE(!gz_data.empty());
        auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(!expected.empty());

        gzip_decompressor dec;
        byte_vector output_buf(64 * 1024); // large enough for full output

        byte_span input(gz_data.data(), gz_data.size());
        mutable_byte_span out(output_buf.data(), output_buf.size());

        auto result = dec.decompress_some(input, out, true);
        REQUIRE(result.has_value());

        CHECK(result->bytes_written == expected.size());
        CHECK(result->finished());
    }

    TEST_CASE("Stream factories decode the complete LICENSE payload") {
        const auto expected = ::test::read_file(LICENSE_FILE);
        REQUIRE(expected.size() == 11357);
        auto check = [&](const std::filesystem::path& path, auto factory) {
            CAPTURE(path);
            std::ifstream input(path, std::ios::binary);
            REQUIRE(input.good());
            auto stream = factory(input);
            REQUIRE(stream);
            CHECK(read_all(*stream) == std::string(expected.begin(), expected.end()));
        };
        check(GZ_DIR / "LICENSE.gz", make_gzip_istream);
#ifdef CRATE_WITH_BZIP2
        check(BZ2_DIR / "LICENSE.bz2", make_bzip2_istream);
#endif
#ifdef CRATE_WITH_XZ
        check(XZ_DIR / "LICENSE.xz", make_xz_istream);
#endif
#ifdef CRATE_WITH_ZSTD
        check(ZSTD_DIR / "LICENSE.zst", make_zstd_istream);
#endif
#ifdef CRATE_WITH_BROTLI
        check(BROTLI_DIR / "LICENSE.br", make_brotli_istream);
#endif
    }

    TEST_CASE("Decompressing streams pass on each decoder call's output as its progress") {
        std::string text;
        for (int i = 0; i < 20; ++i) text += "progress by call";
        const auto bytes_of = [](std::string_view s) { return byte_vector(s.begin(), s.end()); };
        // KWAJ stores the text; SZDD gives each group of eight literals an all-literal control byte.
        byte_vector kwaj = {'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, 0, 0, 14, 0, 0, 0};
        kwaj.insert(kwaj.end(), text.begin(), text.end());
        byte_vector szdd = {'S', 'Z', 'D', 'D', 0x88, 0xF0, 0x27, 0x33, 'A', 0, 0, 0, 0, 0};
        ::test::put_le(szdd, 10, text.size());
        for (size_t i = 0; i < text.size(); i += 8) {
            szdd.push_back(0xFF);
            szdd.insert(szdd.end(), text.begin() + static_cast<std::ptrdiff_t>(i),
                        text.begin() + static_cast<std::ptrdiff_t>(i + 8));
        }
        const struct {
            const char* name;
            std::function<std::unique_ptr<decompressor>()> make;
            byte_vector input;
        } cases[] = {
            {"inflate", [] { return std::make_unique<inflate_decompressor>(); }, ::test::read_file(TESTDATA_DIR / "inflate" / "64.raw")},
            {"KWAJ", [] { return std::make_unique<kwaj_decompressor>(); }, kwaj},
            {"SZDD", [] { return std::make_unique<szdd_decompressor>(); }, szdd},
            {"explode", [] { return std::make_unique<explode_decompressor>(); }, ::test::read_file(TESTDATA_DIR / "pkware" / "medium.imploded")},
            {"DIET", [] { return std::make_unique<diet_decompressor>(); }, ::test::read_file(TESTDATA_DIR / "diet" / "sprites.c")},
            {"RNC", [] { return std::make_unique<rnc_decompressor>(); }, ::test::read_file(TESTDATA_DIR / "rnc" / "test_method1.rnc")},
        };
        for (const auto& c : cases) {
            const std::string name = c.name;
            CAPTURE(name);
            byte_vector expected(size_t{1} << 20);
            const auto size = c.make()->decompress(c.input, expected);
            REQUIRE(size.has_value());
            REQUIRE(*size > 0);
            expected.resize(*size);
            if (name == "KWAJ" || name == "SZDD") CHECK(expected == bytes_of(text));
            for (size_t buffer : {size_t{1}, size_t{7}, size_t{8192}}) {
                CAPTURE(buffer);
                auto decoder = c.make();
                std::vector<size_t> reports;
                decoder->set_progress_callback([&](size_t bytes, size_t) { reports.push_back(bytes); });
                std::istringstream source(std::string(c.input.begin(), c.input.end()));
                idecompressing_stream stream(source, std::move(decoder), buffer, buffer);
                CHECK(bytes_of(read_all(stream)) == expected);
                CHECK_FALSE(stream.has_decompression_error());
                // Each report is one call's output, so none exceeds the output buffer.
                size_t sum = 0, empty = 0, oversized = 0;
                for (size_t r : reports) {
                    sum += r;
                    empty += r == 0;
                    oversized += r > buffer;
                }
                CHECK(empty == 0);
                CHECK(oversized == 0);
                CHECK(sum == expected.size());
            }
        }
    }

    TEST_CASE("DEFLATE wrappers retain history across output buffers") {
        // Python zlib.compressobj with wbits -15, 15 and 31 respectively.
        auto check = []<class Decoder>(const char* suffix, auto factory) {
            CAPTURE(suffix);
            for (unsigned repeats : {64u, 6000u}) {
                CAPTURE(repeats);
                std::string expected;
                for (unsigned i = 0; i < repeats; ++i) expected += "Crate streaming review. ";
                auto path = TESTDATA_DIR / "inflate" / (std::to_string(repeats) + suffix);
                std::ifstream input(path, std::ios::binary);
                REQUIRE(input.good());
                CHECK(read_all(*factory(input)) == expected);
                const auto bytes = ::test::read_file(path);
                Decoder decoder;
                for (size_t size : {size_t{128}, size_t{8192}, expected.size()}) {
                    CAPTURE(size);
                    decoder.reset();
                    size_t total = 0;
                    decoder.set_progress_callback([&](size_t n, size_t) { total += n; });
                    std::string result;
                    byte_vector buffer(size);
                    byte_span unread(bytes);
                    for (;;) {
                        auto r = decoder.decompress_some(unread, buffer, true);
                        REQUIRE(r.has_value());
                        REQUIRE(r->bytes_read <= unread.size());
                        REQUIRE(r->bytes_written <= size);
                        unread = unread.subspan(r->bytes_read);
                        result.append(reinterpret_cast<const char*>(buffer.data()), r->bytes_written);
                        if (r->finished()) break;
                        REQUIRE(r->progressed());
                        REQUIRE(result.size() <= expected.size());
                    }
                    CHECK(total == expected.size());
                    CHECK(result == expected);
                }
            }
        };
        SUBCASE("raw") { check.operator()<inflate_decompressor>(".raw", make_inflate_istream); }
        SUBCASE("zlib") { check.operator()<zlib_decompressor>(".zlib", make_zlib_istream); }
        SUBCASE("gzip") { check.operator()<gzip_decompressor>(".gzip", make_gzip_istream); }
    }

    TEST_CASE("Inflate rejects truncated data and preserves zlib checksum errors until reset") {
        const auto raw = ::test::read_file(TESTDATA_DIR / "inflate/64.raw");
        auto zlib = ::test::read_file(TESTDATA_DIR / "inflate/64.zlib");
        REQUIRE_FALSE(raw.empty());
        REQUIRE_FALSE(zlib.empty());
        byte_vector output(1536);
        CHECK_FALSE(inflate_decompressor{}.decompress(byte_span(raw).first(raw.size() - 1), output));
        zlib_decompressor decoder;
        zlib.back() ^= 1;
        auto result = decoder.decompress_some(zlib, output, true);
        ::test::check_error(result, error_code::CorruptData);
        CHECK_FALSE(decoder.decompress_some({}, output, true));
        decoder.reset();
        zlib.back() ^= 1;
        auto valid = decoder.decompress(zlib, output);
        REQUIRE(valid);
        CHECK(*valid == output.size());
    }

    TEST_CASE("Split gzip header reports output pressure and accounts for each input byte once") {
        const auto input = ::test::read_file(TESTDATA_DIR / "inflate/6000.gzip");
        for (size_t split = 1; split <= 10; ++split) {
            CAPTURE(split);
            gzip_decompressor decoder;
            byte_vector buffer(128);
            auto prefix = decoder.decompress_some(byte_span(input).first(split), buffer, false);
            REQUIRE(prefix.has_value());
            REQUIRE(prefix->bytes_read == split);
            REQUIRE(prefix->bytes_written == 0);
            auto r = decoder.decompress_some(byte_span(input).subspan(split), buffer, true);
            REQUIRE(r.has_value());
            CHECK(r->status == decode_status::needs_more_output);
            CHECK(r->bytes_written == buffer.size());
            CHECK(r->bytes_read < input.size() - split);
            auto drain = decoder.decompress_some({}, buffer, false);
            REQUIRE(drain.has_value());
            CHECK(drain->bytes_read == 0);
            CHECK(drain->bytes_written == buffer.size());
        }
    }
}

#ifdef CRATE_WITH_BROTLI
TEST_CASE("One-shot Brotli rejects incomplete output even when all input is consumed") {
    const auto input = ::test::read_file(BROTLI_DIR / "LICENSE.br");
    const auto expected = ::test::read_file(LICENSE_FILE);
    REQUIRE(expected.size() == 11357);
    REQUIRE_FALSE(input.empty());
    for (size_t n : {1u, 128u, 11356u, 11357u, 16384u}) {
        CAPTURE(n);
        byte_vector out(n);
        if (n < expected.size()) {
            const auto step = brotli_decompressor{}.decompress_some(input, out, true);
            REQUIRE(step.has_value());
            CHECK(step->status == decode_status::needs_more_output);
            CHECK(step->bytes_read == input.size());
            const auto result = brotli_decompressor{}.decompress(input, out);
            ::test::check_error(result, error_code::OutputBufferOverflow);
        } else {
            const auto result = brotli_decompressor{}.decompress(input, out);
            REQUIRE(result.has_value());
            REQUIRE(*result == expected.size());
            out.resize(*result);
            CHECK(out == expected);
        }
    }
}
#endif

TEST_CASE("Gzip istream reads through header-only chunks") {
    const auto expected = ::test::read_file(LICENSE_FILE);
    REQUIRE(expected.size() == 11357);
    for (size_t n : {1u, 4u, 8u, 16u, 32u, 64u, 1024u, 8192u}) {
        CAPTURE(n);
        std::ifstream file(GZ_DIR / "LICENSE.gz", std::ios::binary);
        REQUIRE(file.good());
        idecompressing_stream stream(file, std::make_unique<gzip_decompressor>(), n, 8192);
        const auto data = read_all(stream);
        CHECK(byte_vector(data.begin(), data.end()) == expected);
        CHECK_FALSE(stream.has_decompression_error());
    }
}

TEST_CASE("read_stream preserves an existing input failure") {
    std::istringstream input("abc");
    input.setstate(std::ios::failbit);
    auto result = read_stream(input);
    ::test::check_error(result, error_code::ReadError);
    CHECK(input.fail());
}

TEST_CASE("Gzip optional fields may cross any input boundary") {
    auto input = ::test::read_file(TESTDATA_DIR / "inflate/64.gzip");
    input[3] = 0x1e;
    input.insert(input.begin() + 10, {2, 0, 'X', 'Y', 'f', 0, 'c', 0, 0, 0});
    gzip_decompressor decoder;
    byte_vector output(1600);
    for (size_t i = 0; i < 20; ++i) {
        auto step = decoder.decompress_some(byte_span(input).subspan(i, 1), output, false);
        REQUIRE(step.has_value());
        CHECK(step->bytes_read == 1);
        CHECK(step->bytes_written == 0);
    }
    auto result = decoder.decompress_some(byte_span(input).subspan(20), output, true);
    REQUIRE(result.has_value());
    CHECK(result->finished());
    CHECK(result->bytes_written == 1536);
    for (size_t n : {9u, 11u, 15u, 19u, 22u}) {
        decoder.reset();
        CHECK_FALSE(decoder.decompress_some(byte_span(input).first(n), output, true).has_value());
    }
}

TEST_CASE("Decoder streams grow a full input buffer that holds no whole token") {
    // RNC method 2 and DIET decode a token only once the input holds all of it (up to
    // 4 and 6 bytes), and HA's arithmetic decoder reads ahead, so none of them makes
    // progress on a smaller buffer full of unread bytes.
    struct outcome {
        byte_vector data;
        std::optional<error> failure;
    };
    const auto read_through = [](const byte_vector& packed, std::unique_ptr<decompressor> decoder,
                                 size_t input_buffer) {
        std::istringstream source(std::string(packed.begin(), packed.end()));
        idecompressing_stream stream(source, std::move(decoder), input_buffer, 4096);
        const auto text = read_all(stream);
        outcome out{byte_vector(text.begin(), text.end()), std::nullopt};
        if (stream.has_decompression_error()) out.failure = stream.decompression_error();
        return out;
    };
    const auto check = [&](auto make, const byte_vector& packed, const byte_vector& expected, size_t cut) {
        for (size_t n = 1; n <= 8; ++n) {
            CAPTURE(n);
            const auto whole = read_through(packed, make(), n);
            CHECK_MESSAGE(!whole.failure, (whole.failure ? std::string(whole.failure->message()) : ""));
            CHECK(whole.data == expected);
        }
        // Truncated input ends with the decoder's own error, as with a large buffer.
        if (!cut) return;
        const byte_vector truncated(packed.begin(), packed.end() - static_cast<std::ptrdiff_t>(cut));
        const auto reference = read_through(truncated, make(), 1 << 16);
        REQUIRE(reference.failure);
        REQUIRE(reference.failure->message() != "Decompression stalled");
        for (size_t n = 1; n <= 8; ++n) {
            CAPTURE(n);
            const auto result = read_through(truncated, make(), n);
            REQUIRE(result.failure);
            CHECK(result.failure->code() == reference.failure->code());
            CHECK(result.failure->message() == reference.failure->message());
        }
    };

    SUBCASE("RNC method 2") {
        check([] { return std::make_unique<rnc_decompressor>(); },
              ::test::read_file(test::rnc_dir() / "test_method2.rnc"),
              ::test::read_file(test::rnc_dir() / "expected_output.txt"), 10);
    }
    SUBCASE("DIET") {
        const auto packed = ::test::read_file(test::diet_dir() / "sprites.c");
        check([] { return std::make_unique<diet_decompressor>(); }, packed,
              ::test::read_file(test::diet_dir() / "sprites.d"), packed.size() / 3);
    }
    SUBCASE("HA ASC") {
        const auto archive_bytes = ::test::read_file(HA_DIR / "asc.ha");
        auto archive = ha_archive::open(archive_bytes);
        REQUIRE(archive);
        const auto& file = (*archive)->files().front();
        const auto payload = byte_span(archive_bytes).subspan(file.folder_offset, file.compressed_size);
        // Truncated ASC data is left out: at final input the arithmetic decoder pads
        // with zero bits instead of reporting the end.
        check([] { return std::make_unique<ha_asc_decompressor>(); }, byte_vector(payload.begin(), payload.end()),
              ::test::read_file(LICENSE_FILE), 0);
    }
}

TEST_CASE("Decoder streams stop growing the input buffer at 64 KiB") {
    // A decoder that never makes progress gets a larger buffer each time, up to the
    // bound or the size the caller asked for if larger, and is then reported stalled.
    struct hungry : decompressor {
        size_t calls = 0;
        size_t largest = 0;
        bool supports_streaming() const override { return true; }
        void reset() override {}
        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span, bool) override {
            ++calls;
            largest = std::max(largest, in.size());
            return stream_result::need_input(0, 0);
        }
    };
    const std::string text(1 << 20, 'a');
    for (size_t requested : {size_t{1}, size_t{3}, size_t{128 * 1024}}) {
        CAPTURE(requested);
        std::istringstream source(text);
        auto owned = std::make_unique<hungry>();
        auto* decoder = owned.get();
        idecompressing_stream reader(source, std::move(owned), requested, 16);
        CHECK(reader.get() == std::char_traits<char>::eof());
        REQUIRE(reader.has_decompression_error());
        CHECK(reader.decompression_error().code() == error_code::CorruptData);
        const size_t bound = std::max<size_t>(requested, 64 * 1024);
        CHECK(decoder->largest == bound);
        CHECK(static_cast<size_t>(source.tellg()) == bound);
        CHECK(decoder->calls <= 18);
    }
}

// ============================================================================
// Whole-file codecs: trailers, members and the end of input
// ============================================================================

namespace {
    // What a run produced: the output, or the decoder's error.
    struct codec_outcome {
        std::string output;
        std::optional<error_code> code;
        std::string message;
        size_t unread = 0;  // input a finished run left unconsumed
    };

    std::string describe(const codec_outcome& outcome) {
        auto shown = outcome.output.substr(0, 40);
        std::replace(shown.begin(), shown.end(), '\n', '|');
        const auto output = std::to_string(outcome.output.size()) + " bytes \"" + shown + "\"";
        if (!outcome.code) {
            return output + (outcome.unread ? ", " + std::to_string(outcome.unread) + " bytes unread" : "");
        }
        return "error " + std::to_string(static_cast<int>(*outcome.code)) + " \"" + outcome.message + "\" after " +
               output;
    }

    // Runs stop after this much output, so a decoder that never ends fails its test
    // instead of filling memory.
    constexpr size_t OUTPUT_LIMIT = size_t{1} << 20;

    codec_outcome over_limit(codec_outcome outcome) {
        outcome.code = error_code::InvalidParameter;
        outcome.message = "harness: more than " + std::to_string(OUTPUT_LIMIT) + " bytes of output";
        return outcome;
    }

    // Offers `first` input bytes, then `chunk` bytes per call, and `space` output bytes per
    // call, re-offering what a call leaves unread. Calls continue after the last byte until
    // the decoder finishes; a call that neither finishes nor progresses ends the run with
    // the drivers' "Decompression stalled".
    codec_outcome decode_pieces(decompressor& decoder, byte_span input, size_t first, size_t chunk, size_t space) {
        codec_outcome outcome;
        byte_vector buffer(space);
        size_t consumed = 0;
        for (size_t call = 0;; ++call) {
            const size_t n = std::min(call == 0 ? first : chunk, input.size() - consumed);
            const bool final = consumed + n == input.size();
            auto step = decoder.decompress_some(input.subspan(consumed, n), buffer, final);
            if (!step) {
                outcome.code = step.error().code();
                outcome.message = step.error().message();
                return outcome;
            }
            if (step->bytes_read > n || step->bytes_written > space) {
                outcome.code = error_code::InvalidParameter;
                outcome.message = "harness: a call read or wrote more than offered";
                return outcome;
            }
            consumed += step->bytes_read;
            outcome.output.append(reinterpret_cast<const char*>(buffer.data()), step->bytes_written);
            if (outcome.output.size() > OUTPUT_LIMIT) return over_limit(std::move(outcome));
            if (step->finished()) {
                outcome.unread = input.size() - consumed;
                return outcome;
            }
            if (!step->progressed()) {
                outcome.code = error_code::CorruptData;
                outcome.message = "Decompression stalled";
                return outcome;
            }
        }
    }

    codec_outcome decode_whole(decompressor& decoder, byte_span input) {
        codec_outcome outcome;
        byte_vector buffer(OUTPUT_LIMIT);
        auto result = decoder.decompress(input, buffer);
        if (!result) {
            outcome.code = result.error().code();
            outcome.message = result.error().message();
        } else {
            outcome.output.assign(reinterpret_cast<const char*>(buffer.data()), *result);
        }
        return outcome;
    }

    // decompress() into exactly the expected output, when that is known.
    codec_outcome decode_exact(decompressor& decoder, byte_span input, size_t size) {
        codec_outcome outcome;
        byte_vector buffer(size);
        auto result = decoder.decompress(input, buffer);
        if (!result) {
            outcome.code = result.error().code();
            outcome.message = result.error().message();
        } else {
            outcome.output.assign(reinterpret_cast<const char*>(buffer.data()), *result);
        }
        return outcome;
    }

    codec_outcome decode_stream(decompressor& decoder, byte_span input) {
        struct limited_sink : output_stream {
            std::string data;
            void_result_t write(byte_span bytes) override {
                data.append(bytes.begin(), bytes.end());
                if (data.size() > OUTPUT_LIMIT) return make_unexpected(error{error_code::InvalidParameter});
                return {};
            }
        };
        codec_outcome outcome;
        memory_input_stream source(input);
        limited_sink sink;
        auto result = decoder.decompress_stream(source, sink);
        outcome.output = std::move(sink.data);
        if (outcome.output.size() > OUTPUT_LIMIT) return over_limit(std::move(outcome));
        if (!result) {
            outcome.code = result.error().code();
            outcome.message = result.error().message();
        }
        return outcome;
    }

    codec_outcome read_through(std::istream& stream) {
        codec_outcome outcome;
        char piece[4096];
        while (stream.read(piece, sizeof piece) || stream.gcount()) {
            outcome.output.append(piece, static_cast<size_t>(stream.gcount()));
            if (outcome.output.size() > OUTPUT_LIMIT) return over_limit(std::move(outcome));
        }
        auto* decoding = dynamic_cast<idecompressing_stream*>(&stream);
        REQUIRE(decoding);
        if (decoding->has_decompression_error()) {
            outcome.code = decoding->decompression_error().code();
            outcome.message = decoding->decompression_error().message();
        }
        return outcome;
    }

    // Runs `input` through decompress(), every two-part split, small fixed chunks with
    // small and roomy output, the factory's istream and istreams with small input buffers,
    // and returns each run that differs from `expected`.
    template<class Decoder>
    std::vector<std::string> codec_failures(byte_span input, const codec_outcome& expected,
                                            std::unique_ptr<std::istream> (*factory)(std::istream&)) {
        std::vector<std::string> failures;
        auto check = [&](const std::string& run, const codec_outcome& actual) {
            // An error may come after any part of the output; the code decides.
            const bool same = expected.code ? actual.code == expected.code && !actual.message.empty()
                                            : !actual.code && !actual.unread && actual.output == expected.output;
            if (!same) failures.push_back(run + ": " + describe(actual) + ", expected " + describe(expected));
        };
        Decoder decoder;
        check("decompress()", decode_whole(decoder, input));
        decoder.reset();
        check("decompress() after reset", decode_whole(decoder, input));
        if (!expected.code && !expected.output.empty()) {
            decoder.reset();
            check("decompress() into the exact size", decode_exact(decoder, input, expected.output.size()));
        }
        decoder.reset();
        check("decompress_stream()", decode_stream(decoder, input));
        // Large inputs split only where their trailers and member boundaries lie.
        for (size_t split = input.size() > 512 ? input.size() - 32 : 1; split <= input.size(); ++split) {
            decoder.reset();
            check("split at " + std::to_string(split), decode_pieces(decoder, input, split, input.size(), 4096));
        }
        for (size_t chunk : {1u, 2u, 3u, 5u, 8u, 9u}) {
            for (size_t space : {1u, 7u, 4096u}) {
                Decoder fresh;
                check("chunks of " + std::to_string(chunk) + ", output " + std::to_string(space),
                      decode_pieces(fresh, input, chunk, chunk, space));
            }
        }
        const std::string bytes(input.begin(), input.end());
        {
            std::istringstream source(bytes);
            auto stream = factory(source);
            REQUIRE(stream);
            check("factory istream", read_through(*stream));
        }
        for (size_t buffer : {1u, 2u, 5u, 8u, 13u}) {
            std::istringstream source(bytes);
            idecompressing_stream stream(source, std::make_unique<Decoder>(), buffer, 3);
            check("istream with " + std::to_string(buffer) + "-byte input", read_through(stream));
        }
        return failures;
    }

    template<class Decoder>
    void check_codec(byte_span input, const codec_outcome& expected,
                     std::unique_ptr<std::istream> (*factory)(std::istream&)) {
        const auto failures = codec_failures<Decoder>(input, expected, factory);
        CHECK_MESSAGE(failures.empty(), failures.size() << " runs failed; first: "
                                                        << (failures.empty() ? "" : failures.front()));
    }

    codec_outcome text(std::string output) { return {std::move(output), std::nullopt, {}}; }
    codec_outcome failure(error_code code) { return {{}, code, {}}; }
}

namespace {
    // CRC-32 one bit at a time, without tables, from the unfinalised value `crc`.
    u32 bitwise_crc_32(byte_span data, u32 crc = 0xFFFFFFFF) {
        for (byte b : data) {
            crc ^= b;
            for (int bit = 0; bit < 8; ++bit) crc = (crc & 1) ? (crc >> 1) ^ 0xEDB88320 : crc >> 1;
        }
        return crc;
    }
}

TEST_CASE("CRC-32 of a span matches the bit-wise and byte-wise results at every alignment and length") {
    std::mt19937 random(20261221);
    byte_vector data((size_t{4} << 20) + 13);
    for (auto& b : data) b = static_cast<byte>(random());
    size_t mismatches = 0;
    std::string first;
    auto expect = [&](u32 actual, u32 expected, const std::string& what) {
        if (actual != expected && !mismatches++) first = what;
    };
    for (size_t offset = 0; offset < 8; ++offset) {
        for (size_t length = 0; length <= 1024; ++length) {
            const auto piece = byte_span(data).subspan(offset, length);
            const auto where = std::to_string(offset) + "+" + std::to_string(length);
            expect(eval_crc_32(piece), ~bitwise_crc_32(piece), "span " + where);
            crc_32 bytewise;
            for (byte b : piece) bytewise.update(b);
            expect(eval_crc_32(piece), bytewise.finalize(), "byte-wise " + where);
        }
    }
    // Updates split anywhere continue the same CRC.
    const auto run = byte_span(data).subspan(3, 1024);
    for (size_t split = 0; split <= run.size(); ++split) {
        crc_32 crc;
        crc.update(run.first(split));
        crc.update(run.subspan(split));
        expect(crc.finalize(), ~bitwise_crc_32(run), "split at " + std::to_string(split));
    }
    for (size_t size : {size_t{1} << 20, data.size() - 5, data.size()}) {
        const auto large = byte_span(data).last(size);
        expect(eval_crc_32(large), ~bitwise_crc_32(large), "large " + std::to_string(size));
    }
    CHECK_MESSAGE(mismatches == 0, mismatches << " mismatches; first: " << first);
    const byte_vector check{'1', '2', '3', '4', '5', '6', '7', '8', '9'};
    CHECK(eval_crc_32(check) == 0xCBF43926);
    // gzip's own CRC of LICENSE, from the trailer of LICENSE.gz.
    const auto license = ::test::read_file(LICENSE_FILE);
    const auto gz = ::test::read_file(GZ_DIR / "LICENSE.gz");
    REQUIRE(gz.size() > 8);
    const u32 stored = u32{gz[gz.size() - 8]} | u32{gz[gz.size() - 7]} << 8 | u32{gz[gz.size() - 6]} << 16 |
                       u32{gz[gz.size() - 5]} << 24;
    CHECK(eval_crc_32(license) == stored);
}

TEST_CASE("Gzip verifies the CRC-32 and ISIZE trailer at whole and split input") {
    const auto one = ::test::read_file(GZ_DIR / "one.gz");
    REQUIRE(one.size() == 33);
    check_codec<gzip_decompressor>(one, text("first member\n"), make_gzip_istream);
    const auto license = ::test::read_file(LICENSE_FILE);
    check_codec<gzip_decompressor>(::test::read_file(GZ_DIR / "LICENSE.gz"),
                                   text(std::string(license.begin(), license.end())), make_gzip_istream);
    SUBCASE("a wrong CRC-32") {
        check_codec<gzip_decompressor>(::test::read_file(GZ_DIR / "badcrc.gz"), failure(error_code::InvalidChecksum),
                                       make_gzip_istream);
    }
    SUBCASE("a wrong ISIZE") {
        check_codec<gzip_decompressor>(::test::read_file(GZ_DIR / "badsize.gz"), failure(error_code::InvalidChecksum),
                                       make_gzip_istream);
    }
    SUBCASE("a missing trailer") {
        check_codec<gzip_decompressor>(::test::read_file(GZ_DIR / "notrailer.gz"),
                                       failure(error_code::InputBufferUnderflow), make_gzip_istream);
    }
    SUBCASE("a short trailer") {
        for (size_t missing = 1; missing < 8; ++missing) {
            CAPTURE(missing);
            check_codec<gzip_decompressor>(byte_span(one).first(one.size() - missing),
                                           failure(error_code::InputBufferUnderflow), make_gzip_istream);
        }
    }
    SUBCASE("messages name the condition") {
        gzip_decompressor decoder;
        byte_vector output(64);
        auto crc = decoder.decompress(::test::read_file(GZ_DIR / "badcrc.gz"), output);
        REQUIRE_FALSE(crc);
        CHECK(std::string(crc.error().message()) == "gzip CRC-32 mismatch");
        decoder.reset();
        auto size = decoder.decompress(::test::read_file(GZ_DIR / "badsize.gz"), output);
        REQUIRE_FALSE(size);
        CHECK(std::string(size.error().message()) == "gzip ISIZE mismatch");
        decoder.reset();
        auto truncated = decoder.decompress(::test::read_file(GZ_DIR / "notrailer.gz"), output);
        REQUIRE_FALSE(truncated);
        CHECK(std::string(truncated.error().message()) == "Truncated gzip trailer");
    }
}

namespace {
    byte_vector join(std::initializer_list<byte_span> parts) {
        byte_vector out;
        for (auto part : parts) out.insert(out.end(), part.begin(), part.end());
        return out;
    }

    byte_vector bytes_of(std::string_view text) { return byte_vector(text.begin(), text.end()); }

    const std::string TWO_MEMBERS = "first member\nsecond member\n";

    // A multi-member format's fixtures and the variants built from them, at whole and
    // split input through decompress() and the istreams: every member is decoded, zero
    // bytes after the last are padding, and other bytes after it are InvalidSignature.
    template<class Decoder>
    void check_members(const std::filesystem::path& dir, const std::string& ext,
                       std::unique_ptr<std::istream> (*factory)(std::istream&)) {
        CAPTURE(ext);
        const auto members = ::test::read_file(dir / ("two" + ext));
        const auto license_bytes = ::test::read_file(LICENSE_FILE);
        const std::string license(license_bytes.begin(), license_bytes.end());
        const auto large = ::test::read_file(dir / ("LICENSE" + ext));
        const auto junk = bytes_of("JUNKJUNK");
        check_codec<Decoder>(members, text(TWO_MEMBERS), factory);
        check_codec<Decoder>(::test::read_file(dir / ("two-zeros" + ext)), text(TWO_MEMBERS), factory);
        check_codec<Decoder>(::test::read_file(dir / ("two-junk" + ext)), failure(error_code::InvalidSignature),
                             factory);
        check_codec<Decoder>(join({members, bytes_of("J")}), failure(error_code::InvalidSignature), factory);
        check_codec<Decoder>(join({members, byte_vector(4), bytes_of("J")}), failure(error_code::InvalidSignature),
                             factory);
        check_codec<Decoder>(join({members, junk, junk, junk}), failure(error_code::InvalidSignature), factory);
        check_codec<Decoder>(join({large, large}), text(license + license), factory);
        check_codec<Decoder>(join({large, members, byte_vector(8)}), text(license + TWO_MEMBERS), factory);

        Decoder decoder;
        byte_vector output(4096);
        auto trailing = decoder.decompress(::test::read_file(dir / ("two-junk" + ext)), output);
        REQUIRE_FALSE(trailing);
        CHECK(std::string(trailing.error().message()).starts_with("Data follows the last "));

        // The end of a member is the end of the input only when the input is final.
        for (const auto& name : {"two", "two-zeros"}) {
            CAPTURE(name);
            const auto input = ::test::read_file(dir / (name + ext));
            decoder.reset();
            auto step = decoder.decompress_some(input, output, false);
            REQUIRE(step);
            CHECK(step->status == decode_status::needs_more_input);
            CHECK(step->bytes_read == input.size());
            CHECK(step->bytes_written == TWO_MEMBERS.size());
            auto end = decoder.decompress_some({}, output, true);
            REQUIRE(end);
            CHECK(end->status == decode_status::done);
            CHECK_FALSE(end->progressed());
        }

        // reset() returns to the first member: input of another format is not trailing
        // data, and padding state is gone.
        const auto padded = ::test::read_file(dir / ("two-zeros" + ext));
        decoder.reset();
        auto partial = decoder.decompress_some(byte_span(padded).first(padded.size() - 1), output, false);
        REQUIRE(partial);
        CHECK(partial->bytes_written == TWO_MEMBERS.size());
        decoder.reset();
        auto other = decoder.decompress(join({junk, junk}), output);
        ::test::check_error(other, error_code::InvalidSignature);
        CHECK(std::string(other.error().message()).starts_with("Missing "));
        decoder.reset();
        auto again = decoder.decompress(members, output);
        REQUIRE(again);
        CHECK(*again == TWO_MEMBERS.size());
    }
}

namespace {
    // An error found after members that ended in the same call is reported by the next
    // call, so callers first receive every member that decoded and verified.
    template<class Decoder>
    void check_members_before_error(byte_span input, const std::string& members, error_code code,
                                    std::unique_ptr<std::istream> (*factory)(std::istream&)) {
        Decoder decoder;
        byte_vector output(64 * 1024);
        auto first = decoder.decompress_some(input, output, true);
        CHECK(first.has_value());
        if (first) {
            CHECK(first->status == decode_status::needs_more_input);
            CHECK(std::string(output.begin(), output.begin() + static_cast<std::ptrdiff_t>(first->bytes_written)) ==
                  members);
            auto second = decoder.decompress_some(input.subspan(first->bytes_read), output, true);
            ::test::check_error(second, code);
            auto third = decoder.decompress_some(input.subspan(first->bytes_read), output, true);
            ::test::check_error(third, code);
        }

        decoder.reset();
        const auto streamed = decode_stream(decoder, input);
        CHECK(streamed.output == members);
        CHECK(streamed.code == code);
        const std::string bytes(input.begin(), input.end());
        std::istringstream source(bytes);
        auto stream = factory(source);
        REQUIRE(stream);
        const auto read = read_through(*stream);
        CHECK(read.output == members);
        CHECK(read.code == code);
    }

    template<class Decoder>
    void check_trailing_junk_after_output(const std::filesystem::path& dir, const std::string& ext,
                                          std::unique_ptr<std::istream> (*factory)(std::istream&)) {
        CAPTURE(ext);
        const auto members = ::test::read_file(dir / ("two" + ext));
        const auto large = ::test::read_file(dir / ("LICENSE" + ext));
        const auto license_bytes = ::test::read_file(LICENSE_FILE);
        const std::string license(license_bytes.begin(), license_bytes.end());
        check_members_before_error<Decoder>(join({members, bytes_of("J")}), TWO_MEMBERS,
                                            error_code::InvalidSignature, factory);
        check_members_before_error<Decoder>(::test::read_file(dir / ("two-junk" + ext)), TWO_MEMBERS,
                                            error_code::InvalidSignature, factory);
        check_members_before_error<Decoder>(join({large, large, bytes_of("JUNK")}), license + license,
                                            error_code::InvalidSignature, factory);
    }
}

TEST_CASE("Gzip decodes every member and rejects other trailing bytes") {
    check_members<gzip_decompressor>(GZ_DIR, ".gz", make_gzip_istream);
}

TEST_CASE("Multi-member decoders return every verified member before a later error") {
    check_trailing_junk_after_output<gzip_decompressor>(GZ_DIR, ".gz", make_gzip_istream);
    // A later member that fails its own checks, or names another method.
    const auto one = ::test::read_file(GZ_DIR / "one.gz");
    check_members_before_error<gzip_decompressor>(join({one, ::test::read_file(GZ_DIR / "badcrc.gz")}),
                                                  "first member\n", error_code::InvalidChecksum, make_gzip_istream);
    check_members_before_error<gzip_decompressor>(join({one, byte_vector{0x1f, 0x8b, 9}}), "first member\n",
                                                  error_code::UnsupportedCompression, make_gzip_istream);
#ifdef CRATE_WITH_BZIP2
    check_trailing_junk_after_output<bzip2_decompressor>(BZ2_DIR, ".bz2", make_bzip2_istream);
#endif
#ifdef CRATE_WITH_ZSTD
    check_trailing_junk_after_output<zstd_decompressor>(ZSTD_DIR, ".zst", make_zstd_istream);
#endif
#ifdef CRATE_WITH_XZ
    check_trailing_junk_after_output<xz_decompressor>(XZ_DIR, ".xz", make_xz_istream);
    // Padding that is not a multiple of four bytes, found at the end of the input.
    check_members_before_error<xz_decompressor>(join({::test::read_file(XZ_DIR / "two.xz"), byte_vector(3)}),
                                                TWO_MEMBERS, error_code::CorruptData, make_xz_istream);
#endif
}

namespace {
    // decompress() into exactly the size of the complete members, and into one byte more,
    // reports the error found after them rather than a buffer too small.
    template<class Decoder>
    void check_error_at_exact_size(byte_span input, size_t members, error_code code) {
        for (size_t extra : {0u, 1u}) {
            CAPTURE(extra);
            Decoder decoder;
            const auto outcome = decode_exact(decoder, input, members + extra);
            CHECK_MESSAGE(outcome.code == code, describe(outcome));
        }
    }

    template<class Decoder>
    void check_members_at_exact_size(const std::filesystem::path& dir, const std::string& ext) {
        CAPTURE(ext);
        const auto members = ::test::read_file(dir / ("two" + ext));
        Decoder decoder;
        const auto valid = decode_exact(decoder, members, TWO_MEMBERS.size());
        CHECK_MESSAGE((!valid.code && valid.output == TWO_MEMBERS), describe(valid));
        check_error_at_exact_size<Decoder>(join({members, bytes_of("J")}), TWO_MEMBERS.size(),
                                           error_code::InvalidSignature);
        check_error_at_exact_size<Decoder>(::test::read_file(dir / ("two-junk" + ext)), TWO_MEMBERS.size(),
                                           error_code::InvalidSignature);
    }
}

TEST_CASE("decompress() into exactly the members' size reports what follows them") {
    check_members_at_exact_size<gzip_decompressor>(GZ_DIR, ".gz");
    // A later gzip member cut before it produces anything.
    const auto members = ::test::read_file(GZ_DIR / "two.gz");
    const auto one = ::test::read_file(GZ_DIR / "one.gz");
    for (size_t size : {1u, 2u, 3u, 9u, 10u}) {
        CAPTURE(size);
        check_error_at_exact_size<gzip_decompressor>(join({members, byte_span(one).first(size)}),
                                                     TWO_MEMBERS.size(), error_code::InputBufferUnderflow);
    }
#ifdef CRATE_WITH_BZIP2
    check_members_at_exact_size<bzip2_decompressor>(BZ2_DIR, ".bz2");
#endif
#ifdef CRATE_WITH_ZSTD
    check_members_at_exact_size<zstd_decompressor>(ZSTD_DIR, ".zst");
#endif
#ifdef CRATE_WITH_XZ
    check_members_at_exact_size<xz_decompressor>(XZ_DIR, ".xz");
    check_error_at_exact_size<xz_decompressor>(join({::test::read_file(XZ_DIR / "two.xz"), byte_vector(3)}),
                                               TWO_MEMBERS.size(), error_code::CorruptData);
#endif
}

namespace {
    // Input that does not begin with the format's signature is InvalidSignature at every
    // split and chunking, with a message naming the format.
    template<class Decoder>
    void check_not_format(const std::string& codec, std::unique_ptr<std::istream> (*factory)(std::istream&),
                          std::initializer_list<byte_vector> wrong_starts) {
        CAPTURE(codec);
        std::vector<byte_vector> inputs{bytes_of("J"), bytes_of("JUNKJUNK"), byte_vector(16),
                                        ::test::read_file(LICENSE_FILE)};
        inputs.insert(inputs.end(), wrong_starts.begin(), wrong_starts.end());
        for (const auto& input : inputs) {
            CAPTURE(input.size());
            check_codec<Decoder>(input, failure(error_code::InvalidSignature), factory);
            Decoder decoder;
            byte_vector output(64);
            auto result = decoder.decompress(input, output);
            REQUIRE_FALSE(result);
            CHECK(std::string(result.error().message()) == "Missing " + codec + " signature");
        }
    }
}

TEST_CASE("Input that is not gzip, bzip2, zstd or xz at all is InvalidSignature") {
    // Signatures that go wrong after their first bytes, and other formats' files.
    check_not_format<gzip_decompressor>("gzip", make_gzip_istream,
                                        {byte_vector{0x1f, 0x00, 8, 0}, byte_vector{0x8b, 0x1f, 8, 0},
                                         ::test::read_file(TESTDATA_DIR / "inflate" / "64.zlib")});
#ifdef CRATE_WITH_BZIP2
    check_not_format<bzip2_decompressor>("bzip2", make_bzip2_istream,
                                         {bytes_of("BZh0xxxxxxxx"), bytes_of("BZx9xxxxxxxx"), bytes_of("bZh9"),
                                          ::test::read_file(GZ_DIR / "two.gz")});
#endif
#ifdef CRATE_WITH_ZSTD
    check_not_format<zstd_decompressor>("zstd", make_zstd_istream,
                                        {byte_vector{0x28, 0xb5, 0x2f, 0xfe, 0, 0}, byte_vector{0x50, 0x2a, 0x4d, 0x19},
                                         byte_vector{0x27, 0xb5, 0x2f, 0xfd, 0, 0},
                                         ::test::read_file(GZ_DIR / "two.gz")});
#endif
#ifdef CRATE_WITH_XZ
    check_not_format<xz_decompressor>("xz", make_xz_istream,
                                      {byte_vector{0xfd, '7', 'z', 'X', 'Z', 0x01, 0, 0, 0, 0, 0, 0},
                                       byte_vector{0xfd, '7', 'Z'}, ::test::read_file(GZ_DIR / "two.gz")});
#endif
}

#ifdef CRATE_WITH_BZIP2
TEST_CASE("Bzip2 decodes every stream and rejects other trailing bytes") {
    check_members<bzip2_decompressor>(BZ2_DIR, ".bz2", make_bzip2_istream);
}
#endif

#ifdef CRATE_WITH_ZSTD
TEST_CASE("Zstd decodes every frame, skips skippable frames and rejects other trailing bytes") {
    const auto pzstd = ::test::read_file(ZSTD_DIR / "pzstd.zst");
    check_codec<zstd_decompressor>(pzstd, text(TWO_MEMBERS + "third member\n"), make_zstd_istream);
    // A skippable frame alone, and between and after data frames.
    const auto skippable = byte_span(pzstd).first(12);
    check_codec<zstd_decompressor>(skippable, text(""), make_zstd_istream);
    const auto large = ::test::read_file(ZSTD_DIR / "LICENSE.zst");
    const auto license = ::test::read_file(LICENSE_FILE);
    check_codec<zstd_decompressor>(join({skippable, large, skippable, large, skippable}),
                                   text(std::string(license.begin(), license.end()) +
                                        std::string(license.begin(), license.end())),
                                   make_zstd_istream);
    check_members<zstd_decompressor>(ZSTD_DIR, ".zst", make_zstd_istream);
}
#endif

#ifdef CRATE_WITH_XZ
TEST_CASE("Xz decodes every stream, keeps liblzma's padding rule and rejects other trailing bytes") {
    check_members<xz_decompressor>(XZ_DIR, ".xz", make_xz_istream);
    const auto members = ::test::read_file(XZ_DIR / "two.xz");
    // Stream padding comes in multiples of four bytes and may precede another stream.
    check_codec<xz_decompressor>(join({members, byte_vector(4), members}), text(TWO_MEMBERS + TWO_MEMBERS),
                                 make_xz_istream);
    check_codec<xz_decompressor>(join({members, byte_vector(3)}), failure(error_code::CorruptData), make_xz_istream);
    check_codec<xz_decompressor>(join({members, byte_vector(5), members}), failure(error_code::CorruptData),
                                 make_xz_istream);
}
#endif

namespace {
    // Prefixes of a complete file, cut inside its header, its body and its end, all
    // fail with InputBufferUnderflow and a message naming the codec.
    template<class Decoder>
    void check_truncation(const byte_vector& whole, std::unique_ptr<std::istream> (*factory)(std::istream&),
                          const std::string& codec) {
        CAPTURE(codec);
        REQUIRE(whole.size() > 16);
        for (size_t size : {size_t{1}, size_t{5}, whole.size() / 2, whole.size() - 1}) {
            CAPTURE(size);
            const auto input = byte_span(whole).first(size);
            check_codec<Decoder>(input, failure(error_code::InputBufferUnderflow), factory);
            Decoder decoder;
            byte_vector output(64 * 1024);
            auto result = decoder.decompress(input, output);
            ::test::check_error(result, error_code::InputBufferUnderflow);
            CHECK(std::string(result.error().message()) == "Unexpected end of " + codec + " input");
        }
        // A call that still consumes or produces returns its output; the end of the input
        // is reported by the first call that cannot progress.
        Decoder decoder;
        byte_vector output(64 * 1024);
        auto step = decoder.decompress_some(byte_span(whole).first(whole.size() / 2), output, true);
        REQUIRE(step);
        CHECK(step->status == decode_status::needs_more_input);
        CHECK(step->bytes_read == whole.size() / 2);
        auto end = decoder.decompress_some({}, output, true);
        ::test::check_error(end, error_code::InputBufferUnderflow);
    }
}

#ifdef CRATE_WITH_ZSTD
TEST_CASE("Truncated zstd input is InputBufferUnderflow") {
    check_truncation<zstd_decompressor>(::test::read_file(ZSTD_DIR / "LICENSE.zst"), make_zstd_istream, "zstd");
    // A later frame that ends early, after its signature and inside its header.
    const auto members = ::test::read_file(ZSTD_DIR / "two.zst");
    for (size_t size : {4u, 6u, 20u}) {
        check_codec<zstd_decompressor>(join({members, byte_span(members).first(size)}),
                                       failure(error_code::InputBufferUnderflow), make_zstd_istream);
    }
}
#endif

#ifdef CRATE_WITH_BZIP2
TEST_CASE("Truncated bzip2 input is InputBufferUnderflow") {
    check_truncation<bzip2_decompressor>(::test::read_file(BZ2_DIR / "LICENSE.bz2"), make_bzip2_istream, "bzip2");
    const auto members = ::test::read_file(BZ2_DIR / "two.bz2");
    for (size_t size : {3u, 4u, 20u}) {
        check_codec<bzip2_decompressor>(join({members, byte_span(members).first(size)}),
                                        failure(error_code::InputBufferUnderflow), make_bzip2_istream);
    }
}
#endif

#ifdef CRATE_WITH_BROTLI
TEST_CASE("Truncated brotli input is InputBufferUnderflow") {
    check_truncation<brotli_decompressor>(::test::read_file(BROTLI_DIR / "LICENSE.br"), make_brotli_istream,
                                          "brotli");
}
#endif

#ifdef CRATE_WITH_XZ
TEST_CASE("Truncated xz input is InputBufferUnderflow") {
    check_truncation<xz_decompressor>(::test::read_file(XZ_DIR / "LICENSE.xz"), make_xz_istream, "xz");
    const auto members = ::test::read_file(XZ_DIR / "two.xz");
    for (size_t size : {3u, 6u, 20u}) {
        check_codec<xz_decompressor>(join({members, byte_span(members).first(size)}),
                                     failure(error_code::InputBufferUnderflow), make_xz_istream);
    }
}
#endif

#if defined(CRATE_WITH_BZIP2) && __has_include(<sys/mman.h>)
namespace {
    // Address space whose pages are backed only once touched, so a span can exceed
    // 4 GiB without allocating it. Empty when the system refuses the reservation.
    struct reserved_span {
        explicit reserved_span(size_t size) : size_(size) {
            void* p = mmap(nullptr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
            data_ = p == MAP_FAILED ? nullptr : static_cast<byte*>(p);
        }
        ~reserved_span() {
            if (data_) munmap(data_, size_);
        }
        reserved_span(const reserved_span&) = delete;
        reserved_span& operator=(const reserved_span&) = delete;

        [[nodiscard]] byte* data() const { return data_; }
        [[nodiscard]] mutable_byte_span span() const { return {data_, size_}; }

    private:
        byte* data_ = nullptr;
        size_t size_;
    };
}

TEST_CASE("Bzip2 offers at most 4 GiB per call and reports what it used") {
    if constexpr (sizeof(size_t) > 4) {
        const size_t huge = (size_t{1} << 32) + 10;
        const auto compressed = ::test::read_file(BZ2_DIR / "LICENSE.bz2");
        const auto license = ::test::read_file(LICENSE_FILE);
        reserved_span input(huge), output(huge);
        if (!input.data() || !output.data()) {
            MESSAGE("skipped: the system refused to reserve 4 GiB of address space");
            return;
        }
        std::copy(compressed.begin(), compressed.end(), input.data());

        // Input: bytes_read counts only what libbz2 consumed of the long span.
        bzip2_decompressor decoder;
        byte_vector piece(16);
        auto first = decoder.decompress_some(input.span(), piece, false);
        REQUIRE(first);
        CHECK(first->bytes_read > 0);
        CHECK(first->bytes_read <= compressed.size());
        CHECK(first->bytes_written == piece.size());
        if (first->bytes_read <= compressed.size()) {
            std::string decoded(piece.begin(), piece.end());
            byte_span rest = byte_span(compressed).subspan(first->bytes_read);
            for (;;) {
                auto step = decoder.decompress_some(rest, piece, true);
                REQUIRE(step);
                rest = rest.subspan(step->bytes_read);
                decoded.append(piece.begin(), piece.begin() + static_cast<std::ptrdiff_t>(step->bytes_written));
                if (step->finished()) break;
                REQUIRE(step->progressed());
            }
            CHECK(decoded == std::string(license.begin(), license.end()));
        }

        // Output: bytes_written counts only what libbz2 wrote into the long span.
        decoder.reset();
        auto whole = decoder.decompress_some(compressed, output.span(), true);
        REQUIRE(whole);
        CHECK(whole->finished());
        CHECK(whole->bytes_read == compressed.size());
        CHECK(whole->bytes_written == license.size());
        CHECK(std::equal(license.begin(), license.end(), output.data()));
    }
}
#endif

// ============================================================================
// DEFLATE dynamic code tables, through every decoder that shares the DEFLATE core
// ============================================================================

namespace {
    // testdata/inflate/table-*.raw (make_tables.py): raw DEFLATE holding one final
    // dynamic block each. zlib decodes those with an output and rejects the rest, except
    // table-unused-288.raw: zlib rejects any table declaring literal/length codes beyond
    // 286 or distance codes beyond 30, but Crate accepts them while they have no code.
    struct table_case {
        const char* file;
        std::optional<std::string> output;
        error_code code = error_code::CorruptData; // when there is no output
    };

    const table_case TABLE_CASES[] = {
        // zlib reads a length of zero per bit from an empty code-length code, and the
        // file ends before the last of them.
        {"table-empty.raw", std::nullopt, error_code::InputBufferUnderflow},
        {"table-no-eob.raw", std::nullopt},
        {"table-eob-missing.raw", std::nullopt},
        {"table-eob-long.raw", std::nullopt},
        {"table-long-distance.raw", std::nullopt},
        {"table-incomplete.raw", std::nullopt},
        {"table-incomplete-lengths.raw", std::nullopt},
        {"table-incomplete-distance.raw", std::nullopt},
        {"table-oversubscribed.raw", std::nullopt},
        {"table-eob-only.raw", ""},
        {"table-one-distance.raw", "abcabcabcabc"},
        {"table-no-distance.raw", "abba"},
        {"table-length-286.raw", std::nullopt},
        {"table-length-287.raw", std::nullopt},
        {"table-distance-30.raw", std::nullopt},
        {"table-distance-31.raw", std::nullopt},
        {"table-unused-288.raw", "abba"},
    };

    byte_vector table_bytes(const table_case& c) {
        auto raw = ::test::read_file(TESTDATA_DIR / "inflate" / c.file);
        REQUIRE_FALSE(raw.empty());
        return raw;
    }

    codec_outcome table_outcome(const table_case& c) {
        return c.output ? text(*c.output) : failure(c.code);
    }

    void append_le(byte_vector& out, u64 value, size_t width) {
        for (size_t i = 0; i < width; ++i) out.push_back(static_cast<byte>(value >> (8 * i)));
    }

    byte_span bytes_view(std::string_view text) { return {reinterpret_cast<const byte*>(text.data()), text.size()}; }

    // Wrappers carry the checksum and size of what zlib decodes, nothing for a rejected table.
    byte_vector gzip_around(byte_span raw, std::string_view output) {
        byte_vector out{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3};
        out.insert(out.end(), raw.begin(), raw.end());
        append_le(out, eval_crc_32(bytes_view(output)), 4);
        append_le(out, output.size(), 4);
        return out;
    }

    byte_vector zlib_around(byte_span raw, std::string_view output) {
        u32 a = 1, b = 0;
        for (byte c : bytes_view(output)) {
            a = (a + c) % 65521;
            b = (b + a) % 65521;
        }
        const u32 adler = b << 16 | a;
        byte_vector out{0x78, 0x01};
        out.insert(out.end(), raw.begin(), raw.end());
        for (int shift = 24; shift >= 0; shift -= 8) out.push_back(static_cast<byte>(adler >> shift));
        return out;
    }

    // A KWAJ file of method 4: one MSZIP frame after its u16 length, then a zero length.
    byte_vector kwaj_around(byte_span raw) {
        byte_vector out{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, 4, 0, 14, 0, 0, 0};
        append_le(out, raw.size() + 2, 2);
        out.push_back('C');
        out.push_back('K');
        out.insert(out.end(), raw.begin(), raw.end());
        append_le(out, 0, 2);
        return out;
    }

    // A ZIP archive holding one deflated member named x.
    byte_vector zip_around(byte_span raw, std::string_view output) {
        const u32 crc = eval_crc_32(bytes_view(output));
        byte_vector out;
        for (auto [value, width] : std::initializer_list<std::pair<u64, size_t>>{
                 {0x04034b50, 4}, {20, 2}, {0, 2}, {8, 2}, {0, 4}, {crc, 4}, {raw.size(), 4},
                 {output.size(), 4}, {1, 2}, {0, 2}}) {
            append_le(out, value, width);
        }
        out.push_back('x');
        out.insert(out.end(), raw.begin(), raw.end());
        const size_t central = out.size();
        for (auto [value, width] : std::initializer_list<std::pair<u64, size_t>>{
                 {0x02014b50, 4}, {20, 2}, {20, 2}, {0, 2}, {8, 2}, {0, 4}, {crc, 4}, {raw.size(), 4},
                 {output.size(), 4}, {1, 2}, {0, 2}, {0, 2}, {0, 2}, {0, 2}, {0, 4}, {0, 4}}) {
            append_le(out, value, width);
        }
        out.push_back('x');
        const size_t directory = out.size() - central;
        for (auto [value, width] : std::initializer_list<std::pair<u64, size_t>>{
                 {0x06054b50, 4}, {0, 2}, {0, 2}, {1, 2}, {1, 2}, {directory, 4}, {central, 4}, {0, 2}}) {
            append_le(out, value, width);
        }
        return out;
    }

    std::unique_ptr<std::istream> mszip_istream(std::istream& source) {
        return std::make_unique<idecompressing_stream>(source, std::make_unique<mszip_decompressor>());
    }

    std::unique_ptr<std::istream> kwaj_istream(std::istream& source) {
        return std::make_unique<idecompressing_stream>(source, std::make_unique<kwaj_decompressor>());
    }
}

TEST_CASE("DEFLATE decoders reject dynamic code tables as zlib does, at whole and split input") {
    for (const auto& table : TABLE_CASES) {
        const std::string file = table.file;
        CAPTURE(file);
        const auto raw = table_bytes(table);
        const auto expected = table_outcome(table);
        const std::string output = table.output.value_or("");
        check_codec<inflate_decompressor>(raw, expected, make_inflate_istream);
        check_codec<zlib_decompressor>(zlib_around(raw, output), expected, make_zlib_istream);
        check_codec<gzip_decompressor>(gzip_around(raw, output), expected, make_gzip_istream);
        check_codec<mszip_decompressor>(join({bytes_of("CK"), raw}), expected, mszip_istream);
        check_codec<kwaj_decompressor>(kwaj_around(raw), expected, kwaj_istream);
    }
}

TEST_CASE("A gzip member whose DEFLATE tables are empty fails instead of emitting zeros forever") {
    // 1f8b0800000000000003, then ad03 and ten zero bytes: a dynamic block whose code-length
    // code has no codes. As in zlib, each of its 282 code lengths reads as zero from one
    // bit, so the input ends before them; with 32 more zero bytes the block has no
    // end-of-block code.
    const auto input = join({byte_vector{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3}, table_bytes(TABLE_CASES[0])});
    REQUIRE(input.size() == 22);
    for (size_t zeros : {0u, 32u}) {
        CAPTURE(zeros);
        const auto code = zeros ? error_code::CorruptData : error_code::InputBufferUnderflow;
        gzip_decompressor decoder;
        byte_vector output(size_t{1} << 20);
        auto result = decoder.decompress_some(join({input, byte_vector(zeros)}), output, true);
        ::test::check_error(result, code);
        CHECK(std::string(result.error().message()) ==
              (zeros ? "DEFLATE block has no end-of-block code" : "Incomplete DEFLATE stream"));
        // The failure persists until reset, whatever room later calls offer.
        for (size_t space = 1; space <= 16; ++space) {
            CAPTURE(space);
            auto again = decoder.decompress_some({}, mutable_byte_span(output).first(space), true);
            ::test::check_error(again, code);
        }
    }
}

TEST_CASE("ZIP rejects deflated members whose tables zlib rejects") {
    for (const auto& table : TABLE_CASES) {
        const std::string file = table.file;
        CAPTURE(file);
        const auto raw = table_bytes(table);
        auto opened = zip_archive::open(zip_around(raw, table.output.value_or("")));
        REQUIRE(opened);
        REQUIRE((*opened)->files().size() == 1);
        auto bytes = (*opened)->extract((*opened)->files().front());
        if (table.output) {
            CHECK(bytes.has_value());
            if (bytes) CHECK(std::string(bytes->begin(), bytes->end()) == *table.output);
        } else {
            ::test::check_error(bytes, table.code);
        }
    }
}

namespace {
    // A decoder that failed and was then reset (or, for MSZIP, moved to the next frame)
    // decodes the next stream as a fresh one does, however small its first calls are.
    template<class Decoder, class Restart>
    void check_reuse_after_failure(const std::vector<byte_vector>& bad, byte_span good, Restart&& restart) {
        std::vector<std::string> failures;
        for (size_t first : {1u, 2u, 3u}) {
            for (size_t chunk : {1u, 4096u}) {
                for (size_t space : {1u, 4096u}) {
                    Decoder fresh;
                    const auto expected = decode_pieces(fresh, good, first, chunk, space);
                    REQUIRE_FALSE(expected.code);
                    for (size_t i = 0; i < bad.size(); ++i) {
                        for (size_t bad_chunk : {size_t{1}, bad[i].size()}) {
                            Decoder reused;
                            const auto failed = decode_pieces(reused, bad[i], bad_chunk, bad_chunk, 4096);
                            REQUIRE(failed.code);
                            restart(reused);
                            const auto again = decode_pieces(reused, good, first, chunk, space);
                            if (again.code || again.output != expected.output) {
                                failures.push_back("bad input " + std::to_string(i) + " in pieces of " +
                                                   std::to_string(bad_chunk) + ", then first " +
                                                   std::to_string(first) + ", chunks " + std::to_string(chunk) +
                                                   ", output " + std::to_string(space) + ": " + describe(again) +
                                                   " (after " + describe(failed) + ")");
                            }
                        }
                    }
                }
            }
        }
        CHECK_MESSAGE(failures.empty(), failures.size() << " runs failed; first: "
                                                        << (failures.empty() ? "" : failures.front()));
    }
}

TEST_CASE("DEFLATE decoders reused after a failure decode the next stream as fresh ones do") {
    // Streams that fail in their tables, in a reserved block type, and at their end.
    std::vector<byte_vector> raw;
    for (const auto& table : TABLE_CASES) {
        if (!table.output) raw.push_back(table_bytes(table));
    }
    raw.push_back(byte_vector{0x07});
    const auto cut = ::test::read_file(TESTDATA_DIR / "inflate" / "6000.raw");
    raw.push_back(byte_vector(cut.begin(), cut.begin() + static_cast<std::ptrdiff_t>(cut.size() / 2)));
    std::vector<byte_vector> zlib, gzip, mszip;
    for (const auto& r : raw) {
        zlib.push_back(zlib_around(r, ""));
        gzip.push_back(gzip_around(r, ""));
        mszip.push_back(join({bytes_of("CK"), r}));
    }
    // A zlib header with a wrong check value.
    zlib.push_back(byte_vector{0x78, 0x9d, 0x03, 0x00});
    const auto reset = [](auto& decoder) { decoder.reset(); };
    check_reuse_after_failure<inflate_decompressor>(raw, ::test::read_file(TESTDATA_DIR / "inflate" / "64.raw"),
                                                    reset);
    check_reuse_after_failure<zlib_decompressor>(zlib, ::test::read_file(TESTDATA_DIR / "inflate" / "64.zlib"),
                                                 reset);
    check_reuse_after_failure<gzip_decompressor>(gzip, ::test::read_file(TESTDATA_DIR / "inflate" / "64.gzip"),
                                                 reset);
    const auto frame = join({bytes_of("CK"), ::test::read_file(TESTDATA_DIR / "inflate" / "64.raw")});
    check_reuse_after_failure<mszip_decompressor>(mszip, frame, reset);
    check_reuse_after_failure<mszip_decompressor>(mszip, frame, [](auto& decoder) { decoder.next_frame(); });
}

TEST_CASE("Gzip input that ends early is InputBufferUnderflow in every member") {
    const auto one = ::test::read_file(GZ_DIR / "one.gz");
    const auto members = ::test::read_file(GZ_DIR / "two.gz");
    REQUIRE(one.size() == 33);
    const auto underflow = failure(error_code::InputBufferUnderflow);
    // Cut inside the fixed header, before and inside the DEFLATE body, alone and after
    // complete members; then inside a file name.
    for (size_t size : {1u, 2u, 3u, 9u, 10u, 11u, 24u}) {
        CAPTURE(size);
        const auto cut = byte_span(one).first(size);
        check_codec<gzip_decompressor>(cut, underflow, make_gzip_istream);
        check_codec<gzip_decompressor>(join({members, cut}), underflow, make_gzip_istream);
    }
    const byte_vector named{0x1f, 0x8b, 8, 8, 0, 0, 0, 0, 0, 3, 'n', 'a'};
    check_codec<gzip_decompressor>(named, underflow, make_gzip_istream);
    check_codec<gzip_decompressor>(join({members, named}), underflow, make_gzip_istream);

    gzip_decompressor decoder;
    byte_vector output(64);
    for (auto [size, message] : {std::pair<size_t, const char*>{5, "Truncated gzip header"},
                                 {24, "Incomplete DEFLATE stream"}}) {
        CAPTURE(size);
        decoder.reset();
        auto result = decoder.decompress(byte_span(one).first(size), output);
        ::test::check_error(result, error_code::InputBufferUnderflow);
        CHECK(std::string(result.error().message()) == message);
    }
}

TEST_CASE("Gzip members of another compression method are UnsupportedCompression") {
    auto method = ::test::read_file(GZ_DIR / "one.gz");
    const auto members = ::test::read_file(GZ_DIR / "two.gz");
    method[2] = 9;
    const auto unsupported = failure(error_code::UnsupportedCompression);
    check_codec<gzip_decompressor>(method, unsupported, make_gzip_istream);
    check_codec<gzip_decompressor>(join({members, method}), unsupported, make_gzip_istream);
    check_codec<gzip_decompressor>(join({members, byte_vector{0x1f, 0x8b, 9}}), unsupported, make_gzip_istream);
    gzip_decompressor decoder;
    byte_vector output(64);
    auto result = decoder.decompress(method, output);
    REQUIRE_FALSE(result);
    CHECK(std::string(result.error().message()) == "Unsupported gzip compression method 9");
}

TEST_CASE("Raw and zlib DEFLATE input that ends early is InputBufferUnderflow") {
    for (const char* name : {"64.raw", "6000.raw", "64.zlib", "6000.zlib"}) {
        const std::string file = name;
        CAPTURE(file);
        const auto whole = ::test::read_file(TESTDATA_DIR / "inflate" / file);
        REQUIRE(whole.size() > 16);
        const bool zlib = file.ends_with(".zlib");
        for (size_t size : {size_t{1}, whole.size() / 2, whole.size() - 1}) {
            CAPTURE(size);
            const auto cut = byte_span(whole).first(size);
            if (zlib) {
                check_codec<zlib_decompressor>(cut, failure(error_code::InputBufferUnderflow), make_zlib_istream);
            } else {
                check_codec<inflate_decompressor>(cut, failure(error_code::InputBufferUnderflow),
                                                  make_inflate_istream);
            }
        }
    }
    inflate_decompressor decoder;
    byte_vector output(64 * 1024);
    const auto raw = ::test::read_file(TESTDATA_DIR / "inflate" / "6000.raw");
    auto result = decoder.decompress(byte_span(raw).first(raw.size() / 2), output);
    ::test::check_error(result, error_code::InputBufferUnderflow);
    CHECK(std::string(result.error().message()) == "Incomplete DEFLATE stream");
}

namespace {
    // A file cut inside its trailer, where the codec library may already have produced every
    // output byte, fails as truncated when decompress() has exactly the decoded size or more.
    template<class Decoder>
    void check_cut_trailer_at_exact_size(const std::filesystem::path& file, const std::string& expected,
                                         const std::string& codec) {
        CAPTURE(file);
        const auto whole = ::test::read_file(file);
        Decoder decoder;
        const auto valid = decode_exact(decoder, whole, expected.size());
        CHECK_MESSAGE((!valid.code && valid.output == expected), describe(valid));
        for (size_t cut : {1u, 2u, 4u, 8u}) {
            REQUIRE(whole.size() > cut);
            const auto input = byte_span(whole).first(whole.size() - cut);
            for (size_t extra : {0u, 1u}) {
                CAPTURE(cut);
                CAPTURE(extra);
                decoder.reset();
                const auto outcome = decode_exact(decoder, input, expected.size() + extra);
                CHECK_MESSAGE(outcome.code == error_code::InputBufferUnderflow, describe(outcome));
                CHECK(outcome.message == "Unexpected end of " + codec + " input");
            }
        }
    }
}

TEST_CASE("decompress() into the exact size reports a file cut inside its trailer as truncated") {
    const auto license_bytes = ::test::read_file(LICENSE_FILE);
    const std::string license(license_bytes.begin(), license_bytes.end());
#ifdef CRATE_WITH_XZ
    check_cut_trailer_at_exact_size<xz_decompressor>(XZ_DIR / "LICENSE.xz", license, "xz");
    check_cut_trailer_at_exact_size<xz_decompressor>(XZ_DIR / "two.xz", TWO_MEMBERS, "xz");
    check_cut_trailer_at_exact_size<lzma_decompressor>(XZ_DIR / "one.lzma", "first member\n", "lzma");
#endif
#ifdef CRATE_WITH_ZSTD
    check_cut_trailer_at_exact_size<zstd_decompressor>(ZSTD_DIR / "LICENSE.zst", license, "zstd");
    check_cut_trailer_at_exact_size<zstd_decompressor>(ZSTD_DIR / "two.zst", TWO_MEMBERS, "zstd");
#endif
#ifdef CRATE_WITH_BZIP2
    check_cut_trailer_at_exact_size<bzip2_decompressor>(BZ2_DIR / "LICENSE.bz2", license, "bzip2");
    check_cut_trailer_at_exact_size<bzip2_decompressor>(BZ2_DIR / "two.bz2", TWO_MEMBERS, "bzip2");
#endif
    // gzip has its own messages for a cut trailer.
    for (const char* name : {"LICENSE.gz", "two.gz"}) {
        const auto whole = ::test::read_file(GZ_DIR / name);
        const auto expected = std::string(name) == "two.gz" ? TWO_MEMBERS : license;
        for (size_t cut : {1u, 2u, 4u, 8u}) {
            CAPTURE(name);
            CAPTURE(cut);
            gzip_decompressor decoder;
            const auto outcome = decode_exact(decoder, byte_span(whole).first(whole.size() - cut), expected.size());
            CHECK_MESSAGE(outcome.code == error_code::InputBufferUnderflow, describe(outcome));
        }
    }
}

namespace {
    // A compressed stream cut short fails at final input with InputBufferUnderflow and a
    // message naming its codec, whole and fed one byte per call.
    void check_unexpected_end(decompressor& decoder, byte_span cut, size_t room, const std::string& message) {
        CAPTURE(message);
        CAPTURE(cut.size());
        byte_vector output(room);
        decoder.reset();
        auto whole = decoder.decompress(cut, output);
        ::test::check_error(whole, error_code::InputBufferUnderflow);
        CHECK(std::string(whole.error().message()) == message);

        decoder.reset();
        auto* bounded = dynamic_cast<bounded_decompressor*>(&decoder);
        if (bounded) bounded->set_expected_output_size(room);
        size_t read = 0;
        size_t written = 0;
        size_t available = 0;
        std::optional<error> failure;
        for (size_t calls = 0; calls < 4 * cut.size() + room + 8; ++calls) {
            available = std::min(available + 1, cut.size());
            const bool final = available == cut.size();
            auto step = decoder.decompress_some(cut.subspan(read, available - read),
                                                mutable_byte_span(output).subspan(written), final);
            if (!step) {
                failure = step.error();
                break;
            }
            read += step->bytes_read;
            written += step->bytes_written;
            REQUIRE_FALSE(step->finished());
        }
        if (bounded) bounded->clear_expected_output_size();
        REQUIRE(failure);
        CHECK(failure->code() == error_code::InputBufferUnderflow);
        CHECK(std::string(failure->message()) == message);
    }
}

TEST_CASE("Every codec stream that ends early is InputBufferUnderflow with a message naming its codec") {
    const auto license = ::test::read_file(LICENSE_FILE);
    {
        rnc_decompressor decoder;
        for (const char* name : {"test_method1.rnc", "test_method2.rnc"}) {
            const auto packed = ::test::read_file(::test::rnc_dir() / name);
            check_unexpected_end(decoder, byte_span(packed).first(packed.size() / 2), 4096,
                                 "Unexpected end of RNC data");
        }
    }
    {
        diet_decompressor decoder;
        const auto packed = ::test::read_file(TESTDATA_DIR / "diet" / "sprites.c");
        check_unexpected_end(decoder, byte_span(packed).first(packed.size() / 2), 1 << 20,
                             "Unexpected end of DIET data");
    }
    {
        mszip_decompressor decoder;
        const auto raw = ::test::read_file(TESTDATA_DIR / "inflate" / "64.raw");
        const auto frame = join({bytes_of("CK"), raw});
        check_unexpected_end(decoder, byte_span(frame).first(1), 32768, "Unexpected end of MSZIP data");
        check_unexpected_end(decoder, byte_span(frame).first(frame.size() / 2), 32768, "Unexpected end of MSZIP data");
    }
    {
        // KWAJ method 3 (LZSS) and method 4 (MSZIP) payloads cut inside their data: one
        // byte is less than any LZSS token.
        kwaj_decompressor decoder;
        auto header = [](u8 method) { return byte_vector{'K', 'W', 'A', 'J', 0x88, 0xF0, 0x27, 0xD1, method, 0, 14, 0, 0, 0}; };
        check_unexpected_end(decoder, join({header(kwaj::LZH), byte_vector{0xFF}}), 1 << 16,
                             "Unexpected end of KWAJ LZSS data");
        const auto mszip = header(kwaj::MSZIP);
        check_unexpected_end(decoder, join({mszip, byte_vector{0x09}}), 1 << 16, "Incomplete KWAJ MSZIP block");
        check_unexpected_end(decoder, join({mszip, byte_vector{0x09, 0x00, 'C'}}), 1 << 16,
                             "Unexpected end of MSZIP data");
    }
    {
        // ace_lz.cc's LICENSE member, as the ACE tests read it.
        const auto data = ::test::read_file(TESTDATA_DIR / "ace" / "license1.ace");
        REQUIRE(data.size() >= 95 + 3952);
        const auto payload = byte_span(data).subspan(95, 3952);
        ace_lz_decompressor decoder;
        decoder.set_dictionary_size(1u << 20);
        for (size_t size : {size_t{7}, payload.size() / 2}) {
            check_unexpected_end(decoder, payload.first(size), license.size(), "Unexpected end of ACE LZ77 data");
        }
    }
    {
        // A literal 'A', then a set bit that begins another literal's prefix.
        arj_method4_decompressor decoder;
        check_unexpected_end(decoder, byte_vector{0x20, 0x81}, 16, "Unexpected end of ARJ method 4 data");
    }
    {
        const auto data = ::test::read_file(LHA_DIR / "lha213" / "lh5.lzh");
        auto archive = lha_archive::open(data);
        REQUIRE(archive);
        const auto& entry = (*archive)->files().front();
        REQUIRE(entry.folder_offset + entry.compressed_size <= data.size());
        const auto payload = byte_span(data).subspan(entry.folder_offset, entry.compressed_size);
        lzh_decompressor decoder(lzh_format::LH5);
        check_unexpected_end(decoder, payload.first(payload.size() / 2), static_cast<size_t>(entry.uncompressed_size),
                             "Unexpected end of LZH data");
    }
    {
        // No E8 translation, then an uncompressed block of 18 bytes whose bytes end early:
        // its header in two 16-bit words, R0-R2, then 14 of the bytes.
        const auto block = join({byte_vector{0x00, 0x30, 0x20, 0x01, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0},
                                 bytes_of("uncompressed b")});
        lzx_decompressor decoder(15);
        check_unexpected_end(decoder, block, 64, "Unexpected end of LZX data");
    }
    {
        auto decoder = quantum_decompressor::create(10);
        REQUIRE(decoder);
        check_unexpected_end(**decoder, byte_vector{0x00}, 64, "Unexpected end of Quantum data");
    }
    {
        explode_decompressor decoder;
        check_unexpected_end(decoder, byte_vector{0x00}, 64, "PKWARE: input too short");
    }
}

TEST_CASE("DEFLATE decoders reject the codes and distances zlib rejects in the data, at every split") {
    // make_codes.py: zlib rejects all but code-dist1-used.raw. MSZIP reports distance codes
    // as match distances, and like zlib fails a first frame that reaches before its start.
    struct row {
        const char* file;
        std::optional<std::string> output;
        error_code mszip_code;
        std::optional<std::string> mszip_output;
    };
    const row rows[] = {
        {"code-eob2-nonfinal.raw", std::nullopt, error_code::CorruptData, std::nullopt},
        {"code-dist2-nonfinal.raw", std::nullopt, error_code::CorruptData, std::nullopt},
        {"code-dist-empty.raw", std::nullopt, error_code::InvalidMatchDistance, std::nullopt},
        {"code-dist1-unused.raw", std::nullopt, error_code::InvalidMatchDistance, std::nullopt},
        {"code-dist1-used.raw", "AAAA", error_code::CorruptData, "AAAA"},
        {"code-fixed-length-286.raw", std::nullopt, error_code::CorruptData, std::nullopt},
        {"code-fixed-distance-30.raw", std::nullopt, error_code::InvalidMatchDistance, std::nullopt},
        {"code-too-far.raw", std::nullopt, error_code::CorruptData, std::nullopt},
    };
    for (const auto& r : rows) {
        const std::string file = r.file;
        CAPTURE(file);
        const auto raw = ::test::read_file(TESTDATA_DIR / "inflate" / file);
        REQUIRE_FALSE(raw.empty());
        const auto expected = r.output ? text(*r.output) : failure(error_code::CorruptData);
        const std::string output = r.output.value_or("");
        check_codec<inflate_decompressor>(raw, expected, make_inflate_istream);
        check_codec<zlib_decompressor>(zlib_around(raw, output), expected, make_zlib_istream);
        check_codec<gzip_decompressor>(gzip_around(raw, output), expected, make_gzip_istream);
        const auto framed = r.mszip_output ? text(*r.mszip_output) : failure(r.mszip_code);
        check_codec<mszip_decompressor>(join({bytes_of("CK"), raw}), framed, mszip_istream);
        check_codec<kwaj_decompressor>(kwaj_around(raw), framed, kwaj_istream);
        auto zip = zip_archive::open(zip_around(raw, output));
        REQUIRE(zip);
        auto member = (*zip)->extract((*zip)->files().front());
        if (r.output) {
            CHECK(member.has_value());
            if (member) CHECK(std::string(member->begin(), member->end()) == *r.output);
        } else {
            ::test::check_error(member, error_code::CorruptData);
        }
    }
}

TEST_CASE("byte_vector_istream rejects a seek outside its data, however far") {
    byte_vector_istream stream(byte_vector{'A', 'B', 'C', 'D', 'E'});
    auto* buf = stream.rdbuf();
    const std::streampos failed(std::streamoff(-1));
    constexpr auto far = std::numeric_limits<std::streamoff>::max();
    constexpr auto far_back = std::numeric_limits<std::streamoff>::min();
    REQUIRE(buf->pubseekoff(2, std::ios::beg, std::ios::in) == std::streampos(2));
    const std::pair<std::streamoff, std::ios::seekdir> outside[] = {
        {6, std::ios::beg},   {-1, std::ios::beg},       {far, std::ios::beg}, {far_back, std::ios::beg},
        {4, std::ios::cur},   {-3, std::ios::cur},       {far, std::ios::cur}, {far_back, std::ios::cur},
        {1, std::ios::end},   {-6, std::ios::end},       {far, std::ios::end}, {far_back, std::ios::end},
        {far / 2 + 1, std::ios::cur}, {far_back / 2, std::ios::cur},
    };
    for (const auto& [off, dir] : outside) {
        CAPTURE(off);
        CAPTURE(static_cast<int>(dir));
        CHECK(buf->pubseekoff(off, dir, std::ios::in) == failed);
        CHECK(buf->pubseekoff(0, std::ios::cur, std::ios::in) == std::streampos(2));
    }
    // Both ends of the data are inside.
    CHECK(buf->pubseekoff(3, std::ios::cur, std::ios::in) == std::streampos(5));
    CHECK(stream.peek() == std::char_traits<char>::eof());
    stream.clear();
    CHECK(buf->pubseekoff(-5, std::ios::end, std::ios::in) == std::streampos(0));
    CHECK(stream.get() == 'A');
}

namespace {
    byte_vector letters(std::string_view text) {
        return byte_vector(text.begin(), text.end());
    }

    void check_moved_from(byte_vector_istream& moved) {
        CHECK(moved.rdbuf() == nullptr);
        CHECK(moved.bad());
        CHECK(moved.get() == std::char_traits<char>::eof());
        CHECK(moved.fail());
        CHECK(read_all(moved).empty());
    }

    // Hands use() a stream move-constructed from `from`. A template, so that a stream type
    // without a move constructor still builds and fails the check instead.
    template <typename Stream, typename Use>
    void with_moved(Stream& from, Use use) {
        if constexpr (std::is_move_constructible_v<Stream>) {
            Stream to(std::move(from));
            use(to);
        } else {
            FAIL_CHECK("the stream cannot be move-constructed");
        }
    }
}

TEST_CASE("A moved-from byte_vector_istream reads nothing, and the stream it moved to reads on") {
    SUBCASE("construction") {
        byte_vector_istream first(letters("abcde"));
        CHECK(first.get() == 'a');
        with_moved(first, [&](byte_vector_istream& second) {
            REQUIRE(second.rdbuf() != nullptr);
            CHECK(second.good());
            CHECK(second.get() == 'b');
            check_moved_from(first);
            CHECK(read_all(second) == "cde");
            second.clear();
            CHECK(second.seekg(0).good());
            CHECK(read_all(second) == "abcde");
        });
        // The data went with the stream that has now gone.
        check_moved_from(first);
    }
    SUBCASE("construction keeps the state") {
        byte_vector_istream first(letters("ab"));
        CHECK(read_all(first) == "ab");
        CHECK(first.peek() == std::char_traits<char>::eof());
        with_moved(first, [](byte_vector_istream& second) {
            REQUIRE(second.rdbuf() != nullptr);
            CHECK(second.eof());
            second.clear();
            CHECK(second.seekg(1).get() == 'b');
        });
    }
    SUBCASE("assignment") {
        byte_vector_istream first(letters("abcde"));
        byte_vector_istream second(letters("xyz"));
        CHECK(first.get() == 'a');
        CHECK(second.get() == 'x');
        auto* const buffer = second.rdbuf();
        {
            byte_vector_istream third(letters("123"));
            third = std::move(first);
            REQUIRE(third.rdbuf() != nullptr);
            CHECK(third.get() == 'b');
            check_moved_from(first);
            second = std::move(third);
            check_moved_from(third);
        }
        CHECK(second.rdbuf() == buffer);
        CHECK(second.good());
        CHECK(read_all(second) == "cde");
        check_moved_from(first);
    }
    SUBCASE("a moved-from stream moves on as one, and takes new data") {
        byte_vector_istream first(letters("abc"));
        with_moved(first, [&](byte_vector_istream& second) {
            with_moved(first, [&](byte_vector_istream& third) {
                REQUIRE(third.bad());
                CHECK(third.get() == std::char_traits<char>::eof());
                third = std::move(second);
                CHECK(third.good());
                CHECK(read_all(third) == "abc");
            });
        });
        first = byte_vector_istream(letters("de"));
        CHECK(first.good());
        CHECK(read_all(first) == "de");
    }
    SUBCASE("a moved-from stream throws nothing for the exceptions it asked for") {
        byte_vector_istream first(letters("abc"));
        first.exceptions(std::ios::badbit);
        with_moved(first, [&](byte_vector_istream& second) {
            CHECK(second.exceptions() == std::ios::badbit);
            CHECK(first.exceptions() == std::ios::goodbit);
            check_moved_from(first);
        });
    }
    SUBCASE("stream buffer") {
        byte_vector_istreambuf first(letters("abcde"));
        CHECK(first.sbumpc() == 'a');
        {
            byte_vector_istreambuf second(std::move(first));
            CHECK(first.sgetc() == std::char_traits<char>::eof());
            CHECK(first.in_avail() == 0);
            CHECK(second.sbumpc() == 'b');
            CHECK(second.pubseekoff(0, std::ios::end, std::ios::in) == std::streampos(5));
            CHECK(second.pubseekoff(-4, std::ios::cur, std::ios::in) == std::streampos(1));
            std::istream reader(&second);
            CHECK(read_all(reader) == "bcde");

            byte_vector_istreambuf third(letters("xyz"));
            CHECK(third.sbumpc() == 'x');
            CHECK(second.pubseekoff(2, std::ios::beg, std::ios::in) == std::streampos(2));
            third = std::move(second);
            CHECK(second.sgetc() == std::char_traits<char>::eof());
            CHECK(second.in_avail() == 0);
            CHECK(third.pubseekoff(0, std::ios::cur, std::ios::in) == std::streampos(2));
            CHECK(third.sbumpc() == 'c');
            CHECK(third.pubseekoff(-2, std::ios::end, std::ios::in) == std::streampos(3));
            CHECK(third.sbumpc() == 'd');
        }
        CHECK(first.sgetc() == std::char_traits<char>::eof());
        CHECK(first.in_avail() == 0);
        CHECK(first.pubseekoff(0, std::ios::end, std::ios::in) == std::streampos(0));
        CHECK(first.sgetc() == std::char_traits<char>::eof());
    }
}

namespace {
    // A raw DEFLATE stored block holding "hello".
    std::string deflated_hello() { return std::string("\x01\x05\x00\xFA\xFF", 5) + "hello"; }
}

TEST_CASE("Decompressing streams without an error report an empty one") {
    std::istringstream source(deflated_hello());
    idecompressing_stream stream(source, std::make_unique<inflate_decompressor>());
    // Before any read, then after the whole output.
    for (int pass = 0; pass < 2; ++pass) {
        CAPTURE(pass);
        if (pass) CHECK(read_all(stream) == "hello");
        CHECK_FALSE(stream.has_decompression_error());
        const auto& none = stream.decompression_error();
        CHECK(none.code() == error_code::Success);
        if (none.code() == error_code::Success) CHECK(none.message().empty());
    }
    std::istringstream other(deflated_hello());
    decompressing_streambuf buf(other, std::make_unique<inflate_decompressor>());
    CHECK_FALSE(buf.has_error());
    CHECK(buf.last_error().code() == error_code::Success);
}

TEST_CASE("A moved-from decompressing stream reads nothing and reports no error") {
    auto check_moved_from = [](idecompressing_stream& moved) {
        CHECK_FALSE(moved.has_decompression_error());
        CHECK(moved.decompression_error().code() == error_code::Success);
        CHECK(moved.get() == std::char_traits<char>::eof());
        CHECK(moved.fail());
    };
    SUBCASE("construction") {
        std::istringstream source(deflated_hello());
        idecompressing_stream first(source, std::make_unique<inflate_decompressor>());
        CHECK(first.get() == 'h');
        idecompressing_stream second(std::move(first));
        check_moved_from(first);
        CHECK(read_all(second) == "ello");
        CHECK_FALSE(second.has_decompression_error());
    }
    SUBCASE("assignment") {
        std::istringstream source(deflated_hello());
        std::istringstream replaced(deflated_hello());
        idecompressing_stream first(source, std::make_unique<inflate_decompressor>());
        idecompressing_stream second(replaced, std::make_unique<inflate_decompressor>());
        CHECK(second.get() == 'h');
        second = std::move(first);
        check_moved_from(first);
        CHECK(read_all(second) == "hello");
    }
    SUBCASE("stream buffer") {
        std::istringstream source(deflated_hello());
        decompressing_streambuf first(source, std::make_unique<inflate_decompressor>());
        CHECK(first.sbumpc() == 'h');
        decompressing_streambuf second(std::move(first));
        CHECK(first.sgetc() == std::char_traits<char>::eof());
        CHECK_FALSE(first.has_error());
        CHECK(first.last_error().code() == error_code::Success);
        std::istream reader(&second);
        CHECK(read_all(reader) == "ello");

        std::istringstream again(deflated_hello());
        decompressing_streambuf third(again, std::make_unique<inflate_decompressor>());
        second = std::move(third);
        CHECK(third.sgetc() == std::char_traits<char>::eof());
        reader.clear();
        CHECK(read_all(reader) == "hello");
    }
}
