#include "temp_directory.hh"
#include "fixture_io.hh"
#ifdef CRATE_WITH_BROTLI
#include <crate/compression/brotli.hh>
#endif
#include <doctest/doctest.h>
#include <crate/test_config.hh>
#include <crate/core/system.hh>
#include <crate/compression/streams.hh>
#include <crate/compression/inflate.hh>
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
#include <sstream>
#include <fstream>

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
        REQUIRE_FALSE(missing.has_value());
        CHECK(missing.error().code() == error_code::FileNotFound);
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
        CHECK_FALSE(result.has_value());
        CHECK(result.error().code() == error_code::ReadError);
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
// open(std::istream&) on archive classes — using specific known-good files
// ============================================================================

TEST_SUITE("Archive open(istream)") {
    TEST_CASE("ZIP: open from istream") {
        auto path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(path));

        std::ifstream file(path, std::ios::binary);
        REQUIRE(file.good());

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

    TEST_CASE("ZIP: open deflated from istream") {
        auto path = ZIP_DIR / "deflated.zip";
        REQUIRE(std::filesystem::exists(path));

        std::ifstream file(path, std::ios::binary);
        auto archive = zip_archive::open(file);
        REQUIRE(archive.has_value());

        auto& files = (*archive)->files();
        REQUIRE(files.size() >= 1);

        auto content = (*archive)->extract(files[0]);
        REQUIRE(content.has_value());
        std::string text(content->begin(), content->end());
        CHECK(text == "This is a test file for ZIP archive testing.\n");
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
        REQUIRE_FALSE(stream_error.has_value());
        REQUIRE_FALSE(span_error.has_value());
        CHECK(stream_error.error().code() == span_error.error().code());
    }

    TEST_CASE("Path, memory and stream listings and extracted bytes agree") {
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

    TEST_CASE("extract_stream from istream-opened archive") {
        auto path = ZIP_DIR / "stored.zip";
        REQUIRE(std::filesystem::exists(path));

        std::ifstream file(path, std::ios::binary);
        auto archive = zip_archive::open(file);
        REQUIRE(archive.has_value());
        verify_extract_stream(**archive, "ZIP-via-istream");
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
        REQUIRE_FALSE(result);
        CHECK(result.error().code() == error_code::CorruptData);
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
            CHECK_FALSE(result.has_value());
            if (!result) CHECK(result.error().code() == error_code::OutputBufferOverflow);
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
    REQUIRE_FALSE(result.has_value());
    CHECK(result.error().code() == error_code::ReadError);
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
