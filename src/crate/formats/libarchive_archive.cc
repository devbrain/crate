#include <crate/formats/libarchive_archive.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/crc.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <archive.h>
#include <archive_entry.h>
#include <algorithm>
#include <array>
#include <cctype>
#include <clocale>
#include <cstdio>
#include <cstring>
#include <list>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#if !defined(_WIN32)
#include <locale.h>
#endif

// Use explicit struct keyword to avoid conflict with crate::archive class
using la_archive = struct archive;
using la_archive_entry = struct archive_entry;

namespace crate {

namespace {
    // Bytes a reader may append to the input, to tell a failure the input's end caused
    // from one a header or data bad by itself causes: only the first changes with what
    // follows the end. CR LF pairs end a text header such as WARC's; zeros fill a binary
    // header and end tar.
    enum class padding { none, crlf, zeros };
    constexpr size_t PADDING_SIZE = 65536;

    const char* padding_bytes(padding kind) {
        static const auto crlf = [] {
            std::array<char, PADDING_SIZE> bytes{};
            for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = (i % 2 != 0) ? '\n' : '\r';
            return bytes;
        }();
        static const std::array<char, PADDING_SIZE> zeros{};
        return kind == padding::crlf ? crlf.data() : zeros.data();
    }

    // The most a read callback gives at once.
    constexpr size_t READ_BLOCK = 65536;

    // What a read callback gives past the input's last byte: the padding, if asked for, then
    // the end. To a reader that seeks, the padding is the input's tail.
    struct input_end {
        padding pad = padding::none;
        // libarchive asked for more after the last byte, or where the input ends: it asks that
        // before any seek and refuses a seek past the end without reading there.
        bool reached = false;

        [[nodiscard]] u64 padding_size() const { return pad == padding::none ? 0 : PADDING_SIZE; }

        // The padding from `offset` into it, or nothing at its end.
        la_ssize_t read(const void** buffer, u64 offset) {
            reached = true;
            if (offset >= padding_size()) return 0;
            *buffer = padding_bytes(pad) + offset;
            return static_cast<la_ssize_t>(padding_size() - offset);
        }
    };

    constexpr const char* SEEK_FAILED = "Failed to seek in the input";

    la_int64_t seek_failed(la_archive* archive) {
        constexpr int errno_misc = -1; // libarchive's ARCHIVE_ERRNO_MISC, which archive.h leaves out
        archive_set_error(archive, errno_misc, "%s", SEEK_FAILED);
        return ARCHIVE_FATAL;
    }

    // Custom read callback data for memory-backed archives
    struct memory_read_data {
        const byte* data;
        size_t size;
        u64 pos; // Where the next read starts; past `size` inside the padding
        input_end end{};
    };

    la_ssize_t memory_read_callback(la_archive*, void* client_data, const void** buffer) {
        auto* rd = static_cast<memory_read_data*>(client_data);
        if (rd->pos >= rd->size) {
            const la_ssize_t n = rd->end.read(buffer, rd->pos - rd->size);
            rd->pos += static_cast<u64>(n);
            return n;
        }
        *buffer = rd->data + rd->pos;
        const u64 to_read = std::min<u64>(rd->size - rd->pos, READ_BLOCK);
        rd->pos += to_read;
        return static_cast<la_ssize_t>(to_read);
    }

    // libarchive seeks in a 7-Zip archive to its header and back to the packed streams, and
    // in ISO 9660 and XAR to data that comes before what it read last.
    la_int64_t memory_seek_callback(la_archive* archive, void* client_data, la_int64_t offset, int whence) {
        auto* rd = static_cast<memory_read_data*>(client_data);
        if (whence == SEEK_END) rd->end.reached = true;
        const auto target = detail::seek_position(offset, whence, rd->pos, rd->size + rd->end.padding_size());
        if (!target) return seek_failed(archive);
        rd->pos = *target;
        return static_cast<la_int64_t>(*target);
    }

    // Skips forward, never past the input's last byte: libarchive reads the rest of the skip,
    // so a skip past the end fails as reading there does, naming the bytes it lacks. Without
    // a skip callback, libarchive would seek past the end instead, a failed seek.
    la_int64_t memory_skip_callback(la_archive*, void* client_data, la_int64_t request) {
        auto* rd = static_cast<memory_read_data*>(client_data);
        if (request <= 0 || rd->pos >= rd->size) return 0;
        const u64 n = std::min<u64>(static_cast<u64>(request), rd->size - rd->pos);
        rd->pos += n;
        return static_cast<la_int64_t>(n);
    }

    int memory_close_callback(la_archive*, void*) {
        return ARCHIVE_OK;
    }

    // Custom read callback data for istream-backed archives
    struct istream_read_data {
        std::istream* stream = nullptr;
        std::streampos start{}; // Where the input starts in the stream
        std::array<char, READ_BLOCK> buffer{};
        u64 pos = 0; // Where the next read starts; past the input inside the padding
        // The input's size: from the start when the stream can seek to its end, which the
        // seek and skip callbacks need, otherwise once a read reaches the end.
        std::optional<u64> size;
        bool lost = false; // A seek failed and so did the return to where the stream stood
        input_end end{};

        // Moves the stream to `offset` into the input. When it fails, the stream goes back to
        // where it stood or, failing that, reads nothing more.
        [[nodiscard]] bool seek_to(u64 offset) {
            if (move_to(offset)) return true;
            lost = !move_to(std::min(pos, *size));
            return false;
        }

    private:
        [[nodiscard]] bool move_to(u64 offset) {
            stream->clear();
            stream->seekg(start + static_cast<std::streamoff>(offset));
            if (!stream->fail()) return true;
            stream->clear();
            return false;
        }
    };

    la_ssize_t istream_read_callback(la_archive* archive, void* client_data, const void** buf) {
        auto* rd = static_cast<istream_read_data*>(client_data);
        if (rd->lost) return seek_failed(archive);
        if (!rd->size || rd->pos < *rd->size) {
            const u64 want = rd->size ? std::min<u64>(*rd->size - rd->pos, READ_BLOCK) : READ_BLOCK;
            rd->stream->read(rd->buffer.data(), static_cast<std::streamsize>(want));
            const auto n = rd->stream->gcount();
            if (n > 0) {
                rd->pos += static_cast<u64>(n);
                *buf = rd->buffer.data();
                return static_cast<la_ssize_t>(n);
            }
            rd->size = rd->pos;
        }
        const la_ssize_t n = rd->end.read(buf, rd->pos - *rd->size);
        rd->pos += static_cast<u64>(n);
        return n;
    }

    // As memory_seek_callback, for a stream whose size is known.
    la_int64_t istream_seek_callback(la_archive* archive, void* client_data, la_int64_t offset, int whence) {
        auto* rd = static_cast<istream_read_data*>(client_data);
        if (whence == SEEK_END) rd->end.reached = true;
        const u64 size = *rd->size;
        const auto target = detail::seek_position(offset, whence, rd->pos, size + rd->end.padding_size());
        if (!target || !rd->seek_to(std::min(*target, size))) return seek_failed(archive);
        rd->pos = *target;
        return static_cast<la_int64_t>(*target);
    }

    // As memory_skip_callback; libarchive reads what a stream fails to skip.
    la_int64_t istream_skip_callback(la_archive*, void* client_data, la_int64_t request) {
        auto* rd = static_cast<istream_read_data*>(client_data);
        const u64 size = *rd->size;
        if (request <= 0 || rd->pos >= size) return 0;
        const u64 n = std::min<u64>(static_cast<u64>(request), size - rd->pos);
        if (!rd->seek_to(rd->pos + n)) return 0;
        rd->pos += n;
        return static_cast<la_int64_t>(n);
    }

    int istream_close_callback(la_archive*, void*) {
        return ARCHIVE_OK;
    }

    // A decoded member, shared by the cache and the streams reading it.
    using shared_member = std::shared_ptr<byte_vector>;

    // The most recently used decoded members, at most MAX_MEMBERS of them holding at
    // most `limit` bytes in total.
    class member_cache {
        public:
            static constexpr size_t MAX_MEMBERS = 16;

            explicit member_cache(size_t limit)
                : limit_(limit) {
            }

            void set_limit(size_t limit) {
                limit_ = limit;
                evict(0);
            }

            [[nodiscard]] shared_member find(u32 index) {
                const auto it = locate(index);
                if (it == members_.end()) return nullptr;
                members_.splice(members_.begin(), members_, it);
                return it->data;
            }

            // Removes the member from the cache and returns it, if it was there.
            [[nodiscard]] shared_member take(u32 index) {
                const auto it = locate(index);
                if (it == members_.end()) return nullptr;
                auto data = std::move(it->data);
                retained_ -= it->cost;
                members_.erase(it);
                return data;
            }

            void put(u32 index, shared_member data) {
                // A buffer grown by appending holds more than its size. An empty one
                // counts as a byte, so a zero limit keeps nothing.
                const size_t cost = std::max<size_t>(data->capacity(), 1);
                if (cost > limit_) return;
                (void)take(index);
                evict(cost);
                if (members_.size() == MAX_MEMBERS) evict_oldest();
                retained_ += cost;
                members_.push_front({index, cost, std::move(data)});
            }

        private:
            struct member {
                u32 index;
                size_t cost;
                shared_member data;
            };
            using list = std::list<member>;

            list::iterator locate(u32 index) {
                return std::find_if(members_.begin(), members_.end(),
                                    [index](const member& m) { return m.index == index; });
            }

            // Drops the least recently used members until `incoming` more bytes fit.
            void evict(size_t incoming) {
                while (!members_.empty() && retained_ + incoming > limit_) evict_oldest();
            }

            void evict_oldest() {
                retained_ -= members_.back().cost;
                members_.pop_back();
            }

            list members_; // Most recently used first
            size_t limit_;
            size_t retained_ = 0;
    };

    // Reads a decoded member without copying it; the stream keeps it alive after the
    // cache drops it.
    class shared_member_streambuf : public std::streambuf {
        public:
            explicit shared_member_streambuf(shared_member data)
                : data_(std::move(data)) {
                // The get area is only read, never written.
                auto* begin = reinterpret_cast<char*>(data_->data());
                setg(begin, begin, begin + data_->size());
            }

        protected:
            pos_type seekoff(off_type off, std::ios_base::seekdir dir, std::ios_base::openmode) override {
                // Positions are checked as integers: a pointer outside the member, even
                // one never dereferenced, is undefined.
                const off_type size = egptr() - eback();
                off_type base = 0;
                switch (dir) {
                    case std::ios_base::beg: base = 0; break;
                    case std::ios_base::cur: base = gptr() - eback(); break;
                    case std::ios_base::end: base = size; break;
                    default: return pos_type(off_type(-1));
                }
                if (off < -base || off > size - base) return pos_type(off_type(-1));
                setg(eback(), eback() + (base + off), egptr());
                return pos_type(base + off);
            }

            pos_type seekpos(pos_type pos, std::ios_base::openmode which) override {
                return seekoff(off_type(pos), std::ios_base::beg, which);
            }

        private:
            shared_member data_;
    };

    class shared_member_istream : public std::istream {
        public:
            explicit shared_member_istream(shared_member data)
                : std::istream(nullptr), buf_(std::move(data)) {
                rdbuf(&buf_);
            }

        private:
            shared_member_streambuf buf_;
    };

    // Convert libarchive filetype to our is_directory flag
    bool is_directory_entry(la_archive_entry* entry) {
        // AE_IFDIR uses old-style cast, so we compare directly with the value
        constexpr unsigned int dir_mode = 0040000;
        return archive_entry_filetype(entry) == dir_mode;
    }

    // libarchive converts member names to the character set of the calling thread's locale
    // and fails a name that set cannot hold, such as a UTF-8 name in the C locale, which a
    // program that never calls setlocale runs in. Reading under a UTF-8 locale for the
    // scope gives the names as UTF-8 whatever the process locale. Windows keeps the
    // process locale; libarchive holds names there in their wide form.
    class utf8_names {
    public:
        utf8_names(const utf8_names&) = delete;
        utf8_names& operator=(const utf8_names&) = delete;
#if defined(_WIN32)
        utf8_names() = default;
#else
        utf8_names() : previous_(utf8() ? uselocale(utf8()) : locale_t{}) {}
        ~utf8_names() {
            if (previous_) uselocale(previous_);
        }

    private:
        // Only the character type category changes, and only if such a locale exists.
        static locale_t utf8() {
            static const locale_t locale = [] {
                for (const char* name : {"C.UTF-8", "C.utf8", "en_US.UTF-8"}) {
                    if (const locale_t found = newlocale(LC_CTYPE_MASK, name, locale_t{})) return found;
                }
                return locale_t{};
            }();
            return locale;
        }

        locale_t previous_;
#endif
    };

    std::string libarchive_message(la_archive* archive) {
        const char* why = archive_error_string(archive);
        return why ? why : "unknown error";
    }

    // libarchive's message for the call that just failed, or "" without one.
    std::string last_message(la_archive* archive) {
        const char* why = archive_error_string(archive);
        return why ? why : "";
    }

    // libarchive texts that name why a call failed, each the start of the messages it
    // stands for: from archive_read_support_format_<name>.c as noted, and the "Truncated
    // ..." texts of archive_read.c and the format readers. A test pins every entry that
    // libarchive reaches, so a libarchive that rewords one fails that test rather than
    // moving archives to another code. `hex_follows`: only where a hex digit follows.
    struct libarchive_cause {
        std::string_view text;
        error_code code;
        bool hex_follows = false;
    };

    constexpr std::array LIBARCHIVE_CAUSES{
        libarchive_cause{"Encryption is not supported", error_code::EncryptionError},                  // rar5.c
        libarchive_cause{"RAR encryption support unavailable.", error_code::EncryptionError},          // rar.c
        libarchive_cause{"The archive header is encrypted, but currently not supported",
                         error_code::EncryptionError},                                                 // 7zip.c
        libarchive_cause{"The file content is encrypted, but currently not supported",
                         error_code::EncryptionError},                                                 // 7zip.c
        // 3.7.7 fails a folder with a crypto coder with the text above before it gets here.
        libarchive_cause{"Crypto codec not supported yet", error_code::EncryptionError},               // 7zip.c
        // Crate builds libarchive without liblzma, bzip2, zlib and zstd.
        libarchive_cause{"LZMA codec is unsupported", error_code::UnsupportedCompression},             // 7zip.c
        libarchive_cause{"BZ2 codec is unsupported", error_code::UnsupportedCompression},              // 7zip.c
        libarchive_cause{"DEFLATE codec is unsupported", error_code::UnsupportedCompression},          // 7zip.c
        libarchive_cause{"ZSTD codec is unsupported", error_code::UnsupportedCompression},             // 7zip.c
        // 7-Zip method chains libarchive's decoder does not take: a filter it applies only
        // through liblzma (Delta, PowerPC, IA-64, SPARC, ARM Thumb), a filter as the only
        // coder, a coder it does not know and more than two coders without BCJ2. rar5.c's
        // "Unsupported filter type: 0x.." is a corrupt filter record instead.
        libarchive_cause{"Unsupported filter ", error_code::UnsupportedCompression, true},             // 7zip.c
        libarchive_cause{"Unexpected codec ID: ", error_code::UnsupportedCompression},                 // 7zip.c
        libarchive_cause{"Unknown codec ID: ", error_code::UnsupportedCompression},                    // 7zip.c
        libarchive_cause{"The file content is encoded with many filters, but currently not supported",
                         error_code::UnsupportedCompression},                                          // 7zip.c
        libarchive_cause{"RAR solid archive support unavailable.", error_code::UnsupportedCompression}, // rar.c
        libarchive_cause{"Truncated ", error_code::TruncatedArchive},
        // A reader that seeks in a stream that cannot (archive_read.c), or a seek that fails.
        libarchive_cause{"Current client reader does not support seeking a device", error_code::SeekError},
        libarchive_cause{SEEK_FAILED, error_code::SeekError},
    };

    std::optional<error_code> libarchive_cause_of(std::string_view message) {
        const auto hex_at = [&](size_t at) {
            return at < message.size() && std::isxdigit(static_cast<unsigned char>(message[at])) != 0;
        };
        for (const auto& cause : LIBARCHIVE_CAUSES) {
            if (message.starts_with(cause.text) && (!cause.hex_follows || hex_at(cause.text.size()))) {
                return cause.code;
            }
        }
        return std::nullopt;
    }

    // Where a walk over the members stopped, after listing `listed` of them: at the end
    // libarchive reports, at a header it fails, or in the data of the last member listed,
    // with libarchive's message for that call.
    struct walk_stop {
        enum class at { end, header, data };
        u32 listed = 0;
        at where = at::end;
        std::string message;

        bool operator==(const walk_stop&) const = default;
    };

    // Where a walk over the input followed by padding stopped, and how far into the input
    // and the padding libarchive's reader stood then.
    struct replay_stop {
        walk_stop stop;
        u64 position = 0;
    };

    struct member_header {
        la_archive_entry* entry = nullptr; // nullptr after the last member
        bool warned = false;
    };

    // The next member's header, or nothing when libarchive fails it. A warning still gives
    // the member (libarchive warns of a name it cannot convert or of data it skipped to
    // find the header); any other failure fails the archive rather than ending it.
    std::optional<member_header> next_member(la_archive* archive) {
        member_header header;
        const int r = archive_read_next_header(archive, &header.entry);
        if (r == ARCHIVE_EOF) return member_header{};
        if ((r == ARCHIVE_OK || r == ARCHIVE_WARN) && header.entry) {
            header.warned = r == ARCHIVE_WARN;
            return header;
        }
        return std::nullopt;
    }

    // Skips the member's data. WARC's skip reports success when the input ends inside the
    // data but leaves the message of the read that failed, which counts as a failure.
    bool skip_member(la_archive* archive) {
        archive_clear_error(archive);
        const int r = archive_read_data_skip(archive);
        return r == ARCHIVE_WARN || (r == ARCHIVE_OK && archive_error_string(archive) == nullptr);
    }

    // libarchive's encryption flag, which a member it reads encrypted sets for good.
    bool encryption_flagged(la_archive* archive) {
        return archive_read_has_encrypted_entries(archive) == 1;
    }

    // A member's name: libarchive's form in the locale, which utf8_names makes UTF-8, or
    // its UTF-8 form, which libarchive converts from the wide name where it holds that.
    std::optional<std::string> member_name(la_archive_entry* entry) {
        if (const char* name = archive_entry_pathname(entry)) return name;
        if (const char* name = archive_entry_pathname_utf8(entry)) return name;
        return std::nullopt;
    }

    // The error for member data libarchive fails to read: what its message names that this
    // build or the input cannot do, as for a 7-Zip member whose method this build lacks,
    // otherwise corrupt data, as for data cut short.
    error data_error(la_archive* archive) {
        const std::string message = last_message(archive);
        const auto cause = libarchive_cause_of(message);
        if (cause && *cause != error_code::TruncatedArchive) return error{*cause, "Failed to read entry data: " + message};
        return error{error_code::CorruptData, "Failed to read entry data"};
    }

    // Directories and symbolic links hold no data of their own, whatever size they list.
    bool holds_no_data(la_archive_entry* entry) {
        constexpr unsigned int symlink_mode = 0120000; // AE_IFLNK
        return is_directory_entry(entry) || archive_entry_filetype(entry) == symlink_mode;
    }
}

struct libarchive_archive::impl {
    byte_vector data_;                        // For memory-backed open
    std::istream* source_stream_ = nullptr;   // For stream-backed open
    std::streampos stream_start_;             // Start position of source stream

    std::vector<file_entry> files_;
    std::string format_name_;

    // Each extraction reopens the archive and skips to the member, so members read
    // through extract_stream() are kept for the next request: up to 16 of them holding
    // 64 MiB in total by default. extract() moves a member out of the cache rather than
    // copying it, and extract_to() reads the cache without adding to it.
    static constexpr size_t DEFAULT_CACHE_LIMIT = 64ULL * 1024 * 1024;
    member_cache cache_{DEFAULT_CACHE_LIMIT};

    [[nodiscard]] bool has_stream() const { return source_stream_ != nullptr; }

    result_t<byte_vector> decode(u32 index) const;

    // The member's bytes, from the cache or decoded; `keep` caches a decoded member.
    result_t<shared_member> load(u32 index, bool keep) {
        if (auto cached = cache_.find(index)) return cached;
        auto decoded = decode(index);
        if (!decoded) return crate::make_unexpected(decoded.error());
        auto data = std::make_shared<byte_vector>(std::move(*decoded));
        if (keep) cache_.put(index, data);
        return data;
    }

    // Open a libarchive reader with the appropriate callbacks
    // Returns the reader and the callback data (caller must keep alive)
    struct reader_handle {
        la_archive* archive = nullptr;
        memory_read_data mem_rd{};
        istream_read_data stream_rd{};

        // Whether libarchive asked for more than the input holds, and whether its format
        // has consumed all of it.
        [[nodiscard]] bool input_ended() const { return mem_rd.end.reached || stream_rd.end.reached; }
        [[nodiscard]] bool input_consumed() const { return position() >= input_size(); }
        // Whether input_size() is the input's size before the input ended: memory, or a
        // stream that can seek to its end.
        [[nodiscard]] bool input_size_known() const { return !stream_rd.stream || stream_rd.size.has_value(); }
        // The input's size once the input ended, and how far libarchive's format consumed.
        [[nodiscard]] u64 input_size() const {
            return stream_rd.stream ? stream_rd.size.value_or(stream_rd.pos) : mem_rd.size;
        }
        [[nodiscard]] u64 position() const { return static_cast<u64>(archive_filter_bytes(archive, 0)); }

        ~reader_handle() { if (archive) archive_read_free(archive); }
        reader_handle() = default;
        reader_handle(const reader_handle&) = delete;
        reader_handle& operator=(const reader_handle&) = delete;
    };

    // The formats a reader takes: the walk's, or those and libarchive's CAB reader, in
    // a probe that reads no further than the first header.
    enum class formats { walk, with_cab };

    // `pad` follows the input with that padding.
    result_t<std::unique_ptr<reader_handle>> open_reader(padding pad = padding::none,
                                                         formats taken = formats::walk) const {
        auto h = std::make_unique<reader_handle>();
        h->archive = archive_read_new();
        if (!h->archive) {
            return crate::make_unexpected(error{error_code::CorruptData, "Failed to create archive reader"});
        }

        // archive_read_support_format_all's formats, in its order, except mtree and CAB: an
        // mtree file is a manifest of local files, which its reader can open for their data,
        // and libarchive's LZX decoder copies a match that reaches before a folder's first
        // byte from window memory it never wrote, which no CAB checksum covers (cab_archive
        // reads CAB). ZIP keeps its streaming reader only: the seeking one, which the seek
        // callback would enable, reads the central directory and so lists and fails
        // archives differently. A probe takes CAB where the order had it, as which formats
        // win depends on the order and on how far earlier ones read ahead.
        for (auto* support : {archive_read_support_format_ar, archive_read_support_format_cpio,
                              archive_read_support_format_empty, archive_read_support_format_lha,
                              archive_read_support_format_tar, archive_read_support_format_xar,
                              archive_read_support_format_warc, archive_read_support_format_7zip}) {
            support(h->archive);
        }
        if (taken == formats::with_cab) archive_read_support_format_cab(h->archive);
        for (auto* support : {archive_read_support_format_rar, archive_read_support_format_rar5,
                              archive_read_support_format_iso9660, archive_read_support_format_zip_streamable,
                              archive_read_support_format_raw}) {
            support(h->archive);
        }
        // A format left out of this build only warns.
        archive_clear_error(h->archive);

        int r;
        if (has_stream()) {
            // libarchive can seek only where it can find the input's end.
            const auto size = stream_size();
            source_stream_->clear();
            source_stream_->seekg(stream_start_);
            if (source_stream_->fail()) {
                return crate::make_unexpected(error{error_code::SeekError, "Failed to seek stream"});
            }
            h->stream_rd.stream = source_stream_;
            h->stream_rd.start = stream_start_;
            h->stream_rd.end.pad = pad;
            if (size) {
                h->stream_rd.size = *size;
                archive_read_set_seek_callback(h->archive, istream_seek_callback);
                archive_read_set_skip_callback(h->archive, istream_skip_callback);
            }
            r = archive_read_open(h->archive, &h->stream_rd,
                                  nullptr, istream_read_callback, istream_close_callback);
        } else {
            h->mem_rd = {data_.data(), data_.size(), 0, input_end{pad, false}};
            archive_read_set_seek_callback(h->archive, memory_seek_callback);
            archive_read_set_skip_callback(h->archive, memory_skip_callback);
            r = archive_read_open(h->archive, &h->mem_rd,
                                  nullptr, memory_read_callback, memory_close_callback);
        }

        if (r != ARCHIVE_OK) {
            std::string err = archive_error_string(h->archive)
                ? archive_error_string(h->archive) : "Unknown error";
            return crate::make_unexpected(error{error_code::InvalidSignature,
                "Failed to open archive: " + err});
        }

        return h;
    }

    // The size of the stream's input, if the stream can seek to its end, where it leaves the
    // stream.
    [[nodiscard]] std::optional<u64> stream_size() const {
        source_stream_->clear();
        source_stream_->seekg(0, std::ios::end);
        const std::streampos end = source_stream_->fail() ? std::streampos(-1) : source_stream_->tellg();
        if (end == std::streampos(-1) || end < stream_start_) return std::nullopt;
        return static_cast<u64>(end - stream_start_);
    }

    // Up to `count` bytes of the input from `offset`, read again from the source.
    [[nodiscard]] byte_vector input_bytes(u64 offset, size_t count) const {
        byte_vector bytes;
        if (!has_stream()) {
            if (offset < data_.size()) {
                const auto first = data_.begin() + static_cast<std::ptrdiff_t>(offset);
                bytes.assign(first, first + static_cast<std::ptrdiff_t>(std::min<u64>(count, data_.size() - offset)));
            }
            return bytes;
        }
        source_stream_->clear();
        source_stream_->seekg(stream_start_ + static_cast<std::streamoff>(offset));
        bytes.resize(count);
        source_stream_->read(reinterpret_cast<char*>(bytes.data()), static_cast<std::streamsize>(count));
        bytes.resize(source_stream_->fail() && !source_stream_->eof() ? 0 : static_cast<size_t>(source_stream_->gcount()));
        return bytes;
    }

    // Where the RAR5 block whose CRC ends at `at` ends by its size field: past `size` when
    // the input ends first. libarchive's RAR5 reader reads a block's CRC, then 8 bytes ahead
    // for its size, and checks the CRC once it holds the whole block, failing it with its
    // position after the CRC: so it ends a walk before the 8-byte end-of-archive block.
    [[nodiscard]] u64 rar5_block_end(u64 at, u64 size) const {
        const u64 cut = size + 1;
        if (at >= size) return cut;
        // 7 bits a byte, low first, while the top bit is set; libarchive reads at most 8 bytes.
        const auto bytes = input_bytes(at, std::min<u64>(8, size - at));
        u64 value = 0;
        size_t length = 0;
        for (;;) {
            if (length == bytes.size()) return cut;
            const auto b = bytes[length];
            value |= u64{static_cast<u8>(b & 0x7F)} << (7 * length);
            ++length;
            if ((b & 0x80) == 0) break;
        }
        const u64 end = at + length + value;
        return value > size || end > size ? cut : end;
    }

    // Whether the RAR5 block whose CRC ends at `at` is an end-of-archive block (type 5) the
    // input holds whole, its CRC holding.
    [[nodiscard]] bool rar5_archive_end_at(u64 at, u64 size) const {
        constexpr size_t crc_size = 4;
        constexpr u64 most = 16; // the size field, type, flags and end flags, with room to spare
        const u64 end = rar5_block_end(at, size);
        if (at < crc_size || end > size || end - at > most) return false;
        const auto bytes = input_bytes(at - crc_size, crc_size + (end - at));
        if (bytes.size() != crc_size + (end - at)) return false;
        size_t type = crc_size;
        while ((bytes[type] & 0x80) != 0) ++type;
        ++type;
        constexpr byte end_of_archive = 5;
        const u32 crc = u32{bytes[0]} | u32{bytes[1]} << 8 | u32{bytes[2]} << 16 | u32{bytes[3]} << 24;
        return type < bytes.size() && bytes[type] == end_of_archive &&
               eval_crc_32(byte_span(bytes).subspan(crc_size)) == crc;
    }

    // Whether libarchive ended the walk at what the input holds, so that nothing after the
    // input's end could change where it ends: tar at a zero block after a member and cpio at
    // its TRAILER!!! member, which it reads whole; 7-Zip after the members its header
    // counts; LHA at the 0 byte that ends its archive, ZIP at its central directory's
    // signature (as its streaming reader does) and RAR5 at its end-of-archive block, whole
    // with its CRC holding, each the first of the input libarchive did not consume.
    [[nodiscard]] bool ended_inside(const reader_handle& h, u32 listed) const {
        const u64 at = h.position();
        switch (archive_format(h.archive) & ARCHIVE_FORMAT_BASE_MASK) {
        case ARCHIVE_FORMAT_TAR:
            // An input whose first block is zeros reads as an empty tar archive, as does the
            // start of an ISO 9660 image, which libarchive recognises with more bytes.
            return listed > 0;
        case ARCHIVE_FORMAT_CPIO:
        case ARCHIVE_FORMAT_7ZIP:
            return true;
        case ARCHIVE_FORMAT_LHA: {
            const auto mark = input_bytes(at, 1);
            return mark.size() == 1 && mark[0] == 0;
        }
        case ARCHIVE_FORMAT_ZIP: {
            const auto sig = input_bytes(at, 4);
            return sig.size() == 4 && sig[0] == 'P' && sig[1] == 'K' &&
                   ((sig[2] == 1 && sig[3] == 2) || (sig[2] == 5 && sig[3] == 6) || (sig[2] == 6 && sig[3] == 6));
        }
        case ARCHIVE_FORMAT_RAR_V5:
            return rar5_archive_end_at(at, h.input_size());
        default:
            return false;
        }
    }

    // The error for a walk that stopped at a failure. libarchive's message decides when it
    // names the cause; then encryption, when libarchive gives no message but set its
    // encryption flag in the call that failed (as for an encrypted RAR5 member's header), or
    // had it set before any member; then a failure the input's end caused; otherwise a bad
    // header.
    [[nodiscard]] error stop_error(const reader_handle& h, const walk_stop& stop, bool flagged_before) const {
        const std::string what =
            stop.where == walk_stop::at::data ? "Failed to skip member data: " : "Failed to read a member header: ";
        const auto failed = [&](error_code code, const char* otherwise) {
            return error{code, what + (stop.message.empty() ? std::string(otherwise) : stop.message)};
        };
        // A 7-Zip header cut short is truncated, whatever libarchive made of the part the
        // input holds.
        if (seven_zip_header_cut(h)) return error{error_code::TruncatedArchive, what + "it runs past the end of the input"};
        if (const auto cause = libarchive_cause_of(stop.message)) return failed(*cause, "");
        if (stop.message.empty() && encryption_flagged(h.archive) && (!flagged_before || stop.listed == 0)) {
            return failed(error_code::EncryptionError, "the archive is encrypted");
        }
        if (input_end_caused(h, stop)) return failed(error_code::TruncatedArchive, "it runs past the end of the input");
        return failed(error_code::InvalidHeader, "unknown error");
    }

    // The error for CAB input, which libarchive's CAB reader, left out of the walk, would
    // have taken where the walk found raw data: a probe with that reader added opens the
    // input as CAB. The probe reads the first header and no member data. It names a
    // cabinet only where it read that header, otherwise the CAB signature it went by,
    // where libarchive found it: at the start or, in an executable, the first one.
    [[nodiscard]] std::optional<error> cab_refused() const {
        auto probe = open_reader(padding::none, formats::with_cab);
        if (!probe) return std::nullopt;
        la_archive* archive = (*probe)->archive;
        const bool cabinet = next_member(archive).has_value();
        if ((archive_format(archive) & ARCHIVE_FORMAT_BASE_MASK) != ARCHIVE_FORMAT_CAB) return std::nullopt;
        constexpr std::array<byte, 8> signature{'M', 'S', 'C', 'F', 0, 0, 0, 0};
        const auto bytes = input_bytes(0, (*probe)->position() + signature.size());
        const auto found = std::search(bytes.begin(), bytes.end(), signature.begin(), signature.end());
        const auto at = static_cast<u64>(found == bytes.end() ? 0 : found - bytes.begin());
        const std::string offset = std::to_string(at);
        if (!cabinet) {
            return error{error_code::InvalidSignature, "Failed to open archive: the input has a CAB signature at offset " +
                                                           offset + ", and libarchive_archive does not read CAB; "
                                                           "cab_archive reads it"};
        }
        if (at == 0) {
            return error{error_code::InvalidSignature, "Failed to open archive: the input is a CAB cabinet, which "
                                                       "libarchive_archive does not read; open it with cab_archive"};
        }
        return error{error_code::InvalidSignature, "Failed to open archive: the input holds a CAB cabinet at offset " +
                                                       offset + ", which libarchive_archive does not read; open it "
                                                       "there with cab_archive"};
    }

    // Whether the input starts with a 7-Zip signature header, its CRC holding, whose next
    // header runs past the input's end. libarchive seeks to that header, and when it lies
    // past the padding too, a replay over the padded input fails that seek alike, without
    // a message, so the replays cannot tell the cut from a bad header.
    [[nodiscard]] bool seven_zip_header_cut(const reader_handle& h) const {
        constexpr size_t start_header = 32;
        constexpr std::array<byte, 6> signature{'7', 'z', 0xBC, 0xAF, 0x27, 0x1C};
        if (!h.input_size_known() || h.input_size() < start_header) return false;
        const auto bytes = input_bytes(0, start_header);
        if (bytes.size() != start_header || !std::equal(signature.begin(), signature.end(), bytes.begin())) {
            return false;
        }
        const auto le = [&](size_t at, size_t count) {
            u64 value = 0;
            for (size_t i = 0; i < count; ++i) value |= u64{bytes[at + i]} << (8 * i);
            return value;
        };
        if (eval_crc_32(byte_span(bytes).subspan(12)) != le(8, 4)) return false;
        const u64 offset = le(12, 8);
        const u64 size = le(20, 8);
        const u64 room = h.input_size() - start_header;
        return offset > room || size > room - offset;
    }

    // The error for the end libarchive reports where input remains, when the input's end
    // caused it: RAR5 and ar end the archive at a header cut short, which the CR LF
    // padding fails. Valid archives end here too; unless libarchive ended at what the input
    // holds, this replays the walk once.
    [[nodiscard]] std::optional<error> end_error(const reader_handle& h, u32 listed) const {
        if (h.input_consumed() || !h.input_ended() || ended_inside(h, listed)) return std::nullopt;
        const walk_stop end{listed, walk_stop::at::end, {}};
        if (!caused_by_end(h, end, walk_padded(padding::crlf, listed))) return std::nullopt;
        return error{error_code::TruncatedArchive, "Failed to read a member header: it runs past the end of the input"};
    }

    // Whether the input's end caused `stop`: libarchive asked for more than the input
    // holds, and the same walk over the input followed by either padding stops otherwise.
    // A header or data that is bad by itself stops it alike.
    [[nodiscard]] bool input_end_caused(const reader_handle& h, const walk_stop& stop) const {
        return h.input_ended() && (caused_by_end(h, stop, walk_padded(padding::crlf, stop.listed)) ||
                                   caused_by_end(h, stop, walk_padded(padding::zeros, stop.listed)));
    }

    // Whether a replay over the padded input shows that the input's end caused `stop`: it
    // stops otherwise, which it can only by reading the padding. That shows a cut unless all
    // it used of the padding was look-ahead: RAR5's reader reads 8 bytes ahead of a block's
    // size and fails a block's CRC with its position right after the CRC, so a replay that
    // fails a RAR5 block where the walk stopped fails inside the input when the block's size
    // field ends it there; then `stop` stands unless the replay listed more. A replay that
    // cannot open failed because what follows the input changed the format libarchive chose.
    [[nodiscard]] bool caused_by_end(const reader_handle& h, const walk_stop& stop,
                                     const std::optional<replay_stop>& replay) const {
        if (!replay) return true;
        if (replay->stop == stop) return false;
        if (replay->stop.listed > stop.listed) return true;
        if ((archive_format(h.archive) & ARCHIVE_FORMAT_BASE_MASK) == ARCHIVE_FORMAT_RAR_V5 &&
            replay->stop.where == walk_stop::at::header && replay->position == h.position()) {
            return rar5_block_end(replay->position, h.input_size()) > h.input_size();
        }
        return true;
    }

    // Walks the members of the input followed by `pad` as parse() does, until it stops or
    // lists more than `limit`; nothing when it cannot open. It reads the source again; the
    // reader that stopped reads no further.
    [[nodiscard]] std::optional<replay_stop> walk_padded(padding pad, u32 limit) const {
        auto reader = open_reader(pad);
        if (!reader) return std::nullopt;
        la_archive* archive = (*reader)->archive;
        walk_stop stop;
        const auto stopped = [&](walk_stop at) { return replay_stop{std::move(at), (*reader)->position()}; };
        for (;;) {
            const auto header = next_member(archive);
            if (!header) return stopped(walk_stop{stop.listed, walk_stop::at::header, last_message(archive)});
            if (!header->entry || ++stop.listed > limit) return stopped(stop);
            if (!skip_member(archive)) return stopped(walk_stop{stop.listed, walk_stop::at::data, last_message(archive)});
        }
    }
};

CRATE_DEFINE_ARCHIVE_BASICS(libarchive_archive)

result_t<std::unique_ptr<libarchive_archive>> libarchive_archive::open(std::istream& stream) {
    auto archive = std::unique_ptr<libarchive_archive>(new libarchive_archive());
    archive->pimpl_->source_stream_ = &stream;
    archive->pimpl_->stream_start_ = stream.tellg();

    auto result = archive->parse();
    if (!result) {
        return crate::make_unexpected(result.error());
    }

    return archive;
}

std::string libarchive_archive::format_name() const {
    return pimpl_->format_name_;
}

void libarchive_archive::set_cache_limit(size_t bytes) {
    pimpl_->cache_.set_limit(bytes);
}

void_result_t libarchive_archive::parse() {
    const utf8_names names;
    auto reader = pimpl_->open_reader();
    if (!reader) return crate::make_unexpected(reader.error());
    auto& h = *reader;
    bool probed = false;

    // Get format name
    // Note: format name is available after reading first entry
    for (;;) {
        const bool flagged = encryption_flagged(h->archive);
        const auto header = next_member(h->archive);
        const auto listed = static_cast<u32>(pimpl_->files_.size());
        if (!header) {
            return crate::make_unexpected(
                pimpl_->stop_error(*h, walk_stop{listed, walk_stop::at::header, last_message(h->archive)}, flagged));
        }
        la_archive_entry* entry = header->entry;
        if (!entry) {
            if (auto cut = pimpl_->end_error(*h, listed)) return crate::make_unexpected(std::move(*cut));
            break;
        }
        if (listed == 0 && !probed && (archive_format(h->archive) & ARCHIVE_FORMAT_BASE_MASK) == ARCHIVE_FORMAT_RAW) {
            if (auto refused = pimpl_->cab_refused()) return crate::make_unexpected(std::move(*refused));
            // The probe read the source again, and a stream that seeks only to its start and
            // end cannot go back to where the walk stood: the walk starts over.
            auto again = pimpl_->open_reader();
            if (!again) return crate::make_unexpected(again.error());
            h = std::move(*again);
            probed = true;
            continue;
        }
        if (pimpl_->format_name_.empty()) {
            const char* fmt = archive_format_name(h->archive);
            if (fmt) {
                pimpl_->format_name_ = fmt;
            }
        }

        file_entry fe;
        // A member without a name keeps an empty one; a name libarchive warned it could not
        // convert fails the archive.
        const auto pathname = member_name(entry);
        if (!pathname && header->warned) {
            return crate::make_unexpected(
                error{error_code::InvalidHeader, "Failed to read a member name: " + libarchive_message(h->archive)});
        }
        fe.name = pathname ? sanitize_path(*pathname) : "";
        fe.uncompressed_size = static_cast<u64>(archive_entry_size(entry));
        fe.compressed_size = fe.uncompressed_size;  // libarchive doesn't expose compressed size easily
        fe.is_directory = is_directory_entry(entry);
        fe.is_encrypted = archive_entry_is_encrypted(entry) != 0;
        fe.datetime = detail::unix_to_dos_datetime(archive_entry_mtime(entry));

        // Store entry index for extraction
        fe.folder_index = static_cast<u32>(pimpl_->files_.size());

        pimpl_->files_.push_back(std::move(fe));

        // Skip the data for now (we'll read it during extraction)
        const bool flagged_by_header = encryption_flagged(h->archive);
        if (!skip_member(h->archive)) {
            return crate::make_unexpected(pimpl_->stop_error(
                *h, walk_stop{listed + 1, walk_stop::at::data, last_message(h->archive)}, flagged_by_header));
        }
    }

    return {};
}

result_t<byte_vector> libarchive_archive::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->files_.size()) return crate::make_unexpected(detail::member_not_found());

    byte_vector output;
    if (auto cached = pimpl_->cache_.take(entry.folder_index)) {
        // A stream may still read the cached bytes; then they cannot be moved.
        if (cached.use_count() == 1) output = std::move(*cached);
        else output = *cached;
    } else {
        auto decoded = pimpl_->decode(entry.folder_index);
        if (!decoded) return crate::make_unexpected(decoded.error());
        output = std::move(*decoded);
    }
    detail::report_member(byte_progress_cb_, entry, output.size());
    return output;
}

result_t<size_t> libarchive_archive::extract_to(const file_entry& entry, output_stream& dest) {
    if (entry.folder_index >= pimpl_->files_.size()) return crate::make_unexpected(detail::member_not_found());
    auto data = pimpl_->load(entry.folder_index, false);
    if (!data) return crate::make_unexpected(data.error());
    const auto& bytes = **data;
    auto written = dest.write(bytes);
    if (!written) return crate::make_unexpected(written.error());
    detail::report_member(byte_progress_cb_, entry, bytes.size());
    return bytes.size();
}

result_t<std::unique_ptr<std::istream>> libarchive_archive::extract_stream(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->files_.size()) return crate::make_unexpected(detail::member_not_found());
    auto data = pimpl_->load(entry.folder_index, true);
    if (!data) return crate::make_unexpected(data.error());
    detail::report_member(byte_progress_cb_, entry, (*data)->size());
    return std::make_unique<shared_member_istream>(std::move(*data));
}

result_t<byte_vector> libarchive_archive::impl::decode(u32 index) const {
    // Re-open archive and seek to the entry, counting members as parse() does.
    const utf8_names names;
    auto reader = open_reader();
    if (!reader) return crate::make_unexpected(reader.error());
    auto& h = *reader;

    // Seek to the correct entry
    u32 idx = 0;
    for (;;) {
        const bool flagged = encryption_flagged(h->archive);
        const auto header = next_member(h->archive);
        if (!header) {
            return crate::make_unexpected(
                stop_error(*h, walk_stop{idx, walk_stop::at::header, last_message(h->archive)}, flagged));
        }
        la_archive_entry* ae = header->entry;
        if (!ae) break;
        if (idx == index) {
            // Found the entry, read its data. The output grows with the bytes read; a
            // declared size bounds it and ends the reading.
            const i64 size = archive_entry_size(ae);
            const bool sized = size >= 0 && archive_entry_size_is_set(ae);
            if (sized) {
                if (auto limit = detail::check_member_size(static_cast<u64>(size)); !limit) {
                    return crate::make_unexpected(limit.error());
                }
            }
            // A member's data must fill its declared size, whatever file type its mode names
            // (RAR 4 takes a Unix member's mode from its attributes). libarchive lists
            // directories and symbolic links with sizes they hold no data for (an ISO 9660
            // directory's extent, a cpio link's target length, the target being taken out of
            // the data); they give what libarchive reads.
            const bool checked = sized && !holds_no_data(ae);
            // libarchive gives nothing at the end of a sparse member's last data block and pads
            // the hole after it on the next read. It pads any other member the same way where
            // its data ends early (RAR 4, or a cut WARC record to 4 bytes past the cut), so
            // only a sparse member reads past a read that ends short.
            const bool sparse = archive_entry_sparse_count(ae) > 0;
            return detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
                // Without a declared size, a member may hold up to the cap.
                const size_t limit = sized ? static_cast<size_t>(size) : detail::max_member_size;
                byte_vector output;
                bool ended = false; // The last read gave nothing
                while (output.size() < limit) {
                    const size_t start = output.size();
                    const size_t want = std::min(detail::member_min_step, limit - start);
                    if (checked) detail::reserve_member_room(output, 0, limit, start + want);
                    output.resize(start + want);
                    const la_ssize_t bytes_read = archive_read_data(h->archive, output.data() + start, want);
                    if (bytes_read < 0) return crate::make_unexpected(data_error(h->archive));
                    output.resize(start + static_cast<size_t>(bytes_read));
                    if (bytes_read) {
                        ended = false;
                        if (checked && !sparse && static_cast<size_t>(bytes_read) < want) break;
                        continue;
                    }
                    // Two empty reads in a row end a sparse member.
                    if (!checked || !sparse || ended) break;
                    ended = true;
                }
                // libarchive checks a member's CRC and size on the read after its last byte,
                // and a member without a declared size must end within the cap.
                if (output.size() == limit && (checked || !sized)) {
                    byte more[4096];
                    const la_ssize_t extra = archive_read_data(h->archive, more, sizeof(more));
                    if (extra < 0) {
                        // libarchive fails the read of some empty members it need not decode
                        // (RAR5 inside a solid stream, deflate without zlib); only data in an
                        // empty member is an error.
                        if (limit == 0) return output;
                        return crate::make_unexpected(data_error(h->archive));
                    }
                    if (extra > 0) {
                        if (!sized) return crate::make_unexpected(detail::check_member_size(u64{limit} + 1).error());
                        return crate::make_unexpected(error{error_code::OutputBufferOverflow,
                                                            "Member data continues past its declared size"});
                    }
                }
                // A short read is not the end: libarchive reports a failure on the next read,
                // and a member whose data ends early does not reach its declared size.
                if (checked && output.size() < limit) {
                    return crate::make_unexpected(error{error_code::CorruptData,
                                                        "Member data ends before its declared size"});
                }
                return output;
            });
        }
        const bool flagged_by_header = encryption_flagged(h->archive);
        if (!skip_member(h->archive)) {
            return crate::make_unexpected(
                stop_error(*h, walk_stop{idx + 1, walk_stop::at::data, last_message(h->archive)}, flagged_by_header));
        }
        ++idx;
    }

    // The walk found fewer members than the listing: the source changed since the open.
    return crate::make_unexpected(error{error_code::FileNotInArchive,
                                        "The archive holds fewer members than its listing: it changed after the open"});
}

} // namespace crate
