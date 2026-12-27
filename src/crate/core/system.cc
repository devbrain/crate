#include <crate/core/system.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/file_io.hh>
#include <bstream/stream_copier.hh>

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <exception>
#include <limits>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <cerrno>
#include <chrono>
#include <fcntl.h>
#include <sys/stat.h>
#include <thread>
#include <type_traits>
#include <unistd.h>
#endif
#if defined(__linux__)
#include <sys/statfs.h>
#endif
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <winioctl.h>
#endif

namespace crate {

namespace {
    namespace fs = std::filesystem;

    // A path for a message. On Windows a name the narrow encoding cannot show makes the
    // conversion throw, and reporting an error must not raise one.
    std::string printable(const fs::path& path) {
        try {
            const auto name = path.u8string();
            return std::string(name.begin(), name.end());
        } catch (const std::exception&) {
            return "(a path that cannot be shown)";
        }
    }

    std::string not_regular(const fs::path& path, fs::file_type type) {
        const char* kind = "";
        switch (type) {
            case fs::file_type::directory: kind = " a directory,"; break;
            case fs::file_type::fifo: kind = " a FIFO,"; break;
            case fs::file_type::socket: kind = " a socket,"; break;
            case fs::file_type::block:
            case fs::file_type::character: kind = " a device,"; break;
            case fs::file_type::symlink: kind = " a symbolic link,"; break;
            default: break;
        }
        return printable(path) + " is" + kind + " not a regular file";
    }

    error write_error(std::string message) {
        return error{error_code::WriteError, std::move(message)};
    }

    // A link standing for a directory below an extraction's destination.
    error linked_directory(const fs::path& path) {
        return write_error(printable(path) + " is a symbolic link below the destination; extraction does not "
                           "write through it");
    }

    // A file below an extraction's destination that has other names, any of which may be
    // outside it.
    error other_links(const fs::path& path) {
        return write_error(printable(path) + " has other hard links; extraction does not write through them");
    }

    // The components of a sanitized member name, which has no empty, "." or ".." component.
    std::vector<std::string> components_of(std::string_view name) {
        std::vector<std::string> parts;
        size_t start = 0;
        while (start < name.size()) {
            const size_t end = std::min(name.find('/', start), name.size());
            if (end > start) parts.emplace_back(name.substr(start, end - start));
            start = end + 1;
        }
        return parts;
    }

    error file_not_found(std::string message) {
        return error{error_code::FileNotFound, std::move(message)};
    }

    error missing_input(const fs::path& path) {
        std::error_code ignored;
        if (fs::is_symlink(fs::symlink_status(path, ignored))) {
            return file_not_found(printable(path) + " is a symbolic link to a missing file");
        }
        return file_not_found("File not found: " + printable(path));
    }

    // A file larger than the address space (in a 32-bit build) cannot be held at all.
    void_result_t check_addressable(const fs::path& path, std::uintmax_t size) {
        if (size <= std::numeric_limits<size_t>::max()) return {};
        return make_unexpected(error{error_code::AllocationLimitExceeded,
            printable(path) + " holds " + std::to_string(size) + " bytes, more than memory can address"});
    }

#if !defined(_WIN32)
    std::string system_message(int code) {
        return std::error_code(code, std::generic_category()).message();
    }

    fs::file_type type_of(mode_t mode) {
        if (S_ISREG(mode)) return fs::file_type::regular;
        if (S_ISDIR(mode)) return fs::file_type::directory;
        if (S_ISFIFO(mode)) return fs::file_type::fifo;
        if (S_ISSOCK(mode)) return fs::file_type::socket;
        if (S_ISBLK(mode)) return fs::file_type::block;
        if (S_ISCHR(mode)) return fs::file_type::character;
        if (S_ISLNK(mode)) return fs::file_type::symlink;
        return fs::file_type::unknown;
    }

    // One read or write call moves at most this much, well within what POSIX defines.
    constexpr size_t max_transfer = size_t{1} << 30;

    class descriptor {
        public:
            explicit descriptor(int fd) noexcept : fd_(fd) {}
            descriptor(descriptor&& other) noexcept : fd_(std::exchange(other.fd_, -1)) {}
            descriptor& operator=(descriptor&& other) noexcept {
                if (this != &other) {
                    close();
                    fd_ = std::exchange(other.fd_, -1);
                }
                return *this;
            }
            descriptor(const descriptor&) = delete;
            descriptor& operator=(const descriptor&) = delete;
            ~descriptor() { close(); }

            [[nodiscard]] int get() const { return fd_; }
            [[nodiscard]] bool valid() const { return fd_ >= 0; }

        private:
            void close() noexcept {
                if (fd_ >= 0) ::close(fd_);
                fd_ = -1;
            }

            int fd_;
    };

    bool would_block(int code) {
#if EAGAIN == EWOULDBLOCK
        return code == EAGAIN;
#else
        return code == EAGAIN || code == EWOULDBLOCK;
#endif
    }

    // A descriptor, or the errno value of the open that failed.
    struct opening {
        descriptor fd{-1};
        int code = 0;
    };

    // How long an open keeps trying a file under a lease: the kernel drops a lease whose
    // holder does not let go within /proc/sys/fs/lease-break-time seconds of the break.
    std::chrono::steady_clock::duration lease_break_limit() {
        long seconds = -1;
        std::ifstream("/proc/sys/fs/lease-break-time") >> seconds;
        if (seconds < 0) return std::chrono::seconds(60);
        return std::chrono::seconds(std::min(seconds, 3600L) + 5);
    }

    // Opens path with O_NONBLOCK, so that a FIFO or device that took the name's place since
    // it was checked cannot make the open wait (and with O_NOCTTY, so that a terminal cannot
    // become the process's own). The caller checks the descriptor with fstat either way.
    // This is the open where a pinned one (below) cannot be made.
    //
    // A regular file under another process's lease (Samba oplocks, backup tools) makes such an
    // open fail with EWOULDBLOCK instead of waiting for the lease break, but the failed open
    // has started the break all the same. So for a name that is a regular file the open is
    // retried, still without blocking, with short pauses, until the holder lets go or the
    // kernel drops the lease at the end of the break time. A blocking open is never made: one
    // user who holds a lease and swaps a FIFO in under the name could otherwise time it to land
    // in the open and hold it forever. A holder that takes the lease back at once after each
    // break can make these retries miss every gap, and the open then fails at the deadline.
    opening open_without_waiting(int dir, const char* name, int flags) {
        const int all_flags = flags | O_NONBLOCK | O_CLOEXEC | O_NOCTTY;
        descriptor fd(::openat(dir, name, all_flags, 0666));
        if (fd.valid()) return {std::move(fd), 0};
        int code = errno;
        if (!would_block(code)) return {std::move(fd), code};
        struct stat info{};
        const int follow = (flags & O_NOFOLLOW) != 0 ? AT_SYMLINK_NOFOLLOW : 0;
        if (::fstatat(dir, name, &info, follow) != 0 || !S_ISREG(info.st_mode)) return {std::move(fd), code};
        const auto deadline = std::chrono::steady_clock::now() + lease_break_limit();
        auto pause = std::chrono::milliseconds(1);
        while (std::chrono::steady_clock::now() < deadline) {
            std::this_thread::sleep_for(pause);
            pause = std::min(pause * 2, std::chrono::milliseconds(50));
            fd = descriptor(::openat(dir, name, all_flags, 0666));
            if (fd.valid()) return {std::move(fd), 0};
            code = errno;
            if (!would_block(code)) break;
        }
        return {std::move(fd), code};
    }

#if defined(__linux__) && defined(O_PATH)
    // statfs's f_type for procfs, as in <linux/magic.h>.
    constexpr long proc_super_magic = 0x9fa0;

    // Opens name's file (relative to dir) in the access mode flags, with O_NOFOLLOW if a link
    // there must not be followed, through a descriptor that pins it. The name is resolved once, with O_PATH, which neither blocks nor breaks a lease; if that is a
    // regular file, it is reopened through /proc/thread-self/fd/N, which reaches that same file
    // whatever has the name by then. So the reopen may block as any open of a regular file
    // does: under another process's lease it waits for the break and returns as soon as the
    // holder lets go, however soon the holder takes the lease back. A name that is not a
    // regular file comes back as its O_PATH descriptor, for the caller's fstat to refuse.
    // Nothing when this system cannot pin (no O_PATH, no procfs at /proc, or Linux before
    // 3.17, without thread-self), or when the reopen reached another file; the reopen does
    // not truncate, so reaching another file changes nothing in it.
    std::optional<opening> open_pinned(int dir, const char* name, int flags) {
        descriptor pin(::openat(dir, name, O_PATH | O_CLOEXEC | (flags & O_NOFOLLOW)));
        if (!pin.valid()) {
            const int code = errno;
            if (code == EINVAL) return std::nullopt;
            return opening{std::move(pin), code};
        }
        // fstat of an O_PATH descriptor needs Linux 3.6.
        struct stat pinned{};
        if (::fstat(pin.get(), &pinned) != 0) return std::nullopt;
        // A link not followed comes back as itself, which fstat shows as a link.
        if (!S_ISREG(pinned.st_mode)) return opening{std::move(pin), 0};
        // Only a real procfs: in a chroot /proc may be an ordinary directory that holds
        // anything under thread-self/fd, even a FIFO.
        descriptor proc(::open("/proc", O_RDONLY | O_DIRECTORY | O_CLOEXEC));
        struct statfs proc_info{};
        if (!proc.valid() || ::fstatfs(proc.get(), &proc_info) != 0 ||
            static_cast<long>(proc_info.f_type) != proc_super_magic) {
            return std::nullopt;
        }
        // thread-self, not self: self/fd is the thread group leader's descriptor table, and a
        // thread that unshared its table (unshare(CLONE_FILES)) may hold another file at N.
        const std::string link = "thread-self/fd/" + std::to_string(pin.get());
        descriptor fd(-1);
        int code = 0;
        do {
            // The magic link itself must be followed, to the pinned file.
            fd = descriptor(::openat(proc.get(), link.c_str(), (flags & ~O_NOFOLLOW) | O_CLOEXEC | O_NOCTTY));
            code = fd.valid() ? 0 : errno;
        } while (code == EINTR);
        if (code == ENOENT) return std::nullopt;
        if (code != 0) return opening{std::move(fd), code};
        struct stat reopened{};
        if (::fstat(fd.get(), &reopened) != 0) {
            code = errno;
            return opening{descriptor(-1), code};
        }
        if (reopened.st_dev != pinned.st_dev || reopened.st_ino != pinned.st_ino) return std::nullopt;
        return opening{std::move(fd), 0};
    }
#endif

    // Opens an input file for the caller to check with fstat.
    opening open_source(const fs::path& path) {
#if defined(__linux__) && defined(O_PATH)
        if (auto pinned = open_pinned(AT_FDCWD, path.c_str(), O_RDONLY)) return std::move(*pinned);
#endif
        return open_without_waiting(AT_FDCWD, path.c_str(), O_RDONLY);
    }

    // Opens a destination (name, relative to dir) for writing, new or existing but not yet
    // truncated, for the caller to check with fstat; exists tells whether the name was found
    // when it was checked, and nofollow is O_NOFOLLOW where a link there must not be followed.
    opening open_destination(int dir, const char* name, [[maybe_unused]] bool exists, int nofollow) {
#if defined(__linux__) && defined(O_PATH)
        if (!exists) {
            // A file that this open creates is a regular file, under no lease, so the open
            // need not wait for anything. O_EXCL never follows a link at the name.
            descriptor fd(::openat(dir, name, O_WRONLY | O_CREAT | O_EXCL | O_NONBLOCK | O_CLOEXEC | O_NOCTTY, 0666));
            const int code = fd.valid() ? 0 : errno;
            if (code != EEXIST) return {std::move(fd), code};
            // Something has taken the name since it was checked: open that instead.
        }
        if (auto pinned = open_pinned(dir, name, O_WRONLY | nofollow)) {
            // A link to a missing file, or a name that went away again, is created below.
            if (pinned->fd.valid() || pinned->code != ENOENT) return std::move(*pinned);
        }
#endif
        return open_without_waiting(dir, name, O_WRONLY | O_CREAT | nofollow);
    }

    // Once the descriptor is known to be a regular file, reads and writes on it may block as
    // usual.
    bool make_blocking(const descriptor& fd) {
        const int flags = ::fcntl(fd.get(), F_GETFL);
        return flags >= 0 && ::fcntl(fd.get(), F_SETFL, flags & ~O_NONBLOCK) == 0;
    }

    // Directories below an extraction's destination are opened only to look names up in them,
    // which needs no read permission where O_PATH or O_SEARCH exists.
#if defined(O_PATH)
    constexpr int directory_access = O_PATH;
#elif defined(O_SEARCH)
    constexpr int directory_access = O_SEARCH;
#else
    constexpr int directory_access = O_RDONLY;
#endif

    // An extraction's destination, made if missing. It is the caller's, so a link in it or at
    // it is followed.
    result_t<descriptor> open_destination_directory(const fs::path& dir) {
        const fs::path at = dir.empty() ? fs::path(".") : dir;
        std::error_code ec;
        fs::create_directories(at, ec);
        if (ec) return make_unexpected(write_error("Cannot create the directory " + printable(at) + ": " + ec.message()));
        descriptor fd(::open(at.c_str(), directory_access | O_DIRECTORY | O_CLOEXEC));
        if (!fd.valid()) {
            const int code = errno;
            return make_unexpected(write_error("Cannot open the directory " + printable(at) + ": " + system_message(code)));
        }
        return fd;
    }

    // Enters the directory name in dir (shown in messages as shown), making it if missing,
    // without following a link at the name. A link there is refused; with replace_link (the
    // name of a directory member) it is removed and a directory made in its place, as a
    // file member replaces one. Each step is relative to a descriptor already checked, so
    // nothing renamed or linked meanwhile can redirect it.
    result_t<descriptor> enter_directory(const descriptor& dir, const std::string& name, const fs::path& shown,
                                         bool replace_link) {
        for (bool replaced = false;;) {
            if (::mkdirat(dir.get(), name.c_str(), 0777) != 0) {
                const int code = errno;
                if (code != EEXIST) {
                    return make_unexpected(write_error("Cannot create the directory " + printable(shown) + ": " +
                                                       system_message(code)));
                }
            }
            descriptor sub(::openat(dir.get(), name.c_str(), directory_access | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC));
            if (sub.valid()) return sub;
            const int code = errno;
            struct stat info{};
            if (::fstatat(dir.get(), name.c_str(), &info, AT_SYMLINK_NOFOLLOW) != 0 || S_ISDIR(info.st_mode)) {
                return make_unexpected(write_error("Cannot open the directory " + printable(shown) + ": " +
                                                   system_message(code)));
            }
            if (!S_ISLNK(info.st_mode)) return make_unexpected(write_error(printable(shown) + " is not a directory"));
            if (!replace_link || replaced) return make_unexpected(linked_directory(shown));
            if (::unlinkat(dir.get(), name.c_str(), 0) != 0 && errno != ENOENT) {
                const int unlinked = errno;
                return make_unexpected(write_error("Cannot remove the symbolic link " + printable(shown) + ": " +
                                                   system_message(unlinked)));
            }
            replaced = true;
        }
    }

    // The directory that holds the last of parts, entered from dir through the others; shown
    // becomes the path of the last, for messages.
    result_t<descriptor> enter_parents(const fs::path& dir, const std::vector<std::string>& parts, fs::path& shown) {
        auto current = open_destination_directory(dir);
        if (!current) return current;
        shown = dir;
        for (size_t i = 0; i + 1 < parts.size(); ++i) {
            shown /= parts[i];
            auto next = enter_directory(*current, parts[i], shown, false);
            if (!next) return next;
            current = std::move(next);
        }
        shown /= parts.back();
        return current;
    }
#else
    // Closes itself.
    class handle {
        public:
            explicit handle(HANDLE h = INVALID_HANDLE_VALUE) noexcept : h_(h) {}
            handle(handle&& other) noexcept : h_(std::exchange(other.h_, INVALID_HANDLE_VALUE)) {}
            handle& operator=(handle&& other) noexcept {
                if (this != &other) {
                    close();
                    h_ = std::exchange(other.h_, INVALID_HANDLE_VALUE);
                }
                return *this;
            }
            handle(const handle&) = delete;
            handle& operator=(const handle&) = delete;
            ~handle() { close(); }

            [[nodiscard]] HANDLE get() const { return h_; }
            [[nodiscard]] bool valid() const { return h_ != INVALID_HANDLE_VALUE; }

        private:
            void close() noexcept {
                if (h_ != INVALID_HANDLE_VALUE) ::CloseHandle(h_);
                h_ = INVALID_HANDLE_VALUE;
            }

            HANDLE h_;
    };

    std::string windows_message(DWORD code) {
        return std::error_code(static_cast<int>(code), std::system_category()).message();
    }

    // Opens what is at path itself, a link or junction included. A directory is held with
    // traverse access, which takes part in sharing checks, and without FILE_SHARE_DELETE, so
    // that nobody can rename or replace it while the handle is open.
    handle open_entry(const fs::path& path, DWORD access) {
        return handle(::CreateFileW(path.c_str(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    }

    bool tag_info(const handle& h, FILE_ATTRIBUTE_TAG_INFO& info) {
        return ::GetFileInformationByHandleEx(h.get(), FileAttributeTagInfo, &info, sizeof info) != 0;
    }

    // Whether the mount point open at h mounts a volume (its target is \??\Volume{...}) rather
    // than standing for a directory, as a junction does. The target is read from the handle,
    // so that it is the entry already opened. One whose target cannot be read counts as a
    // volume, so that it is never removed.
    bool mounts_volume(const handle& h) {
        constexpr DWORD size = 16 * 1024;  // MAXIMUM_REPARSE_DATA_BUFFER_SIZE
        std::vector<unsigned char> data(size);
        DWORD got = 0;
        if (!::DeviceIoControl(h.get(), FSCTL_GET_REPARSE_POINT, nullptr, 0, data.data(), size, &got, nullptr)) return true;
        // REPARSE_DATA_BUFFER's mount point form: the tag, data length and reserved fields
        // (8 bytes); the substitute name's offset and length in bytes, then the print
        // name's; the names, in UTF-16, from byte 16.
        constexpr size_t names = 16;
        if (got < names) return true;
        std::uint16_t offset = 0;
        std::uint16_t length = 0;
        std::memcpy(&offset, data.data() + 8, sizeof offset);
        std::memcpy(&length, data.data() + 10, sizeof length);
        if (names + offset + length > got) return true;
        constexpr std::string_view prefix = "\\??\\volume{";
        if (length < prefix.size() * 2) return false;
        for (size_t i = 0; i < prefix.size(); ++i) {
            std::uint16_t unit = 0;
            std::memcpy(&unit, data.data() + names + offset + i * 2, sizeof unit);
            if (unit >= 'A' && unit <= 'Z') unit = static_cast<std::uint16_t>(unit + ('a' - 'A'));
            if (unit != static_cast<unsigned char>(prefix[i])) return false;
        }
        return true;
    }

    // What an entry below an extraction's destination is, as far as links go: a symbolic link
    // or a junction stands for another file or directory; a mounted volume must be left in
    // place; other reparse points, such as cloud placeholders, are the file or directory itself.
    enum class reparse_kind { none, link, volume };

    reparse_kind kind_of(const handle& h, const FILE_ATTRIBUTE_TAG_INFO& info) {
        if ((info.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0) return reparse_kind::none;
        if (info.ReparseTag == IO_REPARSE_TAG_SYMLINK) return reparse_kind::link;
        if (info.ReparseTag == IO_REPARSE_TAG_MOUNT_POINT) {
            return mounts_volume(h) ? reparse_kind::volume : reparse_kind::link;
        }
        return reparse_kind::none;
    }

    error mounted_volume(const fs::path& path) {
        return write_error(printable(path) + " is a volume mount point below the destination; extraction neither "
                           "enters nor removes it");
    }

    // Removes the link at path itself, not what it points to.
    bool remove_link(const fs::path& path, DWORD attributes) {
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0) return ::RemoveDirectoryW(path.c_str()) != 0;
        return ::DeleteFileW(path.c_str()) != 0;
    }

    // Enters the directory at path, below an extraction's destination, making it if missing:
    // a link there is refused, or with replace_link removed and a directory made in its place.
    // The handle that comes back holds the directory in place.
    result_t<handle> enter_directory(const fs::path& path, bool replace_link) {
        for (bool replaced = false;;) {
            if (!::CreateDirectoryW(path.c_str(), nullptr)) {
                const DWORD code = ::GetLastError();
                if (code != ERROR_ALREADY_EXISTS) {
                    return make_unexpected(write_error("Cannot create the directory " + printable(path) + ": " +
                                                       windows_message(code)));
                }
            }
            handle entry = open_entry(path, FILE_TRAVERSE | FILE_READ_ATTRIBUTES);
            FILE_ATTRIBUTE_TAG_INFO info{};
            if (!entry.valid() || !tag_info(entry, info)) {
                const DWORD code = ::GetLastError();
                return make_unexpected(write_error("Cannot open the directory " + printable(path) + ": " +
                                                   windows_message(code)));
            }
            const auto kind = kind_of(entry, info);
            if (kind == reparse_kind::volume) return make_unexpected(mounted_volume(path));
            if (kind == reparse_kind::none) {
                if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0) {
                    return make_unexpected(write_error(printable(path) + " is not a directory"));
                }
                return entry;
            }
            if (!replace_link || replaced) return make_unexpected(linked_directory(path));
            entry = handle();
            if (!remove_link(path, info.FileAttributes)) {
                const DWORD code = ::GetLastError();
                return make_unexpected(write_error("Cannot remove the symbolic link " + printable(path) + ": " +
                                                   windows_message(code)));
            }
            replaced = true;
        }
    }

    // A member's file at path, new or truncated, in a directory held by the caller: a link at
    // path is removed first, and the handle that is written is checked to be a regular file
    // on disk, with no other hard link, before it is truncated; a file with others is removed
    // and created anew.
    result_t<handle> open_member_file(const fs::path& path) {
        bool exists = false;
        {
            handle entry = open_entry(path, FILE_READ_ATTRIBUTES);
            FILE_ATTRIBUTE_TAG_INFO info{};
            if (entry.valid() && tag_info(entry, info)) {
                const auto kind = kind_of(entry, info);
                if (kind == reparse_kind::volume) return make_unexpected(mounted_volume(path));
                if (kind == reparse_kind::link) {
                    entry = handle();
                    if (!remove_link(path, info.FileAttributes)) {
                        const DWORD code = ::GetLastError();
                        return make_unexpected(write_error("Cannot remove the symbolic link " + printable(path) + ": " +
                                                           windows_message(code)));
                    }
                } else if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                    return make_unexpected(write_error(not_regular(path, fs::file_type::directory)));
                } else {
                    exists = true;
                }
            }
        }
        bool retried = false;
        bool replaced = false;
        for (;;) {
            // Shared as the streams that create files elsewhere share them.
            handle file(::CreateFileW(path.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                      exists ? OPEN_EXISTING : CREATE_NEW,
                                      FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
            if (!file.valid()) {
                const DWORD code = ::GetLastError();
                // Something took the name, or it went away, since it was looked at.
                if (!retried && (code == ERROR_FILE_EXISTS || code == ERROR_FILE_NOT_FOUND)) {
                    retried = true;
                    exists = code == ERROR_FILE_EXISTS;
                    continue;
                }
                return make_unexpected(write_error("Failed to create: " + printable(path) + ": " + windows_message(code)));
            }
            FILE_ATTRIBUTE_TAG_INFO info{};
            if (!tag_info(file, info)) {
                const DWORD code = ::GetLastError();
                return make_unexpected(write_error("Failed to create: " + printable(path) + ": " + windows_message(code)));
            }
            const auto kind = kind_of(file, info);
            if (kind == reparse_kind::volume) return make_unexpected(mounted_volume(path));
            if (kind == reparse_kind::link) return make_unexpected(write_error(not_regular(path, fs::file_type::symlink)));
            if ((info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) {
                return make_unexpected(write_error(not_regular(path, fs::file_type::directory)));
            }
            if (::GetFileType(file.get()) != FILE_TYPE_DISK) {
                return make_unexpected(write_error(not_regular(path, fs::file_type::character)));
            }
            BY_HANDLE_FILE_INFORMATION about{};
            if (!::GetFileInformationByHandle(file.get(), &about)) {
                const DWORD code = ::GetLastError();
                return make_unexpected(write_error("Failed to create: " + printable(path) + ": " + windows_message(code)));
            }
            // Another name may be outside the destination: the archive named a file here, so
            // a new one takes the name, as for a link.
            if (about.nNumberOfLinks > 1) {
                if (replaced) return make_unexpected(other_links(path));
                file = handle();
                if (!::DeleteFileW(path.c_str())) {
                    const DWORD code = ::GetLastError();
                    if (code != ERROR_FILE_NOT_FOUND) {
                        return make_unexpected(write_error("Cannot remove the hard link " + printable(path) + ": " +
                                                           windows_message(code)));
                    }
                }
                replaced = true;
                exists = false;
                continue;
            }
            FILE_END_OF_FILE_INFO end{};
            end.EndOfFile.QuadPart = 0;
            if (!::SetFileInformationByHandle(file.get(), FileEndOfFileInfo, &end, sizeof end)) {
                const DWORD code = ::GetLastError();
                return make_unexpected(write_error("Failed to truncate: " + printable(path) + ": " + windows_message(code)));
            }
            return file;
        }
    }
#endif

    // A regular file read whole or in parts. The name is checked first, so that a FIFO or
    // device is normally not even opened; on POSIX the descriptor that is read is checked
    // again, since the name may have been swapped in between.
    class input_file {
        public:
            static result_t<input_file> open(const fs::path& path) {
                std::error_code ec;
                const auto status = fs::status(path, ec);
                if (status.type() == fs::file_type::not_found) return make_unexpected(missing_input(path));
                if (ec) return make_unexpected(file_not_found("Cannot open " + printable(path) + ": " + ec.message()));
                if (!fs::is_regular_file(status)) return make_unexpected(file_not_found(not_regular(path, status.type())));
#if defined(_WIN32)
                std::ifstream file(path, std::ios::binary);
                if (!file) return make_unexpected(file_not_found("Failed to open: " + printable(path)));
                file.seekg(0, std::ios::end);
                const std::streamoff end = file.tellg();
                if (end < 0) {
                    return make_unexpected(error{error_code::ReadError, "Failed to determine file size: " + printable(path)});
                }
                if (auto fits = check_addressable(path, static_cast<std::uintmax_t>(end)); !fits) {
                    return make_unexpected(fits.error());
                }
                file.seekg(0, std::ios::beg);
                return input_file(std::move(file), static_cast<size_t>(end));
#else
                opening opened = open_source(path);
                if (!opened.fd.valid()) {
                    const int code = opened.code;
                    if (code == ENOENT || code == ENOTDIR) return make_unexpected(missing_input(path));
                    return make_unexpected(file_not_found("Cannot open " + printable(path) + ": " + system_message(code)));
                }
                descriptor fd = std::move(opened.fd);
                struct stat info{};
                if (::fstat(fd.get(), &info) != 0 || info.st_size < 0) {
                    return make_unexpected(error{error_code::ReadError, "Failed to determine file size: " + printable(path)});
                }
                if (!S_ISREG(info.st_mode)) {
                    return make_unexpected(file_not_found(not_regular(path, type_of(info.st_mode))));
                }
                if (!make_blocking(fd)) {
                    const int code = errno;
                    return make_unexpected(error{error_code::ReadError, "Cannot read " + printable(path) + ": " + system_message(code)});
                }
                if (auto fits = check_addressable(path, static_cast<std::uintmax_t>(info.st_size)); !fits) {
                    return make_unexpected(fits.error());
                }
                return input_file(std::move(fd), static_cast<size_t>(info.st_size));
#endif
            }

            // Fills buffer up to the end of the file; fewer bytes only at its end.
            result_t<size_t> read(mutable_byte_span buffer) {
#if defined(_WIN32)
                file_.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));
                if (file_.bad()) return make_unexpected(error{error_code::ReadError, "Failed to read the input file"});
                return static_cast<size_t>(file_.gcount());
#else
                size_t done = 0;
                while (done < buffer.size()) {
                    const ssize_t got = ::read(fd_.get(), buffer.data() + done, std::min(buffer.size() - done, max_transfer));
                    if (got < 0) {
                        const int code = errno;
                        if (code == EINTR) continue;
                        return make_unexpected(error{error_code::ReadError, "Failed to read the input file: " + system_message(code)});
                    }
                    if (got == 0) break;
                    done += static_cast<size_t>(got);
                    pos_ += static_cast<size_t>(got);
                }
                return done;
#endif
            }

            void_result_t seek(size_t pos) {
#if defined(_WIN32)
                file_.seekg(static_cast<std::streamoff>(pos));
                if (file_.fail()) return make_unexpected(error{error_code::SeekError, "Failed to seek in the input file"});
#else
                using offset = std::make_unsigned_t<off_t>;
                if (pos > static_cast<offset>(std::numeric_limits<off_t>::max()) ||
                    ::lseek(fd_.get(), static_cast<off_t>(pos), SEEK_SET) < 0) {
                    return make_unexpected(error{error_code::SeekError, "Failed to seek in the input file"});
                }
                pos_ = pos;
#endif
                return {};
            }

            [[nodiscard]] result_t<size_t> tell() const {
#if defined(_WIN32)
                const auto pos = file_.tellg();
                if (pos < 0) return make_unexpected(error{error_code::SeekError, "Failed to tell the input file's position"});
                return static_cast<size_t>(pos);
#else
                return pos_;
#endif
            }

            [[nodiscard]] result_t<size_t> size() const { return size_; }

        private:
#if defined(_WIN32)
            input_file(std::ifstream file, size_t size) : file_(std::move(file)), size_(size) {}

            mutable std::ifstream file_;
#else
            input_file(descriptor fd, size_t size) : fd_(std::move(fd)), size_(size) {}

            descriptor fd_;
            size_t pos_ = 0;
#endif
            size_t size_;
    };

    // A new or truncated regular file. An existing destination that is not one is refused
    // by name, without opening it: opening a FIFO waits for a reader, and a device would take
    // the bytes. On POSIX a FIFO or device swapped in under the name cannot make the open
    // wait either, and its descriptor is checked again.
    class output_file final : public output_stream {
        public:
            static result_t<output_file> create(const fs::path& path) {
                if (auto parent = path.parent_path(); !parent.empty()) {
                    std::error_code ec;
                    fs::create_directories(parent, ec);
                    if (ec) return make_unexpected(error{error_code::WriteError, ec.message()});
                }
                std::error_code ec;
                const auto status = fs::status(path, ec);
                if (fs::exists(status) && !fs::is_regular_file(status)) {
                    return make_unexpected(error{error_code::WriteError, not_regular(path, status.type())});
                }
#if defined(_WIN32)
                std::ofstream file(path, std::ios::binary | std::ios::trunc);
                if (!file) return make_unexpected(error{error_code::WriteError, "Failed to create: " + printable(path)});
                return output_file(std::move(file));
#else
                return open_at(AT_FDCWD, path.c_str(), path, fs::exists(status), false);
#endif
            }

            // A member's file at name (a sanitized member name) below dir, for an extraction
            // whose names the archive chose. dir is the caller's and is followed if a link;
            // below it nothing is: the directories on the way are made or entered one by one
            // from the one before, a link standing for one of them is refused, and a link at
            // name itself, or a file there with other hard links, is removed and replaced by
            // the new file.
            static result_t<output_file> create_below(const fs::path& dir, std::string_view name) {
                const auto parts = components_of(name);
                if (parts.empty()) {
                    return make_unexpected(write_error("No name to create below " + printable(dir)));
                }
#if defined(_WIN32)
                std::error_code ec;
                fs::create_directories(dir, ec);
                if (ec) return make_unexpected(write_error("Cannot create the directory " + printable(dir) + ": " + ec.message()));
                // Every directory on the way stays held until the file is open, so that none
                // can be replaced by a link in between.
                std::vector<handle> held;
                fs::path shown = dir;
                for (size_t i = 0; i + 1 < parts.size(); ++i) {
                    shown /= parts[i];
                    auto entered = enter_directory(shown, false);
                    if (!entered) return make_unexpected(entered.error());
                    held.push_back(std::move(*entered));
                }
                shown /= parts.back();
                auto file = open_member_file(shown);
                if (!file) return make_unexpected(file.error());
                return output_file(std::move(*file));
#else
                fs::path shown;
                auto parent = enter_parents(dir, parts, shown);
                if (!parent) return make_unexpected(parent.error());
                const char* last = parts.back().c_str();
                bool exists = false;
                struct stat info{};
                if (::fstatat(parent->get(), last, &info, AT_SYMLINK_NOFOLLOW) == 0) {
                    if (S_ISLNK(info.st_mode)) {
                        // The archive named a file here, not the link's target.
                        if (::unlinkat(parent->get(), last, 0) != 0 && errno != ENOENT) {
                            const int code = errno;
                            return make_unexpected(write_error("Cannot remove the symbolic link " + printable(shown) + ": " +
                                                               system_message(code)));
                        }
                    } else if (!S_ISREG(info.st_mode)) {
                        return make_unexpected(write_error(not_regular(shown, type_of(info.st_mode))));
                    } else {
                        exists = true;
                    }
                }
                return open_at(parent->get(), last, shown, exists, true);
#endif
            }

            void_result_t write(byte_span data) override {
#if defined(_WIN32)
                if (handle_.valid()) {
                    while (!data.empty()) {
                        const auto chunk = static_cast<DWORD>(std::min(data.size(), size_t{1} << 30));
                        DWORD put = 0;
                        if (!::WriteFile(handle_.get(), data.data(), chunk, &put, nullptr)) {
                            const DWORD code = ::GetLastError();
                            return make_unexpected(error{error_code::WriteError,
                                "Failed to write the output file: " + windows_message(code)});
                        }
                        // A call that takes nothing would otherwise be repeated forever.
                        if (put == 0) {
                            return make_unexpected(error{error_code::WriteError,
                                "Failed to write the output file: no bytes were taken"});
                        }
                        data = data.subspan(put);
                    }
                    return {};
                }
                file_.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
                if (file_.fail()) return make_unexpected(error{error_code::WriteError, "Failed to write the output file"});
#else
                while (!data.empty()) {
                    const ssize_t put = ::write(fd_.get(), data.data(), std::min(data.size(), max_transfer));
                    if (put < 0) {
                        const int code = errno;
                        if (code == EINTR) continue;
                        return make_unexpected(error{error_code::WriteError,
                            "Failed to write the output file: " + system_message(code)});
                    }
                    data = data.subspan(static_cast<size_t>(put));
                }
#endif
                return {};
            }

        private:
#if defined(_WIN32)
            explicit output_file(std::ofstream file) : file_(std::move(file)) {}
            explicit output_file(handle file) : handle_(std::move(file)) {}

            std::ofstream file_;
            handle handle_;
#else
            explicit output_file(descriptor fd) : fd_(std::move(fd)) {}

            // Opens name (relative to dir, and shown in messages as shown) as a new or
            // truncated regular file; exists tells whether the name was found as a regular
            // file. below is for a name below an extraction's destination: a link there is not
            // followed, and a file with other hard links, any of which may be outside the
            // destination, is removed and created anew, as a link is.
            static result_t<output_file> open_at(int dir, const char* name, const fs::path& shown, bool exists, bool below) {
                const int nofollow = below ? O_NOFOLLOW : 0;
                for (bool replaced = false;;) {
                    opening opened = open_destination(dir, name, exists, nofollow);
                    descriptor fd = std::move(opened.fd);
                    struct stat info{};
                    if (!fd.valid() || ::fstat(fd.get(), &info) != 0) {
                        const int code = fd.valid() ? errno : opened.code;
                        // A link that took the name meanwhile (FreeBSD reports it as EMLINK).
                        if (below && (code == ELOOP || code == EMLINK)) {
                            return make_unexpected(write_error(not_regular(shown, fs::file_type::symlink)));
                        }
                        return make_unexpected(error{error_code::WriteError,
                            "Failed to create: " + printable(shown) + ": " + system_message(code)});
                    }
                    if (!S_ISREG(info.st_mode)) {
                        return make_unexpected(error{error_code::WriteError, not_regular(shown, type_of(info.st_mode))});
                    }
                    if (below && info.st_nlink > 1) {
                        if (replaced) return make_unexpected(other_links(shown));
                        fd = descriptor(-1);
                        if (::unlinkat(dir, name, 0) != 0 && errno != ENOENT) {
                            const int code = errno;
                            return make_unexpected(write_error("Cannot remove the hard link " + printable(shown) + ": " +
                                                               system_message(code)));
                        }
                        replaced = true;
                        exists = false;
                        continue;
                    }
                    if (!make_blocking(fd)) {
                        const int code = errno;
                        return make_unexpected(error{error_code::WriteError,
                            "Failed to create: " + printable(shown) + ": " + system_message(code)});
                    }
                    // Truncated only once the descriptor is known to be the regular file to
                    // write: an open with O_TRUNC would empty whatever it reached before these
                    // checks.
                    if (::ftruncate(fd.get(), 0) != 0) {
                        const int code = errno;
                        return make_unexpected(error{error_code::WriteError,
                            "Failed to truncate: " + printable(shown) + ": " + system_message(code)});
                    }
                    return output_file(std::move(fd));
                }
            }

            descriptor fd_;
#endif
    };

    // The directory at name (a sanitized member name, empty for dir itself) below dir, made
    // as create_below makes the directories above a file; a link at name itself is replaced
    // by a directory.
    void_result_t make_directory_below(const fs::path& dir, std::string_view name) {
        const auto parts = components_of(name);
#if defined(_WIN32)
        std::error_code ec;
        fs::create_directories(dir, ec);
        if (ec) return make_unexpected(write_error("Cannot create the directory " + printable(dir) + ": " + ec.message()));
        std::vector<handle> held;
        fs::path shown = dir;
        for (size_t i = 0; i < parts.size(); ++i) {
            shown /= parts[i];
            auto entered = enter_directory(shown, i + 1 == parts.size());
            if (!entered) return make_unexpected(entered.error());
            held.push_back(std::move(*entered));
        }
#else
        auto current = open_destination_directory(dir);
        if (!current) return make_unexpected(current.error());
        fs::path shown = dir;
        for (size_t i = 0; i < parts.size(); ++i) {
            shown /= parts[i];
            auto next = enter_directory(*current, parts[i], shown, i + 1 == parts.size());
            if (!next) return make_unexpected(next.error());
            current = std::move(next);
        }
#endif
        return {};
    }

    error moved_from(error_code code) {
        return error{code, "The file stream was moved from"};
    }
} // namespace

struct file_input_stream::impl {
    input_file file;
};

file_input_stream::file_input_stream(std::unique_ptr<impl> file) : impl_(std::move(file)) {}
file_input_stream::file_input_stream(file_input_stream&& other) noexcept = default;
file_input_stream& file_input_stream::operator=(file_input_stream&& other) noexcept = default;
file_input_stream::~file_input_stream() = default;

result_t<file_input_stream> file_input_stream::open(const std::filesystem::path& path) {
    auto file = input_file::open(path);
    if (!file) return make_unexpected(file.error());
    return file_input_stream(std::make_unique<impl>(impl{std::move(*file)}));
}

result_t<size_t> file_input_stream::read(mutable_byte_span buffer) {
    if (!impl_) return make_unexpected(moved_from(error_code::ReadError));
    return impl_->file.read(buffer);
}

void_result_t file_input_stream::seek(size_t pos) {
    if (!impl_) return make_unexpected(moved_from(error_code::SeekError));
    return impl_->file.seek(pos);
}

result_t<size_t> file_input_stream::tell() const {
    if (!impl_) return make_unexpected(moved_from(error_code::SeekError));
    return impl_->file.tell();
}

result_t<size_t> file_input_stream::size() const {
    if (!impl_) return make_unexpected(moved_from(error_code::ReadError));
    return impl_->file.size();
}

struct file_output_stream::impl {
    output_file file;
};

file_output_stream::file_output_stream(std::unique_ptr<impl> file) : impl_(std::move(file)) {}
file_output_stream::file_output_stream(file_output_stream&& other) noexcept = default;
file_output_stream& file_output_stream::operator=(file_output_stream&& other) noexcept = default;
file_output_stream::~file_output_stream() = default;

result_t<file_output_stream> file_output_stream::create(const std::filesystem::path& path) {
    auto file = output_file::create(path);
    if (!file) return make_unexpected(file.error());
    return file_output_stream(std::make_unique<impl>(impl{std::move(*file)}));
}

void_result_t file_output_stream::write(byte_span data) {
    if (!impl_) return make_unexpected(moved_from(error_code::WriteError));
    return impl_->file.write(data);
}

namespace detail {
    result_t<byte_vector> read_file(const std::filesystem::path& path) {
        auto file = input_file::open(path);
        if (!file) return make_unexpected(file.error());
        return read_sized(*file);
    }

    result_t<std::unique_ptr<output_stream>> create_file(const std::filesystem::path& path) {
        auto file = output_file::create(path);
        if (!file) return make_unexpected(file.error());
        return std::unique_ptr<output_stream>(std::make_unique<output_file>(std::move(*file)));
    }

    result_t<std::unique_ptr<output_stream>> create_file_below(const std::filesystem::path& dir, std::string_view name) {
        auto file = output_file::create_below(dir, name);
        if (!file) return make_unexpected(file.error());
        return std::unique_ptr<output_stream>(std::make_unique<output_file>(std::move(*file)));
    }

    void_result_t create_directory_below(const std::filesystem::path& dir, std::string_view name) {
        return make_directory_below(dir, name);
    }
} // namespace detail

result_t<byte_vector> read_stream(std::istream& is) {
    byte_vector buf;

    if (is.bad() || (is.fail() && !is.eof())) {
        return make_unexpected(error{error_code::ReadError, "The input stream is in a failed state"});
    }
    if (is.eof()) return buf;

    // Probe the buffer directly so a failed seek on a sequential source
    // leaves the stream state intact.
    auto* source = is.rdbuf();
    const auto start = source->pubseekoff(0, std::ios::cur, std::ios::in);
    if (start >= 0) {
        const auto end = source->pubseekoff(0, std::ios::end, std::ios::in);
        if (end >= 0) {
            if (source->pubseekpos(start, std::ios::in) != start) {
                return make_unexpected(error{error_code::ReadError, "Cannot restore stream position"});
            }
            if (end > start) buf.reserve(static_cast<size_t>(end - start));
        }
    }

    bstream::stream_copier::copy_to_vector(is, buf);

    if (is.bad()) {
        return crate::make_unexpected(error{error_code::ReadError, "Failed to read from stream"});
    }

    return buf;
}

} // namespace crate
