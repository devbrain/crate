#pragma once

#include <crate/core/types.hh>
#include <crate/core/error.hh>
#include <crate/core/system.hh>
#include <functional>
#include <filesystem>
#include <istream>
#include <concepts>

namespace crate {
    // File entry information.
    //
    // name is a relative path with '/' separators, confined to the extraction directory.
    // datetime is a DOS stamp; formats that store a Unix time are converted to the local
    // time zone. Times before 1980 list as 1980-01-01 00:00:00 and times after 2107 as
    // 2107-12-31 23:59:58. A field a reader does not fill keeps its default: a zero stamp,
    // no attributes, false.
    //
    // What each reader fills besides name and uncompressed_size:
    //
    //   reader      compressed_size  datetime         attribs               is_directory  is_encrypted  name_is_utf8
    //   ACE         yes              DOS stamp        yes                   yes           yes           -
    //   ARC         yes              DOS stamp        -                     no entries    -             -
    //   ARJ         yes              DOS or Unix      DOS and Windows hosts yes           yes           -
    //   CAB         - (per folder)   DOS stamp        yes                   no entries    -             yes
    //   CHM         -                -                -                     not listed    -             -
    //   floppy      = size           DOS stamp        yes                   not listed    -             -
    //   HA          yes              Unix             -                     not listed    -             -
    //   HYP         yes              DOS stamp        yes                   no entries    -             -
    //   LHA         yes              DOS or Unix      not Amiga hosts [1]   not listed    -             -
    //   libarchive  = size           Unix             -                     yes           yes           -
    //   RAR         yes              DOS; RAR5 Unix   RAR 4, DOS hosts      yes           yes           -
    //   StuffIt     yes              Mac stamp        -                     yes           yes           -
    //   ZIP         yes              DOS stamp        DOS and NTFS hosts    yes           yes           yes
    //   ZOO         yes              DOS stamp        -                     no entries    -             -
    //
    // "not listed": the format stores directory members, the reader leaves them out and
    // their paths show only in the members they hold. "no entries": directories appear
    // only in member paths. attribs sets readonly, hidden, system and archive; exec is not
    // set by any reader. [1] From the MS-DOS attribute extension, else the header byte,
    // which levels 2 and 3 reserve (writers store 0x20 there).
    struct CRATE_EXPORT file_entry {
        std::string name;
        u64 uncompressed_size = 0;
        u64 compressed_size = 0;
        dos_date_time datetime{};
        file_attributes attribs{};
        u32 folder_index = 0;
        u64 folder_offset = 0;
        bool is_directory = false;
        bool is_encrypted = false;

        /// Check if this entry represents a directory
        [[nodiscard]] bool directory() const;

        /// Check if this entry is encrypted
        [[nodiscard]] bool encrypted() const;

        /// Get compression ratio (0.0 = no compression, 1.0 = fully compressed)
        /// Returns 0.0 for empty files or directories
        [[nodiscard]] double compression_ratio() const;

        /// Get compression percentage (100 = fully compressed, 0 = no compression)
        [[nodiscard]] int compression_percent() const;
    };

    // Archive interface
    class CRATE_EXPORT archive {
        public:
            virtual ~archive() = default;

            // Get list of files
            [[nodiscard]] virtual const std::vector <file_entry>& files() const = 0;

            // Extract a file to memory (must be implemented by derived classes)
            [[nodiscard]] virtual result_t <byte_vector> extract(const file_entry& entry) = 0;

            // Extract a file to an output stream (default implementation uses extract to memory)
            [[nodiscard]] virtual result_t <size_t> extract_to(const file_entry& entry, output_stream& dest);

            // Extract a file to disk (default implementation using extract_to). The file, and
            // the directories above it, are created at the first bytes or when the member is
            // complete: a member that fails before producing bytes leaves no file, and an
            // existing file as it was. dest is the caller's path: symbolic links in it, at it
            // or above it are followed.
            virtual void_result_t extract(const file_entry& entry,
                                          const std::filesystem::path& dest);

            // Extract a file as a readable stream
            // Default implementation calls extract() and wraps the result in a byte_vector_istream.
            // Subclasses may override to decompress on-demand without buffering the full file.
            [[nodiscard]] virtual result_t<std::unique_ptr<std::istream>>
            extract_stream(const file_entry& entry);

            // Extract all files (default implementation). Each member goes to dest_dir joined
            // with its sanitized name; a file whose name has no safe component fails with
            // InvalidHeader, and such a directory stands for dest_dir. dest_dir is the
            // caller's and is followed if it is a symbolic link, but nothing below it is,
            // since the archive chose those names: a link at a member's name, or a file
            // there with other hard links, is replaced by the member's file (or directory),
            // and a link standing for a directory on the way to a member fails with
            // WriteError naming it. Members are written through extract_to, not through
            // extract(entry, dest).
            virtual void_result_t extract_all(const std::filesystem::path& dest_dir);

            // Callback for file-level progress reporting (file N of M)
            using progress_callback_t = std::function<void(const file_entry&, size_t current, size_t total)>;
            virtual void set_progress_callback(progress_callback_t cb);

            // Callback for byte-level progress within a file (bytes_written, total_expected)
            // total_expected is the uncompressed size, may be 0 if unknown
            using byte_progress_callback_t = std::function<void(const file_entry&, size_t bytes_written, size_t total_expected)>;
            virtual void set_byte_progress_callback(byte_progress_callback_t cb);

        protected:
            progress_callback_t progress_cb_;
            byte_progress_callback_t byte_progress_cb_;
    };

    /// Concept for types that can be used as archives. Every reader models it.
    /// Requires:
    /// - static open(byte_span) and open(std::istream&) returning result_t<unique_ptr<T>>
    /// - files() returning const vector<file_entry>&
    /// - extract(file_entry) returning result_t<byte_vector>
    template<typename T>
    concept ArchiveLike = requires(T& archive, const T& const_archive, byte_span data,
                                   std::istream& stream, const file_entry& entry)
    {
        // Must have a static open method
        { T::open(data) } -> std::same_as <result_t <std::unique_ptr <T>>>;
        // Must have a static open-from-stream method
        { T::open(stream) } -> std::same_as <result_t <std::unique_ptr <T>>>;
        // Must provide file listing
        { const_archive.files() } -> std::same_as <const std::vector <file_entry>&>;
        // Must be able to extract files
        { archive.extract(entry) } -> std::same_as <result_t <byte_vector>>;
    };
} // namespace crate
