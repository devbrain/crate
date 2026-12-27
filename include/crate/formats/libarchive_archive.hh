#pragma once

#include <crate/formats/archive.hh>

namespace crate {
    /// Archive implementation using libarchive for format support.
    /// This provides access to formats like tar, cpio, iso9660, 7zip, etc.
    /// Note: With core-only libarchive (no compression libs), only uncompressed
    /// archives are supported directly. Compressed data can be handled by
    /// combining with crate's decompressors in a future iteration.
    /// It reads every archive format libarchive's archive_read_support_format_all()
    /// enables except mtree and CAB. An mtree file is a manifest naming local files, which
    /// libarchive's reader can open for their data. libarchive's CAB reader decodes an LZX
    /// match that reaches before its folder's first byte from window memory it never
    /// wrote, and CAB checksums only the compressed data, so nothing catches the bad
    /// output: cab_archive reads CAB. CAB input no other format takes (a cabinet, or an
    /// MS-DOS executable holding one where libarchive's CAB reader would find it) fails to
    /// open with InvalidSignature, its message naming cab_archive and the cabinet's offset
    /// in an executable. Other input no format recognises, an mtree manifest included,
    /// opens as one raw member holding the input itself.
    class CRATE_EXPORT libarchive_archive : public archive {
        public:
            using archive::extract;

            ~libarchive_archive() override;

            /// Open an archive from memory
            static result_t<std::unique_ptr<libarchive_archive>> open(byte_span data);

            /// Open an archive from a file path
            static result_t<std::unique_ptr<libarchive_archive>> open(const std::filesystem::path& path);

            /// Open an archive from a stream
            /// Borrows the seekable stream for callbacks throughout the archive lifetime.
            static result_t<std::unique_ptr<libarchive_archive>> open(std::istream& stream);

            const std::vector <file_entry>& files() const override;
            result_t <byte_vector> extract(const file_entry& entry) override;
            result_t <size_t> extract_to(const file_entry& entry, output_stream& dest) override;
            result_t <std::unique_ptr<std::istream>> extract_stream(const file_entry& entry) override;

            /// Get the archive format name (e.g., "POSIX tar", "7-Zip", "ISO9660")
            [[nodiscard]] std::string format_name() const;

            /// Limit the memory of decoded members kept for repeated extract_stream() calls
            /// (64 MiB by default; 0 keeps none). extract() moves a cached member out of
            /// the cache, copying it only while a stream still reads it.
            void set_cache_limit(size_t bytes);

        private:
            libarchive_archive();
            void_result_t parse();

            friend struct archive_loader;
            struct impl;
            std::unique_ptr<impl> pimpl_;
    };
} // namespace crate
