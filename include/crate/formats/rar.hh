#pragma once

#include <crate/formats/archive.hh>
#include <functional>
#include <array>
#include <string>
#include <vector>

namespace crate {
    namespace rar {
        // Signatures
        constexpr u8 OLD_SIGNATURE[] = {'R', 'E', 0x7E, 0x5E};
        constexpr u8 V4_SIGNATURE[] = {'R', 'a', 'r', '!', 0x1A, 0x07, 0x00};
        constexpr u8 V5_SIGNATURE[] = {'R', 'a', 'r', '!', 0x1A, 0x07, 0x01, 0x00};

        // Volume provider callback type
        // Receives the requested volume number (0-based) and the current path when known.
        // Returns the volume bytes or an empty vector if unavailable.
        using volume_provider = std::function <byte_vector(unsigned volume_num, const std::string& current_path)>;

        // Simple file-based volume provider that follows RAR naming conventions
        // A .partN name selects numbered volumes for both RAR4 and RAR5.
        // Other paths use the older sequence archive.rar, archive.r00, archive.r01, ...
        CRATE_EXPORT volume_provider make_file_volume_provider(const std::filesystem::path& first_volume);

        // RAR version
        enum version {
            OLD = 1, // < 1.50
            V4 = 4, // 1.50 - 4.20
            V5 = 5 // 5.0+
        };

        // Block types (v4)
        enum block_type : u8 {
            MARKER = 0x72,
            ARCHIVE_HEADER = 0x73,
            FILE_HEADER = 0x74,
            COMMENT = 0x75,
            EXTRA_INFO = 0x76,
            SUBBLOCK_OLD = 0x77,
            RECOVERY_RECORD = 0x78,
            AUTH_INFO = 0x79,
            SUBBLOCK_NEW = 0x7A,
            END_OF_ARCHIVE = 0x7B
        };

        // v5 header types
        enum v5_header_type : unsigned {
            V5_ARCHIVE = 1,
            V5_FILE = 2,
            V5_SERVICE = 3,
            V5_ENCRYPTION = 4,
            V5_EOA = 5
        };

        // Compression methods
        enum method : u8 {
            STORE = 0x30,
            FASTEST = 0x31,
            FAST = 0x32,
            NORMAL = 0x33,
            GOOD = 0x34,
            BEST = 0x35
        };

        // Host OS
        enum host_os : u8 {
            OS_DOS = 0,
            OS_OS2 = 1,
            OS_WINDOWS = 2,
            OS_UNIX = 3,
            OS_MACOS = 4
        };

        // V4 archive header flags
        constexpr u16 v4_archive_comment = 0x0002; // Archive has comment
        constexpr u16 v4_archive_solid = 0x0008; // Solid archive (files share dictionary)
        constexpr u16 v4_numbered_volumes = 0x0010; // New volume naming (.partN.rar)
        constexpr u16 v4_signed_archive = 0x0020; // Authenticity verification
        constexpr u16 v4_encrypted_headers = 0x0080; // Block headers are encrypted

        // V4 file header flags
        constexpr u16 v4_file_from_previous = 0x0001;
        constexpr u16 v4_file_continues = 0x0002;
        constexpr u16 v4_file_encrypted = 0x0004;
        constexpr u16 v4_file_solid = 0x0010; // File uses dictionary from previous file
        constexpr u16 v4_file_high_sizes = 0x0100;
        constexpr u16 v4_file_unicode = 0x0200;
        constexpr u16 v4_file_salt = 0x0400;
        constexpr u16 v4_file_extended_times = 0x1000;

        // V5 archive flags
        constexpr unsigned v5_volume_number = 0x0002; // Volume number field present
        constexpr unsigned v5_archive_solid = 0x0004; // Solid archive

        // V5 header flags
        constexpr unsigned v5_header_extra = 0x0001; // Extra area present
        constexpr unsigned v5_header_data = 0x0002; // Data area present
        constexpr unsigned v5_header_from_previous = 0x0008; // Data continued from previous volume
        constexpr unsigned v5_header_continues = 0x0010; // Data continued in next volume

        // V5 service header names
        constexpr const char* SERVICE_CMT = "CMT"; // Archive comment
        constexpr const char* SERVICE_QO = "QO"; // Quick open record
        constexpr const char* SERVICE_ACL = "ACL"; // NTFS ACL
        constexpr const char* SERVICE_STM = "STM"; // NTFS stream
        constexpr const char* SERVICE_RR = "RR"; // Recovery record

        // V5 file flags
        constexpr unsigned v5_file_directory = 0x0001; // Entry is directory
        constexpr unsigned v5_file_mtime = 0x0002; // Time field present
        constexpr unsigned v5_file_crc32 = 0x0004; // CRC32 field present
        constexpr unsigned v5_file_size_unknown = 0x0008; // Unpacked size unknown

        // Redirection types for links and references
        enum redirection_type : u8 {
            link_none = 0,
            link_unix_symlink = 1,
            link_windows_symlink = 2,
            link_windows_junction = 3,
            link_hard = 4,
            link_file_copy = 5
        };

        // Represents one part of a file (possibly spanning volumes)
        struct CRATE_EXPORT file_part {
            unsigned volume_num = 0; // Which volume this part is on
            u64 data_pos = 0; // Position in that volume's data
            u64 compressed_size = 0; // Size of this part
        };

    }

    // RAR archive parser with multi-volume support
    // Supports RAR4 and RAR5 formats, including archives split across multiple volumes.
    class CRATE_EXPORT rar_archive : public archive {
        public:
            using archive::extract;

            // Destructor (required for PIMPL)
            ~rar_archive() override;

            // Open a single-volume archive from memory
            static result_t<std::unique_ptr<rar_archive>> open(byte_span data);

            // Open a single-volume archive from file
            static result_t<std::unique_ptr<rar_archive>> open(const std::filesystem::path& path);

            // Open a single-volume archive from a stream
            static result_t<std::unique_ptr<rar_archive>> open(std::istream& stream);

            // Open a multi-volume archive with custom volume provider
            // The provider is called to get subsequent volumes when needed
            static result_t<std::unique_ptr<rar_archive>> open(byte_span first_volume,
                                                                 rar::volume_provider provider);

            // Open a multi-volume archive from file path (auto-detects volume naming)
            static result_t<std::unique_ptr<rar_archive>> open_multivolume(const std::filesystem::path& path);

            const std::vector <file_entry>& files() const override;

            result_t <byte_vector> extract(const file_entry& entry) override;

            void_result_t extract(const file_entry& entry, const std::filesystem::path& dest) override;

            void_result_t extract_all(const std::filesystem::path& dest_dir) override;

            // Accessors
            [[nodiscard]] rar::version version() const;
            [[nodiscard]] bool is_header_encrypted() const;
            [[nodiscard]] unsigned volume_count() const;
            [[nodiscard]] bool is_multivolume() const;
            [[nodiscard]] bool is_solid() const;
            [[nodiscard]] const std::string& comment() const;
            [[nodiscard]] bool has_comment() const;

            // Check if any file is encrypted
            [[nodiscard]] bool has_encrypted_files() const;

            // Whether every member can be extracted: false when headers are encrypted, when a
            // member is encrypted and no password is set, or when a split member has parts in
            // volumes that were not loaded.
            [[nodiscard]] bool all_extractable() const;

            // Set password for encrypted archives, in UTF-8 (RAR 3.x hashes it as UTF-16LE).
            // Crate stops listing at encrypted headers. If none of the members are
            // visible, open fails with EncryptionError. Earlier members remain listed.
            void set_password(const std::string& password);

            // Verify password against stored check value (RAR5 only)
            // Returns true if password is likely correct, false otherwise
            [[nodiscard]] bool verify_password(const std::string& password) const;

        private:
            rar_archive();

            // PIMPL for internal implementation details
            struct impl;
            mutable std::unique_ptr<impl> pimpl_;
    };
} // namespace crate
