#include <bstream/span_reader.hh>
#include <crate/formats/rar.hh>
#include <crate/formats/rar_internal.hh>
#include <crate/compression/rar_unpack.hh>
#include <crate/compression/rar_20.hh>
#include <crate/crypto/blake2.hh>
#include <crate/crypto/aes_decoder.hh>
#include <crate/crypto/rar_keys.hh>
#include <crate/core/crc.hh>
#include <cctype>
#include <crate/core/path.hh>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <crate/core/archive_input.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/utf16.hh>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace crate {

namespace {
    size_t checked_size(const bstream::span_reader& in, u64 size) {
        if (size > in.remaining()) throw bstream::eof_error("RAR header size past its bounds");
        return static_cast<size_t>(size);
    }

    byte_span read_bytes(bstream::span_reader& in, u64 size) {
        return in.read_span(checked_size(in, size));
    }

    void skip_bytes(bstream::span_reader& in, u64 size) {
        in.skip(checked_size(in, size));
    }

    error header_error(error_code code, unsigned volume, size_t offset, const std::string& what) {
        return error{code, "RAR header at offset " + std::to_string(offset) +
            (volume ? " of volume " + std::to_string(volume + 1) : std::string()) + " " + what};
    }

    constexpr u16 long_block = 0x8000;
    constexpr u16 file_comment = 0x0008;
    constexpr u16 dictionary_bits = 0x00e0;
    constexpr u16 recovery_space = 0x0004;
    constexpr u16 unix_owner = 0x0101;
    constexpr size_t base_header = 7;
    constexpr size_t main_header = 13;
    constexpr size_t fixed_file = 32;
    constexpr size_t v4_salt = 8;
    constexpr size_t high_sizes = 8;

    // Extended time groups have a presence bit and a fractional byte count.
    // The base file header already holds the modification time.
    unsigned time_bytes(u16 times, unsigned shift) {
        constexpr unsigned present = 8, fraction = 3, modification = 12;
        const unsigned group = static_cast<unsigned>(times) >> shift;
        return (group & present) ? (shift == modification ? 0u : 4u) + (group & fraction) : 0;
    }

    // An embedded comment has a separate checksum. The file's checksum
    // stops after modification, creation and access times, before archive time.
    size_t before_comment(byte_span block, u16 flags) {
        if (block.size() < fixed_file) return block.size();
        size_t end = fixed_file + read_u16_le(block.data() + 26);
        if (flags & rar::v4_file_high_sizes) end += high_sizes;
        if (flags & rar::v4_file_salt) end += v4_salt;
        if ((flags & rar::v4_file_extended_times) && end + 2 <= block.size()) {
            const auto times = read_u16_le(block.data() + end);
            end += 2;
            for (const unsigned shift : {12u, 8u, 4u}) {
                end += time_bytes(times, shift);
            }
        }
        return std::min(end, block.size());
    }

    bool valid_header_crc(byte_span block, bool signed_archive) {
        const u16 flags = read_u16_le(block.data() + 3);
        const auto type = block[2];
        size_t length = block.size();
        if (type == rar::ARCHIVE_HEADER && (flags & rar::v4_archive_comment)) length = std::min(length, main_header);
        if (type == rar::FILE_HEADER && (flags & file_comment)) length = before_comment(block, flags);
        if (static_cast<u16>(eval_crc_32(block.subspan(2, length - 2))) == read_u16_le(block.data())) return true;
        // Legacy signature records in signed archives and the Unix owner
        // subblock have no reliable CRC. Recovery space can be zero-filled.
        if (type == rar::EXTRA_INFO || type == rar::AUTH_INFO) return signed_archive;
        if (type == rar::SUBBLOCK_OLD) return length >= 13 && read_u16_le(block.data() + 11) == unix_owner;
        return type == rar::END_OF_ARCHIVE && (flags & recovery_space) &&
               std::ranges::all_of(block.last(7), [](u8 b) { return b == 0; });
    }

    bool v4_block_type(u8 type) {
        return type >= rar::MARKER && type <= rar::END_OF_ARCHIVE;
    }

    // Blocks that always hold a data size, which RAR writes with flag 0x8000.
    bool v4_block_with_data(u8 type) {
        return type == rar::FILE_HEADER || type == rar::SUBBLOCK_OLD || type == rar::RECOVERY_RECORD ||
               type == rar::SUBBLOCK_NEW;
    }

    // Whether the bytes at start, where a RAR 1.5-4.x walk finds a block that is cut short,
    // too small or damaged, are data after the archive instead. RAR 1.5-2.x archives have no
    // end block, so whatever follows them (padding, a signing certificate, text) is read as
    // one. It is taken for data only where nothing marks it as a block: it is not the first
    // block of the volume, it holds a type byte, it is padding or its type byte is no block
    // type (or that of a block with data, but without the flag for its data size), and its
    // extent ends neither at the end of the volume nor at a block whose CRC checks, as a
    // damaged block's would.
    bool v4_data_after_archive(byte_span volume, size_t start, bool first) {
        if (first) return false;
        const auto rest = volume.subspan(start);
        // One or two bytes are as likely the CRC of a block cut short.
        if (rest.size() < 3) return false;
        auto all = [&](u8 value) { return std::all_of(rest.begin(), rest.end(), [=](u8 b) { return b == value; }); };
        if (all(0x00) || all(0x1A)) return true;
        if (v4_block_type(rest[2])) {
            // Text never sets the flag's bit; a cut block of one of these types has it.
            return v4_block_with_data(rest[2]) && rest.size() >= 7 && !(read_u16_le(rest.data() + 3) & long_block) &&
                   read_u16_le(rest.data() + 5) > rest.size();
        }
        if (rest.size() < 7) return true;
        const u16 flags = read_u16_le(rest.data() + 3);
        const u16 size = read_u16_le(rest.data() + 5);
        if (size < 7) return true;
        u64 end = u64{start} + size;
        // A size past the bytes left ends past the volume whatever data size it flags.
        if ((flags & long_block) && size >= 11 && rest.size() >= 11) end += read_u32_le(rest.data() + 7);
        if (end == volume.size()) return false;
        if (end + 7 <= volume.size()) {
            const auto next = volume.subspan(static_cast<size_t>(end));
            const u16 next_size = read_u16_le(next.data() + 5);
            if (next_size >= 7 && next_size <= next.size() &&
                valid_header_crc(next.first(next_size), false)) {
                return false;
            }
        }
        return true;
    }
}
    namespace rar {
        struct file_info {
            std::string filename;
            u64 compressed_size = 0; // Total compressed size (all parts)
            u64 original_size = 0;
            u32 crc = 0; // Unpacked CRC from the final part. Earlier parts may carry a packed-data CRC.
            bool has_crc = true; // RAR5 may store a BLAKE2sp hash instead, or neither
            bool has_blake2 = false;
            std::array <u8, crypto::blake2sp_hasher::DIGEST_SIZE> blake2{}; // As the CRC, from extra record 2
            dos_date_time datetime{};
            u8 method = 0;
            u8 unpack_version = 0; // RAR4 version needed to unpack, which also selects the encryption
            size_t dictionary = 0; // RAR 1.5 to 4.x window size
            u64 compression_info = 0; // RAR5 compression information: algorithm, solid, method, dictionary
            bool size_unknown = false; // RAR5: the header does not give the unpacked size
            u8 host_os = 0;
            u32 attribs = 0;
            u64 data_pos = 0; // Position of first part (for backward compat)
            bool is_directory = false;
            bool is_encrypted = false;
            bool continued_from_prev = false;
            bool continued_to_next = false;
            bool solid_file = false; // File depends on previous file's dictionary (solid archive)

            // Multi-volume support
            unsigned start_volume = 0; // Volume where this file starts
            std::vector <file_part> parts; // All parts of this file (for split files)

            // Redirection/link support
            redirection_type redir_type = link_none;
            std::string redir_target; // Target filename for hard links/symlinks

            // Encryption support
            std::array <u8, 16> salt{}; // Encryption salt (8 bytes RAR4, 16 bytes RAR5)
            bool has_salt = false; // RAR4 members may be encrypted without a salt
            std::array <u8, 16> iv{}; // Initialization vector (RAR5 only)
            u8 kdf_count = 0; // Key derivation iteration count (log2, RAR5 only)
            u64 crypt_version = 0; // RAR5 encryption record version
            bool hash_mac = false; // RAR5: the CRC is stored as a MAC keyed by the password
            std::array <u8, 8> pwd_check{}; // RAR5 password check value
            bool has_pwd_check = false; // The record holds a check value and its checksum matches
        };

        std::string lower(std::string text) {
            for (auto& c : text) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return text;
        }

        // Byte b of a file name that is not UTF-8 is kept as U+DC00 + b, a surrogate, which
        // UTF-8 cannot hold, so it goes back unchanged.
        constexpr char32_t KEPT_BYTE = 0xDC00;

        std::u32string name_chars(const std::string& name) {
            std::u32string chars;
            const auto* s = reinterpret_cast<const u8*>(name.data());
            for (size_t i = 0; i < name.size();) {
                const auto [cp, len] = detail::next_utf8_char(s, name.size(), i);
                chars.push_back(len == 1 && cp >= 0x80 ? KEPT_BYTE + cp : cp);
                i += len;
            }
            return chars;
        }

        bool kept_byte(char32_t c) {
            return c >= KEPT_BYTE + 0x80 && c <= KEPT_BYTE + 0xFF;
        }

        // Back to UTF-8; nothing for a code point that is neither a character nor a kept byte.
        std::optional<std::string> name_bytes(const std::u32string& chars) {
            std::string out;
            for (const char32_t c : chars) {
                if (kept_byte(c)) {
                    out.push_back(static_cast<char>(c - KEPT_BYTE));
                } else if ((c >= 0xD800 && c <= 0xDFFF) || c > 0x10FFFF) {
                    return std::nullopt;
                } else {
                    detail::append_utf8(out, c);
                }
            }
            return out;
        }

        namespace {
            bool digit(char32_t c) { return c >= U'0' && c <= U'9'; }

            // Old volumes count in the extension. A carry can advance the letter
            // (r99 -> s00). A changed dot can introduce a new extension.
            bool advance_extension(std::u32string& file) {
                const auto dot = file.rfind(U'.');
                if (dot == file.npos) {
                    file += U".r00";
                    return true;
                }
                const auto start = dot + 1;
                auto ext = file.substr(start);
                for (auto& c : ext) if (c >= U'A' && c <= U'Z') c += U'a' - U'A';
                if (ext.size() < 2 || ext == U"exe" || ext == U"sfx") {
                    file.replace(start, file.npos, U"r00");
                } else if (ext.size() < 3 || !digit(ext[1]) || !digit(ext[2])) {
                    file.replace(start + 1, file.npos, U"00");
                } else {
                    size_t i = file.size() - 1;
                    while (i > start && file[i] == U'9') file[i--] = U'0';
                    if (kept_byte(file[i])) return false;
                    file[i] = file[i] == U'9' ? U'a' : file[i] + 1;
                }
                return file.find_first_of(U"/\\") == file.npos;
            }

            // The final group of digits is the counter, except for forms like
            // .part01of10 where the previous group belongs to the same suffix.
            bool add_volume_number(std::string& file, unsigned n) {
                const auto dot = file.rfind('.');
                if (dot == file.npos) file += ".rar";
                else {
                    const auto ext = lower(file.substr(dot + 1));
                    if (ext.empty() || ext == "sfx" || ext == "exe") file.replace(dot + 1, file.npos, "rar");
                }
                constexpr auto digits = "0123456789";
                auto last = file.find_last_of(digits);
                if (last == file.npos) return false;
                auto start = file.find_last_not_of(digits, last) + 1;
                if (start) {
                    const auto separator = file.rfind('.', start - 1);
                    const auto previous = file.find_last_of(digits, start - 1);
                    if (separator != file.npos && previous != file.npos && previous > separator) {
                        last = previous;
                        start = file.find_last_not_of(digits, last) + 1;
                    }
                }
                u64 carry = n;
                for (size_t i = last + 1; i > start && carry; ) {
                    carry += static_cast<unsigned>(file[--i] - '0');
                    file[i] = static_cast<char>('0' + carry % 10);
                    carry /= 10;
                }
                if (carry) file.insert(start, std::to_string(carry));
                return true;
            }

            volume_provider file_provider(const std::filesystem::path& first, bool numbered) {
                return [first, numbered](unsigned n, const std::string&) -> byte_vector {
                    auto utf8 = first.filename().u8string();
                    std::string file(utf8.begin(), utf8.end());
                    if (numbered) {
                        if (!add_volume_number(file, n)) return {};
                    } else {
                        auto chars = name_chars(file);
                        for (unsigned i = 0; i < n; ++i) if (!advance_extension(chars)) return {};
                        auto bytes = name_bytes(chars);
                        if (!bytes) return {};
                        file = std::move(*bytes);
                    }
                    if (file.find('\0') != file.npos) return {};
                    const std::filesystem::path next(std::u8string(file.begin(), file.end()));
                    if (next.has_root_path() || next.has_parent_path() || next == "." || next == "..") return {};
                    auto result = detail::read_file(first.parent_path() / next);
                    return result ? std::move(*result) : byte_vector{};
                };
            }
        }

        volume_provider make_file_volume_provider(const std::filesystem::path& first_volume) {
            // With just a path the .partN convention is the available hint.
            return file_provider(first_volume, lower(first_volume.filename().string()).find(".part") != std::string::npos);
        }
    }

struct CRATE_NO_EXPORT rar_archive::impl {
    static result_t<std::unique_ptr<rar_archive>> open_owned(
        result_t<byte_vector> data, rar::volume_provider provider = {}, const std::filesystem::path* path = nullptr);

    void add_member(rar::file_info member);
    void record_member(rar::file_info&& file, size_t offset);
    void_result_t detect_and_parse();
    void_result_t parse_old();
    void_result_t parse_volume(size_t offset);
    void_result_t parse_v4(size_t start);
    void_result_t parse_v5(size_t start);
    void_result_t parse_remaining_volumes();
    bool numbered_ = false;
    std::vector <byte_vector> volumes_;
    unsigned current_volume_ = 0;
    rar::volume_provider volume_provider_;

    rar::version version_ = rar::V4;
    std::vector <rar::file_info> members_;
    std::vector <file_entry> files_;
    bool header_encrypted_ = false;
    rar::file_info header_cipher_; // RAR5 header encryption: salt, KDF count and check value
    void_result_t header_encryption_error() const;
    bool has_split_files_ = false;
    bool is_solid_ = false;
    std::string comment_;
    bool comment_read_ = false;
    // Split members still waiting for their next part, by name, oldest first from head.
    struct waiting_members {
        std::vector<size_t> members;
        size_t head = 0;
    };
    std::unordered_map<std::string, waiting_members> waiting_parts_;
    // Members that received a part from the volume parsed last.
    std::vector<size_t> parts_in_volume_;

    // Links resolve to the first matching raw member name in archive order.
    std::unordered_map<size_t, size_t> link_targets_;
    std::unordered_map<size_t, std::optional<byte_vector>> referenced_;
    void index_links();
    void_result_t verify_crc(const rar::file_info& member, byte_span unpacked) const;
    bool stored(const rar::file_info& member) const {
        return version_ == rar::V4 ? member.method == rar::STORE : member.method == 0;
    }
    bool has_password_ = false; // the password itself is kept only by keys_
    void_result_t check_cipher(const rar::file_info& member) const;

    std::mutex solid_mutex;
    std::unique_ptr<decompressor> solid_decoder;
    std::optional<size_t> solid_last_extracted;

    void_result_t decrypt_data(const rar::file_info& member, byte_vector& data) const;
    result_t<byte_span> packed_data(const rar::file_info& member, byte_vector& scratch) const;
    void_result_t decompress_solid(size_t file_index, byte_span compressed, byte_vector& output);

    // The password and the keys derived from it, by salt (crypto::rar_key_store).
    mutable crypto::rar_key_store keys_;
};

// The ciphers Crate cannot decrypt are refused before any key is derived
// (rar-crypto.md sections 1 and 4).
void_result_t rar_archive::impl::check_cipher(const rar::file_info& member) const {
    if (version_ == rar::V5) {
        if (member.crypt_version > crypto::RAR5_CIPHER_VERSION) {
            // Such a member is still encrypted, so without a password it needs one first.
            if (!has_password_) {
                return make_unexpected(error{error_code::PasswordRequired, "Password required for encrypted file"});
            }
            return make_unexpected(error{error_code::EncryptionError,
                "RAR5 encryption version " + std::to_string(member.crypt_version) + " is not supported"});
        }
        if (member.kdf_count > crypto::RAR5_KDF_COUNT_LIMIT) {
            return make_unexpected(error{error_code::EncryptionError,
                "RAR5 key derivation count " + std::to_string(member.kdf_count) + " is above the limit of " +
                    std::to_string(crypto::RAR5_KDF_COUNT_LIMIT)});
        }
        return {};
    }
    // RAR 1.4 archives know only the RAR 1.3 cipher; later ones choose by unpack version.
    const char* cipher = nullptr;
    if (version_ == rar::OLD || member.unpack_version == 13) {
        cipher = "RAR 1.3";
    } else if (member.unpack_version == 15) {
        cipher = "RAR 1.5";
    } else if (member.unpack_version == 20 || member.unpack_version == 26) {
        cipher = "RAR 2.0";
    }
    if (cipher) {
        return make_unexpected(error{error_code::EncryptionError, std::string(cipher) + " encryption is not supported"});
    }
    return {};
}

// Crate does not decrypt headers. A RAR5 archive encryption header with a usable check
// value still tells a wrong password apart (rar-crypto.md section 4).
void_result_t rar_archive::impl::header_encryption_error() const {
    const auto& header = header_cipher_;
    if (has_password_ && version_ == rar::V5 && header.has_pwd_check && check_cipher(header)) {
        const auto keys = keys_.rar5(header.salt.data(), header.kdf_count);
        if (!keys || !crypto::rar5_check_value_matches(*keys, header.pwd_check.data())) {
            return make_unexpected(error{error_code::InvalidPassword, "Wrong password for the encrypted headers"});
        }
    }
    return make_unexpected(error{error_code::EncryptionError,
        "The archive headers are encrypted, and Crate does not decrypt headers"});
}

void rar_archive::impl::add_member(rar::file_info member) {
    const rar::file_part part{member.start_volume, member.data_pos, member.compressed_size};
    if (member.continued_from_prev) {
        // The earliest member of this name that waits for a part takes it.
        const auto waiting = waiting_parts_.find(member.filename);
        if (waiting != waiting_parts_.end()) {
            auto& queue = waiting->second;
            const size_t i = queue.members[queue.head];
            auto& previous = members_[i];
            previous.parts.push_back(part);
            previous.compressed_size += part.compressed_size;
            previous.continued_to_next = member.continued_to_next;
            // Earlier parts store the CRC of their own packed bytes; the last one stores
            // the file's, in MAC form if its encryption record says so.
            if (!member.continued_to_next) {
                previous.crc = member.crc;
                previous.has_crc = member.has_crc;
                previous.blake2 = member.blake2;
                previous.has_blake2 = member.has_blake2;
                previous.hash_mac = member.hash_mac;
            }
            files_[i].compressed_size = previous.compressed_size;
            parts_in_volume_.push_back(i);
            if (!previous.continued_to_next && ++queue.head == queue.members.size()) {
                waiting_parts_.erase(waiting);
            }
            return;
        }
    }
    if (member.continued_to_next || member.continued_from_prev) {
        member.parts.push_back(part);
        parts_in_volume_.push_back(members_.size());
    }
    if (member.continued_to_next) waiting_parts_[member.filename].members.push_back(members_.size());

    // Before RAR 2.0 a file header has no solid flag: in a solid archive every member
    // after the first continues the state of the members before it.
    if (version_ == rar::OLD || (version_ == rar::V4 && member.unpack_version < 20)) {
        member.solid_file = is_solid_ && !members_.empty();
    }

    file_entry entry;
    entry.name = sanitize_path(member.filename);
    entry.is_directory = member.is_directory;
    entry.is_encrypted = member.is_encrypted;
    entry.uncompressed_size = member.original_size;
    entry.compressed_size = member.compressed_size;
    entry.datetime = member.datetime;
    entry.folder_index = static_cast<u32>(members_.size());
    entry.folder_offset = member.data_pos;
    if (version_ != rar::V5 && (member.host_os == rar::OS_DOS || member.host_os == rar::OS_OS2 ||
                                member.host_os == rar::OS_WINDOWS)) {
        entry.attribs = detail::dos_attributes(member.attribs);
    }
    files_.push_back(std::move(entry));
    members_.push_back(std::move(member));
}

void rar_archive::impl::index_links() {
    std::unordered_map<std::string_view, size_t> names;
    for (size_t i = 0; i < members_.size(); ++i) {
        const auto& m = members_[i];
        if (m.redir_type != rar::link_hard && m.redir_type != rar::link_file_copy) continue;
        if (names.empty()) {
            for (size_t j = 0; j < members_.size(); ++j) names.try_emplace(members_[j].filename, j);
        }
        const auto target = names.find(m.redir_target);
        const auto index = target == names.end() ? members_.size() : target->second;
        link_targets_.emplace(i, index);
        if (index < members_.size()) referenced_.try_emplace(index);
    }
}

rar_archive::rar_archive() : pimpl_(std::make_unique<impl>()) {}
void_result_t rar_archive::impl::decrypt_data(const rar::file_info& member, byte_vector& data) const {
    // RAR stores an empty encrypted file with no packed bytes, which decrypt to nothing.
    if (data.empty()) return {};
    // AES requires 16-byte block alignment
    if ((data.size() & 15) != 0) {
        return crate::make_unexpected(error{error_code::CorruptData,
            "Encrypted data is not block-aligned (must be multiple of 16 bytes)"});
    }

    crypto::aes_decoder aes;
    if (version_ == rar::V5) {
        // RAR5: AES-256-CBC under the PBKDF2 key, with the record's IV.
        const auto keys = keys_.rar5(member.salt.data(), member.kdf_count);
        if (!keys) {
            return crate::make_unexpected(error{error_code::EncryptionError,
                "RAR5 key derivation count " + std::to_string(member.kdf_count) + " is not supported"});
        }
        aes.init_decrypt(keys->key.data(), 256, member.iv.data());
    } else {
        // RAR 3.x: AES-128-CBC under the key and IV of the SHA-1 derivation.
        const auto keys = keys_.rar3(member.has_salt ? member.salt.data() : nullptr);
        aes.init_decrypt(keys.key.data(), 128, keys.iv.data());
    }

    // The member size bounds the data, so the padding of the last block stays.
    aes.decrypt_cbc(data.data(), data.size());
    return {};
}
// Ordinary members borrow their bytes from the volume. Only a split or
// encrypted payload needs writable storage, reused across solid predecessors.
result_t<byte_span> rar_archive::impl::packed_data(const rar::file_info& member, byte_vector& scratch) const {
    const rar::file_part single{member.start_volume, member.data_pos, member.compressed_size};
    const auto parts = member.parts.empty() ? std::span(&single, 1) : std::span(member.parts);
    for (const auto& part : parts) {
        if (part.volume_num >= volumes_.size()) {
            return make_unexpected(error{error_code::TruncatedArchive, "Missing RAR volume " + std::to_string(part.volume_num + 1)});
        }
        const auto size = volumes_[part.volume_num].size();
        if (part.data_pos > size || part.compressed_size > size - part.data_pos) {
            return make_unexpected(error{error_code::TruncatedArchive, "RAR member data is truncated"});
        }
    }
    auto bytes = [&](const rar::file_part& part) {
        return byte_span(volumes_[part.volume_num]).subspan(static_cast<size_t>(part.data_pos),
                                                            static_cast<size_t>(part.compressed_size));
    };
    if (parts.size() == 1 && !member.is_encrypted) return bytes(parts.front());
    scratch.clear();
    scratch.reserve(static_cast<size_t>(member.compressed_size));
    for (const auto& part : parts) {
        const auto piece = bytes(part);
        scratch.insert(scratch.end(), piece.begin(), piece.end());
    }
    if (member.is_encrypted) {
        if (auto status = decrypt_data(member, scratch); !status) return make_unexpected(status.error());
    }
    return byte_span(scratch);
}

namespace {
    // A FILETIME counts 100 ns ticks from 1601-01-01, 11644473600 seconds before 1970.
    constexpr u64 FILETIME_TICKS = 10000000;
    constexpr i64 FILETIME_UNIX_EPOCH = 11644473600;

    // The fields the file encryption record and the archive encryption header share:
    // version, flags, KDF count, salt, the IV for a file, and the password check value
    // with the start of its SHA-256.
    void read_v5_cipher(bstream::span_reader& in, rar::file_info& member, bool with_iv) {
        member.is_encrypted = true;
        member.crypt_version = rar::read_vint(in);
        constexpr u64 password_check = 1, keyed_checksum = 2;
        const u64 enc_flags = rar::read_vint(in);
        member.hash_mac = (enc_flags & keyed_checksum) != 0;
        member.kdf_count = in.read<u8>(); // log2 of the iteration count
        in.read_exact(member.salt.data(), crypto::RAR5_SALT_BYTES);
        if (with_iv) in.read_exact(member.iv.data(), crypto::RAR5_IV_BYTES);
        if (enc_flags & password_check) {
            in.read_exact(member.pwd_check.data(), member.pwd_check.size());
            const auto check_sum = in.read_span(crypto::RAR5_CHECK_SUM_BYTES);
            member.has_pwd_check = crypto::rar5_check_value_usable(member.pwd_check.data(), check_sum.data());
        }
    }

    enum class extra_kind : u64 { cipher = 1, hash = 2, time = 3, version = 4, link = 5, owner = 6 };

    void read_extra_fields(extra_kind kind, bstream::span_reader& fields, rar::file_info& file) {
        switch (kind) {
            case extra_kind::cipher:
                read_v5_cipher(fields, file, true);
                break;
            case extra_kind::hash:
                if (rar::read_vint(fields) == 0) {
                    fields.read_exact(file.blake2.data(), file.blake2.size());
                    file.has_blake2 = true;
                }
                break;
            case extra_kind::time: {
                constexpr unsigned unix_seconds = 1, modified = 2, created = 4, accessed = 8, nanoseconds = 16;
                const auto flags = rar::read_vint(fields);
                for (unsigned field : {modified, created, accessed}) {
                    if (!(flags & field)) continue;
                    const i64 seconds = flags & unix_seconds ? static_cast<i64>(fields.read<u32>())
                        : static_cast<i64>(fields.read<u64>() / FILETIME_TICKS) - FILETIME_UNIX_EPOCH;
                    if (field == modified) file.datetime = detail::unix_to_dos_datetime(seconds);
                }
                if ((flags & unix_seconds) && (flags & nanoseconds)) {
                    for (unsigned field : {modified, created, accessed}) if (flags & field) fields.skip(4);
                }
                break;
            }
            case extra_kind::version:
                rar::read_vint(fields); // flags
                rar::read_vint(fields); // version number
                break;
            case extra_kind::owner: {
                constexpr unsigned user = 1, group = 2, uid = 4, gid = 8;
                const auto flags = rar::read_vint(fields);
                for (auto field : {user, group}) if (flags & field) skip_bytes(fields, rar::read_vint(fields));
                for (auto field : {uid, gid}) if (flags & field) rar::read_vint(fields);
                break;
            }
            case extra_kind::link: {
                const auto type = rar::read_vint(fields);
                rar::read_vint(fields); // Target flags
                const auto name = read_bytes(fields, rar::read_vint(fields));
                if (type <= rar::link_file_copy) {
                    file.redir_type = static_cast<rar::redirection_type>(type);
                    file.redir_target.assign(name.begin(), name.end());
                }
                break;
            }
        }
    }

    // A missing record envelope ends the extra area. Once a record type is
    // known, its fields must fit inside the record itself.
    void read_v5_extra(bstream::span_reader& header, u64 size, rar::file_info* member = nullptr) {
        // The extra area is right-aligned. Ignore it if it overlaps a required field.
        if (!size || size > header.remaining()) return;
        const auto tail = header.read_span(header.remaining()).last(static_cast<size_t>(size));
        bstream::span_reader area(tail, bstream::endian::little);
        while (area.remaining() >= 2) {
            u64 length;
            try { length = rar::read_vint(area); }
            catch (const bstream::eof_error&) { break; }
            if (!length || length > area.remaining()) break;
            bstream::span_reader record(read_bytes(area, length), bstream::endian::little);
            u64 type;
            try { type = rar::read_vint(record); }
            catch (const bstream::eof_error&) { break; }
            if (member) {
                read_extra_fields(static_cast<extra_kind>(type), record, *member);
            } else if (type == 1) {
                // Main locator offsets are relative to the archive header.
                constexpr unsigned quick_open = 1, recovery = 2;
                const auto flags = rar::read_vint(record);
                for (auto field : {quick_open, recovery}) if (flags & field) rar::read_vint(record);
            }
        }
    }

    enum class algorithm { rar15, rar20, rar29, rar5, unknown };

    algorithm algorithm_of(rar::version version, const rar::file_info& member) {
        if (version == rar::V5) return algorithm::rar5;
        switch (member.unpack_version) {
            case 13:
            case 14:
            case 15:
                return algorithm::rar15;
            case 20:
            case 26:
                return algorithm::rar20;
            case 29:
            case 36:
                return algorithm::rar29;
            default:
                return algorithm::unknown;
        }
    }

    // Every algorithm but an unknown unpack version decodes.
    void_result_t check_algorithm(rar::version version, const rar::file_info& member) {
        const auto unpack_version = std::to_string(member.unpack_version);
        switch (algorithm_of(version, member)) {
            case algorithm::rar5: {
                // The algorithm version and dictionary of the compression information.
                auto format = rar5::format_of(member.compression_info);
                if (!format) return make_unexpected(format.error());
                return {};
            }
            case algorithm::rar29:
            case algorithm::rar20:
            case algorithm::rar15:
                return {};
            case algorithm::unknown:
                break;
        }
        return make_unexpected(error{error_code::UnsupportedVersion, "Unsupported RAR unpack version " + unpack_version});
    }

    // A decoder for an algorithm that check_algorithm accepts.
    std::unique_ptr<decompressor> make_decoder(algorithm kind, bool solid) {
        if (kind == algorithm::rar5) {
            auto decoder = std::make_unique<rar5_decompressor>();
            decoder->set_solid_mode(solid);
            return decoder;
        }
        if (kind == algorithm::rar15) {
            auto decoder = std::make_unique<rar_15_decompressor>();
            decoder->set_solid_mode(solid);
            return decoder;
        }
        if (kind == algorithm::rar20) {
            auto decoder = std::make_unique<rar_20_decompressor>();
            decoder->set_solid_mode(solid);
            return decoder;
        }
        return std::make_unique<rar_29_decompressor>(solid);
    }

    // Data decrypted with a wrong password is random, so a decoder or the CRC rejects it.
    error wrong_password_or_corrupt(const error& e) {
        switch (e.code()) {
            case error_code::InvalidChecksum:
            case error_code::CorruptData:
            case error_code::InvalidHuffmanTable:
            case error_code::InvalidBlockType:
            case error_code::InvalidMatchDistance:
            case error_code::InvalidMatchLength:
            case error_code::OutputBufferOverflow:
            case error_code::InputBufferUnderflow:
                return error{error_code::InvalidChecksum,
                             std::string(e.message()) + " (encrypted member: wrong password or corrupt data)"};
            default:
                return e;
        }
    }

    // Decodes a member, whose declared size the caller has checked against the member cap,
    // into output. Output grows with the decoded bytes: a header may declare far more than
    // its data holds, and claims none of it up front.
    // RAR5 data is read to the end of its last block, which may come after the member's last
    // byte (rar5.md section 9); the decoder stops beyond 65,536 bytes past the size. A header
    // may leave the size unknown, and then the last block alone ends the member.
    void_result_t decode_rar5_member(rar5_decompressor& decoder, const rar::file_info& member, byte_span compressed,
                                     byte_vector& output) {
        auto format = rar5::format_of(member.compression_info);
        if (!format) return make_unexpected(format.error());
        decoder.set_format(*format);
        if (member.size_unknown) {
            decoder.set_size_unknown(true);
            auto result = detail::decode_member(decoder, compressed, detail::max_member_size,
                                                detail::member_end::allow_short, output);
            if (!result) return make_unexpected(result.error());
            return {};
        }
        if (member.original_size == 0) {
            // No output to wait for, but the data may still send code tables that a solid
            // member after it uses; decode_member does not call a decoder for no output.
            decoder.set_expected_output_size(0);
            auto result = decoder.decompress_some(compressed, mutable_byte_span{}, true);
            decoder.clear_expected_output_size();
            if (!result) return make_unexpected(result.error());
            return {};
        }
        auto result = detail::decode_member(decoder, compressed, member.original_size, detail::member_end::exact, output);
        if (!result) return make_unexpected(result.error());
        return {};
    }

    void_result_t decode_member(rar::version version, decompressor& decoder, const rar::file_info& member,
                                byte_span compressed, byte_vector& output) {
        if (version == rar::V5) return decode_rar5_member(static_cast<rar5_decompressor&>(decoder), member, compressed, output);
        const auto kind = algorithm_of(version, member);
        if (kind == algorithm::rar20) static_cast<rar_20_decompressor&>(decoder).set_dictionary_size(member.dictionary);
        if (kind == algorithm::rar29) static_cast<rar_29_decompressor&>(decoder).set_dictionary_size(member.dictionary);
        if (member.original_size == 0 && (kind == algorithm::rar20 || kind == algorithm::rar29)) {
            // An empty member can still supply tables for the next solid member.
            decoder.set_expected_output_size(0);
            auto result = decoder.decompress_some(compressed, {}, true);
            decoder.clear_expected_output_size();
            if (!result) return make_unexpected(result.error());
            return {};
        }
        auto result = detail::decode_member(decoder, compressed, member.original_size,
                                            detail::member_end::must_finish, output);
        if (!result) return make_unexpected(result.error());
        if (*result != member.original_size) {
            return make_unexpected(error{error_code::CorruptData, "Decompressed size mismatch"});
        }
        return {};
    }

    // RAR 1.4 sums the unpacked bytes into 16 bits, rotating the sum left by one bit
    // after each byte.
    u16 rar14_checksum(byte_span data) {
        u16 sum = 0;
        for (const auto b : data) {
            sum = static_cast<u16>(sum + b);
            sum = static_cast<u16>(sum << 1 | sum >> 15);
        }
        return sum;
    }

    void_result_t verify_rar14_checksum(const rar::file_info& member, byte_span unpacked) {
        const auto actual = rar14_checksum(unpacked);
        if (actual == member.crc) return {};
        char msg[64];
        snprintf(msg, sizeof(msg), "RAR 1.4 checksum mismatch: got %04x expected %04x", unsigned{actual}, member.crc);
        return make_unexpected(error{error_code::InvalidChecksum, msg});
    }
}

void_result_t rar_archive::impl::verify_crc(const rar::file_info& member, byte_span unpacked) const {
    if (version_ == rar::OLD) return verify_rar14_checksum(member, unpacked);
    // An encrypted RAR5 member may store its checksum as a MAC keyed by the password.
    std::optional<crypto::rar5_keys> keys;
    if (version_ == rar::V5 && member.is_encrypted && member.hash_mac) keys = keys_.rar5(member.salt.data(), member.kdf_count);
    if (member.has_crc) {
        auto actual = eval_crc_32(unpacked);
        if (keys) actual = crypto::rar5_tweaked_crc(*keys, actual);
        if (actual != member.crc) {
            char msg[64];
            snprintf(msg, sizeof(msg), "CRC mismatch: got %08x expected %08x", actual, member.crc);
            return make_unexpected(error{error_code::InvalidChecksum, msg});
        }
    }
    if (member.has_blake2) {
        auto digest = crypto::blake2sp_hasher::hash(unpacked.data(), unpacked.size());
        if (keys) digest = crypto::rar5_tweaked_digest(*keys, digest);
        if (digest != member.blake2) {
            return make_unexpected(error{error_code::InvalidChecksum, "BLAKE2sp hash mismatch"});
        }
    }
    // Both checksums are optional in RAR5.
    return {};
}

void_result_t rar_archive::impl::decompress_solid(size_t file_index, byte_span compressed, byte_vector& output) {
    std::lock_guard lock(solid_mutex);
    auto& last = solid_last_extracted;
    const auto& members = members_;
    const auto& target = members[file_index];
    const auto kind = algorithm_of(version_, target);
    // A RAR 2.0 member skips the group's members of other algorithms as refused ones, so
    // the decoder of another algorithm is of no use to it: the group replays from its
    // start, as it does when nothing was extracted before.
    if (kind == algorithm::rar20 && last &&
        algorithm_of(version_, members[*last]) != algorithm::rar20) {
        solid_decoder.reset();
        last.reset();
    }
    // Replay only the missing members. A failed predecessor may still leave
    // usable history. Cache it only after the requested member passes its checks.
    const size_t resume = last ? *last + 1 : 0;
    size_t start = file_index;
    while (start > 0 && start != resume) {
        const auto& current = members[start];
        if (!current.is_directory && !stored(current) && !current.solid_file) break;
        --start;
    }
    const auto& first = members[start];
    // Each algorithm keeps its own state, so a member cannot continue the solid data of
    // one that another algorithm packed.
    auto follows = [&](const rar::file_info& prev) -> void_result_t {
        const auto reason = check_algorithm(version_, prev);
        if (algorithm_of(version_, prev) == kind && reason) return {};
        return make_unexpected(error{reason ? error_code::UnsupportedCompression : reason.error().code(),
            target.filename + " needs the solid data of " + prev.filename + ": " +
                (reason ? std::string("another RAR compression algorithm packed it")
                        : std::string(reason.error().message()))});
    };
    auto decoder = std::move(solid_decoder);
    if (start != resume || (!first.solid_file && !first.is_directory && !stored(first))) {
        decoder.reset();
    }
    const auto kept = decoder ? last : std::nullopt;
    last.reset();
    // A kept decoder holds the state of the member extracted last.
    if (kept) {
        auto status = follows(members[*kept]);
        if (!status) return status;
    }
    if (!decoder) decoder = make_decoder(kind, true);
    // One buffer takes the output of every earlier member in turn.
    byte_vector discarded, scratch;
    // Replay rebuilds the dictionary. Each requested member is checked against its own CRC.
    const bool rar15 = kind == algorithm::rar15;
    const bool rar20 = kind == algorithm::rar20;
    for (size_t i = start; i < file_index; ++i) {
        const auto& prev = members[i];
        if (prev.is_directory || stored(prev)) continue;
        // In a RAR 2.0 group a member of another unpack version, or one above the member
        // cap, is refused and skipped in the same way.
        if (rar20 && (algorithm_of(version_, prev) != algorithm::rar20 ||
                      !detail::check_member_size(prev.original_size))) {
            static_cast<rar_20_decompressor&>(*decoder).skip_refused_member();
            continue;
        }
        // A RAR 1.5 member refused before decoding is skipped: the state stays, and the
        // members after it may copy only what is decoded after it. In the RAR 1.4 layout
        // it counts as a failed member (below).
        if (rar15 && (algorithm_of(version_, prev) == algorithm::unknown ||
                      !detail::check_member_size(prev.original_size))) {
            if (version_ == rar::OLD) {
                return make_unexpected(error{error_code::CorruptData,
                    "RAR 1.4 solid group: an earlier member failed (" + prev.filename + ")"});
            }
            static_cast<rar_15_decompressor&>(*decoder).skip_refused_member();
            continue;
        }
        if (kind == algorithm::rar5 && (!check_algorithm(version_, prev) ||
                                        (!prev.size_unknown && prev.original_size > detail::max_member_size))) {
            static_cast<rar5_decompressor&>(*decoder).skip_refused_member();
            continue;
        }
        auto status = follows(prev);
        if (!status) return status;
        // Its first part, and the solid data before it, are in a volume not opened.
        if (prev.continued_from_prev) {
            return make_unexpected(error{error_code::TruncatedArchive,
                members[file_index].filename + " needs the solid data of " + prev.filename +
                    ", which starts in a previous volume that was not opened"});
        }
        if (!prev.size_unknown) status = detail::check_member_size(prev.original_size);
        if (!status) return status;
        if (prev.is_encrypted) {
            if (auto cipher = check_cipher(prev); !cipher) return cipher;
            if (!has_password_) {
                return make_unexpected(error{error_code::PasswordRequired, "Password required for encrypted solid predecessor"});
            }
        }
        const auto packed = packed_data(prev, scratch);
        if (!packed) return make_unexpected(packed.error());
        discarded.clear();
        status = decode_member(version_, *decoder, prev, *packed, discarded);
        if (rar15) {
            // A RAR 1.5 member that fails still leaves the state the next one continues.
            // The 16-bit checksum of RAR 1.4 lets damage through too often for that: there
            // a failed member fails every later one.
            if (version_ == rar::OLD && (!status || !verify_crc(prev, discarded))) {
                return make_unexpected(error{error_code::CorruptData,
                    "RAR 1.4 solid group: an earlier member failed (" + prev.filename + ")"});
            }
            continue;
        }
        // Later members continue from the state left by the last complete item.
    }
    auto status = decode_member(version_, *decoder, target, compressed, output);
    if (!status) return status;
    status = verify_crc(target, output);
    if (!status) return status;
    last = file_index;
    solid_decoder = std::move(decoder);
    return {};
}

void_result_t rar_archive::impl::parse_remaining_volumes() {
    // Crate does not read the later volumes of a RAR 1.4 set.
    if (!volume_provider_ || version_ == rar::OLD) {
        // No provider - check if any files need more volumes
        for (const auto& m : members_) {
            if (m.continued_to_next) {
                has_split_files_ = true;
                // Can't load more volumes without provider
                return {};
            }
        }
        return {};
    }

    // Load volumes until we have all file parts
    while (true) {
        // A file continues if its last part came from the volume parsed last. Only
        // members that received a part from it can qualify, so only those are checked.
        bool need_more = false;
        for (const size_t i : parts_in_volume_) {
            const auto& m = members_[i];
            if (m.continued_to_next && !m.parts.empty() && m.parts.back().volume_num == volumes_.size() - 1) {
                need_more = true;
                break;
            }
        }
        parts_in_volume_.clear();

        if (!need_more) {
            // All files complete or no split files
            break;
        }

        // Try to load next volume
        auto next_vol = volume_provider_(static_cast<unsigned>(volumes_.size()), "");
        if (next_vol.empty()) {
            // No more volumes available
            break;
        }

        volumes_.push_back(std::move(next_vol));

        current_volume_ = static_cast<unsigned>(volumes_.size() - 1);
        if (auto parsed = parse_volume(0); !parsed) return parsed;
    }
    current_volume_ = 0;
    return {};
}

namespace {
    bool starts_with(byte_span data, byte_span mark) {
        return data.size() >= mark.size() && std::ranges::equal(data.first(mark.size()), mark);
    }
}

void_result_t rar_archive::impl::detect_and_parse() {
    const byte_span bytes = volumes_.front();
    if (starts_with(bytes, rar::OLD_SIGNATURE)) {
        version_ = rar::OLD;
        return parse_old();
    }
    if (bytes.size() < sizeof(rar::V4_SIGNATURE) ||
        (bytes.size() == sizeof(rar::V5_SIGNATURE) - 1 && starts_with(bytes, byte_span(rar::V5_SIGNATURE).first(bytes.size())))) {
        return make_unexpected(error{error_code::TruncatedArchive, "RAR signature is cut short"});
    }
    constexpr size_t scan_limit = 1024 * 1024;
    auto remaining = bytes.first(std::min(bytes.size(), scan_limit));
    while (remaining.size() >= sizeof(rar::V4_SIGNATURE)) {
        if (starts_with(remaining, rar::V4_SIGNATURE) || starts_with(remaining, rar::V5_SIGNATURE)) {
            version_ = remaining[6] == 0 ? rar::V4 : rar::V5;
            return parse_volume(std::min(bytes.size(), scan_limit) - remaining.size());
        }
        remaining = remaining.subspan(1);
    }
    return make_unexpected(error{error_code::InvalidSignature, "No RAR signature in the first MiB"});
}

void_result_t rar_archive::impl::parse_volume(size_t offset) {
    const byte_span bytes = volumes_[current_volume_];
    const auto mark = version_ == rar::V5 ? byte_span(rar::V5_SIGNATURE) : byte_span(rar::V4_SIGNATURE);
    if (!starts_with(bytes.subspan(offset), mark)) {
        return make_unexpected(header_error(error_code::InvalidSignature, current_volume_, offset, "has the wrong signature"));
    }
    const size_t start = offset + mark.size();
    if (start == bytes.size()) {
        return make_unexpected(header_error(error_code::TruncatedArchive, current_volume_, start, "is missing after the signature"));
    }
    return version_ == rar::V5 ? parse_v5(start) : parse_v4(start);
}

void rar_archive::impl::record_member(rar::file_info&& file, size_t offset) {
    file.data_pos = offset;
    file.start_volume = current_volume_;
    has_split_files_ |= file.continued_from_prev || file.continued_to_next;
    add_member(std::move(file));
}

// The layout that archivers before RAR 1.50 wrote: the main header's size counts the
// mark, and a file header's size counts from its first field to the member's data.
void_result_t rar_archive::impl::parse_old() try {
    constexpr u8 MAIN_SOLID = 0x08;
    constexpr size_t MAIN_HEADER_SIZE = 7;
    constexpr size_t FILE_HEADER_SIZE = 21; // Without the name
    constexpr u8 DIRECTORY = 0x10;
    const byte_span volume = volumes_[current_volume_];
    const unsigned number = current_volume_;
    constexpr size_t archive_start = 0;
    bstream::span_reader in(volume, bstream::endian::little);
    in.seek(archive_start + 4);
    // The main header may hold an archive comment, which Crate does not read.
    const auto main_size = in.read<u16>();
    const auto main_flags = in.read<u8>();
    if (main_size < MAIN_HEADER_SIZE) {
        return make_unexpected(header_error(error_code::InvalidHeader, number, archive_start,
                                            "is " + std::to_string(main_size) + " bytes long, shorter than its fields"));
    }
    if (main_size > volume.size() - archive_start) {
        return make_unexpected(header_error(error_code::TruncatedArchive, number, archive_start,
                                            "runs past the end of the volume"));
    }
    is_solid_ = (main_flags & MAIN_SOLID) != 0;
    in.seek(archive_start + main_size);

    // The headers have no CRC, and the archive no end block. A header cut short or smaller
    // than its fields, or data past the end, leaves the archive incomplete, so it does not
    // open. Padding after the last member is data after the archive where it reaches past
    // the header size field: no header is 0 or 0x1A1A bytes long (its fields and a name of
    // at most 255 bytes).
    constexpr size_t PADDING_MIN = 12;
    while (in.remaining() != 0) {
        const size_t start = in.tell();
        const auto rest = volume.subspan(start);
        auto all = [&](u8 value) { return std::all_of(rest.begin(), rest.end(), [=](u8 b) { return b == value; }); };
        if (rest.size() >= PADDING_MIN && (all(0x00) || all(0x1A))) break;
        if (rest.size() < FILE_HEADER_SIZE) {
            return make_unexpected(header_error(error_code::TruncatedArchive, number, start, "is cut short"));
        }
        rar::file_info member;
        member.host_os = rar::OS_DOS;
        member.compressed_size = in.read<u32>();
        member.original_size = in.read<u32>();
        member.crc = in.read<u16>();
        const auto size = in.read<u16>();
        if (size < FILE_HEADER_SIZE) {
            return make_unexpected(header_error(error_code::InvalidHeader, number, start,
                                                "is " + std::to_string(size) + " bytes long, shorter than its fields"));
        }
        if (size > rest.size()) {
            return make_unexpected(header_error(error_code::TruncatedArchive, number, start,
                                                "runs past the end of the volume"));
        }
        member.datetime.time = in.read<u16>();
        member.datetime.date = in.read<u16>();
        member.attribs = in.read<u8>();
        const auto flags = in.read<u8>();
        // A value of 2 selects unpack version 13. Other values select version 10.
        member.unpack_version = in.read<u8>() == 2 ? 13 : 10;
        const auto name_size = in.read<u8>();
        member.method = in.read<u8>();
        if (name_size > size - FILE_HEADER_SIZE) {
            return make_unexpected(header_error(error_code::InvalidHeader, number, start,
                                                "has a name that runs past the file header"));
        }
        const auto name = read_bytes(in, name_size);
        member.filename.assign(reinterpret_cast<const char*>(name.data()), name.size());
        in.seek(start);
        skip_bytes(in, size);

        member.continued_from_prev = flags & rar::v4_file_from_previous;
        member.continued_to_next = flags & rar::v4_file_continues;
        member.is_encrypted = flags & rar::v4_file_encrypted;
        member.is_directory = (member.attribs & DIRECTORY) != 0;

        const auto data_size = member.compressed_size;
        if (data_size > in.remaining()) {
            return make_unexpected(header_error(error_code::TruncatedArchive, number, start,
                                                "has data that runs past the end of the volume"));
        }
        record_member(std::move(member), in.tell());
        skip_bytes(in, data_size);
    }
    return {};
} catch (const bstream::eof_error&) {
    // Every read above is checked against the volume first.
    return make_unexpected(error{error_code::TruncatedArchive, "RAR header runs past the end of the volume"});
}
namespace {
    // A RAR 4 name can carry a legacy string and a sequence of UTF-16
    // operations. Prefer the legacy spelling when it is already UTF-8.
    std::string filename_v4(byte_span field, bool unicode) {
        const size_t split = static_cast<size_t>(std::ranges::find(field, 0) - field.begin());
        const std::string plain(field.begin(), field.begin() + static_cast<std::ptrdiff_t>(split));
        if (!unicode || split + 1 >= field.size()) return plain;
        bool multibyte = false;
        for (size_t i = 0; i < split;) {
            auto ch = detail::next_utf8_char(field.data(), split, i);
            if (ch.length == 1 && ch.code >= 128) {
                multibyte = false;
                break;
            }
            multibyte |= ch.length > 1;
            i += ch.length;
        }
        if (multibyte) return plain;

        auto input = field.subspan(split + 1);
        const auto take = [&] {
            const auto b = input.front();
            input = input.subspan(1);
            return b;
        };
        const unsigned high = static_cast<unsigned>(take()) << 8;
        std::u16string units;
        while (!input.empty()) {
            unsigned ops = take();
            for (unsigned shift : {6u, 4u, 2u, 0u}) {
                if (input.empty()) break;
                const auto op = (ops >> shift) & 3;
                if (op == 2 && input.size() < 2) continue;
                const unsigned operand = take();
                if (op == 3) {
                    const bool corrected = operand >= 128;
                    if (corrected && input.empty()) break;
                    const unsigned delta = corrected ? take() : 0;
                    const size_t end = std::min(field.size(), units.size() + (operand % 128) + 2);
                    while (units.size() < end) {
                        const auto low = (field[units.size()] + delta) % 256;
                        units.push_back(static_cast<char16_t>((corrected ? high : 0) + low));
                    }
                } else {
                    const unsigned prefix = op == 0 ? 0 : op == 1 ? high : static_cast<unsigned>(take()) << 8;
                    units.push_back(static_cast<char16_t>(prefix + operand));
                }
            }
        }
        if (const auto end = units.find(u'\0'); end != units.npos) units.resize(end);
        return units.empty() ? plain : detail::utf16_to_utf8(units);
    }

    rar::file_info read_v4_file(bstream::span_reader& header, u16 flags, u64& packed) {
        rar::file_info f;
        f.original_size = header.read<u32>();
        f.host_os = header.read<u8>();
        f.crc = header.read<u32>();
        f.datetime.time = header.read<u16>();
        f.datetime.date = header.read<u16>();
        f.unpack_version = header.read<u8>();
        f.method = header.read<u8>();
        const auto length = header.read<u16>();
        f.attribs = header.read<u32>();
        if (flags & rar::v4_file_high_sizes) {
            packed |= u64{header.read<u32>()} << 32;
            f.original_size |= u64{header.read<u32>()} << 32;
        }
        f.compressed_size = packed;
        f.filename = filename_v4(read_bytes(header, length), flags & rar::v4_file_unicode);
        f.has_salt = flags & rar::v4_file_salt;
        if (f.has_salt) header.read_exact(f.salt.data(), v4_salt);
        if (flags & rar::v4_file_extended_times) {
            const auto times = header.read<u16>();
            for (const auto shift : {12u, 8u, 4u, 0u}) {
                skip_bytes(header, time_bytes(times, shift));
            }
        }
        f.continued_from_prev = flags & rar::v4_file_from_previous;
        f.continued_to_next = flags & rar::v4_file_continues;
        f.is_encrypted = flags & rar::v4_file_encrypted;
        f.is_directory = (flags & dictionary_bits) == dictionary_bits;
        if (!f.is_directory) f.dictionary = size_t{65536} << ((flags & dictionary_bits) >> 5);
        f.solid_file = flags & rar::v4_file_solid;
        constexpr u32 mode_mask = 0170000, symlink = 0120000;
        if (f.host_os == rar::OS_UNIX && (f.attribs & mode_mask) == symlink) f.redir_type = rar::link_unix_symlink;
        return f;
    }

    constexpr u64 solid_bit = 1u << 6;
    constexpr unsigned method_shift = 7;
    constexpr unsigned method_mask = 7;

    rar::file_info read_v5_file(bstream::span_reader& header, u64 flags, u64 packed, u64 extra) {
        rar::file_info f;
        f.compressed_size = packed;
        const auto attributes = rar::read_vint(header);
        f.original_size = rar::read_vint(header);
        f.attribs = static_cast<u32>(rar::read_vint(header));
        f.is_directory = attributes & rar::v5_file_directory;
        f.size_unknown = attributes & rar::v5_file_size_unknown;
        if (attributes & rar::v5_file_mtime) f.datetime = detail::unix_to_dos_datetime(header.read<u32>());
        f.has_crc = attributes & rar::v5_file_crc32;
        if (f.has_crc) f.crc = header.read<u32>();
        f.compression_info = rar::read_vint(header);
        f.method = static_cast<u8>((f.compression_info >> method_shift) & method_mask);
        f.solid_file = f.compression_info & solid_bit;
        f.host_os = static_cast<u8>(rar::read_vint(header));
        const auto name = read_bytes(header, rar::read_vint(header));
        f.filename.assign(name.begin(), name.end());
        f.continued_from_prev = flags & rar::v5_header_from_previous;
        f.continued_to_next = flags & rar::v5_header_continues;
        read_v5_extra(header, extra, &f);
        return f;
    }

    result_t<byte_vector> comment_data(const rar::file_info& file, byte_span data) {
        constexpr size_t max_comment = 16u << 20;
        if (file.original_size > max_comment) {
            return make_unexpected(error{error_code::AllocationLimitExceeded, "RAR comment exceeds 16 MiB"});
        }
        if (!file.method) {
            if (data.size() != file.original_size) {
                return make_unexpected(error{error_code::CorruptData, "RAR stored comment size mismatch"});
            }
            return byte_vector(data.begin(), data.end());
        }
        rar5_decompressor decoder;
        byte_vector bytes;
        auto status = decode_rar5_member(decoder, file, data, bytes);
        if (!status) return make_unexpected(status.error());
        return bytes;
    }
}

void_result_t rar_archive::impl::parse_v4(size_t start) {
    const byte_span volume = volumes_[current_volume_];
    bool signed_archive = false;
    for (size_t at = start; at < volume.size();) {
        const auto rest = volume.subspan(at);
        const auto fail = [&](error_code code, const char* reason) -> void_result_t {
            if (v4_data_after_archive(volume, at, at == start)) return {};
            return make_unexpected(header_error(code, current_volume_, at, reason));
        };
        if (rest.size() < base_header) return fail(error_code::TruncatedArchive, "is cut short");
        const u8 type = rest[2];
        const u16 flags = read_u16_le(rest.data() + 3);
        const size_t size = read_u16_le(rest.data() + 5);
        if (size < base_header) return fail(error_code::InvalidHeader, "is shorter than its fixed fields");
        if (size > rest.size()) return fail(error_code::TruncatedArchive, "runs past the end of the volume");
        const auto block = rest.first(size);
        if (!valid_header_crc(block, signed_archive)) return fail(error_code::InvalidChecksum, "fails its CRC check");
        if (type == rar::END_OF_ARCHIVE) break;

        const size_t data_offset = at + size;
        u64 packed = 0;
        std::optional<rar::file_info> member;
        bstream::span_reader fields(block.subspan(base_header), bstream::endian::little);
        try {
            if (type == rar::ARCHIVE_HEADER) {
                const auto reserved = fields.read_span(main_header - base_header);
                signed_archive = (flags & rar::v4_signed_archive) || std::ranges::any_of(reserved, [](byte b) { return b != 0; });
                is_solid_ |= (flags & rar::v4_archive_solid) != 0;
                if (current_volume_ == 0) numbered_ = flags & rar::v4_numbered_volumes;
                if (flags & rar::v4_encrypted_headers) {
                    header_encrypted_ = true;
                    break;
                }
            } else {
                if ((flags & long_block) || type == rar::FILE_HEADER) packed = fields.read<u32>();
                if (type == rar::FILE_HEADER) member = read_v4_file(fields, flags, packed);
            }
        } catch (const bstream::eof_error&) {
            if (type == rar::FILE_HEADER || type == rar::ARCHIVE_HEADER) {
                return make_unexpected(header_error(error_code::InvalidHeader, current_volume_, at, "has incomplete fields"));
            }
        }
        if (packed > volume.size() - data_offset) {
            return make_unexpected(header_error(error_code::TruncatedArchive, current_volume_, at, "has truncated data"));
        }
        if (member) record_member(std::move(*member), data_offset);
        at = data_offset + static_cast<size_t>(packed);
    }
    return {};
}

void_result_t rar_archive::impl::parse_v5(size_t start) {
    const byte_span volume = volumes_[current_volume_];
    bstream::span_reader input(volume, bstream::endian::little);
    input.seek(start);
    while (input.remaining()) {
        const auto at = input.tell();
        const auto fail = [&](error_code code, const char* reason) -> void_result_t {
            return make_unexpected(header_error(code, current_volume_, at, reason));
        };
        u64 size;
        u32 crc;
        try {
            crc = input.read<u32>();
            size = rar::read_vint(input);
        } catch (const bstream::eof_error&) {
            return fail(error_code::TruncatedArchive, "is cut short");
        }
        if (!size) return fail(error_code::InvalidHeader, "has zero length");
        if (size > input.remaining()) return fail(error_code::TruncatedArchive, "runs past the end of the volume");
        auto header = input.subreader(static_cast<size_t>(size));
        const auto extent = input.tell() - at;
        if (eval_crc_32(volume.subspan(at + 4, extent - 4)) != crc) return fail(error_code::InvalidChecksum, "fails its CRC check");

        u64 type = 0, packed = 0;
        std::optional<rar::file_info> member;
        try {
            type = rar::read_vint(header);
            const auto flags = rar::read_vint(header);
            const auto extra = (flags & rar::v5_header_extra) ? rar::read_vint(header) : 0;
            if (flags & rar::v5_header_data) packed = rar::read_vint(header);
            if (extra >= extent) return fail(error_code::InvalidHeader, "has an oversized extra area");
            if (type == rar::V5_EOA) break;
            if (type == rar::V5_ARCHIVE) {
                const auto properties = rar::read_vint(header);
                is_solid_ |= (properties & rar::v5_archive_solid) != 0;
                if (properties & rar::v5_volume_number) rar::read_vint(header);
                read_v5_extra(header, extra);
            } else if (type == rar::V5_ENCRYPTION) {
                read_v5_cipher(header, header_cipher_, false);
                header_encrypted_ = true;
                break;
            } else if (type == rar::V5_FILE || type == rar::V5_SERVICE) {
                member = read_v5_file(header, flags, packed, extra);
            }
        } catch (const bstream::eof_error&) {
            if (type == rar::V5_FILE || type == rar::V5_ARCHIVE || type == rar::V5_ENCRYPTION || !type) {
                return fail(error_code::InvalidHeader, "has incomplete fields");
            }
        }
        if (packed > input.remaining()) return fail(error_code::TruncatedArchive, "has truncated data");
        const auto offset = input.tell();
        const auto payload = read_bytes(input, packed);
        if (!member) continue;
        if (type == rar::V5_FILE) {
            record_member(std::move(*member), offset);
        } else if (member->filename == rar::SERVICE_CMT && !comment_read_) {
            comment_read_ = true;
            if (member->is_encrypted || member->size_unknown) continue;
            if (auto bytes = comment_data(*member, payload); bytes && verify_crc(*member, *bytes)) {
                comment_.assign(bytes->begin(), bytes->end());
            }
        }
    }
    return {};
}

rar_archive::~rar_archive() = default;
result_t<std::unique_ptr<rar_archive>> rar_archive::impl::open_owned(
    result_t<byte_vector> data, rar::volume_provider provider, const std::filesystem::path* path
) {
    if (!data) return make_unexpected(data.error());
    auto archive = std::unique_ptr<rar_archive>(new rar_archive());
    archive->pimpl_->volumes_.push_back(std::move(*data));
    archive->pimpl_->volume_provider_ = std::move(provider);
    auto result = archive->pimpl_->detect_and_parse();
    if (!result) return make_unexpected(result.error());
    if (archive->pimpl_->header_encrypted_ && archive->pimpl_->members_.empty()) {
        return make_unexpected(archive->pimpl_->header_encryption_error().error());
    }
    if (path) {
        auto& reader = *archive->pimpl_;
        reader.volume_provider_ = rar::file_provider(*path, reader.version_ == rar::V5 || reader.numbered_);
    }
    if (archive->pimpl_->volume_provider_) {
        result = archive->pimpl_->parse_remaining_volumes();
        if (!result) return make_unexpected(result.error());
    }
    archive->pimpl_->index_links();
    return archive;
}

result_t<std::unique_ptr<rar_archive>> rar_archive::open(byte_span data) {
    return impl::open_owned(byte_vector(data.begin(), data.end()));
}

result_t<std::unique_ptr<rar_archive>> rar_archive::open(const std::filesystem::path& path) {
    return impl::open_owned(detail::read_file(path));
}

result_t<std::unique_ptr<rar_archive>> rar_archive::open(std::istream& stream) {
    return impl::open_owned(read_stream(stream));
}

result_t<std::unique_ptr<rar_archive>> rar_archive::open(byte_span first_volume, rar::volume_provider provider) {
    return impl::open_owned(byte_vector(first_volume.begin(), first_volume.end()), std::move(provider));
}

result_t<std::unique_ptr<rar_archive>> rar_archive::open_multivolume(const std::filesystem::path& path) {
    return impl::open_owned(detail::read_file(path), {}, &path);
}

const std::vector<file_entry>& rar_archive::files() const {
    return pimpl_->files_;
}
result_t<byte_vector> rar_archive::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->members_.size()) {
        return crate::make_unexpected(error{error_code::FileNotInArchive, "RAR member index is out of range"});
    }

    const auto& member = pimpl_->members_[entry.folder_index];

    if (member.is_directory) {
        return byte_vector{};
    }

    if (member.is_encrypted) {
        auto status = pimpl_->check_cipher(member);
        if (!status) return make_unexpected(status.error());
        if (!pimpl_->has_password_) {
            return crate::make_unexpected(error{error_code::PasswordRequired, "Password required for encrypted file"});
        }
        if (member.has_pwd_check) {
            const auto keys = pimpl_->keys_.rar5(member.salt.data(), member.kdf_count);
            if (!keys || !crypto::rar5_check_value_matches(*keys, member.pwd_check.data())) {
                return crate::make_unexpected(error{error_code::InvalidPassword, "Wrong password for " + member.filename});
            }
        }
    }
    // Without a password check value, a wrong password shows only as data that fails to
    // decode or to match its CRC.
    const bool unverified = member.is_encrypted && !member.has_pwd_check;
    auto fail = [unverified](const error& e) {
        return make_unexpected(unverified ? wrong_password_or_corrupt(e) : e);
    };

    if (pimpl_->link_targets_.contains(entry.folder_index)) {
        size_t index = entry.folder_index;
        for (size_t depth = 0; depth <= pimpl_->link_targets_.size(); ++depth) {
            const auto link = pimpl_->link_targets_.find(index);
            if (link == pimpl_->link_targets_.end()) {
                const auto& cached = pimpl_->referenced_.at(index);
                if (cached) return *cached;
                return extract(pimpl_->files_[index]);
            }
            index = link->second;
            if (index >= pimpl_->files_.size()) break;
        }
        return make_unexpected(error{error_code::FileNotInArchive, "Missing or cyclic RAR link target"});
    }

    // Handle symlinks - return the target path as content
    if (member.redir_type == rar::link_unix_symlink || member.redir_type == rar::link_windows_symlink ||
        member.redir_type == rar::link_windows_junction) {
        // RAR5: symlink target is in header metadata (redir_target)
        // RAR4: symlink target is stored as compressed data
        if (!member.redir_target.empty()) {
            // RAR5 style - target is already known
            return byte_vector(member.redir_target.begin(), member.redir_target.end());
        }
        // RAR4 style - target is stored as compressed data, fall through
        // to normal extraction; the decompressed data IS the target path
    }

    // The member starts in a volume before the first one opened, or ends in one that was
    // not loaded.
    if (member.continued_from_prev) {
        return make_unexpected(error{error_code::TruncatedArchive,
            member.filename + " starts in a previous volume, which was not opened"});
    }
    if (member.continued_to_next) {
        return make_unexpected(error{error_code::TruncatedArchive,
            member.filename + " continues in a volume that is missing"});
    }

    // Stored data needs no decoder, regardless of the unpack version.
    const bool stored = pimpl_->stored(member);
    if (!stored) {
        auto supported = check_algorithm(pimpl_->version_, member);
        if (!supported) return make_unexpected(supported.error());
    }

    if (stored || !member.size_unknown) {
        if (auto allowed = detail::check_member_size(member.original_size); !allowed) {
            return make_unexpected(error{allowed.error().code(), "RAR: " + std::string(allowed.error().message())});
        }
    }

    byte_vector scratch;
    auto packed = pimpl_->packed_data(member, scratch);
    if (!packed) return make_unexpected(packed.error());
    const auto compressed = *packed;
    byte_vector output;

    // Whether a member continues the state of the ones before it: for unpack versions 20
    // and above and for RAR5 its own solid flag decides, whatever the archive's flag; for
    // RAR 1.4 and unpack versions below 20 the archive's flag decides (solid_file holds
    // either, rar-archive.md section 2). In a solid archive every member takes the solid
    // path, which starts a member without the flag from the initial state and keeps its
    // state for the next one.
    const bool solid = pimpl_->is_solid_ || member.solid_file;
    if (!stored && solid) {
        // decompress_solid checks the member's CRC.
        auto status = pimpl_->decompress_solid(entry.folder_index, compressed, output);
        if (!status) return fail(status.error());
    } else {
        if (stored) {
            // The stored bytes are at hand, so they bound the copy.
            if (compressed.size() < member.original_size) return make_unexpected(error{error_code::TruncatedArchive, "RAR member data is truncated"});
            output.assign(compressed.begin(), compressed.begin() + static_cast<std::ptrdiff_t>(member.original_size));
        } else {
            auto decoder = make_decoder(algorithm_of(pimpl_->version_, member), false);
            auto status = decode_member(pimpl_->version_, *decoder, member, compressed, output);
            if (!status) return fail(status.error());
        }
        auto status = pimpl_->verify_crc(member, output);
        if (!status) return fail(status.error());
    }

    auto target = pimpl_->referenced_.find(entry.folder_index);
    if (target != pimpl_->referenced_.end() && !target->second) target->second = output;

    // Report byte-level progress
    if (byte_progress_cb_) {
        byte_progress_cb_(entry, output.size(), output.size());
    }

    return output;
}
void_result_t rar_archive::extract(const file_entry& entry, const std::filesystem::path& dest) {
    if (entry.is_directory) return archive::extract(entry, dest);
    auto data = extract(entry);
    if (!data)
        return crate::make_unexpected(data.error());

    auto output = detail::create_file(dest);
    if (!output)
        return crate::make_unexpected(output.error());

    return (*output)->write(*data);
}
void_result_t rar_archive::extract_all(const std::filesystem::path& dest_dir) {
    if (pimpl_->header_encrypted_) return pimpl_->header_encryption_error();
    return archive::extract_all(dest_dir);
}
rar::version rar_archive::version() const {
    return pimpl_->version_;
}
bool rar_archive::is_header_encrypted() const {
    return pimpl_->header_encrypted_;
}
unsigned rar_archive::volume_count() const {
    return static_cast<unsigned>(pimpl_->volumes_.size());
}
bool rar_archive::is_multivolume() const {
    return pimpl_->volumes_.size() > 1 || pimpl_->has_split_files_;
}
bool rar_archive::is_solid() const {
    return pimpl_->is_solid_;
}
const std::string& rar_archive::comment() const {
    return pimpl_->comment_;
}
bool rar_archive::has_comment() const {
    return !pimpl_->comment_.empty();
}
bool rar_archive::has_encrypted_files() const {
    if (pimpl_->header_encrypted_)
        return true;
    for (const auto& m : pimpl_->members_) {
        if (m.is_encrypted)
            return true;
    }
    return false;
}
bool rar_archive::all_extractable() const {
    if (pimpl_->header_encrypted_) return false;
    for (const auto& m : pimpl_->members_) {
        // Encrypted files need a password
        if (m.is_encrypted && !pimpl_->has_password_) {
            return false;
        }
        // A split member whose last part is past the loaded volumes still continues; one
        // whose first part is before them was not joined to a member and starts there.
        if (m.continued_to_next || m.continued_from_prev) {
            return false;
        }
    }
    return true;
}
void rar_archive::set_password(const std::string& password) {
    pimpl_->has_password_ = !password.empty();
    pimpl_->keys_.use_password(password);
}
bool rar_archive::verify_password(const std::string& password) const {
    const auto& header = pimpl_->header_cipher_;
    if (header.has_pwd_check && pimpl_->check_cipher(header)) {
        return crypto::rar5_password_matches(password, header.salt.data(), header.kdf_count, header.pwd_check.data());
    }
    for (const auto& m : pimpl_->members_) {
        if (m.is_encrypted && m.has_pwd_check && pimpl_->check_cipher(m)) {
            return crypto::rar5_password_matches(password, m.salt.data(), m.kdf_count, m.pwd_check.data());
        }
    }
    return true;  // No check value available
}

} // namespace crate

namespace crate::rar {

} // namespace crate::rar
