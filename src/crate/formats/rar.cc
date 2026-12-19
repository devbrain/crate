#include <crate/formats/rar.hh>
#include <crate/formats/rar_internal.hh>
#include <crate/compression/rar_unpack.hh>
#include <crate/crypto/rar_crypt.hh>
#include <crate/core/crc.hh>
#include <crate/core/path.hh>
#include <array>
#include <cstdio>
#include <cstring>
#include <crate/core/archive_input.hh>
#include <mutex>
#include <optional>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>

namespace crate {

namespace {
    // Maximum size for a single file extraction to prevent archive bomb attacks
    constexpr size_t MAX_EXTRACTION_SIZE = 1ULL * 1024 * 1024 * 1024; // 1GB
}
    namespace rar {
        struct file_info {
            std::string filename;
            u64 compressed_size = 0; // Total compressed size (all parts)
            u64 original_size = 0;
            u32 crc = 0; // CRC32 of decompressed data (RAR4) or part's compressed data (RAR5)
            dos_date_time datetime{};
            u8 method = 0;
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
            redirection_type redir_type = REDIR_NONE;
            std::string redir_target; // Target filename for hard links/symlinks

            // Encryption support
            std::array <u8, 16> salt{}; // Encryption salt (8 bytes RAR4, 16 bytes RAR5)
            std::array <u8, 16> iv{}; // Initialization vector (RAR5 only)
            u8 kdf_count = 0; // Key derivation iteration count (log2, RAR5 only)
            std::array <u8, 12> pwd_check{}; // Password check value (RAR5, 8 bytes + 4 byte checksum)
            bool has_pwd_check = false; // Whether pwd_check is available
        };

        volume_provider make_file_volume_provider(const std::filesystem::path& first_volume) {
            return [first_volume](unsigned volume_num, const std::string&) -> byte_vector {
                std::filesystem::path vol_path;
                std::string stem = first_volume.stem().string();
                std::string ext = first_volume.extension().string();
                auto parent = first_volume.parent_path();

                // Check for RAR5 naming: name.partN.rar
                if (stem.size() > 6) {
                    size_t part_pos = stem.rfind(".part");
                    if (part_pos != std::string::npos) {
                        // RAR5 style: name.part1.rar, name.part2.rar, ...
                        std::string base = stem.substr(0, part_pos);
                        vol_path = parent / (base + ".part" + std::to_string(volume_num + 1) + ext);
                    }
                }

                if (vol_path.empty()) {
                    // RAR4 style: name.rar, name.r00, name.r01, ...
                    if (volume_num == 0) {
                        vol_path = first_volume;
                    } else {
                        char ext_buf[16];
                        snprintf(ext_buf, sizeof(ext_buf), ".r%02u", volume_num - 1);
                        vol_path = parent / (stem + ext_buf);
                    }
                }

                auto data = detail::read_file(vol_path);
                return data ? std::move(*data) : byte_vector{};
            };
        }
    }

// PIMPL implementation struct for rar_archive
struct rar_archive::impl {
    static result_t<std::unique_ptr<rar_archive>> open_owned(
        result_t<byte_vector> data, rar::volume_provider provider = {});

    void add_member(rar::file_info member);
    std::vector <byte_vector> volumes_;
    unsigned current_volume_ = 0;
    rar::volume_provider volume_provider_;

    rar::version version_ = rar::V4;
    std::vector <rar::file_info> members_;
    std::vector <file_entry> files_;
    size_t sfx_offset_ = 0;
    bool header_encrypted_ = false;
    bool has_split_files_ = false;
    bool all_volumes_loaded_ = false;
    bool is_solid_ = false;
    std::string comment_;

    // Links resolve to the first matching raw member name in archive order.
    std::unordered_map<size_t, size_t> link_targets_;
    std::unordered_map<size_t, std::optional<byte_vector>> referenced_;
    void index_links();
    void_result_t verify_crc(const rar::file_info& member, byte_span unpacked) const;
    bool stored(const rar::file_info& member) const {
        return version_ == rar::V5 ? member.method == 0 : member.method == rar::STORE;
    }
    std::string password_;

    std::mutex solid_mutex;
    std::unique_ptr<decompressor> solid_decoder;
    int solid_last_extracted = -1;
    std::unique_ptr<crypto::rar_decryptor> decryptor;
};

void rar_archive::impl::add_member(rar::file_info member) {
    const rar::file_part part{member.start_volume, member.data_pos, member.compressed_size};
    if (member.continued_from_prev) {
        for (size_t i = 0; i < members_.size(); ++i) {
            auto& previous = members_[i];
            if (!previous.continued_to_next || previous.filename != member.filename) continue;
            previous.parts.push_back(part);
            previous.compressed_size += part.compressed_size;
            previous.continued_to_next = member.continued_to_next;
            files_[i].compressed_size = previous.compressed_size;
            return;
        }
    }
    if (member.continued_to_next || member.continued_from_prev) member.parts.push_back(part);

    file_entry entry;
    entry.name = sanitize_path(member.filename);
    entry.is_directory = member.is_directory;
    entry.is_encrypted = member.is_encrypted;
    entry.uncompressed_size = member.original_size;
    entry.compressed_size = member.compressed_size;
    entry.datetime = member.datetime;
    entry.folder_index = static_cast<u32>(members_.size());
    entry.folder_offset = member.data_pos;
    if (version_ == rar::V4 && (member.host_os == rar::OS_DOS || member.host_os == rar::OS_OS2 ||
                               member.host_os == rar::OS_WINDOWS)) {
        entry.attribs.readonly = member.attribs & 0x01;
        entry.attribs.hidden = member.attribs & 0x02;
        entry.attribs.system = member.attribs & 0x04;
        entry.attribs.archive = member.attribs & 0x20;
    }
    files_.push_back(std::move(entry));
    members_.push_back(std::move(member));
}

void rar_archive::impl::index_links() {
    std::unordered_map<std::string_view, size_t> names;
    for (size_t i = 0; i < members_.size(); ++i) {
        const auto& m = members_[i];
        if (m.redir_type != rar::REDIR_HARDLINK && m.redir_type != rar::REDIR_FILECOPY) continue;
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
const byte_vector& rar_archive::data() const {
    return pimpl_->volumes_[pimpl_->current_volume_];
}
void_result_t rar_archive::decrypt_data(const rar::file_info& member, byte_vector& data) const {
    if (!pimpl_->decryptor) {
        pimpl_->decryptor = std::make_unique<crypto::rar_decryptor>();
    }

    if (pimpl_->version_ == rar::V5) {
        // RAR5: AES-256-CBC with PBKDF2 key derivation
        pimpl_->decryptor->init_rar5(pimpl_->password_, member.salt.data(), member.kdf_count, member.iv.data());
    } else {
        // RAR4: AES-128-CBC with SHA-1 based key derivation
        pimpl_->decryptor->init_rar4(pimpl_->password_, member.salt.data());
    }

    // AES requires 16-byte block alignment
    if (data.size() < 16 || (data.size() & 15) != 0) {
        return crate::make_unexpected(error{error_code::CorruptData,
            "Encrypted data is not block-aligned (must be multiple of 16 bytes)"});
    }

    // Decrypt in-place
    size_t decrypted_size = pimpl_->decryptor->decrypt_final(data.data(), data.size());

    // Trim to decrypted size (removes padding)
    if (decrypted_size < data.size()) {
        data.resize(decrypted_size);
    }

    return {};
}
void_result_t rar_archive::gather_compressed_data(const rar::file_info& member, byte_vector& out) const {
    // If file has explicit parts, use them
    if (!member.parts.empty()) {
        out.reserve(member.compressed_size);
        for (const auto& part : member.parts) {
            if (part.volume_num >= pimpl_->volumes_.size()) {
                return crate::make_unexpected(
                    error{error_code::TruncatedArchive, "Missing volume " + std::to_string(part.volume_num + 1)});
            }
            const auto& vol = pimpl_->volumes_[part.volume_num];
            size_t vol_size = vol.size();
            if (part.data_pos > vol_size || part.compressed_size > vol_size - static_cast<size_t>(part.data_pos)) {
                return crate::make_unexpected(error{error_code::TruncatedArchive});
            }
            auto start = vol.begin() + static_cast<std::vector<u8>::difference_type>(part.data_pos);
            auto end = start + static_cast<std::vector<u8>::difference_type>(part.compressed_size);
            out.insert(out.end(), start, end);
        }
        return {};
    }

    // Single-part file (backward compat)
    unsigned vol_num = member.start_volume;
    if (vol_num >= pimpl_->volumes_.size()) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "Missing volume " + std::to_string(vol_num + 1)});
    }
    const auto& vol = pimpl_->volumes_[vol_num];
    size_t vol_size = vol.size();
    if (member.data_pos > vol_size || member.compressed_size > vol_size - static_cast<size_t>(member.data_pos)) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }
    auto start = vol.begin() + static_cast<std::vector<u8>::difference_type>(member.data_pos);
    auto end = start + static_cast<std::vector<u8>::difference_type>(member.compressed_size);
    out.assign(start, end);
    return {};
}
namespace {
    std::unique_ptr<decompressor> make_decoder(rar::version version, bool solid) {
        if (version == rar::V5) {
            auto decoder = std::make_unique<rar5_decompressor>();
            decoder->set_solid_mode(solid);
            return decoder;
        }
        if (version == rar::V4) {
            auto decoder = std::make_unique<rar_29_decompressor>();
            decoder->reset();
            decoder->set_solid_mode(solid);
            return decoder;
        }
        return std::make_unique<rar_15_decompressor>();
    }

    void_result_t decode_member(decompressor& decoder, byte_span compressed, mutable_byte_span output) {
        auto result = decoder.decompress(compressed, output);
        if (!result) return make_unexpected(result.error());
        if (*result != output.size()) {
            return make_unexpected(error{error_code::CorruptData, "Decompressed size mismatch"});
        }
        return {};
    }
}

void_result_t rar_archive::impl::verify_crc(const rar::file_info& member, byte_span unpacked) const {
    if (version_ == rar::OLD) return {}; // Old RAR uses a different 16-bit checksum.
    // A split RAR5 member records the CRC of its first packed part. Its
    // volume and range were checked when gathering the compressed data.
    if (version_ == rar::V5 && !member.parts.empty()) {
        const auto& first = member.parts.front();
        unpacked = byte_span(volumes_[first.volume_num]).subspan(
            static_cast<size_t>(first.data_pos), static_cast<size_t>(first.compressed_size));
    }
    const auto actual = eval_crc_32(unpacked);
    if (actual == member.crc) return {};
    char msg[64];
    snprintf(msg, sizeof(msg), "CRC mismatch: got %08x expected %08x", actual, member.crc);
    return make_unexpected(error{error_code::InvalidChecksum, msg});
}

void_result_t rar_archive::decompress_solid(int file_index, byte_span compressed, mutable_byte_span output) const {
    std::lock_guard lock(pimpl_->solid_mutex);
    auto& last = pimpl_->solid_last_extracted;
    const auto& members = pimpl_->members_;
    // Only replay missing members of this solid group. Keep the decoder local
    // until every decode succeeds so a failed replay cannot leave partial state.
    int start = file_index;
    while (start > 0 && start != last + 1) {
        const auto& current = members[static_cast<size_t>(start)];
        if (!current.is_directory && !pimpl_->stored(current) && !current.solid_file) break;
        --start;
    }
    const auto& first = members[static_cast<size_t>(start)];
    auto decoder = std::move(pimpl_->solid_decoder);
    if (start != last + 1 || (!first.solid_file && !first.is_directory && !pimpl_->stored(first))) {
        decoder.reset();
    }
    last = -1;
    if (!decoder) decoder = make_decoder(pimpl_->version_, true);
    auto decode = [&](const rar::file_info& member, byte_span packed, mutable_byte_span bytes) {
        auto status = decode_member(*decoder, packed, bytes);
        return status ? pimpl_->verify_crc(member, bytes) : status;
    };
    for (int i = start; i < file_index; ++i) {
        const auto& prev = members[static_cast<size_t>(i)];
        if (prev.is_directory || pimpl_->stored(prev)) continue;
        if (prev.is_encrypted) {
            return make_unexpected(error{error_code::UnsupportedCompression, "Encrypted solid predecessor"});
        }
        if (prev.original_size > MAX_EXTRACTION_SIZE) {
            return make_unexpected(error{error_code::AllocationLimitExceeded});
        }
        byte_vector packed;
        auto status = gather_compressed_data(prev, packed);
        if (!status) return status;
        byte_vector discarded(prev.original_size);
        status = decode(prev, packed, discarded);
        if (!status) return status;
    }
    auto status = decode(members[static_cast<size_t>(file_index)], compressed, output);
    if (!status) return status;
    last = file_index;
    pimpl_->solid_decoder = std::move(decoder);
    return {};
}

void_result_t rar_archive::parse_remaining_volumes() {
    if (!pimpl_->volume_provider_) {
        // No provider - check if any files need more volumes
        for (const auto& m : pimpl_->members_) {
            if (m.continued_to_next) {
                pimpl_->has_split_files_ = true;
                // Can't load more volumes without provider
                return {};
            }
        }
        pimpl_->all_volumes_loaded_ = true;
        return {};
    }

    // Load volumes until we have all file parts
    while (true) {
        // Check if any file still needs more volumes
        bool need_more = false;
        for (const auto& m : pimpl_->members_) {
            if (m.continued_to_next && !m.parts.empty()) {
                // Check if we have the last part
                auto& last_part = m.parts.back();
                if (last_part.volume_num == pimpl_->volumes_.size() - 1) {
                    // Last part is in current last volume - need to check if continued
                    need_more = true;
                    break;
                }
            }
        }

        if (!need_more) {
            // All files complete or no split files
            break;
        }

        // Try to load next volume
        auto next_vol = pimpl_->volume_provider_(static_cast<unsigned>(pimpl_->volumes_.size()), "");
        if (next_vol.empty()) {
            // No more volumes available
            break;
        }

        pimpl_->volumes_.push_back(std::move(next_vol));

        // Parse the new volume
        pimpl_->current_volume_ = static_cast<unsigned>(pimpl_->volumes_.size() - 1);
        if (pimpl_->version_ == rar::V5) {
            auto result = parse_v5_volume();
            if (!result)
                return result;
        } else {
            auto result = parse_v4_volume();
            if (!result)
                return result;
        }
    }

    // Check if all split files are complete
    pimpl_->all_volumes_loaded_ = true;
    for (const auto& m : pimpl_->members_) {
        if (m.continued_to_next) {
            // Check if file has all parts
            if (m.parts.empty() || (m.parts.back().volume_num < pimpl_->volumes_.size() - 1)) {
                // Still missing volumes
                pimpl_->all_volumes_loaded_ = false;
                break;
            }
        }
    }

    pimpl_->current_volume_ = 0;  // Reset to first volume
    return {};
}
void_result_t rar_archive::detect_and_parse() {
    const auto& vol = pimpl_->volumes_[0];
    if (vol.size() < 8) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }

    // Try signature at offset 0 first (fast path)
    if (std::memcmp(vol.data(), rar::V5_SIGNATURE, 8) == 0) {
        pimpl_->version_ = rar::V5;
        pimpl_->sfx_offset_ = 0;
        return parse_v5();
    }
    if (std::memcmp(vol.data(), rar::V4_SIGNATURE, 7) == 0) {
        pimpl_->version_ = rar::V4;
        pimpl_->sfx_offset_ = 0;
        return parse_v4();
    }
    if (vol.size() >= 4 && std::memcmp(vol.data(), rar::OLD_SIGNATURE, 4) == 0) {
        pimpl_->version_ = rar::OLD;
        pimpl_->sfx_offset_ = 0;
        return parse_old();
    }

    // Scan for RAR signature (SFX support)
    // Limit scan to first 1MB to avoid slow scans on large non-RAR files
    size_t scan_limit = std::min(vol.size(), size_t(1024 * 1024));
    for (size_t i = 1; i < scan_limit - 8; i++) {
        if (std::memcmp(vol.data() + i, rar::V5_SIGNATURE, 8) == 0) {
            pimpl_->version_ = rar::V5;
            pimpl_->sfx_offset_ = i;
            return parse_v5();
        }
        if (std::memcmp(vol.data() + i, rar::V4_SIGNATURE, 7) == 0) {
            pimpl_->version_ = rar::V4;
            pimpl_->sfx_offset_ = i;
            return parse_v4();
        }
    }

    return crate::make_unexpected(error{error_code::InvalidSignature, "Not a valid RAR file"});
}
void_result_t rar_archive::parse_old() {
    const auto& vol = data();
    size_t pos = pimpl_->sfx_offset_ + 4;  // Skip SFX stub + signature

    if (pos + 2 > vol.size()) {
        return crate::make_unexpected(error{error_code::TruncatedArchive});
    }

    u16 hdr_len = read_u16_le(vol.data() + pos);
    pos += 2;

    u8 flags = vol[pos++];
    (void)flags;  // Archive flags

    // Skip archive comment if present
    // ... (simplified for now)

    pos = pimpl_->sfx_offset_ + 4 + hdr_len;

    // Parse members
    while (pos + 12 < vol.size()) {
        rar::file_info member;
        member.start_volume = pimpl_->current_volume_;

        member.compressed_size = read_u32_le(vol.data() + pos);
        pos += 4;
        member.original_size = read_u32_le(vol.data() + pos);
        pos += 4;

        pos += 2;  // checksum

        u16 member_hdr_len = read_u16_le(vol.data() + pos);
        pos += 2;

        if (member_hdr_len < 12 || pos + member_hdr_len > vol.size()) {
            break;
        }

        size_t hdr_start = pos;

        // DOS datetime
        member.datetime.time = read_u16_le(vol.data() + pos);
        member.datetime.date = read_u16_le(vol.data() + pos + 2);
        pos += 4;

        pos += 2;  // attributes

        u8 fn_len = vol[pos++];
        member.method = vol[pos++];

        if (!has_bytes(vol.size(), pos, fn_len))
            break;
        member.filename = std::string(reinterpret_cast<const char*>(vol.data() + pos), fn_len);
        pos = hdr_start + member_hdr_len;

        member.data_pos = pos;

        pos += member.compressed_size;
        pimpl_->add_member(std::move(member));
    }

    return {};
}
bool rar_archive::is_valid_utf8(const char* str, size_t len) {
    const u8* s = reinterpret_cast<const u8*>(str);
    size_t i = 0;
    bool has_multibyte = false;
    while (i < len) {
        if (s[i] < 0x80) {
            i++;
        } else if ((s[i] & 0xE0) == 0xC0 && i + 1 < len && (s[i + 1] & 0xC0) == 0x80) {
            has_multibyte = true;
            i += 2;
        } else if ((s[i] & 0xF0) == 0xE0 && i + 2 < len && (s[i + 1] & 0xC0) == 0x80 && (s[i + 2] & 0xC0) == 0x80) {
            has_multibyte = true;
            i += 3;
        } else if ((s[i] & 0xF8) == 0xF0 && i + 3 < len && (s[i + 1] & 0xC0) == 0x80 && (s[i + 2] & 0xC0) == 0x80 &&
                   (s[i + 3] & 0xC0) == 0x80) {
            has_multibyte = true;
            i += 4;
        } else {
            return false;  // Invalid UTF-8 sequence
        }
    }
    return has_multibyte;  // Only return true if we found actual multibyte chars
}
std::string rar_archive::decode_unicode_filename(const char* name, size_t name_size, const u8* enc_name,
                                                 size_t enc_size) {
    std::u16string wide_name;
    size_t enc_pos = 0, dec_pos = 0;

    u8 high_byte = enc_pos < enc_size ? enc_name[enc_pos++] : 0;
    unsigned flags = 0;
    unsigned flag_bits = 0;

    while (enc_pos < enc_size) {
        if (flag_bits == 0) {
            flags = enc_name[enc_pos++];
            flag_bits = 8;
        }

        switch (flags >> 6) {
            case 0:
                if (enc_pos >= enc_size)
                    break;
                wide_name.push_back(static_cast<char16_t>(enc_name[enc_pos++]));
                dec_pos++;
                break;
            case 1:
                if (enc_pos >= enc_size)
                    break;
                wide_name.push_back(static_cast<char16_t>(enc_name[enc_pos++] | (high_byte << 8)));
                dec_pos++;
                break;
            case 2:
                if (enc_pos + 1 >= enc_size)
                    break;
                wide_name.push_back(static_cast<char16_t>(enc_name[enc_pos] | (enc_name[enc_pos + 1] << 8)));
                enc_pos += 2;
                dec_pos++;
                break;
            case 3: {
                if (enc_pos >= enc_size)
                    break;
                unsigned length = enc_name[enc_pos++];
                if ((length & 0x80) != 0) {
                    if (enc_pos >= enc_size)
                        break;
                    u8 correction = enc_name[enc_pos++];
                    for (length = (length & 0x7f) + 2; length > 0 && dec_pos < name_size; length--, dec_pos++) {
                        u8 ch = static_cast<u8>(name[dec_pos]) + correction;
                        wide_name.push_back(static_cast<char16_t>(ch | (high_byte << 8)));
                    }
                } else {
                    for (length += 2; length > 0 && dec_pos < name_size; length--, dec_pos++) {
                        wide_name.push_back(static_cast<char16_t>(static_cast<u8>(name[dec_pos])));
                    }
                }
                break;
            }
        }

        flags <<= 2;
        flag_bits -= 2;
    }

    // Convert UTF-16 to UTF-8
    std::string result;
    result.reserve(wide_name.size() * 3);
    for (char16_t ch : wide_name) {
        if (ch < 0x80) {
            result.push_back(static_cast<char>(ch));
        } else if (ch < 0x800) {
            result.push_back(static_cast<char>(0xC0 | (ch >> 6)));
            result.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        } else {
            result.push_back(static_cast<char>(0xE0 | (ch >> 12)));
            result.push_back(static_cast<char>(0x80 | ((ch >> 6) & 0x3F)));
            result.push_back(static_cast<char>(0x80 | (ch & 0x3F)));
        }
    }
    return result;
}
void_result_t rar_archive::parse_v4() {
    return parse_v4_impl(pimpl_->sfx_offset_ + 7);
}
void_result_t rar_archive::parse_v4_volume() {
    // Skip signature (7 bytes)
    return parse_v4_impl(7);
}
void_result_t rar_archive::parse_v4_impl(size_t start_pos) {
    const auto& vol = data();
    size_t pos = start_pos;

    while (pos + 7 < vol.size()) {
        size_t block_start = pos;

        u16 crc = read_u16_le(vol.data() + pos);
        pos += 2;
        (void)crc;

        u8 type = vol[pos++];
        u16 flags = read_u16_le(vol.data() + pos);
        pos += 2;
        u16 size1 = read_u16_le(vol.data() + pos);
        pos += 2;

        // Ensure we have a valid block size (at least the header we already read)
        if (size1 < 7) {
            return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid RAR block size"});
        }

        u32 size2 = 0;
        if (flags & 0x8000) {
            // Long block
            if (pos + 4 > vol.size())
                break;
            size2 = read_u32_le(vol.data() + pos);
            pos += 4;
        }

        if (type == rar::END_OF_ARCHIVE) {
            break;
        }

        // Parse archive header to detect solid archive
        if (type == rar::ARCHIVE_HEADER) {
            if (flags & rar::MHD_SOLID) {
                pimpl_->is_solid_ = true;
            }
            if (flags & rar::MHD_PASSWORD) {
                pimpl_->header_encrypted_ = true;
            }
            // Skip to next block
            pos = block_start + size1 + size2;
            continue;
        }

        if (type == rar::FILE_HEADER || type == rar::SUBBLOCK_NEW) {
            rar::file_info member;
            member.start_volume = pimpl_->current_volume_;

            if (pos + 25 > vol.size())
                break;

            member.original_size = read_u32_le(vol.data() + pos);
            pos += 4;
            member.host_os = vol[pos++];
            member.crc = read_u32_le(vol.data() + pos);
            pos += 4;

            member.datetime.time = read_u16_le(vol.data() + pos);
            member.datetime.date = read_u16_le(vol.data() + pos + 2);
            pos += 4;

            pos++;  // min version
            member.method = vol[pos++];

            u16 fn_len = read_u16_le(vol.data() + pos);
            pos += 2;
            member.attribs = read_u32_le(vol.data() + pos);
            pos += 4;

            // Handle large files
            u32 size_high = 0;
            if (flags & rar::LHD_LARGE) {
                if (pos + 8 > vol.size())
                    break;
                size_high = read_u32_le(vol.data() + pos);
                pos += 4;
                pos += 4;  // high unpack size
            }

            u64 part_compressed_size = size2 + (static_cast<u64>(size_high) << 32);

            if (!has_bytes(vol.size(), pos, fn_len))
                break;

            const char* name = reinterpret_cast<const char*>(vol.data() + pos);
            const size_t plain_len = strnlen(name, fn_len);
            // The optional suffix encodes Unicode for a legacy OEM name.
            if ((flags & rar::LHD_UNICODE) && plain_len < fn_len && !is_valid_utf8(name, plain_len)) {
                member.filename = decode_unicode_filename(name, plain_len, vol.data() + pos + plain_len + 1,
                                                          fn_len - plain_len - 1);
            } else {
                member.filename.assign(name, plain_len);
            }
            pos += fn_len;

            // Check flags
            member.continued_from_prev = flags & rar::LHD_SPLIT_BEFORE;
            member.continued_to_next = flags & rar::LHD_SPLIT_AFTER;
            member.is_encrypted = flags & rar::LHD_PASSWORD;
            member.is_directory = ((flags >> 5) & 0x07) == 0x07;
            member.solid_file = (flags & rar::LHD_SOLID) != 0;

            // Read encryption salt if present (RAR4: 8 bytes)
            if ((flags & rar::LHD_SALT) && pos + 8 <= block_start + size1) {
                std::memcpy(member.salt.data(), vol.data() + pos, 8);
            }

            if (member.continued_from_prev || member.continued_to_next) {
                pimpl_->has_split_files_ = true;
            }

            // RAR4 Unix symlink detection:
            // Unix symlinks have host_os == OS_UNIX and file mode 0xA000 (symlink)
            // The symlink target is stored as compressed data
            if (member.host_os == rar::OS_UNIX && (member.attribs & 0xF000) == 0xA000) {
                member.redir_type = rar::REDIR_UNIX_SYMLINK;
            }

            // Skip to end of header
            pos = block_start + size1;

            member.data_pos = pos;

            if (type == rar::FILE_HEADER) {
                member.compressed_size = part_compressed_size;
                pimpl_->add_member(std::move(member));
            }

            pos += part_compressed_size;
        } else {
            // Skip other block types
            pos = block_start + size1 + size2;
        }
    }

    return {};
}
void_result_t rar_archive::parse_v5() {
    return parse_v5_impl(pimpl_->sfx_offset_ + 8);
}
void_result_t rar_archive::parse_v5_volume() {
    // Skip signature (8 bytes)
    return parse_v5_impl(8);
}
void_result_t rar_archive::parse_v5_impl(size_t start_pos) {
    const auto& vol = data();
    size_t pos = start_pos;

    while (pos + 4 < vol.size()) {
        u32 crc = read_u32_le(vol.data() + pos);
        pos += 4;
        (void)crc;

        u64 hdr_size = rar::read_vint(vol, pos);
        if (hdr_size == 0 || hdr_size > vol.size() - pos)
            break;

        size_t hdr_start = pos;

        auto type = static_cast<unsigned>(rar::read_vint(vol, pos));
        auto hdr_flags = static_cast<unsigned>(rar::read_vint(vol, pos));

        u64 extra_size = 0;
        u64 data_size = 0;

        if (hdr_flags & 0x1) {
            extra_size = rar::read_vint(vol, pos);
        }
        if (hdr_flags & 0x2) {
            data_size = rar::read_vint(vol, pos);
        }

        if (type == rar::V5_EOA) {
            break;
        }

        // Type 1 = Archive header (contains solid flag)
        if (type == rar::V5_ARCHIVE) {
            auto archive_flags = static_cast<unsigned>(rar::read_vint(vol, pos));
            if (archive_flags & rar::AFL_SOLID) {
                pimpl_->is_solid_ = true;
            }
            // Skip to next block
            pos = hdr_start + hdr_size + data_size;
            continue;
        }

        // Type 4 = Encryption header (archive has encrypted headers)
        if (type == rar::V5_ENCRYPTION) {
            pimpl_->header_encrypted_ = true;
            // Skip to next block - we can't parse encrypted headers
            pos = hdr_start + hdr_size + data_size;
            continue;
        }

        if (type == rar::V5_FILE || type == rar::V5_SERVICE) {
            rar::file_info member;
            member.start_volume = pimpl_->current_volume_;

            auto file_flags = static_cast<unsigned>(rar::read_vint(vol, pos));
            member.original_size = rar::read_vint(vol, pos);
            member.attribs = static_cast<u32>(rar::read_vint(vol, pos));

            // mtime and CRC are fixed 4-byte values, NOT vints!
            if (file_flags & 0x2) {
                // Unix timestamp (4 bytes)
                if (pos + 4 > vol.size())
                    break;
                // RAR5 stores Unix time. There is no agreed local time zone
                // for conversion to the public DOS date, so leave it unset.
                pos += 4;
            }
            if (file_flags & 0x4) {
                // CRC32 (4 bytes)
                // For single-volume RAR5: CRC of unpacked data
                // For multivolume RAR5: CRC of this part's packed data
                if (pos + 4 > vol.size())
                    break;
                member.crc = read_u32_le(vol.data() + pos);
                pos += 4;
            }

            auto cmpr_info = static_cast<unsigned>(rar::read_vint(vol, pos));
            member.method = (cmpr_info >> 7) & 0x07;

            member.host_os = static_cast<u8>(rar::read_vint(vol, pos));

            u64 name_len = rar::read_vint(vol, pos);
            if (name_len > vol.size() || !has_bytes(vol.size(), pos, static_cast<size_t>(name_len)))
                break;
            member.filename =
                std::string(reinterpret_cast<const char*>(vol.data() + pos), static_cast<size_t>(name_len));
            pos += static_cast<size_t>(name_len);

            member.is_directory = (file_flags & 0x1) != 0;  // Bit 0 is directory flag

            // Split flags are in header flags, not file flags
            member.continued_from_prev = (hdr_flags & rar::HFL_SPLITBEFORE) != 0;
            member.continued_to_next = (hdr_flags & rar::HFL_SPLITAFTER) != 0;

            if (member.continued_from_prev || member.continued_to_next) {
                pimpl_->has_split_files_ = true;
            }

            member.solid_file = (cmpr_info & 0x40) != 0;

            // Parse extra area for redirection info
            if (extra_size > 0) {
                size_t extra_end = pos + extra_size;
                while (pos < extra_end && pos < vol.size()) {
                    u64 record_size = rar::read_vint(vol, pos);
                    size_t record_end = pos + record_size;
                    if (record_end > extra_end || record_end > vol.size())
                        break;

                    u64 record_type = rar::read_vint(vol, pos);

                    // Type 0x01 = File encryption
                    if (record_type == 0x01) {
                        member.is_encrypted = true;

                        // Parse encryption record
                        // Version (1 byte, should be 0)
                        if (pos < record_end) {
                            u8 enc_version = vol[pos++];
                            (void)enc_version;  // Currently only version 0

                            // Flags (vint)
                            u64 enc_flags = rar::read_vint(vol, pos);

                            // KDF count (1 byte, log2 of iterations)
                            if (pos < record_end) {
                                member.kdf_count = vol[pos++];
                            }

                            // Salt (16 bytes)
                            if (pos + 16 <= record_end) {
                                std::memcpy(member.salt.data(), vol.data() + pos, 16);
                                pos += 16;
                            }

                            // IV (16 bytes)
                            if (pos + 16 <= record_end) {
                                std::memcpy(member.iv.data(), vol.data() + pos, 16);
                                pos += 16;
                            }

                            // Password check value (if flag bit 0 set): 8 + 4 bytes
                            if ((enc_flags & 0x01) && pos + 12 <= record_end) {
                                std::memcpy(member.pwd_check.data(), vol.data() + pos, 12);
                                member.has_pwd_check = true;
                                pos += 12;
                            }
                        }
                    }

                    // Type 0x05 = File system redirection (symlinks, hardlinks)
                    if (record_type == 0x05) {
                        u64 redir_type = rar::read_vint(vol, pos);
                        member.redir_type = static_cast<rar::redirection_type>(redir_type);

                        u64 flags = rar::read_vint(vol, pos);
                        (void)flags;  // Not used for now

                        u64 target_len = rar::read_vint(vol, pos);
                        if (pos + target_len <= record_end) {
                            member.redir_target =
                                std::string(reinterpret_cast<const char*>(vol.data() + pos), target_len);
                        }
                    }

                    pos = record_end;
                }
            }

            // Skip to data (end of header)
            pos = hdr_start + hdr_size;
            member.data_pos = pos;

            // Handle service headers (CMT, QO, etc.)
            if (type == rar::V5_SERVICE) {
                // Check for specific service types
                if (member.filename == rar::SERVICE_CMT) {
                    // Archive comment - decompress if needed
                    size_t data_pos = hdr_start + hdr_size;
                    if (data_size > 0 && data_pos + data_size <= vol.size()) {
                        byte_span compressed(vol.data() + data_pos, data_size);
                        auto result = decompress_service_data(compressed, member.original_size, member.method);
                        if (result) {
                            pimpl_->comment_ = std::string(reinterpret_cast<const char*>(result->data()), result->size());
                        }
                    }
                } else if (member.filename == rar::SERVICE_QO) {
                    // Quick Open record - contains cached file headers
                    // This is optional and mainly for faster archive opening
                    size_t data_pos = hdr_start + hdr_size;
                    if (data_size > 0 && data_pos + data_size <= vol.size()) {
                        byte_span compressed(vol.data() + data_pos, data_size);
                        auto result = decompress_service_data(compressed, member.original_size, member.method);
                        if (result) {
                            // Parse QO data (currently just validates structure)
                            parse_qo_data(byte_span(*result));
                        }
                    }
                }
                // Skip to next block
                pos = hdr_start + hdr_size + data_size;
                continue;
            }

            if (type == rar::V5_FILE) {
                member.compressed_size = data_size;
                pimpl_->add_member(std::move(member));
            }

            pos += data_size;
        } else {
            // Skip other blocks
            pos = hdr_start + hdr_size + data_size;
        }
    }

    return {};
}
result_t<byte_vector> rar_archive::decompress_service_data(byte_span compressed, u64 unpacked_size, unsigned method) {
    if (method == 0) {
        // Stored - just copy the data
        return byte_vector(compressed.begin(), compressed.end());
    }

    // Create a temporary decompressor for service data
    // Service headers always use non-solid mode
    rar5_decompressor decomp(false);
    byte_vector output(unpacked_size);

    auto result = decomp.decompress(compressed, output);
    if (!result) {
        return crate::make_unexpected(result.error());
    }

    output.resize(*result);
    return output;
}
void_result_t rar_archive::parse_qo_data(byte_span qo_data) {
    size_t pos = 0;

    while (pos + 4 < qo_data.size()) {
        // Each cache structure:
        // - CRC32 (4 bytes)
        // - Size (vint) - size of data starting from Flags
        // - Flags (vint) - currently 0
        // - Offset (vint) - offset from QO header to original header
        // - Data size (vint)
        // - Data (header copy)

        u32 crc = read_u32_le(qo_data.data() + pos);
        pos += 4;
        (void)crc;  // Could verify CRC here

        u64 struct_size = rar::read_vint(qo_data, pos);
        if (struct_size == 0 || pos + struct_size > qo_data.size())
            break;

        size_t struct_end = pos + struct_size;

        u64 flags = rar::read_vint(qo_data, pos);
        (void)flags;  // Currently always 0

        u64 offset = rar::read_vint(qo_data, pos);
        (void)offset;  // Offset to original header (for verification)

        u64 data_size = rar::read_vint(qo_data, pos);
        if (pos + data_size > struct_end)
            break;

        // The data contains a copy of the header - we could parse it here
        // but since we also parse normal headers, this is mainly for
        // faster archive opening (skip individual header reads)
        // For now, just skip the data
        pos = struct_end;
    }

    return {};
}

rar_archive::~rar_archive() = default;
result_t<std::unique_ptr<rar_archive>> rar_archive::impl::open_owned(
    result_t<byte_vector> data, rar::volume_provider provider
) {
    if (!data) return make_unexpected(data.error());
    auto archive = std::unique_ptr<rar_archive>(new rar_archive());
    archive->pimpl_->volumes_.push_back(std::move(*data));
    archive->pimpl_->volume_provider_ = std::move(provider);
    auto result = archive->detect_and_parse();
    if (!result) return make_unexpected(result.error());
    if (archive->pimpl_->volume_provider_) {
        result = archive->parse_remaining_volumes();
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
    return impl::open_owned(detail::read_file(path), rar::make_file_volume_provider(path));
}

const std::vector<file_entry>& rar_archive::files() const {
    return pimpl_->files_;
}
result_t<byte_vector> rar_archive::extract(const file_entry& entry) {
    if (entry.folder_index >= pimpl_->members_.size()) {
        return crate::make_unexpected(error{error_code::FileNotInArchive});
    }

    const auto& member = pimpl_->members_[entry.folder_index];

    if (member.is_directory) {
        return byte_vector{};
    }

    if (member.is_encrypted) {
        if (pimpl_->password_.empty()) {
            return crate::make_unexpected(error{error_code::EncryptionError, "Password required for encrypted file"});
        }
    }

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
    if (member.redir_type == rar::REDIR_UNIX_SYMLINK || member.redir_type == rar::REDIR_WIN_SYMLINK ||
        member.redir_type == rar::REDIR_WIN_JUNCTION) {
        // RAR5: symlink target is in header metadata (redir_target)
        // RAR4: symlink target is stored as compressed data
        if (!member.redir_target.empty()) {
            // RAR5 style - target is already known
            return byte_vector(member.redir_target.begin(), member.redir_target.end());
        }
        // RAR4 style - target is stored as compressed data, fall through
        // to normal extraction; the decompressed data IS the target path
    }

    // Gather compressed data from all parts (handles multi-volume)
    byte_vector compressed_data;
    auto gather_result = gather_compressed_data(member, compressed_data);
    if (!gather_result) {
        return crate::make_unexpected(gather_result.error());
    }

    // Decrypt if encrypted
    if (member.is_encrypted) {
        auto decrypt_result = decrypt_data(member, compressed_data);
        if (!decrypt_result) {
            return crate::make_unexpected(decrypt_result.error());
        }
    }

    // Guard against archive bombs - reject unreasonably large allocations
    if (member.original_size > MAX_EXTRACTION_SIZE) {
        return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
            "Uncompressed size exceeds maximum allowed (" + std::to_string(member.original_size) + " bytes)"});
    }

    byte_vector output(member.original_size);
    byte_span compressed(compressed_data);

    const bool stored = pimpl_->stored(member);
    if (!stored && pimpl_->is_solid_ && pimpl_->version_ != rar::OLD) {
        auto status = decompress_solid(static_cast<int>(entry.folder_index), compressed, output);
        if (!status) return make_unexpected(status.error());
    } else {
        if (stored) {
            if (compressed.size() < output.size()) return make_unexpected(error{error_code::TruncatedArchive});
            std::copy_n(compressed.data(), output.size(), output.begin());
        } else {
            auto status = decode_member(*make_decoder(pimpl_->version_, false), compressed, output);
            if (!status) return make_unexpected(status.error());
        }
        auto status = pimpl_->verify_crc(member, output);
        if (!status) return make_unexpected(status.error());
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

    auto output = file_output_stream::create(dest);
    if (!output)
        return crate::make_unexpected(output.error());

    return output->write(*data);
}
void_result_t rar_archive::extract_all(const std::filesystem::path& dest_dir) {
    for (size_t i = 0; i < pimpl_->files_.size(); i++) {
        const auto& entry = pimpl_->files_[i];

        if (progress_cb_) {
            progress_cb_(entry, i + 1, pimpl_->files_.size());
        }

        // Skip files that can't be extracted
        const auto& member = pimpl_->members_[i];
        if (member.is_encrypted) {
            continue;
        }

        // Skip continuation parts - they're handled when extracting the first part
        if (member.continued_from_prev) {
            continue;
        }

        auto dest = dest_dir / entry.name;
        auto result = extract(entry, dest);
        if (!result)
            return result;
    }
    return {};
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
    for (const auto& m : pimpl_->members_) {
        // Encrypted files need a password
        if (m.is_encrypted && pimpl_->password_.empty()) {
            return false;
        }
        // Split files need all volumes loaded
        if (m.continued_to_next && !pimpl_->all_volumes_loaded_) {
            return false;
        }
    }
    return true;
}
void rar_archive::set_password(const std::string& password) {
    pimpl_->password_ = password;
    pimpl_->decryptor.reset();  // Reset decryptor to use new password
}
bool rar_archive::verify_password(const std::string& password) const {
    for (const auto& m : pimpl_->members_) {
        if (m.is_encrypted && m.has_pwd_check) {
            return crypto::rar5_key_derivation::verify_password(password, m.salt.data(), crypto::rar5::SALT_SIZE,
                                                                m.kdf_count, m.pwd_check.data(),
                                                                crypto::rar5::PWD_CHECK_SUM_SIZE);
        }
    }
    return true;  // No check value available
}

} // namespace crate

namespace crate::rar {

} // namespace crate::rar
