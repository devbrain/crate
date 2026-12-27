#include <crate/fs/fat_directory.hh>
#include <crate/core/dos_attributes.hh>
#include <crate/core/utf16.hh>
#include <cstring>

namespace crate::fs {

// Directory entry structure offsets
namespace entry_off {
    constexpr size_t NAME = 0;          // 11 bytes (8.3 format)
    constexpr size_t ATTR = 11;         // 1 byte
    constexpr size_t NT_RES = 12;       // 1 byte (lowercase flags)
    constexpr size_t WRT_TIME = 22;     // 2 bytes
    constexpr size_t WRT_DATE = 24;     // 2 bytes
    constexpr size_t FstClusLO = 26;    // 2 bytes
    constexpr size_t FILE_SIZE = 28;    // 4 bytes
}

// LFN entry offsets
namespace lfn_off {
    constexpr size_t ORD = 0;           // 1 byte (sequence)
    constexpr size_t NAME1 = 1;         // 10 bytes (chars 1-5)
    constexpr size_t CHKSUM = 13;       // 1 byte (checksum of the short name)
    constexpr size_t NAME2 = 14;        // 12 bytes (chars 6-11)
    constexpr size_t NAME3 = 28;        // 4 bytes (chars 12-13)
}

constexpr size_t ENTRY_SIZE = 32;

// Windows writes at most 20 long-name entries holding 255 UTF-16 units, and uses the short name
// when a run of entries goes past that
constexpr size_t MAX_LFN_PARTS = 20;
constexpr size_t MAX_LFN_UNITS = 255;

// Flags the long-name part stored first, which holds the end of the name
constexpr u8 LAST_LONG_ENTRY = 0x40;

namespace {
    // The checksum every long-name part keeps of the 11 bytes of its short name
    u8 short_name_checksum(const u8* name) {
        u8 sum = 0;
        for (size_t i = 0; i < 11; ++i) {
            sum = static_cast<u8>(((sum & 1) << 7) + (sum >> 1) + name[i]);
        }
        return sum;
    }
}

// NT lowercase flags
constexpr u8 LCASE_BASE = 0x08;     // Filename base in lowercase
constexpr u8 LCASE_EXT = 0x10;      // Extension in lowercase

directory_reader::directory_reader(byte_span data, u32 max_entries)
    : data_(data)
    , max_entries_(max_entries)
    , pos_(0)
    , current_size_(0)
    , current_cluster_(0)
    , current_is_dir_(false)
    , current_lowercase_(0) {

    if (max_entries_ == 0) {
        max_entries_ = static_cast<u32>(data_.size() / ENTRY_SIZE);
    }
    std::memset(current_name_, 0, sizeof(current_name_));
}

bool directory_reader::has_more() const {
    return pos_ < max_entries_ && (pos_ * ENTRY_SIZE) < data_.size();
}

directory_reader::entry_type directory_reader::parse_entry(const u8* entry) {
    u8 first_byte = entry[entry_off::NAME];
    u8 attr = entry[entry_off::ATTR];

    // Check for end of directory
    if (first_byte == dir_marker::EMPTY) {
        return entry_type::Empty;
    }

    // Check for deleted entry
    if (first_byte == dir_marker::DELETED) {
        return entry_type::Deleted;
    }

    // Check for LFN entry
    if ((attr & dir_attr::LONG_NAME) == dir_attr::LONG_NAME) {
        // A run starts with its highest part, flagged, counts down to part 1, and carries the
        // checksum of the short name after it in every part. Anything else breaks the run, and
        // the short entry then keeps its 8.3 name.
        const u8 ord = entry[lfn_off::ORD];
        const u8 checksum = entry[lfn_off::CHKSUM];
        const bool starts = (ord & LAST_LONG_ENTRY) != 0;
        const u8 sequence = starts ? static_cast<u8>(ord ^ LAST_LONG_ENTRY) : ord;
        if (starts) {
            lfn_parts_.clear();
            lfn_next_ = sequence;
            lfn_checksum_ = checksum;
        }
        if (sequence == 0 || sequence > MAX_LFN_PARTS || sequence != lfn_next_ ||
            checksum != lfn_checksum_) {
            drop_long_name();
            return entry_type::LongName;
        }

        lfn_part part{};

        // Read 13 UTF-16LE characters
        const u8* p1 = entry + lfn_off::NAME1;
        const u8* p2 = entry + lfn_off::NAME2;
        const u8* p3 = entry + lfn_off::NAME3;

        // Characters 1-5 from NAME1
        for (int i = 0; i < 5; i++) {
            part.chars[i] = static_cast<char16_t>(read_u16_le(p1 + i * 2));
        }
        // Characters 6-11 from NAME2
        for (int i = 0; i < 6; i++) {
            part.chars[5 + i] = static_cast<char16_t>(read_u16_le(p2 + i * 2));
        }
        // Characters 12-13 from NAME3
        for (int i = 0; i < 2; i++) {
            part.chars[11 + i] = static_cast<char16_t>(read_u16_le(p3 + i * 2));
        }

        lfn_parts_.push_back(part);
        --lfn_next_;
        return entry_type::LongName;
    }

    // Check for volume label
    if (attr & dir_attr::VOLUME_ID) {
        return entry_type::VolumeLabel;
    }

    // Check for . or .. entries
    if (first_byte == '.') {
        if (entry[1] == ' ' || (entry[1] == '.' && entry[2] == ' ')) {
            return entry_type::DotEntry;
        }
    }

    // Regular file or directory - extract data
    std::memcpy(current_name_, entry + entry_off::NAME, 11);
    current_lowercase_ = entry[entry_off::NT_RES];
    current_cluster_ = read_u16_le(entry + entry_off::FstClusLO);
    current_size_ = read_u32_le(entry + entry_off::FILE_SIZE);
    current_datetime_.time = read_u16_le(entry + entry_off::WRT_TIME);
    current_datetime_.date = read_u16_le(entry + entry_off::WRT_DATE);

    // Parse attributes
    current_attribs_ = detail::dos_attributes(attr);

    current_is_dir_ = (attr & dir_attr::DIRECTORY) != 0;

    return current_is_dir_ ? entry_type::Directory : entry_type::File;
}

std::string directory_reader::parse_short_name(const u8* name, u8 lowercase_flags) {
    std::string base;
    std::string ext;

    // Parse base name (first 8 characters)
    for (int i = 0; i < 8; i++) {
        if (name[i] == ' ') break;
        char c = static_cast<char>(name[i]);
        if (name[i] == dir_marker::KANJI_E5) {
            c = static_cast<char>(0xE5);
        }
        // Apply lowercase if NT flag set
        if ((lowercase_flags & LCASE_BASE) && c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
        base += c;
    }

    // Parse extension (last 3 characters)
    for (int i = 8; i < 11; i++) {
        if (name[i] == ' ') break;
        char c = static_cast<char>(name[i]);
        if ((lowercase_flags & LCASE_EXT) && c >= 'A' && c <= 'Z') {
            c = static_cast<char>(c + 32);
        }
        ext += c;
    }

    if (ext.empty()) {
        return base;
    }
    return base + "." + ext;
}

void directory_reader::drop_long_name() {
    lfn_parts_.clear();
    lfn_next_ = 0;
}

std::string directory_reader::build_long_name() const {
    // The run must have reached part 1 and name this short entry
    if (lfn_parts_.empty() || lfn_next_ != 0 ||
        lfn_checksum_ != short_name_checksum(current_name_)) {
        return {};
    }

    std::u16string units;
    // The parts are stored last first
    for (auto part = lfn_parts_.rbegin(); part != lfn_parts_.rend(); ++part) {
        for (char16_t c : part->chars) {
            if (c == 0 || c == 0xFFFF) {
                // End of name
                return detail::utf16_to_utf8(units);
            }
            if (units.size() == MAX_LFN_UNITS) {
                return {};
            }
            units.push_back(c);
        }
    }

    return detail::utf16_to_utf8(units);
}

std::optional<dir_entry> directory_reader::next() {
    while (has_more()) {
        size_t offset = static_cast<size_t>(pos_) * ENTRY_SIZE;
        if (offset + ENTRY_SIZE > data_.size()) {
            break;
        }

        const u8* entry_data = data_.data() + offset;
        pos_++;

        entry_type type = parse_entry(entry_data);

        switch (type) {
            case entry_type::Empty:
                // End of directory
                return std::nullopt;

            case entry_type::Deleted:
            case entry_type::VolumeLabel:
            case entry_type::DotEntry:
                // Only adjacent long-name fragments belong to the next file.
                drop_long_name();
                continue;

            case entry_type::LongName:
                // LFN part accumulated, continue to next entry
                continue;

            case entry_type::File:
            case entry_type::Directory: {
                dir_entry result;

                // Use LFN if available, otherwise 8.3 name
                std::string lfn = build_long_name();
                if (!lfn.empty()) {
                    result.name = std::move(lfn);
                } else {
                    result.name = parse_short_name(current_name_, current_lowercase_);
                }

                result.size = current_size_;
                result.first_cluster = current_cluster_;
                result.is_directory = current_is_dir_;
                result.datetime = current_datetime_;
                result.attribs = current_attribs_;

                // Clear LFN parts for next entry
                drop_long_name();

                entry_offset_ = offset;
                return result;
            }
        }
    }

    return std::nullopt;
}

} // namespace crate::fs
