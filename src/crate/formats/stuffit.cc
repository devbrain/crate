// StuffIt archive format
// Based on deark by Jason Summers (MIT License)
// Compression algorithms based on XADMaster (LGPL v2.1)

#include <bstream/span_reader.hh>
#include <crate/formats/stuffit.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/crc.hh>
#include <crate/core/dos_time.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <crate/compression/lha_lh1.hh>
#include <crate/compression/lzss.hh>
#include <crate/compression/stuffit_rle.hh>
#include <crate/compression/stuffit_huffman.hh>
#include <crate/compression/stuffit_lzw.hh>
#include <crate/compression/stuffit_method13.hh>
#include <crate/compression/stuffit_method14.hh>
#include <crate/compression/stuffit_arsenic.hh>
#include <algorithm>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <vector>

namespace crate {
    namespace {
        // The headers as lsar recognises them, found by trying it on crafted input. A classic
        // header starts "SIT!", "ST" and two digits, "STi" and a digit or "STin", and holds
        // "rLau" at 10; its members start at 22 even in shorter input. A StuffIt 5 header
        // is 100 bytes and starts with the banner StuffIt writes, whose year may be anything.
        constexpr std::string_view CLASSIC_MARK = "rLau";
        constexpr size_t CLASSIC_MARK_AT = 10;
        constexpr size_t CLASSIC_SIGNED = CLASSIC_MARK_AT + 4;
        constexpr size_t CLASSIC_HEADER_SIZE = 22;
        constexpr std::string_view V5_BANNER =
            "StuffIt (c)1997-2002 Aladdin Systems, Inc., http://www.aladdinsys.com/StuffIt/\r\n";
        constexpr size_t V5_YEAR_AT = 16;
        constexpr size_t V5_YEAR_SIZE = 4;
        constexpr size_t V5_HEADER_SIZE = 100;

        // How input matches a header: not at all, as far as it goes but too short, or fully.
        enum class header_match { none, cut, whole };

        header_match classic_header(byte_span data) {
            const auto digit = [](u8 c) { return c >= '0' && c <= '9'; };
            const auto at = [&](size_t i) { return i < data.size() ? std::optional<u8>(data[i]) : std::nullopt; };
            const auto is = [&](size_t i, auto accepts) { return !at(i) || accepts(*at(i)); };
            if (data.empty() || data[0] != 'S') return header_match::none;
            bool signed_ = false;
            if (at(1) == u8{'I'}) {
                signed_ = is(2, [](u8 c) { return c == 'T'; }) && is(3, [](u8 c) { return c == '!'; });
            } else if (at(1) == u8{'T'}) {
                const bool stuffit_i = at(2) == u8{'i'};
                signed_ = is(2, [&](u8 c) { return digit(c) || c == 'i'; }) &&
                          is(3, [&](u8 c) { return digit(c) || (stuffit_i && c == 'n'); });
            } else {
                signed_ = !at(1);
            }
            for (size_t i = 0; signed_ && i < CLASSIC_MARK.size(); ++i) {
                signed_ = is(CLASSIC_MARK_AT + i, [&](u8 c) { return c == static_cast<u8>(CLASSIC_MARK[i]); });
            }
            if (!signed_) return header_match::none;
            return data.size() < CLASSIC_SIGNED ? header_match::cut : header_match::whole;
        }

        header_match v5_header(byte_span data) {
            if (data.empty()) return header_match::none;
            for (size_t i = 0; i < std::min(data.size(), V5_BANNER.size()); ++i) {
                if (i >= V5_YEAR_AT && i < V5_YEAR_AT + V5_YEAR_SIZE) continue;
                if (data[i] != static_cast<u8>(V5_BANNER[i])) return header_match::none;
            }
            return data.size() < V5_HEADER_SIZE ? header_match::cut : header_match::whole;
        }

        // Old format member header size
        constexpr size_t OLD_MEMBER_HEADER_SIZE = 112;

        // Maximum nesting level for folders
        constexpr int MAX_NESTING_LEVEL = 32;

        // The bytes of paths a listing may join. A path repeats the name of every folder
        // above it, so a small archive could list gigabytes of paths; real archives list
        // far less than this.
        constexpr u64 MAX_LISTED_NAME_BYTES = u64{64} << 20;

        // HFS names may hold '/', and may be empty, "." or "..", which sanitize_path drops;
        // ':' separates HFS paths, so no HFS name holds one, and sanitize_path strips a
        // leading "C:" as a drive. Every byte or sequence of a name that sanitize_path would
        // split at becomes '_', as unar extracts such names, and so does ':'; an empty name
        // becomes "_", and "." and ".." gain a leading '_'. So each name stays a component
        // of its own: it never adds a folder, vanishes or lands on another member's path.
        std::string mac_name(std::string_view raw) {
            if (raw.empty() || raw == "." || raw == "..") return "_" + std::string(raw);
            std::string name;
            name.reserve(raw.size());
            for (size_t i = 0; i < raw.size();) {
                if (detail::is_simple_separator(raw[i]) || raw[i] == ':') {
                    name += '_';
                    ++i;
                } else if (const size_t length = detail::overlong_slash_length(raw, i)) {
                    name += '_';
                    i += length;
                } else {
                    name += raw[i++];
                }
            }
            return name;
        }

        // A member's path: the folders it is in, outermost first, then its own name.
        std::string join_path(const std::vector <std::string>& folders, const std::string& name) {
            std::string path;
            for (const auto& folder : folders) {
                path += folder;
                path += '/';
            }
            return path + name;
        }

    } // anonymous namespace

    // Internal fork data
    struct fork_info {
        stuffit::compression_method method = stuffit::compression_method::none;
        bool is_encrypted = false;
        u32 crc_reported = 0;
        u64 uncompressed_size = 0;
        u64 compressed_size = 0;
        u64 data_offset = 0;
    };

    // Internal member data; names live only in the listing and the path of open folders.
    struct member_info {
        bool is_folder = false;
        u32 mod_time = 0;
        fork_info data_fork;
        fork_info rsrc_fork;

        // v5 specific
        u64 v5_first_entry_pos = 0;
        u64 v5_num_files = 0;
    };

    namespace {
        // A StuffIt 5 entry: magic, version, a reserved byte and the header size, then the
        // rest of a header of at least 48 bytes.
        constexpr u32 V5_ENTRY_MAGIC = 0xa5a5a5a5;
        constexpr size_t V5_ENTRY_PREFIX = 8;
        constexpr size_t V5_MIN_ENTRY_HEADER = 48;
        constexpr u8 V5_FLAG_FOLDER = 0x40;
        constexpr u8 V5_FLAG_ENCRYPTED = 0x20;
        constexpr u16 V5_MAX_NAME = 1024;
        // A folder entry whose first-entry offset is this marks the end of its folder.
        constexpr u32 V5_FOLDER_END = 0xffffffff;
        constexpr u16 V5_HAS_RESOURCE = 1;
        // The Finder metadata after a file's header; version 1 entries hold 4 more bytes.
        constexpr size_t V5_FINDER_INFO = 30;
        constexpr size_t V5_FINDER_INFO_V1 = 34;

        // What a StuffIt 5 entry's header says besides the member's own fields.
        struct v5_fields {
            u64 next = 0; // The next entry in the folder, 0 for none
            bool encrypted = false;
            bool end_marker = false;
            std::string name;
        };

        // Reads the `size` bytes of header fields at the reader into `member`. The fields
        // must fit in the header, and the entry must be in the folder at `parent`.
        result_t<v5_fields> read_v5_fields(bstream::span_reader& reader, size_t size, u64 parent, member_info& member) try {
            v5_fields fields;
            auto header = reader.subreader(size);
            header.skip(1);
            const auto flags = header.read<u8>();
            member.is_folder = (flags & V5_FLAG_FOLDER) != 0;
            fields.encrypted = (flags & V5_FLAG_ENCRYPTED) != 0;
            header.skip(4); // Creation time
            header >> member.mod_time;
            header.skip(4); // Previous entry
            fields.next = header.read<u32>();
            // The Unarchiver places each entry by this field, so a walk along the links
            // must agree with it.
            if (header.read<u32>() != parent) {
                return crate::make_unexpected(error{error_code::CorruptData,
                                                    "StuffIt 5 entry is not in the folder that lists it"});
            }
            const auto name_length = std::min<u16>(header.read<u16>(), V5_MAX_NAME);
            header.skip(2);
            const auto data_length = header.read<u32>();
            const auto data_complen = header.read<u32>();
            const auto crc = header.read<u16>();
            header.skip(2);
            if (member.is_folder) {
                member.v5_num_files = header.read<u16>();
                member.v5_first_entry_pos = data_length;
                fields.end_marker = data_length == V5_FOLDER_END;
                if (fields.end_marker) return fields;
            } else {
                member.data_fork.uncompressed_size = data_length;
                member.data_fork.compressed_size = data_complen;
                member.data_fork.crc_reported = crc;
                member.data_fork.method = static_cast<stuffit::compression_method>(header.read<u8>());
                member.data_fork.is_encrypted = fields.encrypted;
                const auto password_length = header.read<u8>();
                if (fields.encrypted && data_length > 0) header.skip(password_length);
            }
            fields.name = mac_name(header.read_fixed_string(name_length, false));
            return fields;
        } catch (const bstream::eof_error&) {
            return crate::make_unexpected(error{error_code::CorruptData, "StuffIt 5 entry fields run past its header"});
        }

        // Skips a file entry's metadata after its header; the size of the resource fork
        // stored before the data fork.
        result_t<u32> skip_v5_metadata(bstream::span_reader& reader, u8 version, bool encrypted) try {
            const bool has_resource = (reader.read<u16>() & V5_HAS_RESOURCE) != 0;
            reader.skip(version == 1 ? V5_FINDER_INFO_V1 : V5_FINDER_INFO);
            if (!has_resource) return 0;
            reader.skip(4);
            const auto resource_size = reader.read<u32>();
            reader.skip(5);
            const auto password_length = reader.read<u8>();
            if (encrypted) reader.skip(password_length);
            return resource_size;
        } catch (const bstream::eof_error&) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "StuffIt 5 entry metadata past the end of the input"});
        }
    } // namespace

    struct stuffit_archive::impl {
        byte_vector data_;
        stuffit::format_version format_ = stuffit::format_version::old_format;
        std::vector <file_entry> files_;
        std::vector <member_info> members_;
        u64 listed_name_bytes_ = 0;

        result_t <void> parse();
        result_t <void> parse_old_format();
        result_t <void> parse_v5_format();

        result_t <void> parse_old_member(u64 pos, u64& bytes_consumed,
                                         std::vector <std::string>& path_stack, int& subdir_level);

        // A StuffIt 5 walk: the folders above the entries it lists and the entries it has read.
        struct v5_walk {
            std::vector <std::string> path_stack;
            std::unordered_set <u64> visited;
        };
        result_t <void> parse_v5_entries(u64 pos, u64 count, u64 parent, v5_walk& walk);
        result_t <const member_info*> parse_v5_member(u64 pos, u64 parent, const std::vector <std::string>& path_stack,
                                                      u64& next_pos, std::string& name);

        result_t <byte_vector> decompress_fork(const fork_info& fork);

        result_t <void> add_entry(const member_info& member, std::string_view path);
    };

    result_t <void> stuffit_archive::impl::parse() {
        const auto classic = classic_header(data_);
        if (classic == header_match::whole) {
            format_ = stuffit::format_version::old_format;
            return parse_old_format();
        }
        const auto v5 = v5_header(data_);
        if (v5 == header_match::whole) {
            format_ = stuffit::format_version::v5_format;
            return parse_v5_format();
        }
        // Input that stops inside a header it agrees with is a cut archive.
        if (classic == header_match::cut) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "StuffIt archive header ends early"});
        }
        if (v5 == header_match::cut) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "StuffIt 5 archive header ends early"});
        }
        return crate::make_unexpected(error{error_code::InvalidSignature, "Not a StuffIt archive"});
    }

    result_t <void> stuffit_archive::impl::parse_old_format() {
        // Master header: 22 bytes
        // 0-3: signature
        // 4-5: number of root members
        // 6-9: archive size
        // 10-13: "rLau"
        // 14: version
        // 15-21: reserved
        // As in The Unarchiver, members follow until the archive's size, and bytes after it
        // are not the archive's; a size short of the header lists no members. It ignores
        // the root member count, as this reader does.
        const u64 archive_end = read_u32_be(data_.data() + 6);

        u64 pos = CLASSIC_HEADER_SIZE;
        std::vector <std::string> path_stack;
        int subdir_level = 0;

        while (pos < archive_end) {
            if (pos + OLD_MEMBER_HEADER_SIZE > data_.size()) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                    "StuffIt member header past the end of the input"});
            }
            if (pos + OLD_MEMBER_HEADER_SIZE > archive_end) {
                return crate::make_unexpected(error{error_code::CorruptData,
                                                    "StuffIt member header crosses the archive's end"});
            }
            u64 bytes_consumed = 0;
            // As for StuffIt 5, a member it cannot list fails the archive rather than
            // ending the listing early.
            auto result = parse_old_member(pos, bytes_consumed, path_stack, subdir_level);
            if (!result) return result;
            pos += bytes_consumed;
        }

        return {};
    }

    result_t <void> stuffit_archive::impl::parse_old_member(u64 pos, u64& bytes_consumed,
                                                            std::vector <std::string>& path_stack,
                                                            int& subdir_level) {
        bytes_consumed = 0;
        const auto bytes = byte_span(data_).subspan(static_cast<size_t>(pos), OLD_MEMBER_HEADER_SIZE);
        // Each header, a folder's and its end marker's too, ends with the CRC-16 of its
        // other bytes. As in The Unarchiver, a mismatch fails the archive: the header's
        // sizes place every member after it.
        if (eval_crc16_ibm(bytes.first(110)) != read_u16_be(bytes.data() + 110)) {
            return crate::make_unexpected(error{error_code::InvalidChecksum, "StuffIt member header fails its CRC-16"});
        }
        bstream::span_reader header(bytes, bstream::endian::big);
        member_info member;
        const auto rsrc_cmpr = header.read<u8>();
        const auto data_cmpr = header.read<u8>();

        // Method bytes as The Unarchiver reads them: the low four bits select a fork's
        // method and 0x80 marks it encrypted. 0x20 starts a folder and 0x21 ends one, with
        // 0x80 or 0x10 (the folder holds encrypted members) masked off.
        auto decode_cmpr = [](u8 value, fork_info& fork) {
            fork.is_encrypted = (value & 0x80) != 0;
            fork.method = static_cast <stuffit::compression_method>(value & 0x0f);
        };
        auto folder_mark = [](u8 value) { return static_cast <u8>(value & ~0x90); };

        decode_cmpr(rsrc_cmpr, member.rsrc_fork);
        decode_cmpr(data_cmpr, member.data_fork);

        if (folder_mark(rsrc_cmpr) == 0x20 || folder_mark(data_cmpr) == 0x20) {
            member.is_folder = true;
        } else if (folder_mark(rsrc_cmpr) == 0x21 || folder_mark(data_cmpr) == 0x21) {
            bytes_consumed = OLD_MEMBER_HEADER_SIZE;
            if (subdir_level > 0) {
                subdir_level--;
                if (!path_stack.empty()) path_stack.pop_back();
            }
            return {};
        }

        const auto length = std::min<u8>(header.read<u8>(), 63);
        auto name = mac_name(header.read_fixed_string(length, false));
        header.seek(80);
        member.mod_time = header.read<u32>();
        member.rsrc_fork.uncompressed_size = header.read<u32>();
        member.data_fork.uncompressed_size = header.read<u32>();
        member.rsrc_fork.compressed_size = header.read<u32>();
        member.data_fork.compressed_size = header.read<u32>();
        member.rsrc_fork.crc_reported = header.read<u16>();
        member.data_fork.crc_reported = header.read<u16>();

        const auto path = join_path(path_stack, name);

        bytes_consumed = OLD_MEMBER_HEADER_SIZE;

        // Fork data positions
        u64 data_pos = pos + OLD_MEMBER_HEADER_SIZE;
        member.rsrc_fork.data_offset = data_pos;
        data_pos += member.rsrc_fork.compressed_size;
        member.data_fork.data_offset = data_pos;

        bytes_consumed += member.rsrc_fork.compressed_size + member.data_fork.compressed_size;

        if (member.is_folder) {
            if (subdir_level >= MAX_NESTING_LEVEL) {
                return crate::make_unexpected(error{error_code::CorruptData, "Too many nested folders"});
            }
            subdir_level++;
            // A folder's members follow its header; its sizes total them.
            bytes_consumed = OLD_MEMBER_HEADER_SIZE;
            // Its members are in it until its end marker.
            path_stack.push_back(std::move(name));
        }

        members_.push_back(std::move(member));
        return add_entry(members_.back(), path);
    }

    result_t <void> stuffit_archive::impl::parse_v5_format() {
        // v5 archive header starts at offset 0
        // 0-79: text header
        // 80-81: unknown
        // 82: archive version (should be 5)
        // 83: archive flags
        // 84-87: archive size
        // 88-91: unknown
        // 92-93: number of root members
        // 94-97: offset to first root member
        // 98-99: archive CRC
        // parse() has seen the whole header.
        bstream::span_reader reader(data_, bstream::endian::big);
        reader.skip(92);
        const auto root_members = reader.read<u16>();
        const auto first_entry = reader.read<u32>();

        v5_walk walk;
        return parse_v5_entries(first_entry, root_members, 0, walk);
    }

    // Lists the `count` entries of the folder at `parent` (0 for the root) whose chain
    // starts at `pos`, each folder followed by its own entries, as The Unarchiver lists
    // them. Every entry the counts call for must be there: a chain that ends early or
    // comes back to an entry fails the archive, as do folders nested too deep. Within a
    // folder, only the end markers StuffIt writes may follow its entries; what follows the
    // root entries is not the archive's.
    result_t <void> stuffit_archive::impl::parse_v5_entries(u64 pos, u64 count, u64 parent, v5_walk& walk) {
        for (u64 listed = 0; listed < count || (parent != 0 && pos != 0);) {
            if (pos == 0) {
                return crate::make_unexpected(error{error_code::CorruptData, "StuffIt 5 entries end before their count"});
            }
            if (!walk.visited.insert(pos).second) {
                return crate::make_unexpected(error{error_code::CorruptData, "StuffIt 5 entries link back to an entry"});
            }
            const u64 at = pos;
            std::string name;
            auto member = parse_v5_member(at, parent, walk.path_stack, pos, name);
            if (!member) return crate::make_unexpected(member.error());
            // Folders may hold an entry that marks their end, which is not listed or counted.
            if (!*member) continue;
            if (listed == count) {
                return crate::make_unexpected(error{error_code::CorruptData, "StuffIt 5 folder holds more entries than it counts"});
            }
            ++listed;
            if (!(*member)->is_folder) continue;
            if (walk.path_stack.size() >= static_cast<size_t>(MAX_NESTING_LEVEL)) {
                return crate::make_unexpected(error{error_code::CorruptData, "Too many nested folders"});
            }
            const u64 first = (*member)->v5_first_entry_pos;
            const u64 entries = (*member)->v5_num_files;
            walk.path_stack.push_back(std::move(name));
            auto inner = parse_v5_entries(first, entries, at, walk);
            walk.path_stack.pop_back();
            if (!inner) return inner;
        }
        return {};
    }

    // Lists the entry at `pos` in the folder at `parent` (0 for the root), or returns null
    // for a folder's end marker. `name` receives the entry's own name.
    result_t <const member_info*> stuffit_archive::impl::parse_v5_member(u64 pos, u64 parent,
                                                                         const std::vector <std::string>& path_stack,
                                                                         u64& next_pos, std::string& name) {
        next_pos = 0;
        if (pos + V5_MIN_ENTRY_HEADER > data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "StuffIt 5 entry past the end of the input"});
        }

        bstream::span_reader reader(byte_span(data_).subspan(static_cast<size_t>(pos)), bstream::endian::big);
        if (reader.read<u32>() != V5_ENTRY_MAGIC) {
            return crate::make_unexpected(error{error_code::CorruptData, "Invalid StuffIt 5 entry magic"});
        }
        const auto version = reader.read<u8>();
        reader.skip(1);
        const auto hdr_size = reader.read<u16>();
        if (hdr_size < V5_MIN_ENTRY_HEADER) {
            return crate::make_unexpected(error{error_code::CorruptData, "StuffIt 5 entry header is too short"});
        }
        if (pos + hdr_size > data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                "StuffIt 5 entry header past the end of the input"});
        }

        member_info member;
        auto fields = read_v5_fields(reader, hdr_size - V5_ENTRY_PREFIX, parent, member);
        if (!fields) return crate::make_unexpected(fields.error());
        next_pos = fields->next;
        if (fields->end_marker) return nullptr;
        name = std::move(fields->name);
        if (!member.is_folder) {
            auto resource_size = skip_v5_metadata(reader, version, fields->encrypted);
            if (!resource_size) return crate::make_unexpected(resource_size.error());
            member.data_fork.data_offset = pos + reader.tell() + *resource_size;
        }

        const auto path = join_path(path_stack, name);
        members_.push_back(std::move(member));
        if (auto added = add_entry(members_.back(), path); !added) return crate::make_unexpected(added.error());
        return &members_.back();
    }

    result_t <void> stuffit_archive::impl::add_entry(const member_info& member, std::string_view path) {
        // Folder names prefix their members' paths. The budget charges each path as joined,
        // which is what the listing builds and sanitize_path reserves, however much less of
        // it sanitizing keeps.
        listed_name_bytes_ += path.size();
        if (listed_name_bytes_ > MAX_LISTED_NAME_BYTES) {
            return crate::make_unexpected(error{error_code::AllocationLimitExceeded,
                                                "StuffIt listing holds more than 64 MiB of names"});
        }
        file_entry entry;
        // The entry keeps a copy of only the bytes sanitizing keeps.
        const auto sanitized = sanitize_path(path);
        entry.name = std::string(std::string_view(sanitized));
        entry.is_directory = member.is_folder;
        entry.is_encrypted = member.data_fork.is_encrypted;
        // A classic folder's header holds the totals of its members, which list their own.
        if (!member.is_folder) {
            entry.uncompressed_size = member.data_fork.uncompressed_size;
            entry.compressed_size = member.data_fork.compressed_size;
        }
        // Mac clocks count local time, so the stamp is the wall-clock time lsar shows.
        entry.datetime = detail::mac_to_dos_datetime(member.mod_time);
        entry.folder_index = static_cast <u32>(members_.size() - 1);
        files_.push_back(std::move(entry));
        return {};
    }

    namespace {
        // The method's name for messages, or null where this reader cannot decode it.
        const char* method_name(stuffit::compression_method method) {
            switch (method) {
                case stuffit::compression_method::none: return "stored";
                case stuffit::compression_method::rle: return "RLE";
                case stuffit::compression_method::lzw: return "LZW";
                case stuffit::compression_method::huffman: return "Huffman";
                case stuffit::compression_method::lzah: return "LZAH";
                case stuffit::compression_method::lz_huffman: return "method 13";
                case stuffit::compression_method::installer: return "method 14";
                case stuffit::compression_method::arsenic: return "Arsenic";
                default: return nullptr;
            }
        }
    }

    result_t <byte_vector> stuffit_archive::impl::decompress_fork(const fork_info& fork) {
        // As in The Unarchiver, a fork that declares no content is empty.
        if (fork.compressed_size == 0 && fork.uncompressed_size == 0) {
            return byte_vector{};
        }

        // The listing reads only headers; a fork whose bytes run past the input is the
        // archive's end cut off.
        if (fork.data_offset + fork.compressed_size > data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                "StuffIt fork data past the end of the input"});
        }

        if (fork.is_encrypted) {
            return crate::make_unexpected(error{error_code::EncryptionError, "Encrypted StuffIt forks are not supported"});
        }
        if (auto size = detail::check_member_size(fork.uncompressed_size); !size) {
            return crate::make_unexpected(size.error());
        }

        // No method makes output from no input; a method this reader cannot decode is
        // reported as such below.
        const char* method = method_name(fork.method);
        if (method && fork.compressed_size == 0) {
            return crate::make_unexpected(error{
                error_code::InputBufferUnderflow,
                std::string("StuffIt ") + method + " fork stores none of its " +
                std::to_string(fork.uncompressed_size) + " bytes"
            });
        }

        byte_span compressed(data_.data() + fork.data_offset, fork.compressed_size);
        // A fork may finish before its padding, notably method 13 PICT data.
        auto decode = [&](decompressor&& decoder, detail::member_end end = detail::member_end::allow_short) {
            return detail::decode_member(decoder, compressed, fork.uncompressed_size, end);
        };
        // These streams need not mark their end, so the declared size ends them; the
        // header's CRC-16 checks them, as in The Unarchiver.
        auto checked = [&](result_t<byte_vector> output) -> result_t<byte_vector> {
            if (!output) return output;
            if (output->size() < fork.uncompressed_size) {
                return crate::make_unexpected(error{
                    error_code::InputBufferUnderflow,
                    std::string("StuffIt ") + method + " data ends before the fork's declared size"
                });
            }
            const auto sum = detail::check_checksum(eval_crc16_ibm(*output), static_cast<u16>(fork.crc_reported),
                                                    "StuffIt fork CRC-16");
            if (!sum) return crate::make_unexpected(sum.error());
            return output;
        };
        switch (fork.method) {
            case stuffit::compression_method::none:
                if (fork.compressed_size != fork.uncompressed_size) {
                    return crate::make_unexpected(error{error_code::CorruptData, "Size mismatch for uncompressed"});
                }
                return checked(byte_vector(compressed.begin(), compressed.end()));
            case stuffit::compression_method::rle:
                return checked(decode(stuffit_rle_decompressor{}));
            case stuffit::compression_method::huffman:
                return checked(decode(stuffit_huffman_decompressor{}));
            case stuffit::compression_method::lz_huffman:
                return checked(decode(stuffit_method13_decompressor{}));
            case stuffit::compression_method::arsenic:
                // The stream ends with the CRC-32 of its output; as in The Unarchiver, output
                // past the declared size is an error. StuffIt 5 stores no CRC-16 for it.
                return decode(stuffit_arsenic_decompressor{}, detail::member_end::must_finish);
            case stuffit::compression_method::lzw:
                return checked(decode(stuffit_lzw_decompressor{}));
            case stuffit::compression_method::installer:
                return checked(decode(stuffit_method14_decompressor{}));
            case stuffit::compression_method::lzah: {
                // LHA's -lh1- stream, read as The Unarchiver reads it: its window starts with
                // LArc's -lz5- preset, not with the spaces LHA starts with, which only a copy
                // from more than 110 bytes before the first byte can tell apart. A fork that
                // ends before the declared size fails in the decoder, as in LHA.
                lha::lh1_decoder decoder(larc_lz5_decompressor::preset(), larc_lz5_decompressor::START);
                return checked(detail::catch_out_of_memory(
                    [&] { return decoder.decompress(compressed, fork.uncompressed_size); }));
            }

            case stuffit::compression_method::fixed_huffman:
            case stuffit::compression_method::mw:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Compression method not yet implemented"
                });

            default:
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Unknown compression method"
                });
        }
    }

    // Public interface

    CRATE_DEFINE_BUFFERED_ARCHIVE(stuffit_archive)

    void_result_t stuffit_archive::parse() {
        return pimpl_->parse();
    }

    result_t <byte_vector> stuffit_archive::extract(const file_entry& entry) {
        if (entry.folder_index >= pimpl_->members_.size()) return crate::make_unexpected(detail::member_not_found());

        const auto& member = pimpl_->members_[entry.folder_index];

        if (member.is_folder) {
            detail::report_member(byte_progress_cb_, entry, 0);
            return byte_vector{};
        }

        // Extract data fork (most common use case)
        auto result = pimpl_->decompress_fork(member.data_fork);
        if (result) detail::report_member(byte_progress_cb_, entry, result->size());
        return result;
    }

    stuffit::format_version stuffit_archive::format() const {
        return pimpl_->format_;
    }
} // namespace crate
