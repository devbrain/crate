#include <bstream/span_reader.hh>
#include <crate/formats/chm.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/compression/lzx.hh>
#include <crate/core/path.hh>
#include <crate/formats/member_table.hh>
#include <algorithm>
#include <array>
#include <cstring>
#include <map>
#include <optional>
#include <unordered_map>

namespace crate {
    namespace chm {
        constexpr u8 ITSF_SIGNATURE[] = {'I', 'T', 'S', 'F'};
        constexpr u8 ITSP_SIGNATURE[] = {'I', 'T', 'S', 'P'};
        constexpr u8 PMGL_SIGNATURE[] = {'P', 'M', 'G', 'L'};
        constexpr u8 PMGI_SIGNATURE[] = {'P', 'M', 'G', 'I'};
        // The directory header libmspack reads, whatever length it declares.
        constexpr size_t ITSP_HEADER_SIZE = 84;
        // A PMGL chunk's header: its signature, free space, an unknown field and the
        // previous and next chunks. Its entries follow, and its entry count ends it.
        constexpr size_t PMGL_HEADER_SIZE = 20;
        constexpr size_t PMGL_COUNT_SIZE = 2;

        struct lzxc_header {
            u32 version = 0;
            u32 reset_interval = 0;
            u32 window_size = 0;
        };
    }

    struct chm_archive::impl {
        static constexpr u64 lzx_frame = 0x8000;

        byte_vector data_;
        // The ITSF header's section 1, which holds the directory
        u64 directory_offset_ = 0;
        u64 directory_length_ = 0;
        u32 version_ = 0;
        // Where a version 3 header places section 0
        u64 section0_offset_ = 0;

        // Where section 0 starts in the input, at most its end
        u64 content_base_offset_ = 0;

        // Compressed content info; the offset comes from the Content record
        std::optional<u64> compressed_offset_;
        // Where the Content and ResetTable records end the compressed data, at most 2^64 - 1
        u64 compressed_end_ = 0;
        unsigned lzx_window_bits_ = 15;
        u32 reset_frames_ = 1;  // frames of 32 KiB per reset interval

        // The ResetTable record's header and bytes
        struct reset_table {
            u32 count = 0;
            u32 stride = 0;
            u32 table_offset = 0;
            u32 frame_length = 0;
            u64 uncompressed = 0;
            u64 compressed = 0;
            byte_span record;
        };
        std::optional<reset_table> reset_;
        // The SpanInfo record's length of section 1
        std::optional<u64> span_length_;

        // Section 1 decodes as libmspack decodes a member it extracts first: from the reset
        // table entry of the member's reset interval, or else from the content's start with
        // the SpanInfo record's length. A run is one such decode, kept for the members that
        // start there. It goes on as far as the members asked for so far need, whole frames
        // at a time, and stops for good at an error; as decoding is the same however far it
        // goes, a member's outcome does not depend on the others. A run keeps its bytes in
        // blocks it fills in turn, so growing never copies them or holds them twice.
        static constexpr size_t run_block = size_t{64} << 10;
        struct run {
            u64 length = 0;  // from the run's start to the section's end, where its last frame ends
            u64 start = 0;   // where its input starts in the compressed content
            std::unique_ptr<lzx_decompressor> decoder;  // to go on without decoding it again
            size_t read = 0;
            std::vector<std::unique_ptr<byte[]>> blocks;  // of run_block bytes
            u64 size = 0;                                 // the bytes decoded, from the run's start
            std::optional<error> err;  // why the run stopped for good
            u64 used = 0;              // when a member last needed it

            [[nodiscard]] u64 held() const { return u64{blocks.size()} * run_block; }
        };
        // The bytes a run holds once it has decoded `size` bytes.
        static u64 held_for(u64 size) { return (size + run_block - 1) / run_block * run_block; }
        // Where a member's run starts and the length its section has there.
        struct placement {
            bool table;
            u64 from;
            u64 length;
        };
        // Runs by whether they start at a table entry and by their first section offset.
        // Together with the copy of the member being extracted they hold at most 1 GiB, and
        // their decoders' windows at most 64 MiB; the runs and decoders used least recently
        // go first, and a run without its decoder is decoded again if a member needs more of
        // it. A member whose run and copy would not fit together is decoded alone into its
        // copy, as libmspack decodes it.
        using run_key = std::pair<bool, u64>;
        static constexpr u64 bytes_budget = detail::max_member_size;
        static constexpr u64 decoder_budget = u64{64} << 20;
        std::map<run_key, run> runs_;
        std::map<u64, run_key> runs_by_use_;      // by when they were used
        std::map<u64, run_key> decoders_by_use_;  // the runs that keep their decoder
        u64 uses_ = 0;
        u64 held_ = 0;  // the bytes the runs hold

        std::vector<file_entry> files_;
        // Built after parsing, when the file names and addresses are stable.
        std::unordered_multimap<std::string_view, const file_entry*> by_name_;

        // The compression records as libmspack picks them: the last directory entry with
        // each exact name, in section 0 or 1, or else the first one whose name is the same
        // but for case, in any section, which its directory search finds.
        struct record {
            u32 section;
            u64 offset;
            u64 length;
        };
        enum record_kind : u8 { content_record, control_record, reset_record, span_record };
        std::array<std::optional<record>, 4> records_;
        std::array<std::optional<record>, 4> records_by_case_;
        // Why the ControlData record is unusable, why a damaged ResetTable record fails
        // section 1 even where the SpanInfo record would do, and why there is no SpanInfo
        // length.
        std::optional<error> control_error_;
        std::optional<error> reset_error_;
        std::optional<error> span_error_;

        void keep_metadata(std::string_view name, u32 section, u64 offset, u64 length) {
            // libmspack lists only sections 0 and 1, but its search finds any entry.
            const bool listed = section <= 1;
            static constexpr std::string_view names[] = {
                "::DataSpace/Storage/MSCompressed/Content",
                "::DataSpace/Storage/MSCompressed/ControlData",
                "::DataSpace/Storage/MSCompressed/Transform/{7FC28940-9D31-11D0-9B27-00A0C91E9C7C}/InstanceData/ResetTable",
                "::DataSpace/Storage/MSCompressed/SpanInfo",
            };
            auto lower = [](char c) { return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c; };
            for (size_t kind = 0; kind < std::size(names); ++kind) {
                if (listed && name == names[kind]) {
                    records_[kind] = record{section, offset, length};
                } else if (!records_by_case_[kind] && name.size() == names[kind].size() &&
                           std::equal(name.begin(), name.end(), names[kind].begin(),
                                      [&](char a, char b) { return lower(a) == lower(b); })) {
                    records_by_case_[kind] = record{section, offset, length};
                }
            }
        }

        // A record's bytes where libmspack's read_sys_file reads them: in section 0 and
        // within the input. `invalid` is the error for a record outside section 0.
        [[nodiscard]] result_t<byte_span> record_bytes(const record& r, const error& invalid) const {
            if (r.section != 0) return make_unexpected(invalid);
            const auto content = byte_span(data_).subspan(content_base_offset_);
            if (!has_bytes(content, r.offset, r.length)) {
                return make_unexpected(error{error_code::TruncatedArchive,
                    "CHM compression metadata extends beyond the input"});
            }
            return content.subspan(r.offset, r.length);
        }

        // Reset table entry `index` (a frame number) as libmspack's read_reset_table reads
        // it: from a record that counts 32 KiB frames, gives section 1 a length that is not
        // negative as a signed 64-bit number, and holds the entry, of 4 or 8 bytes and not
        // negative either, at a 32-bit offset. Without it, libmspack reads section 1 from
        // the content's start with the SpanInfo record's length.
        [[nodiscard]] std::optional<u64> reset_entry(u64 index) const {
            if (!reset_ || reset_->frame_length != lzx_frame || reset_->uncompressed >> 63 != 0) return std::nullopt;
            if (index >= reset_->count) return std::nullopt;
            const u32 stride = reset_->stride;
            const u32 at = reset_->table_offset + static_cast<u32>(index) * stride;
            if ((stride != 4 && stride != 8) || stride > reset_->record.size() || at > reset_->record.size() - stride) {
                return std::nullopt;
            }
            bstream::span_reader reader(reset_->record.subspan(at), bstream::endian::little);
            const u64 entry = stride == 4 ? u64{reader.read<u32>()} : reader.read<u64>();
            if (entry >> 63 != 0) return std::nullopt;
            return entry;
        }

        // The first record section 1 needs and lacks, in the order libmspack looks for
        // them. Without it the reader would have to guess where the compressed data
        // starts or how large the LZX window is.
        [[nodiscard]] std::optional<error> missing_record() const {
            if (!compressed_offset_) {
                return error{error_code::InvalidHeader, "CHM has no ::DataSpace/Storage/MSCompressed/Content record"};
            }
            return control_error_;
        }

        [[nodiscard]] u64 interval_size() const { return u64{reset_frames_} * lzx_frame; }

        // The section's length from a reset table entry: libmspack pads the table's
        // uncompressed length with a mask, length + interval - 1 & -interval, in a signed
        // 64-bit length. That gives whole intervals for an interval that is a power of two
        // and, for others, a multiple of 32 KiB that may be shorter or longer.
        [[nodiscard]] result_t<u64> table_length() const {
            const u64 interval = interval_size();
            const u64 declared = reset_->uncompressed;
            if (declared == 0) {
                return make_unexpected(error{error_code::InvalidHeader,
                    "CHM ResetTable record gives section 1 a length of zero"});
            }
            if (declared > (u64{1} << 63) - interval) {
                return make_unexpected(error{error_code::InvalidHeader,
                    "CHM ResetTable record gives section 1 a length past 2^63"});
            }
            return (declared + interval - 1) & (0 - interval);
        }

        // Where libmspack starts to decode a section-1 member at `offset`: at its reset
        // interval when the table has a usable entry for it, else at the content's start.
        [[nodiscard]] result_t<placement> place(u64 offset) const {
            const u64 from = offset / interval_size() * interval_size();
            if (reset_entry(from / lzx_frame)) {
                auto length = table_length();
                if (!length) return make_unexpected(length.error());
                return placement{true, from, *length};
            }
            if (!span_length_) return make_unexpected(*span_error_);
            if (reset_error_) return make_unexpected(*reset_error_);
            return placement{false, 0, *span_length_};
        }

        // A section-1 member's placement, or why it cannot be extracted.
        [[nodiscard]] result_t<placement> place_member(const file_entry& file) const {
            if (auto missing = missing_record()) return make_unexpected(std::move(*missing));
            auto at = place(file.folder_offset);
            if (!at) return at;
            if (file.uncompressed_size > at->length || file.folder_offset > at->length - file.uncompressed_size) {
                return make_unexpected(error{error_code::TruncatedArchive, "CHM member extends beyond its section"});
            }
            if (auto fits = detail::check_member_size(file.uncompressed_size); !fits) {
                return make_unexpected(fits.error());
            }
            return at;
        }

        // The end of the frames libmspack decodes for a member, within the section. It
        // decodes whole frames up to the member's start, through the frame that holds it,
        // and then, unless the member ends within those, through the frame that holds the
        // byte after the member.
        static u64 needed_end(const file_entry& file, const placement& at) {
            const u64 start = file.folder_offset - at.from;
            const u64 end = start + file.uncompressed_size;
            const u64 skipped = start == 0 ? 0 : (start / lzx_frame + 1) * lzx_frame;
            const u64 needed = end <= skipped ? skipped : (end / lzx_frame + 1) * lzx_frame;
            return at.from + std::min(needed, at.length - at.from);
        }

        // A decoder for the run that starts `start` bytes into the compressed content and
        // has `length` bytes of section 1 from there.
        [[nodiscard]] result_t<std::unique_ptr<lzx_decompressor>> new_decoder(u64 start, u64 length) const {
            const u64 offset = *compressed_offset_;
            if (offset > data_.size() || start > data_.size() - offset) {
                return make_unexpected(error{error_code::TruncatedArchive, "Compressed content extends beyond archive data"});
            }
            auto dec = lzx_decompressor::create(lzx_window_bits_, lzx_mode::chm);
            if (!dec) return make_unexpected(dec.error());
            (*dec)->set_reset_interval(reset_frames_);
            (*dec)->set_expected_output_size(length);
            return dec;
        }

        // The input of the run that starts `start` bytes into the compressed content: as
        // libmspack reads it, it runs to the end of the file.
        [[nodiscard]] byte_span run_input(u64 start) const {
            return byte_span(data_).subspan(*compressed_offset_ + start);
        }

        // Decodes into all of `out`, or fails.
        static void_result_t decode_into(lzx_decompressor& dec, byte_span input, size_t& read, mutable_byte_span out) {
            while (!out.empty()) {
                auto some = dec.decompress_some(input.subspan(read), out, true);
                if (!some) return make_unexpected(some.error());
                read += some->bytes_read;
                out = out.subspan(some->bytes_written);
                if (out.empty()) break;
                if (some->finished()) return make_unexpected(error{error_code::CorruptData, "Incomplete decompression"});
                if (!some->progressed()) return make_unexpected(error{error_code::CorruptData, "Decompression stalled"});
            }
            return {};
        }

        // A stream that runs out where its records say the input was cut is cut.
        [[nodiscard]] error stopped(error err) const {
            if (err.code() == error_code::InputBufferUnderflow && compressed_end_ > data_.size()) {
                return error{error_code::TruncatedArchive, "Compressed content extends beyond archive data"};
            }
            return err;
        }

        // Decodes `r` until it holds `target` bytes or meets an error, after which it keeps
        // the frames decoded in full, which are those libmspack writes. A run that lost its
        // decoder starts again from its first byte.
        void extend(run& r, const run_key& key, u64 target) {
            auto decoded = [&]() -> void_result_t {
                if (!r.decoder) {
                    r.blocks.clear();
                    r.size = 0;
                    auto dec = new_decoder(r.start, r.length);
                    if (!dec) return make_unexpected(dec.error());
                    r.decoder = std::move(*dec);
                    decoders_by_use_.emplace(r.used, key);
                    r.read = 0;
                }
                const auto input = run_input(r.start);
                return detail::catch_out_of_memory([&]() -> void_result_t {
                    while (r.size < target) {
                        if (r.size == r.held()) r.blocks.push_back(std::make_unique_for_overwrite<byte[]>(run_block));
                        const size_t at = r.size % run_block;
                        const size_t room = std::min<u64>(run_block - at, target - r.size);
                        auto some = decode_into(*r.decoder, input, r.read, mutable_byte_span(r.blocks.back().get() + at, room));
                        if (!some) return some;
                        r.size += room;
                    }
                    return {};
                });
            }();
            if (decoded) return;
            // The blocks hold what the decoder wrote, of which its finished frames count.
            r.size = r.decoder ? std::min(r.held(), frames_written(*r.decoder)) : 0;
            r.blocks.resize(held_for(r.size) / run_block);
            drop_decoder(r);
            r.err = stopped(decoded.error());
        }

        // The bytes of the frames a decoder has finished, which libmspack writes.
        static u64 frames_written(const lzx_decompressor& dec) { return u64{dec.frames_finished()} * lzx_frame; }

        // Decodes a member alone into its own bytes, as libmspack does: from its run's start
        // through the frames it needs, keeping only the member's bytes.
        [[nodiscard]] result_t<byte_vector> decode_alone(const file_entry& file, const placement& at, u64 need) {
            make_decoder_room();
            const u64 start = at.table ? *reset_entry(at.from / lzx_frame) : 0;
            auto dec = new_decoder(start, at.length - at.from);
            if (!dec) return make_unexpected(dec.error());
            const auto input = run_input(start);
            const u64 first = file.folder_offset - at.from;
            const u64 last = first + file.uncompressed_size;
            size_t read = 0;
            auto decoded = detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
                byte_vector bytes;
                bytes.reserve(file.uncompressed_size);
                byte_vector skipped(run_block);  // the frames around the member
                for (u64 done = 0; done < need;) {
                    const u64 upto = done < first ? first : done < last ? last : need;
                    const size_t n = std::min<u64>(run_block, upto - done);
                    mutable_byte_span out(skipped.data(), n);
                    if (done >= first && done < last) {
                        bytes.resize(bytes.size() + n);
                        out = mutable_byte_span(bytes).last(n);
                    }
                    if (auto some = decode_into(**dec, input, read, out); !some) {
                        // An error after the frames the member needs, as in a run, leaves it whole.
                        if (frames_written(**dec) < need) return make_unexpected(some.error());
                    }
                    done += n;
                }
                return bytes;
            });
            if (!decoded) return make_unexpected(stopped(decoded.error()));
            return decoded;
        }

        void drop_decoder(run& r) {
            if (!r.decoder) return;
            decoders_by_use_.erase(r.used);
            r.decoder.reset();
        }

        // Marks `r` as used last.
        void touch(run& r, const run_key& key) {
            runs_by_use_.erase(r.used);
            if (r.decoder) decoders_by_use_.erase(r.used);
            r.used = ++uses_;
            runs_by_use_.emplace(r.used, key);
            if (r.decoder) decoders_by_use_.emplace(r.used, key);
        }

        // Drops the decoders used least recently until there is room for one more.
        void make_decoder_room() {
            const u64 most = std::max<u64>(1, decoder_budget >> lzx_window_bits_);
            while (decoders_by_use_.size() >= most) drop_decoder(runs_.at(decoders_by_use_.begin()->second));
        }

        // Drops the runs used least recently but `keep` until the others and `bytes` more
        // fit in the budget.
        void make_room(const std::optional<run_key>& keep, u64 bytes) {
            const u64 kept = keep ? runs_.at(*keep).held() : 0;
            for (auto it = runs_by_use_.begin(); it != runs_by_use_.end() && held_ - kept + bytes > bytes_budget;) {
                if (it->second == keep) {
                    ++it;
                    continue;
                }
                const auto victim = runs_.find(it->second);
                held_ -= victim->second.held();
                drop_decoder(victim->second);
                runs_.erase(victim);
                it = runs_by_use_.erase(it);
            }
        }

        // A section-1 member's bytes, from the run that starts where libmspack would start.
        [[nodiscard]] result_t<byte_vector> section1(const file_entry& file) {
            auto at = place_member(file);
            if (!at) return make_unexpected(at.error());
            const u64 need = needed_end(file, *at) - at->from;
            if (auto fits = detail::check_member_size(need); !fits) return make_unexpected(fits.error());
            const run_key key{at->table, at->from};
            const u64 size = file.uncompressed_size;
            auto found = runs_.find(key);
            if (found != runs_.end() && found->second.size < need && found->second.err) {
                touch(found->second, key);
                return make_unexpected(*found->second.err);
            }
            // The run as it will be, and the member's copy
            const u64 held = found != runs_.end() && found->second.size >= need ? found->second.held() : held_for(need);
            if (held + size > bytes_budget) {
                if (found != runs_.end()) {
                    held_ -= found->second.held();
                    drop_decoder(found->second);
                    runs_by_use_.erase(found->second.used);
                    runs_.erase(found);
                }
                make_room(std::nullopt, size);
                return decode_alone(file, *at, need);
            }
            auto [it, created] = runs_.try_emplace(key);
            run& r = it->second;
            if (created) {
                r.length = at->length - at->from;
                r.start = at->table ? *reset_entry(at->from / lzx_frame) : 0;
            }
            touch(r, key);
            make_room(key, held + size);
            if (r.size < need) {
                if (!r.decoder) make_decoder_room();
                const u64 before = r.held();
                extend(r, key, need);
                held_ = held_ - before + r.held();
                if (need > r.size) return make_unexpected(r.err ? *r.err : error{error_code::CorruptData, "Incomplete decompression"});
            }
            return detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
                byte_vector bytes;
                bytes.reserve(size);
                for (u64 at_byte = file.folder_offset - at->from, left = size; left > 0;) {
                    const auto* block = r.blocks[at_byte / run_block].get();
                    const size_t in_block = at_byte % run_block;
                    const size_t n = std::min<u64>(left, run_block - in_block);
                    bytes.insert(bytes.end(), block + in_block, block + in_block + n);
                    at_byte += n;
                    left -= n;
                }
                return bytes;
            });
        }
    };

    CRATE_DEFINE_BUFFERED_ARCHIVE(chm_archive)

    result_t <byte_vector> chm_archive::extract(const file_entry& entry) {
        auto [first, last] = pimpl_->by_name_.equal_range(entry.name);
        if (first == last) return make_unexpected(error{error_code::FileNotInArchive, "No CHM member has this name"});

        // Preserve lookup by name for unique entries. Normalization can make
        // two names equal, so disambiguate using the parsed section and range.
        if (std::next(first) != last) {
            first = std::find_if(first, last, [&](const auto& item) {
                const auto& f = *item.second;
                return f.folder_index == entry.folder_index && f.folder_offset == entry.folder_offset &&
                       f.uncompressed_size == entry.uncompressed_size;
            });
            if (first == last) {
                return make_unexpected(error{error_code::FileNotInArchive, "No CHM member has this name and range"});
            }
        }

        const auto& file = *first->second;
        result_t<byte_vector> result;
        if (file.folder_index == 0) {
            const auto content = byte_span(pimpl_->data_).subspan(pimpl_->content_base_offset_);
            if (!has_bytes(content, file.folder_offset, file.uncompressed_size)) {
                return make_unexpected(error{error_code::TruncatedArchive, "CHM member extends beyond its section"});
            }
            const auto bytes = content.subspan(file.folder_offset, file.uncompressed_size);
            result = detail::catch_out_of_memory([&]() -> result_t<byte_vector> {
                return byte_vector(bytes.begin(), bytes.end());
            });
        } else {
            result = pimpl_->section1(file);
        }
        if (result) detail::report_member(byte_progress_cb_, entry, result->size());
        return result;
    }

    void_result_t chm_archive::parse() try {
        auto result = parse_itsf_header();
        if (!result) return result;

        result = parse_directory();
        if (!result) return result;

        for (const auto& file : pimpl_->files_) pimpl_->by_name_.emplace(file.name, &file);
        return read_compression_records();
    } catch (const bstream::eof_error&) {
        return crate::make_unexpected(error{error_code::TruncatedArchive, "CHM headers extend beyond the input"});
    }

    void_result_t chm_archive::parse_itsf_header() {
        // Check signature first (only need 4 bytes)
        if (pimpl_->data_.size() < 4 ||
            std::memcmp(pimpl_->data_.data(), chm::ITSF_SIGNATURE, 4) != 0) {
            return crate::make_unexpected(error{
                error_code::InvalidSignature,
                "Not a valid CHM file"
            });
        }

        bstream::span_reader reader(pimpl_->data_, bstream::endian::little);
        // Signature, version, header length, an unknown field, timestamp, language ID,
        // two GUIDs, header section 0's offset and length, the directory's, then section
        // 0's offset, which libmspack reads whatever the version.
        reader.skip(4);
        reader >> pimpl_->version_;
        reader.skip(4 * 4 + 32 + 16);
        reader >> pimpl_->directory_offset_ >> pimpl_->directory_length_ >> pimpl_->section0_offset_;
        if (pimpl_->directory_offset_ > pimpl_->data_.size()) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "CHM directory starts beyond the input"});
        }
        return {};
    }

    namespace {
        // Where the directory's chunks lie and section 0 starts, from its ITSP header.
        struct directory_layout {
            u64 content_base;  // where section 0 starts in the input, at most its end
            u64 chunks_at;     // where its first chunk starts in the input
            u32 chunk_size;
            u32 first_pmgl;
            u32 last_pmgl;
        };

        result_t <u64> encint(byte_span data, size_t& pos) {
            // As libmspack reads it: at most 9 bytes of 7 bits, leading zero groups included,
            // within the chunk's entries.
            u64 result = 0;
            for (int i = 0; i < 9; ++i) {
                if (pos >= data.size()) {
                    return crate::make_unexpected(error{error_code::InvalidHeader,
                        "CHM directory entry runs past the end of its chunk"});
                }
                const u8 value = data[pos++];
                result = (result << 7) | (value & 0x7F);
                if (!(value & 0x80)) return result;
            }
            return crate::make_unexpected(error{error_code::InvalidHeader,
                "CHM directory entry holds an encoded integer longer than 9 bytes"});
        }

        result_t<directory_layout> read_itsp_header(byte_span data, u64 directory_offset, u32 version,
                                                    u64 section0_offset) {
            bstream::span_reader reader(data, bstream::endian::little);
            reader.seek(static_cast<size_t>(directory_offset));
            auto directory = reader.subreader(reader.remaining());
            if (directory.remaining() < chm::ITSP_HEADER_SIZE) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                    "CHM directory header extends beyond the input"});
            }
            if (std::memcmp(directory.read_span(4).data(), chm::ITSP_SIGNATURE, 4) != 0) {
                return crate::make_unexpected(error{error_code::InvalidHeader, "Invalid ITSP header"});
            }
            directory.skip(8); // Version, header length
            directory.skip(4); // Unknown
            const auto chunk_size = directory.read<u32>();
            directory.skip(12); // Density, depth, root index chunk
            const auto first_pmgl = directory.read<u32>();
            const auto last_pmgl = directory.read<u32>();
            directory.skip(4); // Unknown
            const auto dir_chunks = directory.read<u32>();
            // As libmspack does, take section 0's offset from a version 3 header, and before
            // version 3 place it after the directory chunks, which follow libmspack's
            // 84-byte ITSP header whatever the directory's declared length. Records and
            // members of a section 0 that starts past the input are cut.
            const u64 size = data.size();
            const u64 after_directory = chm::ITSP_HEADER_SIZE + u64{chunk_size} * dir_chunks;
            const u64 section0 = version >= 3 ? section0_offset
                : after_directory > size - directory_offset ? size
                : directory_offset + after_directory;

            // libmspack reads the chunks from the first PMGL chunk to the last in file order,
            // right after the 84 bytes of the ITSP header it reads, and refuses a directory
            // whose chunks cannot hold a PMGL header or whose PMGL range lies outside them.
            if (chunk_size < chm::PMGL_HEADER_SIZE + chm::PMGL_COUNT_SIZE) {
                return crate::make_unexpected(error{error_code::InvalidHeader,
                    "CHM directory chunks are smaller than a PMGL header"});
            }
            if (dir_chunks == 0) {
                return crate::make_unexpected(error{error_code::InvalidHeader, "CHM directory has no chunks"});
            }
            if (first_pmgl >= dir_chunks || last_pmgl >= dir_chunks) {
                return crate::make_unexpected(error{error_code::InvalidHeader,
                    "CHM directory's PMGL chunks lie outside its chunks"});
            }
            if (first_pmgl > last_pmgl) {
                return crate::make_unexpected(error{error_code::InvalidHeader,
                    "CHM directory's first PMGL chunk follows its last"});
            }
            // libmspack fails the open at a chunk it cannot read, whatever it read before.
            const u64 chunks_at = directory_offset + chm::ITSP_HEADER_SIZE;
            if ((u64{last_pmgl} + 1) * chunk_size > size - chunks_at) {
                return crate::make_unexpected(error{error_code::TruncatedArchive,
                    "CHM directory chunk extends beyond the input"});
            }
            return directory_layout{std::min(section0, size), chunks_at, chunk_size, first_pmgl, last_pmgl};
        }

        // One chunk of the PMGL range: each entry of a PMGL chunk, given to `entry`, or none
        // from a PMGI chunk.
        template<class Entry>
        void_result_t read_chunk(byte_span block, Entry&& entry) {
            const size_t chunk_size = block.size();
            if (std::memcmp(block.data(), chm::PMGL_SIGNATURE, 4) != 0) {
                // libmspack skips any other chunk; one that is not an index chunk either
                // would drop its entries unseen.
                if (std::memcmp(block.data(), chm::PMGI_SIGNATURE, 4) == 0) return {};
                return crate::make_unexpected(error{error_code::InvalidHeader,
                    "CHM directory chunk in the PMGL range is neither PMGL nor PMGI"});
            }
            bstream::span_reader header(block, bstream::endian::little);
            header.skip(4);
            const auto free_space = header.read<u32>();
            header.seek(chunk_size - chm::PMGL_COUNT_SIZE);
            const auto count = header.read<u16>();
            // The entries libmspack reads: as many as the chunk counts, which may run into
            // its free space, up to its entry count.
            const auto entries =
                block.subspan(chm::PMGL_HEADER_SIZE, chunk_size - chm::PMGL_HEADER_SIZE - chm::PMGL_COUNT_SIZE);
            size_t pos = 0;
            for (u32 i = 0; i < count; ++i) {
                auto name_len = encint(entries, pos);
                if (!name_len) return crate::make_unexpected(name_len.error());
                if (*name_len > entries.size() - pos) {
                    return crate::make_unexpected(error{error_code::InvalidHeader,
                        "CHM directory entry's name runs past the end of its chunk"});
                }
                const std::string_view name(reinterpret_cast <const char*>(entries.data() + pos),
                                            static_cast <size_t>(*name_len));
                pos += static_cast <size_t>(*name_len);
                auto section = encint(entries, pos);
                if (!section) return crate::make_unexpected(section.error());
                auto offset = encint(entries, pos);
                if (!offset) return crate::make_unexpected(offset.error());
                auto length = encint(entries, pos);
                if (!length) return crate::make_unexpected(length.error());

                // libmspack keeps 32 bits of the section.
                entry(name, static_cast<u32>(*section), *offset, *length);
            }
            // libmspack only warns about a free space under 2 bytes or past the chunk's
            // header. Within those, bytes the counted entries leave before it may be entries
            // the count lost, which libmspack drops unseen; zeros read as blank entries.
            if (free_space >= 2 && free_space <= chunk_size - chm::PMGL_HEADER_SIZE) {
                const size_t used = chunk_size - free_space - chm::PMGL_HEADER_SIZE;
                if (pos < used && std::any_of(entries.begin() + static_cast<std::ptrdiff_t>(pos),
                                              entries.begin() + static_cast<std::ptrdiff_t>(used),
                                              [](u8 b) { return b != 0; })) {
                    return crate::make_unexpected(error{error_code::InvalidHeader,
                        "CHM directory chunk holds bytes past the entries it counts"});
                }
            }
            return {};
        }

        // Lists an entry of section 0 or 1 as a member: one under '/' but directories and
        // empty entries, which libmspack lists and Crate does not; the metadata lies under "::".
        void list_entry(std::vector<file_entry>& files, std::string_view name, u32 section, u64 offset, u64 length) {
            if (length > 0 && !name.empty() &&
                name[0] == '/' && name.back() != '/') {
                auto safe_name = sanitize_path(name.substr(1));
                if (!safe_name.empty()) {
                    file_entry fe;
                    fe.name = std::move(safe_name);
                    fe.uncompressed_size = length;
                    fe.compressed_size = 0;
                    fe.folder_index = section;
                    fe.folder_offset = offset;
                    files.push_back(std::move(fe));
                }
            }
        }
    }

    result_t <u64> chm_archive::read_encint(byte_span data, size_t& pos) {
        return encint(data, pos);
    }

    void_result_t chm_archive::parse_directory() {
        auto& p = *pimpl_;
        auto layout = read_itsp_header(p.data_, p.directory_offset_, p.version_, p.section0_offset_);
        if (!layout) return crate::make_unexpected(layout.error());
        p.content_base_offset_ = layout->content_base;
        for (u32 chunk = layout->first_pmgl; chunk <= layout->last_pmgl; ++chunk) {
            const u64 at = layout->chunks_at + u64{chunk} * layout->chunk_size;
            auto read = read_chunk(byte_span(p.data_).subspan(at, layout->chunk_size),
                                   [&p](std::string_view name, u32 section, u64 offset, u64 length) {
                // libmspack lists no entry past section 1, though its search for a
                // compression record may find one.
                p.keep_metadata(name, section, offset, length);
                if (section <= 1) list_entry(p.files_, name, section, offset, length);
            });
            if (!read) return read;
        }
        return {};
    }

    void_result_t chm_archive::read_compression_records() {
        // Read the compression records in the order and with the checks of libmspack's
        // chmd_init_decomp; section 1 fails or falls back where it does.
        auto& p = *pimpl_;
        for (size_t kind = 0; kind < p.records_.size(); ++kind) {
            if (!p.records_[kind]) p.records_[kind] = p.records_by_case_[kind];
        }
        const error no_control{error_code::InvalidHeader,
                               "CHM has no valid ::DataSpace/Storage/MSCompressed/ControlData record"};
        const error no_span{error_code::InvalidHeader,
                            "CHM has no valid ::DataSpace/Storage/MSCompressed/Transform/.../ResetTable or SpanInfo record"};
        p.control_error_ = no_control;
        if (const auto& r = p.records_[impl::control_record]; r && r->length == 28) {
            auto bytes = p.record_bytes(*r, no_control);
            if (!bytes) {
                p.control_error_ = bytes.error();
            } else {
                // libmspack does not read the count of words that follows; the fields read
                // here lie within the record's 28 bytes whatever it says.
                bstream::span_reader reader(*bytes, bstream::endian::little);
                reader.skip(4);
                chm::lzxc_header control;
                const bool signed_lzxc = std::memcmp(reader.read_span(4).data(), "LZXC", 4) == 0;
                reader >> control.version >> control.reset_interval >> control.window_size;
                // As libmspack does, use only version 1, which counts in bytes, or 2, which
                // counts in 32 KiB frames (with its 32-bit products), a window of 32 KiB to
                // 2 MiB and a reset interval of whole frames that its int holds.
                const u32 unit = control.version == 2 ? 0x8000 : 1;
                const u32 interval = control.reset_interval * unit;
                const u32 window = control.window_size * unit;
                unsigned bits = 15;
                while (bits <= 21 && (1u << bits) != window) ++bits;
                if (signed_lzxc && (control.version == 1 || control.version == 2) && bits <= 21 && interval != 0 &&
                    interval % 0x8000 == 0 && interval <= 0x7FFFFFFF) {
                    p.lzx_window_bits_ = bits;
                    p.reset_frames_ = interval / 0x8000;
                    p.control_error_.reset();
                }
            }
        }
        // libmspack ignores a ResetTable record of under 40 bytes or over 1 MB; one it
        // cannot read fails section 1 even where the SpanInfo record would do.
        if (const auto& r = p.records_[impl::reset_record]; r && r->length >= 40 && r->length <= 1000000) {
            auto bytes = p.record_bytes(*r, error{error_code::InvalidHeader, "CHM ResetTable record lies outside section 0"});
            if (!bytes) {
                p.reset_error_ = bytes.error();
            } else {
                // Version, entry count and size, the entries' offset, the uncompressed and
                // compressed lengths and the frame length, whose low 32 bits libmspack reads.
                bstream::span_reader reader(*bytes, bstream::endian::little);
                impl::reset_table table;
                reader.skip(4);
                reader >> table.count >> table.stride >> table.table_offset >> table.uncompressed >> table.compressed >>
                    table.frame_length;
                table.record = *bytes;
                p.reset_ = table;
            }
        }
        p.span_error_ = no_span;
        if (const auto& r = p.records_[impl::span_record]; r && r->length == 8) {
            auto bytes = p.record_bytes(*r, no_span);
            if (!bytes) {
                p.span_error_ = bytes.error();
            } else {
                // libmspack needs a positive signed 64-bit length.
                const auto length = bstream::span_reader(*bytes, bstream::endian::little).read<u64>();
                if (length != 0 && length >> 63 == 0) p.span_length_ = length;
            }
        }
        // libmspack takes the content's offset in section 0 from its record whatever the
        // record's section and length, and reads the content to the end of the input. The
        // records say where it should end, which tells a cut input from a stream that ends
        // early.
        if (const auto& r = p.records_[impl::content_record]) {
            const u64 offset = r->offset > ~u64{0} - p.content_base_offset_ ? ~u64{0} : p.content_base_offset_ + r->offset;
            p.compressed_offset_ = offset;
            const u64 declared = std::max(r->length, p.reset_ ? p.reset_->compressed : 0);
            p.compressed_end_ = declared > ~u64{0} - offset ? ~u64{0} : offset + declared;
        }
        return {};
    }
} // namespace crate
