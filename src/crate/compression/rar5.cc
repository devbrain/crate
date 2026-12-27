// RAR 5.0 and RAR 7.0 decoding, written from the clean-room specification rar5.md (section
// numbers below are that document's) and common.md.

#include <crate/compression/rar5.hh>
#include <crate/compression/rar_common.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/decode_cursor.hh>

#include <algorithm>
#include <cstring>
#include <string>
#include <utility>

namespace crate {

namespace {

constexpr size_t block_size_bytes(u8 flags) {
    constexpr unsigned length_bits = 0x18;
    return ((flags & length_bits) >> 3) + 1;
}

constexpr std::string_view codec = "RAR 5.0";

// A history entry that no match has set (§10). It is above every stream position, so a
// match that uses it is refused like any distance before the sequence's first byte.
constexpr u64 unset_distance = ~u64{0};

// R is at least 256 KiB (§2, common.md §7).
constexpr u64 least_reach = u64{256} << 10;
// The largest dictionary accepted (§2).
constexpr u64 largest_dictionary = u64{64} << 30;
// Filter limits (§7.2).
constexpr u64 longest_filter_block = u64{4} << 20;
constexpr size_t most_pending_filters = 8192;
// Bytes that may be decoded past a file's unpacked size (§9).
constexpr u64 past_size_allowance = 65536;
// The history starts at this size and at least doubles as it grows (§2).
constexpr size_t first_history = size_t{64} << 10;
// The most bits one item reads: a filter definition, 15 + 2 × (2 + 32) + 3 + 5 = 91 bits,
// or a match, 15 + 9 + 15 + 34 + 15 = 88 bits.
constexpr u64 longest_item_bits = 96;

error rar5_error(error_code code, std::string_view what) {
    return error{code, std::string(codec) + " " + std::string(what)};
}

error data_ends_early() {
    return rar5_error(error_code::InputBufferUnderflow, "data ends early");
}

// The length of length slot s (§6.1), with its extra bits from `bits`.
template<class Bits>
u32 slot_length(unsigned slot, Bits& bits) {
    if (slot < 8) return slot + 2;
    const unsigned extra = slot / 4 - 1;
    return 2 + ((4 + (slot & 3)) << extra) + static_cast<u32>(bits.take(extra));
}

u32 load_le32(const u8* p) {
    return u32{p[0]} | u32{p[1]} << 8 | u32{p[2]} << 16 | u32{p[3]} << 24;
}

void store_le32(u8* p, u32 v) {
    p[0] = static_cast<u8>(v);
    p[1] = static_cast<u8>(v >> 8);
    p[2] = static_cast<u8>(v >> 16);
    p[3] = static_cast<u8>(v >> 24);
}

} // namespace

namespace rar5 {

result_t<stream_format> format_of(u64 compression_information) {
    constexpr u64 version_mask = 0x3f;
    constexpr u64 v5_exponent = 0x0f, v7_exponent = 0x1f, v7_fraction = 0x1f;
    constexpr u64 v5_distances = 1u << 20;
    const u64 version = compression_information & version_mask;
    if (version > 1) {
        return make_unexpected(error{error_code::UnsupportedVersion,
                                     "RAR5 compression algorithm version " + std::to_string(version) + " is not supported"});
    }
    stream_format format;
    const u64 exponent = (compression_information >> 10) & (version == 0 ? v5_exponent : v7_exponent);
    format.dictionary = (u64{128} << 10) << exponent;
    if (version == 1) {
        format.dictionary += format.dictionary / 32 * ((compression_information >> 15) & v7_fraction);
        if (format.dictionary > largest_dictionary) {
            return make_unexpected(error{error_code::UnsupportedVersion,
                                         "RAR 7.0 dictionary of " + std::to_string(format.dictionary) +
                                             " bytes is above the 64 GiB supported"});
        }
        // Bit 20: version 50 data under the version 70 dictionary fields.
        format.distance_slots = (compression_information & v5_distances) ? 64 : 80;
    }
    return format;
}

void delta_decode(std::span<const u8> stored, std::span<u8> out, unsigned channels) {
    const size_t n = std::min(stored.size(), out.size());
    size_t next = 0;
    for (unsigned channel = 0; channel < channels; ++channel) {
        u8 running = 0;
        for (size_t at = channel; at < n; at += channels) {
            running = static_cast<u8>(running - stored[next++]);
            out[at] = running;
        }
    }
}

void x86_decode(std::span<u8> block, u64 file_offset, bool jumps) {
    const size_t n = block.size();
    for (size_t i = 0; i + 4 < n;) {
        const u8 opcode = block[i];
        if (opcode != 0xE8 && !(jumps && opcode == 0xE9)) {
            ++i;
            continue;
        }
        u32 operand = load_le32(block.data() + i + 1);
        const auto offset = static_cast<u32>((file_offset + i + 1) & 0xFFFFFF);
        if (operand >= 0x80000000u) {
            if (operand + offset < 0x80000000u) operand += 0x1000000u;
        } else if (operand < 0x1000000u) {
            operand -= offset;
        }
        store_le32(block.data() + i + 1, operand);
        i += 5;
    }
}

void arm_decode(std::span<u8> block, u64 file_offset) {
    const size_t n = block.size();
    for (size_t i = 0; i + 3 < n; i += 4) {
        if (block[i + 3] != 0xEB) continue;
        u32 target = u32{block[i]} | u32{block[i + 1]} << 8 | u32{block[i + 2]} << 16;
        target = (target - static_cast<u32>((file_offset + i) / 4)) & 0xFFFFFF;
        block[i] = static_cast<u8>(target);
        block[i + 1] = static_cast<u8>(target >> 8);
        block[i + 2] = static_cast<u8>(target >> 16);
    }
}

} // namespace rar5

// Bit input (common.md §1). The counted bits always end at the byte boundary before `next`;
// a wide load may leave the bits of the following bytes below them, which the next load
// puts there again unchanged.
void rar5_decompressor::body_bits::start(const byte* data, size_t size, u64 bit) {
    base = data;
    end = data + size;
    next = data + bit / 8;
    buffer = 0;
    count = 0;
    padding = 0;
    if (bit % 8) take(static_cast<unsigned>(bit % 8));
}

void rar5_decompressor::body_bits::refill() {
    if (end - next >= 8) {
        u64 wide = 0;
        for (unsigned k = 0; k < 8; ++k) wide = wide << 8 | next[k];
        buffer |= wide >> count;
        const unsigned bytes = (63 - count) >> 3;
        next += bytes;
        count += bytes * 8;
        return;
    }
    while (count <= 56) {
        u64 value = 0;
        if (next != end) {
            value = *next++;
        } else {
            padding += 8;
        }
        buffer |= value << (56 - count);
        count += 8;
    }
}

rar5_decompressor::rar5_decompressor() {
    history_.fill(unset_distance);
}

void rar5_decompressor::reset() {
    solid_ = false;
    in_sequence_ = false;
    ring_ = {};
    head_ = 0;
    pos_ = 0;
    history_start_ = 0;
    history_.fill(unset_distance);
    previous_length_ = 0;
    have_tables_ = false;
    filters_.clear();
    filtered_ = {};
    filtered_at_ = 0;
    scratch_ = {};
    body_ = {};
    body_buffered_ = false;
    failure_.reset();
    stopped_.reset();
    phase_ = phase::header;
    header_filled_ = 0;
    next_size_unknown_ = false;
    clear_expected_output_size();
}

void rar5_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    start_file(size);
}

// The state at the start of a sequence (§10): nothing decoded, no history, no tables.
void rar5_decompressor::new_sequence(const rar5::stream_format& format) {
    in_sequence_ = true;
    sequence_dictionary_ = format.dictionary;
    reach_ = std::max(format.dictionary, least_reach);
    ring_limit_ = static_cast<size_t>(std::min(reach_, history_cap)) + longest_item;
    // Kept memory is reused, but never more than this sequence may need.
    if (ring_.capacity() > ring_limit_) {
        ring_ = {};
    } else {
        ring_.clear();
    }
    head_ = 0;
    pos_ = 0;
    history_start_ = 0;
    history_.fill(unset_distance);
    previous_length_ = 0;
    have_tables_ = false;
}

void rar5_decompressor::start_file(size_t size) {
    const rar5::stream_format format = next_format_;
    size_unknown_ = next_size_unknown_;
    next_size_unknown_ = false;
    stopped_.reset();
    failure_.reset();
    phase_ = phase::header;
    header_filled_ = 0;
    body_.clear();
    body_buffered_ = false;
    body_from_ = 0;
    filters_.clear();
    filtered_.clear();
    filtered_at_ = 0;
    last_filter_end_ = 0;
    file_size_ = size;

    // A refusal invalidates earlier match sources. A new sequence also drops the tables.
    auto refuse = [&](error e) {
        if (solid_) skip_refused_member();
        else in_sequence_ = false;
        stopped_ = std::move(e);
        phase_ = phase::ended;
        file_start_ = out_pos_ = pos_;
    };
    if (format.distance_slots != rar_codes::v5::distance_symbols &&
        format.distance_slots != rar_codes::v5::distance_symbols_v70) {
        return refuse(rar5_error(error_code::InvalidParameter, "data: 64 or 80 distance slots"));
    }
    if (format.dictionary > largest_dictionary) {
        return refuse(error{error_code::UnsupportedVersion, "RAR 7.0 dictionary above the 64 GiB supported"});
    }
    if (!size_unknown_) {
        if (auto allowed = detail::check_member_size(size); !allowed) {
            return refuse(rar5_error(allowed.error().code(), std::string(allowed.error().message())));
        }
    }
    if (!solid_ || !in_sequence_) {
        new_sequence(format);
    } else if (format.dictionary > sequence_dictionary_) {
        return refuse(rar5_error(error_code::CorruptData,
                                 "solid file declares a larger dictionary than the first file of its sequence"));
    }
    distance_slots_ = format.distance_slots;
    file_start_ = pos_;
    out_pos_ = pos_;
    past_limit_ = file_start_ + size + (size_unknown_ ? 0 : past_size_allowance);
    update_room();
}

result_t<stream_result> rar5_decompressor::finish(detail::decode_cursor& io, decode_status status) {
    const size_t written = io.bytes_written();
    advance_output(written);
    note_output(written, size_unknown_ ? 0 : static_cast<size_t>(file_size_));
    return stream_result{io.bytes_read(), written, status};
}

// Errors (§9, §10). A stopping error ends the file's decoding at the item that fails, which
// changes nothing. Once the output is complete it is not an error: the file's data ends.
void rar5_decompressor::stop(error_code code, std::string message) {
    if (output_complete()) {
        end_of_data();
        return;
    }
    stopped_ = failure_ ? *failure_ : error{code, std::move(message)};
    phase_ = phase::ended;
}

// A disallowed distance or a refused filter: the file fails, but its data is decoded on
// (§10). It outputs nothing more.
void rar5_decompressor::fail(error_code code, std::string message) {
    if (failure_ || output_complete()) return;
    failure_.emplace(code, std::move(message));
}

void rar5_decompressor::end_of_data() {
    phase_ = phase::ended;
    if (failure_) {
        stopped_ = *failure_;
        return;
    }
    if (size_unknown_) {
        // Only the last block ends a file of unknown size; the decoded bytes are its output.
        file_size_ = pos_ - file_start_;
        size_unknown_ = false;
    }
    if (output_complete()) return;
    if (pos_ < file_end()) {
        stopped_ = rar5_error(error_code::CorruptData, "data: the last block ends before the unpacked size");
    } else {
        stopped_ = rar5_error(error_code::CorruptData, "filter: its block runs past the end of the file's data");
    }
}

bool rar5_decompressor::output_complete() const {
    if (size_unknown_) return false;
    const u64 end = file_end();
    if (pos_ < end) return false;
    for (const auto& filter : filters_) {
        if (filter.start < end && filter.end > pos_) return false;
    }
    return true;
}

result_t<stream_result> rar5_decompressor::decompress_some(byte_span input, mutable_byte_span output,
                                                           bool input_finished) {
    const auto bounded = bounded_output(output);
    if (!bounded) return make_unexpected(bounded.error());
    if (stopped_) return make_unexpected(*stopped_);
    detail::decode_cursor io(input, *bounded);
    for (;;) {
        flush(io);
        if (phase_ == phase::ended) {
            if (stopped_) return make_unexpected(*stopped_);
            const bool delivered = filtered_at_ == filtered_.size() && out_pos_ >= file_end();
            return finish(io, delivered ? decode_status::done : decode_status::needs_more_output);
        }

        if (phase_ == phase::header) {
            if (!gather_block_header(io)) {
                if (!input_finished) return finish(io, decode_status::needs_more_input);
                // The packed data ends between blocks or inside a block header (common.md §1).
                const error e = data_ends_early();
                stop(e.code(), std::string(e.message()));
                continue;
            }
            if (!open_block()) continue;
            if (body_size_ == 0) {
                // A block of size 0 holds no symbols (§3).
                if (last_block_) end_of_data();
                continue;
            }
            phase_ = phase::body;
        }

        // The body, in the input when all of it is there, else gathered in body_.
        const byte* data = nullptr;
        size_t held = 0;
        bool in_place = false;
        bool truncated = false;
        if (!body_buffered_ && static_cast<size_t>(io.in_end - io.in) >= body_size_) {
            data = io.in;
            held = body_size_;
            in_place = true;
        } else {
            if (!body_buffered_) {
                body_buffered_ = true;
                body_from_ = 0;
                body_.clear();
            }
            const size_t wanted = body_size_ - body_from_ - body_.size();
            const size_t n = std::min(wanted, static_cast<size_t>(io.in_end - io.in));
            body_.insert(body_.end(), io.in, io.in + n);
            io.in += n;
            if (n < wanted) {
                if (!input_finished) return finish(io, decode_status::needs_more_input);
                truncated = true;
            }
            data = body_.data();
            held = body_.size();
        }
        const u64 origin = in_place ? 0 : u64{body_from_} * 8;
        body_truncated_ = truncated;
        const u64 limit = truncated ? u64{held} * 8 : body_bits_ - origin;
        body_bits bits;
        bits.start(data, held, body_bit_ - origin);

        if (tables_pending_) {
            if (!load_code_tables(bits, limit)) continue;
            tables_pending_ = false;
        }

        const run_end end = decode_run(bits, limit);
        body_bit_ = bits.position() + origin;
        if (end == run_end::failed) continue;
        if (end == run_end::no_room) {
            if (in_place) keep_body_rest(io);
            flush(io);
            update_room();
            if (pos_ < room_end_ || grow_history()) continue;
            if (io.out == io.out_end) return finish(io, decode_status::needs_more_output);
            // The bytes held back fit the history by its size (§8), so this is not reached.
            stop(error_code::CorruptData, "RAR 5.0 data: output held back past the history");
            continue;
        }
        leave_body(io, in_place);
    }
}

bool rar5_decompressor::gather_block_header(detail::decode_cursor& io) {
    while (header_filled_ < 2 && io.in != io.in_end) header_[header_filled_++] = *io.in++;
    if (header_filled_ < 2) return false;
    const size_t size_bytes = block_size_bytes(header_[0]);
    // A four-byte size field is refused before its bytes are read.
    if (size_bytes == 4) return true;
    while (header_filled_ < 2 + size_bytes && io.in != io.in_end) header_[header_filled_++] = *io.in++;
    return header_filled_ == 2 + size_bytes;
}

// The block header (§3): flags, check byte, then the body size in 1 to 3 bytes.
bool rar5_decompressor::open_block() {
    constexpr u8 check_seed = 0x5a, has_tables = 0x80, final_block = 0x40, trailing_bits = 7;
    const u8 flags = header_[0];
    const size_t size_bytes = block_size_bytes(flags);
    header_filled_ = 0;
    if (size_bytes == 4) {
        stop(error_code::CorruptData, "RAR 5.0 block header: a four-byte size field");
        return false;
    }
    std::array<u8, 3> size{};
    for (size_t i = 0; i < size_bytes; ++i) size[i] = header_[2 + i];
    if ((check_seed ^ flags ^ size[0] ^ size[1] ^ size[2]) != header_[1]) {
        stop(error_code::CorruptData, "RAR 5.0 block header: check byte mismatch");
        return false;
    }
    body_size_ = size_t{size[0]} | size_t{size[1]} << 8 | size_t{size[2]} << 16;
    const bool tables = (flags & has_tables) != 0;
    if (body_size_ == 0 && tables) {
        stop(error_code::CorruptData, "RAR 5.0 block of size 0 cannot hold its code tables");
        return false;
    }
    // A file's first block sends tables unless a solid sequence has some in force (§4),
    // also when it is empty.
    if (!tables && !have_tables_) {
        stop(error_code::CorruptData, "RAR 5.0 data: no code tables in force");
        return false;
    }
    body_bits_ = body_size_ ? u64{body_size_ - 1} * 8 + (flags & trailing_bits) + 1 : 0;
    body_bit_ = 0;
    tables_pending_ = tables;
    last_block_ = (flags & final_block) != 0;
    body_buffered_ = false;
    body_from_ = 0;
    body_.clear();
    return true;
}

// Decoding paused inside a body that is in the input: its rest is kept for the next call.
void rar5_decompressor::keep_body_rest(detail::decode_cursor& io) {
    const size_t from = body_bit_ / 8;
    body_.assign(io.in + from, io.in + body_size_);
    io.in += body_size_;
    body_from_ = from;
    body_buffered_ = true;
}

void rar5_decompressor::leave_body(detail::decode_cursor& io, bool in_place) {
    if (in_place) io.in += body_size_;
    body_.clear();
    body_buffered_ = false;
    phase_ = phase::header;
    if (last_block_) end_of_data();
}

// Code tables (§4): the length list through the pre-code, then the four codes, which
// replace the codes in force only when the whole list is read within the body and builds.
bool rar5_decompressor::load_code_tables(body_bits& bits, u64 limit) {
    lists_.begin(rar_codes::v5::list_size(distance_slots_));
    const byte* unused = nullptr;
    const auto list = lists_.read(bits, unused, unused);
    // Bits past the body's valid bits, or past the end of input, decided the outcome.
    const bool past = bits.position() > limit;
    if (past && body_truncated_) {
        const error e = data_ends_early();
        stop(e.code(), std::string(e.message()));
        return false;
    }
    if (!list) {
        stop(list.error().code(), std::string(list.error().message()));
        return false;
    }
    if (!*list) {
        // This reader never runs out of bits, so a list always completes or fails.
        stop(error_code::CorruptData, "RAR 5.0 data: code tables incomplete");
        return false;
    }
    if (past) {
        stop(error_code::CorruptData, "RAR 5.0 data: code tables run past the end of their block");
        return false;
    }
    if (auto built = rar_codes::build(codes_, lists_.lengths(), distance_slots_); !built) {
        stop(built.error().code(), std::string(built.error().message()));
        return false;
    }
    have_tables_ = true;
    return true;
}

// The ring holds the history and the bytes not yet output; an item may start at a stream
// position below room_end_. While it is smaller than the sequence may need it grows
// instead of wrapping, so until then a stream position is its own index: an item must end
// before the ring's last index, or the head would wrap to 0 just before the ring grows.
// Near the limit of bytes past the unpacked size, items are checked one by one.
void rar5_decompressor::update_room() {
    if (filters_wait_for_output()) {
        room_end_ = 0;
        return;
    }
    u64 end = 0;
    if (ring_.size() < ring_limit_) {
        end = ring_.size() > longest_item ? ring_.size() - longest_item : 0;
    } else {
        end = out_pos_ + ring_.size() - longest_item + 1;
    }
    const u64 past = past_limit_ >= longest_item ? past_limit_ - longest_item + 1 : 0;
    room_end_ = std::min(end, past);
}

// Whether an item may start at pos_, growing the history if it can (§2). It at least
// doubles, so a header that declares more than its data holds costs nothing; but it never
// passes the last stream position the file may decode, so that a large file's last step
// does not overshoot its size.
bool rar5_decompressor::grow_history() {
    if (filters_wait_for_output()) {
        update_room();
        return false;
    }
    if (ring_.size() < ring_limit_ && pos_ + longest_item >= ring_.size()) {
        const size_t wanted = std::max({first_history, ring_.size() * 2, static_cast<size_t>(pos_) + longest_item + 1});
        const u64 file_need = past_limit_ + longest_item + 1;
        // resize alone may allocate twice the old capacity on the final, smaller
        // step. Solid streams retain geometric growth across file boundaries.
        const auto need = static_cast<size_t>(std::min<u64>(wanted, solid_ ? ring_limit_ : std::min<u64>(ring_limit_, file_need)));
        ring_.reserve(need);
        ring_.resize(need);
    }
    update_room();
    if (ring_.size() < ring_limit_) return pos_ + longest_item < ring_.size();
    return pos_ + longest_item <= out_pos_ + ring_.size();
}

// A match whose distance the history cannot serve, or that wraps around the ring.
// Returns false after a stopping error.
bool rar5_decompressor::copy_match(u64 distance, u32 length) {
    u8* const ring = ring_.data();
    const size_t size = ring_.size();
    if (distance > pos_ - history_start_ || distance > reach_) {
        // Before the sequence's first byte or beyond R (common.md §7): the file fails, and
        // the match is `length` zero bytes in the history (§10).
        fail(error_code::InvalidMatchDistance,
             distance > pos_ - history_start_ ? "RAR 5.0 data: match distance before the available history"
                             : "RAR 5.0 data: match distance beyond the dictionary");
        for (u32 i = 0; i < length; ++i) {
            ring[head_] = 0;
            if (++head_ == size) head_ = 0;
        }
        pos_ += length;
        return true;
    }
    if (distance > history_cap) {
        stop(error_code::AllocationLimitExceeded, "RAR 5.0 history over 1 GiB");
        return false;
    }
    size_t from = head_ >= distance ? head_ - static_cast<size_t>(distance) : head_ + size - static_cast<size_t>(distance);
    for (u32 i = 0; i < length; ++i) {
        ring[head_] = ring[from];
        if (++head_ == size) head_ = 0;
        if (++from == size) from = 0;
    }
    pos_ += length;
    return true;
}

// A filter definition (§7.1). A refused one fails the file but decoding goes on (§7.2).
// Returns false after a stopping error.
bool rar5_decompressor::queue_filter(body_bits& bits, u64 limit) {
    auto number = [&] {
        const unsigned bytes = static_cast<unsigned>(bits.take(2)) + 1;
        u64 value = 0;
        for (unsigned i = 0; i < bytes; ++i) value |= bits.take(8) << (8 * i);
        return value;
    };
    const u64 offset = number();
    const u64 length = number();
    const auto type = static_cast<unsigned>(bits.take(3));
    unsigned channels = 1;
    if (type == 0) channels = static_cast<unsigned>(bits.take(5)) + 1;
    if (bits.position() > limit) {
        if (body_truncated_) {
            const error e = data_ends_early();
            stop(e.code(), std::string(e.message()));
        } else {
            stop(error_code::CorruptData, "RAR 5.0 data: a filter definition runs past the end of its block");
        }
        return false;
    }
    const u64 start = pos_ + offset;
    if (type > 3) {
        fail(error_code::UnsupportedCompression, "RAR 5.0 filter type " + std::to_string(type) + " is not supported");
    } else if (length == 0 || length > longest_filter_block) {
        fail(error_code::CorruptData,
             "RAR 5.0 filter block of " + std::to_string(length) + " bytes: not 1 byte to 4 MiB");
    } else if (length > reach_) {
        fail(error_code::CorruptData, "RAR 5.0 filter block longer than the dictionary");
    } else if (start < last_filter_end_) {
        fail(error_code::CorruptData, "RAR 5.0 filter block overlaps the block of the filter before it");
    } else if (filters_.size() >= most_pending_filters &&
               filters_[filters_.size() - most_pending_filters].end > pos_) {
        // Blocks end in the order of their filters, so the filters whose blocks are not yet
        // decoded are the last ones in the queue: here at least 8,192.
        fail(error_code::AllocationLimitExceeded, "RAR 5.0 filters: more than 8192 pending");
    } else if (!failure_) {
        filters_.push_back({start, start + length, static_cast<u8>(type), static_cast<u8>(channels)});
        last_filter_end_ = start + length;
        update_room();
    }
    return true;
}

// The queue holds 8,192 filters and the first one's block is decoded: decoding waits until
// the output takes it, so that filters decoded ahead of the output stay few (§7.2, §8).
bool rar5_decompressor::filters_wait_for_output() const {
    return filters_.size() >= most_pending_filters && filters_.front().end <= pos_;
}

// Symbols until the body's end (§5, §6), the end of the room in the history, or an error.
// The hot state lives in locals: a byte stored into the ring could alias any member.
rar5_decompressor::run_end rar5_decompressor::decode_run(body_bits& reader, u64 limit) {
    update_room();
    body_bits bits = reader;
    u8* ring = ring_.data();
    size_t size = ring_.size();
    size_t head = head_;
    u64 pos = pos_;
    u64 room_end = room_end_;
    std::array<u64, 4> history = history_;
    u32 previous_length = previous_length_;
    // Distances the history serves; the others take the slow path, which refuses them.
    const u64 max_distance = std::min(reach_, history_cap);
    const byte* unused = nullptr;
    // An item that starts before check_from cannot end past `limit`: it reads at most
    // longest_item_bits, and the reader's position is at most 8 bits a byte before `next`.
    const byte* const check_from =
        limit > longest_item_bits ? bits.base + (limit - longest_item_bits) / 8 : bits.base;

    auto save = [&] {
        reader = bits;
        head_ = head;
        pos_ = pos;
        history_ = history;
        previous_length_ = previous_length;
    };
    auto load = [&] {
        ring = ring_.data();
        size = ring_.size();
        head = head_;
        pos = pos_;
        room_end = room_end_;
    };
    // An item that would end past the body's valid bits, or past the input at its end.
    auto overrun = [&] {
        save();
        if (body_truncated_) {
            const error e = data_ends_early();
            stop(e.code(), std::string(e.message()));
        } else {
            stop(error_code::CorruptData, "RAR 5.0 data: a symbol runs past the end of its block");
        }
        return run_end::failed;
    };
    // The next bits begin no code of the set (common.md §3), or the input ended in them.
    auto no_code = [&] {
        if (body_truncated_ && bits.position() + rar_codes::longest_code > limit) return overrun();
        save();
        const error e = rar_codes::undefined_code(codec);
        stop(e.code(), std::string(e.message()));
        return run_end::failed;
    };

    for (;;) {
        const bool near_end = bits.next >= check_from;
        if (near_end && bits.position() >= limit) {
            // At the end of the input, the body promised more bits than there are.
            if (body_truncated_) return overrun();
            save();
            return run_end::block_end;
        }
        bool exact = false;
        if (pos >= room_end) {
            save();
            if (!grow_history()) return run_end::no_room;
            load();
            exact = pos + longest_item > past_limit_;
        }

        unsigned symbol = 0;
        if (codes_.main.decode(bits, unused, unused, symbol) != rar_codes::lookup::symbol) return no_code();

        if (symbol < 256) {
            if (near_end && bits.position() > limit) return overrun();
            if (exact && pos >= past_limit_) break;
            ring[head] = static_cast<u8>(symbol);
            if (++head == size) head = 0;
            ++pos;
            continue;
        }

        u64 distance = 0;
        u32 length = 0;
        if (symbol >= 262) {
            // A new match (§6.2).
            length = slot_length(symbol - 262, bits);
            unsigned slot = 0;
            if (codes_.distance.decode(bits, unused, unused, slot) != rar_codes::lookup::symbol) return no_code();
            if (slot < 4) {
                distance = slot + 1;
            } else {
                const unsigned extra = slot / 2 - 1;
                distance = 1 + (u64{2 + (slot & 1)} << extra);
                if (extra < 4) {
                    distance += bits.take(extra);
                } else {
                    if (extra > 4) distance += bits.take(extra - 4) << 4;
                    unsigned low = 0;
                    if (codes_.alignment.decode(bits, unused, unused, low) != rar_codes::lookup::symbol) {
                        return no_code();
                    }
                    distance += low;
                }
            }
            if (distance > 0x100) ++length;
            if (distance > 0x2000) ++length;
            if (distance > 0x40000) ++length;
            if (near_end && bits.position() > limit) return overrun();
            if (exact && pos + length > past_limit_) break;
            rar_history::push_front(history, distance);
        } else if (symbol >= 258) {
            // A history match (§6.3): Hk moves to the front.
            const unsigned k = symbol - 258;
            unsigned slot = 0;
            if (codes_.length.decode(bits, unused, unused, slot) != rar_codes::lookup::symbol) return no_code();
            length = slot_length(slot, bits);
            if (near_end && bits.position() > limit) return overrun();
            if (exact && pos + length > past_limit_) break;
            distance = history[k];
            rar_history::move_to_front(history, k);
        } else if (symbol == 257) {
            // The previous match again (§5).
            if (near_end && bits.position() > limit) return overrun();
            if (previous_length == 0) {
                save();
                fail(error_code::InvalidMatchDistance, "RAR 5.0 data: a repeat before any match");
                continue;
            }
            length = previous_length;
            if (exact && pos + length > past_limit_) break;
            distance = history[0];
        } else {
            // A filter definition (§7.1).
            save();
            if (!queue_filter(reader, limit)) return run_end::failed;
            bits = reader;
            room_end = room_end_;
            continue;
        }
        previous_length = length;

        // The copy (§6.4). Most matches neither wrap around the ring nor reach outside the
        // decoded bytes; the rest take the slow path.
        if (distance <= pos - history_start_ && distance <= max_distance && distance <= head && head + length <= size) {
            u8* to = ring + head;
            const u8* from = to - distance;
            if (distance >= length) {
                std::memcpy(to, from, length);
            } else if (distance >= 8) {
                u32 done = 0;
                for (; done + 8 <= length; done += 8) std::memcpy(to + done, from + done, 8);
                for (; done < length; ++done) to[done] = from[done];
            } else {
                for (u32 i = 0; i < length; ++i) to[i] = from[i];
            }
            head += length;
            if (head == size) head = 0;
            pos += length;
            continue;
        }
        save();
        if (!copy_match(distance, length)) return run_end::failed;
        load();
    }

    // Decoding this item would pass the bytes allowed past the unpacked size (§9).
    save();
    if (size_unknown_) {
        stop(error_code::AllocationLimitExceeded, "RAR 5.0 file of unknown size exceeds " + std::to_string(file_size_) + " bytes");
    } else {
        // Unlike the errors of stop(), this one comes only after the output is complete.
        stopped_ = rar5_error(error_code::CorruptData, "data: more than 65,536 bytes decoded past the unpacked size");
        phase_ = phase::ended;
    }
    return run_end::failed;
}

// Output (§7.2, §8): bytes in stream order, a filter's block replaced by its filtered bytes
// once the whole block is decoded, nothing past the unpacked size.
void rar5_decompressor::flush(detail::decode_cursor& io) {
    if (failure_) {
        // A failed file outputs nothing more.
        out_pos_ = pos_;
        filters_.clear();
        filtered_.clear();
        filtered_at_ = 0;
        return;
    }
    const u64 end = file_end();
    for (;;) {
        if (filtered_at_ < filtered_.size()) {
            const size_t n = std::min(filtered_.size() - filtered_at_, static_cast<size_t>(io.out_end - io.out));
            std::memcpy(io.out, filtered_.data() + filtered_at_, n);
            io.out += n;
            filtered_at_ += n;
            if (filtered_at_ < filtered_.size()) return;
            filtered_.clear();
            filtered_at_ = 0;
        }
        const u64 stop_at = filters_.empty() ? pos_ : std::min(pos_, filters_.front().start);
        if (out_pos_ < stop_at && out_pos_ < end) {
            const u64 until = std::min(stop_at, end);
            const auto n = static_cast<size_t>(std::min<u64>(until - out_pos_, static_cast<u64>(io.out_end - io.out)));
            copy_out(out_pos_, n, io.out);
            io.out += n;
            out_pos_ += n;
            if (out_pos_ < until) return;
        }
        // Bytes past the unpacked size are decoded but not output (§9).
        if (out_pos_ >= end && out_pos_ < stop_at) out_pos_ = stop_at;
        if (filters_.empty() || out_pos_ < filters_.front().start) return;
        const pending_filter filter = filters_.front();
        if (filter.start >= end) {
            filters_.pop_front();
            continue;
        }
        if (pos_ < filter.end) return;
        filters_.pop_front();
        filter_block_out(filter);
        out_pos_ = filter.end;
    }
}

void rar5_decompressor::copy_out(u64 from, size_t n, u8* out) const {
    if (n == 0) return;
    const auto back = pos_ - from;
    const size_t at = head_ >= back ? head_ - back : head_ + ring_.size() - back;
    const size_t first = std::min(n, ring_.size() - at);
    std::memcpy(out, ring_.data() + at, first);
    std::memcpy(out + first, ring_.data(), n - first);
}

// Filters the decoded block of `filter` into filtered_, cut at the unpacked size (§7).
void rar5_decompressor::filter_block_out(const pending_filter& filter) {
    const auto n = filter.end - filter.start;
    scratch_.resize(n);
    copy_out(filter.start, n, scratch_.data());
    const u64 file_offset = filter.start - file_start_;
    switch (filter.type) {
        case 0:
            filtered_.resize(n);
            rar5::delta_decode(scratch_, filtered_, filter.channels);
            break;
        case 1:
        case 2:
            rar5::x86_decode(scratch_, file_offset, filter.type == 2);
            std::swap(filtered_, scratch_);
            break;
        default:
            rar5::arm_decode(scratch_, file_offset);
            std::swap(filtered_, scratch_);
            break;
    }
    filtered_.resize(static_cast<size_t>(std::min<u64>(n, file_end() - filter.start)));
    filtered_at_ = 0;
}

} // namespace crate
