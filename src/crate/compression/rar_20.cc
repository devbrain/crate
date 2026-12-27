// RAR 2.0 decoding, written from the clean-room specification rar20.md (section numbers
// below are that document's) and common.md.

#include <crate/compression/rar_20.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/decode_cursor.hh>

#include <algorithm>
#include <cstdlib>
#include <string>
#include <utility>

namespace crate {

namespace {

constexpr std::string_view codec = rar_codes::v20_lists::codec;

// A distance no match has set yet (section 2). It counts as above every length threshold
// (section 4.4) and is never a valid distance (section 10).
constexpr u32 unset_distance = 0xFFFFFFFF;

// The main code's symbols (section 4).
constexpr unsigned repeat_last = 256;
constexpr unsigned first_history = 257;
constexpr unsigned first_short = 261;
constexpr unsigned lz_table_change = 269;
constexpr unsigned first_long = 270;
// The channel code's table-change symbol (section 6).
constexpr unsigned audio_table_change = 256;

// A slot of section 4: a base and the number of extra bits after it.
struct slot {
    u32 base;
    u8 extra;
};

// Length slots (section 4.1).
constexpr std::array<slot, 28> length_slots{{
    {0, 0},   {1, 0},   {2, 0},   {3, 0},   {4, 0},   {5, 0},   {6, 0},   {7, 0},   {8, 1},   {10, 1},
    {12, 1},  {14, 1},  {16, 2},  {20, 2},  {24, 2},  {28, 2},  {32, 3},  {40, 3},  {48, 3},  {56, 3},
    {64, 4},  {80, 4},  {96, 4},  {112, 4}, {128, 5}, {160, 5}, {192, 5}, {224, 5},
}};

// Distance slots (section 4.2): the distance is base + extra + 1.
constexpr std::array<slot, 48> distance_slots{{
    {0, 0},       {1, 0},       {2, 0},       {3, 0},       {4, 1},       {6, 1},       {8, 2},
    {12, 2},      {16, 3},      {24, 3},      {32, 4},      {48, 4},      {64, 5},      {96, 5},
    {128, 6},     {192, 6},     {256, 7},     {384, 7},     {512, 8},     {768, 8},     {1024, 9},
    {1536, 9},    {2048, 10},   {3072, 10},   {4096, 11},   {6144, 11},   {8192, 12},   {12288, 12},
    {16384, 13},  {24576, 13},  {32768, 14},  {49152, 14},  {65536, 15},  {98304, 15},  {131072, 16},
    {196608, 16}, {262144, 16}, {327680, 16}, {393216, 16}, {458752, 16}, {524288, 16}, {589824, 16},
    {655360, 16}, {720896, 16}, {786432, 16}, {851968, 16}, {917504, 16}, {983040, 16},
}};

// Short-match distances for symbols 261 to 268 (section 4.3).
constexpr std::array<slot, 8> short_slots{{
    {0, 2}, {4, 2}, {8, 3}, {16, 4}, {32, 5}, {64, 6}, {128, 6}, {192, 6},
}};

// Each slot ends where the next begins, up to the largest values of sections 4.1 and 4.2.
constexpr bool slots_follow(const auto& slots) {
    for (size_t i = 0; i + 1 < slots.size(); ++i) {
        if (slots[i].base + (u32{1} << slots[i].extra) != slots[i + 1].base) return false;
    }
    return true;
}
static_assert(slots_follow(length_slots) && length_slots.back().base + 31 == 255);
static_assert(slots_follow(distance_slots));
static_assert(distance_slots.back().base + 0xFFFF + 1 == rar_20_decompressor::largest_window);
static_assert(slots_follow(short_slots) && short_slots.back().base + 64 == 256);

// The 1 to 3 bytes that a match of a remembered distance gets beyond its coded length, by
// how far back it reaches (section 4.4). An unset distance passes every threshold.
u32 history_bonus(u32 distance) {
    return u32{distance >= 257} + u32{distance >= 8192} + u32{distance >= 262144};
}

// The window for a declared dictionary (section 5).
size_t window_for(u64 dictionary) {
    return static_cast<size_t>(std::clamp<u64>(dictionary, rar_20_decompressor::smallest_window,
                                               rar_20_decompressor::largest_window));
}

} // namespace

rar_20_decompressor::rar_20_decompressor() : window_(largest_window) {
    init_state();
    start_member();
}

void rar_20_decompressor::reset() {
    init_state();
    start_member();
    member_size_ = 0;
    dictionary_ = largest_window;
    clear_expected_output_size();
}

// The state a non-solid member starts with (section 9).
void rar_20_decompressor::init_state() {
    window_.reset();
    window_limit_ = smallest_window;
    reachable_from_ = 0;
    codes_.main.clear();
    codes_.distance.clear();
    codes_.length.clear();
    for (auto& code : codes_.channel) code.clear();
    lists_.forget_previous();
    tables_read_ = false;
    audio_ = false;
    channels_ = 1;
    current_channel_ = 0;
    channel_states_ = {};
    cross_delta_ = 0;
    history_.fill(unset_distance);
    last_length_ = 0;
    last_distance_ = unset_distance;
}

// What every member resets, solid or not: the bit stream starts at the member's own data
// (section 9).
void rar_20_decompressor::start_member() {
    bits_ = {};
    phase_ = phase::start;
    pending_length_ = 0;
    pending_distance_ = 0;
    produced_ = 0;
    refused_ = false;
    failure_.reset();
    header_error_.reset();
}

void rar_20_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    // A member refused by its size is not decoded (section 10.1).
    if (!detail::check_member_size(size)) {
        refused_ = true;
        skip_refused_member();
        return;
    }
    if (!solid_) init_state();
    start_member();
    member_size_ = size;
    // In a solid group the largest dictionary declared so far counts.
    window_limit_ = std::max(window_limit_, window_for(dictionary_));
}

void rar_20_decompressor::skip_refused_member() {
    reachable_from_ = window_.written();
}

void rar_20_decompressor::fail(error_code code, std::string message) {
    if (!failure_) failure_.emplace(code, std::move(message));
}

void rar_20_decompressor::fail(const error& e) {
    if (!failure_) failure_ = e;
}

result_t<stream_result> rar_20_decompressor::decompress_some(byte_span input, mutable_byte_span output,
                                                             bool input_finished) {
    const auto bounded = bounded_output(output);
    if (!bounded) return make_unexpected(bounded.error());
    if (refused_) {
        auto status = detail::check_member_size(expected_output_size());
        return make_unexpected(status.error());
    }
    detail::decode_cursor io(input, *bounded);
    bits_.final = input_finished;
    for (;;) {
        if (pending_length_ && !copy_pending(io)) return finish(io, decode_status::needs_more_output);
        switch (phase_) {
            case phase::ended:
                return finish(io, decode_status::done);
            case phase::start:
                // A non-solid member, and the first member of a solid group to be read,
                // start with a table header (section 9).
                if (!tables_read_) {
                    begin_header(header_origin::first);
                } else {
                    phase_ = produced_ >= member_size_ ? phase::trailing : phase::symbols;
                }
                continue;
            case phase::header:
                if (!read_header(io)) return finish(io, decode_status::needs_more_input);
                continue;
            case phase::trailing:
                if (!trailing_look(io)) return finish(io, decode_status::needs_more_input);
                continue;
            case phase::symbols:
                break;
        }
        // The item that brings the output to the member's size ends it (section 8).
        if (produced_ >= member_size_) {
            phase_ = phase::trailing;
            continue;
        }
        // A failed member goes on while the next unread bit lies in its data or in the
        // byte after it (section 10.1, rule 2).
        if (bits_.past_end >= 8) {
            phase_ = phase::ended;
            continue;
        }
        // A failed member writes nothing more, so it needs no room.
        if (!failure_ && io.out == io.out_end) return finish(io, decode_status::needs_more_output);
        bits_.fill(io.in, io.in_end);
        const unsigned need = audio_ ? max_audio_item_bits : max_lz_item_bits;
        if (bits_.held < need && !input_finished) return finish(io, decode_status::needs_more_input);
        if (audio_) {
            audio_item(io);
        } else {
            lz_item(io);
        }
    }
}

// A failed member's first error comes when the member ends; a call that returns it
// reports no output.
result_t<stream_result> rar_20_decompressor::finish(detail::decode_cursor& io, decode_status status) {
    const size_t written = io.bytes_written();
    advance_output(written);
    if (failure_ && status == decode_status::done) return make_unexpected(*failure_);
    note_output(written, member_size_);
    return stream_result{io.bytes_read(), written, status};
}

// Reading bits past the end of the data before the member is complete is an error
// (common.md section 1). The item goes on with those bits as 0 (section 10.1, rule 2).
inline void rar_20_decompressor::check_input_end() {
    if (bits_.past_end) fail(error_code::InputBufferUnderflow, std::string(codec) + " data ends early");
}

// A bit string that begins no code, or a code no table header has set: the member ends at
// once (section 10.1, rule 4).
void rar_20_decompressor::undefined_code() {
    // Fields of the item read past the end come first.
    check_input_end();
    fail(rar_codes::undefined_code(codec));
    phase_ = phase::ended;
}

// Table headers (section 3). The fields before the lengths are read together; the
// lengths through the prefix-code layer, which resumes wherever the input runs out.
void rar_20_decompressor::begin_header(header_origin origin) {
    // A header whose first bit lies more than one byte past the end has no effect at all
    // (section 10.1, rule 3), and the member ends.
    if (bits_.past_end >= 8) {
        phase_ = phase::ended;
        return;
    }
    header_origin_ = origin;
    header_step_ = header_step::fields;
    header_error_.reset();
    phase_ = phase::header;
}

bool rar_20_decompressor::read_header(detail::decode_cursor& io) {
    if (header_step_ == header_step::fields) {
        // The audio flag, the keep flag and, in audio mode, the channel field: at most 4
        // bits. Past the end at final input they read as 0.
        u32 fields = 0;
        if (!bits_.peek(io.in, io.in_end, 4, fields)) return false;
        header_audio_ = (fields >> 3) & 1;
        const bool keep = (fields >> 2) & 1;
        if (header_audio_) {
            header_channels_ = (fields & 3) + 1;
            bits_.discard(4);
        } else {
            bits_.discard(2);
        }
        // A keep flag of 0 zeroes the previous lengths, also for a header that fails later
        // (section 10.1, rule 3).
        if (!keep) lists_.forget_previous();
        lists_.begin(header_audio_ ? rar_codes::v20::audio_list_size(header_channels_)
                                   : rar_codes::v20::lz_list_size);
        header_step_ = header_step::lengths;
    }
    if (header_step_ == header_step::lengths) {
        const auto done = lists_.read(bits_, io.in, io.in_end);
        if (!done) {
            // An outcome reached after reading past the end is the end's error.
            if (bits_.past_end) {
                header_failed(error{error_code::InputBufferUnderflow, std::string(codec) + " data ends early"});
                return true;
            }
            // The look that may follow a header with a copy code at position 0 starts after
            // that code's two count bits (section 10.1, rule 3).
            if (done.error().message() == rar_codes::repeat_at_start(codec).message()) {
                header_error_ = done.error();
                header_step_ = header_step::repeat_count;
            } else {
                header_failed(done.error());
                return true;
            }
        } else if (!*done) {
            return false;
        } else if (bits_.past_end) {
            header_failed(error{error_code::InputBufferUnderflow, std::string(codec) + " data ends early"});
            return true;
        } else {
            const auto built = header_audio_ ? rar_codes::build_audio(codes_, lists_.lengths(), header_channels_)
                                             : rar_codes::build_lz(codes_, lists_.lengths());
            if (!built) {
                header_failed(built.error());
            } else {
                header_done();
            }
            return true;
        }
    }
    u32 count = 0;
    if (!bits_.read(io.in, io.in_end, 2, count)) return false;
    header_failed(*header_error_);
    return true;
}

// A header that fails changes only the mode and the channel count (the zeroing of a keep
// flag of 0 has been done); the codes in force and the previous lengths stay (section
// 10.1, rule 3).
void rar_20_decompressor::header_failed(const error& e) {
    audio_ = header_audio_;
    if (header_audio_) {
        channels_ = header_channels_;
        if (current_channel_ >= channels_) current_channel_ = 0;
    }
    // A trailing header's error, and any error once the output is complete, is not the
    // member's: its CRC decides (section 8, common.md section 5).
    if (header_origin_ != header_origin::trailing && produced_ < member_size_) fail(e);
    // The member ends, at once for a header at its start or after its output, otherwise
    // after one more look for a trailing header.
    phase_ = header_origin_ == header_origin::inside ? phase::trailing : phase::ended;
}

// A complete header takes effect as a whole (section 3).
void rar_20_decompressor::header_done() {
    lists_.keep();
    audio_ = header_audio_;
    if (header_audio_) {
        channels_ = header_channels_;
        if (current_channel_ >= channels_) current_channel_ = 0;
    }
    tables_read_ = true;
    if (header_origin_ == header_origin::trailing) {
        phase_ = phase::ended;
    } else {
        phase_ = produced_ >= member_size_ ? phase::trailing : phase::symbols;
    }
}

// After the output (section 8): with 5 or more bytes of packed data left, counting the byte
// that holds the next unread bit, one symbol of the code in force; a table-change symbol
// brings the table header after it into force for the next solid member.
bool rar_20_decompressor::trailing_look(detail::decode_cursor& io) {
    phase_ = phase::ended;
    if (bits_.past_end) return true;
    bits_.fill(io.in, io.in_end);
    const size_t left = (bits_.held + 7) / 8 + static_cast<size_t>(io.in_end - io.in);
    if (left < 5) {
        if (bits_.final) return true;
        phase_ = phase::trailing;
        return false;
    }
    // At least 33 bits are buffered, enough for any code. Another symbol, or bits that
    // begin no code, end the member with no effect.
    unsigned symbol = 0;
    const auto found = audio_ ? codes_.channel[current_channel_].decode(bits_, io.in, io.in_end, symbol)
                              : codes_.main.decode(bits_, io.in, io.in_end, symbol);
    if (found != rar_codes::lookup::symbol) return true;
    if (symbol == (audio_ ? audio_table_change : lz_table_change)) begin_header(header_origin::trailing);
    return true;
}

// One item of LZ mode (section 4), with its fields in the order of section 4.6.
inline void rar_20_decompressor::lz_item(detail::decode_cursor& io) {
    unsigned symbol = 0;
    if (codes_.main.decode(bits_, io.in, io.in_end, symbol) != rar_codes::lookup::symbol) return undefined_code();
    if (symbol < repeat_last) {
        check_input_end();
        put_byte(io, static_cast<u8>(symbol));
        return;
    }
    if (symbol == repeat_last) {
        check_input_end();
        const u32 length = last_length_;
        const u32 distance = last_distance_;
        record(length, distance);
        copy_match(io, length, distance);
        return;
    }
    if (symbol < first_short) {
        const u32 distance = history_[symbol - first_history];
        unsigned slot_index = 0;
        if (codes_.length.decode(bits_, io.in, io.in_end, slot_index) != rar_codes::lookup::symbol) {
            return undefined_code();
        }
        const slot& s = length_slots[slot_index];
        const u32 length = s.base + bits_.take(s.extra) + 2 + history_bonus(distance);
        check_input_end();
        record(length, distance);
        copy_match(io, length, distance);
        return;
    }
    if (symbol < lz_table_change) {
        const slot& s = short_slots[symbol - first_short];
        const u32 distance = s.base + bits_.take(s.extra) + 1;
        check_input_end();
        record(2, distance);
        copy_match(io, 2, distance);
        return;
    }
    if (symbol == lz_table_change) {
        check_input_end();
        begin_header(header_origin::inside);
        return;
    }
    const slot& ls = length_slots[symbol - first_long];
    u32 length = ls.base + bits_.take(ls.extra) + 3;
    unsigned slot_index = 0;
    if (codes_.distance.decode(bits_, io.in, io.in_end, slot_index) != rar_codes::lookup::symbol) {
        return undefined_code();
    }
    const slot& ds = distance_slots[slot_index];
    const u32 distance = ds.base + bits_.take(ds.extra) + 1;
    length += u32{distance >= 8192} + u32{distance >= 262144};
    check_input_end();
    record(length, distance);
    copy_match(io, length, distance);
}

// One item of audio mode (section 6): a byte of the current channel, or a table header.
inline void rar_20_decompressor::audio_item(detail::decode_cursor& io) {
    unsigned symbol = 0;
    if (codes_.channel[current_channel_].decode(bits_, io.in, io.in_end, symbol) != rar_codes::lookup::symbol) {
        return undefined_code();
    }
    check_input_end();
    if (symbol == audio_table_change) {
        begin_header(header_origin::inside);
        return;
    }
    put_byte(io, predict(symbol));
}

// The byte that symbol S gives in the current channel, and the channel's new state
// (section 6.2). The current channel then advances.
inline u8 rar_20_decompressor::predict(unsigned symbol) {
    channel_state& c = channel_states_[current_channel_];
    const auto& d = c.deltas;
    const std::array<int, 5> terms{d[0], d[0] - d[1], d[1] - d[2], d[2] - d[3], cross_delta_};
    int sum = 8 * c.previous;
    for (size_t k = 0; k < terms.size(); ++k) sum += c.weights[k] * terms[k];
    // The division by 8 rounds toward minus infinity: an arithmetic shift.
    const int prediction = (sum >> 3) & 0xFF;
    const auto value = static_cast<u8>(prediction - static_cast<int>(symbol));

    const int error = 8 * static_cast<i8>(static_cast<u8>(symbol));
    c.errors[0] += static_cast<u32>(std::abs(error));
    for (size_t k = 0; k < terms.size(); ++k) {
        c.errors[2 * k + 1] += static_cast<u32>(std::abs(error - terms[k]));
        c.errors[2 * k + 2] += static_cast<u32>(std::abs(error + terms[k]));
    }

    const int delta = static_cast<i8>(static_cast<u8>(value - c.previous));
    c.deltas = {delta, d[0], d[1], d[2]};
    cross_delta_ = delta;
    c.previous = value;

    // Every 32 bytes the smallest error sum, the lowest index among equal ones, moves one
    // weight a step: e(2k-1) down and e(2k) up, within -17 to 16; e0 moves none.
    if (++c.count % 32 == 0) {
        const auto smallest = static_cast<size_t>(std::min_element(c.errors.begin(), c.errors.end()) - c.errors.begin());
        if (smallest > 0) {
            int& weight = c.weights[(smallest - 1) / 2];
            if (smallest % 2 == 1) {
                if (weight > -17) --weight;
            } else if (weight < 16) {
                ++weight;
            }
        }
        c.errors.fill(0);
    }
    if (++current_channel_ >= channels_) current_channel_ = 0;
    return value;
}

// Every match becomes the last match and pushes its distance into the history, even one
// whose distance came from the history (section 4.5).
inline void rar_20_decompressor::record(u32 length, u32 distance) {
    history_ = {distance, history_[0], history_[1], history_[2]};
    last_length_ = length;
    last_distance_ = distance;
}

inline void rar_20_decompressor::put_byte(detail::decode_cursor& io, u8 value) {
    window_.put(value);
    if (!failure_) *io.out++ = value;
    ++produced_;
}

inline void rar_20_decompressor::copy_match(detail::decode_cursor& io, u32 length, u32 distance) {
    // A match may reach only bytes this solid group has decoded, none from before a refused
    // member, and no further than the window (section 5, common.md section 7). Its bytes
    // are zeros in a failed member (section 10.1, rule 1).
    const size_t reachable = window_.written() - reachable_from_;
    if (distance > reachable || distance > window_limit_) {
        if (distance == unset_distance) {
            fail(error_code::InvalidMatchDistance,
                 std::string(codec) + " data: a match uses a distance that no match has set");
        } else if (distance > window_limit_) {
            fail(error_code::InvalidMatchDistance, std::string(codec) + " data: match distance " +
                                                       std::to_string(distance) + " is beyond the " +
                                                       std::to_string(window_limit_) + "-byte window");
        } else if (reachable_from_ != 0) {
            fail(error_code::InvalidMatchDistance, std::string(codec) + " data: match distance " +
                                                       std::to_string(distance) + " reaches before a refused member (" +
                                                       std::to_string(reachable) + " bytes decoded after it)");
        } else {
            fail(error_code::InvalidMatchDistance, std::string(codec) + " data: match distance " +
                                                       std::to_string(distance) + " reaches before the first byte (" +
                                                       std::to_string(reachable) + " bytes decoded)");
        }
        for (u32 i = 0; i < length; ++i) window_.put(0);
        produced_ += length;
        return;
    }
    if (failure_) {
        for (u32 i = 0; i < length; ++i) window_.put(window_.back(distance));
        produced_ += length;
        return;
    }
    pending_length_ = length;
    pending_distance_ = distance;
    copy_pending(io);
}

// Copies what the output takes of the match in progress. Bytes past the member's size are
// not output but stay in the window, where a solid member after it finds them (section 8).
inline bool rar_20_decompressor::copy_pending(detail::decode_cursor& io) {
    const size_t before = io.bytes_written();
    window_.copy(io, pending_distance_, pending_length_);
    produced_ += io.bytes_written() - before;
    if (pending_length_ && produced_ >= member_size_) {
        for (; pending_length_; --pending_length_) window_.put(window_.back(pending_distance_));
    }
    return pending_length_ == 0;
}

}  // namespace crate
