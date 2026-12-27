// RAR 1.5 decoding, written from the clean-room specification rar15.md (section numbers
// below are that document's) and common.md.

#include <crate/compression/rar_15.hh>
#include <crate/compression/rar_common.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/decode_cursor.hh>

#include <algorithm>
#include <bit>
#include <string>
#include <utility>

namespace crate {

namespace {

// A distance no match has set yet (§4). It counts as above every threshold (§9) and is
// never a valid distance.
constexpr u32 unset_distance = 0xFFFFFFFF;

constexpr u32 initial_literal_average = 13568;
constexpr u32 near_far_threshold = 8193;
constexpr u32 far_far_threshold = 32512;

// "Add a and decay by k" (§1).
void add_and_decay(u32& average, u32 amount, u32 k) {
    const u32 sum = average + amount;
    average = sum - sum / k;
}

// The fixed prefix codes of §2, each given by how many symbols have each length, the
// symbols in order of length. A table looked up by the next 12 bits gives the symbol in
// the high bits of an entry and its code length in the low 4.
struct length_group {
    unsigned length;
    unsigned symbols;
};

template<size_t N>
constexpr std::array<u16, 4096> make_code(const std::array<length_group, N>& groups) {
    std::array<u16, 4096> table{};
    unsigned code = 0;
    unsigned length = 0;
    unsigned symbol = 0;
    unsigned filled = 0;
    for (const auto& group : groups) {
        // Canonical codes: each length starts at twice the code after the last shorter one.
        code <<= group.length - length;
        length = group.length;
        for (unsigned i = 0; i < group.symbols; ++i, ++code, ++symbol) {
            const unsigned shift = 12 - length;
            for (unsigned k = code << shift; k < (code + 1) << shift; ++k) {
                table[k] = static_cast<u16>(symbol << 4 | length);
                ++filled;
            }
        }
    }
    // Every code of §2 is complete: each 12-bit string starts with exactly one code.
    if (filled != 4096 || code << (12 - length) != 4096) throw "incomplete code";
    return table;
}

constexpr auto length_code_a = make_code(std::array<length_group, 10>{
    {{2, 2}, {3, 1}, {4, 2}, {5, 2}, {6, 4}, {7, 5}, {8, 4}, {9, 4}, {10, 8}, {12, 224}}});
constexpr auto length_code_b = make_code(std::array<length_group, 10>{
    {{3, 5}, {4, 2}, {5, 2}, {6, 4}, {7, 5}, {8, 4}, {9, 4}, {10, 8}, {11, 2}, {12, 220}}});
constexpr auto rank_code_0 = make_code(std::array<length_group, 5>{{{4, 8}, {5, 8}, {6, 8}, {7, 9}, {12, 224}}});
constexpr auto rank_code_1 =
    make_code(std::array<length_group, 7>{{{5, 4}, {6, 40}, {7, 16}, {8, 16}, {9, 4}, {11, 47}, {12, 130}}});
constexpr auto rank_code_2 = make_code(std::array<length_group, 6>{{{5, 2}, {6, 5}, {7, 46}, {8, 64}, {9, 116}, {10, 24}}});
constexpr auto rank_code_3 = make_code(std::array<length_group, 5>{{{6, 2}, {7, 14}, {8, 202}, {9, 33}, {10, 6}}});
constexpr auto rank_code_4 = make_code(std::array<length_group, 2>{{{8, 255}, {9, 2}}});

static_assert(length_code_a[0] == (0 << 4 | 2) && length_code_a[0x400] == (1 << 4 | 2));
static_assert(length_code_a[0x800] == (2 << 4 | 3) && length_code_a[0xA00] == (3 << 4 | 4));
static_assert(length_code_a[0xF20] == (32 << 4 | 12)); // 111100100000, the example of §2

// The rank code for a literal, by the literal average (§6).
const std::array<u16, 4096>& literal_code(u32 average) {
    if (average > 30207) return rank_code_4;
    if (average >= 24064) return rank_code_3;
    if (average >= 13824) return rank_code_2;
    if (average >= 3584) return rank_code_1;
    return rank_code_0;
}

// The rank code for a long match's distance rank, by the distance average (§7).
const std::array<u16, 4096>& distance_code(u32 average) {
    if (average > 10495) return rank_code_2;
    if (average >= 1792) return rank_code_1;
    return rank_code_0;
}

// The short-match index codes of §2.1, looked up by the next 8 bits: the index in the
// high bits of an entry and the code length in the low 4. One table for each of the two
// codes and each value of the variant bit.
struct short_code {
    unsigned bits;
    unsigned length;
};

constexpr std::array<u16, 256> make_short_table(const std::array<short_code, 15>& codes) {
    std::array<u16, 256> table{};
    unsigned filled = 0;
    for (unsigned index = 0; index < codes.size(); ++index) {
        auto [bits, length] = codes[index];
        if (length == 0) continue;
        const unsigned shift = 8 - length;
        for (unsigned k = bits << shift; k < (bits + 1) << shift; ++k) {
            table[k] = static_cast<u16>(index << 4 | length);
            ++filled;
        }
    }
    if (filled != 256) throw "incomplete short-match code";
    return table;
}

// Index 1 (table 1) or 3 (table 2) takes 101 with variant 0; with variant 1 it takes 1010
// and index 14 takes 1011.
constexpr std::array<short_code, 15> short_codes(bool second_table, bool variant) {
    std::array<short_code, 15> codes{{{0b0, 1}, {0b101, 3}, {0b1101, 4}, {0b1110, 4}, {0b11110, 5},
                                      {0b111110, 6}, {0b1111110, 7}, {0b11111110, 8}, {0b11111111, 8},
                                      {0b1100, 4}, {0b1000, 4}, {0b10010, 5}, {0b100110, 6}, {0b100111, 6},
                                      {0, 0}}};
    if (second_table) {
        codes[0] = {0b00, 2};
        codes[1] = {0b010, 3};
        codes[2] = {0b011, 3};
        codes[3] = {0b101, 3};
        codes[4] = {0b1101, 4};
        codes[5] = {0b1110, 4};
        codes[6] = {0b11110, 5};
        codes[7] = {0b111110, 6};
        codes[8] = {0b111111, 6};
    }
    if (variant) {
        codes[second_table ? 3 : 1] = {0b1010, 4};
        codes[14] = {0b1011, 4};
    }
    return codes;
}

// By [table][variant].
constexpr std::array<std::array<std::array<u16, 256>, 2>, 2> short_tables{{
    {{make_short_table(short_codes(false, false)), make_short_table(short_codes(false, true))}},
    {{make_short_table(short_codes(true, false)), make_short_table(short_codes(true, true))}},
}};

static_assert(short_tables[0][0][0x00] == (0 << 4 | 1) && short_tables[0][0][0xB0] == (1 << 4 | 3));
static_assert(short_tables[0][1][0xB0] == (14 << 4 | 4) && short_tables[1][1][0xA0] == (3 << 4 | 4));

constexpr std::array<u8, 256> identity_values() {
    std::array<u8, 256> values{};
    for (unsigned i = 0; i < 256; ++i) values[i] = static_cast<u8>(i);
    return values;
}

// The flag list starts with 0 in slot 0 and 256 - i in slot i (§3).
constexpr std::array<u8, 256> initial_flag_values() {
    std::array<u8, 256> values{};
    for (unsigned i = 1; i < 256; ++i) values[i] = static_cast<u8>(256 - i);
    return values;
}

} // namespace

// Counted lists (§3). The counts never increase from slot to slot, so the slots with one
// count are consecutive, and the lowest of them is where a used value moves.
void rar_15_decompressor::counted_list::init(const std::array<u8, 256>& values, bool banded, unsigned limit) {
    values_ = values;
    limit_ = limit;
    if (banded) {
        set_band_counts();
        return;
    }
    counts_.fill(0);
    slots_with_count_.fill(0);
    first_with_count_.fill(0);
    slots_with_count_[0] = 256;
}

// Slots 0-31 get count 7, 32-63 count 6, and so on down to 0 for slots 224-255.
void rar_15_decompressor::counted_list::set_band_counts() {
    slots_with_count_.fill(0);
    first_with_count_.fill(0);
    for (unsigned slot = 0; slot < 256; ++slot) counts_[slot] = static_cast<u8>(7 - slot / 32);
    for (unsigned band = 0; band < 8; ++band) {
        first_with_count_[7 - band] = static_cast<u8>(32 * band);
        slots_with_count_[7 - band] = 32;
    }
}

u8 rar_15_decompressor::counted_list::use(unsigned slot) {
    slot &= 0xFF;
    unsigned count = counts_[slot];
    if (count == limit_) {
        set_band_counts();
        count = counts_[slot];
    }
    // The value moves to the lowest slot of its count with one more use; the value there
    // takes its place. Counts below the limit stay at most 254, so count + 1 fits.
    const unsigned target = first_with_count_[count];
    const u8 used = values_[slot];
    values_[slot] = values_[target];
    values_[target] = used;
    counts_[target] = static_cast<u8>(count + 1);
    if (slots_with_count_[count + 1] == 0) first_with_count_[count + 1] = static_cast<u8>(target);
    ++slots_with_count_[count + 1];
    --slots_with_count_[count];
    // With no slot left at this count the entry is unused until a slot reaches it again.
    first_with_count_[count] = static_cast<u8>(target + 1);
    return used;
}

rar_15_decompressor::rar_15_decompressor() {
    init_state();
    start_member();
}

void rar_15_decompressor::reset() {
    init_state();
    start_member();
    member_size_ = 0;
    clear_expected_output_size();
}

// The initial state of a non-solid member (§3, §4).
void rar_15_decompressor::init_state() {
    window_.reset();
    reachable_from_ = 0;
    literals_.init(identity_values(), false, 161);
    distance_parts_.init(identity_values(), true, 255);
    flag_bytes_.init(initial_flag_values(), false, 255);
    short_distances_ = identity_values();
    literal_weight_ = 128;
    long_weight_ = 128;
    literal_streak_ = 0;
    literal_average_ = initial_literal_average;
    long_length_average_ = 0;
    distance_average_ = 0;
    near_tally_ = 0;
    far_threshold_ = near_far_threshold;
    short_length_average_ = 0;
    variant_ = 0;
    history_.fill(unset_distance);
    last_length_ = 0;
    last_distance_ = unset_distance;
}

// What every member resets, solid or not (§11): the flag byte, run mode and the repeat
// streak. The bit stream starts at the member's own data.
void rar_15_decompressor::start_member() {
    bits_ = {};
    flag_byte_ = 0;
    flag_bits_left_ = 0;
    run_mode_ = false;
    repeat_streak_ = 0;
    pending_length_ = 0;
    pending_distance_ = 0;
    produced_ = 0;
    refused_ = false;
    failure_.reset();
}

void rar_15_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    // A member refused by its size is not decoded (§12.1).
    if (!detail::check_member_size(size)) {
        refused_ = true;
        skip_refused_member();
        return;
    }
    if (!solid_) init_state();
    start_member();
    member_size_ = size;
}

void rar_15_decompressor::skip_refused_member() {
    reachable_from_ = window_.written();
}

void rar_15_decompressor::fail(error_code code, std::string message) {
    if (!failure_) failure_.emplace(code, std::move(message));
}

result_t<stream_result> rar_15_decompressor::decompress_some(byte_span input, mutable_byte_span output,
                                                             bool input_finished) {
    const auto bounded = bounded_output(output);
    if (!bounded) return make_unexpected(bounded.error());
    if (refused_) {
        auto status = detail::check_member_size(expected_output_size());
        return make_unexpected(status.error());
    }
    detail::decode_cursor io(input, *bounded);
    for (;;) {
        if (pending_length_ && !copy_pending(io)) return finish(io, decode_status::needs_more_output);
        // The item that brings the output to the member's size ends it (§11).
        if (produced_ >= member_size_) return finish(io, decode_status::done);
        // A failed member writes nothing more, so it needs no room.
        if (!failure_ && io.out == io.out_end) return finish(io, decode_status::needs_more_output);
        bits_.fill(io.in, io.in_end);
        if (bits_.held < max_item_bits && !input_finished) return finish(io, decode_status::needs_more_input);
        // A failed member goes on while the next unread bit lies in its data or in the
        // byte after it (§12.1, rule 3).
        if (bits_.past_end >= 8) return finish(io, decode_status::done);
        decode_item(io);
    }
}

// A failed member's first error comes when the member ends; a call that returns it
// reports no output.
result_t<stream_result> rar_15_decompressor::finish(detail::decode_cursor& io, decode_status status) {
    const size_t written = io.bytes_written();
    advance_output(written);
    if (failure_ && status == decode_status::done) return make_unexpected(*failure_);
    note_output(written, member_size_);
    return stream_result{io.bytes_read(), written, status};
}

// Reading bits past the end of the data before the member is complete is an error. The
// item goes on with those bits as 0 (§12, §12.1 rule 3).
void rar_15_decompressor::check_input_end() {
    if (bits_.past_end) fail(error_code::InputBufferUnderflow, "RAR 1.5 data ends early");
}

unsigned rar_15_decompressor::symbol(const std::array<u16, 4096>& code) {
    const u16 entry = code[bits_.peek(12)];
    bits_.skip(entry & 0xF);
    return entry >> 4;
}

// The next flag bit, after a new flag byte when the current one is used up (§5).
bool rar_15_decompressor::flag_bit() {
    if (flag_bits_left_ == 0) {
        const unsigned rank = symbol(rank_code_2);
        check_input_end();
        if (rank == 256) {
            // A failed member reads it as eight 0 flag bits (§12.1, rule 2).
            fail(error_code::CorruptData, "RAR 1.5 data: invalid flag byte");
            flag_byte_ = 0;
        } else {
            flag_byte_ = flag_bytes_.use(rank);
        }
        flag_bits_left_ = 8;
    }
    --flag_bits_left_;
    return (flag_byte_ >> flag_bits_left_) & 1;
}

// The item kind from one or two flag bits and the weights before the item (§5).
void rar_15_decompressor::decode_item(detail::decode_cursor& io) {
    if (run_mode_) {
        run_item(io);
        return;
    }
    const bool long_preferred = long_weight_ > literal_weight_;
    if (flag_bit()) {
        if (long_preferred) {
            long_match(io);
        } else {
            literal(io);
        }
    } else if (flag_bit()) {
        if (long_preferred) {
            literal(io);
        } else {
            long_match(io);
        }
    } else {
        short_match(io);
    }
}

namespace {

// After a literal the literal weight gains 16 and after a long match the long weight
// does; past 255 it drops to 144 and the other weight halves (§5).
void gain_weight(unsigned& gaining, unsigned& other) {
    gaining += 16;
    if (gaining > 255) {
        gaining = 144;
        other /= 2;
    }
}

} // namespace

// A literal in normal mode (§6).
void rar_15_decompressor::literal(detail::decode_cursor& io) {
    const bool long_streak = literal_streak_ >= 16;
    const unsigned rank = symbol(literal_code(literal_average_)) & 0xFF;
    const u8 value = literals_.use(rank);
    add_and_decay(literal_average_, rank, 256);
    gain_weight(literal_weight_, long_weight_);
    if (literal_streak_ < 16) ++literal_streak_;
    // Run mode starts after a long streak of literals once a flag byte is used up.
    if (long_streak && flag_bits_left_ == 0) run_mode_ = true;
    check_input_end();
    put_literal(io, value);
}

// An item in run mode (§8): a literal, the end of run mode or a run match.
void rar_15_decompressor::run_item(detail::decode_cursor& io) {
    const unsigned s = symbol(literal_code(literal_average_));
    if (s != 0) {
        const unsigned rank = s - 1;
        const u8 value = literals_.use(rank);
        add_and_decay(literal_average_, rank, 256);
        gain_weight(literal_weight_, long_weight_);
        check_input_end();
        put_literal(io, value);
        return;
    }
    if (bits_.read(1)) {
        run_mode_ = false;
        literal_streak_ = 0;
        check_input_end();
        return;
    }
    const u32 longer = bits_.read(1);
    const u32 high = symbol(rank_code_2);
    const u32 low = bits_.read(5);
    check_input_end();
    copy_match(io, 3 + longer, 32 * high + low);
}

// A long match (§7).
void rar_15_decompressor::long_match(detail::decode_cursor& io) {
    unsigned value = 0;
    if (long_length_average_ >= 122) {
        value = symbol(length_code_b);
    } else if (long_length_average_ >= 64) {
        value = symbol(length_code_a);
    } else {
        // k zero bits and a 1 give k; eight zero bits give the 8-bit number after them.
        const u32 next = bits_.peek(8);
        if (next == 0) {
            bits_.skip(8);
            value = bits_.read(8);
        } else {
            value = static_cast<unsigned>(std::countl_zero(static_cast<u8>(next)));
            bits_.skip(value + 1);
        }
    }
    const unsigned rank = symbol(distance_code(distance_average_));
    const u32 low = bits_.read(7);
    const u32 distance = 128 * u32{distance_parts_.use(rank)} + low;

    const u32 far = far_threshold_;
    u32 length = value + 3;
    if (distance >= far) ++length;
    if (distance <= 256) length += 8;

    // The thresholds come from the state before the match.
    const u32 long_length_average = long_length_average_;
    const u32 near_tally = near_tally_;
    const u32 literal_average = literal_average_;
    add_and_decay(long_length_average_, value, 32);
    add_and_decay(distance_average_, rank, 256);
    if (value != 1 && value != 4) {
        if (value == 0 && distance <= far) {
            add_and_decay(near_tally_, 1, 256);
        } else if (near_tally_ > 0) {
            --near_tally_;
        }
    }
    const bool far_matches = near_tally > 176 || (literal_average >= 10752 && long_length_average < 64);
    far_threshold_ = far_matches ? far_far_threshold : near_far_threshold;
    gain_weight(long_weight_, literal_weight_);
    literal_streak_ = 0;
    record(length, distance);
    check_input_end();
    copy_match(io, length, distance);
}

// A short match, a repeat of the last match or a switch of the variant bit (§9).
void rar_15_decompressor::short_match(detail::decode_cursor& io) {
    literal_streak_ = 0;
    if (repeat_streak_ == 2) {
        if (bits_.read(1)) {
            check_input_end();
            copy_match(io, last_length_, last_distance_);
            return;
        }
        repeat_streak_ = 0;
    }
    const auto& table = short_tables[short_length_average_ < 37 ? 0 : 1][variant_];
    const u16 entry = table[bits_.peek(8)];
    bits_.skip(entry & 0xF);
    const unsigned index = entry >> 4;

    u32 length = 0;
    u32 distance = 0;
    if (index <= 8) {
        const unsigned rank = symbol(rank_code_2) & 0xFF;
        distance = 1 + u32{short_distances_[rank]};
        // The value used moves one slot towards slot 0.
        if (rank != 0) std::swap(short_distances_[rank], short_distances_[rank - 1]);
        length = index + 2;
        add_and_decay(short_length_average_, index, 16);
        record(length, distance);
        repeat_streak_ = 0;
    } else if (index == 9) {
        length = last_length_;
        distance = last_distance_;
        ++repeat_streak_;
    } else if (index <= 13) {
        const unsigned value = symbol(length_code_a);
        repeat_streak_ = 0;
        if (index == 10 && value == 255) {
            variant_ ^= 1;
            check_input_end();
            return;
        }
        distance = history_[index - 10];
        length = value + 2;
        // A distance no match has set counts as above both thresholds.
        if (distance == unset_distance || distance > 256) ++length;
        if (distance == unset_distance || distance >= far_threshold_) ++length;
        record(length, distance);
    } else {
        const unsigned value = symbol(length_code_b);
        distance = 32768 + bits_.read(15);
        length = value + 5;
        // Sets the last match without entering the history.
        last_length_ = length;
        last_distance_ = distance;
        repeat_streak_ = 0;
    }
    check_input_end();
    copy_match(io, length, distance);
}

// The distance becomes the newest of the four in the history, and the match the last.
void rar_15_decompressor::record(u32 length, u32 distance) {
    rar_history::push_front(history_, distance);
    last_length_ = length;
    last_distance_ = distance;
}

void rar_15_decompressor::put_literal(detail::decode_cursor& io, u8 value) {
    window_.put(value);
    if (!failure_) *io.out++ = value;
    ++produced_;
}

void rar_15_decompressor::copy_match(detail::decode_cursor& io, u32 length, u32 distance) {
    // A match may reach only bytes this solid group has decoded, and none from before a
    // refused member (§10, §12, §12.1). Its bytes are zeros in a failed member (§12.1,
    // rule 1).
    const size_t reachable = window_.written() - reachable_from_;
    if (distance == 0 || distance == unset_distance || distance > reachable) {
        if (distance == unset_distance) {
            fail(error_code::InvalidMatchDistance, "RAR 1.5 data: a match uses a distance that no match has set");
        } else if (distance == 0) {
            fail(error_code::InvalidMatchDistance, "RAR 1.5 data: match distance 0");
        } else if (reachable_from_ != 0) {
            fail(error_code::InvalidMatchDistance, "RAR 1.5 data: match distance " + std::to_string(distance) +
                                                       " reaches before a refused member (" +
                                                       std::to_string(reachable) + " bytes decoded after it)");
        } else {
            fail(error_code::InvalidMatchDistance, "RAR 1.5 data: match distance " + std::to_string(distance) +
                                                       " reaches before the first byte (" +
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

// Copies what the output takes of the match in progress. Bytes past the member's size
// are not output but stay in the window, where a solid member after it finds them (§11).
bool rar_15_decompressor::copy_pending(detail::decode_cursor& io) {
    const size_t before = io.bytes_written();
    window_.copy(io, pending_distance_, pending_length_);
    produced_ += io.bytes_written() - before;
    if (pending_length_ && produced_ >= member_size_) {
        for (; pending_length_; --pending_length_) window_.put(window_.back(pending_distance_));
    }
    return pending_length_ == 0;
}

}  // namespace crate
