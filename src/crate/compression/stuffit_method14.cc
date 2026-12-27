#include <crate/compression/stuffit_method14.hh>
#include <crate/core/decode_cursor.hh>
#include <algorithm>
#include <bit>
#include <string>
#include <utility>

namespace crate {

namespace {
constexpr const char* CODEC = "StuffIt method 14";

// Literal/length symbols 256-307 and distance symbols 0-74: a base and the width of the
// field added to it. Each group of four symbols shares a width; each base follows the
// last value of the symbol before.
struct base_and_extra {
    u32 base;
    u8 extra;
};

constexpr std::array<base_and_extra, 52> make_lengths() {
    std::array<base_and_extra, 52> table{};
    u32 base = 4;
    for (unsigned i = 0; i < table.size(); ++i) {
        const unsigned group = i / 4;
        const u8 extra = static_cast<u8>(group < 2 ? 0 : group - 1);
        table[i] = {base, extra};
        base += u32{1} << extra;
    }
    return table;
}

constexpr std::array<base_and_extra, 75> make_distances() {
    std::array<base_and_extra, 75> table{};
    u32 base = 1;
    for (unsigned i = 0; i < table.size(); ++i) {
        const u8 extra = static_cast<u8>(i < 3 ? 0 : (i - 3) / 4);
        table[i] = {base, extra};
        base += u32{1} << extra;
    }
    return table;
}

constexpr auto LENGTHS = make_lengths();
constexpr auto DISTANCES = make_distances();
static_assert(LENGTHS[51].base + (u32{1} << LENGTHS[51].extra) - 1 == 16387);
static_assert(DISTANCES[74].base + (u32{1} << DISTANCES[74].extra) - 1 == (u32{1} << 20) - 1);
static_assert(DISTANCES[74].base + (u32{1} << DISTANCES[74].extra) - 1 < stuffit_method14_decompressor::WINDOW_SIZE);

// A table header byte: bit 0 the zero flag, bits 1-2 the value width less 2, bits 3-5
// the length offset less 1, bit 6 the meta form. Bit 7 has no known meaning.
constexpr unsigned header_width(u8 header) { return ((header >> 1) & 3u) + 2; }
constexpr unsigned header_offset(u8 header) { return ((header >> 3) & 7u) + 1; }
constexpr bool header_zero(u8 header) { return (header & 1u) != 0; }
constexpr bool header_meta(u8 header) { return (header & 0x40u) != 0; }

// Sedgewick and Wayne's quicksort (Algorithms, 4th edition, 2.3) as published, without
// the shuffle: the format hands out codes in the order it leaves equal lengths in. The
// smaller side recurses, so the depth stays logarithmic.
void sort_by_length(u16* a, int lo, int hi, std::span<const u8> key) {
    while (hi > lo) {
        int i = lo;
        int j = hi + 1;
        const u8 v = key[a[lo]];
        for (;;) {
            while (key[a[++i]] < v) {
                if (i == hi) break;
            }
            while (v < key[a[--j]]) {
                if (j == lo) break;
            }
            if (i >= j) break;
            std::swap(a[i], a[j]);
        }
        std::swap(a[lo], a[j]);
        if (j - lo < hi - j) {
            sort_by_length(a, lo, j - 1, key);
            lo = j + 1;
        } else {
            sort_by_length(a, j + 1, hi, key);
            hi = j - 1;
        }
    }
}

error corrupt(std::string message) {
    return error{error_code::CorruptData, std::string(CODEC) + " " + message};
}
} // namespace

std::vector<u16> stuffit14::code_order(std::span<const u8> lengths) {
    std::vector<u16> order(lengths.size());
    for (size_t i = 0; i < order.size(); ++i) order[i] = static_cast<u16>(i);
    if (!order.empty()) sort_by_length(order.data(), 0, static_cast<int>(order.size()) - 1, lengths);
    return order;
}

bool stuffit_method14_decompressor::code::build(std::span<const u8> lengths) {
    count_.fill(0);
    max_length_ = 0;
    fast_bits_ = 0;
    for (const u8 length : lengths) {
        if (length > MAX_LENGTH) return false;
        if (length) ++count_[length];
    }
    // Codes follow the sorted symbols, each one more than the last, shifted left to its
    // length: per length a run of consecutive codes from first_.
    u64 next = 0;
    u16 start = 0;
    for (unsigned length = 1; length <= MAX_LENGTH; ++length) {
        next <<= 1;
        first_[length] = next;
        offset_[length] = start;
        next += count_[length];
        start = static_cast<u16>(start + count_[length]);
        if (next > (u64{1} << length)) return false;
        if (count_[length]) max_length_ = length;
    }
    if (!max_length_) return true;

    const auto order = stuffit14::code_order(lengths);
    size_t coded = 0;
    for (const u16 symbol : order) {
        if (lengths[symbol]) symbols_[coded++] = symbol;
    }
    // Bits that start no code exceed every code's prefix of their length.
    const u64 last = first_[max_length_] + count_[max_length_] - 1;
    for (unsigned length = 1; length <= max_length_; ++length) {
        last_prefix_[length] = last >> (max_length_ - length);
    }

    fast_bits_ = std::min(max_length_, FAST_BITS);
    fast_.fill(0);
    for (unsigned length = 1; length <= fast_bits_; ++length) {
        for (unsigned k = 0; k < count_[length]; ++k) {
            // The input holds a code's high bit first, and the reader returns the first
            // bit read in bit 0.
            const u64 value = first_[length] + k;
            u32 reversed = 0;
            for (unsigned bit = 0; bit < length; ++bit) reversed |= static_cast<u32>((value >> bit) & 1u) << (length - 1 - bit);
            const u16 entry = static_cast<u16>(length << 9 | symbols_[offset_[length] + k]);
            for (u32 high = 0; high < (u32{1} << (fast_bits_ - length)); ++high) {
                fast_[reversed | high << length] = entry;
            }
        }
    }
    return true;
}

stuffit_method14_decompressor::stuffit_method14_decompressor() = default;

void stuffit_method14_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    // Matches reach no further back than the fork's first byte, so a shorter fork never
    // wraps a ring of its own size.
    const size_t ring = size >= WINDOW_SIZE ? WINDOW_SIZE : std::bit_ceil(std::max<size_t>(size, 1));
    if (ring != window_size_) {
        window_ = detail::lz_window<>(ring);
        window_size_ = ring;
    }
}

void stuffit_method14_decompressor::reset() {
    state_ = state::READ_COUNT;
    reader_.reset();
    window_.reset();
    blocks_left_ = 0;
    block_owes_ = 0;
    distance_table_ = false;
    pending_.clear();
    header_ = 0;
    meta_ = false;
    repeat_ = false;
    filled_ = 0;
    partial_code_ = 0;
    partial_length_ = 0;
    match_length_ = 0;
    match_distance_ = 0;
    extra_bits_ = 0;
    copy_remaining_ = 0;
}

result_t<bool> stuffit_method14_decompressor::read_bits(const byte*& ptr, const byte* end, bool final,
                                                       unsigned count, u32& value) {
    if (reader_.try_read_bits(ptr, end, count, value)) return true;
    if (final) return crate::make_unexpected(detail::unexpected_end(CODEC));
    return false;
}

result_t<bool> stuffit_method14_decompressor::decode_symbol(const code& table, const byte*& ptr, const byte* end,
                                                           bool final, u16& symbol) {
    if (!table.max_length_) return crate::make_unexpected(corrupt("needs a symbol from a table with no codes"));
    if (partial_length_ == 0) {
        u32 bits = 0;
        if (reader_.try_peek_bits(ptr, end, table.fast_bits_, bits)) {
            if (const u16 entry = table.fast_[bits]) {
                reader_.remove_bits(entry >> 9);
                symbol = entry & 0x1ff;
                return true;
            }
        } else if (!final) {
            return false;
        }
    }
    // A code longer than the lookup, or one near the end of the input.
    for (;;) {
        u32 bit = 0;
        auto read = read_bits(ptr, end, final, 1, bit);
        if (!read || !*read) return read;
        partial_code_ = partial_code_ << 1 | bit;
        ++partial_length_;
        if (partial_code_ > table.last_prefix_[partial_length_]) {
            return crate::make_unexpected(corrupt("input holds a bit pattern that is no code"));
        }
        const u64 index = partial_code_ - table.first_[partial_length_];
        if (index < table.count_[partial_length_]) {
            symbol = table.symbols_[table.offset_[partial_length_] + index];
            partial_code_ = 0;
            partial_length_ = 0;
            return true;
        }
    }
}

result_t<bool> stuffit_method14_decompressor::read_table_value(const byte*& ptr, const byte* end, bool final,
                                                               u32& value) {
    if (!meta_) return read_bits(ptr, end, final, header_width(header_), value);
    u16 symbol = 0;
    auto decoded = decode_symbol(meta_code_, ptr, end, final, symbol);
    if (decoded && *decoded) value = symbol;
    return decoded;
}

size_t stuffit_method14_decompressor::level_alphabet() const {
    // A meta table codes the values of the table above it, 2^width of them.
    if (!pending_.empty()) return size_t{1} << header_width(pending_.back());
    return distance_table_ ? DISTANCE_SYMBOLS : LITERAL_SYMBOLS;
}

void stuffit_method14_decompressor::start_level(u8 header, bool meta) {
    header_ = header;
    meta_ = meta;
    repeat_ = false;
    filled_ = 0;
    state_ = state::TABLE_VALUES;
}

result_t<void> stuffit_method14_decompressor::finish_level() {
    reader_.align_to_byte();
    const auto lengths = std::span<const u8>(lengths_).first(filled_);
    if (!pending_.empty()) {
        if (!meta_code_.build(lengths)) return crate::make_unexpected(corrupt("meta table has invalid code lengths"));
        const u8 header = pending_.back();
        pending_.pop_back();
        start_level(header, true);
        return {};
    }
    code& table = distance_table_ ? distance_code_ : literal_code_;
    if (!table.build(lengths)) {
        return crate::make_unexpected(corrupt(distance_table_ ? "distance table has invalid code lengths"
                                                              : "literal/length table has invalid code lengths"));
    }
    if (distance_table_) {
        state_ = state::SYMBOL;
    } else {
        distance_table_ = true;
        state_ = state::TABLE_HEADER;
    }
    return {};
}

result_t<stream_result> stuffit_method14_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    const auto bounded = bounded_output(output);
    if (!bounded) return crate::make_unexpected(bounded.error());
    detail::decode_cursor io(input, *bounded);
    auto finish = [&](decode_status status) -> result_t<stream_result> {
        note_output(io.bytes_written(), expected_output_size());
        return account_output(io.bytes_read(), io.bytes_written(), status);
    };
    // Output so far against the declared size, which ends the fork wherever it falls
    // between symbols: nothing after it is read.
    auto complete = [&] { return total_output_written() + io.bytes_written() >= expected_output_size(); };
    if (complete()) return finish(decode_status::done);

    for (;;) {
        switch (state_) {
            case state::READ_COUNT: {
                u32 count = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, 16, count);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                blocks_left_ = count;
                state_ = state::BLOCK_START;
                break;
            }

            case state::BLOCK_START:
                if (complete()) return finish(decode_status::done);
                if (blocks_left_ == 0) {
                    return crate::make_unexpected(error{
                        error_code::InputBufferUnderflow,
                        std::string(CODEC) + " data ends before the fork's declared size"
                    });
                }
                --blocks_left_;
                state_ = state::READ_PACKED_SIZE;
                break;

            case state::READ_PACKED_SIZE: {
                // What this field counts is unknown; The Unarchiver does not use it.
                u32 ignored = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, 32, ignored);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                state_ = state::READ_BLOCK_SIZE;
                break;
            }

            case state::READ_BLOCK_SIZE: {
                u32 size = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, 32, size);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                block_owes_ = size;
                distance_table_ = false;
                pending_.clear();
                state_ = state::TABLE_HEADER;
                break;
            }

            case state::TABLE_HEADER: {
                u32 header = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, 8, header);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                const auto byte_value = static_cast<u8>(header);
                if (header_meta(byte_value)) {
                    // Its meta table follows at once and is read first.
                    if (pending_.size() == MAX_META_DEPTH) {
                        return crate::make_unexpected(corrupt("meta tables nest more than " +
                                                              std::to_string(MAX_META_DEPTH) + " levels deep"));
                    }
                    pending_.push_back(byte_value);
                    break;
                }
                start_level(byte_value, false);
                break;
            }

            case state::TABLE_VALUES: {
                const size_t alphabet = level_alphabet();
                const u32 repeat = (u32{1} << header_width(header_)) - 1;
                while (filled_ < alphabet) {
                    u32 value = 0;
                    auto read = read_table_value(io.in, io.in_end, input_finished, value);
                    if (!read) return crate::make_unexpected(read.error());
                    if (!*read) return finish(decode_status::needs_more_input);
                    if (repeat_) {
                        // The last length again, value + 3 times; entries past the
                        // alphabet are dropped.
                        repeat_ = false;
                        const size_t run = std::min<size_t>(value + 3, alphabet - filled_);
                        std::fill_n(lengths_.begin() + static_cast<std::ptrdiff_t>(filled_), run, lengths_[filled_ - 1]);
                        filled_ += run;
                    } else if (value == repeat) {
                        if (filled_ == 0) return crate::make_unexpected(corrupt("table starts with a repeat"));
                        repeat_ = true;
                    } else if (header_zero(header_) && value == repeat - 1) {
                        lengths_[filled_++] = 0;
                    } else {
                        lengths_[filled_++] = static_cast<u8>(value + header_offset(header_));
                    }
                }
                if (auto done = finish_level(); !done) return crate::make_unexpected(done.error());
                break;
            }

            case state::SYMBOL: {
                if (complete()) return finish(decode_status::done);
                if (block_owes_ == 0) {
                    reader_.align_to_byte();
                    state_ = state::BLOCK_START;
                    break;
                }
                if (io.out == io.out_end) return finish(decode_status::needs_more_output);
                u16 symbol = 0;
                auto decoded = decode_symbol(literal_code_, io.in, io.in_end, input_finished, symbol);
                if (!decoded) return crate::make_unexpected(decoded.error());
                if (!*decoded) return finish(decode_status::needs_more_input);
                if (symbol < 256) {
                    const auto value = static_cast<u8>(symbol);
                    *io.out++ = value;
                    window_.put(value);
                    --block_owes_;
                    break;
                }
                const auto& length = LENGTHS[symbol - 256];
                match_length_ = length.base;
                extra_bits_ = length.extra;
                state_ = state::LENGTH_EXTRA;
                break;
            }

            case state::LENGTH_EXTRA: {
                u32 extra = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, extra_bits_, extra);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                match_length_ += extra;
                state_ = state::DISTANCE_SYMBOL;
                break;
            }

            case state::DISTANCE_SYMBOL: {
                u16 symbol = 0;
                auto decoded = decode_symbol(distance_code_, io.in, io.in_end, input_finished, symbol);
                if (!decoded) return crate::make_unexpected(decoded.error());
                if (!*decoded) return finish(decode_status::needs_more_input);
                const auto& distance = DISTANCES[symbol];
                match_distance_ = distance.base;
                extra_bits_ = distance.extra;
                state_ = state::DISTANCE_EXTRA;
                break;
            }

            case state::DISTANCE_EXTRA: {
                u32 extra = 0;
                auto read = read_bits(io.in, io.in_end, input_finished, extra_bits_, extra);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) return finish(decode_status::needs_more_input);
                match_distance_ += extra;
                // A whole match is read before either limit is checked, and none of a
                // rejected match is written.
                if (match_length_ > block_owes_) {
                    return crate::make_unexpected(corrupt("match runs past the end of its block"));
                }
                const u64 written = total_output_written() + io.bytes_written();
                if (written + match_length_ > expected_output_size()) {
                    return crate::make_unexpected(corrupt("match runs past the fork's declared size"));
                }
                block_owes_ -= match_length_;
                copy_remaining_ = match_length_;
                state_ = state::COPY;
                break;
            }

            case state::COPY:
                // Before the fork's first byte the window holds zeros.
                while (copy_remaining_ && match_distance_ > window_.written()) {
                    if (io.out == io.out_end) return finish(decode_status::needs_more_output);
                    *io.out++ = 0;
                    window_.put(0);
                    --copy_remaining_;
                }
                if (!window_.copy(io, match_distance_, copy_remaining_)) {
                    return finish(decode_status::needs_more_output);
                }
                state_ = state::SYMBOL;
                break;
        }
    }
}

}  // namespace crate
