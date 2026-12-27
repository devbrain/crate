#pragma once

// Prefix codes of RAR 2.0, RAR 2.9 and RAR 5.0 compressed data.
//
// These formats send every Huffman code as a list of code lengths, 0 to 15 for each symbol
// (0: the symbol has no code), and the codes follow from the lengths alone by the canonical
// assignment of the RAR specification, common.md section 2: shorter codes first, symbols of
// one length in increasing order, the codes of one length consecutive numbers. Codes are read
// most significant bit first (common.md section 1).
//
// Crate's rules for length sets that do not fill the code space exactly (common.md section 3):
// a set that over-fills it is refused as soon as the table is read, whether or not a symbol is
// ever decoded from it; a set that leaves part of it unused (including an empty set and a set
// with a single code) is accepted, and only a bit string in the unused part is refused, when
// the stream reaches it. Both are CorruptData.
//
// The lists themselves are sent with a pre-code: 4-bit pre-code lengths, then pre-code symbols
// that give one length each (0-15) or a run of lengths. length_list_reader reads such a list
// for any of the three formats; the *_lists traits below say how each format does it.

#include <crate/core/error.hh>
#include <crate/core/types.hh>
#include <crate/crate_export.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>

namespace crate {
    class rar_bit_reader;
}

namespace crate::rar_codes {
    // No code is longer than 15 bits (common.md section 2), so a decoder looks at no more than
    // 15 bits to find one symbol.
    inline constexpr unsigned longest_code = 15;

    // RAR 5.0 (rar5.md section 4): after the pre-code come the lengths of the main code, the
    // distance code (64 slots for version 50 and for version 70 in the version 50 layout, 80
    // for version 70), the alignment code and the length code, in this order.
    namespace v5 {
        inline constexpr unsigned main_symbols = 306;
        inline constexpr unsigned distance_symbols = 64;
        inline constexpr unsigned distance_symbols_v70 = 80;
        inline constexpr unsigned alignment_symbols = 16;
        inline constexpr unsigned length_symbols = 44;

        // 430 lengths with 64 distance slots, 446 with 80.
        constexpr unsigned list_size(unsigned distance) {
            return main_symbols + distance + alignment_symbols + length_symbols;
        }
    } // namespace v5

    // RAR 2.9 LZ blocks (rar29-lz.md section 4.3): main, distance, low-bits and repeat-length
    // codes, 404 lengths in all.
    namespace v29 {
        inline constexpr unsigned main_symbols = 299;
        inline constexpr unsigned distance_symbols = 60;
        inline constexpr unsigned low_bits_symbols = 17;
        inline constexpr unsigned repeat_length_symbols = 28;
        inline constexpr unsigned list_size = main_symbols + distance_symbols + low_bits_symbols +
                                              repeat_length_symbols;
    } // namespace v29

    // RAR 2.0 (rar20.md sections 2 and 3): an LZ header sends the main, distance and length
    // codes (374 lengths); an audio header one 257-symbol code per channel, for 1 to 4
    // channels. One array of 1028 previous lengths serves both kinds of header.
    namespace v20 {
        inline constexpr unsigned main_symbols = 298;
        inline constexpr unsigned distance_symbols = 48;
        inline constexpr unsigned length_symbols = 28;
        inline constexpr unsigned lz_list_size = main_symbols + distance_symbols + length_symbols;
        inline constexpr unsigned channel_symbols = 257;
        inline constexpr unsigned max_channels = 4;
        inline constexpr unsigned stored_lengths = channel_symbols * max_channels;

        constexpr unsigned audio_list_size(unsigned channels) { return channel_symbols * channels; }
    } // namespace v20

    // What one symbol lookup found.
    enum class lookup : u8 {
        symbol,     // a code: its symbol is stored and its bits are consumed
        more_input, // not enough input yet; nothing is consumed
        no_code,    // the next bits begin no code of the set (common.md section 3)
    };

    // The errors of this layer, worded "RAR n.n data: ..." as the specifications give them.
    inline error undefined_code(std::string_view codec) {
        return error{error_code::CorruptData, std::string(codec) + " data: undefined prefix code"};
    }
    inline error oversubscribed(std::string_view codec) {
        return error{error_code::CorruptData, std::string(codec) + " data: over-subscribed code lengths"};
    }
    inline error repeat_at_start(std::string_view codec) {
        return error{error_code::CorruptData, std::string(codec) + " data: repeat code at table position 0"};
    }

    // Whether `lengths` can be given canonical codes: every length is at most 15 and the sum of
    // 2^-length over the symbols that have a code is at most 1 (common.md section 2). The sum
    // is kept in units of 2^-15, so it is exact.
    inline bool fits(std::span<const u8> lengths) {
        u32 used = 0;
        for (const u8 length : lengths) {
            if (length > longest_code) return false;
            if (length) used += u32{1} << (longest_code - length);
        }
        return used <= (u32{1} << longest_code);
    }

    // How a prefix_code lays out its table, the same for every alphabet.
    //
    // A lookup takes the next 15 bits of the stream. The first `head_bits` of them (at most 9)
    // index the head table. A code of at most head_bits bits fills every head entry whose index
    // begins with it. Codes of 10 to 15 bits sit in tail blocks of 64 entries, one block for
    // each head that begins such codes, indexed by the last 6 of the 15 bits. Entries:
    //   (symbol << 4) | length   a code; its length (1 to 15) is never 0
    //   a block offset           in the head table: the tail block of that head, a multiple of
    //                            64, so its low 4 bits are 0
    //   0                        in a tail block: these bits begin no code
    // Every head entry under which no code lies holds the offset of one shared block of zeros,
    // so a bit string outside the codes always ends at a 0 entry.
    //
    // Nearly every lookup lands at a random place in the head table, so its size is what the
    // decoder keeps in the first-level cache beside the window: 9 bits keep it at 1 KiB. Codes
    // of more than 9 bits are the rare symbols of a block, so the second step is rare too.
    namespace layout {
        inline constexpr unsigned head_limit = 9;
        inline constexpr unsigned tail_bits = longest_code - head_limit;
        inline constexpr unsigned tail_size = 1u << tail_bits;
        // The head table ends where the shared block of zeros starts; real blocks follow it.
        inline constexpr unsigned empty_block = 1u << head_limit;
        inline constexpr unsigned length_bits = 4;
        inline constexpr unsigned length_mask = (1u << length_bits) - 1;
        static_assert(tail_size % (1u << length_bits) == 0, "a block offset must leave the length field 0");

        // One lookup in the table `slots`, whose head index is the 15 next bits >> `shift`.
        // The code is consumed only when one is found. The result is the entry of the code
        // (never 0), 0 when the bits begin no code, or wait_mark when the input is too short;
        // as one value it comes back from find_call in a register, where a symbol stored
        // through a reference would go through memory on the decoder's critical path.
        inline constexpr u32 wait_mark = 0x10000;
        template <class Bits>
        inline u32 find(const u16* slots, unsigned shift, Bits& bits, const byte*& in, const byte* end) {
            u32 next_bits = 0;
            if (!bits.peek(in, end, longest_code, next_bits)) return wait_mark;
            u32 entry = slots[next_bits >> shift];
            if ((entry & length_mask) == 0) {
                entry = slots[entry + (next_bits & (tail_size - 1))];
                if (entry == 0) return 0;
            }
            bits.discard(entry & length_mask);
            return entry;
        }

        // find() as a call (rar_prefix_code.cc), for prefix_code::decode_out_of_line.
        CRATE_EXPORT u32 find_call(const u16* slots, unsigned shift, rar_bit_reader& bits, const byte*& in,
                                   const byte* end);

        // The lookup that a result of find() reports; a symbol is stored in `symbol`.
        inline lookup unpack(u32 found, unsigned& symbol) {
            if (found - 1 >= wait_mark - 1) return found == 0 ? lookup::no_code : lookup::more_input;
            symbol = found >> length_bits;
            return lookup::symbol;
        }
    } // namespace layout

    // A canonical prefix code over `Symbols` symbols, decoded by table lookup (see layout).
    template <unsigned Symbols>
    class prefix_code {
        static constexpr unsigned head_limit = layout::head_limit;
        static constexpr unsigned tail_bits = layout::tail_bits;
        static constexpr unsigned tail_size = layout::tail_size;
        static constexpr unsigned empty_block = layout::empty_block;
        static constexpr unsigned length_bits = layout::length_bits;
        // The codes, taken in canonical order, cover the code space from its start without a
        // gap, the short ones first. So the codes longer than head_limit cover consecutive
        // heads after the last short code, which ends where a head ends; each covers at most
        // half a head, so they fill no more heads than half their number, rounded up (and no
        // more than there are heads). build() checks the count before it writes.
        static constexpr unsigned max_blocks = (Symbols + 1) / 2 < empty_block ? (Symbols + 1) / 2 : empty_block;
        static_assert(empty_block + tail_size * (1 + max_blocks) <= 0x10000, "block offsets fit 16 bits");
        static_assert(Symbols > 0 && Symbols < (1u << (16 - length_bits)), "symbol and length share 16 bits");

    public:
        static constexpr unsigned symbols = Symbols;

        prefix_code() { clear(); }

        // The empty code: no bit string begins a code. A code is in this state until it is
        // first built.
        void clear() {
            head_bits_ = 0;
            shift_ = longest_code;
            slots_[0] = static_cast<u16>(empty_block);
            std::fill_n(slots_.begin() + empty_block, tail_size, u16{0});
        }

        // Whether build(lengths) would succeed: at most Symbols lengths that fit (fits()), whose
        // long codes need no more tail blocks than the table holds (always so when they fit;
        // see max_blocks). Changes nothing.
        [[nodiscard]] bool can_build(std::span<const u8> lengths) const {
            if (lengths.size() > Symbols || !fits(lengths)) return false;
            // The heads that the codes longer than head_limit cover: their share of the code
            // space, in units of one head, rounded up (see max_blocks).
            u32 long_share = 0;
            for (const u8 length : lengths) {
                if (length > head_limit) long_share += u32{1} << (longest_code - length);
            }
            return (long_share + tail_size - 1) / tail_size <= max_blocks;
        }

        // Make this the code of `lengths` (one per symbol, at most Symbols of them). Returns
        // false, and leaves the code as it was, exactly when can_build(lengths) is false.
        [[nodiscard]] bool build(std::span<const u8> lengths) {
            if (!can_build(lengths)) return false;

            std::array<unsigned, longest_code + 1> per_length{};
            for (const u8 length : lengths) ++per_length[length];
            unsigned longest = longest_code;
            while (longest > 0 && per_length[longest] == 0) --longest;

            // The first code of each length (common.md section 2, rule 2): the first code of
            // length 1 is 0, and the first code of length L+1 is twice the number one past the
            // last code of length L. `next` then hands out each length's codes in rank order.
            std::array<u32, longest_code + 1> next{};
            u32 first = 0;
            for (unsigned length = 1; length <= longest_code; ++length) {
                next[length] = first;
                first = (first + per_length[length]) << 1;
            }

            head_bits_ = std::min(longest, head_limit);
            shift_ = longest_code - head_bits_;
            std::fill_n(slots_.begin(), size_t{1} << head_bits_, static_cast<u16>(empty_block));
            std::fill_n(slots_.begin() + empty_block, tail_size, u16{0});
            unsigned free_block = empty_block + tail_size;

            // Within one length, increasing symbol order is rank order.
            for (unsigned symbol = 0; symbol < lengths.size(); ++symbol) {
                const unsigned length = lengths[symbol];
                if (length == 0) continue;
                const u32 code = next[length]++;
                const auto entry = static_cast<u16>(symbol << length_bits | length);
                if (length <= head_bits_) {
                    const size_t repeat = size_t{1} << (head_bits_ - length);
                    std::fill_n(slots_.begin() + code * repeat, repeat, entry);
                    continue;
                }
                // Longer codes: the first head_limit bits pick the head, the rest the entries
                // in its block.
                const unsigned rest = length - head_limit;
                u16& head = slots_[code >> rest];
                if (head == empty_block) {
                    head = static_cast<u16>(free_block);
                    std::fill_n(slots_.begin() + free_block, tail_size, u16{0});
                    free_block += tail_size;
                }
                const size_t repeat = size_t{1} << (tail_bits - rest);
                const u32 low = code & ((u32{1} << rest) - 1);
                std::fill_n(slots_.begin() + head + low * repeat, repeat, entry);
            }
            return true;
        }

        // Decode one symbol from `bits` (a rar_bit_reader, or any reader with its peek and
        // discard). The code is consumed only when one is found.
        template <class Bits>
        lookup decode(Bits& bits, const byte*& in, const byte* end, unsigned& symbol) const {
            return layout::unpack(layout::find(slots_.data(), shift_, bits, in, end), symbol);
        }

        // decode() as a function call rather than code inlined into the caller. For a decoder
        // loop too large to keep the bit reader in registers around inlined lookups: there the
        // call is faster (RAR 5.0, rar5.cc; measured on the largest fixtures).
        lookup decode_out_of_line(rar_bit_reader& bits, const byte*& in, const byte* end, unsigned& symbol) const {
            return layout::unpack(layout::find_call(slots_.data(), shift_, bits, in, end), symbol);
        }

    private:
        std::array<u16, empty_block + tail_size * (1 + max_blocks)> slots_{};
        unsigned head_bits_ = 0;
        unsigned shift_ = longest_code;
    };

    // A pre-code symbol from 16 up: a run of `minimum` + n lengths, n read from the
    // `count_bits`-bit field after the symbol, either copies of the length just before or
    // zeros. A run that would pass the end of the list stops there.
    struct run_code {
        bool copies;
        u8 count_bits;
        u8 minimum;
    };

    // How RAR 5.0 sends its lengths (rar5.md section 4): 20 pre-code lengths of 4 bits, where
    // 15 is followed by a 4-bit z (z = 0: the length 15; otherwise z + 2 zero lengths); then
    // pre-code symbols 0-15 are the lengths themselves.
    struct v5_lists {
        static constexpr std::string_view codec = "RAR 5.0";
        static constexpr unsigned precode_symbols = 20;
        static constexpr bool precode_zero_runs = true;
        static constexpr bool relative = false;
        static constexpr unsigned capacity = v5::list_size(v5::distance_symbols_v70);
        static constexpr std::array<run_code, 4> runs{{{true, 3, 3}, {true, 7, 11}, {false, 3, 3}, {false, 7, 11}}};
    };

    // RAR 2.9 (rar29-lz.md sections 4.1 and 4.2): the pre-code as in RAR 5.0, but symbols
    // 0-15 add to the previous header's length at the same position, modulo 16.
    struct v29_lists {
        static constexpr std::string_view codec = "RAR 2.9";
        static constexpr unsigned precode_symbols = 20;
        static constexpr bool precode_zero_runs = true;
        static constexpr bool relative = true;
        static constexpr unsigned capacity = v29::list_size;
        static constexpr std::array<run_code, 4> runs{{{true, 3, 3}, {true, 7, 11}, {false, 3, 3}, {false, 7, 11}}};
    };

    // RAR 2.0 (rar20.md section 3): 19 plain 4-bit pre-code lengths; symbols 0-15 add to the
    // previous length modulo 16; 16 copies the length before 3-6 times, 17 and 18 write 3-10
    // and 11-138 zeros.
    struct v20_lists {
        static constexpr std::string_view codec = "RAR 2.0";
        static constexpr unsigned precode_symbols = 19;
        static constexpr bool precode_zero_runs = false;
        static constexpr bool relative = true;
        static constexpr unsigned capacity = v20::stored_lengths;
        static constexpr std::array<run_code, 3> runs{{{true, 2, 3}, {false, 3, 3}, {false, 7, 11}}};
    };

    // Reads one list of code lengths, resuming wherever the input runs out. For relative
    // formats it also keeps the previous lengths that the next list is coded against.
    //
    // Use: begin(count), then read() until it returns true; build the codes from lengths();
    // only when they build, keep() makes the list the base of the next one. A list that fails
    // leaves the previous lengths as they were.
    template <class Format>
    class length_list_reader {
        static_assert(Format::precode_symbols == 16 + Format::runs.size(),
                      "every pre-code symbol from 16 up is a run code");

    public:
        static constexpr unsigned capacity = Format::capacity;

        // Start a list of `count` lengths (at most capacity).
        void begin(unsigned count) {
            count_ = std::min(count, capacity);
            filled_ = 0;
            precode_filled_ = 0;
            precode_ready_ = false;
            pending_run_ = no_run;
            failure_ = failure::none;
        }

        // The previous lengths become zero (relative formats: a header whose keep flag is 0).
        void forget_previous() { previous_.fill(0); }

        // Read on. True once the list is complete, false when more input is needed; an error
        // for an over-subscribed pre-code, a bit string that is no pre-code code, or a copy run
        // at the first position. After an error every call gives the same error, reading
        // nothing, until begin(). At final input the bit reader supplies zeros past the end
        // (common.md section 1), so a list can complete, or fail, from that padding: a caller
        // must report any outcome reached after consuming padding as InputBufferUnderflow (the
        // RAR 2.9 decoder checks its bit feed for padding after every read).
        template <class Bits>
        result_t<bool> read(Bits& bits, const byte*& in, const byte* end) {
            if (failure_ != failure::none) return crate::make_unexpected(failure_error());
            if (!precode_ready_) {
                if (!read_precode(bits, in, end)) return false;
                if (!precode_.build(precode_lengths_)) return fail(failure::oversubscribed);
                precode_ready_ = true;
            }
            while (filled_ < count_) {
                if (pending_run_ == no_run) {
                    unsigned symbol = 0;
                    const lookup found = precode_.decode(bits, in, end, symbol);
                    if (found == lookup::more_input) return false;
                    if (found == lookup::no_code) return fail(failure::undefined);
                    if (symbol < 16) {
                        if constexpr (Format::relative) {
                            list_[filled_] = static_cast<u8>((previous_[filled_] + symbol) & 15);
                        } else {
                            list_[filled_] = static_cast<u8>(symbol);
                        }
                        ++filled_;
                        continue;
                    }
                    // A run is pending only once it may start here: a copy needs a length
                    // before it.
                    const unsigned run = symbol - 16;
                    if (Format::runs[run].copies && filled_ == 0) return fail(failure::repeat_at_start);
                    pending_run_ = run;
                }
                const run_code run = Format::runs[pending_run_];
                u32 field = 0;
                if (!bits.read(in, end, run.count_bits, field)) return false;
                const unsigned n = std::min(static_cast<unsigned>(field) + run.minimum, count_ - filled_);
                const u8 value = run.copies ? list_[filled_ - 1] : u8{0};
                std::fill_n(list_.begin() + filled_, n, value);
                filled_ += n;
                pending_run_ = no_run;
            }
            return true;
        }

        // The list read so far; complete once read() has returned true.
        [[nodiscard]] std::span<const u8> lengths() const { return std::span<const u8>(list_).first(count_); }

        // The complete list becomes the previous lengths at its positions; later positions
        // keep theirs (relative formats).
        void keep() {
            if constexpr (Format::relative) std::copy_n(list_.begin(), count_, previous_.begin());
        }

    private:
        static constexpr unsigned no_run = ~0u;

        // The error that ended the list, if any.
        enum class failure : u8 { none, oversubscribed, undefined, repeat_at_start };

        error failure_error() const {
            switch (failure_) {
                case failure::oversubscribed: return oversubscribed(Format::codec);
                case failure::undefined: return undefined_code(Format::codec);
                default: return repeat_at_start(Format::codec);
            }
        }

        auto fail(failure f) {
            failure_ = f;
            return crate::make_unexpected(failure_error());
        }

        template <class Bits>
        bool read_precode(Bits& bits, const byte*& in, const byte* end) {
            while (precode_filled_ < Format::precode_symbols) {
                u32 field = 0;
                if (!bits.peek(in, end, 4, field)) return false;
                if (!Format::precode_zero_runs || field != 15) {
                    bits.discard(4);
                    precode_lengths_[precode_filled_++] = static_cast<u8>(field);
                    continue;
                }
                // 15 and the field after it are taken together, so a pause between them
                // needs no state of its own.
                if (!bits.peek(in, end, 8, field)) return false;
                bits.discard(8);
                const unsigned zeros = field & 15;
                if (zeros == 0) {
                    precode_lengths_[precode_filled_++] = 15;
                    continue;
                }
                const unsigned n = std::min(zeros + 2, Format::precode_symbols - precode_filled_);
                std::fill_n(precode_lengths_.begin() + precode_filled_, n, u8{0});
                precode_filled_ += n;
            }
            return true;
        }

        prefix_code<Format::precode_symbols> precode_;
        std::array<u8, Format::precode_symbols> precode_lengths_{};
        std::array<u8, capacity> list_{};
        std::array<u8, Format::relative ? capacity : 0> previous_{};
        unsigned count_ = 0;
        unsigned filled_ = 0;
        unsigned precode_filled_ = 0;
        unsigned pending_run_ = no_run;
        bool precode_ready_ = false;
        failure failure_ = failure::none;
    };

    namespace detail {
        // Builds each code from its part of `list`, parts in order. Either every part can be
        // built and every code is rebuilt, or none changes: a table set that fails is never in
        // force.
        template <class... Codes>
        void_result_t build_parts(std::string_view codec, std::span<const u8> list, Codes&... codes) {
            const auto wrong_size = [&] {
                return crate::make_unexpected(error{error_code::InvalidParameter,
                                                    std::string(codec) + " code lengths: wrong list size"});
            };
            const std::array<unsigned, sizeof...(Codes)> sizes{codes.first...};
            const std::array<unsigned, sizeof...(Codes)> alphabets{
                std::remove_reference_t<decltype(codes.second)>::symbols...};
            size_t total = 0;
            for (size_t i = 0; i < sizes.size(); ++i) {
                if (sizes[i] > alphabets[i]) return wrong_size();
                total += sizes[i];
            }
            if (list.size() != total) return wrong_size();

            // Sizes are right, so a part that cannot be built does not fit.
            size_t at = 0;
            bool all_buildable = true;
            const auto check_one = [&](const auto& part) {
                all_buildable = all_buildable && part.second.can_build(list.subspan(at, part.first));
                at += part.first;
            };
            (check_one(codes), ...);
            if (!all_buildable) return crate::make_unexpected(oversubscribed(codec));

            // build() fails exactly when can_build() does, so every part builds.
            at = 0;
            bool all_built = true;
            const auto build_one = [&](auto& part) {
                all_built = part.second.build(list.subspan(at, part.first)) && all_built;
                at += part.first;
            };
            (build_one(codes), ...);
            if (!all_built) return crate::make_unexpected(oversubscribed(codec));
            return {};
        }

        template <class Code>
        std::pair<unsigned, Code&> part(unsigned size, Code& code) {
            return {size, code};
        }
    } // namespace detail

    // The codes of a RAR 5.0 table set (rar5.md section 4, step 3).
    struct v5_code_set {
        prefix_code<v5::main_symbols> main;
        prefix_code<v5::distance_symbols_v70> distance;
        prefix_code<v5::alignment_symbols> alignment;
        prefix_code<v5::length_symbols> length;
    };

    // Build a RAR 5.0 table set from a complete list of v5::list_size(distance_symbols)
    // lengths, distance_symbols being 64 or 80 (rar5.md section 2). On error the set stays as
    // it was (rar5.md section 10).
    inline void_result_t build(v5_code_set& set, std::span<const u8> list, unsigned distance_symbols) {
        if (distance_symbols != v5::distance_symbols && distance_symbols != v5::distance_symbols_v70) {
            const std::string text = std::string(v5_lists::codec) + " code lengths: 64 or 80 distance slots";
            return crate::make_unexpected(error{error_code::InvalidParameter, text});
        }
        auto main = detail::part(v5::main_symbols, set.main);
        auto distance = detail::part(distance_symbols, set.distance);
        auto alignment = detail::part(v5::alignment_symbols, set.alignment);
        auto length = detail::part(v5::length_symbols, set.length);
        return detail::build_parts(v5_lists::codec, list, main, distance, alignment, length);
    }

    // The codes of a RAR 2.9 LZ block header (rar29-lz.md section 4.3).
    struct v29_code_set {
        prefix_code<v29::main_symbols> main;
        prefix_code<v29::distance_symbols> distance;
        prefix_code<v29::low_bits_symbols> low_bits;
        prefix_code<v29::repeat_length_symbols> repeat_length;
    };

    // Build a RAR 2.9 code set from a complete list of v29::list_size lengths. On error the
    // set stays as it was.
    inline void_result_t build(v29_code_set& set, std::span<const u8> list) {
        auto main = detail::part(v29::main_symbols, set.main);
        auto distance = detail::part(v29::distance_symbols, set.distance);
        auto low_bits = detail::part(v29::low_bits_symbols, set.low_bits);
        auto repeat_length = detail::part(v29::repeat_length_symbols, set.repeat_length);
        return detail::build_parts(v29_lists::codec, list, main, distance, low_bits, repeat_length);
    }

    // The codes of RAR 2.0 (rar20.md section 3): those of LZ mode and one per audio channel.
    // A channel that no audio header has covered keeps the empty code, so decoding from it is
    // the undefined-code error (rar20.md section 10).
    struct v20_code_set {
        prefix_code<v20::main_symbols> main;
        prefix_code<v20::distance_symbols> distance;
        prefix_code<v20::length_symbols> length;
        std::array<prefix_code<v20::channel_symbols>, v20::max_channels> channel;
    };

    // Build the LZ codes from a complete list of v20::lz_list_size lengths. On error nothing
    // changes.
    inline void_result_t build_lz(v20_code_set& set, std::span<const u8> list) {
        auto main = detail::part(v20::main_symbols, set.main);
        auto distance = detail::part(v20::distance_symbols, set.distance);
        auto length = detail::part(v20::length_symbols, set.length);
        return detail::build_parts(v20_lists::codec, list, main, distance, length);
    }

    // Build the codes of channels 0 to channels-1 from a complete list of
    // v20::audio_list_size(channels) lengths. On error nothing changes.
    inline void_result_t build_audio(v20_code_set& set, std::span<const u8> list, unsigned channels) {
        constexpr unsigned size = v20::channel_symbols;
        auto c0 = detail::part(size, set.channel[0]);
        auto c1 = detail::part(size, set.channel[1]);
        auto c2 = detail::part(size, set.channel[2]);
        auto c3 = detail::part(size, set.channel[3]);
        switch (channels) {
            case 1: return detail::build_parts(v20_lists::codec, list, c0);
            case 2: return detail::build_parts(v20_lists::codec, list, c0, c1);
            case 3: return detail::build_parts(v20_lists::codec, list, c0, c1, c2);
            case 4: return detail::build_parts(v20_lists::codec, list, c0, c1, c2, c3);
            default:
                return crate::make_unexpected(error{error_code::InvalidParameter, "RAR 2.0 audio: 1 to 4 channels"});
        }
    }
} // namespace crate::rar_codes
