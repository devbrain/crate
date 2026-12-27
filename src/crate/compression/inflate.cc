// Public header
#include <crate/compression/inflate.hh>
#include "crate/compression/deflate_stream.hh"
#include "crate/compression/codec_stream.hh"
#include "crate/core/crc.hh"

#include <bstream/span_reader.hh>

#include <algorithm>
#include <array>
#include <cstring>
#include <string>

namespace crate {

namespace detail {

// A DEFLATE decoder (RFC 1951) that accepts what zlib's inflate accepts, apart from
// literal/length symbols 286 and 287 and distance symbols 30 and 31 declared with zero
// lengths, which old PKZIP versions wrote and which stay accepted. It checks every code
// before decoding with it and every symbol and distance it decodes, so its verdict does
// not depend on how the input is split.
namespace {
    constexpr unsigned MAX_CODE_BITS = 15;
    constexpr size_t HISTORY = 32768;
    constexpr unsigned LITERALS = 288;
    constexpr unsigned DISTANCES = 32;
    constexpr unsigned CODE_LENGTHS = 19;
    constexpr unsigned END_OF_BLOCK = 256;
    constexpr unsigned LONGEST_MATCH = 258;

    constexpr std::array<u16, 29> LENGTH_BASE{3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                              31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
    constexpr std::array<u8, 29> LENGTH_EXTRA{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2,
                                              2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
    constexpr std::array<u16, 30> DISTANCE_BASE{1,    2,    3,    4,    5,    7,    9,    13,    17,    25,
                                                33,   49,   65,   97,   129,  193,  257,  385,   513,   769,
                                                1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
    constexpr std::array<u8, 30> DISTANCE_EXTRA{0, 0, 0, 0, 1, 1, 2, 2, 3,  3,  4,  4,  5,  5,  6,
                                                6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};
    constexpr std::array<u8, CODE_LENGTHS> CODE_LENGTH_ORDER{16, 17, 18, 0, 8,  7, 9,  6, 10, 5,
                                                             11, 4,  12, 3, 13, 2, 14, 1, 15};

    // Table entries: the symbol in the high 16 bits and the code's length in the low 6,
    // zero where no code begins. Codes longer than the root table's index continue in a
    // subtable: the root entry holds its offset, SUBTABLE and the subtable's index width.
    constexpr u32 LENGTH_MASK = 63;
    constexpr u32 SUBTABLE = 64;

    // A canonical Huffman code, decoded in one or two table lookups; the counts per
    // length decode codes bit by bit where the input ends before a whole code.
    template<unsigned ROOT, size_t SIZE>
    struct huffman_code {
        std::array<u16, MAX_CODE_BITS + 1> count{};
        std::array<u16, LITERALS> symbol{}; // in code order
        std::array<u32, SIZE> table{};      // the root table, then subtables
        unsigned longest = 0;

        // The entry for the next input bits; zero, or a code that may be longer than the
        // bits actually buffered.
        [[nodiscard]] u32 lookup(u64 bits) const {
            u32 entry = table[bits & ((1u << ROOT) - 1)];
            if (entry & SUBTABLE) {
                entry = table[(entry >> 16) + ((bits >> ROOT) & ((1u << ((entry >> 8) & 15)) - 1))];
            }
            return entry;
        }

        // zlib's rules (inftrees.c): no code may be over-subscribed, and a code may be
        // incomplete only when it is empty or, except for the code-length code, a single
        // one-bit code. Returns whether the lengths make such a code.
        bool build(const u8* lengths, unsigned symbols, bool code_lengths) {
            count.fill(0);
            for (unsigned s = 0; s < symbols; ++s) ++count[lengths[s]];
            count[0] = 0;
            int left = 1;
            longest = 0;
            for (unsigned length = 1; length <= MAX_CODE_BITS; ++length) {
                left = 2 * left - count[length];
                if (left < 0) return false;
                if (count[length]) longest = length;
            }
            if (left > 0 && longest != 0 && (code_lengths || longest != 1)) return false;

            std::array<u16, MAX_CODE_BITS + 2> offset{};
            for (unsigned length = 1; length <= MAX_CODE_BITS; ++length) {
                offset[length + 1] = static_cast<u16>(offset[length] + count[length]);
            }
            for (unsigned s = 0; s < symbols; ++s) {
                if (lengths[s]) symbol[offset[lengths[s]]++] = static_cast<u16>(s);
            }
            fill_tables();
            return true;
        }

    private:
        // Canonical codes in order share their first ROOT bits in runs, one subtable per
        // run, sized as zlib sizes it from the codes still to come. A run that does not
        // fit leaves its root entry zero, and those codes decode bit by bit.
        void fill_tables() {
            constexpr unsigned ROOT_SIZE = 1u << ROOT;
            std::fill_n(table.begin(), ROOT_SIZE, u32{0});
            std::array<u16, MAX_CODE_BITS + 1> to_come = count;
            size_t next = ROOT_SIZE;
            unsigned run = ROOT_SIZE; // the root index of the current run, none yet
            size_t sub = 0;           // its subtable, 0 if it did not fit
            unsigned sub_bits = 0;
            unsigned code = 0;
            unsigned index = 0;
            for (unsigned length = 1; length <= longest; ++length) {
                for (unsigned i = 0; i < count[length]; ++i, ++code) {
                    // Input bits arrive least significant first, codes most significant first.
                    unsigned reversed = 0;
                    for (unsigned b = 0; b < length; ++b) reversed |= ((code >> b) & 1u) << (length - 1 - b);
                    const u32 entry = u32{symbol[index++]} << 16 | length;
                    if (length <= ROOT) {
                        for (unsigned at = reversed; at < ROOT_SIZE; at += 1u << length) table[at] = entry;
                        --to_come[length];
                        continue;
                    }
                    const unsigned low = reversed & (ROOT_SIZE - 1);
                    if (low != run) {
                        run = low;
                        sub_bits = length - ROOT;
                        int room = 1 << sub_bits;
                        while (sub_bits + ROOT < longest) {
                            room -= to_come[sub_bits + ROOT];
                            if (room <= 0) break;
                            ++sub_bits;
                            room <<= 1;
                        }
                        sub = 0;
                        if (next + (size_t{1} << sub_bits) <= SIZE) {
                            sub = next;
                            next += size_t{1} << sub_bits;
                            std::fill_n(table.begin() + static_cast<std::ptrdiff_t>(sub), size_t{1} << sub_bits, u32{0});
                            table[low] = static_cast<u32>(sub) << 16 | sub_bits << 8 | SUBTABLE;
                        }
                    }
                    if (sub) {
                        for (unsigned at = reversed >> ROOT; at < (1u << sub_bits); at += 1u << (length - ROOT)) {
                            table[sub + at] = entry;
                        }
                    }
                    --to_come[length];
                }
                code <<= 1;
            }
        }
    };

    // Root tables of 10 and 8 bits; 1334 and 402 entries hold every code of up to 288 and
    // 32 symbols (zlib's examples/enough.c).
    using literal_code = huffman_code<10, 1334>;
    using distance_code = huffman_code<8, 402>;
    using length_code = huffman_code<7, 128>;

    constexpr int NEED_BITS = -1;
    constexpr int UNUSED_CODE = -2;

    // Adler-32 (RFC 1950), summed in runs of at most 5552 bytes so the sums fit 32 bits.
    u32 adler_32(u32 adler, const byte* data, size_t size) {
        constexpr u32 BASE = 65521;
        u32 a = adler & 0xffff;
        u32 b = adler >> 16;
        while (size) {
            const size_t run = std::min<size_t>(size, 5552);
            for (size_t i = 0; i < run; ++i) {
                a += data[i];
                b += a;
            }
            a %= BASE;
            b %= BASE;
            data += run;
            size -= run;
        }
        return b << 16 | a;
    }

    // The codes of block type 1. They give codes to literal/length symbols 286 and 287
    // and to distance symbols 30 and 31, which the data must not use.
    struct fixed_codes {
        literal_code literals;
        distance_code distances;

        fixed_codes() {
            std::array<u8, LITERALS> lengths{};
            std::fill(lengths.begin(), lengths.begin() + 144, u8{8});
            std::fill(lengths.begin() + 144, lengths.begin() + 256, u8{9});
            std::fill(lengths.begin() + 256, lengths.begin() + 280, u8{7});
            std::fill(lengths.begin() + 280, lengths.end(), u8{8});
            literals.build(lengths.data(), LITERALS, false);
            lengths.fill(5);
            distances.build(lengths.data(), DISTANCES, false);
        }
    };

    const fixed_codes& fixed() {
        static const fixed_codes codes;
        return codes;
    }
}

// The decoder, window included, in one object, which the public wrappers hold as their
// only allocation. Streams decode into a 64 KiB ring, twice the longest distance, where
// output waits for a destination with room. MSZIP frames decode after 32 KiB of history
// into a flat buffer instead, so a distance may reach only into that history and a frame
// cannot exceed 32 KiB.
struct deflate_stream::state {
    explicit state(format wrapper) : zlib(wrapper == format::zlib), frames(wrapper == format::mszip) { reset(); }

    enum class step : u8 {
        zlib_header, block_header, stored_lengths, stored_copy, table_sizes, code_length_code, code_lengths,
        code_length_repeat, literal, length_extra, distance, distance_extra, match, trailer, done
    };

    // Why a decoding run stopped.
    enum class stop : u8 { input, window, end, failed };

    // The input of one decode() call. Bytes move into the bit buffer as decoding needs
    // them; `buffered` counts those this call moved, which may be handed back unread.
    struct source {
        const byte* next;
        const byte* end;
        size_t buffered = 0;
    };

    const bool zlib;
    const bool frames;
    std::array<byte, 2 * HISTORY> window;
    size_t position = 0; // where the next byte goes
    size_t pending = 0;  // bytes before `position` not yet returned
    u64 total = 0;       // bytes decoded since reset()
    size_t unsummed = 0; // bytes decoded since the Adler-32 was last updated
    u32 adler = 1;
    u64 bits = 0;
    unsigned bit_count = 0;

    step at = step::block_header;
    bool final_block = false;
    const literal_code* literals = nullptr;
    const distance_code* distances = nullptr;
    literal_code dynamic_literals;
    distance_code dynamic_distances;
    length_code lengths_code;
    std::array<u8, LITERALS + DISTANCES> lengths{};
    unsigned literal_count = 0, distance_count = 0, length_count = 0, lengths_read = 0;
    unsigned symbol = 0;  // the symbol whose extra bits come next
    size_t remaining = 0; // bytes left of a stored block or a match
    size_t back = 0;      // the match distance

    failure last = failure::none;
    const char* message = nullptr;

    void reset() {
        window.fill(0);
        position = frames ? HISTORY : 0;
        total = 0;
        restart();
    }

    void restart() {
        if (frames) {
            // As in libmspack, the next frame reads the window by position: this frame's
            // bytes from the start, then what earlier frames left beyond its end. After a
            // full 32 KiB frame that is the last 32 KiB of output.
            std::memmove(window.data(), window.data() + HISTORY, position - HISTORY);
            position = HISTORY;
        }
        pending = 0;
        unsummed = 0;
        adler = 1;
        bits = 0;
        bit_count = 0;
        at = zlib ? step::zlib_header : step::block_header;
        final_block = false;
        remaining = 0;
        last = failure::none;
        message = nullptr;
    }

    // A failure stands until reset() or restart().
    stop failing(failure why, const char* text) {
        last = why;
        message = text;
        return stop::failed;
    }

    [[nodiscard]] result_t<stream_result> failed() const {
        return make_unexpected(
            error{last == failure::truncated ? error_code::InputBufferUnderflow : error_code::CorruptData, message});
    }

    // Whether `count` bits are buffered, moving input bytes in as needed.
    bool need(source& in, unsigned count) {
        while (bit_count < count) {
            if (in.next == in.end) return false;
            bits |= u64{*in.next++} << bit_count;
            bit_count += 8;
            ++in.buffered;
        }
        return true;
    }

    u32 take(unsigned count) {
        const auto value = static_cast<u32>(bits & ((u64{1} << count) - 1));
        bits >>= count;
        bit_count -= count;
        return value;
    }

    // The next symbol of `code`; NEED_BITS, or UNUSED_CODE for bits no code begins with.
    template<class Code>
    int decode(source& in, const Code& code) {
        while (bit_count <= 56 && in.next != in.end) {
            bits |= u64{*in.next++} << bit_count;
            bit_count += 8;
            ++in.buffered;
        }
        const u32 entry = code.lookup(bits);
        if (entry && (entry & LENGTH_MASK) <= bit_count) {
            take(entry & LENGTH_MASK);
            return static_cast<int>(entry >> 16);
        }
        // zlib reads a bit before it finds that an empty code has no symbols.
        if (!code.longest) return bit_count ? UNUSED_CODE : NEED_BITS;
        int value = 0;
        int first = 0;
        int index = 0;
        for (unsigned length = 1; length <= code.longest; ++length) {
            if (length > bit_count) return NEED_BITS;
            value |= static_cast<int>((bits >> (length - 1)) & 1);
            const int count = code.count[length];
            if (value - count < first) {
                take(length);
                return code.symbol[static_cast<size_t>(index + value - first)];
            }
            index += count;
            first = (first + count) << 1;
            value <<= 1;
        }
        return UNUSED_CODE;
    }

    // Room for output before it would overwrite bytes not yet returned or, for a frame,
    // run past the frame buffer.
    [[nodiscard]] size_t room() const { return frames ? window.size() - position : window.size() - pending; }

    void advance(size_t count) {
        position = frames ? position + count : (position + count) & (window.size() - 1);
        pending += count;
        total += count;
        unsummed += count;
    }

    // Returns pending output to `output` and how much it returned.
    size_t deliver(mutable_byte_span output) {
        size_t delivered = 0;
        while (pending && delivered < output.size()) {
            const size_t start = frames ? position - pending : (position - pending) & (window.size() - 1);
            const size_t count = std::min({pending, output.size() - delivered, window.size() - start});
            std::memcpy(output.data() + delivered, window.data() + start, count);
            delivered += count;
            pending -= count;
        }
        return delivered;
    }

    // Adds the output decoded since the last call to the Adler-32. A run decodes at most
    // the window's size, so its output is still there.
    void sum() {
        if (!zlib) return;
        size_t count = unsummed;
        size_t start = (position - count) & (window.size() - 1);
        while (count) {
            const size_t run = std::min(count, window.size() - start);
            adler = adler_32(adler, window.data() + start, run);
            start = (start + run) & (window.size() - 1);
            count -= run;
        }
        unsummed = 0;
    }

    // Copies `count` bytes from `back` before the output; the window has room for them.
    void copy_back(size_t count) {
        if (frames || (back <= position && position + count <= window.size())) {
            byte* to = window.data() + position;
            const byte* from = to - back;
            if (back >= count) {
                std::memcpy(to, from, count);
            } else {
                for (size_t i = 0; i < count; ++i) to[i] = from[i];
            }
        } else {
            const size_t mask = window.size() - 1;
            for (size_t i = 0; i < count; ++i) window[(position + i) & mask] = window[(position + i - back) & mask];
        }
        advance(count);
    }

    enum class fast_end : u8 { slow, step_changed, failed };

    // Eight input bytes, the first in the low bits.
    static u64 load_64(const byte* p) {
        u64 word = 0;
        for (unsigned i = 0; i < 8; ++i) word |= u64{p[i]} << (8 * i);
        return word;
    }

    // Copies a match from `back` bytes before `to`, both in the window. It may write up to
    // 7 bytes past the match, which the caller has room for and overwrites later.
    static void copy_match(byte* to, size_t back, size_t count) {
        const byte* from = to - back;
        byte* const end = to + count;
        if (back >= 8) {
            // Each 8 bytes read were written before.
            do {
                std::memcpy(to, from, 8);
                to += 8;
                from += 8;
            } while (to < end);
        } else if (back == 1) {
            std::memset(to, *from, count);
        } else {
            do *to++ = *from++;
            while (to < end);
        }
    }

    // Decodes literals and matches while the input holds 8 more bytes and the window
    // has room in one piece for the longest match and 8 bytes beyond it. Codes the tables
    // do not define, codes longer than the input and the end of the block go to the
    // general path, which decides them.
    fast_end fast_symbols(source& in) {
        constexpr size_t SLACK = LONGEST_MATCH + 8;
        if (in.end - in.next < 8) return fast_end::slow;
        const size_t free = frames ? window.size() - position : std::min(window.size() - position, room());
        if (free < SLACK) return fast_end::slow;
        byte* const base = window.data();
        byte* const start = base + position;
        byte* const out_limit = start + (free - SLACK);
        byte* out = start;
        const byte* const in_limit = in.end - 8;
        const byte* next = in.next;
        // Above `count`, `buffer` holds zeros or the bits of the bytes at `next`, which
        // the next refill ORs in again; neither leaves this function.
        u64 buffer = bits;
        unsigned count = bit_count;
        auto consume = [&](unsigned n) {
            buffer >>= n;
            count -= n;
        };
        fast_end result = fast_end::slow;
        while (out <= out_limit && next <= in_limit) {
            // At least 56 bits: a length code, a distance code and their extra bits take at
            // most 48.
            buffer |= load_64(next) << count;
            next += (63 - count) >> 3;
            count |= 56;
            const u32 entry = literals->lookup(buffer);
            const unsigned value = entry >> 16;
            if (!entry || value == END_OF_BLOCK) break;
            if (value < 256) {
                consume(entry & LENGTH_MASK);
                *out++ = static_cast<byte>(value);
                continue;
            }
            if (value >= 286) {
                failing(failure::corrupt, "DEFLATE data uses literal/length symbol 286 or 287");
                result = fast_end::failed;
                break;
            }
            consume(entry & LENGTH_MASK);
            const unsigned length_extra = LENGTH_EXTRA[value - 257];
            const size_t length = LENGTH_BASE[value - 257] + static_cast<u32>(buffer & ((u64{1} << length_extra) - 1));
            consume(length_extra);
            const u32 distance_entry = distances->lookup(buffer);
            if (!distance_entry) {
                remaining = length;
                at = step::distance;
                result = fast_end::step_changed;
                break;
            }
            const unsigned distance = distance_entry >> 16;
            if (distance >= 30) {
                failing(failure::distance, "DEFLATE data uses distance symbol 30 or 31");
                result = fast_end::failed;
                break;
            }
            consume(distance_entry & LENGTH_MASK);
            const unsigned distance_extra = DISTANCE_EXTRA[distance];
            back = DISTANCE_BASE[distance] + static_cast<u32>(buffer & ((u64{1} << distance_extra) - 1));
            consume(distance_extra);
            const auto offset = static_cast<size_t>(out - base);
            if (back > total + (offset - position)) {
                failing(failure::corrupt, "DEFLATE match distance reaches before the data");
                result = fast_end::failed;
                break;
            }
            if (back <= offset) {
                copy_match(out, back, length);
            } else {
                // The match starts before the end of the ring.
                const size_t mask = window.size() - 1;
                for (size_t i = 0; i < length; ++i) out[i] = base[(offset + i - back) & mask];
            }
            out += length;
        }
        const auto produced = static_cast<size_t>(out - start);
        position = frames ? position + produced : (position + produced) & (window.size() - 1);
        pending += produced;
        total += produced;
        unsummed += produced;
        in.buffered += static_cast<size_t>(next - in.next);
        in.next = next;
        bit_count = count;
        bits = buffer & ((u64{1} << count) - 1);
        return result;
    }

    // Whether a frame has no room for another byte.
    [[nodiscard]] bool frame_full() const { return frames && position == window.size(); }

    stop oversized() { return failing(failure::oversized, "DEFLATE frame exceeds 32 KiB"); }

    // deflate_stream::decode().
    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final);

    // Decodes into the window until the input runs out, the window is full, the stream
    // ends or it fails.
    stop run(source& in) {
        for (;;) {
            switch (at) {
                case step::zlib_header: {
                    if (!need(in, 16)) return stop::input;
                    const u32 cmf = take(8);
                    const u32 flg = take(8);
                    if ((cmf << 8 | flg) % 31) return failing(failure::corrupt, "Invalid zlib header check");
                    if ((cmf & 15) != 8) return failing(failure::corrupt, "zlib stream is not DEFLATE");
                    if (cmf >> 4 > 7) return failing(failure::corrupt, "Invalid zlib window size");
                    if (flg & 0x20) return failing(failure::corrupt, "zlib preset dictionaries are not supported");
                    at = step::block_header;
                    break;
                }
                case step::block_header: {
                    if (!need(in, 3)) return stop::input;
                    final_block = take(1);
                    switch (take(2)) {
                        case 0:
                            take(bit_count % 8);
                            at = step::stored_lengths;
                            break;
                        case 1:
                            literals = &fixed().literals;
                            distances = &fixed().distances;
                            at = step::literal;
                            break;
                        case 2:
                            at = step::table_sizes;
                            break;
                        default:
                            return failing(failure::reserved_block, "Reserved DEFLATE block type");
                    }
                    break;
                }
                case step::stored_lengths: {
                    if (!need(in, 32)) return stop::input;
                    const u32 length = take(16);
                    if (take(16) != (~length & 0xffff)) {
                        return failing(failure::corrupt, "Invalid DEFLATE stored block length");
                    }
                    remaining = length;
                    at = step::stored_copy;
                    break;
                }
                case step::stored_copy: {
                    // Bytes already buffered come first, then the input itself.
                    for (; remaining && bit_count >= 8; --remaining) {
                        if (frame_full()) return oversized();
                        if (!room()) return stop::window;
                        window[position] = static_cast<byte>(take(8));
                        advance(1);
                    }
                    while (remaining) {
                        if (in.next == in.end) return stop::input;
                        if (frame_full()) return oversized();
                        if (!room()) return stop::window;
                        const size_t count = std::min({remaining, room(), window.size() - position,
                                                       static_cast<size_t>(in.end - in.next)});
                        std::memcpy(window.data() + position, in.next, count);
                        in.next += count;
                        advance(count);
                        remaining -= count;
                    }
                    at = final_block ? step::trailer : step::block_header;
                    break;
                }
                case step::table_sizes: {
                    if (!need(in, 14)) return stop::input;
                    literal_count = take(5) + 257;
                    distance_count = take(5) + 1;
                    length_count = take(4) + 4;
                    lengths.fill(0);
                    lengths_read = 0;
                    at = step::code_length_code;
                    break;
                }
                case step::code_length_code: {
                    for (; lengths_read < length_count; ++lengths_read) {
                        if (!need(in, 3)) return stop::input;
                        lengths[CODE_LENGTH_ORDER[lengths_read]] = static_cast<u8>(take(3));
                    }
                    if (!lengths_code.build(lengths.data(), CODE_LENGTHS, true)) {
                        return failing(failure::corrupt, "Invalid DEFLATE code-length code");
                    }
                    lengths.fill(0);
                    lengths_read = 0;
                    at = step::code_lengths;
                    break;
                }
                case step::code_lengths: {
                    while (lengths_read < literal_count + distance_count) {
                        int value = 0;
                        if (!lengths_code.longest) {
                            // As in zlib, an empty code-length code reads every length as zero,
                            // one bit each; the missing end-of-block code then fails the block.
                            if (!need(in, 1)) return stop::input;
                            take(1);
                        } else {
                            value = decode(in, lengths_code);
                            if (value == NEED_BITS) return stop::input;
                        }
                        if (value < 16) {
                            lengths[lengths_read++] = static_cast<u8>(value);
                            continue;
                        }
                        symbol = static_cast<unsigned>(value);
                        break;
                    }
                    if (lengths_read < literal_count + distance_count) {
                        at = step::code_length_repeat;
                        break;
                    }
                    if (literal_count > 286 &&
                        std::any_of(lengths.begin() + 286, lengths.begin() + literal_count, [](u8 l) { return l; })) {
                        return failing(failure::corrupt, "DEFLATE table gives a code to literal/length symbol 286 or 287");
                    }
                    const auto* distance_lengths = lengths.data() + literal_count;
                    if (std::any_of(distance_lengths + std::min(distance_count, 30u), distance_lengths + distance_count,
                                    [](u8 l) { return l; })) {
                        return failing(failure::corrupt, "DEFLATE table gives a code to distance symbol 30 or 31");
                    }
                    if (!lengths[END_OF_BLOCK]) return failing(failure::corrupt, "DEFLATE block has no end-of-block code");
                    if (!dynamic_literals.build(lengths.data(), literal_count, false)) {
                        return failing(failure::corrupt, "Invalid DEFLATE literal/length code");
                    }
                    if (!dynamic_distances.build(distance_lengths, distance_count, false)) {
                        return failing(failure::corrupt, "Invalid DEFLATE distance code");
                    }
                    literals = &dynamic_literals;
                    distances = &dynamic_distances;
                    at = step::literal;
                    break;
                }
                case step::code_length_repeat: {
                    const unsigned extra = symbol == 16 ? 2 : symbol == 17 ? 3 : 7;
                    if (!need(in, extra)) return stop::input;
                    const unsigned count = take(extra) + (symbol == 18 ? 11 : 3);
                    if ((symbol == 16 && !lengths_read) || lengths_read + count > literal_count + distance_count) {
                        return failing(failure::corrupt, "Invalid DEFLATE code-length repeat");
                    }
                    const u8 value = symbol == 16 ? lengths[lengths_read - 1] : 0;
                    std::fill_n(lengths.begin() + lengths_read, count, value);
                    lengths_read += count;
                    at = step::code_lengths;
                    break;
                }
                case step::literal: {
                    const auto fast = fast_symbols(in);
                    if (fast == fast_end::failed) return stop::failed;
                    if (fast == fast_end::step_changed) break;
                    // One symbol at a time. A frame may end on its last byte; a stream
                    // waits for room.
                    if (!frames && !room()) return stop::window;
                    const int value = decode(in, *literals);
                    if (value == NEED_BITS) return stop::input;
                    if (value == UNUSED_CODE) {
                        return failing(failure::corrupt, "DEFLATE data uses a literal/length code its table does not define");
                    }
                    if (value < 256) {
                        if (frame_full()) return oversized();
                        window[position] = static_cast<byte>(value);
                        advance(1);
                    } else if (value == END_OF_BLOCK) {
                        at = final_block ? step::trailer : step::block_header;
                    } else if (value >= 286) {
                        return failing(failure::corrupt, "DEFLATE data uses literal/length symbol 286 or 287");
                    } else {
                        symbol = static_cast<unsigned>(value - 257);
                        at = step::length_extra;
                    }
                    break;
                }
                case step::length_extra: {
                    if (!need(in, LENGTH_EXTRA[symbol])) return stop::input;
                    remaining = LENGTH_BASE[symbol] + take(LENGTH_EXTRA[symbol]);
                    at = step::distance;
                    break;
                }
                case step::distance: {
                    const int value = decode(in, *distances);
                    if (value == NEED_BITS) return stop::input;
                    // zlib calls both an invalid distance code.
                    if (value == UNUSED_CODE) {
                        return failing(failure::distance, "DEFLATE data uses a distance code its table does not define");
                    }
                    if (value >= 30) return failing(failure::distance, "DEFLATE data uses distance symbol 30 or 31");
                    symbol = static_cast<unsigned>(value);
                    at = step::distance_extra;
                    break;
                }
                case step::distance_extra: {
                    if (!need(in, DISTANCE_EXTRA[symbol])) return stop::input;
                    back = DISTANCE_BASE[symbol] + take(DISTANCE_EXTRA[symbol]);
                    // Frames may reach into earlier frames, but like a stream only as far as
                    // the output since reset(); zlib's verdict, not libmspack's zeros.
                    if (back > total) {
                        return failing(failure::corrupt, "DEFLATE match distance reaches before the data");
                    }
                    at = step::match;
                    break;
                }
                case step::match: {
                    while (remaining) {
                        if (frame_full()) return oversized();
                        if (!room()) return stop::window;
                        const size_t count = std::min(remaining, room());
                        copy_back(count);
                        remaining -= count;
                    }
                    at = step::literal;
                    break;
                }
                case step::trailer: {
                    if (zlib) {
                        take(bit_count % 8);
                        if (!need(in, 32)) return stop::input;
                        u32 expected = 0;
                        for (int i = 0; i < 4; ++i) expected = expected << 8 | take(8);
                        sum();
                        if (expected != adler) return failing(failure::corrupt, "zlib Adler-32 mismatch");
                    }
                    at = step::done;
                    return stop::end;
                }
                case step::done:
                    return stop::end;
            }
        }
    }
};

result_t<stream_result> deflate_stream::state::decode(byte_span input, mutable_byte_span output, bool final) {
    auto& s = *this;
    if (s.last != failure::none) return s.failed();
    state::source in{input.data(), input.data() + input.size()};
    size_t written = 0;
    bool starved = false;
    // Whole bytes this call moved into the bit buffer and did not use stay unread: the
    // caller offers them again, and after the stream they belong to what follows it.
    auto unread = [&] {
        const size_t whole = std::min<size_t>(s.bit_count / 8, in.buffered);
        s.bit_count -= static_cast<unsigned>(8 * whole);
        if (s.bit_count < 64) s.bits &= (u64{1} << s.bit_count) - 1;
        in.next -= whole;
        return static_cast<size_t>(in.next - input.data());
    };
    for (;;) {
        written += s.deliver(output.subspan(written));
        if (s.pending) return stream_result::need_output(unread(), written);
        if (s.at == state::step::done) return stream_result::done(unread(), written);
        if (starved) {
            if (final) {
                s.failing(failure::truncated, "Incomplete DEFLATE stream");
                return s.failed();
            }
            return stream_result::need_input(input.size(), written);
        }
        const auto stopped = s.run(in);
        if (stopped == state::stop::failed) return s.failed();
        s.sum();
        starved = stopped == state::stop::input;
    }
}

deflate_stream::deflate_stream(format wrapper) : state_(std::make_unique<state>(wrapper)) {}

deflate_stream::~deflate_stream() = default;

void deflate_stream::reset() { state_->reset(); }

void deflate_stream::restart() { state_->restart(); }

deflate_stream::failure deflate_stream::last_failure() const { return state_->last; }

result_t<stream_result> deflate_stream::decode(byte_span input, mutable_byte_span output, bool final) {
    return state_->decode(input, output, final);
}

} // namespace detail

namespace {
using detail::deflate_stream;
}

struct inflate_decompressor::impl : deflate_stream::state {
    impl() : state(deflate_stream::format::raw) {}
};

inflate_decompressor::inflate_decompressor() : pimpl_(std::make_unique<impl>()) {}
inflate_decompressor::~inflate_decompressor() = default;
void inflate_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> inflate_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(pimpl_->decode(input, output, input_finished));
}

struct zlib_decompressor::impl : deflate_stream::state {
    impl() : state(deflate_stream::format::zlib) {}
};

zlib_decompressor::zlib_decompressor() : pimpl_(std::make_unique<impl>()) {}
zlib_decompressor::~zlib_decompressor() = default;
void zlib_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> zlib_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(pimpl_->decode(input, output, input_finished));
}

struct gzip_decompressor::impl : deflate_stream::state {
    impl() : state(deflate_stream::format::raw) {}

    // Consume only header bytes. Optional fields can span any number of calls.
    struct header {
        size_t fixed = 0;
        u8 flags = 0;
        unsigned length_bytes = 0;
        unsigned extra = 0;
        unsigned crc_bytes = 0;

        bool complete() const { return fixed == 10 && flags == 0; }

        // Whether c continues the header; only the two signature bytes can fail.
        bool consume(byte c) {
            if (fixed < 10) {
                constexpr byte signature[] = {0x1f, 0x8b};
                if (fixed < 2 && c != signature[fixed]) return false;
                if (fixed == 3) flags = c & 0x1e;
                ++fixed;
            } else if (flags & 4) { // FEXTRA
                if (length_bytes < 2) {
                    extra |= static_cast<unsigned>(c) << (8 * length_bytes++);
                } else {
                    --extra;
                }
                if (length_bytes == 2 && extra == 0) flags ^= 4;
            } else if (flags & 0x18) { // FNAME, then FCOMMENT
                if (!c) flags ^= (flags & 8) ? 8 : 16;
            } else if (++crc_bytes == 2) { // FHCRC
                flags = 0;
            }
            return true;
        }
    } prefix;

    // The member's CRC-32 and length modulo 2^32, checked against its 8-byte trailer.
    crc_32 crc;
    u32 length = 0;
    bool body_done = false;
    std::array<byte, 8> trailer{};
    size_t trailer_bytes = 0;

    static constexpr detail::member_sequence::format members_format{
        "gzip", "member", 2, [](byte_span prefix) {
            constexpr byte magic[] = {0x1f, 0x8b};
            return std::equal(prefix.begin(), prefix.end(), magic);
        }};
    detail::codec_stream members{"gzip", &members_format};

    // Decode every member, each with its header, DEFLATE body and trailer. A member
    // fails rather than waiting at final input, so its outcome maps directly.
    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final) {
        return members.decode(
            input, output, final,
            [this, final](byte_span in, mutable_byte_span out) -> result_t<detail::library_call> {
                auto member = decode_member(in, out, final);
                if (!member) return make_unexpected(member.error());
                return detail::library_call{member->bytes_read, member->bytes_written, member->finished(),
                                            member->status == decode_status::needs_more_output};
            },
            [this] {
                start_member();
                return void_result_t{};
            });
    }

    result_t<stream_result> decode_member(byte_span input, mutable_byte_span output, bool final) {
        size_t consumed = 0;
        while (!prefix.complete()) {
            if (consumed == input.size()) {
                if (final) return make_unexpected(error{error_code::InputBufferUnderflow, "Truncated gzip header"});
                return stream_result::need_input(consumed, 0);
            }
            const byte c = input[consumed++];
            if (prefix.fixed == 2 && c != 8) {
                return make_unexpected(error{error_code::UnsupportedCompression,
                                             "Unsupported gzip compression method " + std::to_string(c)});
            }
            if (!prefix.consume(c)) {
                return make_unexpected(error{error_code::InvalidSignature, "Missing gzip signature"});
            }
        }

        size_t written = 0;
        if (!body_done) {
            auto result = state::decode(input.subspan(consumed), output, final);
            if (!result) return result;
            consumed += result->bytes_read;
            written = result->bytes_written;
            crc.update(output.first(written));
            length += static_cast<u32>(written);
            if (!result->finished()) return stream_result{consumed, written, result->status};
            body_done = true;
        }

        while (trailer_bytes < trailer.size()) {
            if (consumed == input.size()) {
                if (final) return make_unexpected(error{error_code::InputBufferUnderflow, "Truncated gzip trailer"});
                return stream_result::need_input(consumed, written);
            }
            trailer[trailer_bytes++] = input[consumed++];
        }
        bstream::span_reader fields(trailer);
        if (fields.read<u32>() != crc.finalize())
            return make_unexpected(error{error_code::InvalidChecksum, "gzip CRC-32 mismatch"});
        if (fields.read<u32>() != length)
            return make_unexpected(error{error_code::InvalidChecksum, "gzip ISIZE mismatch"});
        return stream_result::done(consumed, written);
    }

    void start_member() {
        state::reset();
        prefix = {};
        crc.reset();
        length = 0;
        body_done = false;
        trailer_bytes = 0;
    }

    void reset() {
        start_member();
        members.reset();
    }
};

gzip_decompressor::gzip_decompressor() : pimpl_(std::make_unique<impl>()) {}
gzip_decompressor::~gzip_decompressor() = default;
void gzip_decompressor::reset() { pimpl_->reset(); }

result_t<stream_result> gzip_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(pimpl_->decode(input, output, input_finished));
}

} // namespace crate
