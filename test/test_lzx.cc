#include "check_error.hh"
#include "finish_within.hh"
#include "lzx_stream.hh"
#include "test_streaming.hh"
#include <doctest/doctest.h>
#include <crate/compression/lzx.hh>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdlib>
#include <fstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace crate;
using namespace crate::test;

TEST_SUITE("LzxDecompressor") {
    TEST_CASE("LZX accepts exactly 15 to 21 window bits") {
        ::test::check_error(lzx_decompressor::create(14), error_code::InvalidParameter);
        for (unsigned bits = 15; bits <= 21; ++bits) CHECK(lzx_decompressor::create(bits));
        ::test::check_error(lzx_decompressor::create(22), error_code::InvalidParameter);
    }

    TEST_CASE("Empty input") {
        lzx_decompressor decompressor(17);
        std::array<u8, 0> data{};
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        // Empty input must either fail or produce 0 bytes
        CHECK((!result.has_value() || *result == 0));
    }

    TEST_CASE("Truncated input") {
        lzx_decompressor decompressor(17);
        // Just block type, no size
        std::array<u8, 1> data = {0x01};
        std::array<u8, 16> output{};

        auto result = decompressor.decompress(data, output);
        CHECK_FALSE(result.has_value());
    }

    TEST_CASE("A zero-length block is empty") {
        // As in libmspack, the next block header follows at once.
        lzx_decompressor decoder(15);
        const byte_vector text{'a', 'b', 'c'};
        lzx_bits bits;
        bits.header(0);
        SUBCASE("Verbatim") {
            lzx_verbatim block{bits, {'a', 'b', 'c', 'd', 256, 263, 288, 295}, {0, 1}, {}};
            block.begin(0);
        }
        SUBCASE("Uncompressed") {
            bits.raw({});
        }
        bits.raw(text);
        check_splits(decoder, bits.data, text);
    }
}

namespace {
    // Canonical codes, by length and then symbol, for a tree's code lengths.
    std::vector<std::pair<u32, unsigned>> canonical(const std::vector<u8>& lengths) {
        std::vector<std::pair<u32, unsigned>> codes(lengths.size());
        u32 code = 0;
        for (unsigned length = 1; length <= 16; ++length) {
            for (size_t symbol = 0; symbol < lengths.size(); ++symbol) {
                if (lengths[symbol] == length) codes[symbol] = {code++, length};
            }
            code <<= 1;
        }
        return codes;
    }

    // Code lengths that make a complete code of two or more symbols.
    std::vector<u8> complete_lengths(size_t size, const std::vector<unsigned>& symbols) {
        unsigned bits = 1;
        while ((size_t{1} << bits) < symbols.size()) ++bits;
        size_t shorter = (size_t{1} << bits) - symbols.size();
        std::vector<u8> lengths(size, 0);
        for (auto s : symbols) {
            lengths[s] = static_cast<u8>(shorter ? bits - 1 : bits);
            if (shorter) --shorter;
        }
        return lengths;
    }

    // Writes the code lengths of symbols `first` to `end - 1` as libmspack's lzxd reads them,
    // with `state` its lengths so far: a pretree that is a complete code of the symbols used,
    // then a delta for each length, but from `run_start` one run of symbol 19 giving `run`
    // (4 or 5) symbols the length want[run_start], which may go on past `end`. `change`
    // names a change to the pretree.
    void put_lengths(lzx_bits& bits, std::vector<u8>& state, const std::vector<u8>& want, size_t first,
                     size_t end, size_t run_start, size_t run, std::string_view change) {
        if (!run) run_start = end;
        auto delta = [&](size_t x) { return static_cast<unsigned>((state[x] + 17 - want[x]) % 17); };
        std::vector<unsigned> used;
        auto use = [&](unsigned s) {
            if (std::find(used.begin(), used.end(), s) == used.end()) used.push_back(s);
        };
        for (size_t x = first; x < run_start; ++x) use(delta(x));
        if (run) {
            use(19);
            use(delta(run_start));
        }
        if (used.size() == 1) use(used[0] == 1 ? 2 : 1);
        auto pretree = complete_lengths(20, used);
        unsigned spare = 1;
        while (std::find(used.begin(), used.end(), spare) != used.end()) ++spare;
        if (change == "incomplete") ++*std::max_element(pretree.begin(), pretree.end());
        if (change == "long code") pretree[spare] = 7;
        if (change == "oversubscribed") pretree[spare] = 6;
        for (auto l : pretree) bits.put(l, 4);
        const auto codes = canonical(pretree);
        auto put = [&](unsigned s) { bits.put(codes[s].first, codes[s].second); };
        for (size_t x = first; x < run_start; ++x) {
            put(delta(x));
            state[x] = want[x];
        }
        if (run) {
            put(19);
            bits.put(static_cast<u32>(run - 4), 1);
            put(delta(run_start));
            std::fill_n(state.begin() + static_cast<std::ptrdiff_t>(run_start), run, want[run_start]);
        }
    }

    // A verbatim or aligned block of a 15-bit window: "abcd", then, unless the length tree
    // is empty, nine more 'd' from a match at R0 (1) whose length comes from the length
    // tree. The trees are complete codes but for the change the case's name gives.
    byte_vector tree_case_stream(std::string_view name) {
        // libmspack's lengths: its main tree has room for 290 position slots and its length
        // tree for 250 symbols, past which a run may go on by up to 50 lengths.
        std::vector<u8> main(256 + 290 * 8 + 64, 0), lengths(250 + 64, 0);
        for (unsigned s : {97u, 98u, 99u, 100u, 256u, 263u, 288u, 295u}) main[s] = 3;  // "abcd" and matches
        lengths[0] = lengths[1] = 1;
        size_t main_run_start = 0, main_run = 0, first_run_start = 0, first_run = 0;
        size_t length_run_start = 0, length_run = 0;
        std::string_view pretree;
        bool aligned = false, aligned_complete = true, match = true, short_match = false;
        if (name == "incomplete pretree") pretree = "incomplete";
        if (name == "oversubscribed pretree") pretree = "oversubscribed";
        if (name == "pretree with an unreachable long code") pretree = "long code";
        if (name == "incomplete main tree") main[295] = 0;
        if (name == "oversubscribed main tree") main['e'] = 3;
        if (name == "main tree oversubscribed at the table width") main['e'] = 12;
        if (name == "main tree with an unreachable long code") main['e'] = 13;
        if (name == "incomplete length tree") lengths[1] = 0;
        if (name == "empty length tree") lengths[0] = lengths[1] = 0, match = false;
        if (name == "empty length tree that a match needs") lengths[0] = lengths[1] = 0;
        if (name == "length tree oversubscribed at the table width") lengths[5] = 12;
        if (name == "length tree with an unreachable long code") lengths[5] = 13;
        if (name == "incomplete aligned tree") aligned = true, aligned_complete = false;
        if (name == "complete aligned tree") aligned = true;
        if (name == "main tree completed past its end") {
            // The run's last two lengths fall past the 496 symbols of a 15-bit window.
            main[295] = 0;
            for (size_t s = 494; s < 498; ++s) main[s] = 5;
            main_run_start = 494, main_run = 4;
        }
        if (name == "length tree completed past its end") {
            // The run's third length is the 250th symbol's.
            lengths[1] = 3;
            for (size_t s = 247; s < 251; ++s) lengths[s] = 3;
            length_run_start = 247, length_run = 4;
        }
        if (name == "main tree whose first lengths run into the matches") {
            // The run from symbol 252 sets symbol 256's length too, from which the next
            // part's delta (0) starts. Then a match of 2 at R0 (symbol 256) comes first.
            for (unsigned s : {97u, 98u, 99u, 100u, 252u, 253u, 254u, 255u, 256u, 295u}) main[s] = 4;
            main[263] = 2;
            main[288] = 3;
            first_run_start = 252, first_run = 5;
            short_match = true;
        }
        lzx_bits bits;
        bits.header(0);
        bits.put(aligned ? 2 : 1, 3);
        bits.put(match ? (short_match ? 15 : 13) : 4, 24);
        if (aligned) {
            for (unsigned i = 0; i < 8; ++i) bits.put(aligned_complete || i ? 3 : 0, 3);
        }
        std::vector<u8> main_state(main.size(), 0), length_state(lengths.size(), 0);
        put_lengths(bits, main_state, main, 0, 256, first_run_start, first_run, pretree);
        put_lengths(bits, main_state, main, 256, 496, main_run_start, main_run, pretree);
        put_lengths(bits, length_state, lengths, 0, lzx::NUM_SECONDARY_LENGTHS, length_run_start, length_run, pretree);
        const auto main_codes = canonical(main_state);
        const auto length_codes = canonical({length_state.begin(), length_state.begin() + 250});
        for (unsigned s : {97u, 98u, 99u, 100u}) bits.put(main_codes[s].first, main_codes[s].second);
        if (short_match) bits.put(main_codes[256].first, main_codes[256].second);
        if (match) {
            bits.put(main_codes[263].first, main_codes[263].second);
            bits.put(length_codes[0].first, length_codes[0].second);
        }
        bits.align();
        return bits.data;
    }
}

TEST_CASE("LZX refuses trees that are not complete codes, as libmspack does") {
    // A stream read with the wrong window or position slots usually meets such a tree
    // first; CHM members carry no checksum to catch the output otherwise. libmspack master's
    // lzxd decodes the cases without a message, to the same bytes, and refuses the others.
    // It accepts a tree whose codes no longer than its table index (6 bits for the pretree,
    // 12 for the main and length trees) fill the code space, and keeps the lengths a run
    // sets past a tree's end.
    const struct {
        const char* name;
        const char* message;  // empty when the block decodes
    } cases[] = {
        {"complete trees", ""},
        {"empty length tree", ""},
        {"complete aligned tree", ""},
        {"pretree with an unreachable long code", ""},
        {"main tree with an unreachable long code", ""},
        {"length tree with an unreachable long code", ""},
        {"main tree completed past its end", ""},
        {"length tree completed past its end", ""},
        {"main tree whose first lengths run into the matches", ""},
        {"incomplete pretree", "LZX pretree is not a complete code"},
        {"oversubscribed pretree", "LZX pretree is not a complete code"},
        {"incomplete main tree", "LZX main tree is not a complete code"},
        {"oversubscribed main tree", "LZX main tree is not a complete code"},
        {"main tree oversubscribed at the table width", "LZX main tree is not a complete code"},
        {"incomplete length tree", "LZX length tree is not a complete code"},
        {"length tree oversubscribed at the table width", "LZX length tree is not a complete code"},
        {"incomplete aligned tree", "LZX aligned offset tree is not a complete code"},
        {"empty length tree that a match needs", "LZX match needs a length from an empty length tree"},
    };
    for (const auto& c : cases) {
        const std::string name = c.name;
        CAPTURE(name);
        const auto stream = tree_case_stream(name);
        if (const char* dir = std::getenv("CRATE_LZX_TREE_DUMP")) {
            std::ofstream(std::string(dir) + "/" + name + ".lzx", std::ios::binary)
                .write(reinterpret_cast<const char*>(stream.data()), static_cast<std::streamsize>(stream.size()));
        }
        const bool decodes = std::string_view(c.message).empty();
        // "abcd", then 'd' to 13 or 15 bytes, filled in place: GCC 13 at -O3 takes the
        // resize of a short vector for a write out of bounds.
        const size_t size = name == "empty length tree" ? 4
                            : name == "main tree whose first lengths run into the matches" ? 15 : 13;
        byte_vector expected(size, 'd');
        for (size_t i = 0; i < 3; ++i) expected[i] = static_cast<byte>('a' + i);
        for (auto mode : {lzx_mode::cab, lzx_mode::chm}) {
            CAPTURE(static_cast<int>(mode));
            lzx_decompressor decoder(15, mode);
            byte_vector out(expected.size());
            auto result = decoder.decompress(stream, out);
            CHECK(result.has_value() == decodes);
            if (result) {
                CHECK(out == expected);
            } else {
                CHECK(result.error().code() == error_code::InvalidHuffmanTable);
                CHECK(result.error().message() == std::string_view(c.message));
            }
        }
    }
}

namespace {
    // A stream of a 15-bit window for libmspack's checks on matches and repeated offsets,
    // with the bytes its lzxd decodes when it does. Verbatim blocks use lzx_verbatim's
    // trees: "abcd", matches of 2 from R0 (256) and from slot 5 (296: offsets 4 and 5
    // with one extra bit), and from R0 with a length from the length tree (263).
    struct match_case {
        byte_vector stream;
        byte_vector out;
    };

    // An uncompressed block of an even length whose header gives R0-R2.
    void stored_block(lzx_bits& bits, u32 r0, u32 r1, u32 r2, byte_span bytes) {
        bits.put(3, 3);
        bits.put(static_cast<u32>(bytes.size()), 24);
        bits.put(0, 16 - bits.count);
        for (u32 r : {r0, r1, r2}) {
            for (int i = 0; i < 4; ++i) bits.data.push_back(static_cast<byte>(r >> (8 * i)));
        }
        bits.data.insert(bits.data.end(), bytes.begin(), bytes.end());
    }

    // `windows` uncompressed blocks of 32 KiB, then "xy" in one that stores R0, then a
    // match of 2 at R0: only an uncompressed block can give an offset past the window.
    // The window repeats every 32 KiB, so the match reads the byte at R0 modulo it.
    match_case stored_offset_case(unsigned windows, u32 r0) {
        lzx_bits bits;
        bits.header(0);
        byte_vector out;
        for (unsigned w = 0; w < windows; ++w) {
            byte_vector bytes;
            for (size_t i = 0; i < 32768; ++i) bytes.push_back(static_cast<byte>((i + w) % 251));
            stored_block(bits, 1, 1, 1, bytes);
            out.insert(out.end(), bytes.begin(), bytes.end());
        }
        stored_block(bits, r0, 1, 1, byte_vector{'x', 'y'});
        out.push_back('x');
        out.push_back('y');
        lzx_verbatim block{bits, {'a', 'b', 'c', 'd', 256, 263, 296, 304}, {0, 1}, {}};
        block.begin(2);
        bits.put(lzx_verbatim::code(block.main, 256), 3);
        bits.align();
        const size_t distance = (r0 - 1) % 32768 + 1;
        if (out.size() >= distance) {
            for (int i = 0; i < 2; ++i) out.push_back(out[out.size() - distance]);
        }
        return {bits.data, out};
    }

    match_case make_match_case(std::string_view name) {
        lzx_bits bits;
        bits.header(0);
        lzx_verbatim block{bits, {'a', 'b', 'c', 'd', 256, 263, 296, 304}, {0, 1}, {}};
        auto symbol = [&](unsigned s) { bits.put(lzx_verbatim::code(block.main, s), 3); };
        auto abcd = [&] {
            for (u8 c : {u8{'a'}, u8{'b'}, u8{'c'}, u8{'d'}}) block.literal(c);
        };
        // An uncompressed block of "xy" whose header gives R0-R2.
        auto raw = [&](u32 r0, u32 r1, u32 r2) {
            stored_block(bits, r0, r1, r2, byte_vector{'x', 'y'});
            return match_case{bits.data, {'x', 'y'}};
        };
        if (name == "a match at R0 after one literal") {
            block.begin(3);
            block.literal('a');
            block.match(256, 0, 0, 1, 2);
        } else if (name == "a match at R0 before any output") {
            block.begin(2);
            symbol(256);
        } else if (name == "a match from as far back as the output") {
            block.begin(6);
            abcd();
            block.match(296, 0, 0, 4, 2);
        } else if (name == "a match from one byte before the output") {
            block.begin(6);
            abcd();
            symbol(296);
            bits.put(1, 1);
        } else if (name == "a match that runs past its block") {
            // The next block would follow at once, after the fifth byte.
            block.begin(5);
            abcd();
            symbol(296);
            bits.put(0, 1);
        } else if (name == "a match that ends with its frame" || name == "a match that runs past its frame") {
            // A 16-bit window, whose first frame ends inside it: 'a', then matches at R0 of
            // 257 bytes up to 32640 and one of 128 or 137, then two literals in the next
            // frame, which starts on a 16-bit boundary.
            const bool past = name == "a match that runs past its frame";
            lzx_verbatim frames{bits, {'a', 'b', 'c', 'd', 256, 263, 296, 304}, {past ? 128u : 119u, 248}, {}, 32};
            frames.begin(past ? 32780 : 32770);  // past its frame but not past its block
            frames.literal('a');
            for (int i = 0; i < 127; ++i) frames.match(263, 248, 0, 1, 257);
            frames.match(263, past ? 128 : 119, 0, 1, past ? 137 : 128);
            if (!past) {
                bits.align();
                frames.literal('a');
                frames.literal('a');
            }
            bits.align();
            return {bits.data, past ? byte_vector{} : frames.out};
        } else if (name == "an uncompressed block with R0 one less than the window") {
            return raw(32767, 1, 1);
        } else if (name == "an uncompressed block with R0 as long as the window") {
            return raw(32768, 1, 1);
        } else if (name == "an uncompressed block with R2 all ones") {
            return raw(1, 1, 0xFFFFFFFF);
        } else if (name == "a match at a stored R0 as long as the window, before the first byte") {
            return stored_offset_case(0, 32768);
        } else if (name == "a match at a stored R0 as long as the window") {
            return stored_offset_case(1, 32768);
        } else if (name == "a match at a stored R0 past the start of its frame") {
            return stored_offset_case(1, 32769);
        } else if (name == "a match at a stored R0 a window past its position") {
            return stored_offset_case(2, 32770);
        } else if (name == "a match at a stored R0 past the window") {
            return stored_offset_case(2, 32771);
        } else if (name == "a match at a stored R0 of 0 before the window has wrapped") {
            return stored_offset_case(0, 0);
        } else if (name == "a match at a stored R0 of 0 once the window is full") {
            return stored_offset_case(1, 0);
        }
        bits.align();
        return {bits.data, block.out};
    }
}

namespace {
    // `windows` uncompressed blocks of 32 KiB, "xy" in one that stores R0, then a match of
    // `length` at R0 in a verbatim block with complete trees. The window repeats every
    // 32 KiB, so the match copies from R0 modulo it, 0 being the whole window.
    match_case long_stored_offset_case(unsigned windows, u32 r0, size_t length) {
        lzx_bits bits;
        bits.header(0);
        byte_vector out;
        for (unsigned w = 0; w < windows; ++w) {
            byte_vector bytes;
            for (size_t i = 0; i < 32768; ++i) bytes.push_back(static_cast<byte>((i * 7 + w) % 251));
            stored_block(bits, 1, 1, 1, bytes);
            out.insert(out.end(), bytes.begin(), bytes.end());
        }
        stored_block(bits, r0, 1, 1, byte_vector{'x', 'y'});
        out.push_back('x');
        out.push_back('y');
        lzx_any_verbatim block(bits);
        block.out = out;
        block.R = {(size_t{r0} + 32767) % 32768 + 1, 1, 1};
        block.begin(static_cast<u32>(length));
        block.repeat(0, length);
        bits.align();
        REQUIRE(block.valid);
        return {bits.data, block.out};
    }
}

TEST_CASE("LZX refuses a match at a stored R0 of 0 before the window has wrapped, in pieces too") {
    const auto refused = make_match_case("a match at a stored R0 of 0 before the window has wrapped");
    const auto full = make_match_case("a match at a stored R0 of 0 once the window is full");
    REQUIRE(full.out.size() == 32772);
    for (const auto& schedule : {fixed_chunks(1, 1), fixed_chunks(3, 2), two_part_chunks(7, 1, 1)}) {
        CAPTURE(schedule.name);
        lzx_decompressor decoder(15);
        decoder.set_expected_output_size(4);
        const auto r = stream_decode(decoder, refused.stream, schedule, {4});
        CHECK_FALSE(r.finished);
        CHECK(r.error.find("LZX match starts before the first byte") != std::string::npos);
        lzx_decompressor whole(15);
        whole.set_expected_output_size(full.out.size());
        const auto ok = stream_decode(whole, full.stream, schedule, {full.out.size()});
        CHECK(ok.finished);
        CHECK(ok.output == full.out);
    }
}

TEST_CASE("LZX matches at a stored R0 of 0 or past the window copy from R0 modulo the window") {
    // An uncompressed block may store any R0, and libmspack accepts a match at 0 (the
    // byte a window back) and, once the window has wrapped, at up to a window past the
    // match's position. Such a match overlaps its own output when R0 modulo the window
    // is shorter than the match. lzxd decodes these streams to the same bytes, but for
    // master refusing the block that stores an R0 of at least the window (see above).
    const struct {
        unsigned windows;
        u32 r0;
        size_t length;
    } cases[] = {
        {1, 0, 9},       {1, 0, 257},     {2, 32769, 9}, {2, 32769, 257},
        {2, 32770, 3},   {2, 32770, 257}, {2, 0, 257},   {2, 32768, 257},
    };
    for (const auto& c : cases) {
        CAPTURE(c.windows);
        CAPTURE(c.r0);
        CAPTURE(c.length);
        const auto made = long_stored_offset_case(c.windows, c.r0, c.length);
        if (const char* dir = std::getenv("CRATE_LZX_TREE_DUMP")) {
            const std::string name = std::string(dir) + "/stored-r0-" + std::to_string(c.windows) + "-" +
                                     std::to_string(c.r0) + "-" + std::to_string(c.length);
            std::ofstream(name + ".lzx", std::ios::binary)
                .write(reinterpret_cast<const char*>(made.stream.data()), static_cast<std::streamsize>(made.stream.size()));
            std::ofstream(name + ".expected", std::ios::binary)
                .write(reinterpret_cast<const char*>(made.out.data()), static_cast<std::streamsize>(made.out.size()));
        }
        for (auto mode : {lzx_mode::cab, lzx_mode::chm}) {
            CAPTURE(static_cast<int>(mode));
            lzx_decompressor decoder(15, mode);
            byte_vector out(made.out.size());
            auto result = decoder.decompress(made.stream, out);
            REQUIRE(result.has_value());
            CHECK(out == made.out);
        }
        // Output a byte or a few at a time ends the copy early.
        for (const auto& [in, out] : {std::pair<size_t, size_t>{1, 1}, {7, 3}, {4093, 1}, {4093, 100}}) {
            CAPTURE(in);
            CAPTURE(out);
            lzx_decompressor decoder(15);
            decoder.set_expected_output_size(made.out.size());
            CHECK(decompress_chunked(decoder, made.stream, in, out) == made.out);
        }
    }
}

TEST_CASE("LZX refuses the matches and repeated offsets that libmspack refuses") {
    // libmspack's lzxd, in 0.11 (cabextract 1.11) and git master, refuses a match from
    // before the first byte, one that runs past the end of its block or its 32 KiB frame,
    // and one at an offset that only an uncompressed block can store when it reaches past
    // the window or, once the window has wrapped, past the start of the match's frame
    // (lzxd's count of the bytes it has written). CHM members carry no checksum to catch
    // such a stream's bytes. An offset an uncompressed block stores matters only when a
    // match uses it: master also refuses the block for one of at least the window, 0.11
    // and Crate do not. lzxd decodes the other cases to the same bytes, but for a stored
    // R0 of 0, a whole window back, before the window has wrapped: lzxd copies its
    // uninitialised window there, and Crate refuses the match as it refuses an R0 of
    // the window's size.
    const struct {
        const char* name;
        size_t size;          // bytes to ask for
        const char* message;  // empty when the stream decodes
        unsigned window_bits = 15;
    } cases[] = {
        {"a match at R0 after one literal", 3, ""},
        {"a match at R0 before any output", 2, "LZX match starts before the first byte"},
        {"a match from as far back as the output", 6, ""},
        {"a match from one byte before the output", 6, "LZX match starts before the first byte"},
        {"a match that runs past its block", 5, "LZX match runs past the end of its block"},
        {"a match that ends with its frame", 32770, "", 16},
        {"a match that runs past its frame", 32777, "LZX match runs past the end of its frame", 16},
        {"an uncompressed block with R0 one less than the window", 2, ""},
        {"an uncompressed block with R0 as long as the window", 2, ""},
        {"an uncompressed block with R2 all ones", 2, ""},
        {"a match at a stored R0 as long as the window, before the first byte", 4,
         "LZX match starts before the first byte"},
        {"a match at a stored R0 as long as the window", 32772, ""},
        {"a match at a stored R0 past the start of its frame", 32772, "LZX match starts outside the window"},
        {"a match at a stored R0 a window past its position", 65540, ""},
        {"a match at a stored R0 past the window", 65540, "LZX match starts outside the window"},
        {"a match at a stored R0 of 0 before the window has wrapped", 4, "LZX match starts before the first byte"},
        {"a match at a stored R0 of 0 once the window is full", 32772, ""},
    };
    for (const auto& c : cases) {
        const std::string name = c.name;
        CAPTURE(name);
        const auto made = make_match_case(name);
        if (const char* dir = std::getenv("CRATE_LZX_TREE_DUMP")) {
            std::ofstream(std::string(dir) + "/" + name + ".lzx", std::ios::binary)
                .write(reinterpret_cast<const char*>(made.stream.data()), static_cast<std::streamsize>(made.stream.size()));
            std::ofstream(std::string(dir) + "/" + name + ".expected", std::ios::binary)
                .write(reinterpret_cast<const char*>(made.out.data()), static_cast<std::streamsize>(made.out.size()));
        }
        const bool decodes = std::string_view(c.message).empty();
        if (decodes) REQUIRE(made.out.size() == c.size);
        for (auto mode : {lzx_mode::cab, lzx_mode::chm}) {
            CAPTURE(static_cast<int>(mode));
            lzx_decompressor decoder(c.window_bits, mode);
            byte_vector out(c.size);
            auto result = decoder.decompress(made.stream, out);
            CHECK(result.has_value() == decodes);
            if (result) {
                CHECK(out == made.out);
            } else {
                CHECK(result.error().code() == error_code::CorruptData);
                CHECK(result.error().message() == std::string_view(c.message));
            }
        }
    }
}

namespace {
    // A CHM stream of a 15-bit window: the E8 header, then one uncompressed block that
    // declares `declared` bytes and holds the first `held` of them.
    match_case declared_uncompressed(size_t declared, size_t held) {
        lzx_bits bits;
        bits.header(0);
        byte_vector bytes;
        for (size_t i = 0; i < declared; ++i) bytes.push_back(static_cast<byte>((i * 13 + i / 251) % 256));
        stored_block(bits, 1, 1, 1, bytes);
        bits.data.resize(bits.data.size() - (declared - held));
        bytes.resize(held);
        return {bits.data, bytes};
    }

    // The same with a verbatim block whose first `held` bytes the stream holds: 16
    // literals, then matches at R0 of 16, up to 257 bytes, that end with each 32 KiB
    // frame and with the stream, which realigns after each frame.
    match_case declared_verbatim(size_t declared, size_t held) {
        lzx_bits bits;
        bits.header(0);
        lzx_any_verbatim block(bits);
        block.begin(static_cast<u32>(declared));
        for (u8 c = 0; c < 16; ++c) block.literal(static_cast<u8>(c * 17 + 3));
        block.match(16, 2);
        while (block.out.size() < held) {
            const size_t frame_end = (block.out.size() / 32768 + 1) * 32768;
            const size_t room = std::min(held, frame_end) - block.out.size();
            if (room == 1) block.literal(block.out[block.out.size() - 16]);
            else block.repeat(0, std::min<size_t>(room, 257));
            if (block.out.size() == frame_end) bits.align();
        }
        bits.align();
        REQUIRE(block.valid);
        REQUIRE(block.out.size() == held);
        return {bits.data, block.out};
    }
}

TEST_CASE("LZX output that ends at a reset interval inside a block ends there, as in libmspack") {
    // libmspack's lzxd decodes only the frames its output needs, so CHM output may end
    // inside a block that declares more bytes, and at a reset interval, which then never
    // comes. lzxd 0.11 and master give these bytes; output that ends with a frame takes
    // them a header and an alignment into the next, so those streams go on past it.
    // Each run must end, whole or in pieces down to a byte.
    const struct {
        const char* block;
        unsigned interval;  // frames per reset interval
        size_t declared;
        size_t held;
        size_t output;
    } cases[] = {
        {"uncompressed", 1, 40000, 40000, 32000}, {"uncompressed", 1, 40000, 32000, 32000},
        {"uncompressed", 1, 40000, 47, 47},       {"uncompressed", 1, 32800, 32800, 32768},
        {"uncompressed", 2, 70000, 70000, 65536}, {"verbatim", 1, 40000, 32000, 32000},
        {"verbatim", 1, 40000, 47, 47},           {"verbatim", 1, 40000, 36000, 32768},
        {"verbatim", 2, 70000, 66000, 65536},
    };
    for (const auto& c : cases) {
        const std::string block = c.block;
        CAPTURE(block);
        CAPTURE(c.interval);
        CAPTURE(c.declared);
        CAPTURE(c.held);
        CAPTURE(c.output);
        const bool verbatim = block == "verbatim";
        const auto made = verbatim ? declared_verbatim(c.declared, c.held) : declared_uncompressed(c.declared, c.held);
        const byte_vector expected(made.out.begin(), made.out.begin() + static_cast<std::ptrdiff_t>(c.output));
        if (const char* dir = std::getenv("CRATE_LZX_TREE_DUMP")) {
            const std::string name = std::string(dir) + "/interval-" + block + "-" + std::to_string(c.interval) + "-" +
                                     std::to_string(c.declared) + "-" + std::to_string(c.held) + "-" +
                                     std::to_string(c.output);
            std::ofstream(name + ".lzx", std::ios::binary)
                .write(reinterpret_cast<const char*>(made.stream.data()), static_cast<std::streamsize>(made.stream.size()));
            std::ofstream(name + ".expected", std::ios::binary)
                .write(reinterpret_cast<const char*>(expected.data()), static_cast<std::streamsize>(expected.size()));
        }
        const size_t size = made.stream.size();
        std::vector<chunk_schedule> schedules{fixed_chunks(size), fixed_chunks(1, 1), fixed_chunks(1),
                                              fixed_chunks(7, 3), fixed_chunks(4093, 1)};
        for (size_t split = 1; split < std::min<size_t>(size, 48); ++split) {
            schedules.push_back(two_part_chunks(split, size));
            schedules.push_back(two_part_chunks(size - split, size));
        }
        for (unsigned seed = 1; seed <= 3; ++seed) schedules.push_back(minstd_chunks(seed, seed, 29, 17));
        const unsigned interval = c.interval;
        const auto run_all = [stream = made.stream, expected, interval, schedules] {
            std::vector<std::string> problems;
            for (const auto& schedule : schedules) {
                lzx_decompressor decoder(15, lzx_mode::chm);
                decoder.set_reset_interval(interval);
                decoder.set_expected_output_size(expected.size());
                const auto r = stream_decode(decoder, stream, schedule, {expected.size()});
                if (!r.finished) problems.push_back(schedule.name + ": " + r.describe());
                else if (r.output != expected) problems.push_back(schedule.name + ": other bytes");
            }
            return problems;
        };
        const auto failures = ::test::finish_within(std::chrono::seconds(60), run_all);
        REQUIRE_MESSAGE(failures.has_value(), "a decode did not end within 60 seconds");
        CHECK_MESSAGE(failures->empty(), summarize_failures(*failures, schedules.size()));
    }
}

TEST_CASE("LZX output that a caller's frame ends inside a match at a reset interval ends there") {
    // A caller that starts frames itself, as CAB extraction does, may end one inside a
    // match. When that frame closes a reset interval, the output ends with it, and the
    // rest of the match is never decoded.
    const auto made = declared_verbatim(40000, 32000);
    const byte_vector expected(made.out.begin(), made.out.begin() + 110);
    const auto two_frames = [stream = made.stream, expected]() -> std::string {
        lzx_decompressor decoder(15, lzx_mode::chm);
        decoder.set_reset_interval(1);
        decoder.set_expected_output_size(32000);
        byte_vector out(110);
        auto first = decoder.decompress_some(stream, mutable_byte_span(out).first(100), true);
        if (!first) return "first frame: " + std::string(first.error().message());
        if (first->bytes_written != 100 || first->finished()) {
            return "first frame wrote " + std::to_string(first->bytes_written);
        }
        decoder.set_expected_output_size(10);
        auto second = decoder.decompress_some(byte_span(stream).subspan(first->bytes_read),
                                              mutable_byte_span(out).subspan(100), true);
        if (!second) return "second frame: " + std::string(second.error().message());
        if (!second->finished()) return "second frame unfinished";
        if (second->bytes_written != 10) return "second frame wrote " + std::to_string(second->bytes_written);
        return out == expected ? "" : "other bytes";
    };
    const auto outcome = ::test::finish_within(std::chrono::seconds(20), two_frames);
    REQUIRE_MESSAGE(outcome.has_value(), "the decode did not end within 20 seconds");
    CHECK(*outcome == "");
}
