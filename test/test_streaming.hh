#pragma once

#include <crate/core/decompressor.hh>
#include <doctest/doctest.h>
#include <algorithm>
#include <functional>
#include <memory>
#include <optional>
#include <random>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

namespace crate::test {

// The sizes that successive decompress_some calls offer. While nothing is consumed a
// call offers `first` input bytes when it is set; otherwise input(remaining) is asked,
// and an empty input function offers all remaining input. output() is asked once per
// call after input; an empty one offers all the space the destination has. Answers are
// capped by what remains.
struct chunk_schedule {
    std::string name;
    size_t first = 0;
    std::function<size_t(size_t remaining)> input;
    std::function<size_t()> output;
};

// Every call offers `input` bytes and `output` bytes of space (0: all of it).
inline chunk_schedule fixed_chunks(size_t input, size_t output = 0) {
    chunk_schedule s;
    s.name = "fixed input " + std::to_string(input) + ", output " + (output ? std::to_string(output) : "all");
    s.input = [input](size_t) { return input; };
    if (output) s.output = [output] { return output; };
    return s;
}

// `first` input bytes, then `input` bytes per call.
inline chunk_schedule two_part_chunks(size_t first, size_t input, size_t output = 0) {
    auto s = fixed_chunks(input, output);
    s.first = first;
    s.name = "first " + std::to_string(first) + ", then " + s.name;
    return s;
}

// Sizes 1 + rng() % maximum from minstd_rand(seed): an input size on every call after
// `first`, then an output size on every call including the first, also after all
// input is consumed.
inline chunk_schedule minstd_chunks(unsigned seed, size_t first, size_t input_max, size_t output_max) {
    chunk_schedule s;
    s.name = "minstd seed " + std::to_string(seed) + ", first " + std::to_string(first) + ", input <= " +
             std::to_string(input_max) + ", output <= " + std::to_string(output_max);
    s.first = first;
    auto rng = std::make_shared<std::minstd_rand>(seed);
    s.input = [rng, input_max](size_t) { return 1 + (*rng)() % input_max; };
    s.output = [rng, output_max] { return 1 + (*rng)() % output_max; };
    return s;
}

// Input sizes drawn from a shared generator while input remains, so consecutive trials
// continue one sequence. Output offers all the space.
inline chunk_schedule uniform_chunks(std::shared_ptr<std::mt19937> rng, size_t maximum, int trial) {
    chunk_schedule s;
    s.name = "random trial " + std::to_string(trial) + ", input 1.." + std::to_string(maximum);
    std::uniform_int_distribution<size_t> dist(1, maximum);
    s.input = [rng, dist](size_t remaining) mutable { return remaining ? dist(*rng) : size_t(0); };
    return s;
}

// Where output goes: `capacity` bytes, grown by `growth` whenever a call would find it
// full, up to `limit`; past that a decoder still producing output is reported stalled.
struct stream_destination {
    size_t capacity = 0;
    size_t growth = 0;
    size_t limit = size_t(1) << 26;  // growth stops here
};

struct stream_outcome {
    byte_vector output;
    size_t consumed = 0;
    size_t calls = 0;
    size_t reported = 0;  // the sum of the bytes the progress callback received
    std::optional<size_t> progress_total;
    std::optional<crate::error> failure;  // empty for a harness diagnosis
    bool finished = false;
    std::string error;  // the decoder's error or the harness's diagnosis; empty when finished

    [[nodiscard]] std::string describe() const {
        std::ostringstream text;
        text << (finished ? "finished" : "unfinished") << " after " << calls << " calls, consumed " << consumed
             << ", wrote " << output.size();
        if (!error.empty()) text << ": " << error;
        return text.str();
    }
};

// Calls decompress_some until it reports done, fails, or breaks the streaming contract:
// reading or writing more than offered, making no progress without finishing, or
// reporting progress other than each call's output once. Input a call leaves unread is
// offered again by the next one, and calls continue after all input is consumed until
// the decoder finishes. The run replaces the decoder's progress callback and clears it
// at the end.
inline stream_outcome stream_decode(decompressor& dec, byte_span input, const chunk_schedule& schedule,
                                    const stream_destination& destination) {
    stream_outcome r;
    size_t call_reported = 0;
    size_t call_reports = 0;
    dec.set_progress_callback([&](size_t bytes, size_t total) {
        r.progress_total = total;
        call_reported += bytes;
        ++call_reports;
    });
    r.output.resize(destination.capacity);
    size_t written = 0;
    const size_t output_bound = destination.growth ? std::max(destination.limit, destination.capacity)
                                                   : destination.capacity;
    // Every call that neither fails nor finishes reads or writes a byte, so the stall
    // check ends a run first; this cap is only a backstop against a harness bug.
    const size_t max_calls = input.size() + output_bound + 2;
    auto fail = [&](const std::string& why) {
        std::ostringstream text;
        text << why << " (" << schedule.name << ", call " << r.calls << ")";
        r.error = text.str();
    };
    for (;;) {
        if (r.calls == max_calls) {
            fail("no end after " + std::to_string(max_calls) + " calls");
            break;
        }
        const size_t remaining = input.size() - r.consumed;
        size_t n = r.consumed == 0 && schedule.first ? schedule.first
                   : schedule.input                  ? schedule.input(remaining)
                                                     : remaining;
        n = std::min(n, remaining);
        if (written == r.output.size() && destination.growth && r.output.size() < output_bound) {
            r.output.resize(r.output.size() + std::min(destination.growth, output_bound - r.output.size()));
        }
        size_t m = r.output.size() - written;
        if (schedule.output) {
            const size_t offered = std::min(schedule.output(), output_bound - written);
            // A growing destination models a new output buffer on each call,
            // including when the previous call filled it only partly.
            if (destination.growth && m < offered) {
                r.output.resize(written + offered);
                m = offered;
            }
            m = std::min(m, offered);
        }
        const bool final = r.consumed + n == input.size();
        call_reported = 0;
        call_reports = 0;
        auto step = dec.decompress_some(input.subspan(r.consumed, n),
                                        mutable_byte_span(r.output).subspan(written, m), final);
        ++r.calls;
        if (!step) {
            r.failure = step.error();
            fail("Decompression error: " + std::string(step.error().message()));
            break;
        }
        if (step->bytes_read > n || step->bytes_written > m) {
            fail("Invalid decoder progress: read " + std::to_string(step->bytes_read) + " of " +
                 std::to_string(n) + ", wrote " + std::to_string(step->bytes_written) + " of " + std::to_string(m));
            break;
        }
        if (call_reported != step->bytes_written || call_reports != (step->bytes_written ? 1u : 0u)) {
            fail("Progress reported " + std::to_string(call_reported) + " bytes in " + std::to_string(call_reports) +
                 " calls for a call that wrote " + std::to_string(step->bytes_written));
            break;
        }
        r.reported += call_reported;
        r.consumed += step->bytes_read;
        written += step->bytes_written;
        if (step->finished()) {
            r.finished = true;
            break;
        }
        if (!step->progressed()) {
            fail("Stalled streaming decoder: no progress with " + std::to_string(n) + " input bytes" +
                 (final ? " (final)" : "") + " and " + std::to_string(m) + " output bytes offered");
            break;
        }
    }
    dec.set_progress_callback({});
    if (r.error.empty() && r.reported && r.reported != written) {
        fail("Progress reported " + std::to_string(r.reported) + " of " + std::to_string(written) + " bytes");
        r.finished = false;
    }
    r.output.resize(written);
    return r;
}

// A frame can follow another frame without resetting its decoder. A harness
// failure must never satisfy a test expecting a particular decoder error.
inline result_t<stream_outcome> trace_split(decompressor& decoder, byte_span input, size_t first,
                                            size_t chunk, size_t out) {
    auto run = stream_decode(decoder, input, two_part_chunks(first, chunk, out), {out, out});
    if (run.failure) return crate::make_unexpected(*run.failure);
    REQUIRE_MESSAGE(run.finished, run.describe());
    return run;
}

inline result_t<stream_outcome> trace_member(decompressor& decoder, byte_span input, size_t first,
                                             size_t chunk, size_t out, size_t size = 0) {
    decoder.reset();
    if (decoder.requires_output_size()) decoder.set_expected_output_size(size);
    return trace_split(decoder, input, first, chunk, out);
}

struct split_options {
    bool extra_schedule = false; // also try three input bytes and two output bytes
    size_t unread = 0;
    std::optional<size_t> progress_total = {};
    std::optional<size_t> prefix_start = {};
    bool every_prefix_split = false;
};

inline void check_every_split(decompressor& decoder, byte_span input, const byte_vector& expected,
                              split_options options = {}) {
    REQUIRE(options.unread <= input.size());
    for (size_t split = 1; split <= input.size(); ++split) {
        CAPTURE(split);
        const auto check = [&](size_t chunk, size_t out) {
            CAPTURE(chunk);
            auto run = trace_member(decoder, input, split, chunk, out, expected.size());
            REQUIRE(run);
            CHECK(run->output == expected);
            CHECK(run->consumed == input.size() - options.unread);
            CHECK(run->reported == expected.size());
            if (options.progress_total) CHECK(run->progress_total.value_or(0) == *options.progress_total);
        };
        check(input.size(), 64);
        check(1, 1);
        if (options.extra_schedule) check(3, 2);
    }
    for (size_t length = options.prefix_start.value_or(input.size()); length < input.size(); ++length) {
        CAPTURE(length);
        const auto prefix = input.first(length);
        const auto whole = trace_member(decoder, prefix, length, length, 64, expected.size());
        const size_t end = options.every_prefix_split ? length : 2;
        for (size_t split = 1; split < end; ++split) {
            CAPTURE(split);
            const auto pieces = trace_member(decoder, prefix, split, 1, 1, expected.size());
            REQUIRE(pieces.has_value() == whole.has_value());
            if (whole) {
                CHECK(pieces->output == whole->output);
                CHECK(pieces->consumed == whole->consumed);
            } else {
                CHECK(pieces.error().code() == whole.error().code());
            }
        }
    }
}

// What is wrong with a run that should finish after reading `consumed` input bytes and
// writing exactly `expected`; empty when nothing is. Every wrapper below decides with it.
inline std::string stream_failure(const stream_outcome& r, size_t consumed, const byte_vector& expected) {
    if (!r.finished) return r.describe();
    if (r.consumed != consumed) {
        return "consumed " + std::to_string(r.consumed) + " input bytes, expected " + std::to_string(consumed);
    }
    if (r.output.size() != expected.size()) {
        return "wrote " + std::to_string(r.output.size()) + " bytes, expected " + std::to_string(expected.size());
    }
    const auto diff = std::mismatch(r.output.begin(), r.output.end(), expected.begin());
    if (diff.first != r.output.end()) {
        return "output differs from offset " + std::to_string(diff.first - r.output.begin());
    }
    return {};
}

// One line for a list of failing runs, empty when there are none.
inline std::string summarize_failures(const std::vector<std::string>& failures, size_t runs) {
    if (failures.empty()) return {};
    return std::to_string(failures.size()) + " of " + std::to_string(runs) + " runs failed; first: " + failures.front();
}

// Decompresses with fixed input chunks into an output buffer that grows by
// output_buffer_size when full, up to stream_destination's limit. Throws
// std::runtime_error when stream_decode fails.
inline byte_vector decompress_chunked(
    decompressor& dec,
    byte_span compressed,
    size_t input_chunk_size,
    size_t output_buffer_size
) {
    if (!input_chunk_size || !output_buffer_size) throw std::invalid_argument("Empty chunk");
    auto r = stream_decode(dec, compressed, fixed_chunks(input_chunk_size),
                           {output_buffer_size, output_buffer_size});
    if (!r.finished) throw std::runtime_error(r.error);
    return std::move(r.output);
}

// Runs bounded decoders using two chunks, then short and irregular ranges, with output
// space limited to the expected size, and returns each failing run's schedule and
// problem. An input byte belongs to the decoder as soon as it reports it consumed.
inline std::vector<std::string> split_failures(decompressor& decoder, byte_span input, const byte_vector& expected,
                                               size_t trailing_bytes, size_t* runs = nullptr) {
    std::vector<std::string> failures;
    size_t count = 0;
    auto run = [&](const chunk_schedule& schedule) {
        decoder.reset();
        decoder.set_expected_output_size(expected.size());
        const auto r = stream_decode(decoder, input, schedule, {expected.size()});
        const auto problem = stream_failure(r, input.size() - trailing_bytes, expected);
        if (!problem.empty()) failures.push_back(schedule.name + ": " + problem);
        ++count;
    };
    for (size_t split = 1; split < input.size(); ++split) {
        run(two_part_chunks(split, input.size(), expected.size()));
    }
    for (size_t n : {1u, 2u, 3u, 4u, 5u, 7u}) {
        run(two_part_chunks(n, n, n));
        run(minstd_chunks(static_cast<unsigned>(n), n, 29, 17));
    }
    if (runs) *runs = count;
    return failures;
}

inline void check_splits(decompressor& decoder, byte_span input, const byte_vector& expected,
                         size_t trailing_bytes = 0) {
    REQUIRE(trailing_bytes <= input.size());
    size_t runs = 0;
    const auto failures = split_failures(decoder, input, expected, trailing_bytes, &runs);
    CHECK_MESSAGE(failures.empty(), summarize_failures(failures, runs));
}

// Test configuration for streaming decompressor tests
struct streaming_test_config {
    std::string name;                           // Test name for reporting
    std::vector<u8> compressed;                 // Compressed input data
    std::vector<u8> expected;                   // Expected decompressed output
    std::vector<size_t> chunk_sizes = {1, 2, 3, 5, 7, 11, 13, 17, 64, 256};
    std::vector<size_t> output_buffer_sizes = {};  // Growth steps of a growing buffer; empty: none
    bool test_random_chunks = true;
    int random_trials = 10;
    unsigned random_seed = 42;
};

// Factory function type for creating decompressors
using decompressor_factory = std::function<std::unique_ptr<decompressor>()>;

// Runs a decoder once, then with fixed and random input chunks and with growing output
// buffers, and returns each failing run's schedule and problem.
inline std::vector<std::string> streaming_failures(const streaming_test_config& config,
                                                   const decompressor_factory& factory, size_t* runs = nullptr) {
    std::vector<std::string> failures;
    size_t count = 1;
    {
        auto dec = factory();
        size_t out_size = config.expected.size();
        if (!dec->requires_output_size()) {
            out_size += 1024;  // Extra space for unbounded codecs
        }
        byte_vector output(out_size);
        auto result = dec->decompress(config.compressed, output);
        if (!result) {
            failures.push_back("one-shot: " + std::string(result.error().message()));
        } else {
            output.resize(*result);
            if (output != config.expected) {
                failures.push_back("one-shot: " + std::to_string(output.size()) + " bytes, expected " +
                                   std::to_string(config.expected.size()) +
                                   (output.size() == config.expected.size() ? " with different content" : ""));
            }
        }
    }
    auto run = [&](const chunk_schedule& schedule, const stream_destination& destination) {
        auto dec = factory();
        if (dec->requires_output_size()) dec->set_expected_output_size(config.expected.size());
        const auto r = stream_decode(*dec, config.compressed, schedule, destination);
        const auto problem = stream_failure(r, config.compressed.size(), config.expected);
        if (!problem.empty()) failures.push_back(schedule.name + ": " + problem);
        ++count;
    };

    // Fixed input chunk sizes into one large output buffer
    const size_t roomy = config.expected.size() + 1024;
    for (size_t chunk_size : config.chunk_sizes) {
        if (chunk_size > config.compressed.size() + 1) continue;
        run(fixed_chunks(chunk_size), {roomy, roomy});
    }

    // Whole input into an output buffer that grows by the given size
    for (size_t out_buf_size : config.output_buffer_sizes) {
        run(fixed_chunks(config.compressed.size()), {out_buf_size, out_buf_size});
    }

    // Random input chunk sizes, one generator across the trials
    if (config.test_random_chunks) {
        auto rng = std::make_shared<std::mt19937>(config.random_seed);
        const size_t max_chunk = std::max(size_t(1), config.compressed.size() / 2);
        for (int trial = 0; trial < config.random_trials; trial++) {
            run(uniform_chunks(rng, std::max(size_t(2), max_chunk), trial), {roomy});
        }
    }
    if (runs) *runs = count;
    return failures;
}

inline void run_streaming_tests(const streaming_test_config& config, const decompressor_factory& factory) {
    INFO("Test: " << config.name);
    size_t runs = 0;
    const auto failures = streaming_failures(config, factory, &runs);
    CHECK_MESSAGE(failures.empty(), summarize_failures(failures, runs));
}

// Generate test data: all literals (control byte 0xFF)
inline std::pair<std::vector<u8>, std::vector<u8>>
generate_lzss_literals(const std::string& text) {
    std::vector<u8> compressed;
    std::vector<u8> expected(text.begin(), text.end());

    size_t pos = 0;
    while (pos < text.size()) {
        compressed.push_back(0xFF);  // All 8 bits are literals
        for (int i = 0; i < 8 && pos < text.size(); i++) {
            compressed.push_back(static_cast<u8>(text[pos++]));
        }
    }

    return {compressed, expected};
}

// Generate test data: pattern with matches
// Creates: N literal blocks (8 literals each), then M match blocks (8 matches each)
inline std::pair<std::vector<u8>, std::vector<u8>>
generate_lzss_with_matches(size_t literal_blocks, size_t match_blocks) {
    std::vector<u8> compressed;
    std::vector<u8> expected;

    // Initial position in window (SZDD starts at 4096-16 = 4080)
    constexpr u32 INITIAL_POS = 4096 - 16;

    // First, write literal blocks (8 literals per block)
    for (size_t block = 0; block < literal_blocks; block++) {
        compressed.push_back(0xFF);  // All 8 bits are literals
        for (int i = 0; i < 8; i++) {
            u8 val = static_cast<u8>('A' + (expected.size() % 26));
            compressed.push_back(val);
            expected.push_back(val);
        }
    }

    // Now add match blocks that copy from the literals
    // Each match block has 8 matches, each copying 3 bytes (minimum match length)
    if (match_blocks > 0 && literal_blocks > 0) {
        u16 match_src = INITIAL_POS;  // Copy from start of our literals
        constexpr u8 match_len = 3;   // Minimum match length

        for (size_t block = 0; block < match_blocks; block++) {
            compressed.push_back(0x00);  // All 8 bits are matches

            for (int i = 0; i < 8; i++) {
                // Match encoding: lo = pos & 0xFF, hi = ((pos >> 4) & 0xF0) | (len - 3)
                u8 lo = static_cast<u8>(match_src & 0xFF);
                u8 hi = static_cast<u8>(((match_src >> 4) & 0xF0) | ((match_len - 3) & 0x0F));
                compressed.push_back(lo);
                compressed.push_back(hi);

                // Add expected output - copy first 3 bytes of our literals
                for (u8 j = 0; j < match_len; j++) {
                    expected.push_back(expected[j % (literal_blocks * 8)]);
                }
            }
        }
    }

    return {compressed, expected};
}

struct msb_bit_writer {
    byte_vector bytes;
    unsigned used = 0; // bits used in the last byte; 0 when it is full

    void put(u32 value, unsigned n) {
        for (unsigned i = n; i-- > 0;) {
            if (!used) bytes.push_back(0);
            if ((value >> i) & 1u) bytes.back() = static_cast<byte>(bytes.back() | (0x80u >> used));
            used = (used + 1) % 8;
        }
    }
    void align() { used = 0; }

    [[nodiscard]] size_t position() const { return bytes.size() * 8 - (used ? 8 - used : 0); }

    // Little-endian words with the first stream bit at the high end.
    [[nodiscard]] byte_vector words(size_t width) const {
        if (width != 1 && width != 2 && width != 4) throw std::invalid_argument("Invalid word size");
        auto result = bytes;
        while (result.size() % width) result.push_back(0);
        for (size_t i = 0; i < result.size(); i += width) {
            std::reverse(result.data() + i, result.data() + i + width);
        }
        return result;
    }
};

struct lsb_bit_writer {
    std::vector <u8> data;
    u8 current = 0;
    unsigned bit_pos = 0;

    void push_bit(unsigned bit) {
        if (bit) {
            current |= static_cast <u8>(1u << bit_pos);
        }
        bit_pos++;
        if (bit_pos == 8) {
            data.push_back(current);
            current = 0;
            bit_pos = 0;
        }
    }

    void push_bits(u32 value, unsigned count) {
        for (unsigned i = 0; i < count; i++) {
            push_bit((value >> i) & 1u);
        }
    }

    std::vector <u8> finish() {
        if (bit_pos > 0) {
            data.push_back(current);
        }
        return data;
    }
};

inline std::vector <u8> make_kwaj_lzss_literals(const std::vector <u8>& literals) {
    lsb_bit_writer writer;
    for (u8 value : literals) {
        writer.push_bit(1);
        writer.push_bits(value, 8);
    }
    return writer.finish();
}

} // namespace crate::test
