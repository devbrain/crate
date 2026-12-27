#include "test_streaming.hh"
#include <doctest/doctest.h>
#include <algorithm>
#include <memory>
#include <random>
#include <string>
#include <vector>

using namespace crate;
using namespace crate::test;

namespace {

enum class control {
    finishes,         // done once `length` bytes are copied, leaving any further input
    on_empty_final,   // done only on a later final call that offers no input
    on_whole_input,   // done only when one final call carries all `length` bytes
    never,            // never done
    stalls,           // stops making progress after `at` bytes
    fails,            // returns an error after `at` bytes
    overreads,        // reports one byte more read than offered
    overwrites,       // reports one byte more written than offered
    endless,          // writes a byte on every call and never finishes
};

// Copies input to output, ending as its control says.
class control_decoder final : public decompressor {
public:
    control_decoder(control kind, size_t length, size_t at = 0) : kind_(kind), length_(length), at_(at) {}

    void reset() override { copied_ = 0; }

    result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
        switch (kind_) {
            case control::overreads:
                return stream_result::need_input(in.size() + 1, 0);
            case control::overwrites:
                return stream_result::need_input(0, out.size() + 1);
            case control::endless:
                if (out.empty()) return stream_result::need_output(0, 0);
                out[0] = 'A';
                note_output(1);
                return stream_result::need_input(in.size(), 1);
            case control::stalls:
                if (copied_ == at_) return stream_result::need_input(0, 0);
                break;
            case control::fails:
                if (copied_ == at_) return crate::make_unexpected(error{error_code::CorruptData, "control failure"});
                break;
            default:
                break;
        }
        const bool from_start = copied_ == 0;
        size_t n = std::min({in.size(), out.size(), length_ - copied_});
        if (kind_ == control::stalls || kind_ == control::fails) n = std::min(n, at_ - copied_);
        std::copy_n(in.begin(), n, out.begin());
        copied_ += n;
        note_output(n, length_);
        if (copied_ < length_) {
            return n == out.size() ? stream_result::need_output(n, n) : stream_result::need_input(n, n);
        }
        switch (kind_) {
            case control::on_empty_final:
                return in.empty() && final ? stream_result::done(0, 0) : stream_result::need_input(n, n);
            case control::on_whole_input:
                return from_start && final && n == length_ ? stream_result::done(n, n)
                                                           : stream_result::need_input(n, n);
            case control::never:
                return stream_result::need_input(n, n);
            default:
                return stream_result::done(n, n);
        }
    }

private:
    control kind_;
    size_t length_;
    size_t at_;
    size_t copied_ = 0;
};

// Consumes all the input it is offered and writes nothing, recording each call's offer,
// and finishes on the final call.
class recording_decoder final : public decompressor {
public:
    struct offer {
        size_t input;
        size_t output;
        bool final;
        bool operator==(const offer&) const = default;
    };
    std::vector<offer> offers;

    void reset() override { offers.clear(); }

    result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
        offers.push_back({in.size(), out.size(), final});
        return final ? stream_result::done(in.size(), 0) : stream_result::need_input(in.size(), 0);
    }
};

byte_vector sample(size_t size) {
    byte_vector data(size);
    for (size_t i = 0; i < size; ++i) data[i] = static_cast<byte>('a' + i % 26);
    return data;
}

// The schedules each control runs under: fixed, two-part, both random kinds.
std::vector<chunk_schedule> schedules() {
    return {fixed_chunks(1, 1), fixed_chunks(3), two_part_chunks(2, 5, 4), minstd_chunks(7, 1, 29, 17),
            uniform_chunks(std::make_shared<std::mt19937>(42), 8, 0)};
}

// The random-trial loop run_streaming_tests used before stream_decode, kept to show
// what it accepted: it stopped once input ran out, finished or not.
byte_vector old_random_trial(decompressor& dec, const byte_vector& input, size_t output_size, std::mt19937& rng,
                             std::uniform_int_distribution<size_t>& dist) {
    byte_vector output(output_size);
    size_t in_pos = 0, out_pos = 0;
    while (in_pos < input.size()) {
        const size_t chunk = std::min(dist(rng), input.size() - in_pos);
        const bool is_last = in_pos + chunk >= input.size();
        auto result = dec.decompress_some(byte_span(input).subspan(in_pos, chunk),
                                          mutable_byte_span(output).subspan(out_pos), is_last);
        REQUIRE(result.has_value());
        REQUIRE((result->finished() || result->progressed()));
        in_pos += result->bytes_read;
        out_pos += result->bytes_written;
        if (result->finished()) break;
    }
    output.resize(out_pos);
    return output;
}

} // namespace

TEST_SUITE("StreamingHarness") {
    TEST_CASE("stream_decode reports each control decoder's end the same way under every schedule") {
        const auto input = sample(40);
        struct row {
            const char* name;
            control kind;
            size_t length;
            size_t at;
            bool finished;
            size_t consumed;      // also the bytes written, which are the input's first bytes
            const char* diagnosis;  // expected in the error, empty when finished
        };
        const row rows[] = {
            {"finishes", control::finishes, 40, 0, true, 40, ""},
            {"leaves trailing input", control::finishes, 33, 0, true, 33, ""},
            {"finishes on an empty final call", control::on_empty_final, 40, 0, true, 40, ""},
            {"never finishes", control::never, 40, 0, false, 40, "Stalled streaming decoder"},
            {"stalls", control::stalls, 40, 11, false, 11, "Stalled streaming decoder"},
            {"fails", control::fails, 40, 11, false, 11, "Decompression error: control failure"},
            {"reads more than offered", control::overreads, 40, 0, false, 0, "Invalid decoder progress"},
            {"writes more than offered", control::overwrites, 40, 0, false, 0, "Invalid decoder progress"},
        };
        for (const auto& r : rows) {
            CAPTURE(std::string(r.name));
            for (const auto& schedule : schedules()) {
                CAPTURE(schedule.name);
                control_decoder decoder(r.kind, r.length, r.at);
                const auto outcome = stream_decode(decoder, input, schedule, {64});
                CAPTURE(outcome.describe());
                CHECK(outcome.finished == r.finished);
                CHECK(outcome.consumed == r.consumed);
                CHECK(outcome.output == byte_vector(input.begin(), input.begin() + static_cast<std::ptrdiff_t>(r.consumed)));
                if (r.finished) {
                    CHECK(outcome.error.empty());
                } else {
                    CHECK(outcome.error.find(r.diagnosis) == 0);
                    CHECK(outcome.error.find(schedule.name) != std::string::npos);
                }
            }
        }
    }

    TEST_CASE("stream_decode diagnoses decoders and schedules that cannot finish") {
        const auto input = sample(40);
        SUBCASE("a decoder that never finishes stalls on the final empty call") {
            control_decoder decoder(control::never, 40);
            const auto outcome = stream_decode(decoder, input, fixed_chunks(40), {64});
            CHECK(outcome.calls == 2);
            CHECK(outcome.error ==
                  "Stalled streaming decoder: no progress with 0 input bytes (final) and 24 output bytes offered "
                  "(fixed input 40, output all, call 2)");
        }
        SUBCASE("a decoder whose output space runs out stops when no space is left") {
            control_decoder decoder(control::endless, 40);
            const auto outcome = stream_decode(decoder, input, fixed_chunks(5), {16});
            CHECK_FALSE(outcome.finished);
            CHECK(outcome.output == byte_vector(16, 'A'));
            CHECK(outcome.error.find("Stalled streaming decoder") == 0);
        }
        SUBCASE("a growing destination stops at its limit") {
            control_decoder decoder(control::endless, 40);
            const auto outcome = stream_decode(decoder, input, fixed_chunks(5), {16, 16, 100});
            CHECK_FALSE(outcome.finished);
            CHECK(outcome.output == byte_vector(100, 'A'));
            CHECK(outcome.error.find("Stalled streaming decoder") == 0);
        }
        SUBCASE("a schedule that offers no input is diagnosed") {
            control_decoder decoder(control::finishes, 40);
            const auto outcome = stream_decode(decoder, input, fixed_chunks(0), {64});
            CHECK(outcome.calls == 1);
            CHECK(outcome.error.find("Stalled streaming decoder: no progress with 0 input bytes and 64") == 0);
        }
        SUBCASE("the call that carries the last input bytes is final") {
            control_decoder decoder(control::on_whole_input, 40);
            const auto outcome = stream_decode(decoder, input, fixed_chunks(40), {64});
            CHECK(outcome.finished);
            CHECK(outcome.calls == 1);
        }
    }

    TEST_CASE("Schedules offer the sizes of the formulas the split checks used before") {
        const auto input = sample(40);
        SUBCASE("two parts: the first size until something is read, then the other") {
            recording_decoder decoder;
            CHECK(stream_decode(decoder, input, two_part_chunks(5, 12, 7), {64}).finished);
            using offer = recording_decoder::offer;
            CHECK(decoder.offers == std::vector<offer>{{5, 7, false}, {12, 7, false}, {12, 7, false}, {11, 7, true}});
        }
        SUBCASE("minstd: an input size after the first call, an output size on every call") {
            // The old loop: n = read ? 1 + rng() % 29 : first, then m = 1 + rng() % 17.
            recording_decoder decoder;
            CHECK(stream_decode(decoder, input, minstd_chunks(3, 2, 29, 17), {64}).finished);
            std::minstd_rand rng(3);
            std::vector<recording_decoder::offer> expected;
            for (size_t read = 0; read < input.size();) {
                const size_t n = std::min(input.size() - read, read ? 1 + rng() % 29 : size_t(2));
                const size_t m = 1 + rng() % 17;
                read += n;
                expected.push_back({n, m, read == input.size()});
            }
            CHECK(decoder.offers == expected);
        }
    }

    TEST_CASE("Run checks fail through stream_failure for each way a run goes wrong") {
        const auto input = sample(40);
        auto run = [&](control kind, size_t length, size_t at = 0) {
            control_decoder decoder(kind, length, at);
            return stream_decode(decoder, input, fixed_chunks(7), {64});
        };
        CHECK(stream_failure(run(control::finishes, 40), 40, input).empty());
        const byte_vector first33(input.begin(), input.begin() + 33);
        CHECK(stream_failure(run(control::finishes, 33), 33, first33).empty());
        CHECK(stream_failure(run(control::finishes, 33), 40, first33) == "consumed 33 input bytes, expected 40");
        CHECK(stream_failure(run(control::finishes, 40), 40, first33) == "wrote 40 bytes, expected 33");
        auto changed = input;
        changed[17] = 'Z';
        CHECK(stream_failure(run(control::finishes, 40), 40, changed) == "output differs from offset 17");
        const auto unfinished = run(control::never, 40);
        CHECK(stream_failure(unfinished, 40, input) == unfinished.describe());
        CHECK(stream_failure(run(control::fails, 40, 11), 40, input).find("Decompression error: control failure") !=
              std::string::npos);

        SUBCASE("split checks") {
            control_decoder good(control::finishes, 40);
            size_t runs = 0;
            CHECK(split_failures(good, input, input, 0, &runs).empty());
            CHECK(runs == 39 + 12);
            control_decoder trailing(control::finishes, 33);
            CHECK(split_failures(trailing, input, first33, 7).empty());
            CHECK(split_failures(trailing, input, first33, 0).size() == runs);
            control_decoder never(control::never, 40);
            const auto failures = split_failures(never, input, input, 0);
            REQUIRE(failures.size() == runs);
            CHECK(failures.front().find("first 1, then fixed input 40, output 40: unfinished") == 0);
            CHECK(summarize_failures(failures, runs).find("51 of 51 runs failed; first: first 1, then") == 0);
        }
        SUBCASE("streaming checks") {
            streaming_test_config config;
            config.name = "control";
            config.compressed = input;
            config.expected = input;
            config.output_buffer_sizes = {5};
            size_t runs = 0;
            CHECK(streaming_failures(config, [] { return std::make_unique<control_decoder>(control::finishes, 40); },
                                     &runs).empty());
            CHECK(runs == 1 + 8 + 1 + 10);  // chunk sizes 64 and 256 exceed the input
            // Only a call that carries and writes all 40 bytes finishes it, so only the
            // one-shot run passes.
            const auto failures = streaming_failures(
                config, [] { return std::make_unique<control_decoder>(control::on_whole_input, 40); });
            CHECK(failures.size() == 19);
            CHECK(failures.front().find("fixed input 1, output all: unfinished") == 0);
            config.expected.back() = 'Z';
            const auto wrong = streaming_failures(
                config, [] { return std::make_unique<control_decoder>(control::finishes, 40); });
            REQUIRE(wrong.size() == runs);
            CHECK(wrong.front() == "one-shot: 40 bytes, expected 40 with different content");
            CHECK(wrong.back() == "random trial 9, input 1..20: output differs from offset 39");
        }
    }

    TEST_CASE("The old random trials accepted correct bytes from a decoder that never finished") {
        // This decoder ends only when one final call carries all its input, as a decoder
        // with chunk-dependent end detection might: decompress() passes it.
        const auto input = sample(40);
        control_decoder decoder(control::on_whole_input, 40);
        byte_vector whole(64);
        auto once = decoder.decompress(input, whole);
        REQUIRE(once.has_value());
        CHECK(*once == 40);

        auto rng = std::make_shared<std::mt19937>(42);
        std::uniform_int_distribution<size_t> dist(1, 20);
        for (int trial = 0; trial < 10; ++trial) {
            CAPTURE(trial);
            decoder.reset();
            std::mt19937 old_rng = *rng;
            const auto old_output = old_random_trial(decoder, input, 64, old_rng, dist);
            CHECK(old_output == input);  // the false success

            decoder.reset();
            const auto outcome = stream_decode(decoder, input, uniform_chunks(rng, 20, trial), {64});
            CHECK(*rng == old_rng);  // the same chunk sizes
            CHECK(outcome.output == input);
            CHECK_FALSE(outcome.finished);
            CHECK(outcome.error.find("Stalled streaming decoder: no progress with 0 input bytes (final)") == 0);
        }
    }

    TEST_CASE("decompress_chunked rejects empty chunks and throws the diagnosis") {
        const auto input = sample(10);
        control_decoder decoder(control::finishes, 10);
        CHECK_THROWS_AS((void)decompress_chunked(decoder, input, 0, 4), std::invalid_argument);
        CHECK_THROWS_AS((void)decompress_chunked(decoder, input, 4, 0), std::invalid_argument);
        CHECK(decompress_chunked(decoder, input, 3, 4) == input);
        control_decoder failing(control::fails, 10, 4);
        CHECK_THROWS_WITH((void)decompress_chunked(failing, input, 3, 4),
                          "Decompression error: control failure (fixed input 3, output all, call 3)");
    }
}

TEST_CASE("Split traces distinguish a decoder error from a stall and preserve progress") {
    const auto input = sample(6);
    control_decoder fails(control::fails, 6, 3);
    const auto partial = stream_decode(fails, input, two_part_chunks(2, 1, 1), {1, 1});
    REQUIRE(partial.failure);
    CHECK(partial.failure->code() == error_code::CorruptData);
    CHECK(partial.failure->message() == "control failure");
    CHECK(partial.consumed == 3);
    CHECK(partial.reported == 3);
    CHECK(partial.progress_total == 6);
    CHECK(partial.output == sample(3));

    control_decoder stalls(control::stalls, 6, 3);
    const auto stalled = stream_decode(stalls, input, two_part_chunks(2, 1, 1), {1, 1});
    CHECK_FALSE(stalled.failure);
    CHECK(stalled.error.starts_with("Stalled streaming decoder"));

    control_decoder ok(control::finishes, 6);
    check_every_split(ok, input, input, {.extra_schedule = true, .progress_total = 6});
}

TEST_CASE("Split traces offer a fresh destination even after partial writes") {
    class one_byte final : public decompressor {
    public:
        void reset() override {}
        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
            offers.push_back(out.size());
            out.front() = in.front();
            note_output(1);
            return final && in.size() == 1 ? stream_result::done(1, 1) : stream_result::need_input(1, 1);
        }
        std::vector<size_t> offers;
    } decoder;
    const auto input = sample(5);
    auto run = trace_split(decoder, input, 2, 3, 2);
    REQUIRE(run);
    CHECK(run->output == input);
    CHECK(decoder.offers == std::vector<size_t>(5, 2));
}

TEST_CASE("MSB bit writer pads partial words and reverses bytes within each word") {
    msb_bit_writer bits;
    bits.put(0xabc, 12);
    bits.put(0xde, 8);
    CHECK(bits.position() == 20);
    CHECK(bits.words(1) == byte_vector{0xab, 0xcd, 0xe0});
    CHECK(bits.words(2) == byte_vector{0xcd, 0xab, 0, 0xe0});
    CHECK(bits.words(4) == byte_vector{0, 0xe0, 0xcd, 0xab});
    bits.align();
    bits.put(0x12345678, 32);
    CHECK(bits.position() == 56);
    CHECK(bits.words(4) == byte_vector{0x12, 0xe0, 0xcd, 0xab, 0, 0x78, 0x56, 0x34});
}
