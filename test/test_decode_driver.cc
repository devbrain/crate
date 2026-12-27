#include <crate/compression/inflate.hh>
#include <crate/compression/codec_stream.hh>
#include <crate/compression/ace_lz.hh>
#include <crate/compression/arj_lz.hh>
#include <crate/compression/lzw.hh>
#include <crate/compression/lzx.hh>
#include <crate/compression/quantum.hh>
#include <crate/test_config.hh>
#ifdef CRATE_WITH_XZ
#include <crate/compression/xz.hh>
#include "test_streaming.hh"
#endif
#include "check_error.hh"
#include "fixture_io.hh"
#include "temp_directory.hh"
#include "address_space_limit.hh"
#include <crate/core/archive_input.hh>
#include <crate/core/growing_output.hh>
#include <crate/core/lz_window.hh>
#include <doctest/doctest.h>
#include <crate/core/decompressing_stream.hh>
#include <cstring>
#include <iterator>
#include <limits>
#include <new>
#include <optional>
#include <type_traits>
#include <vector>
#include <sstream>
#include <stdexcept>
#include <string>

using namespace crate;

namespace {
    const byte token[]{'a', 'b', 'c'};

    struct short_source : memory_input_stream {
        short_source() : memory_input_stream(token) {}
        int reads_before_error = 10;

        result_t<size_t> read(mutable_byte_span dest) {
            if (!reads_before_error--) return make_unexpected(error{error_code::ReadError});
            return memory_input_stream::read(dest.first(1));
        }
    };

    struct failing_sink : output_stream {
        void_result_t write(byte_span) override { return make_unexpected(error{error_code::WriteError}); }
    };

    struct test_decoder : bounded_decompressor {
        enum mode { drain, partial, stall, fail };
        explicit test_decoder(mode behavior = drain) : behavior_(behavior) {}

        mode behavior_;
        bool streaming = true;
        int calls = 0;
        bool supports_streaming() const override { return streaming; }
        bool bounded() const { return expected_output_set(); }
        void reset() override { calls = 0; }

        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
            REQUIRE(++calls <= 8);
            REQUIRE(bounded());
            if (behavior_ == stall) return stream_result::need_output(0, 0);
            if (behavior_ == fail) return make_unexpected(error{error_code::CorruptData});
            if (behavior_ == partial) {
                if (!final) return stream_result::need_input(in.size() > 1 ? 1 : 0, 0);
                REQUIRE(in.size() == 1);
                CHECK(in.front() == 'c');
            } else if (!in.empty()) {
                return stream_result::need_input(1, 0);
            }
            REQUIRE(final);
            REQUIRE(!out.empty());
            out.front() = 'x';
            return stream_result::done(in.size(), 1);
        }
    };
}

TEST_CASE("One-shot decoding drains a final byte, rejects stalls and releases bounds") {
    test_decoder decoder;
    byte output[1]{};
    REQUIRE(decoder.decompress(token, output).value() == 1);
    CHECK(output[0] == 'x');
    CHECK(decoder.calls == 4);
    CHECK_FALSE(decoder.bounded());
    decoder.reset();
    decoder.behavior_ = test_decoder::stall;
    ::test::check_error(decoder.decompress(token, output), error_code::CorruptData);
    CHECK(decoder.calls == 1);
    CHECK_FALSE(decoder.bounded());
    ::test::check_error(decoder.decompress(token, {}), error_code::OutputBufferOverflow);
    CHECK_FALSE(decoder.bounded());
}

TEST_CASE("Stream drivers drain header-only steps and retain the final partial token") {
    for (auto mode : {test_decoder::drain, test_decoder::partial}) {
        short_source source;
        test_decoder decoder(mode);
        vector_output_stream output;
        REQUIRE(decoder.decompress_stream(source, output, 1).value() == 1);
        CHECK(output.data() == byte_vector{'x'});
        CHECK_FALSE(decoder.bounded());

        std::istringstream stream("abc");
        idecompressing_stream reader(stream, std::make_unique<test_decoder>(mode), 2, 1, 1);
        CHECK(reader.get() == 'x');
        CHECK(reader.get() == std::char_traits<char>::eof());
        CHECK_FALSE(reader.has_decompression_error());
    }
}

TEST_CASE("Stream drivers keep unread input at the front of one window") {
    detail::input_window window(8);
    auto room = window.make_room();
    REQUIRE(room.size() == 8);
    std::memcpy(room.data(), "abcdef", 6);
    window.size += 6;
    window.pos += 4;
    CHECK(std::string(reinterpret_cast<const char*>(window.unread().data()), window.unread().size()) == "ef");
    // The unread bytes move to the front; the room follows them.
    room = window.make_room();
    CHECK(room.size() == 6);
    CHECK(window.pos == 0);
    CHECK(std::string(reinterpret_cast<const char*>(window.unread().data()), window.unread().size()) == "ef");
    // Only a step that wants input before the end, with room left, refills.
    CHECK(window.wants_refill(stream_result::need_input(0, 0), false));
    CHECK_FALSE(window.wants_refill(stream_result::need_input(0, 0), true));
    CHECK_FALSE(window.wants_refill(stream_result::need_output(0, 0), false));
    window.size = 8;
    CHECK_FALSE(window.wants_refill(stream_result::need_input(0, 0), false));
    CHECK(window.make_room().empty());
}

TEST_CASE("Stream drivers report stalls and decoder errors") {
    for (auto mode : {test_decoder::stall, test_decoder::fail}) {
        short_source source;
        test_decoder decoder(mode);
        vector_output_stream output;
        ::test::check_error(decoder.decompress_stream(source, output, 1), error_code::CorruptData);
        CHECK_FALSE(decoder.bounded());
        CHECK(decoder.calls == 1);
        std::istringstream stream("abc");
        idecompressing_stream reader(stream, std::make_unique<test_decoder>(mode), 2, 1, 1);
        CHECK(reader.get() == std::char_traits<char>::eof());
        REQUIRE(reader.has_decompression_error());
        CHECK(reader.decompression_error().code() == error_code::CorruptData);
    }
}

TEST_CASE("Stream drivers report a decoder that wants input while its buffer is full") {
    struct hungry : decompressor {
        int calls = 0;
        bool supports_streaming() const override { return true; }
        void reset() override {}
        result_t<stream_result> decompress_some(byte_span, mutable_byte_span, bool) override {
            REQUIRE(++calls <= 2);
            return stream_result::need_input(0, 0);
        }
    };
    std::istringstream text("abc");
    auto owned = std::make_unique<hungry>();
    auto* decoder = owned.get();
    idecompressing_stream reader(text, std::move(owned), 2, 1);
    CHECK(reader.get() == std::char_traits<char>::eof());
    REQUIRE(reader.has_decompression_error());
    CHECK(reader.decompression_error().code() == error_code::CorruptData);
    // The full buffer grows first, so the second call gets the rest as final input.
    CHECK(decoder->calls == 2);
    CHECK(text.eof());

    const byte_vector big(64 * 1024 + 1, 'a');
    memory_input_stream source(big);
    vector_output_stream sink;
    hungry generic;
    ::test::check_error(generic.decompress_stream(source, sink, 0), error_code::CorruptData);
    CHECK(generic.calls == 1);
    CHECK(source.tell().value() == 64 * 1024);
}

TEST_CASE("Bounded stream calls release the expected size on all I/O exits") {
    for (bool streaming : {true, false}) {
        test_decoder decoder;
        decoder.streaming = streaming;
        vector_output_stream output;
        for (int reads : {0, 1}) {
            short_source source;
            source.reads_before_error = reads;
            ::test::check_error(decoder.decompress_stream(source, output, 3), error_code::ReadError);
            CHECK_FALSE(decoder.bounded());
            decoder.reset();
        }
        failing_sink sink;
        short_source source;
        ::test::check_error(decoder.decompress_stream(source, sink, 1), error_code::WriteError);
        CHECK_FALSE(decoder.bounded());
        decoder.reset();
        REQUIRE(source.seek(0));
        CHECK(decoder.decompress_stream(source, output, 2).value() == 1);
        CHECK_FALSE(decoder.bounded());
    }
}

namespace {
    // Emits `total` bytes of a pattern whatever its input, which it consumes whole. With an
    // end marker it reports done after the last byte; without one it then asks for input.
    // A bounded variant stops at the expected size like the bounded decoders.
    template<class Base>
    struct pattern_decoder : Base {
        pattern_decoder(size_t size, bool marked) : total(size), end_marker(marked) {}

        size_t total;
        bool end_marker;
        size_t emitted = 0;
        std::vector<size_t> windows;
        bool fail = false;
        bool throws = false;

        static byte at(size_t i) { return static_cast<byte>(i % 251); }
        bool bounded() const {
            if constexpr (std::is_base_of_v<bounded_decompressor, Base>) return this->expected_output_set();
            return false;
        }
        void reset() override { emitted = 0; windows.clear(); }

        result_t<stream_result> decompress_some(byte_span in, mutable_byte_span out, bool final) override {
            REQUIRE(final);
            REQUIRE(windows.size() < 64);
            windows.push_back(out.size());
            if (fail) return make_unexpected(error{error_code::InvalidMatchDistance});
            if (throws) throw std::bad_alloc();
            size_t space = out.size();
            if constexpr (std::is_base_of_v<bounded_decompressor, Base>) space = this->output_limit(space);
            const size_t n = std::min(space, total - emitted);
            for (size_t i = 0; i < n; ++i) out[i] = at(emitted + i);
            emitted += n;
            auto status = emitted < total ? decode_status::needs_more_output
                        : end_marker      ? decode_status::done
                                          : decode_status::needs_more_input;
            if constexpr (std::is_base_of_v<bounded_decompressor, Base>) return this->account_output(in.size(), n, status);
            return stream_result{in.size(), n, status};
        }
    };

    using unbounded_pattern = pattern_decoder<decompressor>;
    using bounded_pattern = pattern_decoder<bounded_decompressor>;

    byte_vector pattern(size_t size) {
        byte_vector bytes(size);
        for (size_t i = 0; i < size; ++i) bytes[i] = unbounded_pattern::at(i);
        return bytes;
    }

    using detail::member_end;
    constexpr size_t one_gib = size_t{1} << 30;
}

TEST_CASE("Whole-member decoding grows the output with the decoded bytes") {
    for (auto end : {member_end::exact, member_end::allow_short, member_end::must_finish}) {
        CAPTURE(static_cast<int>(end));
        unbounded_pattern decoder(300000, true);
        auto result = detail::decode_member(decoder, token, one_gib, end);
        if (end == member_end::exact) {
            ::test::check_error(result, error_code::CorruptData);
        } else {
            REQUIRE(result);
            CHECK(*result == pattern(300000));
            CHECK(result->capacity() < (size_t{1} << 20));
        }
        // Windows start at 64 KiB and double the output each time.
        CHECK(decoder.windows == std::vector<size_t>{65536, 65536, 131072, 262144});
    }
    // A small member is offered exactly its size.
    unbounded_pattern small(10, true);
    CHECK(detail::decode_member(small, token, 10, member_end::exact).value() == pattern(10));
    CHECK(small.windows == std::vector<size_t>{10});
}

TEST_CASE("Whole-member decoding reserves no more than the declared size") {
    // A byte past a doubling, between doublings, and on one.
    for (size_t size : {size_t{131073}, size_t{300000}, size_t{1} << 20, (size_t{1} << 21) + 1}) {
        for (auto end : {member_end::exact, member_end::allow_short, member_end::must_finish}) {
            CAPTURE(size);
            CAPTURE(static_cast<int>(end));
            unbounded_pattern decoder(size, true);
            auto result = detail::decode_member(decoder, token, size, end);
            REQUIRE(result);
            CHECK(*result == pattern(size));
            // A stream that must end has one byte of room to show that it goes on.
            CHECK(result->capacity() <= size + (end == member_end::must_finish ? 1 : 0));
        }
    }
}

TEST_CASE("Whole-member decoding appends member after member without moving the output each time") {
    for (size_t size : {size_t{65536}, size_t{300000}}) {
        CAPTURE(size);
        byte_vector output;
        size_t moves = 0;
        const byte* at = nullptr;
        for (int i = 0; i < 256; ++i) {
            unbounded_pattern decoder(size, true);
            REQUIRE(detail::decode_member(decoder, token, size, member_end::allow_short, output).value() == size);
            if (output.data() != at) ++moves;
            at = output.data();
        }
        CHECK(output.size() == 256 * size);
        // The output at least doubles when it moves.
        CHECK(moves <= 12);
    }
}

TEST_CASE("Whole-member decoding ends exact, short and finishing members by their policy") {
    struct row {
        const char* name;
        member_end end;
        size_t total;
        bool end_marker;
        size_t declared;
        std::optional<error_code> code;
        size_t produced;
        size_t calls;
    };
    const row rows[] = {
        // The declared size ends the member whether or not the stream goes on.
        {"exact", member_end::exact, 10, false, 10, std::nullopt, 10, 1},
        {"exact, stream goes on", member_end::exact, 20, false, 10, std::nullopt, 10, 1},
        {"exact, stream ends early", member_end::exact, 10, true, 12, error_code::CorruptData, 0, 1},
        {"exact, input used up early", member_end::exact, 10, false, 12, error_code::CorruptData, 0, 1},
        {"exact, empty", member_end::exact, 5, true, 0, std::nullopt, 0, 0},
        {"short", member_end::allow_short, 10, false, 10, std::nullopt, 10, 1},
        {"short, stream goes on", member_end::allow_short, 20, true, 10, std::nullopt, 10, 1},
        {"short, stream ends early", member_end::allow_short, 10, true, 12, std::nullopt, 10, 1},
        {"short, input used up early", member_end::allow_short, 10, false, 12, std::nullopt, 10, 1},
        {"short, empty", member_end::allow_short, 5, true, 0, std::nullopt, 0, 0},
        // A stream that must end is offered one byte past the declared size.
        {"finish", member_end::must_finish, 10, true, 10, std::nullopt, 10, 1},
        {"finish early", member_end::must_finish, 10, true, 12, std::nullopt, 10, 1},
        {"finish, stream goes on", member_end::must_finish, 11, true, 10, error_code::OutputBufferOverflow, 0, 1},
        {"finish, stream goes on far", member_end::must_finish, 20, true, 10, error_code::OutputBufferOverflow, 0, 1},
        {"finish, no end marker", member_end::must_finish, 10, false, 12, error_code::CorruptData, 0, 2},
        {"finish, empty", member_end::must_finish, 0, true, 0, std::nullopt, 0, 1},
        {"finish, empty declared", member_end::must_finish, 1, true, 0, error_code::OutputBufferOverflow, 0, 1},
    };
    for (const auto& r : rows) {
        const std::string name = r.name;
        CAPTURE(name);
        unbounded_pattern decoder(r.total, r.end_marker);
        byte_vector output{'k'};
        auto result = detail::decode_member(decoder, token, r.declared, r.end, output);
        CHECK(decoder.windows.size() == r.calls);
        if (r.code) {
            ::test::check_error(result, *r.code);
            CHECK(output == byte_vector{'k'});
        } else {
            REQUIRE(result);
            CHECK(*result == r.produced);
            // The member is appended to what the output held.
            auto expected = pattern(r.produced);
            expected.insert(expected.begin(), 'k');
            CHECK(output == expected);
        }
    }
}

TEST_CASE("Bounded decoders end whole members at the declared size, which may be zero") {
    for (auto end : {member_end::exact, member_end::allow_short, member_end::must_finish}) {
        CAPTURE(static_cast<int>(end));
        bounded_pattern decoder(100, false);
        CHECK(detail::decode_member(decoder, token, 50, end).value() == pattern(50));
        CHECK_FALSE(decoder.bounded());
        decoder.reset();
        CHECK(detail::decode_member(decoder, token, 0, end).value().empty());
        CHECK(decoder.windows.empty());
        CHECK_FALSE(decoder.bounded());
    }
    // A bounded stream that stops short ends the member by policy.
    bounded_pattern ends(10, true);
    CHECK(detail::decode_member(ends, token, 12, member_end::must_finish).value() == pattern(10));
    ends.reset();
    ::test::check_error(detail::decode_member(ends, token, 12, member_end::exact), error_code::CorruptData);
    bounded_pattern dry(10, false);
    ::test::check_error(detail::decode_member(dry, token, 12, member_end::must_finish), error_code::CorruptData);
    CHECK(dry.windows.size() == 2);
    CHECK_FALSE(dry.bounded());
}

TEST_CASE("Whole-member decoding reports decoder errors and allocation failures") {
    for (bool throws : {false, true}) {
        CAPTURE(throws);
        bounded_pattern decoder(10, true);
        decoder.fail = !throws;
        decoder.throws = throws;
        byte_vector output{'k'};
        ::test::check_error(detail::decode_member(decoder, token, 10, member_end::must_finish, output),
                            throws ? error_code::AllocationLimitExceeded : error_code::InvalidMatchDistance);
        CHECK(output == byte_vector{'k'});
        CHECK_FALSE(decoder.bounded());
    }
}

TEST_CASE("Sized archive input requires all bytes and propagates read errors") {
    short_source source;
    const byte_vector expected{'a', 'b', 'c'};
    CHECK(detail::read_sized(source).value() == expected);
    ::test::check_error(detail::read_sized(source), error_code::ReadError);
    REQUIRE(source.seek(0));
    source.reads_before_error = 1;
    ::test::check_error(detail::read_sized(source), error_code::ReadError);
    memory_input_stream empty({});
    CHECK(detail::read_sized(empty).value().empty());
}

namespace {
    // A source that claims size bytes.
    struct claimed_size_source : memory_input_stream {
        explicit claimed_size_source(size_t claimed) : memory_input_stream(token), claimed_(claimed) {}
        [[nodiscard]] result_t<size_t> size() const { return claimed_; }
        size_t claimed_;
    };
}

TEST_CASE("Sized archive input refuses a size that no buffer can hold, without throwing") {
    claimed_size_source source(std::numeric_limits<size_t>::max());
    ::test::check_error(detail::read_sized(source), error_code::AllocationLimitExceeded);
}

TEST_CASE("Sized archive input reports a buffer that memory cannot supply, without throwing") {
    // The largest size a buffer may have, which no 64-bit address space can supply.
    const size_t claimed = byte_vector().max_size();
    if (!::test::allocation_failure_throws || sizeof(void*) < 8) {
        MESSAGE("an allocation of " << claimed << " bytes does not fail with std::bad_alloc here; the check is skipped");
        return;
    }
    claimed_size_source source(claimed);
    const auto data = detail::read_sized(source);
    ::test::check_error(data, error_code::AllocationLimitExceeded);
    CHECK(std::string(data.error().message()).find("Out of memory") != std::string::npos);
}

#ifdef CRATE_WITH_XZ

namespace {
    // Independent fixtures produced by Python lzma for the same payload, "archive bytes\n".
    const byte_vector XZ_ARCHIVE_BYTES = {
        0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00, 0x00, 0x04, 0xe6, 0xd6, 0xb4, 0x46,
        0x02, 0x00, 0x21, 0x01, 0x16, 0x00, 0x00, 0x00, 0x74, 0x2f, 0xe5, 0xa3,
        0x01, 0x00, 0x0d, 0x61, 0x72, 0x63, 0x68, 0x69, 0x76, 0x65, 0x20, 0x62,
        0x79, 0x74, 0x65, 0x73, 0x0a, 0x00, 0x00, 0x00, 0x3b, 0x27, 0x07, 0xcb,
        0x67, 0xf7, 0x85, 0x98, 0x00, 0x01, 0x26, 0x0e, 0x08, 0x1b, 0xe0, 0x04,
        0x1f, 0xb6, 0xf3, 0x7d, 0x01, 0x00, 0x00, 0x00, 0x00, 0x04, 0x59, 0x5a,
    };
    const byte_vector LZMA_ARCHIVE_BYTES = {
        0x5d, 0x00, 0x00, 0x80, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x00, 0x30, 0x9c, 0x88, 0x8a, 0x1c, 0x41, 0x80, 0xa9, 0x79, 0x04,
        0x02, 0xfb, 0x70, 0x86, 0xc2, 0x45, 0x69, 0xd6, 0x7f, 0xff, 0xd7, 0xd9,
        0x00, 0x00,
    };
}

TEST_CASE("XZ and LZMA-Alone preserve output, errors and reset across short chunks") {
    const std::string text = "archive bytes\n";
    const byte_vector expected(text.begin(), text.end());
    // Bytes that cannot begin a stream: .xz has a signature, .lzma has none.
    auto check = [&](decompressor& decoder, const byte_vector& input, error_code garbage) {
        const auto run = crate::test::stream_decode(decoder, input, crate::test::fixed_chunks(1), {3, 3});
        CHECK(run.describe() == "finished after " + std::to_string(run.calls) + " calls, consumed " +
                                    std::to_string(input.size()) + ", wrote " + std::to_string(expected.size()));
        CHECK(run.output == expected);
        CHECK(run.reported == expected.size());
        decoder.reset();
        byte_vector output(expected.size());
        REQUIRE(decoder.decompress(input, output).value() == expected.size());
        CHECK(output == expected);
        decoder.reset();
        byte_vector extra(100);
        auto result = decoder.decompress(byte_span(input).first(5), extra);
        ::test::check_error(result, error_code::InputBufferUnderflow);
        decoder.reset();
        result = decoder.decompress(byte_vector(50, 0xff), extra);
        ::test::check_error(result, garbage);
    };
    xz_decompressor xz;
    check(xz, XZ_ARCHIVE_BYTES, error_code::InvalidSignature);
    lzma_decompressor lzma;
    check(lzma, LZMA_ARCHIVE_BYTES, error_code::CorruptData);
}

TEST_CASE("Truncated XZ and LZMA-Alone input stays InputBufferUnderflow after idle calls") {
    // liblzma fails the second call in a row that makes no progress with LZMA_BUF_ERROR;
    // an idle non-final call before the final one must not turn the end of input into
    // corrupt data.
    auto check = [](decompressor& decoder, const byte_vector& input) {
        for (size_t size = 1; size < input.size(); ++size) {
            CAPTURE(size);
            const auto cut = byte_span(input).first(size);
            auto finish = [&](size_t read) {
                byte_vector room(64);
                auto end = decoder.decompress_some(cut.subspan(read), room, true);
                ::test::check_error(end, error_code::InputBufferUnderflow);
            };
            // An idle call with nothing new to read.
            decoder.reset();
            byte_vector output(64);
            auto first = decoder.decompress_some(cut, output, false);
            REQUIRE(first);
            REQUIRE(first->bytes_read == size);
            auto idle = decoder.decompress_some({}, output, false);
            REQUIRE(idle);
            CHECK_FALSE(idle->progressed());
            finish(size);
            // An idle call after one that filled the output exactly.
            if (first->bytes_written) {
                decoder.reset();
                byte_vector exact(first->bytes_written);
                auto full = decoder.decompress_some(cut, exact, false);
                REQUIRE(full);
                CHECK(full->bytes_written == exact.size());
                auto after = decoder.decompress_some(cut.subspan(full->bytes_read), exact, false);
                REQUIRE(after);
                finish(full->bytes_read + after->bytes_read);
            }
            // Through istreams whose small buffers make idle calls of their own.
            for (size_t in : {1u, 2u, 3u}) {
                for (size_t out : {1u, 2u, 7u}) {
                    CAPTURE(in);
                    CAPTURE(out);
                    decoder.reset();
                    std::istringstream source(std::string(cut.begin(), cut.end()));
                    struct borrowed final : decompressor {
                        decompressor& inner;
                        explicit borrowed(decompressor& d) : inner(d) {}
                        result_t<stream_result> decompress_some(byte_span i, mutable_byte_span o, bool f) override {
                            return inner.decompress_some(i, o, f);
                        }
                        void reset() override { inner.reset(); }
                    };
                    idecompressing_stream stream(source, std::make_unique<borrowed>(decoder), in, out);
                    std::string ignored(std::istreambuf_iterator<char>(stream), {});
                    REQUIRE(stream.has_decompression_error());
                    CHECK(stream.decompression_error().code() == error_code::InputBufferUnderflow);
                }
            }
        }
    };
    xz_decompressor xz;
    check(xz, XZ_ARCHIVE_BYTES);
    lzma_decompressor lzma;
    check(lzma, LZMA_ARCHIVE_BYTES);
}
#endif

TEST_CASE("Codec library outcomes map to one stream_result rule") {
    using detail::finish_external;
    using detail::library_call;
    auto status = [](const result_t<stream_result>& r) { return r.value().status; };
    CHECK(status(finish_external("test", true, library_call{3, 4, true, true})) == decode_status::done);
    CHECK(status(finish_external("test", true, library_call{0, 0, false, true})) == decode_status::needs_more_output);
    CHECK(status(finish_external("test", true, library_call{1, 0, false, false})) == decode_status::needs_more_input);
    CHECK(status(finish_external("test", true, library_call{0, 1, false, false})) == decode_status::needs_more_input);
    CHECK(status(finish_external("test", false, library_call{})) == decode_status::needs_more_input);
    auto end = finish_external("test", true, library_call{});
    ::test::check_error(end, error_code::InputBufferUnderflow, "Unexpected end of test input");
    auto counts = finish_external("test", false, library_call{5, 6, false, false}).value();
    CHECK(counts.bytes_read == 5);
    CHECK(counts.bytes_written == 6);
}

namespace {
    // Returns scripted results, each noted through the base class with a declared total.
    class noting_decoder final : public decompressor {
    public:
        std::vector<result_t<stream_result>> script;

        result_t<stream_result> decompress_some(byte_span, mutable_byte_span, bool) override {
            auto next = script.front();
            script.erase(script.begin());
            return noted(std::move(next), 100);
        }
        void reset() override {}
    };
}

TEST_CASE("Decoders note each successful call's output once, and nothing for calls without output") {
    noting_decoder decoder;
    decoder.script = {stream_result::need_input(1, 0), stream_result::need_output(2, 7),
                      make_unexpected(error{error_code::CorruptData, "test"}), stream_result::done(0, 3)};
    std::vector<std::pair<size_t, size_t>> reported;
    decoder.set_progress_callback([&](size_t n, size_t total) { reported.emplace_back(n, total); });
    byte_vector out(8);
    CHECK(decoder.decompress_some({}, out, false).has_value());
    CHECK(decoder.decompress_some({}, out, false).has_value());
    CHECK_FALSE(decoder.decompress_some({}, out, false).has_value());
    CHECK(decoder.decompress_some({}, out, true).has_value());
    CHECK(reported == std::vector<std::pair<size_t, size_t>>{{7, 100}, {3, 100}});
}

TEST_CASE("Binary fixtures distinguish missing, empty and binary files") {
    ::test::temp_directory tmp;
    const auto file = tmp.path / "input.bin";
    CHECK_THROWS_AS(::test::read_file(file), std::runtime_error);
    std::ofstream(file, std::ios::binary).close();
    CHECK(::test::read_file(file).empty());
    std::ofstream(file, std::ios::binary).write("\0\xff\r\n", 4);
    const byte_vector expected{0, 255, 13, 10};
    CHECK(::test::read_file(file) == expected);
}

namespace {
    // Serves testdata/inflate/64.raw (39 bytes, 1536 bytes decoded) and fails any second read.
    struct once_buffer : std::streambuf {
        byte_vector data = ::test::read_file(::test::testdata_dir() / "inflate/64.raw");
        int reads = 0;
        std::streamsize xsgetn(char* out, std::streamsize count) override {
            if (++reads > 1) throw std::runtime_error("second read");
            const auto n = std::min(data.size(), static_cast<size_t>(count));
            std::memcpy(out, data.data(), n);
            return static_cast<std::streamsize>(n);
        }
    };

    struct once_source : memory_input_stream {
        explicit once_source(byte_span data) : memory_input_stream(data) {}
        int reads = 0;
        result_t<size_t> read(mutable_byte_span dest) {
            if (++reads > 1) return make_unexpected(error{error_code::ReadError});
            return memory_input_stream::read(dest);
        }
    };

    std::string inflate_64_text() {
        std::string expected;
        for (int i = 0; i < 64; ++i) expected += "Crate streaming review. ";
        return expected;
    }
}

TEST_CASE("Drain inflater output before requesting another source read") {
    const std::string expected = inflate_64_text();
    for (size_t size : {128u, 2048u}) {
        CAPTURE(size);
        once_buffer buffer;
        REQUIRE(buffer.data.size() == 39);

        // The decoder itself needs no input beyond the 39 bytes to drain 1536 bytes.
        inflate_decompressor direct;
        byte_vector out(size);
        std::string drained;
        size_t consumed = 0;
        for (int call = 0; call < 32; ++call) {
            auto step = direct.decompress_some(byte_span(buffer.data).subspan(consumed), out, false);
            REQUIRE(step);
            consumed += step->bytes_read;
            drained.append(reinterpret_cast<const char*>(out.data()), step->bytes_written);
            if (step->finished()) break;
            REQUIRE(step->status == decode_status::needs_more_output);
        }
        CHECK(consumed == 39);
        CHECK(drained == expected);

        std::istream source(&buffer);
        idecompressing_stream stream(source, std::make_unique<inflate_decompressor>(), buffer.data.size(), size);
        std::string output(std::istreambuf_iterator<char>(stream), {});
        CHECK_FALSE(stream.has_decompression_error());
        CHECK(buffer.reads == 1);
        CHECK(output == expected);
        for (int i = 0; i < 3; ++i) CHECK(stream.get() == std::char_traits<char>::eof());
        CHECK(buffer.reads == 1);
        CHECK_FALSE(stream.has_decompression_error());

        once_source generic(buffer.data);
        vector_output_stream sink;
        inflate_decompressor decoder;
        REQUIRE(decoder.decompress_stream(generic, sink, 0).value() == expected.size());
        CHECK(generic.reads == 1);
        CHECK(std::string(sink.data().begin(), sink.data().end()) == expected);
    }
}

TEST_CASE("Stream drivers still surface reads that the decoder genuinely needs") {
    // A ten-byte input buffer cannot hold the stream, so the second read is required.
    once_buffer buffer;
    std::istream source(&buffer);
    idecompressing_stream stream(source, std::make_unique<inflate_decompressor>(), 10, 1);
    std::string output(std::istreambuf_iterator<char>(stream), {});
    CHECK(stream.peek() == std::char_traits<char>::eof());
    REQUIRE(stream.has_decompression_error());
    CHECK(stream.decompression_error().code() == error_code::ReadError);
    CHECK(stream.decompression_error().message() == "Reading the compressed input failed");
    CHECK(buffer.reads == 2);
    CHECK(output.size() < 1536);

    // An empty source is truncated DEFLATE input, reported once and repeatably.
    std::istringstream empty;
    idecompressing_stream none(empty, std::make_unique<inflate_decompressor>(), 39, 128);
    CHECK(none.get() == std::char_traits<char>::eof());
    REQUIRE(none.has_decompression_error());
    CHECK(none.decompression_error().code() == error_code::InputBufferUnderflow);
    CHECK(none.get() == std::char_traits<char>::eof());

    memory_input_stream nothing({});
    vector_output_stream sink;
    inflate_decompressor decoder;
    ::test::check_error(decoder.decompress_stream(nothing, sink, 0), error_code::InputBufferUnderflow);
}

TEST_CASE("Bounded decoders need an expected size and share one message for it") {
    std::vector<std::unique_ptr<decompressor>> decoders;
    decoders.push_back(std::make_unique<lzw_decompressor>(lzw_decompressor::format::crunched));
    decoders.push_back(std::make_unique<lzw_decompressor>(lzw_decompressor::format::squashed));
    decoders.push_back(std::make_unique<lzw_decompressor>(lzw_decompressor::format::zoo));
    decoders.push_back(std::make_unique<lzx_decompressor>(15));
    decoders.push_back(std::make_unique<quantum_decompressor>(10));
    decoders.push_back(std::make_unique<ace_lz_decompressor>());
    decoders.push_back(std::make_unique<arj_method4_decompressor>());
    const byte_vector input(8, 0);
    byte_vector output(8);
    for (auto& decoder : decoders) {
        REQUIRE(decoder->requires_output_size());
        auto result = decoder->decompress_some(input, output, true);
        ::test::check_error(result, error_code::InvalidParameter, "Expected size required for bounded decompression");
        // With the size set, a decode writes at most that much.
        decoder->reset();
        decoder->set_expected_output_size(1);
        auto bounded = decoder->decompress_some(input, output, true);
        if (bounded) CHECK(bounded->bytes_written <= 1);
    }
    // A StuffIt fork ends with its input and needs no size.
    lzw_decompressor stuffit(lzw_decompressor::format::stuffit);
    CHECK_FALSE(stuffit.requires_output_size());
    CHECK(stuffit.decompress_some(input, output, true).has_value());
}

TEST_CASE("Decode cursors buffer a fixed header across calls") {
    std::array<u8, 4> header{};
    size_t filled = 0;
    const byte_vector first{1, 2, 3};
    detail::decode_cursor a(first, {});
    CHECK_FALSE(a.fill(header, filled));
    CHECK(filled == 3);
    CHECK(a.bytes_read() == 3);
    detail::decode_cursor empty({}, {});
    CHECK_FALSE(empty.fill(header, filled));
    CHECK(filled == 3);
    const byte_vector second{4, 5, 6};
    detail::decode_cursor b(second, {});
    CHECK(b.fill(header, filled));
    CHECK(b.bytes_read() == 1);
    CHECK(header == std::array<u8, 4>{1, 2, 3, 4});
    CHECK(b.fill(header, filled));
    CHECK(b.bytes_read() == 1);
}

TEST_CASE("LZ windows copy overlapping matches and stop when the output fills") {
    auto check = [](auto& window) {
        window.reset('.', 6);
        CHECK(window.written() == 6);
        CHECK(window.back(8) == '.');
        window.put('a');
        window.put('b');
        // Five bytes from two back repeat the pair; three fit, then two more.
        byte_vector out(3);
        unsigned remaining = 5;
        detail::decode_cursor first({}, out);
        CHECK_FALSE(window.copy(first, 2, remaining));
        CHECK(remaining == 2);
        CHECK(out == byte_vector{'a', 'b', 'a'});
        byte_vector more(4);
        detail::decode_cursor second({}, more);
        CHECK(window.copy(second, 2, remaining));
        CHECK(remaining == 0);
        CHECK(second.bytes_written() == 2);
        CHECK(more[0] == 'b');
        CHECK(more[1] == 'a');
        CHECK(window.copy(second, 1, remaining));
        CHECK(second.bytes_written() == 2);
        // Positions 8 to 12 wrapped onto 0 to 4; 5 still holds the fill.
        CHECK(window.written() == 13);
        CHECK(window.back(1) == 'a');
        CHECK(window.back(7) == 'a');
        CHECK(window.back(8) == '.');
        // A distance of the ring size reads the byte the next write replaces.
        u8 stale = 1;
        detail::decode_cursor third({}, more);
        CHECK(window.copy(third, 8, stale));
        CHECK(more[0] == '.');
        CHECK(window.back(1) == '.');
    };
    detail::lz_window<8> fixed;
    check(fixed);
    detail::lz_window<> sized(8);
    CHECK(sized.size() == 8);
    check(sized);
}

TEST_CASE("LZ window copies with and without output agree with a byte model") {
    // Short distances overlap their own output, the others not; a start near the ring's
    // end wraps the destination, the source or both; in the 64-byte ring the longest
    // copies outrun the ring itself.
    auto check = [](size_t ring_size) {
        // Some LHA position codes encode a distance larger than the ring.
        const size_t distances[] = {0, 1, 2, 3, 7, 8, 9, 31, 32, 33, 40, 64, ring_size, ring_size + 1, 2 * ring_size + 3};
        for (size_t distance : distances) {
            CAPTURE(ring_size);
            CAPTURE(distance);
            std::vector<std::string> failures;
            for (size_t length = 1; length <= 257; ++length) {
                for (size_t back : {1u, 2u, 7u, 32u, 33u, 300u}) {
                    if (back > ring_size) continue;
                    detail::lz_window<> bytewise(ring_size), blocks(ring_size);
                    const size_t filled = std::min<size_t>(ring_size, 600);
                    const size_t start = 3 * ring_size - back;
                    for (auto* window : {&bytewise, &blocks}) {
                        window->reset(0, start - filled);
                        for (size_t i = 0; i < filled; ++i) window->put(static_cast<u8>(i * 37 + 11));
                    }
                    // RAR 2.9 filters consume window bytes later. Exercise that path
                    // with no output buffer and compare with an independent byte model.
                    byte_vector deferred(blocks.data(), blocks.data() + ring_size);
                    byte_vector model = deferred, expected(length);
                    for (size_t i = 0; i < length; ++i) {
                        expected[i] = model[(start + i - distance) % ring_size];
                        model[(start + i) % ring_size] = expected[i];
                    }
                    detail::copy_ring_match(deferred.data(), ring_size, start, distance, length, nullptr);
                    byte_vector streamed(length), out(length);
                    size_t remaining = length;
                    detail::decode_cursor io({}, streamed);
                    const bool whole = bytewise.copy(io, distance, remaining);
                    blocks.copy_block(out.data(), distance, length);
                    if (!whole || out != expected || streamed != expected || blocks.written() != bytewise.written() || deferred != model ||
                        std::memcmp(blocks.data(), model.data(), ring_size) != 0 ||
                        std::memcmp(blocks.data(), bytewise.data(), ring_size) != 0) {
                        failures.push_back("length " + std::to_string(length) + ", " + std::to_string(back) +
                                           " bytes before the ring's end");
                    }
                }
            }
            CHECK_MESSAGE(failures.empty(), failures.size() << " differ, first " << (failures.empty() ? "" : failures[0]));
        }
    };
    check(64);
    check(32768);
}

TEST_CASE("LZ windows find a byte among the bytes a match copies first") {
    detail::lz_window<> window(16);
    window.reset(0, 0);
    for (u8 c : {u8{'a'}, u8{'b'}, u8{0xE8}, u8{'c'}, u8{'d'}}) window.put(c);
    CHECK(window.find(5, 5, 0xE8) == 2);
    CHECK(window.find(5, 2, 0xE8) == 2);
    CHECK(window.find(3, 3, 0xE8) == 0);
    CHECK(window.find(2, 2, 0xE8) == 2);
    // Across the ring's wrap: positions 14 to 19 hold 14 15 0xE8 'x' 'y' 'z'.
    window.reset(0, 14);
    for (u8 c : {u8{14}, u8{15}, u8{0xE8}, u8{'x'}, u8{'y'}, u8{'z'}}) window.put(c);
    CHECK(window.find(6, 6, 0xE8) == 2);
    CHECK(window.find(6, 6, 'z') == 5);
    CHECK(window.find(6, 6, 'w') == 6);
    CHECK(window.find(16, 16, 15) == 11);
}

TEST_CASE("LZ window copies match a byte-by-byte copy at every length, distance and position") {
    // Short and long copies, overlapping and not, from sources that wrap the ring or not,
    // with the output filling partway: the bytes out and the bytes in the ring are those a
    // byte-by-byte copy gives.
    constexpr size_t ring = 128;
    for (size_t start = 0; start < ring; start += 13) {
        for (size_t distance = 1; distance <= ring; distance += (distance < 40 ? 1 : 11)) {
            for (const size_t length : {size_t{1}, size_t{2}, size_t{31}, size_t{32}, size_t{33}, size_t{100}, size_t{200}}) {
                for (const size_t room : {length, length / 2 + 1}) {
                    CAPTURE(start);
                    CAPTURE(distance);
                    CAPTURE(length);
                    CAPTURE(room);
                    detail::lz_window<> window(ring);
                    window.reset(0, start);
                    std::vector<u8> model(ring + start);
                    for (size_t k = 0; k < ring; ++k) {
                        const auto value = static_cast<u8>(k * 37 + 5);
                        window.put(value);
                        model[start + k] = value;
                    }
                    byte_vector out(room);
                    detail::decode_cursor io({}, out);
                    size_t remaining = length;
                    CHECK(window.copy(io, distance, remaining) == (room == length));
                    CHECK(remaining == length - room);
                    for (size_t k = 0; k < room; ++k) model.push_back(model[model.size() - distance]);
                    CHECK(out == byte_vector(model.end() - static_cast<std::ptrdiff_t>(room), model.end()));
                    CHECK(window.written() == model.size());
                    bool same = true;
                    for (size_t back = 1; back <= ring; ++back) same = same && window.back(back) == model[model.size() - back];
                    CHECK(same);
                }
            }
        }
    }
}
