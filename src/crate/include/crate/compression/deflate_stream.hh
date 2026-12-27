#pragma once

#include <crate/core/decompressor.hh>
#include <memory>

namespace crate::detail {

// DEFLATE decoding shared by the public inflate wrappers and MSZIP. It accepts what
// zlib's inflate accepts, whatever the input split; the decoder state and its window
// stay in inflate.cc.
class deflate_stream {
public:
    // raw and zlib decode one unbounded stream. mszip decodes frames of at most 32 KiB
    // whose distances may reach into earlier frames, up to 32 KiB and never before the
    // output since reset().
    enum class format : u8 { raw, zlib, mszip };

    // Why the last decode() failed. distance covers distance codes the block does not
    // define; a distance that reaches before the data is corrupt, as in zlib.
    enum class failure : u8 { none, truncated, reserved_block, distance, oversized, corrupt };

    explicit deflate_stream(format wrapper = format::raw);
    ~deflate_stream();
    deflate_stream(const deflate_stream&) = delete;
    deflate_stream& operator=(const deflate_stream&) = delete;

    // Decode one stream. Output waits in the window until a destination has room, so
    // callers may supply a new destination every time. Input that ends early at final
    // input is InputBufferUnderflow and every other failure CorruptData; last_failure()
    // tells why. A failure persists until reset() or restart().
    result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool final);

    // Discard the stream and its history.
    void reset();

    // Begin another raw DEFLATE stream whose matches may reach back into earlier output.
    // Output not yet returned becomes history without being returned.
    void restart();

    [[nodiscard]] failure last_failure() const;

    // The decoder and its window, defined in inflate.cc. The public inflate wrappers
    // derive their implementation from it, so each allocates once.
    struct state;

private:
    std::unique_ptr<state> state_;
};

} // namespace crate::detail
