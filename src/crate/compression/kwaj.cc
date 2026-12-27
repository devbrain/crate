#include <crate/compression/kwaj.hh>
#include "crate/compression/lzss.hh"
#include "crate/compression/mszip.hh"
#include <bstream/span_reader.hh>
#include <algorithm>
#include <cstring>
#include <tuple>
#include <vector>

namespace crate {

    namespace {
        constexpr size_t SIGNATURE_LENGTH = 8;
        constexpr size_t PREFIX_LENGTH = 14;
        constexpr size_t MAX_FILENAME = 8;
        constexpr size_t MAX_EXTENSION = 3;

        // A header parsed from a prefix of the file. A nonzero `needed` asks for that many
        // bytes in total before the declared fields can be validated.
        struct header_step {
            kwaj::header header{};
            size_t needed = 0;
        };

        header_step need(size_t bytes) {
            header_step step;
            step.needed = bytes;
            return step;
        }

        // Parse and validate the fixed prefix and the optional fields in one pass. The
        // payload offset is independent of how many bytes validation reads.
        result_t<header_step> parse_fields(byte_span data) {
            if (data.size() >= SIGNATURE_LENGTH) {
                if (std::memcmp(data.data(), kwaj::SIGNATURE1, 4) != 0 ||
                    std::memcmp(data.data() + 4, kwaj::SIGNATURE2_PART, 3) != 0) {
                    return crate::make_unexpected(error{error_code::InvalidSignature, "Not a valid KWAJ file"});
                }
                // Byte 7 distinguishes the two known variants.
                if (data[7] != 0x33 && data[7] != 0xD1) {
                    return crate::make_unexpected(error{error_code::InvalidSignature, "Unknown KWAJ variant"});
                }
            }
            if (data.size() < PREFIX_LENGTH) return need(PREFIX_LENGTH);

            bstream::span_reader reader(data, bstream::endian::little);
            reader.skip(SIGNATURE_LENGTH);
            header_step step;
            auto& header = step.header;
            reader >> header.comp_method >> header.data_offset >> header.flags;

            for (auto [flag, field] : {std::pair{kwaj::HAS_UNCOMPRESSED_LEN, &header.uncompressed_len},
                                       std::pair{kwaj::HAS_UNKNOWN, &header.unknown},
                                       std::pair{kwaj::HAS_DECOMPRESSED_LEN, &header.decompressed_len}}) {
                if (!(header.flags & flag)) continue;
                if (reader.remaining() < 4) return need(reader.tell() + 4);
                *field = reader.read<u32>();
            }

            // NUL-terminated strings, as libmspack reads them. Neither moves the payload,
            // which starts at the data offset even when that lies inside them.
            auto read_string = [&](std::string& value, size_t limit, const char* too_long) -> result_t<size_t> {
                const auto rest = data.subspan(reader.tell());
                const auto scan = rest.first(std::min(rest.size(), limit + 1));
                const auto nul = std::find(scan.begin(), scan.end(), byte{0});
                if (nul == scan.end()) {
                    if (scan.size() > limit) return crate::make_unexpected(error{error_code::InvalidHeader, too_long});
                    return reader.tell() + limit + 1;
                }
                value.assign(reinterpret_cast<const char*>(scan.data()), static_cast<size_t>(nul - scan.begin()));
                reader.skip(value.size() + 1);
                return 0;
            };
            for (auto [flag, field, limit, message] : {
                     std::tuple{kwaj::HAS_FILENAME, &header.filename, MAX_FILENAME, "KWAJ filename exceeds 8 characters"},
                     std::tuple{kwaj::HAS_EXTENSION, &header.extension, MAX_EXTENSION, "KWAJ extension exceeds 3 characters"}}) {
                if (!(header.flags & flag)) continue;
                auto needed = read_string(*field, limit, message);
                if (!needed) return crate::make_unexpected(needed.error());
                if (*needed) return need(*needed);
            }
            return step;
        }

        // Method 4 as libmspack reads it: blocks of a little-endian u16 length and one CK
        // frame, ending with a zero length or with the input at a block boundary. Like
        // libmspack, only a zero length matters; each frame ends with its final DEFLATE
        // block and reads the window the frames before it left, by position.
        class kwaj_mszip final : public decompressor {
        public:
            result_t<stream_result> decompress_some(byte_span input, mutable_byte_span output,
                                                    bool input_finished) override {
                size_t read = 0, written = 0;
                while (!done_) {
                    if (in_frame_) {
                        auto result = frames_.decompress_some(input.subspan(read), output.subspan(written),
                                                              input_finished);
                        if (!result) return result;
                        read += result->bytes_read;
                        written += result->bytes_written;
                        if (!result->finished()) return stream_result{read, written, result->status};
                        frames_.next_frame();
                        in_frame_ = false;
                        continue;
                    }
                    if (read == input.size()) {
                        if (!input_finished) return stream_result::need_input(read, written);
                        // libmspack pads the input with zeros, so a lone zero byte ends it too.
                        if (length_) {
                            return crate::make_unexpected(error{error_code::InputBufferUnderflow,
                                                                "Incomplete KWAJ MSZIP block"});
                        }
                        break;
                    }
                    length_ |= static_cast<unsigned>(input[read++]) << (8 * length_bytes_);
                    if (++length_bytes_ < 2) continue;
                    done_ = length_ == 0;
                    in_frame_ = !done_;
                    length_ = length_bytes_ = 0;
                }
                done_ = true;
                return stream_result::done(read, written);
            }

            [[nodiscard]] bool supports_streaming() const override { return true; }

            void reset() override {
                frames_.reset();
                length_ = length_bytes_ = 0;
                in_frame_ = done_ = false;
            }

        private:
            mszip_decompressor frames_;
            unsigned length_ = 0, length_bytes_ = 0;
            bool in_frame_ = false, done_ = false;
        };
    }

    struct kwaj_decompressor::impl {
        enum class state : u8 {
            READ_HEADER,
            SKIP_TO_PAYLOAD,
            DECOMPRESS_DATA,
            DONE
        };

        state current_state = state::READ_HEADER;

        szdd_lzss_decompressor szdd_lzss;
        kwaj_lzss_decompressor kwaj_lzss;
        kwaj_mszip mszip;

        // Header bytes read so far. Bytes at or past the payload offset become payload.
        std::vector<u8> header_buf;
        size_t pending_pos = 0;
        size_t skip = 0;
        bool payload_seen = false;

        kwaj::header header{};
        kwaj::method method = kwaj::method::NONE;
        size_t expected_output = 0;

        void reset_state() {
            current_state = state::READ_HEADER;
            header_buf.clear();
            pending_pos = 0;
            skip = 0;
            payload_seen = false;
            header = {};
            method = kwaj::method::NONE;
            expected_output = 0;
            szdd_lzss.reset();
            kwaj_lzss.reset();
            mszip.reset();
        }

        result_t<stream_result> decode(byte_span input, mutable_byte_span output, bool input_finished);

        decompressor* inner() {
            switch (method) {
                case kwaj::SZDD: return &szdd_lzss;
                case kwaj::LZH: return &kwaj_lzss;
                case kwaj::MSZIP: return &mszip;
                default: return nullptr;
            }
        }
    };

    kwaj_decompressor::kwaj_decompressor() : pimpl_(std::make_unique<impl>()) {}

    kwaj_decompressor::~kwaj_decompressor() = default;

    result_t<kwaj::header> kwaj_decompressor::parse_header(byte_span data) {
        auto step = parse_fields(data);
        if (!step) return crate::make_unexpected(step.error());
        if (step->needed) return crate::make_unexpected(error{error_code::TruncatedArchive, "KWAJ header is cut short"});
        return std::move(step->header);
    }

    result_t<stream_result> kwaj_decompressor::decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished
    ) {
        auto result = pimpl_->decode(input, output, input_finished);
        return noted(std::move(result), pimpl_->expected_output);
    }

    result_t<stream_result> kwaj_decompressor::impl::decode(
        byte_span input,
        mutable_byte_span output,
        bool input_finished
    ) {
        auto& s = *this;
        size_t total_read = 0;
        size_t total_written = 0;

        auto incomplete = [&](const char* what) -> result_t<stream_result> {
            if (input_finished) return crate::make_unexpected(error{error_code::TruncatedArchive, what});
            return stream_result::need_input(total_read, total_written);
        };

        while (true) {
            switch (s.current_state) {
                case impl::state::READ_HEADER: {
                    auto step = parse_fields(s.header_buf);
                    if (!step) return crate::make_unexpected(step.error());
                    if (step->needed) {
                        if (total_read == input.size()) return incomplete("KWAJ header is cut short");
                        const size_t n = std::min(step->needed - s.header_buf.size(), input.size() - total_read);
                        const auto chunk = input.subspan(total_read, n);
                        s.header_buf.insert(s.header_buf.end(), chunk.begin(), chunk.end());
                        total_read += n;
                        continue;
                    }
                    s.header = std::move(step->header);
                    s.method = static_cast<kwaj::method>(s.header.comp_method);
                    s.expected_output = s.header.decompressed_len > 0
                        ? s.header.decompressed_len
                        : s.header.uncompressed_len;
                    if (s.method > kwaj::MSZIP) {
                        return crate::make_unexpected(error{
                            error_code::UnsupportedCompression,
                            "Unknown KWAJ compression method"
                        });
                    }
                    // The payload may start inside the bytes validation already read.
                    if (s.header.data_offset < s.header_buf.size()) {
                        s.pending_pos = s.header.data_offset;
                    } else {
                        s.pending_pos = s.header_buf.size();
                        s.skip = s.header.data_offset - s.header_buf.size();
                    }
                    s.current_state = impl::state::SKIP_TO_PAYLOAD;
                    continue;
                }

                case impl::state::SKIP_TO_PAYLOAD: {
                    const size_t n = std::min(s.skip, input.size() - total_read);
                    total_read += n;
                    s.skip -= n;
                    // MSZIP input may also end before the data offset, giving an empty file.
                    if (s.skip && !(input_finished && s.method == kwaj::MSZIP)) {
                        return incomplete("KWAJ input ends before its data offset");
                    }
                    s.skip = 0;
                    s.current_state = impl::state::DECOMPRESS_DATA;
                    continue;
                }

                case impl::state::DECOMPRESS_DATA: {
                    // Buffered payload comes first, then the caller's input. The source is the
                    // last data only when the caller's input is final and fully taken.
                    const bool from_pending = s.pending_pos < s.header_buf.size();
                    const auto src = from_pending
                        ? byte_span(s.header_buf).subspan(s.pending_pos)
                        : input.subspan(total_read);
                    const bool final_data = input_finished && (!from_pending || total_read == input.size());
                    auto consume = [&](size_t n) { (from_pending ? s.pending_pos : total_read) += n; };
                    if (!src.empty()) s.payload_seen = true;
                    if (src.empty()) {
                        if (!final_data) return stream_result::need_input(total_read, total_written);
                        // A header without any payload bytes is truncated, except that MSZIP
                        // input may end at any block boundary, as in libmspack.
                        if (!s.payload_seen && s.method != kwaj::MSZIP) {
                            return crate::make_unexpected(error{error_code::TruncatedArchive,
                                                                "KWAJ file ends after its header, before any data"});
                        }
                    }

                    if (auto* inner = s.inner()) {
                        auto result = inner->decompress_some(src, output.subspan(total_written), final_data);
                        if (!result) return crate::make_unexpected(result.error());
                        consume(result->bytes_read);
                        total_written += result->bytes_written;
                        if (result->finished()) {
                            s.current_state = impl::state::DONE;
                            return stream_result::done(total_read, total_written);
                        }
                        // Exhausted buffered payload continues with the caller's input.
                        if (result->status == decode_status::needs_more_input && from_pending &&
                            s.pending_pos == s.header_buf.size()) {
                            continue;
                        }
                        return stream_result{total_read, total_written, result->status};
                    }

                    // Stored and XOR payloads end with the input.
                    if (src.empty()) {
                        s.current_state = impl::state::DONE;
                        return stream_result::done(total_read, total_written);
                    }
                    const size_t n = std::min(src.size(), output.size() - total_written);
                    if (n == 0) return stream_result::need_output(total_read, total_written);
                    const u8 mask = s.method == kwaj::XOR_FF ? 0xFF : 0x00;
                    for (size_t i = 0; i < n; ++i) {
                        output[total_written + i] = static_cast<byte>(src[i] ^ mask);
                    }
                    consume(n);
                    total_written += n;
                    continue;
                }

                case impl::state::DONE:
                    return stream_result::done(total_read, total_written);
            }
        }
    }

    void kwaj_decompressor::reset() {
        pimpl_->reset_state();
    }

} // namespace crate
