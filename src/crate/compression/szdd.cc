#include <crate/compression/szdd.hh>
#include "crate/compression/lzss.hh"
#include <algorithm>
#include <cstring>

namespace crate {

    struct szdd_decompressor::impl {
        // State machine
        enum class state : u8 {
            READ_HEADER,      // Buffering header bytes
            DECOMPRESS_DATA,  // Streaming LZSS decompression
            DONE              // Finished
        };

        state current_state = state::READ_HEADER;
        szdd_lzss_decompressor lzss;

        // Header buffering
        std::array<u8, 14> header_buf{};
        size_t header_bytes = 0;

        // Parsed header info
        szdd::header header{};

        void reset_state() {
            current_state = state::READ_HEADER;
            header_buf = {};
            header_bytes = 0;
            header = {};
            lzss.reset();
        }
    };

    szdd_decompressor::szdd_decompressor() : pimpl_(std::make_unique<impl>()) {}

    szdd_decompressor::~szdd_decompressor() = default;

    namespace {
        constexpr size_t STANDARD_HEADER = 14;
        constexpr size_t QBASIC_HEADER = 11;
        // Both signatures are decided once eight bytes are available.
        constexpr size_t SIGNATURE_PROBE = 8;

        // Header length selected by the signature, or zero while the prefix is too short.
        result_t<size_t> header_length(byte_span data) {
            if (data.size() >= sizeof(szdd::QBASIC_SIGNATURE) &&
                std::memcmp(data.data(), szdd::QBASIC_SIGNATURE, sizeof(szdd::QBASIC_SIGNATURE)) == 0) {
                return QBASIC_HEADER;
            }
            if (data.size() < SIGNATURE_PROBE) return size_t{0};
            if (std::memcmp(data.data(), szdd::SIGNATURE, sizeof(szdd::SIGNATURE)) == 0) return STANDARD_HEADER;
            return crate::make_unexpected(error{error_code::InvalidSignature, "Not a valid SZDD file"});
        }

        // Fields of a complete header whose length came from header_length.
        result_t<szdd::header> read_fields(byte_span data, size_t length) {
            szdd::header header{};
            header.is_qbasic = length == QBASIC_HEADER;
            header.comp_method = header.is_qbasic ? u8{'A'} : data[8];
            header.missing_char = header.is_qbasic ? '\0' : static_cast<char>(data[9]);
            header.uncompressed_size = read_u32_le(data.data() + length - 4);
            if (header.comp_method != 'A') {
                return crate::make_unexpected(error{
                    error_code::UnsupportedCompression,
                    "Only SZDD compression method 'A' is supported"
                });
            }
            return header;
        }
    }

    result_t<szdd::header> szdd_decompressor::parse_header(byte_span data) {
        auto length = header_length(data);
        if (!length) return crate::make_unexpected(length.error());
        if (!*length || data.size() < *length) {
            return crate::make_unexpected(error{error_code::TruncatedArchive, "Incomplete SZDD header"});
        }
        return read_fields(data, *length);
    }

    result_t<stream_result> szdd_decompressor::decompress_some(
        byte_span input,
        mutable_byte_span output,
        bool input_finished
    ) {
        size_t total_read = 0;
        size_t total_written = 0;

        while (true) {
            switch (pimpl_->current_state) {
                case impl::state::READ_HEADER: {
                    // Buffer only header bytes so payload bytes stay in the caller's input.
                    const byte_span buffered{pimpl_->header_buf.data(), pimpl_->header_bytes};
                    auto length = header_length(buffered);
                    if (!length) return crate::make_unexpected(length.error());
                    if (*length && pimpl_->header_bytes == *length) {
                        auto header = read_fields(buffered, *length);
                        if (!header) return crate::make_unexpected(header.error());
                        pimpl_->header = *header;
                        pimpl_->current_state = impl::state::DECOMPRESS_DATA;
                        continue;
                    }
                    if (total_read == input.size()) {
                        if (input_finished) {
                            return crate::make_unexpected(error{error_code::TruncatedArchive,
                                "Incomplete SZDD header"});
                        }
                        return stream_result::need_input(total_read, total_written);
                    }
                    const size_t target = *length ? *length : SIGNATURE_PROBE;
                    const size_t to_copy = std::min(target - pimpl_->header_bytes, input.size() - total_read);
                    std::memcpy(pimpl_->header_buf.data() + pimpl_->header_bytes,
                                input.data() + total_read, to_copy);
                    pimpl_->header_bytes += to_copy;
                    total_read += to_copy;
                    continue;
                }

                case impl::state::DECOMPRESS_DATA: {
                    // Delegate to streaming LZSS decompressor
                    byte_span remaining_input{input.data() + total_read, input.size() - total_read};
                    mutable_byte_span remaining_output{output.data() + total_written,
                                                       output.size() - total_written};

                    auto result = pimpl_->lzss.decompress_some(
                        remaining_input, remaining_output, input_finished);

                    if (!result) {
                        return crate::make_unexpected(result.error());
                    }

                    total_read += result->bytes_read;
                    total_written += result->bytes_written;
                    note_output(result->bytes_written, pimpl_->header.uncompressed_size);

                    if (result->finished()) {
                        pimpl_->current_state = impl::state::DONE;
                        return stream_result::done(total_read, total_written);
                    }

                    // Propagate the status from the inner decompressor
                    return stream_result{total_read, total_written, result->status};
                }

                case impl::state::DONE:
                    return stream_result::done(total_read, total_written);
            }
        }
    }

    void szdd_decompressor::reset() {
        pimpl_->reset_state();
    }

    std::string szdd_decompressor::recover_filename(std::string_view compressed_name, char missing_char) {
        std::string result(compressed_name);

        // Find the underscore placeholder and replace with missing char
        if (auto pos = result.find('_'); pos != std::string::npos && missing_char != '\0') {
            result[pos] = missing_char;
        }

        return result;
    }

} // namespace crate
