#include <crate/compression/mszip.hh>

namespace crate {

mszip_decompressor::mszip_decompressor() {
    init_state();
}

void mszip_decompressor::init_state() {
    state_ = state::READ_SIGNATURE_0;
    reader_.reset();
    final_block_ = false;
    block_type_ = 0;
    stored_len_ = 0;
    stored_remaining_ = 0;
    hlit_ = 0;
    hdist_ = 0;
    hclen_ = 0;
    code_len_idx_ = 0;
    code_len_lengths_.fill(0);
    all_lengths_.clear();
    length_decode_idx_ = 0;
    last_length_ = 0;
    current_symbol_ = 0;
    match_length_ = 0;
    match_distance_ = 0;
    match_remaining_ = 0;
    history_pos_ = 0;
    history_.fill(0);
}

void mszip_decompressor::reset() {
    init_state();
}

void mszip_decompressor::update_history(u8 value) {
    history_[history_pos_++ & (MSZIP_BLOCK_SIZE - 1)] = value;
}

u8 mszip_decompressor::get_history(size_t distance) const {
    return history_[(history_pos_ - distance) & (MSZIP_BLOCK_SIZE - 1)];
}

void mszip_decompressor::build_fixed_tables() {
    // Fixed literal/length code lengths (RFC 1951)
    std::array<u8, 288> lit_lengths{};
    std::fill(lit_lengths.begin(), lit_lengths.begin() + 144, u8(8));
    std::fill(lit_lengths.begin() + 144, lit_lengths.begin() + 256, u8(9));
    std::fill(lit_lengths.begin() + 256, lit_lengths.begin() + 280, u8(7));
    std::fill(lit_lengths.begin() + 280, lit_lengths.end(), u8(8));
    literal_decoder_.build(lit_lengths);

    // Fixed distance code lengths
    std::array<u8, 32> dist_lengths{};
    std::fill(dist_lengths.begin(), dist_lengths.end(), u8(5));
    distance_decoder_.build(dist_lengths);
}

bool mszip_decompressor::try_read_byte(const byte*& ptr, const byte* end, u8& out) {
    u32 value = 0;
    if (!reader_.try_read_bits(ptr, end, 8, value)) return false;
    out = static_cast<u8>(value);
    return true;
}

result_t<stream_result> mszip_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    const byte* in_ptr = input.data();
    const byte* in_end = input.data() + input.size();
    size_t out_pos = 0;

    u32 bits;
    u8 byte_val;
    u16 symbol = 0;
    bit_lookahead reader{reader_, in_ptr, in_end};

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_SIGNATURE_0:
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                if (byte_val != 'C') {
                    return crate::make_unexpected(error{error_code::InvalidSignature,
                        "Missing MSZIP 'CK' signature"});
                }
                state_ = state::READ_SIGNATURE_1;
                break;

            case state::READ_SIGNATURE_1:
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                if (byte_val != 'K') {
                    return crate::make_unexpected(error{error_code::InvalidSignature,
                        "Missing MSZIP 'CK' signature"});
                }
                state_ = state::READ_BLOCK_HEADER;
                break;

            case state::READ_BLOCK_HEADER:
                if (!reader_.try_read_bits(in_ptr, in_end, 3, bits)) {
                    goto need_input;
                }
                final_block_ = (bits & 1) != 0;
                block_type_ = static_cast<u8>((bits >> 1) & 3);

                switch (block_type_) {
                    case 0:
                        state_ = state::ALIGN_STORED;
                        break;
                    case 1:
                        state_ = state::BUILD_FIXED_TABLES;
                        break;
                    case 2:
                        state_ = state::READ_HLIT;
                        break;
                    default:
                        return crate::make_unexpected(error{error_code::InvalidBlockType,
                            "Reserved block type 3"});
                }
                break;

            // ===== Stored block handling =====
            case state::ALIGN_STORED:
                // Discard bits to align to byte boundary
                reader_.align_to_byte();
                state_ = state::READ_STORED_LEN_LO;
                break;

            case state::READ_STORED_LEN_LO:
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                stored_len_ = byte_val;
                state_ = state::READ_STORED_LEN_HI;
                break;

            case state::READ_STORED_LEN_HI:
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                stored_len_ = static_cast<u16>(stored_len_ | (byte_val << 8));
                state_ = state::READ_STORED_NLEN_LO;
                break;

            case state::READ_STORED_NLEN_LO:
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                stored_remaining_ = byte_val;  // Temporarily store NLEN low
                state_ = state::READ_STORED_NLEN_HI;
                break;

            case state::READ_STORED_NLEN_HI: {
                if (!try_read_byte(in_ptr, in_end, byte_val)) {
                    goto need_input;
                }
                u16 nlen = static_cast<u16>(stored_remaining_ | (static_cast<u16>(byte_val) << 8));
                if ((stored_len_ ^ nlen) != 0xFFFF) {
                    return crate::make_unexpected(error{error_code::CorruptData,
                        "Invalid stored block length"});
                }
                stored_remaining_ = stored_len_;
                state_ = state::COPY_STORED;
                break;
            }

            case state::COPY_STORED:
                while (stored_remaining_ > 0) {
                    if (out_pos >= output.size()) {
                        goto need_output;
                    }
                    if (!try_read_byte(in_ptr, in_end, byte_val)) {
                        goto need_input;
                    }
                    output[out_pos++] = byte_val;
                    update_history(byte_val);
                    stored_remaining_--;
                }
                // Block complete
                if (final_block_) {
                    state_ = state::DONE;
                } else {
                    state_ = state::READ_BLOCK_HEADER;
                }
                break;

            // ===== Fixed Huffman =====
            case state::BUILD_FIXED_TABLES:
                build_fixed_tables();
                state_ = state::DECODE_SYMBOL;
                break;

            // ===== Dynamic Huffman table reading =====
            case state::READ_HLIT:
                if (!reader_.try_read_bits(in_ptr, in_end, 5, bits)) {
                    goto need_input;
                }
                hlit_ = static_cast<u16>(bits + 257);
                state_ = state::READ_HDIST;
                break;

            case state::READ_HDIST:
                if (!reader_.try_read_bits(in_ptr, in_end, 5, bits)) {
                    goto need_input;
                }
                hdist_ = static_cast<u16>(bits + 1);
                state_ = state::READ_HCLEN;
                break;

            case state::READ_HCLEN:
                if (!reader_.try_read_bits(in_ptr, in_end, 4, bits)) {
                    goto need_input;
                }
                hclen_ = static_cast<u16>(bits + 4);
                code_len_idx_ = 0;
                code_len_lengths_.fill(0);
                state_ = state::READ_CODE_LENGTHS;
                break;

            case state::READ_CODE_LENGTHS:
                while (code_len_idx_ < hclen_) {
                    if (!reader_.try_read_bits(in_ptr, in_end, 3, bits)) {
                        goto need_input;
                    }
                    code_len_lengths_[deflate::code_length_order[code_len_idx_]] =
                        static_cast<u8>(bits);
                    code_len_idx_++;
                }
                state_ = state::BUILD_CODE_LEN_TABLE;
                break;

            case state::BUILD_CODE_LEN_TABLE: {
                auto result = code_len_decoder_.build(code_len_lengths_);
                if (!result) {
                    return crate::make_unexpected(result.error());
                }
                all_lengths_.resize(hlit_ + hdist_);
                std::fill(all_lengths_.begin(), all_lengths_.end(), u8(0));
                length_decode_idx_ = 0;
                last_length_ = 0;
                state_ = state::DECODE_LENGTH_CODES;
                break;
            }

            case state::DECODE_LENGTH_CODES: {
                if (length_decode_idx_ == all_lengths_.size()) {
                    state_ = state::BUILD_TABLES;
                    break;
                }
                auto decoded = code_len_decoder_.try_decode_lsb(reader, current_symbol_);
                if (!decoded) return crate::make_unexpected(decoded.error());
                if (!*decoded) goto need_input;
                if (current_symbol_ < 16) {
                    last_length_ = static_cast<u8>(current_symbol_);
                    all_lengths_[length_decode_idx_++] = last_length_;
                } else {
                    state_ = state::READ_REPEAT;
                }
                break;
            }

            case state::READ_REPEAT: {
                const unsigned width = current_symbol_ == 16 ? 2 : current_symbol_ == 17 ? 3 : 7;
                if (!reader_.try_read_bits(in_ptr, in_end, width, bits)) goto need_input;
                const size_t count = bits + (current_symbol_ == 18 ? 11 : 3);
                if ((current_symbol_ == 16 && !length_decode_idx_) || count > all_lengths_.size() - length_decode_idx_) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "Invalid length repeat"});
                }
                if (current_symbol_ != 16) last_length_ = 0;
                std::fill_n(all_lengths_.data() + length_decode_idx_, count, last_length_);
                length_decode_idx_ += count;
                state_ = state::DECODE_LENGTH_CODES;
                break;
            }

            case state::BUILD_TABLES: {
                auto lit_result = literal_decoder_.build(
                    std::span(all_lengths_.data(), hlit_));
                if (!lit_result) {
                    return crate::make_unexpected(lit_result.error());
                }
                auto dist_result = distance_decoder_.build(
                    std::span(all_lengths_.data() + hlit_, hdist_));
                if (!dist_result) {
                    return crate::make_unexpected(dist_result.error());
                }
                state_ = state::DECODE_SYMBOL;
                break;
            }

            // ===== Huffman decompression =====
            case state::DECODE_SYMBOL: {
                auto decoded = literal_decoder_.try_decode_lsb(reader, symbol);
                if (!decoded) return crate::make_unexpected(decoded.error());
                if (!*decoded) goto need_input;
                current_symbol_ = symbol;

                if (symbol < 256) {
                    state_ = state::OUTPUT_LITERAL;
                } else if (symbol == 256) {
                    // End of block
                    if (final_block_) {
                        state_ = state::DONE;
                    } else {
                        state_ = state::READ_BLOCK_HEADER;
                    }
                } else {
                    // Length code
                    unsigned len_idx = symbol - 257;
                    if (len_idx >= deflate::length_base.size()) {
                        return crate::make_unexpected(error{error_code::InvalidMatchLength});
                    }
                    match_length_ = deflate::length_base[len_idx];

                    unsigned extra = deflate::length_extra_bits[len_idx];
                    if (extra > 0) {
                        state_ = state::READ_LENGTH_EXTRA;
                    } else {
                        state_ = state::DECODE_DISTANCE;
                    }
                }
                break;
            }

            case state::OUTPUT_LITERAL:
                if (out_pos >= output.size()) goto need_output;
                output[out_pos++] = static_cast<u8>(current_symbol_);
                update_history(static_cast<u8>(current_symbol_));
                state_ = state::DECODE_SYMBOL;
                break;

            case state::READ_LENGTH_EXTRA: {
                unsigned len_idx = current_symbol_ - 257;
                unsigned extra = deflate::length_extra_bits[len_idx];
                if (!reader_.try_read_bits(in_ptr, in_end, extra, bits)) {
                    goto need_input;
                }
                match_length_ = static_cast<u16>(deflate::length_base[len_idx] + bits);
                state_ = state::DECODE_DISTANCE;
                break;
            }

            case state::DECODE_DISTANCE: {
                auto decoded = distance_decoder_.try_decode_lsb(reader, symbol);
                if (!decoded) return crate::make_unexpected(decoded.error());
                if (!*decoded) goto need_input;
                if (symbol >= deflate::distance_base.size()) {
                    return crate::make_unexpected(error{error_code::InvalidMatchDistance});
                }
                match_distance_ = deflate::distance_base[symbol];

                if (deflate::distance_extra_bits[symbol] > 0) {
                    current_symbol_ = symbol;  // Save for extra bits
                    state_ = state::READ_DISTANCE_EXTRA;
                } else {
                    match_remaining_ = match_length_;
                    state_ = state::COPY_MATCH;
                }
                break;
            }

            case state::READ_DISTANCE_EXTRA: {
                unsigned extra = deflate::distance_extra_bits[current_symbol_];
                if (!reader_.try_read_bits(in_ptr, in_end, extra, bits)) {
                    goto need_input;
                }
                match_distance_ = static_cast<u16>(
                    deflate::distance_base[current_symbol_] + bits);
                match_remaining_ = match_length_;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH:
                while (match_remaining_ > 0) {
                    if (out_pos >= output.size()) {
                        goto need_output;
                    }
                    u8 value = get_history(match_distance_);
                    output[out_pos++] = value;
                    update_history(value);
                    match_remaining_--;
                }
                state_ = state::DECODE_SYMBOL;
                break;

            case state::DONE:
                break;
        }
    }

    // Successfully completed
    {
        size_t bytes_read = static_cast<size_t>(in_ptr - input.data());
        return stream_result::done(bytes_read, out_pos);
    }

need_output:
    {
        size_t bytes_read = static_cast<size_t>(in_ptr - input.data());
        return stream_result::need_output(bytes_read, out_pos);
    }

need_input:
    if (input_finished) {
        // No more input coming
        if (state_ == state::DECODE_SYMBOL || state_ == state::READ_BLOCK_HEADER) {
            // Acceptable end points
            state_ = state::DONE;
            size_t bytes_read = static_cast<size_t>(in_ptr - input.data());
            return stream_result::done(bytes_read, out_pos);
        }
        return crate::make_unexpected(error{error_code::TruncatedArchive,
            "Unexpected end of MSZIP data"});
    }
    {
        size_t bytes_read = static_cast<size_t>(in_ptr - input.data());
        return stream_result::need_input(bytes_read, out_pos);
    }
}

} // namespace crate
