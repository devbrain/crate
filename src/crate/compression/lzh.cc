#include <crate/compression/lzh.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

lzh_decompressor::lzh_decompressor(lzh_format format) {
    size_t window_size = 0;
    switch (format) {
        case lzh_format::LH5:
            window_size = 8192;
            offsets_bits_ = 4;
            max_offset_codes_ = 14;
            break;
        case lzh_format::LH6:
            window_size = 32768;
            offsets_bits_ = 5;
            max_offset_codes_ = 16;
            break;
        case lzh_format::LH7:
            window_size = 65536;
            offsets_bits_ = 5;
            max_offset_codes_ = 17;
            break;
    }
    window_ = detail::lz_window<>(window_size);
    init_state();
}

lzh_decompressor::lzh_decompressor(size_t window_size, unsigned offset_bits, unsigned max_offset_codes)
    : lha_(true),
      offsets_bits_(offset_bits),
      max_offset_codes_(max_offset_codes),
      window_(window_size) {
    init_state();
}

void lzh_decompressor::reset() {
    init_state();
}

void lzh_decompressor::init_state() {
    window_.reset(' ');  // LHA uses space-filled window

    reader_.reset();

    state_ = state::READ_BLOCK_SIZE;
    block_codes_total_ = 0;
    block_codes_done_ = 0;

    tree_ncodes_ = 0;
    tree_index_ = 0;
    tree_lengths_.clear();

    code_length_value_ = 0;
    skip_code_ = 0;

    match_length_ = 0;
    match_offset_ = 0;
    match_remaining_ = 0;
    extra_bits_needed_ = 0;
}

// A tree of no codes holds one symbol, read next; otherwise its code lengths follow.
void lzh_decompressor::begin_tree(unsigned count, state single, state lengths) {
    tree_ncodes_ = count;
    if (count == 0) {
        state_ = single;
        return;
    }
    tree_lengths_.assign(count, 0);
    tree_index_ = 0;
    state_ = lengths;
}

result_t<stream_result> lzh_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished));
}

result_t<stream_result> lzh_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    detail::decode_cursor io(input, output);

    // Bit reader struct for Huffman decoding
    bit_lookahead reader{reader_, io.in, io.in_end};

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_BLOCK_SIZE: {
                u32 value = 0;
                if (!reader_.try_peek_bits(io.in, io.in_end, 16, value)) {
                    if (input_finished) {
                        state_ = state::DONE;
                        return io.done();
                    }
                    return io.need_input();
                }
                // A leading zero count encodes 65536 symbols in the ARJ/ZOO
                // variant. LHA keeps a zero-sized block. Later zeros end a member.
                if (!value && block_codes_total_) {
                    reader_.remove_bits(16);
                    state_ = state::DONE;
                    return io.done();
                }
                // A full output may hold the member's declared size, and padding may follow
                // its last block: leave the next block unread until there is room for it.
                if (io.out >= io.out_end) return io.need_output();
                reader_.remove_bits(16);
                block_codes_total_ = value || lha_ ? value : 65536;
                block_codes_done_ = 0;
                state_ = state::READ_CL_TREE_NCODES;
                break;
            }

            case state::READ_CL_TREE_NCODES: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 5, value)) return io.short_input(input_finished, "LZH");
                begin_tree(std::min(value, lha_ ? 31u : 20u), state::READ_CL_TREE_SINGLE, state::READ_CL_TREE_LENGTH);
                break;
            }

            case state::READ_CL_TREE_SINGLE: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 5, value)) return io.short_input(input_finished, "LZH");
                codelengths_tree_.build_single(value);
                state_ = state::READ_LIT_TREE_NCODES;
                break;
            }

            case state::READ_CL_TREE_LENGTH:
            case state::READ_OFF_TREE_LENGTH: {
                const bool temporary = state_ == state::READ_CL_TREE_LENGTH;
                while (tree_index_ < tree_ncodes_) {
                    // A value of seven starts a unary extension. Preserve it
                    // across calls until its terminating zero arrives.
                    if (code_length_value_ < 7 && !reader_.try_read_bits(io.in, io.in_end, 3, code_length_value_)) return io.short_input(input_finished, "LZH");
                    while (code_length_value_ >= 7) {
                        u32 bit = 0;
                        if (!reader_.try_read_bits(io.in, io.in_end, 1, bit)) return io.short_input(input_finished, "LZH");
                        if (!bit) break;
                        if (++code_length_value_ > 16) {
                            return make_unexpected(error{error_code::InvalidHuffmanTable, "LZH code length exceeds 16 bits"});
                        }
                    }
                    tree_lengths_[tree_index_++] = static_cast<u8>(code_length_value_);
                    code_length_value_ = 0;
                    if (temporary && tree_index_ == 3 && tree_index_ < tree_ncodes_) {
                        state_ = state::READ_CL_TREE_SKIP;
                        break;
                    }
                }
                if (tree_index_ >= tree_ncodes_) {
                    state_ = temporary ? state::BUILD_CL_TREE : state::BUILD_OFF_TREE;
                }
                break;
            }

            case state::READ_CL_TREE_SKIP: {
                u32 skip = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 2, skip)) return io.short_input(input_finished, "LZH");
                tree_index_ += skip;
                state_ = state::READ_CL_TREE_LENGTH;
                break;
            }

            case state::BUILD_CL_TREE: {
                if (!codelengths_tree_.build_from_lengths(tree_lengths_)) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH code length tree is invalid"});
                }
                state_ = state::READ_LIT_TREE_NCODES;
                break;
            }

            case state::READ_LIT_TREE_NCODES: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 9, value)) return io.short_input(input_finished, "LZH");
                if (lha_ && value > 510) value = 510;
                if (value > 510) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH literal tree has too many codes"});
                }
                begin_tree(value, state::READ_LIT_TREE_SINGLE, state::READ_LIT_TREE_CODE);
                break;
            }

            case state::READ_LIT_TREE_SINGLE: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 9, value)) return io.short_input(input_finished, "LZH");
                if (!lha_ && value >= 510) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH literal code length is out of range"});
                }
                literals_tree_.build_single(value);
                state_ = state::READ_OFF_TREE_NCODES;
                break;
            }

            case state::READ_LIT_TREE_CODE: {
                while (tree_index_ < tree_ncodes_) {
                    u16 code = 0;
                    auto decode_result = codelengths_tree_.try_decode(reader, code);
                    if (!decode_result) {
                        return crate::make_unexpected(decode_result.error());
                    }
                    if (!*decode_result) return io.short_input(input_finished, "LZH");

                    if (code <= 2) {
                        // Skip codes: 0=skip 1, 1=skip 3+(0-15), 2=skip 20+(0-511)
                        skip_code_ = code;
                        state_ = state::READ_LIT_TREE_SKIP;
                        break;
                    } else {
                        tree_lengths_[tree_index_] = static_cast<u8>(code - 2);
                        tree_index_++;
                    }
                }

                if (tree_index_ >= tree_ncodes_ && state_ == state::READ_LIT_TREE_CODE) {
                    state_ = state::BUILD_LIT_TREE;
                }
                break;
            }

            case state::READ_LIT_TREE_SKIP: {
                unsigned skip = 0;
                if (skip_code_ == 0) {
                    skip = 0;
                } else if (skip_code_ == 1) {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 4, extra)) return io.short_input(input_finished, "LZH");
                    skip = 2 + extra;
                } else {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 9, extra)) return io.short_input(input_finished, "LZH");
                    skip = 19 + extra;
                }
                tree_index_ += 1 + skip;
                state_ = state::READ_LIT_TREE_CODE;
                break;
            }

            case state::BUILD_LIT_TREE: {
                if (!literals_tree_.build_from_lengths(tree_lengths_)) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH literal tree is invalid"});
                }
                state_ = state::READ_OFF_TREE_NCODES;
                break;
            }

            case state::READ_OFF_TREE_NCODES: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, offsets_bits_, value)) return io.short_input(input_finished, "LZH");
                if (value > max_offset_codes_) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH offset tree has too many codes"});
                }
                begin_tree(value, state::READ_OFF_TREE_SINGLE, state::READ_OFF_TREE_LENGTH);
                break;
            }

            case state::READ_OFF_TREE_SINGLE: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, offsets_bits_, value)) return io.short_input(input_finished, "LZH");
                if (!lha_ && value >= max_offset_codes_) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH offset code length is out of range"});
                }
                offsets_tree_.build_single(value);
                state_ = state::DECODE_SYMBOL;
                break;
            }

            case state::BUILD_OFF_TREE: {
                if (!offsets_tree_.build_from_lengths(tree_lengths_)) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "LZH offset tree is invalid"});
                }
                state_ = state::DECODE_SYMBOL;
                break;
            }

            case state::DECODE_SYMBOL: {
                while (block_codes_done_ < block_codes_total_) {
                    if (io.out >= io.out_end) {
                        return io.need_output();
                    }

                    u16 code = 0;
                    auto decode_result = literals_tree_.try_decode(reader, code);
                    if (!decode_result) {
                        return crate::make_unexpected(decode_result.error());
                    }
                    if (!*decode_result) {
                        if (input_finished) {
                            // Graceful end - might have trailing bits
                            state_ = state::DONE;
                            return io.done();
                        }
                        return io.need_input();
                    }

                    if (code < 256) {
                        // Literal byte
                        u8 value = static_cast<u8>(code);
                        *io.out++ = value;
                        window_.put(value);
                        block_codes_done_++;
                    } else {
                        // Match: code 256-509 represents length 3-256
                        match_length_ = code - 253;
                        state_ = state::DECODE_OFFSET;
                        break;
                    }
                }

                if (block_codes_done_ >= block_codes_total_ && state_ == state::DECODE_SYMBOL) {
                    // A full destination can coincide with an intermediate block.
                    // Check for another block before deciding whether we are done.
                    state_ = state::READ_BLOCK_SIZE;
                }
                break;
            }

            case state::DECODE_OFFSET: {
                u16 ocode = 0;
                auto decode_result = offsets_tree_.try_decode(reader, ocode);
                if (!decode_result) {
                    return crate::make_unexpected(decode_result.error());
                }
                if (!*decode_result) return io.short_input(input_finished, "LZH");

                if (ocode <= 1) {
                    match_offset_ = ocode;
                    match_remaining_ = match_length_;
                    state_ = state::COPY_MATCH;
                } else {
                    extra_bits_needed_ = ocode - 1u;
                    state_ = state::READ_EXTRA_BITS;
                }
                break;
            }

            case state::READ_EXTRA_BITS: {
                u32 extra = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, extra_bits_needed_, extra)) return io.short_input(input_finished, "LZH");
                match_offset_ = (1u << extra_bits_needed_) + extra;
                match_remaining_ = match_length_;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                if (!window_.copy(io, match_offset_ + size_t{1}, match_remaining_)) return io.need_output();
                block_codes_done_++;
                state_ = state::DECODE_SYMBOL;
                break;
            }

            case state::DONE:
                break;
        }
    }

    return io.done();
}

}  // namespace crate
