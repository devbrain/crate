#include <crate/compression/rar_29.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

void rar_29_decompressor::init_state() {
    // Initialize window
    size_t min_size = 0x400000; // 4MB minimum for RAR3
    if (window_.size() < min_size) {
        window_.resize(min_size);
    }

    if (!solid_mode_) {
        std::fill(window_.begin(), window_.end(), u8(0));
        unp_ptr_ = 0;
        ppm_esc_char_ = 2;
        old_dist_.fill(size_t(-1));
        last_length_ = 0;
        low_dist_rep_count_ = 0;
        prev_low_dist_ = 0;
        old_table_.fill(0);
    }

    bits_.reset();

    state_ = state::READ_TABLES_ALIGN;

    bit_lengths_.fill(0);
    main_table_.fill(0);
    table_index_ = 0;
    cur_length_ = 0;

    cur_symbol_ = 0;
    cur_length_slot_ = 0;
    cur_length_bits_ = 0;
    cur_dist_bits_ = 0;
    cur_distance_ = 0;
    match_remaining_ = 0;
    dist_num_ = 0;

    initialized_ = true;
}

void rar_29_decompressor::init_tables() {
    // Initialize length decode tables
    ldecode_ = {
        0, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 14, 16, 20, 24, 28,
        32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224
    };
    lbits_ = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
        3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5
    };

    // Initialize distance decode tables
    static const int dbit_length_counts[] = {4, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 2, 14, 0, 12};
    int dist = 0, bit_length = 0, slot = 0;
    const int max_slot = static_cast<int>(rar::DC30);
    for (int i = 0; i < 19 && slot < max_slot; i++, bit_length++) {
        for (int j = 0; j < dbit_length_counts[i] && slot < max_slot;
             j++, slot++, dist += (1 << bit_length)) {
            auto slot_index = static_cast<size_t>(slot);
            ddecode_[slot_index] = dist;
            dbits_[slot_index] = static_cast<u8>(bit_length);
        }
    }
}

void rar_29_decompressor::insert_old_dist(size_t distance) {
    std::move_backward(old_dist_.begin(), old_dist_.end() - 1, old_dist_.end());
    old_dist_[0] = distance;
}

result_t<stream_result> rar_29_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    if (!initialized_) {
        init_state();
    } else if (state_ == state::DONE) {
        // Starting a new file - reset input-related state
        bits_.reset();
        state_ = state::READ_TABLES_ALIGN;
    }

    bits_.set_final(input_finished);
    detail::decode_cursor io(input, output);

    size_t win_mask = window_.size() - 1;

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_TABLES_ALIGN: {
                // Align to byte boundary
                bits_.align();
                state_ = state::READ_TABLES_CHECK_PPM;
                break;
            }

            case state::READ_TABLES_CHECK_PPM: {
                u32 bit = 0;
                // An empty chunk cannot select LZ over PPM.
                if (!bits_.peek_real(io.in, io.in_end, 1, bit)) {
                    if (input_finished) {
                        return io.done();
                    }
                    return io.need_input();
                }

                if (bit & 1) {
                    // PPM mode - requires all input for now
                    bits_.discard(1);
                    state_ = state::PPM_MODE;
                } else {
                    state_ = state::READ_TABLES_CHECK_OLD;
                }
                break;
            }

            case state::PPM_MODE: {
                // PPM mode requires all input - fall back to non-streaming
                if (!input_finished) {
                    return io.need_input();
                }

                // Store input for PPM adapter
                input_span_ = input;

                // Create bit-stream input adapter
                // PPM data starts at current bit position
                // Use bits_.consumed() to calculate exact position
                size_t byte_pos = bits_.consumed() / 8;
                unsigned bit_pos = static_cast<unsigned>(bits_.consumed() % 8);
                ppm_input_ = std::make_unique<rar::ppm::bit_stream_input>(
                    input_span_, byte_pos, bit_pos);

                int esc_char = ppm_esc_char_;
                if (!ppm_model_.decode_init(ppm_input_.get(), esc_char)) {
                    return crate::make_unexpected(error{error_code::CorruptData, "Failed to initialize PPM decoder"});
                }
                ppm_esc_char_ = esc_char;

                // Decompress PPM data
                while (io.out < io.out_end) {
                    int ch = ppm_model_.decode_char();
                    if (ch < 0) {
                        ppm_model_.cleanup();
                        break;
                    }

                    if (ch == ppm_esc_char_) {
                        ch = ppm_model_.decode_char();
                        if (ch < 0) break;

                        if (ch == 0) {
                            // Switch to LZ mode
                            state_ = state::READ_TABLES_ALIGN;
                            break;
                        }
                        if (ch == 2) {
                            // End of PPM data
                            state_ = state::DONE;
                            break;
                        }
                        if (ch == 3) {
                            // VM filter - skip
                            continue;
                        }
                        if (ch == 4) {
                            // Read new distance
                            unsigned dist = 0;
                            for (int i = 0; i < 4; i++) {
                                ch = ppm_model_.decode_char();
                                if (ch < 0) break;
                                dist |= static_cast<unsigned>(ch) << (i * 8);
                            }
                            if (ch < 0) break;
                            insert_old_dist(dist + 1);
                            continue;
                        }
                        if (ch == 5) {
                            ch = ppm_model_.decode_char();
                            if (ch < 0) break;
                            insert_old_dist(static_cast<unsigned>(ch) + 1);
                            continue;
                        }
                        if (ch >= 6) {
                            unsigned length = static_cast<unsigned>(ch) - 6 + 2;
                            if (length >= 3) {
                                ch = ppm_model_.decode_char();
                                if (ch < 0) break;
                                length += static_cast<unsigned>(ch) << 2;
                            }
                            if (old_dist_[0] != size_t(-1)) {
                                size_t distance = old_dist_[0];
                                while (length-- > 0 && io.out < io.out_end) {
                                    size_t src = unp_ptr_ - distance;
                                    u8 value = window_[src & win_mask];
                                    *io.out++ = value;
                                    window_[unp_ptr_++ & win_mask] = value;
                                }
                                last_length_ = length;
                            }
                            continue;
                        }
                    } else {
                        *io.out++ = static_cast<u8>(ch);
                        window_[unp_ptr_++ & win_mask] = static_cast<u8>(ch);
                    }
                }

                if (state_ == state::PPM_MODE) {
                    state_ = state::DONE;
                }
                break;
            }

            case state::READ_TABLES_CHECK_OLD: {
                u32 bits = 0;
                if (!bits_.read(io.in, io.in_end, 2, bits)) return io.need_input();

                // Bit 0 was PPM flag (already consumed), bit 1 is preserve old table flag
                if (!(bits & 1)) {
                    old_table_.fill(0);
                }

                table_index_ = 0;
                state_ = state::READ_TABLES_BIT_LENGTH;
                break;
            }

            case state::READ_TABLES_BIT_LENGTH: {
                while (table_index_ < rar::BC30) {
                    u32 len = 0;
                    if (!bits_.read(io.in, io.in_end, 4, len)) return io.need_input();

                    if (len == 15) {
                        cur_length_ = 15;
                        state_ = state::READ_TABLES_BIT_LENGTH_ZERO;
                        break;
                    } else {
                        bit_lengths_[table_index_++] = static_cast<u8>(len);
                    }
                }

                if (table_index_ >= rar::BC30 && state_ == state::READ_TABLES_BIT_LENGTH) {
                    make_decode_tables(bit_lengths_.data(), tables_.bd, rar::BC30);
                    table_index_ = 0;
                    state_ = state::READ_TABLES_MAIN_SYMBOL;
                }
                break;
            }

            case state::READ_TABLES_BIT_LENGTH_ZERO: {
                u32 zero_count = 0;
                if (!bits_.read(io.in, io.in_end, 4, zero_count)) return io.need_input();

                if (zero_count == 0) {
                    bit_lengths_[table_index_++] = 15;
                } else {
                    zero_count += 2;
                    while (zero_count-- > 0 && table_index_ < rar::BC30) {
                        bit_lengths_[table_index_++] = 0;
                    }
                }

                state_ = state::READ_TABLES_BIT_LENGTH;
                break;
            }

            case state::READ_TABLES_MAIN_SYMBOL: {
                while (table_index_ < rar::HUFF_TABLE_SIZE30) {
                    unsigned num = 0;
                    if (!bits_.symbol(io.in, io.in_end, tables_.bd, num)) return io.need_input();

                    if (num < 16) {
                        // Delta from old table
                        main_table_[table_index_] = static_cast<u8>((num + old_table_[table_index_]) & 0xF);
                        table_index_++;
                    } else if (num < 18) {
                        cur_symbol_ = num;
                        state_ = state::READ_TABLES_MAIN_REPEAT;
                        break;
                    } else {
                        cur_symbol_ = num;
                        state_ = state::READ_TABLES_MAIN_ZEROS;
                        break;
                    }
                }

                if (table_index_ >= rar::HUFF_TABLE_SIZE30 && state_ == state::READ_TABLES_MAIN_SYMBOL) {
                    state_ = state::BUILD_TABLES;
                }
                break;
            }

            case state::READ_TABLES_MAIN_REPEAT: {
                unsigned bits_needed = (cur_symbol_ == 16) ? 3 : 7;
                u32 count = 0;
                if (!bits_.read(io.in, io.in_end, bits_needed, count)) return io.need_input();

                if (cur_symbol_ == 16) {
                    count += 3;
                } else {
                    count += 11;
                }

                if (table_index_ == 0) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable, "Cannot repeat at start"});
                }

                while (count-- > 0 && table_index_ < rar::HUFF_TABLE_SIZE30) {
                    main_table_[table_index_] = main_table_[table_index_ - 1];
                    table_index_++;
                }

                state_ = state::READ_TABLES_MAIN_SYMBOL;
                break;
            }

            case state::READ_TABLES_MAIN_ZEROS: {
                unsigned bits_needed = (cur_symbol_ == 18) ? 3 : 7;
                u32 count = 0;
                if (!bits_.read(io.in, io.in_end, bits_needed, count)) return io.need_input();

                if (cur_symbol_ == 18) {
                    count += 3;
                } else {
                    count += 11;
                }

                while (count-- > 0 && table_index_ < rar::HUFF_TABLE_SIZE30) {
                    main_table_[table_index_++] = 0;
                }

                state_ = state::READ_TABLES_MAIN_SYMBOL;
                break;
            }

            case state::BUILD_TABLES: {
                // Save for next block (delta encoding)
                old_table_ = main_table_;

                make_decode_tables(main_table_.data(), tables_.ld, rar::NC30);
                make_decode_tables(main_table_.data() + rar::NC30, tables_.dd, rar::DC30);
                make_decode_tables(main_table_.data() + rar::NC30 + rar::DC30, tables_.ldd, rar::LDC30);
                make_decode_tables(main_table_.data() + rar::NC30 + rar::DC30 + rar::LDC30, tables_.rd, rar::RC30);

                state_ = state::DECODE_SYMBOL;
                break;
            }

            case state::DECODE_SYMBOL: {
                unsigned number = 0;
                if (!bits_.symbol(io.in, io.in_end, tables_.ld, number)) return io.need_input();

                if (number < 256) {
                    cur_symbol_ = number;
                    state_ = state::OUTPUT_LITERAL;
                } else if (number >= 271) {
                    // Match
                    cur_length_slot_ = number - 271;
                    cur_length_ = ldecode_[cur_length_slot_] + 3;
                    cur_length_bits_ = lbits_[cur_length_slot_];
                    if (cur_length_bits_ > 0) {
                        state_ = state::MATCH_READ_LENGTH_EXTRA;
                    } else {
                        state_ = state::MATCH_DECODE_DIST;
                    }
                } else if (number == 256) {
                    // End of block
                    state_ = state::END_OF_BLOCK_CHECK;
                } else if (number == 257) {
                    // VM filter - skip
                    // In full implementation, would read filter data
                    state_ = state::DECODE_SYMBOL;
                } else if (number == 258) {
                    // Repeat last
                    state_ = state::REPEAT_LAST;
                } else if (number < 263) {
                    // Repeat with old distance
                    dist_num_ = number - 259;
                    if (dist_num_ < old_dist_.size() && old_dist_[dist_num_] != size_t(-1)) {
                        cur_distance_ = old_dist_[dist_num_];
                        // Reorder distances
                        for (unsigned i = dist_num_; i > 0; i--) {
                            old_dist_[i] = old_dist_[i - 1];
                        }
                        old_dist_[0] = cur_distance_;
                        state_ = state::REPEAT_OLD_DIST_DECODE_LENGTH;
                    } else {
                        state_ = state::DECODE_SYMBOL;
                    }
                } else {
                    // Short distance (263-270)
                    unsigned sd_num = number - 263;
                    cur_distance_ = sd_decode_[sd_num] + 1;
                    cur_dist_bits_ = sd_bits_[sd_num];
                    if (cur_dist_bits_ > 0) {
                        state_ = state::SHORT_DIST_READ_EXTRA;
                    } else {
                        insert_old_dist(cur_distance_);
                        last_length_ = 2;
                        cur_length_ = 2;
                        match_remaining_ = 2;
                        state_ = state::COPY_MATCH;
                    }
                }
                break;
            }

            case state::OUTPUT_LITERAL: {
                if (io.out >= io.out_end) {
                    return io.need_output();
                }

                *io.out++ = static_cast<u8>(cur_symbol_);
                window_[unp_ptr_++ & win_mask] = static_cast<u8>(cur_symbol_);

                state_ = state::DECODE_SYMBOL;
                break;
            }

            case state::MATCH_READ_LENGTH_EXTRA: {
                u32 extra = 0;
                if (!bits_.read(io.in, io.in_end, cur_length_bits_, extra)) return io.need_input();
                cur_length_ += extra;
                state_ = state::MATCH_DECODE_DIST;
                break;
            }

            case state::MATCH_DECODE_DIST: {
                unsigned dist_number = 0;
                if (!bits_.symbol(io.in, io.in_end, tables_.dd, dist_number)) return io.need_input();

                cur_distance_ = static_cast<size_t>(ddecode_[dist_number]) + 1;
                cur_dist_bits_ = dbits_[dist_number];

                if (cur_dist_bits_ > 0) {
                    if (dist_number > 9) {
                        if (cur_dist_bits_ > 4) {
                            state_ = state::MATCH_READ_DIST_EXTRA_HIGH;
                        } else {
                            state_ = state::MATCH_READ_LOW_DIST;
                        }
                    } else {
                        state_ = state::MATCH_READ_DIST_EXTRA;
                    }
                } else {
                    // Length adjustment for long distances
                    if (cur_distance_ >= 0x2000) {
                        cur_length_++;
                        if (cur_distance_ >= 0x40000) {
                            cur_length_++;
                        }
                    }

                    insert_old_dist(cur_distance_);
                    last_length_ = cur_length_;
                    match_remaining_ = cur_length_;
                    state_ = state::COPY_MATCH;
                }
                break;
            }

            case state::MATCH_READ_DIST_EXTRA: {
                u32 extra = 0;
                if (!bits_.read(io.in, io.in_end, cur_dist_bits_, extra)) return io.need_input();
                cur_distance_ += extra;

                // Length adjustment for long distances
                if (cur_distance_ >= 0x2000) {
                    cur_length_++;
                    if (cur_distance_ >= 0x40000) {
                        cur_length_++;
                    }
                }

                insert_old_dist(cur_distance_);
                last_length_ = cur_length_;
                match_remaining_ = cur_length_;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::MATCH_READ_DIST_EXTRA_HIGH: {
                unsigned high_bits = cur_dist_bits_ - 4;
                u32 extra = 0;
                if (!bits_.read(io.in, io.in_end, high_bits, extra)) return io.need_input();
                cur_distance_ += extra << 4;
                state_ = state::MATCH_READ_LOW_DIST;
                break;
            }

            case state::MATCH_READ_LOW_DIST: {
                if (low_dist_rep_count_ > 0) {
                    low_dist_rep_count_--;
                    cur_distance_ += prev_low_dist_;

                    // Length adjustment
                    if (cur_distance_ >= 0x2000) {
                        cur_length_++;
                        if (cur_distance_ >= 0x40000) {
                            cur_length_++;
                        }
                    }

                    insert_old_dist(cur_distance_);
                    last_length_ = cur_length_;
                    match_remaining_ = cur_length_;
                    state_ = state::COPY_MATCH;
                } else {
                    unsigned low_dist = 0;
                    if (!bits_.symbol(io.in, io.in_end, tables_.ldd, low_dist)) return io.need_input();

                    if (low_dist == 16) {
                        low_dist_rep_count_ = rar::LOW_DIST_REP_COUNT - 1;
                        cur_distance_ += prev_low_dist_;
                    } else {
                        cur_distance_ += low_dist;
                        prev_low_dist_ = low_dist;
                    }

                    // Length adjustment
                    if (cur_distance_ >= 0x2000) {
                        cur_length_++;
                        if (cur_distance_ >= 0x40000) {
                            cur_length_++;
                        }
                    }

                    insert_old_dist(cur_distance_);
                    last_length_ = cur_length_;
                    match_remaining_ = cur_length_;
                    state_ = state::COPY_MATCH;
                }
                break;
            }

            case state::END_OF_BLOCK_CHECK: {
                u32 bit = 0;
                if (!bits_.peek(io.in, io.in_end, 1, bit)) return io.need_input();

                if (bit & 1) {
                    // Bit 1: new table here, continue with same file
                    bits_.discard(1);
                    state_ = state::READ_TABLES_ALIGN;
                } else {
                    // Bits 00 or 01: new file (end of current file)
                    bits_.discard(2);
                    state_ = state::DONE;
                }
                break;
            }

            case state::REPEAT_LAST: {
                if (last_length_ != 0 && old_dist_[0] != size_t(-1)) {
                    cur_length_ = last_length_;
                    cur_distance_ = old_dist_[0];
                    match_remaining_ = cur_length_;
                    state_ = state::COPY_MATCH;
                } else {
                    state_ = state::DECODE_SYMBOL;
                }
                break;
            }

            case state::REPEAT_OLD_DIST_DECODE_LENGTH: {
                unsigned length_number = 0;
                if (!bits_.symbol(io.in, io.in_end, tables_.rd, length_number)) return io.need_input();

                cur_length_slot_ = length_number;
                cur_length_ = ldecode_[length_number] + 2;
                cur_length_bits_ = lbits_[length_number];

                if (cur_length_bits_ > 0) {
                    state_ = state::REPEAT_OLD_DIST_LENGTH_EXTRA;
                } else {
                    last_length_ = cur_length_;
                    match_remaining_ = cur_length_;
                    state_ = state::COPY_MATCH;
                }
                break;
            }

            case state::REPEAT_OLD_DIST_LENGTH_EXTRA: {
                u32 extra = 0;
                if (!bits_.read(io.in, io.in_end, cur_length_bits_, extra)) return io.need_input();
                cur_length_ += extra;
                last_length_ = cur_length_;
                match_remaining_ = cur_length_;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::SHORT_DIST_READ_EXTRA: {
                u32 extra = 0;
                if (!bits_.read(io.in, io.in_end, cur_dist_bits_, extra)) return io.need_input();
                cur_distance_ += extra;

                insert_old_dist(cur_distance_);
                last_length_ = 2;
                cur_length_ = 2;
                match_remaining_ = 2;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                while (match_remaining_ > 0) {
                    if (io.out >= io.out_end) {
                        return io.need_output();
                    }

                    size_t src_ptr = unp_ptr_ - cur_distance_;
                    u8 value = window_[src_ptr & win_mask];
                    *io.out++ = value;
                    window_[unp_ptr_++ & win_mask] = value;
                    match_remaining_--;
                }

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
