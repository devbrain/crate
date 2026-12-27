#include <crate/compression/ace_lz.hh>
#include <crate/core/decode_cursor.hh>
#include <algorithm>

namespace crate {

void ace_lz_decompressor::init_state() {
    state_ = state::READ_TREE_HEADER;
    reader_.reset();

    main_tree_.clear();
    len_tree_.clear();
    width_tree_.clear();

    tree_num_widths_ = 0;
    tree_lower_width_ = 0;
    tree_upper_width_ = 0;
    length_tree_ = false;
    tree_width_widths_.clear();
    tree_widths_.clear();

    syms_to_read_ = 0;
    current_symbol_ = 0;

    dist_hist_ = {0, 0, 0, 0};

    copy_dist_ = 0;
    copy_len_ = 0;
    copy_pos_ = 0;

    window_.clear();
    window_.reserve(dic_size_);
    window_pos_ = 0;
}

void ace_lz_decompressor::set_dictionary_size(size_t size) {
    dic_size_ = std::min(std::max(size, MINDICSIZE), MAXDICSIZE);
}

result_t<bool> ace_lz_decompressor::try_read_huffman_symbol(
    const byte*& ptr, const byte* end, bool final,
    const huffman_tree& tree, u16& symbol
) {
    // A short code may end in the last bits of the input, before a full
    // lookup key: at the end, pad what is left with zeros and check the
    // code's width. Earlier, wait for the key so that every split consumes
    // the same words.
    const auto width = static_cast<unsigned>(tree.max_width);
    unsigned available = width;
    u32 code = 0;
    if (!reader_.try_peek_bits(ptr, end, width, code)) {
        available = reader_.bits_in_buffer();
        if (!final || !available || !reader_.try_peek_bits(ptr, end, available, code)) return false;
        code <<= width - available;
    }

    // Codes are assigned from index 0, so an index past them stays invalid
    // whatever bits follow.
    if (code >= tree.codes.size()) {
        return crate::make_unexpected(error{error_code::CorruptData, "ACE LZ77 invalid code"});
    }

    symbol = tree.codes[code];
    if (tree.widths[symbol] > available) return false;
    reader_.remove_bits(tree.widths[symbol]);
    return true;
}

// Equal-width symbols must retain the tie-breaking order used by ACE.
static void quicksort(std::vector<int>& keys, std::vector<int>& values, int left, int right) {
    if (left >= right)
        return;

    int new_left = left;
    int new_right = right;
    int m = keys[static_cast<size_t>(right)];

    while (true) {
        while (keys[static_cast<size_t>(new_left)] > m)
            new_left++;
        while (keys[static_cast<size_t>(new_right)] < m)
            new_right--;

        if (new_left <= new_right) {
            std::swap(keys[static_cast<size_t>(new_left)], keys[static_cast<size_t>(new_right)]);
            std::swap(values[static_cast<size_t>(new_left)], values[static_cast<size_t>(new_right)]);
            new_left++;
            new_right--;
        }

        if (new_left >= new_right)
            break;
    }

    if (left < new_right) {
        if (left < new_right - 1) {
            quicksort(keys, values, left, new_right);
        } else if (keys[static_cast<size_t>(left)] < keys[static_cast<size_t>(new_right)]) {
            std::swap(keys[static_cast<size_t>(left)], keys[static_cast<size_t>(new_right)]);
            std::swap(values[static_cast<size_t>(left)], values[static_cast<size_t>(new_right)]);
        }
    }

    if (right > new_left) {
        if (new_left < right - 1) {
            quicksort(keys, values, new_left, right);
        } else if (keys[static_cast<size_t>(new_left)] < keys[static_cast<size_t>(right)]) {
            std::swap(keys[static_cast<size_t>(new_left)], keys[static_cast<size_t>(right)]);
            std::swap(values[static_cast<size_t>(new_left)], values[static_cast<size_t>(right)]);
        }
    }
}

result_t<bool> ace_lz_decompressor::build_huffman_tree(
    std::vector<u8>& widths, int max_width, huffman_tree& tree
) {
    // Sort symbols by width (descending)
    std::vector<int> sorted_symbols(widths.size());
    std::vector<int> sorted_widths(widths.size());
    for (size_t i = 0; i < widths.size(); i++) {
        sorted_symbols[i] = static_cast<int>(i);
        sorted_widths[i] = widths[i];
    }

    if (sorted_widths.size() > 1) {
        quicksort(sorted_widths, sorted_symbols, 0, static_cast<int>(sorted_widths.size()) - 1);
    }

    // Count used (non-zero width) symbols
    size_t used = 0;
    while (used < sorted_widths.size() && sorted_widths[used] != 0) {
        used++;
    }

    // Handle edge cases
    if (used < 2) {
        if (!widths.empty() && !sorted_symbols.empty()) {
            widths[static_cast<size_t>(sorted_symbols[0])] = 1;
        }
        if (used == 0) used = 1;
    }

    sorted_symbols.resize(used);
    sorted_widths.resize(used);

    // Build codes table
    tree.max_width = max_width;
    tree.widths.assign(widths.begin(), widths.end());

    size_t max_codes = size_t{1} << max_width;
    tree.codes.clear();
    tree.codes.reserve(max_codes);

    for (size_t idx = used; idx > 0; idx--) {
        size_t i = idx - 1;
        int sym = sorted_symbols[i];
        int wdt = sorted_widths[i];
        if (wdt > max_width) {
            return crate::make_unexpected(error{error_code::CorruptData, "ACE LZ77 Huffman code is longer than its table allows"});
        }
        size_t repeat = size_t{1} << (max_width - wdt);
        for (size_t j = 0; j < repeat; j++) {
            tree.codes.push_back(static_cast<u16>(sym));
        }
        if (tree.codes.size() > max_codes) {
            return crate::make_unexpected(error{error_code::CorruptData, "ACE LZ77 Huffman table has more codes than its alphabet"});
        }
    }

    return true;
}

result_t<stream_result> ace_lz_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished), expected_output_size());
}

result_t<stream_result> ace_lz_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    const auto bounded = bounded_output(output);
    if (!bounded) return crate::make_unexpected(bounded.error());
    detail::decode_cursor io(input, *bounded);
    auto finalize = [&](decode_status status) {
        auto result = account_output(io.bytes_read(), io.bytes_written(), status);
        if (result.finished()) state_ = state::DONE;
        return result;
    };

    auto output_byte = [&](u8 b) {
        *io.out++ = b;
        window_.push_back(b);
        if (window_.size() > dic_size_) {
            window_.erase(window_.begin());
        }
    };

    while (state_ != state::DONE) {
        // Check if we've written enough
        if (total_output_written() + io.bytes_written() >= expected_output_size()) {
            state_ = state::DONE;
            break;
        }

        switch (state_) {
            case state::READ_TREE_HEADER: {
                // Both trees have a 9/4/4-bit header. Consume it atomically.
                u32 header = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 17, header)) goto short_input;
                const int limit = length_tree_ ? NUMLENCODES : NUMMAINCODES;
                tree_num_widths_ = std::min(static_cast<int>(header >> 8), limit) + 1;
                tree_lower_width_ = static_cast<int>((header >> 4) & 15);
                tree_upper_width_ = static_cast<int>(header & 15);
                tree_width_widths_.clear();
                state_ = state::READ_WIDTH_WIDTHS;
                break;
            }

            case state::READ_WIDTH_WIDTHS: {
                while (tree_width_widths_.size() <= static_cast<size_t>(tree_upper_width_)) {
                    u32 width = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, WIDTHWIDTHBITS, width)) goto short_input;
                    tree_width_widths_.push_back(static_cast<u8>(width));
                }
                auto r = build_huffman_tree(tree_width_widths_, MAXWIDTHWIDTH, width_tree_);
                if (!r) return crate::make_unexpected(r.error());
                tree_widths_.clear();
                state_ = state::READ_TREE_WIDTHS;
                break;
            }

            case state::READ_ZERO_RUN: {
                // The run symbol was already consumed, even if its operand
                // starts in the next input word.
                u32 extra = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 4, extra)) goto short_input;
                const auto left = static_cast<size_t>(tree_num_widths_) - tree_widths_.size();
                tree_widths_.insert(tree_widths_.end(), std::min<size_t>(extra + 4, left), 0);
                state_ = state::READ_TREE_WIDTHS;
                break;
            }

            case state::READ_TREE_WIDTHS: {
                if (tree_widths_.size() < static_cast<size_t>(tree_num_widths_)) {
                    u16 symbol = 0;
                    auto read = try_read_huffman_symbol(io.in, io.in_end, input_finished, width_tree_, symbol);
                    if (!read) return crate::make_unexpected(read.error());
                    if (!*read) goto short_input;
                    if (symbol < tree_upper_width_) tree_widths_.push_back(static_cast<u8>(symbol));
                    else state_ = state::READ_ZERO_RUN;
                    break;
                }
                if (tree_upper_width_ > 0) {
                    for (size_t i = 1; i < tree_widths_.size(); ++i) {
                        tree_widths_[i] = static_cast<u8>((tree_widths_[i] + tree_widths_[i - 1]) % tree_upper_width_);
                    }
                }
                for (auto& w : tree_widths_) {
                    if (w > 0) w = static_cast<u8>(w + tree_lower_width_);
                }
                auto r = build_huffman_tree(tree_widths_, MAXCODEWIDTH, length_tree_ ? len_tree_ : main_tree_);
                if (!r) return crate::make_unexpected(r.error());
                state_ = length_tree_ ? state::READ_SYMS_COUNT : state::READ_TREE_HEADER;
                length_tree_ = !length_tree_;
                break;
            }

            case state::READ_SYMS_COUNT: {
                u32 count = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 15, count)) {
                    goto short_input;
                }
                syms_to_read_ = static_cast<int>(count);
                state_ = state::READ_MAIN_SYMBOL;
                break;
            }

            case state::READ_MAIN_SYMBOL: {
                // Check if we need to re-read trees
                if (syms_to_read_ == 0) {
                    state_ = state::READ_TREE_HEADER;
                    break;
                }

                u16 symbol = 0;
                auto read = try_read_huffman_symbol(io.in, io.in_end, input_finished, main_tree_, symbol);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) goto short_input;
                syms_to_read_--;
                current_symbol_ = symbol;

                if (symbol <= 255) {
                    state_ = state::OUTPUT_LITERAL;
                } else if (symbol < TYPECODE) {
                    if (symbol <= 259) {
                        // Distance from history
                        state_ = state::READ_LEN_SYMBOL_HIST;
                    } else {
                        // Distance from bitstream
                        state_ = state::READ_DIST_BITS;
                    }
                } else if (symbol == TYPECODE) {
                    state_ = state::READ_MODE_TYPE;
                } else {
                    return crate::make_unexpected(error{error_code::CorruptData, "ACE LZ77 invalid symbol"});
                }
                break;
            }

            case state::OUTPUT_LITERAL: {
                if (io.out >= io.out_end) {
                    return finalize(decode_status::needs_more_output);
                }
                output_byte(static_cast<u8>(current_symbol_));
                state_ = state::READ_MAIN_SYMBOL;
                break;
            }

            case state::READ_LEN_SYMBOL_HIST: {
                u16 len_sym = 0;
                auto read = try_read_huffman_symbol(io.in, io.in_end, input_finished, len_tree_, len_sym);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) goto short_input;

                int offset = current_symbol_ & 0x03;
                // Retrieve from history (pop and push to end)
                size_t idx = static_cast<size_t>(4 - offset - 1);
                copy_dist_ = dist_hist_[idx];
                for (size_t i = idx; i < 3; i++) {
                    dist_hist_[i] = dist_hist_[i + 1];
                }
                dist_hist_[3] = copy_dist_;

                copy_len_ = len_sym;
                if (offset > 1) {
                    copy_len_ += 3;
                } else {
                    copy_len_ += 2;
                }
                copy_dist_ += 1;
                copy_pos_ = 0;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::READ_DIST_BITS: {
                int dist_bits = current_symbol_ - 260;
                u32 dist_val = 0;

                if (dist_bits < 2) {
                    dist_val = static_cast<u32>(dist_bits);
                } else {
                    u32 extra = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, static_cast<unsigned>(dist_bits - 1), extra)) {
                        goto short_input;
                    }
                    dist_val = extra + (1u << (dist_bits - 1));
                }

                copy_dist_ = dist_val;
                // Append to history
                for (size_t i = 0; i < 3; i++) {
                    dist_hist_[i] = dist_hist_[i + 1];
                }
                dist_hist_[3] = copy_dist_;

                state_ = state::READ_LEN_SYMBOL_NEW;
                break;
            }

            case state::READ_LEN_SYMBOL_NEW: {
                u16 len_sym = 0;
                auto read = try_read_huffman_symbol(io.in, io.in_end, input_finished, len_tree_, len_sym);
                if (!read) return crate::make_unexpected(read.error());
                if (!*read) goto short_input;

                copy_len_ = len_sym;
                if (copy_dist_ <= MAXDISTATLEN2) {
                    copy_len_ += 2;
                } else if (copy_dist_ <= MAXDISTATLEN3) {
                    copy_len_ += 3;
                } else {
                    copy_len_ += 4;
                }
                copy_dist_ += 1;
                copy_pos_ = 0;
                state_ = state::COPY_MATCH;
                break;
            }

            case state::COPY_MATCH: {
                while (copy_pos_ < copy_len_) {
                    if (io.out >= io.out_end) {
                        return finalize(decode_status::needs_more_output);
                    }

                    if (copy_dist_ > window_.size()) {
                        return crate::make_unexpected(error{error_code::CorruptData, "ACE LZ77 copy source out of bounds"});
                    }

                    // Source index: window_.size() already accounts for bytes output so far
                    // in this copy operation, so no need to add copy_pos_
                    size_t src_idx = window_.size() - copy_dist_;
                    u8 b = window_[src_idx];
                    output_byte(b);
                    copy_pos_++;
                }
                state_ = state::READ_MAIN_SYMBOL;
                break;
            }

            case state::READ_MODE_TYPE: {
                u32 mode = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, mode)) {
                    goto short_input;
                }
                if (mode == 1) {
                    state_ = state::READ_MODE_DELTA;
                } else if (mode == 2) {
                    state_ = state::READ_MODE_EXE;
                } else {
                    state_ = state::READ_MAIN_SYMBOL;
                }
                break;
            }

            case state::READ_MODE_DELTA: {
                u32 delta = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 25, delta)) goto short_input;
                // Ignore mode info, continue with LZ77
                state_ = state::READ_MAIN_SYMBOL;
                break;
            }

            case state::READ_MODE_EXE: {
                u32 exe_mode = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, exe_mode)) {
                    goto short_input;
                }
                // Ignore mode info, continue with LZ77
                state_ = state::READ_MAIN_SYMBOL;
                break;
            }

            case state::DONE:
                break;
        }
    }

    return finalize(decode_status::done);

short_input:
    if (input_finished) return crate::make_unexpected(detail::unexpected_end("ACE LZ77"));
    return finalize(decode_status::needs_more_input);
}

}  // namespace crate
