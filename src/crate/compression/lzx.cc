#include <crate/compression/lzx.hh>
#include <crate/core/decode_cursor.hh>
#include <algorithm>
#include <string>

namespace crate {

namespace {
    // Refuses a tree libmspack refuses: one whose codes fill the code space neither all
    // together nor with those no longer than libmspack's table index (`table_bits`), which
    // leaves longer ones unreachable. Only the length tree may be empty. A stream read with
    // the wrong window, whose position slots shift the trees, usually meets such a tree
    // first, and CHM members carry no checksum to catch wrong output later.
    void_result_t check_complete(std::span<const u8> lengths, unsigned table_bits, const char* tree,
                                 bool may_be_empty = false) {
        constexpr u32 full = u32{1} << 16;  // lengths are at most 16
        u32 all = 0, indexed = 0;
        for (const auto length : lengths) {
            if (!length) continue;
            all += full >> length;
            if (length <= table_bits) indexed += full >> length;
        }
        if (all == full || indexed == full || (may_be_empty && all == 0)) return {};
        return crate::make_unexpected(error{error_code::InvalidHuffmanTable, std::string(tree) + " is not a complete code"});
    }

    // An error of a tree's check, its build or a lookup in it, named as LZX's.
    error lzx_error(const error& e) {
        return error{e.code(), "LZX " + std::string(e.message())};
    }
}

result_t<std::unique_ptr<lzx_decompressor>> lzx_decompressor::create(unsigned window_bits, lzx_mode mode) {
    if (window_bits < lzx::MIN_WINDOW_BITS || window_bits > lzx::MAX_WINDOW_BITS) {
        return crate::make_unexpected(error{error_code::InvalidParameter, "LZX window_bits must be 15-21"});
    }
    return std::make_unique<lzx_decompressor>(window_bits, mode);
}
lzx_decompressor::lzx_decompressor(unsigned window_bits, lzx_mode mode)
    : window_(size_t{1} << window_bits),
      num_position_slots_(calculate_position_slots(window_bits)),
      padded_frames_(mode == lzx_mode::chm) {
    init_state();
}
result_t<stream_result> lzx_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished), expected_output_size());
}

result_t<stream_result> lzx_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    const auto bounded = bounded_output(output);
    if (!bounded) return crate::make_unexpected(bounded.error());
    detail::decode_cursor io(input, *bounded);
    // Finishing a frame keeps state_, as an LZX block may continue in the next one.
    auto finalize = [&](decode_status status) {
        return account_output(io.bytes_read(), io.bytes_written(), status);
    };
    // A pad byte may still follow output that is complete.
    if (io.out == io.out_end && state_ != state::UNCOMPRESSED_PAD) return finalize(decode_status::needs_more_output);

    // A match copies from R0. A new offset first enters the repeated-offset history.
    // As libmspack, refuse a match from before the first byte, or one that runs past its
    // block or its frame: frames never share a match, and its bytes would be guessed.
    // Only an uncompressed block can store an offset past the window, and it matters
    // only once a match uses it. Once the window has wrapped, libmspack refuses one
    // that reaches past the window or past the start of the match's frame, the bytes
    // it has written by then. A stored R0 of 0 reads a whole window back, as one of the
    // window's size does: libmspack copies its uninitialised window there.
    auto copy_match = [&]() -> void_result_t {
        const size_t written = window_.written();
        if (R0_ > written || (R0_ == 0 && written < window_.size())) {
            return crate::make_unexpected(error{error_code::CorruptData, "LZX match starts before the first byte"});
        }
        const size_t at = written & (window_.size() - 1);
        if (R0_ > at && (R0_ > written - frame_output_ || R0_ - at > window_.size())) {
            return crate::make_unexpected(error{error_code::CorruptData, "LZX match starts outside the window"});
        }
        if (match_length_ > block_remaining_) {
            return crate::make_unexpected(error{error_code::CorruptData, "LZX match runs past the end of its block"});
        }
        if (match_length_ > frame_size_ - frame_output_) {
            return crate::make_unexpected(error{error_code::CorruptData, "LZX match runs past the end of its frame"});
        }
        match_remaining_ = match_length_;
        state_ = state::COPY_MATCH;
        return {};
    };
    auto copy_new_offset = [&](u32 offset) {
        R2_ = R1_;
        R1_ = R0_;
        R0_ = offset;
        return copy_match();
    };
    // Short and extended lengths share the same offset state machine.
    auto begin_match = [&]() -> void_result_t {
        if (position_slot_ < 3) {
            if (position_slot_ == 1) std::swap(R0_, R1_);
            if (position_slot_ == 2) std::swap(R0_, R2_);
            return copy_match();
        }
        extra_bits_ = lzx::extra_bits[position_slot_];
        verbatim_bits_ = 0;
        if (extra_bits_ == 0) return copy_new_offset(lzx::position_base[position_slot_] - 2);
        verbatim_bits_needed_ = use_aligned_ && extra_bits_ >= 3 ? extra_bits_ - 3 : extra_bits_;
        state_ = state::READ_OFFSET_VERBATIM;
        return {};
    };
    // After each 32 KiB frame the bit stream continues at a 16-bit boundary.
    auto realign = [&] {
        if (realign_) reader_.align_to_word();
        realign_ = false;
    };

    for (;;) {
        // A frame that closes a reset interval ends the block, as in libmspack. No match
        // runs past a frame. Output that ends there is complete, though the block may
        // declare more: libmspack decodes only the frames its output needs.
        if (reset_due_) {
            if (decoded_ >= expected_output_size()) goto output_complete;
            reset_due_ = false;
            reset_block_state();
        }
        switch (state_) {
            case state::READ_CAB_HEADER: {
                realign();
                // CAB LZX: read 1 bit for E8 translation flag
                u32 e8_flag = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 1, e8_flag)) {
                    goto need_input;
                }
                if (e8_flag) {
                    state_ = state::READ_CAB_FILESIZE;
                } else {
                    e8_file_size_ = 0;
                    state_ = state::READ_BLOCK_TYPE;
                }
                break;
            }

            case state::READ_CAB_FILESIZE: {
                // CAB LZX: E8 file size is 32 bits
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 32, value)) {
                    goto need_input;
                }
                e8_file_size_ = value;
                state_ = state::READ_BLOCK_TYPE;
                break;
            }

            case state::READ_BLOCK_TYPE: {
                realign();
                // An E8 operand may continue into the padding after the output.
                if (decoded_ >= expected_output_size() && e8_phase_ != e8_phase::COLLECT) goto output_complete;

                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 3, value)) {
                    goto need_input;
                }
                block_type_ = static_cast <u8>(value);
                state_ = state::READ_BLOCK_SIZE_HI;
                break;
            }

            case state::READ_BLOCK_SIZE_HI: {
                // LZX block size is 24 bits: first 16 bits, then 8 bits
                // Final size = (16-bit value << 8) | 8-bit value
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 16, value)) {
                    goto need_input;
                }
                block_size_ = static_cast <size_t>(value) << 8;
                state_ = state::READ_BLOCK_SIZE_LO;
                break;
            }

            case state::READ_BLOCK_SIZE_LO: {
                u32 value = 0;
                if (!reader_.try_read_bits(io.in, io.in_end, 8, value)) {
                    goto need_input;
                }
                // A zero length is an empty block, as in libmspack.
                block_size_ |= static_cast <size_t>(value);
                block_remaining_ = block_size_;
                if (block_type_ == lzx::BLOCKTYPE_UNCOMPRESSED) e8_started_ = true;
                use_aligned_ = (block_type_ == lzx::BLOCKTYPE_ALIGNED);
                aligned_len_idx_ = 0;

                if (block_type_ == lzx::BLOCKTYPE_ALIGNED) {
                    state_ = state::READ_ALIGNED_TREE;
                } else if (block_type_ == lzx::BLOCKTYPE_VERBATIM) {
                    start_tree_reader(main_lengths_.data(), 0, lzx::NUM_CHARS);
                    state_ = state::READ_MAIN_TREE_0;
                } else if (block_type_ == lzx::BLOCKTYPE_UNCOMPRESSED) {
                    state_ = state::UNCOMPRESSED_ALIGN;
                } else {
                    return crate::make_unexpected(error{error_code::InvalidBlockType,
                        "Invalid LZX block type: " + std::to_string(block_type_)});
                }
                break;
            }

            case state::READ_ALIGNED_TREE: {
                while (aligned_len_idx_ < lzx::NUM_ALIGNED_SYMBOLS) {
                    u32 len = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 3, len)) {
                        goto need_input;
                    }
                    aligned_lengths_[aligned_len_idx_++] = static_cast <u8>(len);
                }
                auto result = check_complete(aligned_lengths_, 7, "aligned offset tree");
                if (result) result = aligned_decoder_.build_msb(aligned_lengths_);
                if (!result) {
                    return crate::make_unexpected(lzx_error(result.error()));
                }
                start_tree_reader(main_lengths_.data(), 0, lzx::NUM_CHARS);
                state_ = state::READ_MAIN_TREE_0;
                break;
            }

            // The main tree in two parts, then the length tree.
            case state::READ_MAIN_TREE_0:
            case state::READ_MAIN_TREE_1:
            case state::READ_LENGTH_TREE: {
                auto complete = advance_tree_reader(io.in, io.in_end);
                if (!complete) {
                    return crate::make_unexpected(complete.error());
                }
                if (!*complete) {
                    goto need_input;
                }
                const size_t main_tree_size = lzx::NUM_CHARS + num_position_slots_ * 8;
                if (state_ == state::READ_MAIN_TREE_0) {
                    start_tree_reader(main_lengths_.data(), lzx::NUM_CHARS, main_tree_size);
                    state_ = state::READ_MAIN_TREE_1;
                    break;
                }
                // libmspack's trees include the lengths a run set past their end: the length
                // tree's 250th symbol, and the main tree's symbols past this window's slots.
                auto build = state_ == state::READ_MAIN_TREE_1
                    ? check_complete(main_lengths_, 12, "main tree")
                    : check_complete(std::span(length_lengths_.data(), lzx::NUM_SECONDARY_LENGTHS + 1), 12,
                                     "length tree", true);
                if (build) {
                    build = state_ == state::READ_MAIN_TREE_1
                        ? main_decoder_.build_msb(std::span(main_lengths_.data(), main_tree_size))
                        : length_decoder_.build_msb(std::span(length_lengths_.data(), lzx::NUM_SECONDARY_LENGTHS));
                }
                if (!build) {
                    return crate::make_unexpected(lzx_error(build.error()));
                }
                if (state_ == state::READ_MAIN_TREE_1) {
                    if (main_lengths_[0xE8]) e8_started_ = true;
                    start_tree_reader(length_lengths_.data(), 0, lzx::NUM_SECONDARY_LENGTHS);
                    state_ = state::READ_LENGTH_TREE;
                } else {
                    state_ = state::DECODE_MAIN_SYMBOL;
                }
                break;
            }

            case state::DECODE_MAIN_SYMBOL: {
                realign();

                if (block_remaining_ == 0) {
                    state_ = state::READ_BLOCK_TYPE;
                    break;
                }

                if (!can_put(io)) {
                    goto need_output;
                }

                u16 symbol = 0;
                auto decode = try_decode(main_decoder_, symbol, io.in, io.in_end);
                if (!decode) {
                    return crate::make_unexpected(lzx_error(decode.error()));
                }
                if (!*decode) {
                    goto need_input;
                }

                if (symbol < lzx::NUM_CHARS) {
                    put(io, static_cast <u8>(symbol));
                    break;
                }

                const unsigned match_symbol = symbol - lzx::NUM_CHARS;
                position_slot_ = match_symbol / 8;
                const unsigned length_header = match_symbol % 8;
                if (length_header == 7) {
                    state_ = state::READ_LENGTH_SYMBOL;
                    break;
                }
                match_length_ = length_header + lzx::MIN_MATCH;
                if (auto begun = begin_match(); !begun) return crate::make_unexpected(begun.error());
                break;
            }

            case state::READ_LENGTH_SYMBOL: {
                // The tree's check let it be empty over libmspack's 250 symbols.
                const auto lengths = std::span(length_lengths_.data(), lzx::NUM_SECONDARY_LENGTHS + 1);
                if (std::all_of(lengths.begin(), lengths.end(), [](u8 l) { return l == 0; })) {
                    return crate::make_unexpected(error{error_code::InvalidHuffmanTable,
                        "LZX match needs a length from an empty length tree"});
                }
                u16 len_sym = 0;
                auto decode = try_decode(length_decoder_, len_sym, io.in, io.in_end);
                if (!decode) {
                    return crate::make_unexpected(lzx_error(decode.error()));
                }
                if (!*decode) {
                    goto need_input;
                }
                match_length_ = len_sym + lzx::NUM_PRIMARY_LENGTHS + lzx::MIN_MATCH;
                if (auto begun = begin_match(); !begun) return crate::make_unexpected(begun.error());
                break;
            }

            case state::READ_OFFSET_VERBATIM: {
                if (verbatim_bits_needed_ > 0) {
                    u32 bits = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, verbatim_bits_needed_, bits)) {
                        goto need_input;
                    }
                    verbatim_bits_ = bits;
                }

                if (use_aligned_ && extra_bits_ >= 3) {
                    state_ = state::READ_OFFSET_ALIGNED;
                    break;
                }

                // For position_slot >= 3, offset = position_base - 2 + verbatim_bits
                if (auto begun = copy_new_offset(lzx::position_base[position_slot_] - 2 + verbatim_bits_); !begun) {
                    return crate::make_unexpected(begun.error());
                }
                break;
            }

            case state::READ_OFFSET_ALIGNED: {
                u16 aligned_sym = 0;
                auto decode = try_decode(aligned_decoder_, aligned_sym, io.in, io.in_end);
                if (!decode) {
                    return crate::make_unexpected(lzx_error(decode.error()));
                }
                if (!*decode) {
                    goto need_input;
                }
                // For position_slot >= 3, offset = position_base - 2 + (verbatim << 3) + aligned
                if (auto begun = copy_new_offset(lzx::position_base[position_slot_] - 2 + (verbatim_bits_ << 3) +
                                                 aligned_sym); !begun) {
                    return crate::make_unexpected(begun.error());
                }
                break;
            }

            case state::COPY_MATCH: {
                while (match_remaining_ > 0 && block_remaining_ > 0 && !reset_due_) {
                    if (!can_put(io)) {
                        goto need_output;
                    }
                    if (e8_phase_ == e8_phase::SCAN) {
                        put_match(io);
                        continue;
                    }
                    put(io, window_.back(R0_));
                    match_remaining_--;
                }

                if (block_remaining_ == 0) {
                    match_remaining_ = 0;
                    state_ = state::READ_BLOCK_TYPE;
                } else if (match_remaining_ == 0) {
                    state_ = state::DECODE_MAIN_SYMBOL;
                }
                break;
            }

            case state::UNCOMPRESSED_ALIGN:
                // Raw data begins after 1..16 padding bits. Offsets and
                // payload are in byte order, outside the MSB word stream.
                if (!reader_.bits_in_buffer()) {
                    u32 padding = 0;
                    if (!reader_.try_read_bits(io.in, io.in_end, 16, padding)) goto need_input;
                } else {
                    reader_.align_to_word();
                }
                state_ = state::UNCOMPRESSED_R0;
                break;

            case state::UNCOMPRESSED_R0:
                if (!offsets_.try_read_bits(io.in, io.in_end, 32, R0_)) {
                    goto need_input;
                }
                state_ = state::UNCOMPRESSED_R1;
                break;

            case state::UNCOMPRESSED_R1:
                if (!offsets_.try_read_bits(io.in, io.in_end, 32, R1_)) {
                    goto need_input;
                }
                state_ = state::UNCOMPRESSED_R2;
                break;

            case state::UNCOMPRESSED_R2:
                if (!offsets_.try_read_bits(io.in, io.in_end, 32, R2_)) {
                    goto need_input;
                }
                state_ = state::UNCOMPRESSED_COPY;
                break;

            case state::UNCOMPRESSED_COPY:
                while (block_remaining_ > 0 && !reset_due_) {
                    if (!can_put(io)) {
                        goto need_output;
                    }
                    if (io.in == io.in_end) goto need_input;
                    put(io, *io.in++);
                }

                if (block_remaining_ == 0) {
                    if (block_size_ & 1) {
                        state_ = state::UNCOMPRESSED_PAD;
                    } else {
                        state_ = state::READ_BLOCK_TYPE;
                    }
                }
                break;

            case state::UNCOMPRESSED_PAD: {
                // The pad byte follows the data in the continuous stream. When the
                // output and a frame's whole input end first, the pad starts the next
                // frame's input, or there is none after the last frame.
                if (io.in == io.in_end) {
                    if (decoded_ < expected_output_size()) goto need_input;
                    if (input_finished) goto output_complete;
                    // Complete output, but the pad may yet come with this frame.
                    advance_output(io.bytes_written());
                    return stream_result::need_input(io.bytes_read(), io.bytes_written());
                }
                ++io.in;
                state_ = state::READ_BLOCK_TYPE;
                break;
            }
        }
    }

output_complete:
    // Without the padding, an operand that runs past the output stays as it is.
    if (e8_phase_ == e8_phase::COLLECT) {
        e8_phase_ = e8_phase::FLUSH;
        e8_count_ = 0;
    }
    if (!flush(io)) goto need_output;
    return finalize(decode_status::done);

need_input:
    if (input_finished) {
        if (decoded_ >= expected_output_size()) goto output_complete;
        return crate::make_unexpected(detail::unexpected_end("LZX"));
    }
    return finalize(decode_status::needs_more_input);

need_output:
    return finalize(decode_status::needs_more_output);
}
void lzx_decompressor::reset() {
    reset_frames_ = 0;
    init_state();
}

void lzx_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    // A CAB data block holds one 32 KiB frame, and each frame starts on a 16-bit
    // boundary. The LZX block, its trees, the window and R0-R2 carry over, as an
    // encoder may write blocks that span many frames.
    start_frame();
}

void lzx_decompressor::start_frame() {
    reader_.reset();
    offsets_.reset();
    realign_ = false;
    frame_output_ = 0;
    decoded_ = 0;
    frame_size_ = next_frame_size();
    e8_phase_ = e8_phase::SCAN;
    e8_count_ = 0;
}

void lzx_decompressor::end_frame() {
    ++e8_frames_;
    e8_frame_pos_ += frame_output_;
    frame_output_ = 0;
    frame_size_ = next_frame_size();
    realign_ = true;
    if (reset_frames_ && e8_frames_ % reset_frames_ == 0) reset_due_ = true;
}

void lzx_decompressor::set_reset_interval(unsigned frames) {
    reset_frames_ = frames;
    frame_size_ = next_frame_size();
}

u32 lzx_decompressor::next_frame_size() const {
    if (padded_frames_ && !reset_frames_) return LZX_FRAME_SIZE;
    return static_cast<u32>(std::min<size_t>(LZX_FRAME_SIZE, expected_output_size() - decoded_));
}

inline bool lzx_decompressor::flush(detail::decode_cursor& io) {
    while (e8_phase_ == e8_phase::FLUSH && io.out < io.out_end) {
        *io.out++ = e8_bytes_[e8_count_++];
        if (e8_count_ == e8_bytes_.size()) e8_phase_ = e8_phase::SCAN;
    }
    return e8_phase_ != e8_phase::FLUSH;
}

inline bool lzx_decompressor::can_put(detail::decode_cursor& io) {
    if (e8_phase_ == e8_phase::COLLECT) return true;
    return flush(io) && io.out < io.out_end;
}

inline void lzx_decompressor::put(detail::decode_cursor& io, u8 value) {
    window_.put(value);
    --block_remaining_;
    ++decoded_;
    const u32 at = frame_output_++;
    if (e8_phase_ == e8_phase::COLLECT) {
        e8_bytes_[e8_count_++] = value;
        if (e8_count_ == e8_bytes_.size()) {
            translate(at - 4);
            e8_phase_ = e8_phase::FLUSH;
            e8_count_ = 0;
            flush(io);
        }
    } else {
        *io.out++ = value;
        // As in libmspack, the last 10 bytes of a frame are not scanned.
        if (value == 0xE8 && at + 10 < frame_size_ && e8_started_ && e8_file_size_ != 0 &&
            e8_frames_ < E8_FRAMES) {
            e8_phase_ = e8_phase::COLLECT;
            e8_count_ = 0;
        }
    }
    if (frame_output_ == frame_size_) end_frame();
}

inline void lzx_decompressor::put_match(detail::decode_cursor& io) {
    // As put() byte by byte, up to an E8 that translation may take, which put() takes.
    // copy_match keeps a match within its frame, but a frame started anew by the caller
    // may end inside one, and put() ends it there.
    size_t n = std::min({size_t{match_remaining_}, block_remaining_, static_cast<size_t>(io.out_end - io.out)});
    if (frame_output_ < frame_size_) n = std::min(n, size_t{frame_size_ - frame_output_});
    // An uncompressed block may store an R0 of 0 or past the window, which the window
    // reads modulo its size: 0 is the byte a whole window back.
    const size_t distance = ((size_t{R0_} - 1) & (window_.size() - 1)) + 1;
    if (e8_started_ && e8_file_size_ != 0 && e8_frames_ < E8_FRAMES) {
        // Past the distance the match repeats its own first bytes.
        const size_t scan = std::min(n, distance);
        if (const size_t e8 = window_.find(distance, scan, 0xE8); e8 < scan) n = e8;
        if (n == 0) {
            put(io, window_.back(distance));
            --match_remaining_;
            return;
        }
    }
    window_.copy_block(io.out, distance, n);
    io.out += n;
    match_remaining_ -= static_cast<unsigned>(n);
    block_remaining_ -= n;
    decoded_ += n;
    frame_output_ += static_cast<u32>(n);
    if (frame_output_ == frame_size_) end_frame();
}

void lzx_decompressor::translate(u32 at) {
    // libmspack's signed 32-bit arithmetic, without its overflow.
    const i64 curpos = static_cast<i32>(e8_frame_pos_ + at);
    const i64 file_size = static_cast<i32>(e8_file_size_);
    u32 value = 0;
    for (size_t i = e8_bytes_.size(); i-- > 0;) value = (value << 8) | e8_bytes_[i];
    const i64 absolute = static_cast<i32>(value);
    if (absolute < -curpos || absolute >= file_size) return;
    value = static_cast<u32>(absolute >= 0 ? absolute - curpos : absolute + file_size);
    for (auto& b : e8_bytes_) {
        b = static_cast<u8>(value);
        value >>= 8;
    }
}

void lzx_decompressor::init_state() {
    clear_expected_output_size();
    e8_file_size_ = 0;
    e8_started_ = false;
    e8_frames_ = 0;
    e8_frame_pos_ = 0;
    window_.reset();
    reset_at_interval();
}
unsigned lzx_decompressor::calculate_position_slots(unsigned window_bits) {
    // Position slots lookup table from libmspack
    // Index 0 = window_bits 15, index 10 = window_bits 25
    static constexpr unsigned position_slots_table[] = {
        30, 32, 34, 36, 38, 42, 50, 66, 98, 162, 290
    };
    if (window_bits < 15 || window_bits > 25)
        return 30;  // fallback to minimum
    return position_slots_table[window_bits - 15];
}
template<size_t N, unsigned TableBits>
result_t <bool> lzx_decompressor::try_decode(
    huffman_decoder<N, TableBits>& decoder,
    u16& out,
    const byte*& ptr,
    const byte* end
) {
    bit_lookahead reader{reader_, ptr, end};
    return decoder.try_decode_msb(reader, out);
}

void lzx_decompressor::start_tree_reader(u8* lengths, size_t start, size_t end) {
    lengths_ptr_ = lengths;
    lengths_idx_ = start;
    lengths_end_ = end;
    pretree_len_idx_ = 0;
    tree_state_ = tree_state::READ_PRETREE_LENGTHS;
    run_state_ = run_state::NONE;
    run_remaining_ = 0;
}

result_t <bool> lzx_decompressor::advance_tree_reader(const byte*& ptr, const byte* end) {
    while (true) {
        switch (tree_state_) {
            case tree_state::READ_PRETREE_LENGTHS: {
                while (pretree_len_idx_ < pretree_lengths_.size()) {
                    u32 len = 0;
                    if (!reader_.try_read_bits(ptr, end, 4, len)) {
                        return false;
                    }
                    pretree_lengths_[pretree_len_idx_++] = static_cast <u8>(len);
                }
                tree_state_ = tree_state::BUILD_PRETREE;
                break;
            }

            case tree_state::BUILD_PRETREE: {
                auto result = check_complete(pretree_lengths_, 6, "pretree");
                if (result) result = pretree_decoder_.build_msb(pretree_lengths_);
                if (!result) {
                    return crate::make_unexpected(lzx_error(result.error()));
                }
                tree_state_ = tree_state::DECODE_LENGTHS;
                break;
            }

            case tree_state::DECODE_LENGTHS: {
                while (lengths_idx_ < lengths_end_) {
                    if (run_state_ == run_state::FILL_RUN) {
                        // As in libmspack, a run goes on past the end, by up to 50 lengths, and
                        // those it sets past the main tree's first 256 are the next deltas' base.
                        while (run_remaining_ > 0) {
                            lengths_ptr_[lengths_idx_++] = run_value_;
                            run_remaining_--;
                        }
                        if (run_remaining_ == 0) {
                            run_state_ = run_state::NONE;
                        }
                        continue;
                    }

                    if (run_state_ == run_state::READ_RUN_BITS) {
                        u32 extra = 0;
                        if (!reader_.try_read_bits(ptr, end, run_bits_, extra)) {
                            return false;
                        }
                        run_remaining_ = run_base_ + extra;
                        if (run_symbol_ == 19) {
                            // Symbol 19: run of (4+extra) copies of (current - decoded_symbol) mod 17
                            // Need to decode another pretree symbol
                            run_state_ = run_state::READ_REPEAT_SYMBOL;
                        } else {
                            run_value_ = 0;
                            run_state_ = run_state::FILL_RUN;
                        }
                        continue;
                    }

                    if (run_state_ == run_state::READ_REPEAT_SYMBOL) {
                        // Symbol 19: decode a pretree symbol, then compute the fill value
                        // Formula: value = (current_length - decoded_symbol) mod 17
                        u16 z = 0;
                        auto decode = try_decode(pretree_decoder_, z, ptr, end);
                        if (!decode) {
                            return crate::make_unexpected(lzx_error(decode.error()));
                        }
                        if (!*decode) {
                            return false;
                        }
                        // libmspack formula: z = lens[x] - z; if (z < 0) z += 17;
                        u8 old_val = lengths_ptr_[lengths_idx_];
                        int diff = static_cast<int>(old_val) - static_cast<int>(z);
                        if (diff < 0) diff += 17;
                        run_value_ = static_cast<u8>(diff);
                        run_state_ = run_state::FILL_RUN;
                        continue;
                    }

                    u16 sym = 0;
                    auto decode = try_decode(pretree_decoder_, sym, ptr, end);
                    if (!decode) {
                        return crate::make_unexpected(lzx_error(decode.error()));
                    }
                    if (!*decode) {
                        return false;
                    }

                    if (sym < 17) {
                        u8 old_val = lengths_ptr_[lengths_idx_];
                        u8 new_val = static_cast <u8>((old_val + 17 - sym) % 17);
                        lengths_ptr_[lengths_idx_] = new_val;
                        lengths_idx_++;
                    } else if (sym == 17) {
                        run_symbol_ = 17;
                        run_bits_ = 4;
                        run_base_ = 4;
                        run_state_ = run_state::READ_RUN_BITS;
                    } else if (sym == 18) {
                        run_symbol_ = 18;
                        run_bits_ = 5;
                        run_base_ = 20;
                        run_state_ = run_state::READ_RUN_BITS;
                    } else {
                        run_symbol_ = 19;
                        run_bits_ = 1;
                        run_base_ = 4;
                        run_state_ = run_state::READ_RUN_BITS;
                    }
                }

                tree_state_ = tree_state::DONE;
                return true;
            }

            case tree_state::DONE:
                return true;
        }
    }
}

void lzx_decompressor::reset_at_interval() {
    // Everything restarts but the window and the E8 translation position, and the
    // stream header comes again (both CAB and CHM).
    start_frame();
    reset_block_state();
}

void lzx_decompressor::reset_block_state() {
    // As libmspack's reset: the header and trees come again, and R0-R2 restart. The bit
    // stream, the window and the output position carry on.
    state_ = state::READ_CAB_HEADER;
    reset_due_ = false;
    R0_ = 1;
    R1_ = 1;
    R2_ = 1;
    std::fill(main_lengths_.begin(), main_lengths_.end(), u8(0));
    std::fill(length_lengths_.begin(), length_lengths_.end(), u8(0));
    std::fill(aligned_lengths_.begin(), aligned_lengths_.end(), u8(0));
    std::fill(pretree_lengths_.begin(), pretree_lengths_.end(), u8(0));
    block_type_ = 0;
    block_size_ = 0;
    block_remaining_ = 0;
    use_aligned_ = false;
    aligned_len_idx_ = 0;
    tree_state_ = tree_state::READ_PRETREE_LENGTHS;
    run_state_ = run_state::NONE;
    pretree_len_idx_ = 0;
    lengths_ptr_ = nullptr;
    lengths_idx_ = lengths_end_ = 0;
    run_symbol_ = 0;
    run_bits_ = 0;
    run_base_ = 0;
    run_remaining_ = 0;
    run_value_ = 0;
    position_slot_ = 0;
    match_length_ = 0;
    match_remaining_ = 0;
    extra_bits_ = 0;
    verbatim_bits_needed_ = 0;
    verbatim_bits_ = 0;
}

}  // namespace crate
