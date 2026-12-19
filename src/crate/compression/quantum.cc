#include <crate/compression/quantum.hh>
#include <crate/core/decode_cursor.hh>

namespace crate {

void quantum_model::init(u16 start, unsigned len) {
    entries = len;
    for (unsigned i = 0; i <= len; i++) {
        symbols[i].symbol = start + static_cast<u16>(i);
        symbols[i].cumfreq = static_cast<u16>(len - i);
    }
}
void quantum_model::update(unsigned i) {
    // Increase frequencies of symbols before position i
    for (unsigned j = 0; j < i; j++) {
        symbols[j].cumfreq += 8;
    }

    // Scale down if too large
    if (symbols[0].cumfreq > 3800) {
        if (--shifts_left == 0) {
            for (unsigned j = entries; j > 0; j--) {
                symbols[j - 1].cumfreq >>= 1;
                if (symbols[j - 1].cumfreq <= symbols[j].cumfreq) {
                    symbols[j - 1].cumfreq = symbols[j].cumfreq + 1;
                }
            }
            shifts_left = 50;
        }
    }
}

result_t<stream_result> quantum_decompressor::decompress_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    if (!expected_output_set()) {
        return crate::make_unexpected(error{
            error_code::InvalidParameter,
            "Expected size required for bounded decompression"
        });
    }
    detail::decode_cursor io(input, output.first(output_limit(output.size())));
    auto finalize = [&](decode_status status) {
        auto result = account_output(io.bytes_read(), io.bytes_written(), status);
        if (result.finished()) state_ = state::DONE;
        return result;
    };
    if (io.out == io.out_end) return finalize(decode_status::needs_more_output);

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_INIT: {
                while (init_bytes_read_ < 2) {
                    if (io.in >= io.in_end) {
                        if (input_finished) {
                            return crate::make_unexpected(error{error_code::InputBufferUnderflow});
                        }
                        goto need_input;
                    }
                    init_word_ = static_cast <u16>((init_word_ << 8) | *io.in++);
                    init_bytes_read_++;
                }
                C_ = init_word_;
                L_ = 0;
                H_ = 0xFFFF;
                state_ = state::READ_SELECTOR;
                break;
            }

            case state::READ_SELECTOR: {
                u16 selector = 0;
                if (!try_get_symbol(model7_, selector, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                selector_ = static_cast <u8>(selector);
                if (selector_ < 4) {
                    state_ = state::READ_LITERAL;
                } else if (selector_ == 4) {
                    match_length_ = 3;
                    offset_model_ = &model4_;
                    state_ = state::READ_MATCH_OFFSET_SYMBOL;
                } else if (selector_ == 5) {
                    match_length_ = 4;
                    offset_model_ = &model5_;
                    state_ = state::READ_MATCH_OFFSET_SYMBOL;
                } else {
                    state_ = state::READ_MATCH_LEN;
                }
                break;
            }

            case state::READ_LITERAL: {
                quantum_model* model = nullptr;
                switch (selector_) {
                    case 0:
                        model = &model0_;
                        break;
                    case 1:
                        model = &model1_;
                        break;
                    case 2:
                        model = &model2_;
                        break;
                    default:
                        model = &model3_;
                        break;
                }

                u16 sym = 0;
                if (!try_get_symbol(*model, sym, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                literal_value_ = static_cast <u8>(sym);
                state_ = state::WRITE_LITERAL;
                break;
            }

            case state::WRITE_LITERAL:
                if (io.out >= io.out_end) {
                    goto need_output;
                }
                *io.out++ = literal_value_;
                window_[window_pos_++ & (window_size_ - 1)] = literal_value_;
                state_ = state::READ_SELECTOR;
                break;

            case state::READ_MATCH_LEN: {
                u16 len_sym = 0;
                if (!try_get_symbol(model6len_, len_sym, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                match_length_ = static_cast <unsigned>(len_sym) + 5;
                offset_model_ = &model6_;
                state_ = state::READ_MATCH_OFFSET_SYMBOL;
                break;
            }

            case state::READ_MATCH_OFFSET_SYMBOL: {
                u16 off_sym = 0;
                if (!try_get_symbol(*offset_model_, off_sym, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                if (off_sym < 2) {
                    match_offset_ = static_cast <u32>(off_sym + 1);
                    match_remaining_ = match_length_;
                    state_ = state::COPY_MATCH;
                } else {
                    u32 off_sym_value = static_cast <u32>(off_sym);
                    offset_extra_bits_ = (off_sym_value - 2) / 2 + 1;
                    offset_base_ = (2u + ((off_sym_value - 2) & 1u)) << offset_extra_bits_;
                    offset_bits_read_ = 0;
                    offset_extra_value_ = 0;
                    state_ = state::READ_OFFSET_BITS;
                }
                break;
            }

            case state::READ_OFFSET_BITS:
                while (offset_bits_read_ < offset_extra_bits_) {
                    u8 bit = 0;
                    if (!try_read_bit(io.in, io.in_end, input_finished, bit)) {
                        goto need_input;
                    }
                    offset_extra_value_ = (offset_extra_value_ << 1) | bit;
                    offset_bits_read_++;
                }
                match_offset_ = offset_base_ + offset_extra_value_;
                match_remaining_ = match_length_;
                state_ = state::COPY_MATCH;
                break;

            case state::COPY_MATCH:
                while (match_remaining_ > 0) {
                    if (io.out >= io.out_end) {
                        goto need_output;
                    }
                    u8 value = window_[(window_pos_ - match_offset_) & (window_size_ - 1)];
                    *io.out++ = value;
                    window_[window_pos_++ & (window_size_ - 1)] = value;
                    match_remaining_--;
                }
                state_ = state::READ_SELECTOR;
                break;

            case state::DONE:
                break;
        }

        if (state_ == state::DONE) {
            break;
        }
    }

    return finalize(decode_status::done);

need_input:
    if (input_finished) {
        return crate::make_unexpected(error{error_code::InputBufferUnderflow});
    }
    return finalize(decode_status::needs_more_input);

need_output:
    return finalize(decode_status::needs_more_output);
}

void quantum_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    reset_block();
}

void quantum_decompressor::reset_block() {
    state_ = state::READ_INIT;
    init_word_ = 0;
    init_bytes_read_ = 0;
    reader_.reset();
    pending_symbol_ = false;
    pending_symbol_value_ = 0;
    selector_ = 0;
    literal_value_ = 0;
    match_length_ = 0;
    match_offset_ = 0;
    match_remaining_ = 0;
    offset_extra_bits_ = 0;
    offset_bits_read_ = 0;
    offset_base_ = 0;
    offset_extra_value_ = 0;
    H_ = 0;
    L_ = 0;
    C_ = 0;
    renorm_waiting_for_bit_ = false;
}

void quantum_decompressor::init_state() {
    clear_expected_output_size();
    window_pos_ = 0;
    std::fill(window_.begin(), window_.end(), u8(0));

    model0_.init(0, 64);
    model1_.init(64, 64);
    model2_.init(128, 64);
    model3_.init(192, 64);
    model4_.init(0, 24);
    model5_.init(0, 36);
    model6_.init(0, 42);
    model6len_.init(0, 27);
    model7_.init(0, 7);

    offset_model_ = &model4_;
    reset_block();
}

bool quantum_decompressor::try_read_bit(const byte*& ptr, const byte* end, bool input_finished, u8& out) {
    // Only the arithmetic coder may extend a final input with zeros.
    u32 bit = 0;
    if (!reader_.try_read_bits(ptr, end, 1, bit) && !input_finished) return false;
    out = static_cast<u8>(bit);
    return true;
}

bool quantum_decompressor::try_renorm(const byte*& ptr, const byte* end, bool input_finished) {
    // If we were waiting for a bit from a previous call, read it first
    if (renorm_waiting_for_bit_) {
        u8 bit = 0;
        if (!try_read_bit(ptr, end, input_finished, bit)) {
            return false;
        }
        C_ = static_cast <u16>((C_ << 1) | bit);
        renorm_waiting_for_bit_ = false;
    }

    while (true) {
        if ((L_ & 0x8000) != (H_ & 0x8000)) {
            if ((L_ & 0x4000) && !(H_ & 0x4000)) {
                C_ ^= 0x4000;
                L_ &= 0x3FFF;
                H_ |= 0x4000;
            } else {
                break;
            }
        }

        L_ = static_cast <u16>(L_ << 1);
        H_ = static_cast <u16>((H_ << 1) | 1);

        u8 bit = 0;
        if (!try_read_bit(ptr, end, input_finished, bit)) {
            renorm_waiting_for_bit_ = true;
            return false;
        }
        C_ = static_cast <u16>((C_ << 1) | bit);
    }

    return true;
}

bool quantum_decompressor::try_get_symbol(
    quantum_model& model,
    u16& symbol,
    const byte*& ptr,
    const byte* end,
    bool input_finished
) {
    if (!pending_symbol_) {
        u32 range = static_cast <u32>(H_ - L_) + 1U;
        u32 total = model.symbols[0].cumfreq;
        u32 symf = (static_cast <u32>(C_ - L_ + 1) * total - 1U) / range;

        unsigned i = 1;
        while (i < model.entries && model.symbols[i].cumfreq > symf) {
            i++;
        }

        symbol = model.symbols[i - 1].symbol;

        H_ = static_cast <u16>(L_ + (model.symbols[i - 1].cumfreq * range) / total - 1);
        L_ = static_cast <u16>(L_ + (model.symbols[i].cumfreq * range) / total);

        model.update(i - 1);

        pending_symbol_value_ = symbol;
        pending_symbol_ = true;
    }

    if (!try_renorm(ptr, end, input_finished)) {
        return false;
    }

    symbol = pending_symbol_value_;
    pending_symbol_ = false;
    return true;
}

} // namespace crate
