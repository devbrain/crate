#include <crate/compression/quantum.hh>
#include <crate/core/decode_cursor.hh>
#include <algorithm>
#include <array>
#include <utility>

namespace crate {

namespace {
// Quantum codes a CAB folder in frames of this many output bytes.
constexpr size_t QUANTUM_FRAME_SIZE = 32768;

// Match offsets: a position slot gives a base and a number of extra bits.
constexpr std::array<u32, 42> POSITION_BASE = {
    0, 1, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 192, 256, 384, 512, 768,
    1024, 1536, 2048, 3072, 4096, 6144, 8192, 12288, 16384, 24576, 32768, 49152,
    65536, 98304, 131072, 196608, 262144, 393216, 524288, 786432, 1048576, 1572864};
constexpr std::array<u8, 42> POSITION_EXTRA = {
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9,
    10, 10, 11, 11, 12, 12, 13, 13, 14, 14, 15, 15, 16, 16, 17, 17, 18, 18, 19, 19};
// Selector 6 match lengths, before the minimum of 5 is added.
constexpr std::array<u8, 27> LENGTH_BASE = {
    0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 14, 18, 22, 26, 30, 38, 46, 54, 62, 78, 94, 110, 126, 158, 190, 222, 254};
constexpr std::array<u8, 27> LENGTH_EXTRA = {
    0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};

void rescale(quantum_model& model) {
    auto& symbols = model.symbols;
    const unsigned entries = model.entries;
    if (--model.shifts_left) {
        // Halve the totals while keeping them strictly decreasing.
        for (unsigned j = entries; j-- > 0;) {
            symbols[j].cumfreq >>= 1;
            if (symbols[j].cumfreq <= symbols[j + 1].cumfreq) {
                symbols[j].cumfreq = static_cast<u16>(symbols[j + 1].cumfreq + 1);
            }
        }
        return;
    }
    // On the fourth rescale and every 50th after it: halve each frequency, move frequent
    // symbols first, rebuild the totals. The exchange sort's order for equal
    // frequencies is part of the format.
    model.shifts_left = 50;
    for (unsigned j = 0; j < entries; j++) {
        symbols[j].cumfreq = static_cast<u16>((symbols[j].cumfreq - symbols[j + 1].cumfreq + 1) >> 1);
    }
    for (unsigned a = 0; a + 1 < entries; a++) {
        for (unsigned b = a + 1; b < entries; b++) {
            if (symbols[a].cumfreq < symbols[b].cumfreq) std::swap(symbols[a], symbols[b]);
        }
    }
    for (unsigned j = entries; j-- > 0;) {
        symbols[j].cumfreq = static_cast<u16>(symbols[j].cumfreq + symbols[j + 1].cumfreq);
    }
}
} // namespace

// The models follow libmspack's qtmd.c: entry i holds a symbol and the total
// frequency of entries i and later; symbols[entries] is a zero sentinel.
void quantum_model::init(u16 start, unsigned len) {
    entries = len;
    shifts_left = 4;
    for (unsigned i = 0; i <= len; i++) {
        symbols[i].symbol = static_cast<u16>(start + i);
        symbols[i].cumfreq = static_cast<u16>(len - i);
    }
}

void quantum_model::update(unsigned decoded) {
    for (unsigned j = 0; j <= decoded; j++) {
        symbols[j].cumfreq = static_cast<u16>(symbols[j].cumfreq + 8);
    }
    if (symbols[0].cumfreq > 3800) rescale(*this);
}

result_t<stream_result> quantum_decompressor::decompress_some(
    byte_span input, mutable_byte_span output, bool input_finished
) {
    return noted(decode_some(input, output, input_finished), expected_output_size());
}

result_t<stream_result> quantum_decompressor::decode_some(
    byte_span input,
    mutable_byte_span output,
    bool input_finished
) {
    const auto bounded = bounded_output(output);
    if (!bounded) return crate::make_unexpected(bounded.error());
    detail::decode_cursor io(input, *bounded);
    auto finalize = [&](decode_status status) -> result_t<stream_result> {
        auto result = account_output(io.bytes_read(), io.bytes_written(), status);
        if (result.finished()) {
            state_ = state::DONE;
            // As in libmspack, a match may run past the end of a short last block, but
            // not past the end of its 32 KiB frame.
            if (match_remaining_ > 0 && expected_output_size() + match_remaining_ > QUANTUM_FRAME_SIZE) {
                return crate::make_unexpected(error{error_code::CorruptData, "Quantum match runs past the end of a block"});
            }
        }
        return result;
    };
    if (io.out == io.out_end) return finalize(decode_status::needs_more_output);

    while (state_ != state::DONE) {
        switch (state_) {
            case state::READ_INIT: {
                while (init_bytes_read_ < 2) {
                    if (io.in >= io.in_end) goto need_input;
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
                // Decoding a token updates the models, so none is decoded past the
                // end of the block's output.
                if (io.out >= io.out_end) goto need_output;
                u16 selector = 0;
                if (!try_get_symbol(model7_, selector, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                selector_ = static_cast <u8>(selector);
                if (selector_ < 4) {
                    state_ = state::READ_LITERAL;
                } else if (selector_ < 6) {
                    // Matches of 3 and 4 bytes, each with its own offset model.
                    match_length_ = selector_ - 1u;
                    offset_model_ = selector_ - 4u;
                    state_ = state::READ_MATCH_OFFSET_SYMBOL;
                } else {
                    state_ = state::READ_MATCH_LEN;
                }
                break;
            }

            case state::READ_LITERAL: {
                u16 sym = 0;
                if (!try_get_symbol(literal_models_[selector_], sym, io.in, io.in_end, input_finished)) {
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
                window_.put(literal_value_);
                state_ = state::READ_SELECTOR;
                break;

            case state::READ_MATCH_LEN: {
                u16 len_sym = 0;
                if (!try_get_symbol(model6len_, len_sym, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                length_symbol_ = static_cast <u8>(len_sym);
                extra_bits_ = LENGTH_EXTRA[length_symbol_];
                extra_bits_read_ = 0;
                extra_value_ = 0;
                state_ = state::READ_LENGTH_BITS;
                break;
            }

            case state::READ_LENGTH_BITS:
                if (!try_read_extra(io.in, io.in_end, input_finished)) goto need_input;
                match_length_ = LENGTH_BASE[length_symbol_] + extra_value_ + 5;
                offset_model_ = 2;
                state_ = state::READ_MATCH_OFFSET_SYMBOL;
                break;

            case state::READ_MATCH_OFFSET_SYMBOL: {
                u16 off_sym = 0;
                if (!try_get_symbol(offset_models_[offset_model_], off_sym, io.in, io.in_end, input_finished)) {
                    goto need_input;
                }
                offset_base_ = POSITION_BASE[off_sym];
                extra_bits_ = POSITION_EXTRA[off_sym];
                extra_bits_read_ = 0;
                extra_value_ = 0;
                state_ = state::READ_OFFSET_BITS;
                break;
            }

            case state::READ_OFFSET_BITS:
                if (!try_read_extra(io.in, io.in_end, input_finished)) goto need_input;
                // The offset models stop at the slots the window holds, so an offset
                // never exceeds the window size.
                match_offset_ = offset_base_ + extra_value_ + 1;
                match_remaining_ = match_length_;
                state_ = state::COPY_MATCH;
                break;

            case state::COPY_MATCH:
                if (!window_.copy(io, match_offset_, match_remaining_)) goto need_output;
                state_ = state::READ_SELECTOR;
                break;

            case state::DONE:
                break;
        }
    }

    return finalize(decode_status::done);

need_input:
    if (input_finished) {
        return crate::make_unexpected(detail::unexpected_end("Quantum"));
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
    extra_bits_ = 0;
    extra_bits_read_ = 0;
    extra_value_ = 0;
    offset_base_ = 0;
    length_symbol_ = 0;
    H_ = 0;
    L_ = 0;
    C_ = 0;
    renorm_waiting_for_bit_ = false;
}

void quantum_decompressor::init_state() {
    clear_expected_output_size();
    window_.reset();

    for (unsigned i = 0; i < literal_models_.size(); ++i) {
        literal_models_[i].init(static_cast<u16>(i * 64), 64);
    }
    // The offset models cover the position slots a window can reach.
    const unsigned slots = window_bits_ * 2;
    offset_models_[0].init(0, std::min(slots, 24u));
    offset_models_[1].init(0, std::min(slots, 36u));
    offset_models_[2].init(0, slots);
    model6len_.init(0, 27);
    model7_.init(0, 7);

    offset_model_ = 0;
    reset_block();
}

bool quantum_decompressor::try_read_bit(const byte*& ptr, const byte* end, bool input_finished, u8& out) {
    // Past the end of a final input every bit reads as zero: the coder's last
    // renormalizations need this, and corrupt data cannot read beyond the input.
    u32 bit = 0;
    if (!reader_.try_read_bits(ptr, end, 1, bit) && !input_finished) return false;
    out = static_cast<u8>(bit);
    return true;
}

bool quantum_decompressor::try_read_extra(const byte*& ptr, const byte* end, bool input_finished) {
    while (extra_bits_read_ < extra_bits_) {
        u8 bit = 0;
        if (!try_read_bit(ptr, end, input_finished, bit)) return false;
        extra_value_ = (extra_value_ << 1) | bit;
        extra_bits_read_++;
    }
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
