#include <crate/compression/rar_29_ppm.hh>

// The PPM layer of RAR 2.9 compressed data, written from the RAR 2.9 PPM specification
// (rar29-ppmd.md); the model and range decoder are 7-Zip's public-domain PPMd var.H code
// (ppmd7.cc). Section numbers below refer to that specification.

namespace crate {

namespace {
    // §3: order code c gives the maximum order c + 1 up to 16, then steps of 3 up to 64.
    unsigned order_of(unsigned code) {
        const unsigned n = code + 1;
        return n <= 16 ? n : 16 + 3 * (n - 16);
    }

    // §9: after a model failure a fresh model of order 2 in 1 MiB takes over.
    constexpr u32 RECOVERY_MEMORY = u32{1} << 20;
    constexpr unsigned RECOVERY_ORDER = 2;
}

void rar29_ppm::start_stream() {
    model_.release();
    has_model_ = false;
    bad_start_ = false;
    escape_ = 2;
    start_member();
}

void rar29_ppm::start_member() {
    step_ = step::symbol;
    past_end_ = false;
    filter_code_.clear();
}

void rar29_ppm::make_recovery_model() {
    bad_start_ = false;
    has_model_ = model_.allocate(RECOVERY_MEMORY) && model_.init(RECOVERY_ORDER);
}

rar29_ppm::header_status rar29_ppm::read_header(ppmd7_byte_source& in, bool final) {
    if (!final && in.available() < max_header_size) return header_status::need_input;

    // §3: flags, then the memory byte with bit 5, then the escape byte with bit 6.
    const u8 flags = in.get();
    const bool reset = (flags & 0x20) != 0;
    const bool new_escape = (flags & 0x40) != 0;
    const u8 memory = reset ? in.get() : u8{0};
    const u8 escape = new_escape ? in.get() : u8{0};
    if (in.overrun()) {
        // §9: the packed data runs out inside a PPM block.
        has_model_ = false;
        return header_status::ran_out;
    }

    // §3: a header without reset continues the model; with none, it fails and leaves the
    // escape byte as it was. A reset header sets the escape byte even if its order fails.
    if (!reset && !has_model_) return header_status::no_model;
    if (new_escape) escape_ = escape;
    if (reset) {
        const unsigned code = flags & 0x1F;
        if (code == 0) {
            has_model_ = false;
            return header_status::order_invalid;
        }
        // §9: (memory + 1) MiB, at most 256 MiB.
        // order_of gives 2 to 64 for codes 1 to 31, which init accepts.
        if (!model_.allocate((u32{memory} + 1) << 20) || !model_.init(order_of(code))) {
            has_model_ = false;
            return header_status::no_memory;
        }
        has_model_ = true;
    }

    // §3, §10 item 5: the range decoder starts afresh for every block. A start of
    // FF FF FF FF can only fail at the first symbol (§10 item 1).
    bad_start_ = !coder_.start(in);
    past_end_ = in.overrun();
    step_ = step::symbol;
    return header_status::ok;
}

rar29_ppm::item rar29_ppm::next(ppmd7_byte_source& in, bool final) {
    item out;
    for (;;) {
        // §7: a symbol due after the range decoder read past the end of the data is not
        // decoded; the data has run out and no model remains (§9).
        if (past_end_) {
            has_model_ = false;
            step_ = step::symbol;
            out.kind = item_kind::ran_out;
            return out;
        }
        if (!final && in.available() < lookahead) {
            out.kind = item_kind::need_input;
            return out;
        }

        const int decoded = bad_start_ ? ppmd7_model::data_error : model_.decode_symbol(coder_);
        if (in.overrun()) {
            if (!final) {
                has_model_ = false;
                step_ = step::symbol;
                out.kind = item_kind::too_long;
                return out;
            }
            // §7: the symbol whose normalisation read past the end still counts.
            past_end_ = true;
        }
        if (decoded < 0) {
            // §9, §10 item 3: the end marker and a data error are both model failures.
            make_recovery_model();
            step_ = step::symbol;
            out.kind = item_kind::model_failed;
            return out;
        }
        const auto sym = static_cast<u8>(decoded);

        switch (step_) {
            case step::symbol:
                if (sym == escape_) {
                    step_ = step::code;
                    continue;
                }
                out.kind = item_kind::literal;
                out.value = sym;
                return out;

            case step::code:
                // §6: the code after the escape byte.
                switch (sym) {
                    case 0:
                        step_ = step::symbol;
                        out.kind = item_kind::block_end;
                        return out;
                    case 2:
                        step_ = step::symbol;
                        out.kind = item_kind::member_end;
                        return out;
                    case 3:
                        step_ = step::filter_flags;
                        continue;
                    case 4:
                        step_ = step::match;
                        arg_count_ = 0;
                        args_ = 0;
                        continue;
                    case 5:
                        step_ = step::run;
                        continue;
                    default:
                        // 1 and 6 to 255: the escape byte itself.
                        step_ = step::symbol;
                        out.kind = item_kind::literal;
                        out.value = escape_;
                        return out;
                }

            case step::match:
                // Three distance bytes, most significant first, then the length byte.
                args_ = (args_ << 8) | sym;
                if (++arg_count_ < 4) continue;
                step_ = step::symbol;
                out.kind = item_kind::match;
                out.distance = (args_ >> 8) + 2;
                out.length = (args_ & 0xFF) + 32;
                return out;

            case step::run:
                step_ = step::symbol;
                out.kind = item_kind::match;
                out.distance = 1;
                out.length = u32{sym} + 4;
                return out;

            case step::filter_flags: {
                // §6 code 3: the flags byte F gives the length L = (F mod 8) + 1, or says that
                // one (L = 7) or two (L = 8) length bytes follow.
                filter_flags_ = sym;
                filter_code_.clear();
                const unsigned length = (sym & 7u) + 1;
                args_ = 0;
                if (length == 7) {
                    arg_count_ = 1;
                    step_ = step::filter_length;
                } else if (length == 8) {
                    arg_count_ = 2;
                    step_ = step::filter_length;
                } else {
                    filter_length_ = length;
                    step_ = step::filter_code;
                }
                continue;
            }

            case step::filter_length:
                args_ = (args_ << 8) | sym;
                if (--arg_count_ != 0) continue;
                if ((filter_flags_ & 7u) == 6) {
                    filter_length_ = args_ + 7;
                } else {
                    filter_length_ = args_;
                    if (filter_length_ == 0) {
                        // §9: a record of length 0 fails; the model stays as it is.
                        step_ = step::symbol;
                        out.kind = item_kind::empty_filter;
                        return out;
                    }
                }
                step_ = step::filter_code;
                continue;

            case step::filter_code:
                filter_code_.push_back(sym);
                if (filter_code_.size() < filter_length_) continue;
                step_ = step::symbol;
                out.kind = item_kind::filter;
                return out;
        }
    }
}

}  // namespace crate
