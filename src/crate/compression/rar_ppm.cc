#include <crate/compression/rar_ppm.hh>

namespace crate::rar::ppm {
    sub_allocator::~sub_allocator() { stop(); }
    void sub_allocator::start(int size_mb) {
        stop();
        size_t size = static_cast<size_t>(size_mb) << 20;
        heap_.resize(size);
        heap_size_ = size;
        init();
    }
    void sub_allocator::stop() {
        // Free all allocated units
        for (void* p : allocated_) {
            ::operator delete(p);
        }
        allocated_.clear();
        heap_.clear();
        heap_size_ = 0;
        text_pos_ = 0;
    }
    void sub_allocator::init() {
        text_pos_ = 0;
        // Free previously allocated units for fresh start
        for (void* p : allocated_) {
            ::operator delete(p);
        }
        allocated_.clear();
    }
    u8* sub_allocator::text() {
        return heap_.data() + text_pos_;
    }
    u8* sub_allocator::text_start() {
        return heap_.data();
    }
    u8* sub_allocator::fake_units_start() {
        return heap_.data() + (heap_size_ * 7 / 8);
    }
    u8* sub_allocator::heap_end() {
        return heap_.data() + heap_size_;
    }
    void sub_allocator::advance_text(size_t n) {
        text_pos_ += n;
    }
    void sub_allocator::retreat_text(size_t n) {
        text_pos_ -= n;
    }
    void* sub_allocator::alloc_units(int count) {
        size_t bytes = static_cast<size_t>(count) * sizeof(state);
        void* p = ::operator new(bytes, std::nothrow);
        if (p) {
            allocated_.push_back(p);
            std::memset(p, 0, bytes);
        }
        return p;
    }
    void sub_allocator::free_units(void* ptr, int) {
        // In a more optimized version, we'd add to a free list
        // For now, memory is freed when SubAllocator is reset
        (void)ptr;
    }
    void* sub_allocator::expand_units(void* old_ptr, int old_count) {
        void* new_ptr = alloc_units(old_count + 1);
        if (new_ptr && old_ptr) {
            std::memcpy(new_ptr, old_ptr, static_cast<size_t>(old_count) * sizeof(state));
        }
        return new_ptr;
    }
    void* sub_allocator::shrink_units(void* ptr, int, int) {
        return ptr;
    }
    long sub_allocator::allocated_memory() const {
        return static_cast<long>(heap_size_);
    }
    void see2_context::init(int init_val) {
        summ = static_cast<u16>(init_val << (shift = PERIOD_BITS - 4));
        count = 4;
    }
    unsigned see2_context::get_mean() {
        int ret_val = static_cast<i16>(summ) >> shift;
        summ -= static_cast<u16>(ret_val);
        unsigned result = static_cast<unsigned>(ret_val);
        return result + static_cast<unsigned>(result == 0);
    }
    void see2_context::update() {
        if (shift < PERIOD_BITS && --count == 0) {
            summ += summ;
            count = static_cast<u8>(3 << shift++);
        }
    }

    void* sub_allocator::alloc_context() {
        void* p = ::operator new(sizeof(context), std::nothrow);
        if (p) {
            allocated_.push_back(p);
            std::memset(p, 0, sizeof(context));
        }
        return p;
    }

    bool model_ppm::decode_init(input_adapter* input, int& esc_char) {
        int max_order = input->get_byte();
        bool reset = (max_order & 0x20) != 0;

        int max_mb = 0;
        if (reset) {
            max_mb = input->get_byte();
        } else if (sub_alloc_.allocated_memory() == 0) {
            return false;
        }

        if (max_order & 0x40) {
            esc_char = input->get_byte();
        }

        coder_.init(input);

        if (reset) {
            max_order = (max_order & 0x1F) + 1;
            if (max_order > 16) {
                max_order = 16 + (max_order - 16) * 3;
            }
            if (max_order == 1) {
                sub_alloc_.stop();
                return false;
            }
            sub_alloc_.start(max_mb + 1);
            if (!start_model_rare(max_order)) {
                return false;
            }
        }

        return min_context_ != nullptr;
    }

    int model_ppm::decode_char() {
        // Note: Original PPMd had heap range checks here, but we use separate allocations
        // so those checks don't apply. We just check for nullptr.
        if (!min_context_) {
            return -1;
        }

        if (min_context_->num_stats != 1) {
            if (!min_context_->u.stats) {
                return -1;
            }
            if (!min_context_->decode_symbol1(this)) {
                return -1;
            }
        } else {
            min_context_->decode_bin_symbol(this);
        }

        coder_.decode();

        while (!found_state_) {
            coder_.normalize();
            do {
                order_fall_++;
                min_context_ = min_context_->suffix;
                if (!min_context_) {
                    return -1;
                }
            }
            while (min_context_->num_stats == num_masked_);

            if (!min_context_->decode_symbol2(this)) {
                return -1;
            }
            coder_.decode();
        }

        int symbol = found_state_->symbol;

        // Note: Original PPMd checked if successor > text (within heap).
        // With separate allocations, we just check if successor is valid.
        if (!order_fall_ && found_state_->successor) {
            min_context_ = max_context_ = found_state_->successor;
        } else {
            update_model();
            if (esc_count_ == 0) {
                clear_mask();
            }
        }

        coder_.normalize();
        return symbol;
    }

    void model_ppm::cleanup() {
        sub_alloc_.stop();
        sub_alloc_.start(1);
        start_model_rare(2);
    }

    bool model_ppm::restart_model_rare() {
        std::memset(char_mask_, 0, sizeof(char_mask_));
        sub_alloc_.init();

        init_rl_ = -(max_order_ < 12 ? max_order_ : 12) - 1;
        min_context_ = max_context_ = static_cast <context*>(sub_alloc_.alloc_context());
        if (!min_context_) {
            min_context_ = nullptr;
            max_context_ = nullptr;
            found_state_ = nullptr;
            return false;
        }

        min_context_->suffix = nullptr;
        order_fall_ = max_order_;
        min_context_->u.summ_freq = (min_context_->num_stats = 256) + 1;
        found_state_ = min_context_->u.stats = static_cast <state*>(sub_alloc_.alloc_units(256));
        if (!found_state_) {
            min_context_ = nullptr;
            max_context_ = nullptr;
            found_state_ = nullptr;
            return false;
        }

        run_length_ = init_rl_;
        prev_success_ = 0;
        for (int i = 0; i < 256; i++) {
            min_context_->u.stats[i].symbol = static_cast <u8>(i);
            min_context_->u.stats[i].freq = 1;
            min_context_->u.stats[i].successor = nullptr;
        }

        static const u16 init_bin_esc[] = {
            0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051
        };

        for (int i = 0; i < 128; i++) {
            for (int k = 0; k < 8; k++) {
                for (int m = 0; m < 64; m += 8) {
                    bin_summ_[i][k + m] = static_cast <u16>(BIN_SCALE - init_bin_esc[k] / (i + 2));
                }
            }
        }

        for (int i = 0; i < 25; i++) {
            for (int k = 0; k < 16; k++) {
                see2_cont_[i][k].init(5 * i + 10);
            }
        }
        return true;
    }

    bool model_ppm::start_model_rare(int max_order) {
        esc_count_ = 1;
        max_order_ = max_order;
        if (!restart_model_rare()) {
            return false;
        }

        ns2bs_indx_[0] = 2 * 0;
        ns2bs_indx_[1] = 2 * 1;
        std::memset(ns2bs_indx_ + 2, 2 * 2, 9);
        std::memset(ns2bs_indx_ + 11, 2 * 3, 256 - 11);

        for (int i = 0; i < 3; i++) {
            ns2_indx_[i] = static_cast <u8>(i);
        }

        for (int m = 3, k = 1, step = 1, i = 3; i < 256; i++) {
            ns2_indx_[i] = static_cast <u8>(m);
            if (--k == 0) {
                k = ++step;
                m++;
            }
        }

        std::memset(hb2_flag_, 0, 0x40);
        std::memset(hb2_flag_ + 0x40, 0x08, 0x100 - 0x40);
        dummy_see2_cont_.shift = PERIOD_BITS;
        return true;
    }

    void model_ppm::clear_mask() {
        esc_count_ = 1;
        std::memset(char_mask_, 0, sizeof(char_mask_));
    }

    context* context::create_child(model_ppm* model, state* pstats, state& first_state) {
        auto* pc = static_cast <context*>(model->sub_alloc_.alloc_context());
        if (pc) {
            pc->num_stats = 1;
            pc->one_state = first_state;
            pc->suffix = this;
            pstats->successor = pc;
        }
        return pc;
    }

    void context::decode_bin_symbol(model_ppm* model) {
        state& rs = one_state;
        model->hi_bits_flag_ = model->hb2_flag_[model->found_state_->symbol];

        u16& bs = model->bin_summ_[rs.freq - 1][model->prev_success_ +
                                                model->ns2bs_indx_[suffix->num_stats - 1] +
                                                model->hi_bits_flag_ + 2 * model->hb2_flag_[rs.symbol] +
                                                ((model->run_length_ >> 26) & 0x20)];

        if (model->coder_.get_current_shift_count(TOT_BITS) < bs) {
            model->found_state_ = &rs;
            rs.freq = static_cast <u8>(rs.freq + static_cast <u8>(rs.freq < 128));
            model->coder_.sub_range.low_count = 0;
            model->coder_.sub_range.high_count = bs;
            bs = static_cast <u16>(bs + INTERVAL - ((bs + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
            model->prev_success_ = 1;
            model->run_length_++;
        } else {
            model->coder_.sub_range.low_count = bs;
            bs = static_cast <u16>(bs - ((bs + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS));
            model->coder_.sub_range.high_count = BIN_SCALE;
            model->init_esc_ = exp_escape[bs >> 10];
            model->num_masked_ = 1;
            model->char_mask_[rs.symbol] = model->esc_count_;
            model->prev_success_ = 0;
            model->found_state_ = nullptr;
        }
    }

    void context::update1(model_ppm* model, state* p) {
        (model->found_state_ = p)->freq += 4;
        u.summ_freq += 4;
        if (p[0].freq > p[-1].freq) {
            std::swap(p[0], p[-1]);
            model->found_state_ = --p;
            if (p->freq > MAX_FREQ) {
                rescale(model);
            }
        }
    }

    bool context::decode_symbol1(model_ppm* model) {
        model->coder_.sub_range.scale = u.summ_freq;
        state* p = u.stats;
        int hi_cnt;
        int count = model->coder_.get_current_count();

        if (count >= static_cast <int>(model->coder_.sub_range.scale)) {
            return false;
        }

        if (count < (hi_cnt = p->freq)) {
            u32 hi_cnt_u32 = static_cast <u32>(hi_cnt);
            model->coder_.sub_range.high_count = hi_cnt_u32;
            model->prev_success_ = (2 * hi_cnt_u32 > model->coder_.sub_range.scale);
            model->run_length_ += model->prev_success_;
            hi_cnt += 4;
            (model->found_state_ = p)->freq = clamp_u8(static_cast<unsigned>(hi_cnt));
            u.summ_freq += 4;
            if (hi_cnt > MAX_FREQ) {
                rescale(model);
            }
            model->coder_.sub_range.low_count = 0;
            return true;
        } else if (model->found_state_ == nullptr) {
            return false;
        }

        model->prev_success_ = 0;
        int i = num_stats - 1;

        while ((hi_cnt += (++p)->freq) <= count) {
            if (--i == 0) {
                model->hi_bits_flag_ = model->hb2_flag_[model->found_state_->symbol];
                model->coder_.sub_range.low_count = static_cast <u32>(hi_cnt);
                model->char_mask_[p->symbol] = model->esc_count_;
                i = (model->num_masked_ = num_stats) - 1;
                model->found_state_ = nullptr;
                do {
                    model->char_mask_[(--p)->symbol] = model->esc_count_;
                }
                while (--i);
                model->coder_.sub_range.high_count = model->coder_.sub_range.scale;
                return true;
            }
        }

        u32 hi_cnt_u32 = static_cast <u32>(hi_cnt);
        model->coder_.sub_range.high_count = hi_cnt_u32;
        model->coder_.sub_range.low_count = hi_cnt_u32 - p->freq;
        update1(model, p);
        return true;
    }

    void context::update2(model_ppm* model, state* p) {
        (model->found_state_ = p)->freq = clamp_u8(static_cast<unsigned>(p->freq + 4));
        u.summ_freq += 4;
        if (p->freq > MAX_FREQ) {
            rescale(model);
        }
        model->esc_count_++;
        model->run_length_ = model->init_rl_;
    }

    see2_context* context::make_esc_freq2(model_ppm* model, int diff) const {
        see2_context* psee2c;
        if (num_stats != 256) {
            psee2c = &model->see2_cont_[model->ns2_indx_[diff - 1]]
            [(diff < suffix->num_stats - num_stats) +
             2 * (u.summ_freq < 11 * num_stats) +
             4 * (model->num_masked_ > diff) +
             model->hi_bits_flag_];
            model->coder_.sub_range.scale = psee2c->get_mean();
        } else {
            psee2c = &model->dummy_see2_cont_;
            model->coder_.sub_range.scale = 1;
        }
        return psee2c;
    }

    bool context::decode_symbol2(model_ppm* model) {
        const int available = num_stats - model->num_masked_;
        if (available <= 0 || num_stats > 256) return false;

        // Only unmasked symbols contribute to the current frequency range.
        state* visible[256];
        int used = 0;
        u32 total = 0;
        for (unsigned i = 0; i < num_stats && used < available; ++i) {
            auto& symbol = u.stats[i];
            if (model->char_mask_[symbol.symbol] == model->esc_count_) continue;
            total += symbol.freq;
            visible[used++] = &symbol;
        }
        if (used != available) return false;

        auto* escape = make_esc_freq2(model, available);
        auto& range = model->coder_.sub_range;
        range.scale += total;
        const auto count = static_cast<u32>(model->coder_.get_current_count());
        if (count >= range.scale) return false;

        if (count < total) {
            u32 high = 0;
            for (int i = 0; i < used; ++i) {
                auto* symbol = visible[i];
                high += symbol->freq;
                if (high <= count) continue;
                range.high_count = high;
                range.low_count = high - symbol->freq;
                escape->update();
                update2(model, symbol);
                return true;
            }
            return false;
        }

        range.low_count = total;
        range.high_count = range.scale;
        for (int i = 0; i < used; ++i) {
            model->char_mask_[visible[i]->symbol] = model->esc_count_;
        }
        escape->summ += static_cast<u16>(range.scale);
        model->num_masked_ = num_stats;
        return true;
    }

    void context::rescale(model_ppm* model) {
        int old_ns = num_stats, i = num_stats - 1, adder, esc_freq;
        state* p1;
        state* p;

        for (p = model->found_state_; p != u.stats; p--) {
            std::swap(p[0], p[-1]);
        }

        u.stats->freq += 4;
        u.summ_freq += 4;
        esc_freq = u.summ_freq - p->freq;
        adder = (model->order_fall_ != 0);
        u.summ_freq = (p->freq = clamp_u8(static_cast<unsigned>((p->freq + adder) >> 1)));

        do {
            esc_freq -= (++p)->freq;
            u.summ_freq += (p->freq = clamp_u8(static_cast<unsigned>((p->freq + adder) >> 1)));
            if (p[0].freq > p[-1].freq) {
                state tmp = *(p1 = p);
                do {
                    p1[0] = p1[-1];
                }
                while (--p1 != u.stats && tmp.freq > p1[-1].freq);
                *p1 = tmp;
            }
        }
        while (--i);

        if (p->freq == 0) {
            do {
                i++;
            }
            while ((--p)->freq == 0);

            esc_freq += i;
            num_stats = clamp_u16(static_cast<unsigned>(num_stats - static_cast <u16>(i)));
            if (num_stats == 1) {
                state tmp = *u.stats;
                do {
                    tmp.freq = clamp_u8(static_cast<unsigned>(tmp.freq - (tmp.freq >> 1)));
                    esc_freq >>= 1;
                }
                while (esc_freq > 1);
                sub_allocator::free_units(u.stats, old_ns);
                *(model->found_state_ = &one_state) = tmp;
                return;
            }
        }

        esc_freq -= (esc_freq >> 1);
        u.summ_freq = clamp_u16(static_cast<unsigned>(u.summ_freq + static_cast <u16>(esc_freq)));
        // Shrink allocation if significantly smaller (shrink_units is currently a no-op)
        if (num_stats < old_ns) {
            u.stats = static_cast <state*>(model->sub_alloc_.shrink_units(u.stats, old_ns, num_stats));
        }
        model->found_state_ = u.stats;
    }

    context* model_ppm::create_successors(bool skip, state* p1) {
        state up_state;
        context* pc = min_context_;
        context* up_branch = found_state_->successor;
        state* p;
        state* ps[MAX_O];
        state** pps = ps;

        if (!skip) {
            *pps++ = found_state_;
            if (!pc->suffix) {
                goto NO_LOOP;
            }
        }

        if (p1) {
            p = p1;
            pc = pc->suffix;
            goto LOOP_ENTRY;
        }

        do {
            pc = pc->suffix;
            if (pc->num_stats != 1) {
                if ((p = pc->u.stats)->symbol != found_state_->symbol) {
                    do {
                        p++;
                    }
                    while (p->symbol != found_state_->symbol);
                }
            } else {
                p = &pc->one_state;
            }

        LOOP_ENTRY:
            if (p->successor != up_branch) {
                pc = p->successor;
                break;
            }

            if (pps >= ps + MAX_O) {
                return nullptr;
            }
            *pps++ = p;
        }
        while (pc->suffix);

    NO_LOOP:
        if (pps == ps) {
            return pc;
        }

        up_state.symbol = *reinterpret_cast <u8*>(up_branch);
        up_state.successor = reinterpret_cast <context*>(reinterpret_cast <u8*>(up_branch) + 1);

        if (pc->num_stats != 1) {
            // Note: Original PPMd had heap range check here, but with separate allocations
            // we just check for nullptr
            if (!pc) {
                return nullptr;
            }
            if ((p = pc->u.stats)->symbol != up_state.symbol) {
                do {
                    p++;
                }
                while (p->symbol != up_state.symbol);
            }
            unsigned cf = p->freq - 1;
            unsigned s0 = pc->u.summ_freq - pc->num_stats - cf;
            up_state.freq = clamp_u8(1u + ((2u * cf <= s0)
                                                  ? static_cast <unsigned>(5u * cf > s0)
                                                  : (2u * cf + 3u * s0 - 1u) / (2u * s0)));
        } else {
            up_state.freq = pc->one_state.freq;
        }

        do {
            pc = pc->create_child(this, *--pps, up_state);
            if (!pc) {
                return nullptr;
            }
        }
        while (pps != ps);

        return pc;
    }

    void model_ppm::update_model() {
        state fs = *found_state_;
        state* p = nullptr;
        context* pc;
        context* successor;
        unsigned ns1, ns, cf, sf, s0;

        if (fs.freq < MAX_FREQ / 4 && (pc = min_context_->suffix) != nullptr) {
            if (pc->num_stats != 1) {
                if ((p = pc->u.stats)->symbol != fs.symbol) {
                    do {
                        p++;
                    }
                    while (p->symbol != fs.symbol);
                    if (p[0].freq >= p[-1].freq) {
                        std::swap(p[0], p[-1]);
                        p--;
                    }
                }
                if (p->freq < MAX_FREQ - 9) {
                    p->freq += 2;
                    pc->u.summ_freq += 2;
                }
            } else {
                p = &pc->one_state;
                p->freq = clamp_u8(p->freq + static_cast<unsigned>(p->freq < 32));
            }
        }

        if (!order_fall_) {
            min_context_ = max_context_ = found_state_->successor = create_successors(true, p);
            if (!min_context_) {
                goto RESTART_MODEL;
            }
            return;
        }

        *sub_alloc_.text() = fs.symbol;
        sub_alloc_.advance_text();
        successor = reinterpret_cast <context*>(sub_alloc_.text());

        if (sub_alloc_.text() >= sub_alloc_.fake_units_start()) {
            goto RESTART_MODEL;
        }

        if (fs.successor) {
            if (reinterpret_cast <u8*>(fs.successor) <= sub_alloc_.text() &&
                (fs.successor = create_successors(false, p)) == nullptr) {
                goto RESTART_MODEL;
            }
            if (!--order_fall_) {
                successor = fs.successor;
                sub_alloc_.retreat_text(max_context_ != min_context_ ? 1 : 0);
            }
        } else {
            found_state_->successor = successor;
            fs.successor = min_context_;
        }

        s0 = min_context_->u.summ_freq - (ns = min_context_->num_stats) - (fs.freq - 1);

        for (pc = max_context_; pc != min_context_; pc = pc->suffix) {
            if ((ns1 = pc->num_stats) != 1) {
                // Expand stats array to add one more State
                pc->u.stats = static_cast <state*>(sub_alloc_.expand_units(pc->u.stats,
                                                                          static_cast <int>(ns1)));
                if (!pc->u.stats) {
                    goto RESTART_MODEL;
                }
                pc->u.summ_freq = clamp_u16(
                    pc->u.summ_freq +
                    static_cast <u16>((2u * ns1 < ns) +
                                      2u * ((4u * ns1 <= ns) &
                                            (pc->u.summ_freq <= 8u * ns1))));
            } else {
                // Allocate initial 2-element stats array
                p = static_cast <state*>(sub_alloc_.alloc_units(2));
                if (!p) {
                    goto RESTART_MODEL;
                }
                *p = pc->one_state;
                pc->u.stats = p;
                if (p->freq < MAX_FREQ / 4 - 1) {
                    p->freq += p->freq;
                } else {
                    p->freq = MAX_FREQ - 4;
                }
                pc->u.summ_freq = clamp_u16(static_cast<unsigned>(p->freq + init_esc_ +
                                                                 static_cast <u16>(ns > 3)));
            }

            cf = 2u * fs.freq * static_cast <unsigned>(pc->u.summ_freq + 6);
            sf = s0 + pc->u.summ_freq;

            if (cf < 6 * sf) {
                cf = 1u + static_cast <unsigned>(cf > sf) +
                     static_cast <unsigned>(cf >= 4u * sf);
                pc->u.summ_freq += 3;
            } else {
                cf = 4u + static_cast <unsigned>(cf >= 9u * sf) +
                     static_cast <unsigned>(cf >= 12u * sf) +
                     static_cast <unsigned>(cf >= 15u * sf);
                pc->u.summ_freq = clamp_u16(pc->u.summ_freq + static_cast <u16>(cf));
            }

            p = pc->u.stats + ns1;
            p->successor = successor;
            p->symbol = fs.symbol;
            p->freq = clamp_u8(cf);
            pc->num_stats = clamp_u16(static_cast<unsigned>(++ns1));
        }

        max_context_ = min_context_ = fs.successor;
        return;

    RESTART_MODEL:
        if (!restart_model_rare()) {
            esc_count_ = 0;
            min_context_ = nullptr;
            max_context_ = nullptr;
            found_state_ = nullptr;
            return;
        }
        esc_count_ = 0;
    }
} // namespace crate::rar::ppm
