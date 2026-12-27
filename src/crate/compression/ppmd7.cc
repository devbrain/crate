// PPMd variant H (PPMd7) model with the carryless range decoder that RAR 2.9 uses.
//
// Adapted to C++ from 7-Zip's C/Ppmd7.c (2023-09-07) and C/Ppmd7aDec.c (2023-09-07) by
// Igor Pavlov, public domain: "This code is based on PPMd var.H (2001): Dmitry Shkarin :
// Public domain" and "Carryless rangecoder (1999): Dmitry Subbotin : Public domain".
// This adaptation is in the public domain as well. It keeps 7-Zip's algorithm and its
// order of operations; memory references are 32-bit offsets read and written through
// memcpy, the model's state is a class, and its memory is allocated zero-filled on demand.

#include <crate/compression/ppmd7.hh>
#include <algorithm>
#include <new>

namespace crate {

namespace {
    constexpr u8 EXP_ESCAPE[16] = {25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2};
    constexpr u16 INIT_BIN_ESC[8] = {0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051};

    constexpr unsigned MAX_FREQ = 124;
    constexpr unsigned INT_BITS = 7;
    constexpr unsigned PERIOD_BITS = 7;
    constexpr u32 BIN_SCALE = u32{1} << (INT_BITS + PERIOD_BITS);

    constexpr unsigned get_mean(unsigned prob) { return (prob + (1u << (PERIOD_BITS - 2))) >> PERIOD_BITS; }

    // Bit 3 or bit 4 set for symbols 0x40 and above.
    constexpr unsigned hi_bits_flag3(unsigned symbol) { return ((symbol + 0xC0) >> (8 - 3)) & (1u << 3); }
    constexpr unsigned hi_bits_flag4(unsigned symbol) { return ((symbol + 0xC0) >> (8 - 4)) & (1u << 4); }
}

// ---------- Range decoder ----------

bool ppmd7_range_decoder::start(ppmd7_byte_source& source) {
    in = &source;
    code = 0;
    range = 0xFFFFFFFF;
    low = 0;
    for (int i = 0; i < 4; ++i) code = (code << 8) | in->get();
    return code < 0xFFFFFFFF;
}

// ---------- Construction and memory ----------

ppmd7_model::ppmd7_model() {
    for (unsigned i = 0, k = 0; i < num_indexes; ++i) {
        unsigned step = i >= 12 ? 4 : (i >> 2) + 1;
        do {
            units_to_index_[k++] = static_cast<u8>(i);
        } while (--step);
        index_to_units_[i] = static_cast<u8>(k);
    }

    ns_to_bs_index_[0] = 0 << 1;
    ns_to_bs_index_[1] = 1 << 1;
    std::fill_n(ns_to_bs_index_.begin() + 2, 9, u8{2 << 1});
    std::fill(ns_to_bs_index_.begin() + 11, ns_to_bs_index_.end(), u8{3 << 1});

    unsigned i = 0;
    for (; i < 3; ++i) ns_to_index_[i] = static_cast<u8>(i);
    for (unsigned m = i, k = 1; i < 256; ++i) {
        ns_to_index_[i] = static_cast<u8>(m);
        if (--k == 0) k = (++m) - 2;
    }

    std::copy(std::begin(EXP_ESCAPE), std::end(EXP_ESCAPE), exp_escape_.begin());
}

ppmd7_model::~ppmd7_model() {
    release();
}

void ppmd7_model::release() {
    delete[] base_;
    base_ = nullptr;
    size_ = 0;
    capacity_ = 0;
}

bool ppmd7_model::allocate(u32 size) {
    if (size < min_memory || size > max_memory) return false;
    // As Ppmd7_Alloc: the units end on a 4-byte boundary of the offsets.
    const u32 align = (4 - size) & 3;
    const size_t needed = size_t{align} + size;
    if (!base_ || capacity_ < needed) {
        release();
        // Left uninitialised: every byte is written before it is read (see the header).
        base_ = new (std::nothrow) u8[needed];
        if (!base_) return false;
        capacity_ = needed;
    }
    align_offset_ = align;
    size_ = size;
    return true;
}

// ---------- Sub-allocator ----------

void ppmd7_model::insert_node(u32 node, unsigned index) {
    st32(node, free_list_[index]);
    free_list_[index] = node;
}

u32 ppmd7_model::remove_node(unsigned index) {
    const u32 node = free_list_[index];
    free_list_[index] = ld32(node);
    return node;
}

void ppmd7_model::split_block(u32 block, unsigned old_index, unsigned new_index) {
    const unsigned nu = units_of(old_index) - units_of(new_index);
    block += bytes_of(units_of(new_index));
    unsigned i = index_of(nu);
    if (units_of(i) != nu) {
        const unsigned k = units_of(--i);
        insert_node(block + bytes_of(k), nu - k - 1);
    }
    insert_node(block, i);
}

void ppmd7_model::glue_free_blocks() {
    // While gluing, a free unit holds a stamp of 0, its length in units and the next free
    // block. Used units start with a nonzero u16: a context's number of states or a
    // state's symbol and nonzero frequency. The last unit is the order-0 context.
    u32 n = 0;
    glue_count_ = 255;

    // A guard where the free area between the units starts.
    if (lo_unit_ != hi_unit_) st16(lo_unit_, 1);

    // One list of every free block.
    for (unsigned i = 0; i < num_indexes; ++i) {
        const auto nu = static_cast<u16>(units_of(i));
        u32 next = free_list_[i];
        free_list_[i] = 0;
        while (next != 0) {
            const u32 node = next;
            next = ld32(node);
            st16(node, 0);
            st16(node + 2, nu);
            st32(node + 4, n);
            n = node;
        }
    }

    // Glue each block with the free blocks that follow it in memory. Gluing and filling
    // walk the list in the same direction.
    u32 head = n;
    u32 prev = 0;  // the node whose link field points on; 0 for the head
    auto set_prev = [&](u32 value) {
        if (prev == 0) {
            head = value;
        } else {
            st32(prev + 4, value);
        }
    };
    while (n) {
        const u32 node = n;
        u32 nu = ld16(node + 2);
        n = ld32(node + 4);
        if (nu == 0) {
            set_prev(n);
            continue;
        }
        prev = node;
        for (;;) {
            const u32 node2 = node + nu * unit_size;
            nu += ld16(node2 + 2);
            if (ld16(node2) != 0 || nu >= 0x10000) break;
            st16(node + 2, static_cast<u16>(nu));
            st16(node2 + 2, 0);
        }
    }

    // Refill the free lists.
    for (n = head; n != 0;) {
        u32 node = n;
        unsigned nu = ld16(node + 2);
        n = ld32(node + 4);
        if (nu == 0) continue;
        for (; nu > 128; nu -= 128, node += 128 * unit_size) insert_node(node, num_indexes - 1);
        unsigned i = index_of(nu);
        if (units_of(i) != nu) {
            const unsigned k = units_of(--i);
            insert_node(node + k * unit_size, nu - k - 1);
        }
        insert_node(node, i);
    }
}

u32 ppmd7_model::alloc_units_rare(unsigned index) {
    if (glue_count_ == 0) {
        glue_free_blocks();
        if (free_list_[index] != 0) return remove_node(index);
    }
    unsigned i = index;
    do {
        if (++i == num_indexes) {
            // Take units from the end of the text area.
            const u32 num_bytes = bytes_of(units_of(index));
            const u32 us = units_start_;
            glue_count_--;
            if (us - text_ > num_bytes) {
                units_start_ = us - num_bytes;
                return units_start_;
            }
            return 0;
        }
    } while (free_list_[i] == 0);
    const u32 block = remove_node(i);
    split_block(block, i, index);
    return block;
}

u32 ppmd7_model::alloc_units(unsigned index) {
    if (free_list_[index] != 0) return remove_node(index);
    const u32 num_bytes = bytes_of(units_of(index));
    const u32 lo = lo_unit_;
    if (hi_unit_ - lo >= num_bytes) {
        lo_unit_ = lo + num_bytes;
        return lo;
    }
    return alloc_units_rare(index);
}

// ---------- Model ----------

void ppmd7_model::restart_model() {
    free_list_.fill(0);

    // Text takes the first eighth (rounded as below), units the rest.
    text_ = align_offset_;
    hi_unit_ = text_ + size_;
    lo_unit_ = units_start_ = hi_unit_ - size_ / 8 / unit_size * 7 * unit_size;
    glue_count_ = 0;

    order_fall_ = max_order_;
    run_length_ = init_rl_ = -static_cast<i32>(std::min(max_order_, 12u)) - 1;
    prev_success_ = 0;

    // The order-0 context: the last unit, with all 256 symbols at frequency 1.
    hi_unit_ -= unit_size;
    const u32 mc = hi_unit_;
    u32 s = lo_unit_;
    lo_unit_ += bytes_of(256 / 2);
    max_context_ = min_context_ = mc;
    found_state_ = s;
    set_num_stats(mc, 256);
    set_summ_freq(mc, 256 + 1);
    set_stats(mc, s);
    set_suffix(mc, 0);
    for (unsigned i = 0; i < 256; ++i, s += 6) {
        set_symbol(s, i);
        set_freq(s, 1);
        set_successor(s, 0);
    }

    for (unsigned i = 0; i < 128; ++i) {
        for (unsigned k = 0; k < 8; ++k) {
            const auto val = static_cast<u16>(BIN_SCALE - INIT_BIN_ESC[k] / (i + 2));
            for (unsigned m = 0; m < 64; m += 8) bin_summ_[i][k + m] = val;
        }
    }

    for (unsigned i = 0; i < 25; ++i) {
        const auto summ = static_cast<u16>((5 * i + 10) << (PERIOD_BITS - 4));
        for (auto& see : see_[i]) {
            see.summ = summ;
            see.shift = PERIOD_BITS - 4;
            see.count = 4;
        }
    }

    dummy_see_.summ = 0;
    dummy_see_.shift = PERIOD_BITS;
    dummy_see_.count = 64;
}

bool ppmd7_model::init(unsigned order) {
    if (order < min_order || order > max_order || !base_) return false;
    max_order_ = order;
    restart_model();
    return true;
}

// Called when the found state's successor points into the text: creates the contexts it
// stands for, linking the matching states of the suffix contexts to them. Returns the
// context to continue in, or 0 when memory runs out.
u32 ppmd7_model::create_successors() {
    u32 c = min_context_;
    u32 up_branch = successor(found_state_);
    unsigned num_ps = 0;
    u32 ps[max_order];

    if (order_fall_ != 0) ps[num_ps++] = found_state_;

    while (suffix(c)) {
        c = suffix(c);
        u32 s;
        if (num_stats(c) != 1) {
            const unsigned sym = symbol(found_state_);
            for (s = stats(c); symbol(s) != sym; s += 6) {
            }
        } else {
            s = one_state(c);
        }
        const u32 succ = successor(s);
        if (succ != up_branch) {
            // A real context.
            c = succ;
            if (num_ps == 0) return c;
            break;
        }
        ps[num_ps++] = s;
    }

    const unsigned new_sym = ld8(up_branch);
    up_branch++;

    unsigned new_freq;
    if (num_stats(c) == 1) {
        new_freq = freq(one_state(c));
    } else {
        u32 s = stats(c);
        for (; symbol(s) != new_sym; s += 6) {
        }
        const u32 cf = freq(s) - 1;
        const u32 s0 = summ_freq(c) - num_stats(c) - cf;
        new_freq = 1 + ((2 * cf <= s0) ? static_cast<unsigned>(5 * cf > s0)
                                       : (2 * cf + s0 - 1) / (2 * s0) + 1);
    }

    // New single-state contexts, from the lowest order up.
    do {
        u32 c1;
        if (hi_unit_ != lo_unit_) {
            hi_unit_ -= unit_size;
            c1 = hi_unit_;
        } else if (free_list_[0] != 0) {
            c1 = remove_node(0);
        } else {
            c1 = alloc_units_rare(0);
            if (!c1) return 0;
        }
        set_num_stats(c1, 1);
        const u32 one = one_state(c1);
        set_symbol(one, new_sym);
        set_freq(one, new_freq);
        set_successor(one, up_branch);
        set_suffix(c1, c);
        set_successor(ps[--num_ps], c1);
        c = c1;
    } while (num_ps != 0);

    return c;
}

void ppmd7_model::update_model() {
    if (freq(found_state_) < MAX_FREQ / 4 && suffix(min_context_) != 0) {
        // Count the symbol in the suffix context too.
        const u32 c = suffix(min_context_);
        if (num_stats(c) == 1) {
            const u32 s = one_state(c);
            if (freq(s) < 32) set_freq(s, freq(s) + 1);
        } else {
            u32 s = stats(c);
            const unsigned sym = symbol(found_state_);
            if (symbol(s) != sym) {
                do {
                    s += 6;
                } while (symbol(s) != sym);
                if (freq(s) >= freq(s - 6)) {
                    swap_states(s, s - 6);
                    s -= 6;
                }
            }
            if (freq(s) < MAX_FREQ - 9) {
                set_freq(s, freq(s) + 2);
                set_summ_freq(c, summ_freq(c) + 2);
            }
        }
    }

    if (order_fall_ == 0) {
        // At the maximum order the successor points into the text.
        max_context_ = min_context_ = create_successors();
        if (!min_context_) {
            restart_model();
            return;
        }
        set_successor(found_state_, min_context_);
        return;
    }

    u32 max_successor;
    {
        st8(text_, static_cast<u8>(symbol(found_state_)));
        text_++;
        if (text_ >= units_start_) {
            restart_model();
            return;
        }
        max_successor = text_;
    }

    u32 min_successor = successor(found_state_);
    if (min_successor) {
        if (min_successor <= max_successor) {
            // It points into the text: make real contexts.
            const u32 cs = create_successors();
            if (!cs) {
                restart_model();
                return;
            }
            min_successor = cs;
        }
        if (--order_fall_ == 0) {
            max_successor = min_successor;
            text_ -= (max_context_ != min_context_) ? 1u : 0u;
        }
    } else {
        // Only the order-0 context has null successors; point it into the text.
        set_successor(found_state_, max_successor);
        min_successor = min_context_;
    }

    const u32 mc = min_context_;
    u32 c = max_context_;
    max_context_ = min_context_ = min_successor;
    if (c == mc) return;

    // The escape frequency of the context the symbol was found in.
    const unsigned ns = num_stats(mc);
    const unsigned s0 = summ_freq(mc) - ns - (freq(found_state_) - 1);

    do {
        const unsigned ns1 = num_stats(c);
        u32 sum;
        if (ns1 != 1) {
            if ((ns1 & 1) == 0) {
                // The states fill their units: grow them by one unit.
                const unsigned old_nu = ns1 >> 1;
                const unsigned i = index_of(old_nu);
                if (i != index_of(old_nu + 1)) {
                    const u32 ptr = alloc_units(i + 1);
                    if (!ptr) {
                        restart_model();
                        return;
                    }
                    const u32 old_ptr = stats(c);
                    std::memcpy(base_ + ptr, base_ + old_ptr, bytes_of(old_nu));
                    insert_node(old_ptr, i);
                    set_stats(c, ptr);
                }
            }
            sum = summ_freq(c);
            sum += ((2 * ns1 < ns) ? 1u : 0u) + 2 * (((4 * ns1 <= ns) ? 1u : 0u) & ((sum <= 8 * ns1) ? 1u : 0u));
        } else {
            // A single-state context becomes a context with two states.
            const u32 s = alloc_units(0);
            if (!s) {
                restart_model();
                return;
            }
            unsigned f = freq(one_state(c));
            std::memcpy(base_ + s, base_ + one_state(c), 6);
            set_stats(c, s);
            if (f < MAX_FREQ / 4 - 1) {
                f <<= 1;
            } else {
                f = MAX_FREQ - 4;
            }
            set_freq(s, f);
            sum = f + init_esc_ + (ns > 3 ? 1u : 0u);
        }

        {
            const u32 s = stats(c) + ns1 * 6;
            u32 cf = 2 * (sum + 6) * freq(found_state_);
            const u32 sf = static_cast<u32>(s0) + sum;
            set_symbol(s, symbol(found_state_));
            set_num_stats(c, ns1 + 1);
            set_successor(s, max_successor);
            if (cf < 6 * sf) {
                cf = 1 + static_cast<u32>(cf > sf) + static_cast<u32>(cf >= 4 * sf);
                sum += 3;
            } else {
                cf = 4 + static_cast<u32>(cf >= 9 * sf) + static_cast<u32>(cf >= 12 * sf) +
                     static_cast<u32>(cf >= 15 * sf);
                sum += cf;
            }
            set_summ_freq(c, sum);
            set_freq(s, cf);
        }
        c = suffix(c);
    } while (c != mc);
}

void ppmd7_model::rescale() {
    const u32 st = stats(min_context_);
    u32 s = found_state_;

    // Move the found state to the front.
    if (s != st) {
        u8 tmp[6];
        std::memcpy(tmp, base_ + s, 6);
        do {
            copy_state(s, s - 6);
            s -= 6;
        } while (s != st);
        std::memcpy(base_ + s, tmp, 6);
    }

    unsigned sum_freq = freq(s);
    unsigned esc_freq = summ_freq(min_context_) - sum_freq;

    // Symbols may leave only a context of the maximum order.
    const unsigned adder = order_fall_ != 0 ? 1u : 0u;

    sum_freq = (sum_freq + 4 + adder) >> 1;
    unsigned i = num_stats(min_context_) - 1;
    set_freq(s, sum_freq);

    do {
        s += 6;
        unsigned f = freq(s);
        esc_freq -= f;
        f = (f + adder) >> 1;
        sum_freq += f;
        set_freq(s, f);
        if (f > freq(s - 6)) {
            // Keep the states sorted by frequency.
            u8 tmp[6];
            std::memcpy(tmp, base_ + s, 6);
            u32 s1 = s;
            do {
                copy_state(s1, s1 - 6);
                s1 -= 6;
            } while (s1 != st && f > freq(s1 - 6));
            std::memcpy(base_ + s1, tmp, 6);
        }
    } while (--i);

    if (freq(s) == 0) {
        // Drop the states whose frequency fell to 0.
        i = 0;
        do {
            i++;
            s -= 6;
        } while (freq(s) == 0);
        esc_freq += i;
        const u32 mc = min_context_;
        const unsigned num = num_stats(mc);
        const unsigned num_new = num - i;
        set_num_stats(mc, num_new);
        const unsigned n0 = (num + 1) >> 1;

        if (num_new == 1) {
            unsigned f = freq(st);
            do {
                esc_freq >>= 1;
                f = (f + 1) >> 1;
            } while (esc_freq > 1);
            const u32 one = one_state(mc);
            std::memcpy(base_ + one, base_ + st, 6);
            set_freq(one, f);
            found_state_ = one;
            insert_node(st, index_of(n0));
            return;
        }

        const unsigned n1 = (num_new + 1) >> 1;
        if (n0 != n1) {
            const unsigned i0 = index_of(n0);
            const unsigned i1 = index_of(n1);
            if (i0 != i1) {
                if (free_list_[i1] != 0) {
                    const u32 ptr = remove_node(i1);
                    set_stats(min_context_, ptr);
                    std::memcpy(base_ + ptr, base_ + st, bytes_of(n1));
                    insert_node(st, i0);
                } else {
                    split_block(st, i0, i1);
                }
            }
        }
    }

    // Halve the escape frequency.
    set_summ_freq(min_context_, sum_freq + esc_freq - (esc_freq >> 1));
    found_state_ = stats(min_context_);
}

ppmd7_model::see_context* ppmd7_model::make_esc_freq(unsigned num_masked, u32& esc_freq) {
    const u32 mc = min_context_;
    const unsigned num = num_stats(mc);
    if (num == 256) {
        esc_freq = 1;
        return &dummy_see_;
    }
    const unsigned non_masked = num - num_masked;
    see_context* see = &see_[ns_to_index_[non_masked - 1]][0];
    see += (non_masked < num_stats(suffix(mc)) - num ? 1u : 0u) + 2 * (summ_freq(mc) < 11 * num ? 1u : 0u) +
           4 * (num_masked > non_masked ? 1u : 0u) + hi_bits_flag_;
    // Only the low 16 bits of the sum count.
    const unsigned summ = see->summ;
    const unsigned r = summ >> see->shift;
    see->summ = static_cast<u16>(summ - r);
    esc_freq = r + (r == 0 ? 1u : 0u);
    return see;
}

void ppmd7_model::next_context() {
    const u32 c = successor(found_state_);
    if (order_fall_ == 0 && c > text_) {
        max_context_ = min_context_ = c;
    } else {
        update_model();
    }
}

void ppmd7_model::update1() {
    u32 s = found_state_;
    const unsigned f = freq(s) + 4;
    set_summ_freq(min_context_, summ_freq(min_context_) + 4);
    set_freq(s, f);
    if (f > freq(s - 6)) {
        swap_states(s, s - 6);
        found_state_ = s -= 6;
        if (f > MAX_FREQ) rescale();
    }
    next_context();
}

void ppmd7_model::update1_0() {
    const u32 s = found_state_;
    const u32 mc = min_context_;
    unsigned f = freq(s);
    const unsigned summ = summ_freq(mc);
    prev_success_ = (2 * f > summ) ? 1u : 0u;
    run_length_ += static_cast<i32>(prev_success_);
    set_summ_freq(mc, summ + 4);
    f += 4;
    set_freq(s, f);
    if (f > MAX_FREQ) rescale();
    next_context();
}

void ppmd7_model::update2() {
    const u32 s = found_state_;
    const unsigned f = freq(s) + 4;
    run_length_ = init_rl_;
    set_summ_freq(min_context_, summ_freq(min_context_) + 4);
    set_freq(s, f);
    if (f > MAX_FREQ) rescale();
    update_model();
}

u16& ppmd7_model::bin_summ_for_current() {
    const u32 one = one_state(min_context_);
    hi_bits_flag_ = hi_bits_flag3(symbol(found_state_));
    const unsigned column = prev_success_ + static_cast<unsigned>((run_length_ >> 26) & 0x20) +
                            ns_to_bs_index_[num_stats(suffix(min_context_)) - 1] + hi_bits_flag4(symbol(one)) +
                            hi_bits_flag_;
    return bin_summ_[freq(one) - 1][column];
}

// ---------- Decoding (7-Zip: Ppmd7a_DecodeSymbol) ----------

int ppmd7_model::decode_symbol(ppmd7_range_decoder& rc) {
    // 0xFF for symbols still possible, 0 for those an escape has ruled out.
    u8 mask[256];

    if (num_stats(min_context_) != 1) {
        u32 s = stats(min_context_);
        const u32 total = summ_freq(min_context_);
        if (total > rc.range) return data_error;

        u32 count = rc.threshold(total);
        u32 hi_cnt = count;
        if (static_cast<i32>(count -= freq(s)) < 0) {
            rc.decode(0, freq(s));
            rc.normalize();
            found_state_ = s;
            const auto sym = static_cast<int>(symbol(s));
            update1_0();
            return sym;
        }

        prev_success_ = 0;
        unsigned i = num_stats(min_context_) - 1;
        do {
            s += 6;
            if (static_cast<i32>(count -= freq(s)) < 0) {
                rc.decode((hi_cnt - count) - freq(s), freq(s));
                rc.normalize();
                found_state_ = s;
                const auto sym = static_cast<int>(symbol(s));
                update1();
                return sym;
            }
        } while (--i);

        if (hi_cnt >= total) return data_error;
        hi_cnt -= count;
        rc.decode(hi_cnt, total - hi_cnt);

        hi_bits_flag_ = hi_bits_flag3(symbol(found_state_));
        std::memset(mask, 0xFF, sizeof mask);
        for (u32 s2 = stats(min_context_); s2 <= s; s2 += 6) mask[symbol(s2)] = 0;
    } else {
        // A binary context: one state, its probability from bin_summ_.
        const u32 s = one_state(min_context_);
        u16& prob = bin_summ_for_current();
        u32 pr = prob;
        const u32 size0 = (rc.range >> 14) * pr;
        pr = pr - get_mean(pr);

        if (rc.code < size0) {
            prob = static_cast<u16>(pr + (1u << INT_BITS));
            rc.range = size0;
            rc.normalize();
            const unsigned f = freq(s);
            const u32 c = successor(s);
            const auto sym = static_cast<int>(symbol(s));
            found_state_ = s;
            prev_success_ = 1;
            run_length_++;
            set_freq(s, f + (f < 128 ? 1u : 0u));
            if (order_fall_ == 0 && c > text_) {
                max_context_ = min_context_ = c;
            } else {
                update_model();
            }
            return sym;
        }

        prob = static_cast<u16>(pr);
        init_esc_ = exp_escape_[pr >> 10];
        rc.low += size0;
        rc.code -= size0;
        rc.range = (rc.range & ~(BIN_SCALE - 1)) - size0;

        std::memset(mask, 0xFF, sizeof mask);
        mask[symbol(s)] = 0;
        prev_success_ = 0;
    }

    // Escapes: go to shorter contexts until one holds a symbol not yet ruled out.
    for (;;) {
        rc.normalize();
        u32 mc = min_context_;
        const unsigned num_masked = num_stats(mc);
        do {
            order_fall_++;
            if (!suffix(mc)) return end_marker;
            mc = suffix(mc);
        } while (num_stats(mc) == num_masked);

        const u32 first = stats(mc);
        const u32 last = first + num_stats(mc) * 6;
        u32 hi_cnt = 0;
        for (u32 s = first; s != last; s += 6) hi_cnt += freq(s) & mask[symbol(s)];
        min_context_ = mc;

        u32 total = 0;
        see_context* see = make_esc_freq(num_masked, total);
        total += hi_cnt;
        if (total > rc.range) return data_error;

        u32 count = rc.threshold(total);
        if (count < hi_cnt) {
            u32 s = first;
            hi_cnt = count;
            for (;;) {
                count -= freq(s) & mask[symbol(s)];
                s += 6;
                if (static_cast<i32>(count) < 0) break;
            }
            s -= 6;
            rc.decode((hi_cnt - count) - freq(s), freq(s));
            rc.normalize();

            // The sum may pass 16 bits here in rare cases; only its low bits are kept.
            if (see->shift < PERIOD_BITS && --see->count == 0) {
                see->summ = static_cast<u16>(see->summ << 1);
                see->count = static_cast<u8>(3 << see->shift++);
            }
            found_state_ = s;
            const auto sym = static_cast<int>(symbol(s));
            update2();
            return sym;
        }

        if (count >= total) return data_error;
        rc.decode(hi_cnt, total - hi_cnt);
        see->summ = static_cast<u16>(see->summ + total);
        for (u32 s = first; s != last; s += 6) mask[symbol(s)] = 0;
    }
}

}  // namespace crate
