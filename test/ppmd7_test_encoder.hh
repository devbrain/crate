#pragma once

// Test-only writers of RAR 2.9 PPM data and of RAR 1.5-4.x archives that hold it.
//
// ppmd7_test_encoder codes symbols with the same model as the decoder (crate::ppmd7_model)
// and Subbotin's carryless range coder, the mirror of the decoder in rar29-ppmd.md section 4:
// every interval the decoder takes is the one the encoder gave, and both normalise on the
// same low and range. rar29_ppm_stream adds the block headers and escape codes of sections
// 3 and 6, and rar4_archive wraps members in the headers of a RAR 1.5-4.x archive, so the
// tests can make PPM members that RAR does not write (unrar 7.00 is the oracle for their
// expected results).

#include <crate/compression/ppmd7.hh>
#include <crate/core/types.hh>
#include <crate/core/crc.hh>
#include <cstring>
#include <initializer_list>
#include <stdexcept>
#include <string>
#include <vector>

namespace crate {

// Subbotin's carryless range encoder.
struct carryless_range_encoder {
    u32 low = 0;
    u32 range = 0xFFFFFFFF;
    byte_vector out;

    void encode(u32 start, u32 size, u32 total) {
        range /= total;
        low += start * range;
        range *= size;
        normalize();
    }
    void normalize() {
        constexpr u32 top = u32{1} << 24;
        constexpr u32 bottom = u32{1} << 15;
        for (;;) {
            if ((low ^ (low + range)) >= top) {
                if (range >= bottom) break;
                range = (0 - low) & (bottom - 1);
            }
            out.push_back(static_cast<u8>(low >> 24));
            range <<= 8;
            low <<= 8;
        }
    }
    // The 4 top bytes of low end a block (rar29-ppmd.md section 4).
    void flush() {
        for (int i = 0; i < 4; ++i) {
            out.push_back(static_cast<u8>(low >> 24));
            low <<= 8;
        }
    }
    void restart() {
        low = 0;
        range = 0xFFFFFFFF;
    }
};

class ppmd7_test_encoder {
public:
    // Codes one symbol (0-255), or with -1 the end marker: an escape out of every context.
    static void encode(ppmd7_model& m, carryless_range_encoder& rc, int symbol) {
        constexpr unsigned int_bits = 7;
        constexpr unsigned period_bits = 7;
        constexpr u32 bin_scale = u32{1} << (int_bits + period_bits);
        const auto hi_bits_flag3 = [](unsigned s) { return ((s + 0xC0) >> (8 - 3)) & (1u << 3); };
        u8 mask[256];

        if (m.num_stats(m.min_context_) != 1) {
            u32 s = m.stats(m.min_context_);
            const u32 total = m.summ_freq(m.min_context_);
            if (total > rc.range) throw std::logic_error("ppmd7_test_encoder: total above range");
            if (static_cast<int>(m.symbol(s)) == symbol) {
                rc.encode(0, m.freq(s), total);
                m.found_state_ = s;
                m.update1_0();
                return;
            }
            m.prev_success_ = 0;
            u32 below = m.freq(s);
            unsigned i = m.num_stats(m.min_context_) - 1;
            do {
                s += 6;
                if (static_cast<int>(m.symbol(s)) == symbol) {
                    rc.encode(below, m.freq(s), total);
                    m.found_state_ = s;
                    m.update1();
                    return;
                }
                below += m.freq(s);
            } while (--i);
            rc.encode(below, total - below, total);
            m.hi_bits_flag_ = hi_bits_flag3(m.symbol(m.found_state_));
            std::memset(mask, 0xFF, sizeof mask);
            for (u32 s2 = m.stats(m.min_context_); s2 <= s; s2 += 6) mask[m.symbol(s2)] = 0;
        } else {
            const u32 s = m.one_state(m.min_context_);
            u16& prob = m.bin_summ_for_current();
            u32 pr = prob;
            const u32 size0 = (rc.range >> 14) * pr;
            pr = pr - ((pr + (1u << (period_bits - 2))) >> period_bits);
            if (static_cast<int>(m.symbol(s)) == symbol) {
                prob = static_cast<u16>(pr + (1u << int_bits));
                rc.range = size0;
                rc.normalize();
                const unsigned f = m.freq(s);
                const u32 c = m.successor(s);
                m.found_state_ = s;
                m.prev_success_ = 1;
                m.run_length_++;
                m.set_freq(s, f + (f < 128 ? 1u : 0u));
                if (m.order_fall_ == 0 && c > m.text_) {
                    m.max_context_ = m.min_context_ = c;
                } else {
                    m.update_model();
                }
                return;
            }
            prob = static_cast<u16>(pr);
            m.init_esc_ = m.exp_escape_[pr >> 10];
            rc.low += size0;
            rc.range = (rc.range & ~(bin_scale - 1)) - size0;
            rc.normalize();
            std::memset(mask, 0xFF, sizeof mask);
            mask[m.symbol(s)] = 0;
            m.prev_success_ = 0;
        }

        for (;;) {
            u32 mc = m.min_context_;
            const unsigned num_masked = m.num_stats(mc);
            do {
                m.order_fall_++;
                if (!m.suffix(mc)) {
                    if (symbol < 0) return;
                    throw std::logic_error("ppmd7_test_encoder: symbol not in the order-0 context");
                }
                mc = m.suffix(mc);
            } while (m.num_stats(mc) == num_masked);

            const u32 first = m.stats(mc);
            const u32 last = first + m.num_stats(mc) * 6;
            u32 hi_cnt = 0;
            for (u32 s = first; s != last; s += 6) hi_cnt += m.freq(s) & mask[m.symbol(s)];
            m.min_context_ = mc;
            u32 total = 0;
            auto* see = m.make_esc_freq(num_masked, total);
            total += hi_cnt;
            if (total > rc.range) throw std::logic_error("ppmd7_test_encoder: total above range");

            u32 below = 0;
            for (u32 s = first; s != last; s += 6) {
                if (!mask[m.symbol(s)]) continue;
                if (static_cast<int>(m.symbol(s)) == symbol) {
                    rc.encode(below, m.freq(s), total);
                    if (see->shift < period_bits && --see->count == 0) {
                        see->summ = static_cast<u16>(see->summ << 1);
                        see->count = static_cast<u8>(3 << see->shift++);
                    }
                    m.found_state_ = s;
                    m.update2();
                    return;
                }
                below += m.freq(s);
            }
            rc.encode(hi_cnt, total - hi_cnt, total);
            see->summ = static_cast<u16>(see->summ + total);
            for (u32 s = first; s != last; s += 6) mask[m.symbol(s)] = 0;
        }
    }
};

}  // namespace crate

namespace test {

// Words chosen by a fixed generator: text a PPM model compresses well.
inline std::string ppm_text(size_t size, unsigned seed) {
    static const char* const words[] = {"model ",  "escape ", "range ",  "coder ",   "block ",   "member ",
                                        "solid ",  "order ",  "memory ", "symbol ",  "context ", "frequency\n"};
    crate::u32 state = seed;
    std::string text;
    while (text.size() < size) {
        state = state * 1103515245u + 12345u;
        text += words[(state >> 16) % 12];
    }
    text.resize(size);
    return text;
}

// The packed data of a RAR 2.9 member made of PPM blocks (rar29-ppmd.md sections 3 and 6).
class rar29_ppm_stream {
public:
    // A block header. With reset: memory byte `memory` (MiB - 1) and order code `order_code`;
    // `escape` (when not -1) sets the escape byte. Starts the range coder afresh.
    rar29_ppm_stream& block(bool reset, unsigned order_code = 7, unsigned memory = 0, int escape = -1) {
        out_.push_back(static_cast<crate::u8>(0x80 | (escape >= 0 ? 0x40 : 0) | (reset ? 0x20 : 0) | (order_code & 31)));
        if (reset) out_.push_back(static_cast<crate::u8>(memory));
        if (escape >= 0) {
            out_.push_back(static_cast<crate::u8>(escape));
            escape_ = static_cast<unsigned>(escape);
        }
        if (reset) {
            const unsigned c = order_code + 1;
            if (!model_.allocate((memory + 1) << 20) || !model_.init(c <= 16 ? c : 16 + 3 * (c - 16))) {
                throw std::runtime_error("rar29_ppm_stream: no model");
            }
        }
        rc_.restart();
        rc_.out.clear();
        return *this;
    }
    // Raw symbols, coded as they are (no escaping).
    rar29_ppm_stream& symbols(std::initializer_list<unsigned> list) {
        for (const unsigned v : list) symbol(v);
        return *this;
    }
    rar29_ppm_stream& symbol(unsigned v) {
        crate::ppmd7_test_encoder::encode(model_, rc_, static_cast<int>(v));
        return *this;
    }
    // Output bytes, the escape byte coded as escape, 1.
    rar29_ppm_stream& text(crate::byte_span bytes) {
        for (const crate::u8 b : bytes) {
            symbol(b);
            if (b == escape_) symbol(1);
        }
        return *this;
    }
    rar29_ppm_stream& text(const std::string& s) {
        return text(crate::byte_span(reinterpret_cast<const crate::u8*>(s.data()), s.size()));
    }
    rar29_ppm_stream& match(unsigned distance, unsigned length) {
        const unsigned d = distance - 2;
        return symbols({escape_, 4, (d >> 16) & 0xFF, (d >> 8) & 0xFF, d & 0xFF, length - 32});
    }
    rar29_ppm_stream& run(unsigned length) { return symbols({escape_, 5, length - 4}); }
    // Escape code 0, 2 or 3 (a filter record follows as raw symbols), or any other code.
    rar29_ppm_stream& code(unsigned c) { return symbols({escape_, c}); }
    // Ends the block's range coding: the 4 top bytes of low.
    rar29_ppm_stream& end_block() {
        rc_.flush();
        out_.insert(out_.end(), rc_.out.begin(), rc_.out.end());
        rc_.out.clear();
        return *this;
    }
    // The bytes so far, ending the open block. A member's data usually ends with code(2).
    crate::byte_vector finish() {
        end_block();
        crate::byte_vector done;
        done.swap(out_);
        return done;
    }
    // The decoder's recovery model after a model failure (rar29-ppmd.md section 9): order 2
    // in 1 MiB, which a later block without reset continues.
    rar29_ppm_stream& recover() {
        if (!model_.allocate(1u << 20) || !model_.init(2)) throw std::runtime_error("rar29_ppm_stream: no model");
        return *this;
    }
    // Takes `escape` as the escape byte without a header, as the decoder does after a
    // failing reset header that sets it (rar29-ppmd.md section 3).
    rar29_ppm_stream& assume_escape(unsigned escape) {
        escape_ = escape;
        return *this;
    }
    // The end marker: an escape out of the order-0 context, a model failure for RAR.
    rar29_ppm_stream& end_marker() {
        crate::ppmd7_test_encoder::encode(model_, rc_, -1);
        return *this;
    }
    // Raw bytes between blocks.
    rar29_ppm_stream& raw(crate::byte_span bytes) {
        out_.insert(out_.end(), bytes.begin(), bytes.end());
        return *this;
    }

private:
    crate::ppmd7_model model_;
    crate::carryless_range_encoder rc_;
    unsigned escape_ = 2;
    crate::byte_vector out_;
};

// A RAR 1.5-4.x archive of RAR 2.9 members (method 0x33, unpack version 29).
struct rar4_member {
    std::string name;
    crate::byte_vector packed;
    crate::u64 size = 0;
    crate::u32 crc = 0;
    bool solid = false;  // continues the previous member's stream (file flag 0x0010)
};

inline crate::byte_vector rar4_archive(const std::vector<rar4_member>& members, bool solid_archive) {
    using crate::u8;
    auto put = [](crate::byte_vector& v, crate::u64 x, int n) {
        for (int i = 0; i < n; ++i) v.push_back(static_cast<u8>(x >> (8 * i)));
    };
    auto block = [&](u8 type, unsigned flags, const crate::byte_vector& body) {
        crate::byte_vector head;
        put(head, type, 1);
        put(head, flags, 2);
        put(head, 7 + body.size(), 2);
        head.insert(head.end(), body.begin(), body.end());
        crate::byte_vector out;
        put(out, crate::eval_crc_32(crate::byte_span(head)) & 0xFFFF, 2);
        out.insert(out.end(), head.begin(), head.end());
        return out;
    };
    crate::byte_vector out{'R', 'a', 'r', '!', 0x1A, 0x07, 0x00};
    const auto main = block(0x73, solid_archive ? 0x0008 : 0, crate::byte_vector(6));
    out.insert(out.end(), main.begin(), main.end());
    for (const auto& m : members) {
        crate::byte_vector body;
        put(body, m.packed.size(), 4);
        put(body, m.size, 4);
        put(body, 3, 1);  // Unix
        put(body, m.crc, 4);
        put(body, 0x5A210000, 4);
        put(body, 29, 1);
        put(body, 0x33, 1);
        put(body, m.name.size(), 2);
        put(body, 0x81A4, 4);
        body.insert(body.end(), m.name.begin(), m.name.end());
        // Flag 0x0080: a 4 MiB window.
        const auto head = block(0x74, 0x8000 | 0x0080 | (m.solid ? 0x0010 : 0), body);
        out.insert(out.end(), head.begin(), head.end());
        out.insert(out.end(), m.packed.begin(), m.packed.end());
    }
    const auto end = block(0x7B, 0x4000, {});
    out.insert(out.end(), end.begin(), end.end());
    return out;
}

}  // namespace test
