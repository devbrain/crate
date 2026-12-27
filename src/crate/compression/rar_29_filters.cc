// RAR 3.x filters, written from the RAR clean-room specification rar29-filters.md (section
// numbers below are that document's) and common.md.

#include <crate/compression/rar_29_filters.hh>
#include <crate/core/crc.hh>

#include <algorithm>
#include <cstdlib>
#include <string>

namespace crate::rar29 {

namespace {

// §3: the standard programs by length and CRC-32.
struct known_program {
    u32 size;
    u32 crc;
    filter_kind kind;
};

constexpr std::array<known_program, 6> known_programs{{
    {53, 0xAD576887, filter_kind::e8},
    {57, 0x3CD7E57E, filter_kind::e8e9},
    {120, 0x3769893F, filter_kind::itanium},
    {29, 0x0E06077D, filter_kind::delta},
    {149, 0x1C2C5DC8, filter_kind::rgb},
    {216, 0xBC85E701, filter_kind::audio},
}};

error corrupt(const std::string& what) { return error{error_code::CorruptData, "RAR 3.x filter record: " + what}; }

// The numbers of a record body (§2.2), read most significant bit first. A field past the
// end of the body fails.
class body_reader {
public:
    explicit body_reader(std::span<const u8> body) : body_(body) {}

    bool bits(unsigned n, u32& value) {
        if (n > 32 || bit_ + n > 8 * body_.size()) return false;
        u32 v = 0;
        for (unsigned i = 0; i < n; ++i, ++bit_) {
            v = (v << 1) | ((body_[bit_ / 8] >> (7 - bit_ % 8)) & 1u);
        }
        value = v;
        return true;
    }

    bool number(u32& value) {
        u32 tag = 0;
        if (!bits(2, tag)) return false;
        switch (tag) {
            case 0: return bits(4, value);
            case 1: {
                u32 v = 0;
                if (!bits(8, v)) return false;
                if (v >= 16) {
                    value = v;
                    return true;
                }
                // Four zero bits were the top of those eight; the eight bits after them count
                // down from 0xFFFFFFFF.
                bit_ -= 4;
                u32 w = 0;
                if (!bits(8, w)) return false;
                value = 0xFFFFFF00u + w;
                return true;
            }
            case 2: return bits(16, value);
            default: return bits(32, value);
        }
    }

    [[nodiscard]] size_t remaining() const { return 8 * body_.size() - bit_; }

private:
    std::span<const u8> body_;
    size_t bit_ = 0;
};

// §4.1: the operands of E8 (and E9) opcodes, from relative to absolute addresses.
void run_e8(std::span<u8> data, u32 offset, bool jumps) {
    const size_t size = data.size();
    if (size < 4) return;
    for (size_t p = 0; p + 4 < size;) {
        const u8 opcode = data[p];
        if (opcode != 0xE8 && !(jumps && opcode == 0xE9)) {
            ++p;
            continue;
        }
        const u32 raw = u32{data[p + 1]} | u32{data[p + 2]} << 8 | u32{data[p + 3]} << 16 | u32{data[p + 4]} << 24;
        const i64 operand = static_cast<i32>(raw);
        const i64 c = static_cast<i64>(static_cast<u32>(p + 1) + offset);
        i64 changed = operand;
        if (operand < 0 && operand >= -c) {
            changed = operand + 0x1000000;
        } else if (operand >= 0 && operand < 0x1000000) {
            changed = operand - c;
        }
        if (changed != operand) {
            const auto out = static_cast<u32>(changed);
            data[p + 1] = static_cast<u8>(out);
            data[p + 2] = static_cast<u8>(out >> 8);
            data[p + 3] = static_cast<u8>(out >> 16);
            data[p + 4] = static_cast<u8>(out >> 24);
        }
        p += 5;
    }
}

// A field of `width` bits of a bundle, bit 0 being the low bit of its first byte (§4.2).
u32 bundle_field(const u8* bundle, unsigned at, unsigned width) {
    u32 value = 0;
    for (unsigned i = 0; i < width; ++i) {
        const unsigned bit = at + i;
        value |= u32{(bundle[bit / 8] >> (bit % 8)) & 1u} << i;
    }
    return value;
}

void set_bundle_field(u8* bundle, unsigned at, unsigned width, u32 value) {
    for (unsigned i = 0; i < width; ++i) {
        const unsigned bit = at + i;
        const auto mask = static_cast<u8>(1u << (bit % 8));
        if ((value >> i) & 1u) {
            bundle[bit / 8] = static_cast<u8>(bundle[bit / 8] | mask);
        } else {
            bundle[bit / 8] = static_cast<u8>(bundle[bit / 8] & ~mask);
        }
    }
}

// §4.2: the 20-bit addresses of Itanium branch slots.
void run_itanium(std::span<u8> data, u32 offset) {
    const size_t size = data.size();
    if (size < 21) return;
    static constexpr std::array<u8, 16> slot_masks{4, 4, 6, 6, 0, 0, 7, 7, 4, 4, 0, 0, 4, 4, 0, 0};
    for (size_t p = 0; p + 21 < size; p += 16) {
        u8* bundle = data.data() + p;
        const unsigned kind = bundle[0] & 0x1Fu;
        if (kind < 16) continue;
        const unsigned mask = slot_masks[kind - 16];
        const u32 index = offset / 16 + static_cast<u32>(p / 16);
        for (unsigned slot = 0; slot < 3; ++slot) {
            if (!((mask >> slot) & 1u)) continue;
            const unsigned base = 5 + 41 * slot;
            if (bundle_field(bundle, base + 37, 4) != 5) continue;
            const u32 address = bundle_field(bundle, base + 13, 20);
            set_bundle_field(bundle, base + 13, 20, (address - index) & 0xFFFFFu);
        }
    }
}

// §4.3: each channel is a running difference, the channels one after another.
void run_delta(std::span<const u8> block, std::span<u8> result, u32 channels) {
    const size_t size = block.size();
    size_t next = 0;
    for (size_t c = 0; c < channels; ++c) {
        u8 value = 0;
        for (size_t i = c; i < size; i += channels) {
            value = static_cast<u8>(value - block[next++]);
            result[i] = value;
        }
    }
}

// §4.4: pixels predicted from the left, above and above-left bytes, then green added back
// to red and blue.
void run_rgb(std::span<const u8> block, std::span<u8> result, u32 stride, u32 red) {
    const size_t size = block.size();
    size_t next = 0;
    for (size_t c = 0; c < 3; ++c) {
        int left = 0;
        for (size_t i = c; i < size; i += 3) {
            int prediction = left;
            if (i >= stride) {
                const int above = result[i - stride + 3];
                const int corner = result[i - stride];
                const int estimate = left + above - corner;
                const int pa = std::abs(estimate - left);
                const int pb = std::abs(estimate - above);
                const int pc = std::abs(estimate - corner);
                if (pa <= pb && pa <= pc) {
                    prediction = left;
                } else if (pb <= pc) {
                    prediction = above;
                } else {
                    prediction = corner;
                }
            }
            const auto value = static_cast<u8>(prediction - block[next++]);
            result[i] = value;
            left = value;
        }
    }
    for (size_t i = red; i + 2 < size; i += 3) {
        result[i] = static_cast<u8>(result[i] + result[i + 1]);
        result[i + 2] = static_cast<u8>(result[i + 2] + result[i + 1]);
    }
}

// §4.5: each channel predicted from its last samples with weights that adapt every 32.
void run_audio(std::span<const u8> block, std::span<u8> result, u32 channels) {
    const size_t size = block.size();
    size_t next = 0;
    for (size_t c = 0; c < channels; ++c) {
        int previous = 0;
        int delta = 0;
        int d1 = 0;
        int d2 = 0;
        int d3 = 0;
        int k1 = 0;
        int k2 = 0;
        int k3 = 0;
        std::array<u32, 7> sums{};
        u32 count = 0;
        for (size_t i = c; i < size; i += channels) {
            d3 = d2;
            d2 = delta - d1;
            d1 = delta;
            const int estimate = (8 * previous + k1 * d1 + k2 * d2 + k3 * d3) >> 3;
            const u8 x = block[next++];
            const auto y = static_cast<u8>(estimate - x);
            result[i] = y;
            delta = static_cast<i8>(static_cast<u8>(y - previous));
            previous = y;

            const int d = 8 * static_cast<i8>(x);
            sums[0] += static_cast<u32>(std::abs(d));
            sums[1] += static_cast<u32>(std::abs(d - d1));
            sums[2] += static_cast<u32>(std::abs(d + d1));
            sums[3] += static_cast<u32>(std::abs(d - d2));
            sums[4] += static_cast<u32>(std::abs(d + d2));
            sums[5] += static_cast<u32>(std::abs(d - d3));
            sums[6] += static_cast<u32>(std::abs(d + d3));
            if (count % 32 == 0) {
                size_t best = 0;
                for (size_t j = 1; j < sums.size(); ++j) {
                    if (sums[j] < sums[best]) best = j;
                }
                sums.fill(0);
                switch (best) {
                    case 1: if (k1 >= -16) --k1; break;
                    case 2: if (k1 < 16) ++k1; break;
                    case 3: if (k2 >= -16) --k2; break;
                    case 4: if (k2 < 16) ++k2; break;
                    case 5: if (k3 >= -16) --k3; break;
                    case 6: if (k3 < 16) ++k3; break;
                    default: break;
                }
            }
            ++count;
        }
    }
}

// §4: whether a filter leaves its block as it is, for parameters it refuses.
bool refuses(filter_kind kind, const filter_registers& registers, size_t size) {
    switch (kind) {
        case filter_kind::e8:
        case filter_kind::e8e9: return size < 4;
        case filter_kind::itanium: return size < 21;
        case filter_kind::delta: return size > 0x20000 || registers[0] == 0 || registers[0] > 1024;
        case filter_kind::rgb:
            return size < 3 || size > 0x20000 || registers[1] > 2 || registers[0] < 3 || registers[0] > size + 3;
        case filter_kind::audio: return size > 0x20000 || registers[0] == 0 || registers[0] > 128;
        case filter_kind::unknown: break;
    }
    return true;
}

} // namespace

filter_kind identify_program(std::span<const u8> program) {
    if (program.empty()) return filter_kind::unknown;
    u8 check = 0;
    for (size_t i = 1; i < program.size(); ++i) check = static_cast<u8>(check ^ program[i]);
    if (check != program[0]) return filter_kind::unknown;
    const u32 crc = eval_crc_32(program);
    for (const auto& known : known_programs) {
        if (known.size == program.size() && known.crc == crc) return known.kind;
    }
    return filter_kind::unknown;
}

void run_filter(filter_kind kind, const filter_registers& registers, u32 offset, std::span<const u8> block,
                std::span<u8> result) {
    const bool in_place = block.data() == result.data();
    if (refuses(kind, registers, block.size())) {
        if (!in_place) std::copy(block.begin(), block.end(), result.begin());
        return;
    }
    switch (kind) {
        case filter_kind::e8:
        case filter_kind::e8e9:
        case filter_kind::itanium:
            if (!in_place) std::copy(block.begin(), block.end(), result.begin());
            if (kind == filter_kind::itanium) {
                run_itanium(result, offset);
            } else {
                run_e8(result, offset, kind == filter_kind::e8e9);
            }
            return;
        case filter_kind::delta: run_delta(block, result, registers[0]); return;
        case filter_kind::rgb: run_rgb(block, result, registers[0], registers[1]); return;
        case filter_kind::audio: run_audio(block, result, registers[0]); return;
        case filter_kind::unknown: return;
    }
}

std::optional<error> refusal(filter_kind kind, const filter_registers& registers, u32 length) {
    if (kind == filter_kind::unknown) {
        return error{error_code::UnsupportedCompression, "RAR 3.x filter program not supported"};
    }
    // §5.5, checked before anything is allocated for the block.
    if (length >= filter_stream::block_limit) {
        return corrupt("block of " + std::to_string(length) + " bytes, the limit is 262143");
    }
    if (registers[4] != length) return corrupt("register R4 differs from the block length");
    // §4.4: a row distance that would read result bytes not produced yet.
    if (kind == filter_kind::rgb && !refuses(kind, registers, length)) {
        const u32 stride = registers[0];
        if (stride < length && (stride < 6 || stride % 3 != 0)) {
            return corrupt("RGB row distance " + std::to_string(stride) + " is below 6 or not a multiple of 3");
        }
    }
    return std::nullopt;
}

void filter_stream::start_stream() {
    definitions_.clear();
    last_used_ = 0;
}

void filter_stream::start_member(u64 position) {
    member_start_ = position;
    records_ = 0;
    waiting_.clear();
    head_ = 0;
    starts_.clear();
    applied_end_ = position;
    next_settle_ = ~u64{0};
    applied_.clear();
    applied_head_ = 0;
    result_ = {};
    has_result_ = false;
}

filter_stream::record_outcome filter_stream::add_record(u8 flags, std::span<const u8> body, u64 position) {
    record_outcome outcome;
    const u64 record = records_++;
    body_reader reader(body);
    const auto past_body = [&] {
        outcome.stop = corrupt("a field runs past the end of the record");
        return outcome;
    };

    // §2.3: the definition number, then the block start and length, then the registers.
    bool reset = false;
    size_t number = last_used_;
    if (flags & 0x80) {
        u32 k = 0;
        if (!reader.number(k)) return past_body();
        reset = k == 0;
        number = reset ? 0 : size_t{k} - 1;
    }
    const size_t defined = reset ? 0 : definitions_.size();
    if (number > defined) {
        outcome.stop = corrupt("definition number " + std::to_string(number) + " above the " +
                               std::to_string(defined) + " definitions");
        return outcome;
    }
    const bool creates = number == defined;
    if (creates && number >= max_definitions) {
        outcome.stop = error{error_code::AllocationLimitExceeded, "RAR 3.x filters: more than 8193 definitions"};
        return outcome;
    }

    u32 start_offset = 0;
    if (!reader.number(start_offset)) return past_body();
    // The block starts after the record, without wrapping.
    const u64 start = position + start_offset + ((flags & 0x40) ? 258 : 0);

    const bool has_length = (flags & 0x20) != 0;
    u32 length = 0;
    if (has_length) {
        if (!reader.number(length)) return past_body();
    } else if (!creates) {
        length = definitions_[number].length;
    }

    filter_registers registers{};
    registers[4] = length;
    if (flags & 0x10) {
        u32 mask = 0;
        if (!reader.bits(7, mask)) return past_body();
        for (unsigned i = 0; i < registers.size(); ++i) {
            if (((mask >> i) & 1u) && !reader.number(registers[i])) return past_body();
        }
    }

    filter_kind kind = filter_kind::unknown;
    if (creates) {
        u32 program_size = 0;
        if (!reader.number(program_size)) return past_body();
        if (program_size == 0 || program_size > 0xFFFF) {
            outcome.stop = corrupt("program length " + std::to_string(program_size));
            return outcome;
        }
        if (reader.remaining() < 8 * size_t{program_size}) return past_body();
        program_.resize(program_size);
        for (auto& b : program_) {
            u32 v = 0;
            if (!reader.bits(8, v)) return past_body();
            b = static_cast<u8>(v);
        }
        kind = identify_program(program_);
    } else {
        kind = definitions_[number].kind;
    }
    // User data (flag 0x08) is not read: no standard filter uses it.

    const auto refused = refusal(kind, registers, length);
    // §2.4: the waiting filters, counted after the discard of a definition number 0.
    if (!refused) {
        size_t count = waiting();
        if (reset) {
            count = 0;
            for (size_t i = head_; i < waiting_.size(); ++i) {
                if (waiting_[i].end() <= position) ++count;
            }
        }
        if (count >= max_waiting) {
            outcome.stop = error{error_code::AllocationLimitExceeded, "RAR 3.x filters: more than 8193 waiting"};
            return outcome;
        }
    }

    // The record is complete: its effect on the definitions (§2.3, §6).
    if (reset) {
        definitions_.clear();
        discard_incomplete(position);
    }
    if (creates) {
        definitions_.push_back({kind, length});
    } else if (has_length) {
        definitions_[number].length = length;
    }
    last_used_ = number;

    if (refused) {
        outcome.refused = refused;
        return outcome;
    }
    waiting_.push_back({start, length, kind, record, registers});
    // An empty block replaces no byte, so it never holds the output back.
    if (length != 0) starts_.insert(start);
    update_next_settle();
    return outcome;
}

// §5.4: a definition number 0 drops the member's filters whose blocks are not complete.
void filter_stream::discard_incomplete(u64 position) {
    size_t kept = head_;
    for (size_t i = head_; i < waiting_.size(); ++i) {
        if (waiting_[i].end() <= position) {
            waiting_[kept++] = waiting_[i];
        } else {
            forget_start(waiting_[i]);
        }
    }
    waiting_.resize(kept);
    update_next_settle();
}

void filter_stream::update_next_settle() {
    next_settle_ = head_ < waiting_.size() ? waiting_[head_].end() : ~u64{0};
}

void filter_stream::forget_start(const waiting_filter& f) {
    if (f.length != 0) starts_.erase(starts_.find(f.start));
}

void filter_stream::pop_waiting() {
    forget_start(waiting_[head_]);
    ++head_;
    if (head_ == waiting_.size()) {
        waiting_.clear();
        head_ = 0;
    } else if (head_ >= 4096 && head_ * 2 >= waiting_.size()) {
        waiting_.erase(waiting_.begin(), waiting_.begin() + static_cast<std::ptrdiff_t>(head_));
        head_ = 0;
    }
}

// The waiting filters from `first` to `last` (a chain: one block) apply.
void filter_stream::apply(size_t first, size_t last) {
    const auto& lead = waiting_[first];
    applied_end_ = lead.end();
    // An empty block has nothing to replace.
    if (lead.length == 0) return;
    const auto offset = static_cast<u32>(lead.start - member_start_);
    for (size_t i = first; i <= last; ++i) {
        const auto& f = waiting_[i];
        applied_.push_back({f.start, f.length, offset, f.kind, i != first, f.registers});
    }
}

void filter_stream::settle(u64 position) {
    while (head_ < waiting_.size() && waiting_[head_].end() <= position) {
        const auto& lead = waiting_[head_];
        if (lead.start < applied_end_) {
            // §5.1: it starts inside a block that applied, or before it.
            pop_waiting();
            continue;
        }
        // §5.1: the records read directly after it with the same block apply to its result.
        size_t last = head_;
        while (last + 1 < waiting_.size() && waiting_[last + 1].record == waiting_[last].record + 1 &&
               waiting_[last + 1].start == lead.start && waiting_[last + 1].length == lead.length) {
            ++last;
        }
        apply(head_, last);
        for (size_t n = last - head_ + 1; n > 0; --n) pop_waiting();
    }
    update_next_settle();
}

u64 filter_stream::hold(u64 position) const {
    // Only a filter that starts at or after the last applied block may still apply.
    const auto it = starts_.lower_bound(applied_end_);
    if (it == starts_.end()) return position;
    return std::min(position, *it);
}

bool filter_stream::finish_member(u64 member_end, u64 position) {
    settle(position);
    // §5.2: a block that starts before the end of the output must be complete; one that
    // starts at or after it has no effect, and the filters after it settle without it.
    for (size_t i = head_; i < waiting_.size(); ++i) {
        if (waiting_[i].end() > position && waiting_[i].start < member_end) return false;
    }
    size_t kept = head_;
    for (size_t i = head_; i < waiting_.size(); ++i) {
        if (waiting_[i].end() <= position) {
            waiting_[kept++] = waiting_[i];
        } else {
            forget_start(waiting_[i]);
        }
    }
    waiting_.resize(kept);
    settle(position);
    return true;
}

std::span<u8> filter_stream::block_buffer() {
    const auto& f = first_applied();
    if (buffer_a_.size() < f.length) buffer_a_.resize(f.length);
    return std::span<u8>(buffer_a_).first(f.length);
}

void filter_stream::run_first() {
    const auto& lead = first_applied();
    const size_t size = lead.length;
    if (buffer_b_.size() < size) buffer_b_.resize(size);
    u8* current = buffer_a_.data();
    u8* spare = buffer_b_.data();
    for (size_t i = applied_head_; i < applied_.size() && (i == applied_head_ || applied_[i].chained); ++i) {
        const auto& f = applied_[i];
        const bool in_place = f.kind == filter_kind::e8 || f.kind == filter_kind::e8e9 ||
                              f.kind == filter_kind::itanium;
        if (in_place) {
            run_filter(f.kind, f.registers, f.offset, {current, size}, {current, size});
        } else {
            run_filter(f.kind, f.registers, f.offset, {current, size}, {spare, size});
            std::swap(current, spare);
        }
    }
    result_ = {current, size};
    has_result_ = true;
}

void filter_stream::drop_first() {
    ++applied_head_;
    while (applied_head_ < applied_.size() && applied_[applied_head_].chained) ++applied_head_;
    if (applied_head_ == applied_.size()) {
        applied_.clear();
        applied_head_ = 0;
    } else if (applied_head_ >= 4096 && applied_head_ * 2 >= applied_.size()) {
        applied_.erase(applied_.begin(), applied_.begin() + static_cast<std::ptrdiff_t>(applied_head_));
        applied_head_ = 0;
    }
    result_ = {};
    has_result_ = false;
}

} // namespace crate::rar29
