// RAR 2.9 decoding, written from the RAR clean-room specifications rar29-lz.md (section
// numbers below are that document's unless another is named), rar29-filters.md,
// rar29-ppmd.md and common.md.

#include <crate/compression/rar_29.hh>
#include <crate/compression/rar_common.hh>
#include <crate/core/archive_input.hh>
#include <crate/core/lz_window.hh>
#include <crate/core/decode_cursor.hh>

#include <algorithm>
#include <cstring>
#include <string>

namespace crate {

namespace {

constexpr u64 ring_mask = rar_29_decompressor::window_size - 1;

// While output waits for room, decoding goes on this far ahead of it.
constexpr u64 decode_ahead = u64{1} << 20;
// Without output waiting, decoding goes on in steps of at least this many bytes.
constexpr u64 decode_step = u64{1} << 16;
// Bytes held back by a filter waiting for its block may fill the window up to this point:
// beyond it, the window would overwrite them. One item adds at most 287 bytes.
constexpr u64 hold_limit = rar_29_decompressor::window_size - 4096;
// Pause between items once this many applied filters await output. A single
// item may complete a whole chain, which must stay together.
constexpr size_t max_applied = 8192;
// Bits that every LZ item fits in (§5: at most 64), so that it is decoded only when they
// are at hand, unless the input is final.
constexpr size_t item_bits = 80;

// Length slots (§5.1).
constexpr std::array<u8, 28> length_bits{0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2,
                                         2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5};

// Distance slots (§5.2).
constexpr unsigned distance_bits_of(unsigned slot) {
    if (slot < 4) return 0;
    if (slot < 34) return (slot - 2) / 2;
    return slot < 48 ? 16 : 18;
}

template <size_t N, class Bits>
constexpr std::array<u32, N> bases_of(Bits bits_of) {
    std::array<u32, N> bases{};
    for (size_t i = 1; i < N; ++i) bases[i] = bases[i - 1] + (u32{1} << bits_of(i - 1));
    return bases;
}

constexpr auto length_base = bases_of<28>([](size_t k) { return length_bits[k]; });
constexpr auto distance_base = bases_of<60>([](size_t d) { return distance_bits_of(static_cast<unsigned>(d)); });
constexpr std::array<u8, 60> distance_bits = [] {
    std::array<u8, 60> bits{};
    for (unsigned d = 0; d < 60; ++d) bits[d] = static_cast<u8>(distance_bits_of(d));
    return bits;
}();

static_assert(length_base[27] == 224 && length_base[12] == 16);
static_assert(distance_base[59] == 3932160 && distance_base[34] == 131072 && distance_base[20] == 1024);

// Short matches (§6.5).
constexpr std::array<u32, 8> short_base{0, 4, 8, 16, 32, 64, 128, 192};
constexpr std::array<u8, 8> short_bits{2, 2, 3, 4, 5, 6, 6, 6};

inline u64 load_big_endian(const byte* p) {
    return u64{p[0]} << 56 | u64{p[1]} << 48 | u64{p[2]} << 40 | u64{p[3]} << 32 | u64{p[4]} << 24 |
           u64{p[5]} << 16 | u64{p[6]} << 8 | u64{p[7]};
}

error ran_out_error() { return error{error_code::InputBufferUnderflow, "RAR 2.9 data ends early"}; }
error ppm_ran_out_error() { return error{error_code::InputBufferUnderflow, "RAR 2.9 PPM data ends early"}; }
error undefined_code() { return rar_codes::undefined_code(rar_codes::v29_lists::codec); }

} // namespace

void rar_29_decompressor::bit_feed::fill(const byte*& in, const byte* end) {
    if (count > 56) return;
    if (held == held_end && end - in >= 8) {
        // Eight bytes at once. The bits of those not counted stay in the register, below
        // `count`, and are the same bits the next fill puts there.
        reg |= load_big_endian(in) >> count;
        const unsigned whole = (63 - count) / 8;
        in += whole;
        count += 8 * whole;
        return;
    }
    while (count <= 56) {
        u8 next = 0;
        if (held != held_end) {
            next = *held++;
        } else if (in != end) {
            next = *in++;
        } else {
            return;
        }
        reg |= u64{next} << (56 - count);
        count += 8;
    }
}

rar_29_decompressor::rar_29_decompressor() : rar_29_decompressor(false) {}

rar_29_decompressor::rar_29_decompressor(bool solid)
    : ring_(std::make_unique_for_overwrite<u8[]>(window_size)), solid_(solid) {
    held_.reserve(1024);
    start_stream();
    start_member();
}

rar_29_decompressor::~rar_29_decompressor() = default;

void rar_29_decompressor::reset() {
    start_stream();
    solid_ = false;
    started_ = false;
    refused_ = false;
    next_dictionary_ = 0;
    member_size_ = 0;
    start_member();
    clear_expected_output_size();
}

// The initial state (§9.3).
void rar_29_decompressor::start_stream() {
    pos_ = 0;
    recent_.fill(0);
    last_length_ = 0;
    low_count_ = 0;
    low_value_ = 0;
    codes_.main.clear();
    codes_.distance.clear();
    codes_.low_bits.clear();
    codes_.repeat_length.clear();
    lengths_.forget_previous();
    ppm_.start_stream();
    filters_.start_stream();
    phase_ = phase::header;
    group_dictionary_ = 0;
}

// What every member starts afresh (§9.2): its own bits, its own filters, block offsets
// from its own start.
void rar_29_decompressor::start_member() {
    member_start_ = pos_;
    flushed_ = pos_;
    window_ = allowed_window();
    bits_ = {};
    held_.clear();
    failure_.reset();
    quiet_ = false;
    ended_ = false;
    in_header_ = false;
    header_lz_ = false;
    in_record_ = false;
    record_step_ = 0;
    record_.clear();
    ppm_.start_member();
    filters_.start_member(pos_);
}

void rar_29_decompressor::set_expected_output_size(size_t size) {
    bounded_decompressor::set_expected_output_size(size);
    refused_ = !detail::check_member_size(size);
    if (refused_) return;
    if (!solid_ || !started_) start_stream();
    started_ = true;
    // §6.7: the largest dictionary declared in the group so far.
    const size_t declared = next_dictionary_ ? next_dictionary_ : window_size;
    group_dictionary_ = std::max(group_dictionary_, declared);
    member_size_ = size;
    start_member();
}

// W = max(S, 256 KiB), never more than the window (common.md §7).
u64 rar_29_decompressor::allowed_window() const {
    return std::clamp<u64>(group_dictionary_, min_window, window_size);
}

u64 rar_29_decompressor::next_event(u64 limit) const {
    if (filters_.applied_count() >= max_applied) return pos_;
    return std::min({limit, filters_.next_settle(), member_end() + past_size_limit + 1});
}

void rar_29_decompressor::defer(error e) {
    if (failure_ || output_complete()) return;
    failure_ = std::move(e);
    quiet_ = true;
}

void rar_29_decompressor::stop(error e) {
    if (failure_ || output_complete()) return;
    failure_ = std::move(e);
}

// §11.1: how the member ends decides its error; §9.1: phase_ says how the next solid member
// starts.
void rar_29_decompressor::end_member(ending how) {
    ended_ = true;
    in_header_ = false;
    header_lz_ = false;
    in_record_ = false;
    // After a PPM block's end or failure the next member starts with a block header.
    if (phase_ == phase::ppm) phase_ = phase::header;
    if (!failure_ && !output_complete()) {
        switch (how) {
            case ending::end_code:
                failure_ = error{error_code::CorruptData, "RAR 2.9 data ends before the member's size"};
                break;
            case ending::ran_out: failure_ = ran_out_error(); break;
            case ending::ran_out_ppm: failure_ = ppm_ran_out_error(); break;
            case ending::stopped: break;
        }
    }
    if (!failure_ && !filters_.finish_member(member_end(), pos_)) {
        failure_ = error{error_code::CorruptData, "RAR 3.x filter block not complete at the end of the member's data"};
    }
    if (failure_) quiet_ = true;
}

bool rar_29_decompressor::check_position(u64 limit, pause& why) {
    if (pos_ >= filters_.next_settle()) filters_.settle(pos_);
    if (pos_ > member_end() + past_size_limit) {
        // §11.1: an error even after the output is complete.
        if (!failure_) failure_ = error{error_code::CorruptData, "RAR 2.9 data runs past the member's size"};
        end_member(ending::stopped);
        why = pause::ended;
        return false;
    }
    if (pos_ >= limit || filters_.applied_count() >= max_applied) {
        why = pause::limit;
        return false;
    }
    return true;
}

void rar_29_decompressor::hold_input(detail::decode_cursor& io) {
    // The kept bytes not yet taken move to the front of their storage, the input after them.
    const size_t kept = static_cast<size_t>(bits_.held_end - bits_.held);
    if (kept && bits_.held != held_.data()) std::memmove(held_.data(), bits_.held, kept);
    held_.resize(kept);
    held_.insert(held_.end(), io.in, io.in_end);
    io.in = io.in_end;
    bits_.held = held_.data();
    bits_.held_end = held_.data() + held_.size();
}

void rar_29_decompressor::return_bytes() {
    std::array<u8, 8> bytes{};
    const size_t n = bits_.count / 8;
    for (size_t i = 0; i < n; ++i) bytes[i] = static_cast<u8>(bits_.reg >> (56 - 8 * i));
    // The kept bytes not yet taken stay; the register's bytes go in front of them.
    size_t offset = bits_.held ? static_cast<size_t>(bits_.held - held_.data()) : held_.size();
    if (offset < n) {
        held_.insert(held_.begin() + static_cast<std::ptrdiff_t>(offset), n - offset, u8{0});
        offset = n;
    }
    std::copy_n(bytes.begin(), n, held_.begin() + static_cast<std::ptrdiff_t>(offset - n));
    bits_.reg = 0;
    bits_.count = 0;
    bits_.held = held_.data() + (offset - n);
    bits_.held_end = held_.data() + held_.size();
}

result_t<stream_result> rar_29_decompressor::decompress_some(byte_span input, mutable_byte_span output,
                                                             bool input_finished) {
    const auto bounded = bounded_output(output);
    if (!bounded) return make_unexpected(bounded.error());
    if (refused_) {
        auto status = detail::check_member_size(expected_output_size());
        return make_unexpected(status.error());
    }
    if (ended_ && failure_) return make_unexpected(*failure_);
    detail::decode_cursor io(input, *bounded);
    bits_.final = input_finished;
    for (;;) {
        flush(io);
        if (ended_) {
            if (failure_) return make_unexpected(*failure_);
            if (flushed_ < member_end()) return finish_call(io, decode_status::needs_more_output);
            // The rest of the member's packed data has no meaning (§7).
            io.in = io.in_end;
            return finish_call(io, input_finished ? decode_status::done : decode_status::needs_more_input);
        }
        u64 limit = 0;
        if (output_waits()) {
            if (pos_ - flushed_ >= decode_ahead || filters_.applied_count() >= max_applied) {
                return finish_call(io, decode_status::needs_more_output);
            }
            limit = flushed_ + decode_ahead;
        } else {
            // What is not out yet waits for a filter's block (rar29-filters.md §5.1).
            if (pos_ - flushed_ > hold_limit) {
                stop(error{error_code::AllocationLimitExceeded,
                           "RAR 3.x filters hold back more output than the 4 MiB window holds"});
                end_member(ending::stopped);
                continue;
            }
            const auto room = static_cast<u64>(io.out_end - io.out);
            // At the exact limit a reset record can release the waiting blocks.
            limit = std::min(flushed_ + hold_limit + 1, pos_ + std::max(room, decode_step));
        }
        if (decode(io, limit) == pause::input) {
            flush(io);
            return finish_call(io, decode_status::needs_more_input);
        }
    }
}

result_t<stream_result> rar_29_decompressor::finish_call(detail::decode_cursor& io, decode_status status) {
    const size_t written = io.bytes_written();
    advance_output(written);
    note_output(written, member_size_);
    return stream_result{io.bytes_read(), written, status};
}

rar_29_decompressor::pause rar_29_decompressor::decode(detail::decode_cursor& io, u64 limit) {
    for (;;) {
        pause why = pause::next;
        switch (phase_) {
            case phase::header: why = decode_header(io); break;
            case phase::lz: why = decode_lz(io, limit); break;
            case phase::ppm: why = decode_ppm(io, limit); break;
        }
        if (why != pause::next) return why;
    }
}

// §3, §4: a block header.
rar_29_decompressor::pause rar_29_decompressor::decode_header(detail::decode_cursor& io) {
    if (!in_header_) {
        bits_.align();
        in_header_ = true;
        header_lz_ = false;
    }
    if (!header_lz_) {
        u32 selector = 0;
        if (!bits_.peek(io.in, io.in_end, 2, selector)) {
            hold_input(io);
            return pause::input;
        }
        // At a byte boundary the data holds no bit or a whole byte.
        if (bits_.available(io.in, io.in_end) == 0) {
            end_member(ending::ran_out);
            return pause::ended;
        }
        if (selector & 2) {
            // §8.1: a PPM block header, read by the PPM layer from whole bytes.
            return_bytes();
            auto& source = ppm_source_;
            source.set(bits_.held, bits_.held_end, io.in, io.in_end);
            const auto status = ppm_.read_header(source, bits_.final);
            bits_.held = source.first_position();
            io.in = source.second_position();
            switch (status) {
                case rar29_ppm::header_status::ok:
                    phase_ = phase::ppm;
                    in_header_ = false;
                    return pause::next;
                case rar29_ppm::header_status::need_input: hold_input(io); return pause::input;
                case rar29_ppm::header_status::ran_out: end_member(ending::ran_out_ppm); return pause::ended;
                case rar29_ppm::header_status::order_invalid:
                    stop(error{error_code::CorruptData, "RAR 2.9 PPM block header: order code 0"});
                    break;
                case rar29_ppm::header_status::no_model:
                    stop(error{error_code::CorruptData,
                               "RAR 2.9 PPM block header: no reset, and the decoder holds no model"});
                    break;
                case rar29_ppm::header_status::no_memory:
                    stop(error{error_code::AllocationLimitExceeded, "RAR 2.9 PPM model memory cannot be allocated"});
                    break;
            }
            end_member(ending::stopped);
            return pause::ended;
        }
        // §3: an LZ block. A keep flag of 0 zeroes the previous lengths at once.
        bits_.discard(2);
        if ((selector & 1) == 0) lengths_.forget_previous();
        lengths_.begin(rar_codes::v29::list_size);
        header_lz_ = true;
    }
    const auto complete = lengths_.read(bits_, io.in, io.in_end);
    // §4.2: a list completed, or failed, from bits past the end has run out of data.
    if (bits_.padding) {
        end_member(ending::ran_out);
        return pause::ended;
    }
    if (!complete) {
        stop(complete.error());
        end_member(ending::stopped);
        return pause::ended;
    }
    if (!*complete) {
        hold_input(io);
        return pause::input;
    }
    auto built = rar_codes::build(codes_, lengths_.lengths());
    if (!built) {
        stop(built.error());
        end_member(ending::stopped);
        return pause::ended;
    }
    lengths_.keep();
    // §3: an LZ block header resets the low-bits state.
    low_count_ = 0;
    low_value_ = 0;
    phase_ = phase::lz;
    in_header_ = false;
    header_lz_ = false;
    return pause::next;
}

// §5, §6, §7: the items of an LZ block. Each item is decoded from its symbol to its last
// field before it changes anything, so that one cut short by the end of the data has no
// effect.
rar_29_decompressor::pause rar_29_decompressor::decode_lz(detail::decode_cursor& io, u64 limit) {
    if (in_record_) {
        const pause why = decode_record(io);
        if (why != pause::next) return why;
    }
    bit_feed bits = bits_;
    const byte* in = io.in;
    const byte* const end = io.in_end;
    u8* const ring = ring_.get();
    u64 pos = pos_;
    const auto sync = [&] {
        bits_ = bits;
        io.in = in;
        pos_ = pos;
    };
    const auto reload = [&] {
        bits = bits_;
        in = io.in;
        pos = pos_;
    };
    // A failure inside the block: decoding stops there; the next solid member continues
    // without a header (§9.1).
    const auto ran_out = [&] {
        sync();
        end_member(ending::ran_out);
        return pause::ended;
    };
    const auto fail = [&](error e) {
        // An item that has used bits past the end of the data ran out first.
        if (bits.padding) return ran_out();
        sync();
        stop(std::move(e));
        end_member(ending::stopped);
        return pause::ended;
    };
    u64 event = next_event(limit);
    for (;;) {
        if (pos >= event) {
            sync();
            pause why = pause::limit;
            if (!check_position(limit, why)) return why;
            event = next_event(limit);
        }
        if (!bits.final && (bits.held != bits.held_end || end - in < 16) && bits.available(in, end) < item_bits) {
            sync();
            hold_input(io);
            return pause::input;
        }

        unsigned symbol = 0;
        if (codes_.main.decode(bits, in, end, symbol) != rar_codes::lookup::symbol) return fail(undefined_code());
        if (symbol < 256) {
            if (bits.padding) return ran_out();
            ring[pos++ & ring_mask] = static_cast<u8>(symbol);
            continue;
        }

        u32 distance = 0;
        u32 length = 0;
        u32 extra = 0;
        if (symbol >= 271) {
            // §6.1-6.3: a new length and a new distance.
            const unsigned slot = symbol - 271;
            bits.read(in, end, length_bits[slot], extra);
            length = length_base[slot] + 3 + extra;
            unsigned d = 0;
            if (codes_.distance.decode(bits, in, end, d) != rar_codes::lookup::symbol) return fail(undefined_code());
            const unsigned width = distance_bits[d];
            unsigned count = low_count_;
            unsigned low = low_value_;
            if (width < 4) {
                bits.read(in, end, width, extra);
            } else {
                u32 high = 0;
                bits.read(in, end, width - 4, high);
                if (count > 0) {
                    --count;
                } else {
                    unsigned q = 0;
                    if (codes_.low_bits.decode(bits, in, end, q) != rar_codes::lookup::symbol) {
                        return fail(undefined_code());
                    }
                    if (q < 16) {
                        low = q;
                    } else {
                        count = 15;
                    }
                }
                extra = high * 16 + low;
            }
            if (bits.padding) return ran_out();
            distance = distance_base[d] + 1 + extra;
            if (distance >= 0x2000) ++length;
            if (distance >= 0x40000) ++length;
            low_count_ = count;
            low_value_ = low;
            rar_history::push_front(recent_, distance);
            last_length_ = length;
        } else if (symbol >= 263) {
            // §6.5: a short match.
            const unsigned j = symbol - 263;
            bits.read(in, end, short_bits[j], extra);
            if (bits.padding) return ran_out();
            distance = short_base[j] + 1 + extra;
            length = 2;
            rar_history::push_front(recent_, distance);
            last_length_ = length;
        } else if (symbol >= 259) {
            // §6.4: a recent distance with a new length.
            unsigned r = 0;
            if (codes_.repeat_length.decode(bits, in, end, r) != rar_codes::lookup::symbol) {
                return fail(undefined_code());
            }
            bits.read(in, end, length_bits[r], extra);
            if (bits.padding) return ran_out();
            const unsigned which = symbol - 259;
            distance = recent_[which];
            length = length_base[r] + 2 + extra;
            rar_history::move_to_front(recent_, which);
            last_length_ = length;
        } else if (symbol == 258) {
            // §6.6: the last match again; nothing before any match.
            if (bits.padding) return ran_out();
            if (last_length_ == 0) continue;
            distance = recent_[0];
            length = last_length_;
        } else if (symbol == 257) {
            // rar29-filters.md §2: a filter record.
            if (bits.padding) return ran_out();
            sync();
            in_record_ = true;
            record_step_ = 0;
            const pause why = decode_record(io);
            if (why != pause::next) return why;
            reload();
            event = next_event(limit);
            continue;
        } else {
            // §7: the end of the block.
            u32 flag = 0;
            bits.read(in, end, 1, flag);
            if (bits.padding) return ran_out();
            if (flag) {
                sync();
                phase_ = phase::header;
                return pause::next;
            }
            bits.read(in, end, 1, flag);
            if (bits.padding) return ran_out();
            sync();
            if (flag) phase_ = phase::header;
            end_member(ending::end_code);
            return pause::ended;
        }

        // A match may reach the bytes the stream has decoded, within the allowed window.
        if (u64{distance} - 1 < std::min(pos, window_)) {
            detail::copy_ring_match(ring, window_size, pos & ring_mask, distance, length, nullptr);
            pos += length;
        } else {
            sync();
            bad_match(distance, length);
            reload();
        }
    }
}

// rar29-filters.md §2.1: the record's bytes, each an 8-bit field, read as they arrive.
rar_29_decompressor::pause rar_29_decompressor::decode_record(detail::decode_cursor& io) {
    for (;;) {
        u32 value = 0;
        if (!bits_.read(io.in, io.in_end, 8, value)) {
            hold_input(io);
            return pause::input;
        }
        if (bits_.padding) {
            end_member(ending::ran_out);
            return pause::ended;
        }
        const auto b = static_cast<u8>(value);
        switch (record_step_) {
            case 0: {
                record_flags_ = b;
                record_.clear();
                const unsigned form = b & 7u;
                if (form == 6) {
                    record_step_ = 1;
                } else if (form == 7) {
                    record_step_ = 2;
                } else {
                    record_size_ = form + 1;
                    record_step_ = 4;
                }
                continue;
            }
            case 1:
                record_size_ = u32{b} + 7;
                record_step_ = 4;
                continue;
            case 2:
                record_size_ = u32{b} << 8;
                record_step_ = 3;
                continue;
            case 3:
                record_size_ |= b;
                if (record_size_ == 0) {
                    stop(error{error_code::CorruptData, "RAR 3.x filter record: body length 0"});
                    end_member(ending::stopped);
                    return pause::ended;
                }
                record_step_ = 4;
                continue;
            default:
                // The body's length is known now, and at most 65,535: one reservation holds
                // it, and the buffer keeps its room for the records after it.
                if (record_.empty()) record_.reserve(record_size_);
                record_.push_back(b);
                if (record_.size() < record_size_) continue;
                in_record_ = false;
                take_record(record_flags_, record_);
                return ended_ ? pause::ended : pause::next;
        }
    }
}

void rar_29_decompressor::take_record(u8 flags, std::span<const u8> body) {
    const auto outcome = filters_.add_record(flags, body, pos_);
    if (outcome.stop) {
        stop(*outcome.stop);
        end_member(ending::stopped);
        return;
    }
    if (outcome.refused) defer(*outcome.refused);
    // A block may be complete at its record already (an empty one).
    filters_.settle(pos_);
}

// §8: the symbols of a PPM block, decoded by the PPM layer (rar29-ppmd.md).
rar_29_decompressor::pause rar_29_decompressor::decode_ppm(detail::decode_cursor& io, u64 limit) {
    auto& source = ppm_source_;
    source.set(bits_.held, bits_.held_end, io.in, io.in_end);
    const auto sync = [&] {
        bits_.held = source.first_position();
        io.in = source.second_position();
    };
    const auto fail = [&](error e) {
        sync();
        stop(std::move(e));
        end_member(ending::stopped);
        return pause::ended;
    };
    u64 event = next_event(limit);
    for (;;) {
        if (pos_ >= event) {
            pause why = pause::limit;
            if (!check_position(limit, why)) {
                sync();
                return why;
            }
            event = next_event(limit);
        }
        const auto item = ppm_.next(source, bits_.final);
        switch (item.kind) {
            case rar29_ppm::item_kind::literal: put(item.value); continue;
            case rar29_ppm::item_kind::match: ppm_match(item.distance, item.length); continue;
            case rar29_ppm::item_kind::filter:
                sync();
                take_record(ppm_.filter_flags(), ppm_.filter_code());
                if (ended_) return pause::ended;
                event = next_event(limit);
                continue;
            case rar29_ppm::item_kind::block_end:
                // §8.3: the next header starts where the range decoder stopped reading.
                sync();
                phase_ = phase::header;
                return pause::next;
            case rar29_ppm::item_kind::member_end:
                sync();
                end_member(ending::end_code);
                return pause::ended;
            case rar29_ppm::item_kind::model_failed:
                return fail(error{error_code::CorruptData, "RAR 2.9 PPM data: the model cannot decode a symbol"});
            case rar29_ppm::item_kind::empty_filter:
                return fail(error{error_code::CorruptData, "RAR 3.x filter record: body length 0"});
            case rar29_ppm::item_kind::too_long:
                return fail(error{error_code::CorruptData, "RAR 2.9 PPM data: a symbol reads more input than it may"});
            case rar29_ppm::item_kind::ran_out:
                sync();
                end_member(ending::ran_out_ppm);
                return pause::ended;
            case rar29_ppm::item_kind::need_input:
                sync();
                hold_input(io);
                return pause::input;
        }
    }
}

// rar29-ppmd.md §6: PPM matches leave the LZ distances and last length alone.
void rar_29_decompressor::ppm_match(u32 distance, u32 length) {
    if (u64{distance} - 1 < std::min(pos_, window_)) {
        detail::copy_ring_match(ring_.get(), window_size, pos_ & ring_mask, distance, length, nullptr);
        pos_ += length;
        return;
    }
    bad_match(distance, length);
}

// §6.7, §11.3: the member fails, and decoding goes on with zero bytes for the match.
void rar_29_decompressor::bad_match(u32 distance, u32 length) {
    // Only the first failure counts, and none once the output is complete: the message is
    // made only then.
    if (!failure_ && !output_complete()) {
        std::string why;
        if (distance == 0) {
            why = "RAR 2.9 data: a match uses a recent distance that no match has set";
        } else if (distance > pos_) {
            why = "RAR 2.9 data: match distance " + std::to_string(distance) + " reaches before the first byte (" +
                  std::to_string(pos_) + " bytes decoded)";
        } else {
            why = "RAR 2.9 data: match distance " + std::to_string(distance) + " beyond the allowed window of " +
                  std::to_string(window_) + " bytes";
        }
        defer(error{error_code::InvalidMatchDistance, why});
    }
    for (u32 i = 0; i < length; ++i) put(0);
}

// Bytes that may go out are those before the decode position and outside every block a
// waiting filter may still replace (rar29-filters.md §5.1); an applied filter's result
// takes the place of its block.
void rar_29_decompressor::flush(detail::decode_cursor& io) {
    const u64 output_end = member_end();
    while (filters_.has_applied()) {
        const auto& f = filters_.first_applied();
        if (flushed_ < f.start) {
            copy_out(io, f.start);
            if (flushed_ < f.start) return;
        }
        const u64 block_end = f.start + f.length;
        if (!quiet_ && flushed_ < output_end) {
            if (!filters_.first_has_result()) {
                read_window(f.start, filters_.block_buffer());
                filters_.run_first();
            }
            const auto result = filters_.first_result();
            const u64 upto = std::min(block_end, output_end);
            const auto n = static_cast<size_t>(std::min<u64>(upto - flushed_, static_cast<u64>(io.out_end - io.out)));
            std::memcpy(io.out, result.data() + (flushed_ - f.start), n);
            io.out += n;
            flushed_ += n;
            if (flushed_ < upto) return;
        }
        flushed_ = block_end;
        filters_.drop_first();
    }
    copy_out(io, filters_.hold(pos_));
}

bool rar_29_decompressor::output_waits() const {
    if (quiet_ || flushed_ >= member_end()) return false;
    return filters_.has_applied() || flushed_ < filters_.hold(pos_);
}

// The window's bytes up to `upto` go out; those past the member's size, or of a failed
// member, are passed over.
void rar_29_decompressor::copy_out(detail::decode_cursor& io, u64 upto) {
    if (!quiet_ && flushed_ < member_end()) {
        const u64 stop_at = std::min(upto, member_end());
        while (flushed_ < stop_at && io.out != io.out_end) {
            const size_t at = flushed_ & ring_mask;
            const u64 room = std::min(static_cast<size_t>(io.out_end - io.out), window_size - at);
            const auto n = static_cast<size_t>(std::min(stop_at - flushed_, room));
            std::memcpy(io.out, ring_.get() + at, n);
            io.out += n;
            flushed_ += n;
        }
        if (flushed_ < stop_at) return;
    }
    flushed_ = std::max(flushed_, upto);
}

void rar_29_decompressor::read_window(u64 from, std::span<u8> into) const {
    size_t done = 0;
    while (done < into.size()) {
        const size_t at = (from + done) & ring_mask;
        const size_t n = std::min(into.size() - done, window_size - at);
        std::memcpy(into.data() + done, ring_.get() + at, n);
        done += n;
    }
}

} // namespace crate
