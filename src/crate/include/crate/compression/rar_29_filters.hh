#pragma once

// RAR 3.x filters of unpack versions 29 and 36, as rar29-filters.md specifies them (the
// section numbers here are that document's): reading filter records, recognising and
// running the six standard filters, and deciding which filtered results the output holds.
//
// Each record gives a definition, the block of the stream it covers and the values of the
// registers. The block itself is decoded into the window like any other bytes; in the
// output, the filter's result takes the block's place (§1, §5). Here are kept the filter
// state of §1 (definitions, last used number, the member's filters in record order) and
// the filters found to apply, until the output has gone past their blocks.

#include <crate/core/error.hh>
#include <crate/core/types.hh>
#include <crate/crate_export.h>

#include <array>
#include <memory_resource>
#include <optional>
#include <set>
#include <span>
#include <vector>

namespace crate::rar29 {

// The six standard filters (§4), and `unknown` for any program that is none of them.
enum class filter_kind : u8 { unknown, e8, e8e9, itanium, delta, rgb, audio };

// Recognises a program by its length, its CRC-32 and its check byte (§3).
CRATE_EXPORT filter_kind identify_program(std::span<const u8> program);

// The register values R0-R6 a filter starts with (§2.3); R4 holds the block length L.
using filter_registers = std::array<u32, 7>;

// The native form of a standard filter (§4). The block's decoded bytes go in, the same
// number of filtered bytes come out in `result`; `offset` is O, where the block starts in
// the member. When a filter's own rules leave its block unchanged, `result` gets the block
// as it is. E8, E8E9 and Itanium work in place (`result` may be `block`); delta, RGB and
// audio read one buffer and write another.
CRATE_EXPORT void run_filter(filter_kind kind, const filter_registers& registers, u32 offset,
                             std::span<const u8> block, std::span<u8> result);

// The error for a filter that §7 refuses while decoding continues ("goes on"), or none
// when the filter is kept.
CRATE_EXPORT std::optional<error> refusal(filter_kind kind, const filter_registers& registers, u32 length);

// The filter state of one RAR 2.9 stream and the filters of its current member.
class CRATE_EXPORT filter_stream {
public:
    // §2.4: up to 8193 definitions (numbers 0-8192) and up to 8193 waiting filters.
    static constexpr size_t max_definitions = 8193;
    static constexpr size_t max_waiting = 8193;
    // §5.5: every block length L is below this.
    static constexpr u32 block_limit = 0x40000;

    // The result of reading one record.
    struct record_outcome {
        // §7 "stops": the member ends here, and the record changes nothing.
        std::optional<error> stop;
        // §7 "goes on": the member has failed but decoding continues; the definitions are
        // updated as the record says (§6), and its filter is not kept.
        std::optional<error> refused;
    };

    // A filter found to apply (§5.1) whose block the output has not yet passed. The later
    // filters of its chain come right after it, each with `chained` set.
    struct applied_filter {
        u64 start = 0;
        u32 length = 0;
        u32 offset = 0;
        filter_kind kind = filter_kind::unknown;
        bool chained = false;
        filter_registers registers{};
    };

    // The state of §1 at the start of a stream or of a non-solid member: no definitions,
    // last used definition number 0.
    void start_stream();

    // Starts a member at stream position `position`: no filters of its own so far, and its
    // block offsets O are counted from that position (§6).
    void start_member(u64 position);

    // Takes one record (§2): its flags byte, its body, and `position`, where decoding stands
    // once the record has been read.
    record_outcome add_record(u8 flags, std::span<const u8> body, u64 position);

    // Decides, in record order, for each waiting filter whose block is fully decoded at
    // `position`, whether it applies (§5.1).
    void settle(u64 position);

    // Where settle() next finds a decision to make: the block end of the earliest waiting
    // filter, or the largest position if none is waiting.
    [[nodiscard]] u64 next_settle() const { return next_settle_; }

    // How far output may go when decoding stands at `position`: up to the start of the
    // first block a waiting filter could still replace (§5.1), else to `position`.
    [[nodiscard]] u64 hold(u64 position) const;

    // The member's data has ended at `position`; its output ends at `member_end`. Decides
    // the waiting filters as §5.2 says; false if a block that starts before `member_end` was
    // not fully decoded.
    [[nodiscard]] bool finish_member(u64 member_end, u64 position);

    [[nodiscard]] size_t waiting() const { return waiting_.size() - head_; }

    // The filters found to apply, in output order.
    [[nodiscard]] bool has_applied() const { return applied_head_ < applied_.size(); }
    [[nodiscard]] size_t applied_count() const { return applied_.size() - applied_head_; }
    [[nodiscard]] const applied_filter& first_applied() const { return applied_[applied_head_]; }

    // The caller copies the first applied filter's block into this buffer; run_first() then
    // runs that filter and the rest of its chain on it.
    [[nodiscard]] std::span<u8> block_buffer();
    void run_first();
    [[nodiscard]] std::span<const u8> first_result() const { return result_; }
    [[nodiscard]] bool first_has_result() const { return has_result_; }
    // Removes the first applied filter, with its chain, once the output has passed it.
    void drop_first();

private:
    struct definition {
        filter_kind kind = filter_kind::unknown;
        u32 length = 0; // the block length a later record may reuse (§2.3)
    };

    struct waiting_filter {
        u64 start = 0;
        u32 length = 0;
        filter_kind kind = filter_kind::unknown;
        u64 record = 0; // counts the member's records, to tell which record came next
        filter_registers registers{};
        [[nodiscard]] u64 end() const { return start + length; }
    };

    void apply(size_t first, size_t last);
    void pop_waiting();
    // Takes a waiting filter that goes out of starts_ (only non-empty blocks are in it).
    void forget_start(const waiting_filter& f);
    void discard_incomplete(u64 position);
    void update_next_settle();

    std::vector<definition> definitions_;
    size_t last_used_ = 0;

    u64 member_start_ = 0;
    u64 records_ = 0;
    // The waiting filters, in record order, starting at index head_.
    std::vector<waiting_filter> waiting_;
    size_t head_ = 0;
    // Holds a record's program bytes; kept between records so that each needs no new
    // allocation.
    std::vector<u8> program_;
    // Where the non-empty blocks of the waiting filters start, so that hold() finds the
    // first. Its nodes come from a pool that reuses them as filters settle: a record needs
    // no new allocation unless more filters wait at once than ever before (at most 8193).
    std::pmr::unsynchronized_pool_resource node_pool_;
    std::pmr::multiset<u64> starts_{&node_pool_};
    // Block end of the filter that applied last; a later filter applies only if its block
    // starts at or after it (§5.1).
    u64 applied_end_ = 0;
    u64 next_settle_ = ~u64{0};

    std::vector<applied_filter> applied_;
    size_t applied_head_ = 0;
    std::vector<u8> buffer_a_;
    std::vector<u8> buffer_b_;
    std::span<const u8> result_;
    bool has_result_ = false;
};

} // namespace crate::rar29
