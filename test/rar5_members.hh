#pragma once

// Feeds the members of a RAR5 archive to rar5_decompressor directly, so that tests can give
// the decoder its input in pieces, which rar_archive::extract does not do. The archive is
// walked as RAR's archive format describes it (rar-archive.md section 7 for the variable-length
// integers and the compression information): unencrypted, single-volume archives only.

#include <crate/compression/rar5.hh>
#include <crate/core/error.hh>
#include <crate/core/types.hh>

#include <algorithm>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <vector>

namespace test::rar5_walk {

struct member {
    std::string name;
    size_t offset = 0; // packed data in the archive
    size_t packed = 0;
    crate::u64 size = 0;
    crate::u64 info = 0; // compression information
    bool size_unknown = false;
    bool directory = false;
    [[nodiscard]] bool stored() const { return ((info >> 7) & 7) == 0; }
    [[nodiscard]] bool solid() const { return (info & 0x40) != 0; }
};

// The file headers of `archive`, in order; empty if it is not a RAR5 archive this walker reads.
inline std::vector<member> members(crate::byte_span archive) {
    static constexpr crate::u8 signature[8] = {0x52, 0x61, 0x72, 0x21, 0x1A, 0x07, 0x01, 0x00};
    std::vector<member> out;
    if (archive.size() < 8 || std::memcmp(archive.data(), signature, 8) != 0) return out;
    size_t at = 8;
    bool bad = false;
    auto vint = [&](size_t& p, size_t end) {
        crate::u64 value = 0;
        for (unsigned shift = 0; shift < 70; shift += 7) {
            if (p >= end) {
                bad = true;
                return value;
            }
            const crate::u8 b = archive[p++];
            if (shift < 64) value |= crate::u64{b & 0x7Fu} << shift;
            if (!(b & 0x80)) return value;
        }
        return crate::u64{0};
    };
    while (at + 4 < archive.size() && !bad) {
        size_t p = at + 4;
        const crate::u64 header_size = vint(p, archive.size());
        const size_t end = p + static_cast<size_t>(header_size);
        if (bad || header_size == 0 || end > archive.size()) break;
        const crate::u64 type = vint(p, end);
        const crate::u64 flags = vint(p, end);
        if (flags & 1) vint(p, end);
        const crate::u64 data_size = (flags & 2) ? vint(p, end) : 0;
        if (type == 2) {
            member m;
            const crate::u64 file_flags = vint(p, end);
            m.size = vint(p, end);
            vint(p, end); // attributes
            if (file_flags & 2) p += 4;
            if (file_flags & 4) p += 4;
            m.info = vint(p, end);
            vint(p, end); // host system
            const size_t name_size = vint(p, end);
            if (bad || p + name_size > end) break;
            m.name.assign(reinterpret_cast<const char*>(archive.data() + p), name_size);
            m.directory = (file_flags & 1) != 0;
            m.size_unknown = (file_flags & 8) != 0;
            m.offset = end;
            m.packed = static_cast<size_t>(data_size);
            out.push_back(m);
        }
        if (type == 5 || end + data_size > archive.size()) break;
        at = end + static_cast<size_t>(data_size);
    }
    return out;
}

// One member's result: its bytes, or the error that ended it.
struct outcome {
    std::string name;
    std::optional<crate::error> failure;
    crate::byte_vector data;
};

// How the input and output of one member are cut: the sizes of successive input pieces and
// output buffers, by call number (both at least 1).
struct schedule {
    std::function<size_t(size_t call)> input = [](size_t) { return ~size_t{0}; };
    std::function<size_t(size_t call)> output = [](size_t) { return size_t{1} << 20; };
};

// Decodes the members in order with one decoder, as an archive decodes a solid group: a
// member with the solid bit continues the state the members before it left, also after one
// that failed (rar5.md section 10). Stored members do not touch the decoder.
inline std::vector<outcome> decode_all(crate::byte_span archive, const std::vector<member>& list,
                                       const std::function<schedule(size_t member_index)>& plan) {
    using namespace crate;
    std::vector<outcome> results;
    rar5_decompressor decoder;
    for (size_t index = 0; index < list.size(); ++index) {
        const member& m = list[index];
        outcome r{m.name, std::nullopt, {}};
        const byte_span packed = archive.subspan(m.offset, m.packed);
        if (m.directory) continue;
        if (m.stored()) {
            r.data.assign(packed.begin(), packed.end());
            results.push_back(std::move(r));
            continue;
        }
        auto format = rar5::format_of(m.info);
        if (!format) {
            if (m.solid()) decoder.skip_refused_member();
            else decoder.reset();
            r.failure = format.error();
            results.push_back(std::move(r));
            continue;
        }
        decoder.set_solid_mode(m.solid());
        decoder.set_format(*format);
        decoder.set_size_unknown(m.size_unknown);
        const u64 limit = m.size_unknown ? u64{1} << 30 : m.size;
        decoder.set_expected_output_size(static_cast<size_t>(limit));
        const schedule cut = plan(index);
        size_t consumed = 0;
        byte_vector buffer;
        for (size_t call = 0;; ++call) {
            if (call > 50'000'000) {
                r.failure = error{error_code::CorruptData, "too many calls"};
                break;
            }
            const size_t n = std::min(packed.size() - consumed, std::max<size_t>(1, cut.input(call)));
            const bool final = consumed + n == packed.size();
            buffer.resize(std::max<size_t>(1, cut.output(call)));
            auto step = decoder.decompress_some(packed.subspan(consumed, n), buffer, final);
            if (!step) {
                r.failure = step.error();
                break;
            }
            consumed += step->bytes_read;
            r.data.insert(r.data.end(), buffer.begin(), buffer.begin() + static_cast<std::ptrdiff_t>(step->bytes_written));
            if (step->finished()) break;
            if (!step->progressed() && final) {
                r.failure = error{error_code::CorruptData, "stalled"};
                break;
            }
        }
        decoder.clear_expected_output_size();
        if (!r.failure && !m.size_unknown && r.data.size() != m.size) {
            r.failure = error{error_code::CorruptData, "decoded size differs from the unpacked size"};
        }
        results.push_back(std::move(r));
    }
    return results;
}

} // namespace test::rar5_walk
