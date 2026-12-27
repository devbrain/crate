#pragma once

#include <crate/core/types.hh>

namespace crate {

// RLE90, the 0x90 escape of ARC's packed, squeezed and crunched data and of StuffIt's
// method 1: 0x90 0 stands for a literal 0x90, and 0x90 N for N copies in all of the byte
// before it, so N - 1 more. A run before any byte repeats a zero N - 1 times, as if a zero
// came first. That is SEA ARC's rule: in ARCUNP (SEA, 1985; comp.sources.unix
// 1986-October/001983) and in ARC 5.21q (arcunp.c, putb_ncr) the byte that a run repeats
// starts as zero, and a run of N writes it N - 1 more times. The Unarchiver's
// XADRLE90Handle, which reads ARC and StuffIt, also starts from a zero byte, and lsar -t
// passes members declared that way.
// SEA ARC differs in two ways that only crafted input reaches, since its packer writes no
// run at a member's start or right after an escaped 0x90: it keeps the byte to repeat
// from one member to the next, and 0x90 0 leaves that byte unchanged instead of making it
// 0x90. Here, as in The Unarchiver, each member starts from zero and 0x90 0 makes 0x90 the
// byte to repeat. 0x90 1 adds nothing, as in SEA ARC (The Unarchiver rejects it).
// accept() takes the stream a byte at a time and returns how many copies of value() that
// byte stands for. Each reader keeps its own rules for where the stream ends.
class rle90 {
public:
    unsigned accept(byte value) {
        constexpr byte dle = 0x90;
        if (escaped_) {
            escaped_ = false;
            if (value) return value - 1u;
            value = dle;
        } else if (value == dle) {
            escaped_ = true;
            return 0;
        }
        value_ = value;
        return 1;
    }

    [[nodiscard]] byte value() const { return value_; }

    // An escape still waits for its count.
    [[nodiscard]] bool escaped() const { return escaped_; }

private:
    bool escaped_ = false;
    byte value_ = 0;
};

} // namespace crate
